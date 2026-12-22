//! Testnet4 compact filters. Only the public index leaves the wallet lock.
//! Each fetch owns its node and any loopback adapter until shutdown.
use super::wallet::BitcoinSyncUpdate;
use crate::route::{self, Route};
use bdk_kyoto::{builder::Builder, BuilderExt, Info, LightClient, SyncConfig};
use bdk_wallet::{bitcoin::Network, Wallet};
use std::{
    io,
    net::{Ipv4Addr, TcpListener},
    sync::{
        atomic::{AtomicU64, Ordering::SeqCst},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

// Bit zero selects filters. Any mode/transport change invalidates active scans.
static MODE: AtomicU64 = AtomicU64::new(0);
// A request may already hold a host read lease but still be waiting for
// the wallet lock when the host begins draining network calls.
static DRAINING: AtomicU64 = AtomicU64::new(0);
#[must_use]
pub struct Drain(());
pub fn drain() -> Drain {
    DRAINING.fetch_add(1, SeqCst);
    cancel();
    Drain(())
}
impl Drop for Drain {
    fn drop(&mut self) {
        DRAINING.fetch_sub(1, SeqCst);
    }
}
static PROGRESS: Mutex<[u32; 3]> = Mutex::new([0; 3]);

pub fn select(enabled: bool) {
    MODE.fetch_update(SeqCst, SeqCst, |v| {
        Some(((v + 2) & !1) | u64::from(enabled))
    })
    .ok();
    *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = [0; 3];
}
pub fn cancel() {
    MODE.fetch_add(2, SeqCst);
}
pub fn progress() -> [u32; 3] {
    *PROGRESS.lock().unwrap_or_else(|e| e.into_inner())
}

pub(super) struct Request {
    mode: u64,
    minimum_height: u32,
    client: LightClient<bdk_kyoto::state::Idle, bdk_kyoto::wallets::Single>,
    bridge: Option<(TcpListener, Route)>,
}

pub(super) fn prepare(wallet: &Wallet) -> Option<Result<Box<Request>, String>> {
    let mode = MODE.load(SeqCst);
    if mode & 1 == 0 || wallet.network() != Network::Testnet4 {
        return None;
    }
    if DRAINING.load(SeqCst) > 0 {
        return Some(Err("Bitcoin sync cancelled".into()));
    }
    Some(Request::new(wallet, mode).map(Box::new))
}
impl Request {
    fn new(wallet: &Wallet, mode: u64) -> Result<Self, String> {
        // Prefer peers advertising NODE_NETWORK, WITNESS and COMPACT_FILTERS.
        // Kyoto also resolves these via SOCKS5 whenever Tor is selected.
        let mut builder = Builder::new(Network::Testnet4)
            .add_peer(bdk_kyoto::TrustedPeer::from_hostname(
                "x49.seed.testnet4.wiz.biz",
                48333,
            ))
            .add_peer(bdk_kyoto::TrustedPeer::from_hostname(
                "x49.seed.testnet4.bitcoin.sprovoost.nl",
                48333,
            ))
            .handshake_timeout(Duration::from_secs(8))
            .response_timeout(Duration::from_secs(45));
        let bridge = if let Some(route) = route::current() {
            let listener =
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            // Bootstrap hints from public Testnet4 addr gossip, checked via
            // Tor for NODE_COMPACT_FILTERS and current height. Rotate the first
            // peer and keep remote seed discovery enabled on failure.
            let mut peers = [
                [135, 180, 99, 74],
                [216, 230, 225, 43],
                [208, 68, 4, 71],
                [13, 57, 190, 12],
                [80, 253, 94, 252],
            ];
            let mut offset = [0];
            getrandom::getrandom(&mut offset).map_err(|_| "Peer selection unavailable")?;
            let start = usize::from(offset[0]) % peers.len();
            peers.rotate_left(start);
            builder = builder
                .add_peers(
                    peers
                        .into_iter()
                        .map(|ip| bdk_kyoto::TrustedPeer::from_ip(Ipv4Addr::from(ip))),
                )
                .socks5_proxy(listener.local_addr().map_err(|e| e.to_string())?)
                .handshake_timeout(Duration::from_secs(30));
            Some((listener, route))
        } else {
            None
        };
        let client = builder
            .build_with_wallet(wallet, SyncConfig::sync_from_last_checkpoint().build())
            .map_err(|e| e.to_string())?;
        Ok(Self {
            mode,
            // Multiple Testnet4 peers reached 167708 before this build.
            // Reject stale tips and regressions beyond Kyoto's reorg overlap.
            minimum_height: wallet
                .latest_checkpoint()
                .height()
                .saturating_sub(7)
                .max(167_700),
            client,
            bridge,
        })
    }
    pub(super) fn fetch(self, instance: u64) -> Result<BitcoinSyncUpdate, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = [0; 3];
        runtime.block_on(async move {
            if let Some((listener, route)) = self.bridge {
                // A stopped helper must fail immediately, even before DNS seeding.
                tokio::net::TcpStream::connect(route.endpoint())
                    .await
                    .map_err(|_| "Tor unavailable")?;
                let listener =
                    tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?;
                tokio::spawn(async move {
                    let mut tasks = tokio::task::JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = tasks.join_next(), if !tasks.is_empty() => {},
                            result = listener.accept() => {
                                let Ok((socket, _)) = result else { break };
                                if tasks.len() < 12 { tasks.spawn(serve(socket, route.clone())); }
                            }
                        }
                    }
                });
            }
            let (client, mut log, mut updates) = self.client.subscribe();
            let (client, node) = client.managed_start();
            let requester = client.requester();
            let mut task = tokio::spawn(async move { node.run().await });
            let mut heights = [0; 3];
            let mut last_progress = std::time::Instant::now();
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            let result = timeout(Duration::from_secs(1200), async {
                let update = updates.update();
                tokio::pin!(update);
                loop {
                    if MODE.load(SeqCst) != self.mode {
                        break Err("Bitcoin sync cancelled".to_owned());
                    }
                    tokio::select! {
                        result = &mut update => break result.map_err(|e| e.to_string()),
                        _ = &mut task => break Err("Bitcoin peer disconnected".into()),
                        _ = tick.tick() => {
                            if last_progress.elapsed() > Duration::from_secs(180) {
                                break Err("No progress from Testnet4 filter peers. Sync again.".to_owned());
                            }
                        },
                        Some(info) = log.info_subscriber.recv() => {
                            match info {
                                Info::NewChainHeight(h) => heights[0] = h,
                                Info::CFHeadersAdded(h) => heights[1] = h,
                                Info::FilterAdded(h) => heights[2] = h,
                                _ => continue
                            }
                            last_progress = std::time::Instant::now();
                            *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = heights;
                        }
                        // Kyoto retires unsuitable peers and discovers replacements.
                        Some(_) = log.warning_subscriber.recv() => {}
                    }
                }
            })
            .await;
            let _ = requester.shutdown();
            task.abort();
            let update =
                result.map_err(|_| format!("Block filters timed out at {}", heights[2]))??;
            // The final log event can arrive after the wallet update.
            let tip=update.chain.as_ref().ok_or("Missing filter checkpoint")?;
            if tip.height() < self.minimum_height {
                return Err("Testnet4 filter peer is behind. Sync again.".to_string());
            }
            *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = [tip.height(); 3];
            Ok(BitcoinSyncUpdate::from_filters(instance, update))
        })
    }
}

// Kyoto speaks unauthenticated SOCKS5. Restrict its per-sync adapter to
// Testnet4 DNS seeds (validated by Arti) and public IPv4 P2P destinations.
// Never use the system resolver or a direct socket to a remote host.
async fn serve(mut local: TcpStream, route: Route) -> io::Result<()> {
    let Some(mut remote) =
        timeout(Duration::from_secs(30), handshake(&mut local, &route)).await??
    else {
        return Ok(());
    };
    tokio::io::copy_bidirectional(&mut local, &mut remote).await?;
    Ok(())
}
async fn handshake(s: &mut TcpStream, route: &Route) -> io::Result<Option<TcpStream>> {
    let invalid = || io::Error::other("Unsupported filter destination");
    let mut greeting = [0; 3];
    s.read_exact(&mut greeting).await?;
    if greeting != [5, 1, 0] {
        return Err(invalid());
    }
    s.write_all(&[5, 0]).await?;
    let mut request = [0; 4];
    s.read_exact(&mut request).await?;
    match request {
        [5, 0xf0, 0, 3] => {
            let len = s.read_u8().await?;
            let mut name = vec![0; len as usize];
            s.read_exact(&mut name).await?;
            if s.read_u16().await? != 0 {
                return Err(invalid());
            }
            let mut dns = route.authenticated(b'R').await?;
            dns.write_u8(len).await?;
            dns.write_all(&name).await?;
            let mut addr = [0; 4];
            dns.read_exact(&mut addr).await?;
            s.write_all(&[5, 0, 0, 1]).await?;
            s.write_all(&addr).await?;
            s.write_u16(0).await?;
            Ok(None)
        }
        [5, 1, 0, 1] => {
            let ip = Ipv4Addr::from(s.read_u32().await?);
            let port = s.read_u16().await?;
            if port != 48333
                || ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_unspecified()
            {
                return Err(invalid());
            }
            let remote = route.tunnel(&ip.to_string(), port).await?;
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            Ok(Some(remote))
        }
        _ => Err(invalid()),
    }
}
