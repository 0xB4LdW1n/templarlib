mod peers;
mod proxy;
use super::NetworkService;
use arti_client::{config::TorClientConfigBuilder, BootstrapBehavior, TorClient};
use std::{io, net::TcpStream, path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle, time::timeout};
use tor_rtcompat::{PreferredRuntime, RuntimeSubstExt};

type Client = Arc<TorClient<peers::Runtime>>;

#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TorStatus {
    Off,
    Starting { progress: f32 },
    Ready,
    Error,
}

pub(super) struct Session {
    client: watch::Receiver<Option<Client>>,
    task: JoinHandle<()>,
    peers: peers::Peers,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl NetworkService {
    /// Nonblocking. A fresh channel per attempt fences off stale completions.
    pub fn start_tor(&mut self, data_dir: &Path) {
        if matches!(
            self.tor_status(),
            TorStatus::Ready | TorStatus::Starting { .. }
        ) {
            return;
        }
        let root = data_dir.join("tor");
        let (tx, client) = watch::channel(None);
        let peers = peers::Peers::default();
        let observer = peers.clone();
        let task = self.runtime.spawn(async move {
            let mut config =
                TorClientConfigBuilder::from_directories(root.join("state"), root.join("cache"));
            config
                .stream_timeouts()
                .connect_timeout(Duration::from_secs(30));
            let Ok(config) = config.build() else {
                return;
            };
            let Ok(base) = PreferredRuntime::current() else {
                return;
            };
            let runtime = base.with_tcp_provider(peers::Observer(base.clone(), observer));
            let Ok(client) = TorClient::with_runtime(runtime)
                .config(config)
                .bootstrap_behavior(BootstrapBehavior::Manual)
                .create_unbootstrapped_async()
                .await
            else {
                return;
            };
            tx.send_replace(Some(client.clone()));
            if let Ok(Ok(())) = timeout(Duration::from_secs(120), client.bootstrap()).await {
                tx.closed().await;
            }
        });
        self.tor = Some(Session {
            client,
            task,
            peers,
        });
    }

    pub fn tor_peers(&self) -> Vec<std::net::SocketAddr> {
        self.tor
            .as_ref()
            .map(|s| s.peers.snapshot())
            .unwrap_or_default()
    }

    pub fn stop_tor(&mut self) {
        self.tor = None;
    }

    pub fn tor_status(&self) -> TorStatus {
        let Some(session) = &self.tor else {
            return TorStatus::Off;
        };
        if session.task.is_finished() || session.client.has_changed().is_err() {
            return TorStatus::Error;
        }
        let current = session.client.borrow();
        let Some(client) = current.as_ref() else {
            return TorStatus::Starting { progress: 0.0 };
        };
        let status = client.bootstrap_status();
        if status.ready_for_traffic() {
            TorStatus::Ready
        } else {
            TorStatus::Starting {
                progress: status.as_frac().clamp(0.0, 1.0),
            }
        }
    }

    /// Bitcoin Electrum only. This does not enable Tor on any other client.
    pub fn fetch_via_tor(
        &self,
        request: templar_core::bitcoin::wallet::BitcoinSyncRequest,
    ) -> Result<templar_core::bitcoin::wallet::BitcoinSyncUpdate, String> {
        request.fetch_with_transport(|host, port| self.tor_stream(host, port))
    }

    /// Bridge a single blocking TLS client to Arti. No general proxy or
    /// resolver is exposed. Verify both loopback endpoints before forwarding.
    fn tor_stream(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let unavailable = || io::Error::other("TOR_NOT_READY: Tor is not connected");
        if self.tor_status() != TorStatus::Ready {
            return Err(unavailable());
        }
        let client = self
            .tor
            .as_ref()
            .and_then(|s| s.client.borrow().clone())
            .ok_or_else(unavailable)?;
        self.runtime.block_on(async {
            timeout(Duration::from_secs(70), async {
                // Some exits cannot reach the Electrum port. One more
                // isolated circuit is safe before any request has been sent.
                let mut remote = match client.connect((host, port)).await {
                    Ok(stream) => stream,
                    Err(_) => client
                        .isolated_client()
                        .connect((host, port))
                        .await
                        .map_err(io::Error::other)?,
                };
                let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
                let local = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
                let (mut bridge, addr) = listener.accept().await?;
                if local.local_addr()? != addr {
                    return Err(io::Error::other("unexpected loopback peer"));
                }
                drop(listener);
                let local = local.into_std()?;
                local.set_nonblocking(false)?;
                local.set_read_timeout(Some(Duration::from_secs(35)))?;
                local.set_write_timeout(Some(Duration::from_secs(35)))?;
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut bridge, &mut remote).await;
                });
                Ok(local)
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Tor connection timed out"))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use templar_core::bitcoin::wallet::WalletManager;

    #[test]
    fn tor_sync_has_no_direct_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let service = NetworkService::new().unwrap();
        assert_eq!(service.tor_status(), TorStatus::Off);
        let seed = templar_core::derivation::generate_mnemonic_phrase(12).unwrap();
        let w = WalletManager::new(dir.path(), &seed).unwrap();
        let err = service.fetch_via_tor(w.sync_request()).err().unwrap();
        assert!(err.contains("TOR_NOT_READY"), "{err}");
    }

    #[test]
    fn failed_bootstrap_blocks_bitcoin_until_an_explicit_stop() {
        let dir = tempfile::tempdir().unwrap();
        // Prevent Arti from starting any network I/O.
        std::fs::write(dir.path().join("tor"), b"not a directory").unwrap();
        let seed = templar_core::derivation::generate_mnemonic_phrase(12).unwrap();
        let wallet = WalletManager::new(dir.path(), &seed).unwrap();
        let mut service = NetworkService::new().unwrap();
        for _ in 0..2 {
            service.start_tor(dir.path());
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while matches!(service.tor_status(), TorStatus::Starting { .. }) {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(service.tor_status(), TorStatus::Error);
            let error = service.fetch_via_tor(wallet.sync_request()).err().unwrap();
            assert!(error.starts_with("TOR_NOT_READY"));
        }
        service.stop_tor();
        assert_eq!(service.tor_status(), TorStatus::Off);
    }

    fn bootstrapped(dir: &tempfile::TempDir) -> NetworkService {
        let mut service = NetworkService::new().unwrap();
        service.start_tor(dir.path());
        let start = std::time::Instant::now();
        loop {
            let state = service.tor_status();
            eprintln!("{state:?}");
            match state {
                TorStatus::Ready => break,
                TorStatus::Starting { .. } if start.elapsed().as_secs() < 130 => {
                    std::thread::sleep(Duration::from_secs(2))
                }
                _ => panic!("Tor bootstrap failed"),
            }
        }
        service
    }

    fn check_https(host: &'static str, path: &str, check: impl Fn(&str) -> bool) {
        use std::io::{BufRead, BufReader, Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let service = bootstrapped(&dir);
        let stream = service.tor_stream(host, 443).unwrap();
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn =
            rustls::ClientConnection::new(Arc::new(config), host.try_into().unwrap()).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, stream);
        write!(
            tls,
            "GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        tls.flush().unwrap();
        let mut lines = BufReader::new(tls.take(16 * 1024))
            .lines()
            .map(Result::unwrap);
        let status = lines.next().unwrap();
        assert!(status.contains(" 200 "), "{status}");
        assert!(lines.any(|line| check(line.trim())));
    }

    #[test]
    #[ignore = "checks for a Tor exit without sending any wallet information"]
    fn live_tor_exit() {
        check_https("check.torproject.org", "/api/ip", |line| {
            line.replace(' ', "").contains("\"IsTor\":true")
        });
    }

    #[test]
    #[ignore = "checks only the public Testnet4 genesis over HTTPS via Tor"]
    fn live_tor_https_genesis() {
        let genesis =
            templar_core::bitcoin::wallet::genesis_hash_hex(bdk_wallet::bitcoin::Network::Testnet4);
        check_https("mempool.space", "/testnet4/api/block-height/0", |line| {
            line == genesis
        });
    }

    #[test]
    #[ignore = "bootstraps Arti and syncs a disposable wallet through Tor"]
    fn live_tor_testnet4() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = bootstrapped(&dir);
        let seed = templar_core::derivation::generate_mnemonic_phrase(12).unwrap();
        let mut wallet = WalletManager::new(dir.path(), &seed).unwrap();
        let update = service.fetch_via_tor(wallet.sync_request()).unwrap();
        wallet.apply_sync(update).unwrap();
        assert!(wallet.get_tip_height() > 0);
        eprintln!("Tor Testnet4 tip: {}", wallet.get_tip_height());
        service.stop_tor();
        assert_eq!(service.tor_status(), TorStatus::Off);
    }
}
