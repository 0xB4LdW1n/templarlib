use super::NetworkService;
use bdk_kyoto::{builder::Builder, BuilderExt, LightClient, SyncConfig, TrustedPeer};
use bdk_kyoto::{Info, Warning};
use bdk_wallet::bitcoin::Network;
use std::{net::SocketAddr, time::Duration};
use templar_core::bitcoin::wallet::{BitcoinSyncUpdate, WalletManager};

/// Public progress only. No addresses, transaction IDs or peer identities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct FilterProgress {
    pub connected: bool,
    pub headers: u32,
    pub filter_headers: u32,
    pub scanned: u32,
}

/// Prepared from public scripts and checkpoints while the wallet is locked.
pub struct FilterRequest {
    instance: u64,
    client: LightClient<bdk_kyoto::state::Idle, bdk_kyoto::wallets::Single>,
}

impl FilterRequest {
    /// Resume at the wallet checkpoint, or scan from genesis for recovery.
    /// Regtest never discovers external peers.
    pub fn for_wallet(
        wallet: &WalletManager,
        peer: Option<SocketAddr>,
    ) -> Result<FilterRequest, String> {
        let network = wallet.network();
        match network {
            Network::Regtest if peer.is_none() => return Err("regtest needs a peer".into()),
            Network::Regtest | Network::Testnet4 => (),
            _ => return Err("unsupported filter network".into()),
        }
        let mut builder = Builder::new(network)
            .handshake_timeout(Duration::from_secs(5))
            .response_timeout(Duration::from_secs(15));
        if let Some(addr) = peer {
            builder = builder
                .add_peer(TrustedPeer::from_socket_addr(addr))
                .whitelist_only()
                .required_peers(1);
        }
        let config = SyncConfig::sync_from_last_checkpoint().build();
        let client = builder
            .build_with_wallet(&wallet.wallet, config)
            .map_err(|e| e.to_string())?;
        Ok(FilterRequest {
            instance: wallet.instance(),
            client,
        })
    }
}

impl NetworkService {
    /// Fetch one batch without sending any scripts to the peer. Keep this
    /// direct-only experiment closed whenever a Tor session exists.
    pub fn fetch_filters(
        &self,
        request: FilterRequest,
        limit: Duration,
    ) -> Result<BitcoinSyncUpdate, String> {
        self.fetch_filters_with_progress(request, limit, |_| {})
    }

    /// The callback runs on the fetching thread. It must not block or
    /// take the application lock. A watch channel can coalesce updates.
    pub fn fetch_filters_with_progress(
        &self,
        request: FilterRequest,
        limit: Duration,
        mut report: impl FnMut(FilterProgress),
    ) -> Result<BitcoinSyncUpdate, String> {
        #[cfg(feature = "tor")]
        if self.tor.is_some() {
            return Err("TOR_NOT_READY: filter routing through Tor is unavailable".into());
        }
        self.runtime.block_on(async move {
            let (client, mut log, mut updates) = request.client.subscribe();
            let (client, node) = client.managed_start();
            let requester = client.requester();
            let task = tokio::spawn(async move { node.run().await });
            let mut progress = FilterProgress::default();
            let result = tokio::time::timeout(limit, async {
                let update = updates.update();
                tokio::pin!(update);
                loop {
                    tokio::select! {
                        result = &mut update => break result,
                        Some(info) = log.info_subscriber.recv() => match info {
                            Info::ConnectionsMet => progress.connected = true,
                            Info::NewChainHeight(h) => progress.headers = h,
                            Info::CFHeadersAdded(h) => progress.filter_headers = h,
                            Info::FilterAdded(h) => progress.scanned = h,
                            _ => continue,
                        },
                        Some(warning) = log.warning_subscriber.recv() => match warning {
                            Warning::NeedConnections { connected, .. } => progress.connected = connected > 0,
                            _ => continue,
                        },
                    }
                    report(progress);
                }
            }).await;
            let _ = requester.shutdown();
            task.abort();
            let _ = task.await;
            let update = result
                .map_err(|_| format!("filter sync timed out ({progress:?})"))?
                .map_err(|e| e.to_string())?;
            Ok(BitcoinSyncUpdate::from_filters(request.instance, update))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use templar_core::{bitcoin::wallet::BitcoinBackend, derivation::generate_mnemonic_phrase};

    #[test]
    fn recovery_looks_past_sparse_legacy_indexes_without_revealing_them() {
        let dir = tempfile::tempdir().unwrap();
        let wallet =
            WalletManager::new(dir.path(), &generate_mnemonic_phrase(12).unwrap()).unwrap();
        let index = wallet.wallet.spk_index();
        assert!(index.lookahead() >= 200);
        let _request = FilterRequest::for_wallet(&wallet, None).unwrap();
        assert!(index.last_revealed_indices().is_empty());
    }

    #[test]
    fn regtest_needs_an_explicit_peer() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = WalletManager::new_on(
            &BitcoinBackend::regtest(""),
            dir.path(),
            &generate_mnemonic_phrase(12).unwrap(),
        )
        .unwrap();
        assert!(FilterRequest::for_wallet(&wallet, None).is_err());
    }

    #[cfg(feature = "tor")]
    #[test]
    fn starting_tor_never_uses_direct_peer_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let wallet =
            WalletManager::new(dir.path(), &generate_mnemonic_phrase(12).unwrap()).unwrap();
        let mut service = NetworkService::new().unwrap();
        // Keep startup offline with an invalid state directory.
        std::fs::write(dir.path().join("tor"), b"file").unwrap();
        service.start_tor(dir.path());
        let err = service
            .fetch_filters(
                FilterRequest::for_wallet(&wallet, None).unwrap(),
                Duration::from_secs(1),
            )
            .err()
            .unwrap();
        assert!(err.starts_with("TOR_NOT_READY"));
        service.stop_tor();
    }

    #[test]
    #[ignore = "requires a disposable local regtest peer with filters and a mined test payment"]
    fn live_local_filter_recovery() {
        let peer: SocketAddr = std::env::var("TEMPLAR_FILTER_PEER")
            .unwrap()
            .parse()
            .unwrap();
        assert!(peer.ip().is_loopback());
        let seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let backend = BitcoinBackend::regtest("");
        let dir = tempfile::tempdir().unwrap();
        let service = NetworkService::new().unwrap();
        let mut wallet = WalletManager::new_on(&backend, dir.path(), seed).unwrap();
        assert!(wallet.wallet.spk_index().last_revealed_indices().is_empty());
        let start = Instant::now();
        let fetch = |wallet: &WalletManager| {
            service
                .fetch_filters(
                    FilterRequest::for_wallet(wallet, Some(peer)).unwrap(),
                    Duration::from_secs(30),
                )
                .unwrap()
        };
        wallet.apply_sync(fetch(&wallet)).unwrap();
        eprintln!(
            "recovery: {:?}, height {}",
            start.elapsed(),
            wallet.get_tip_height()
        );
        assert_eq!(wallet.get_balance().unwrap().total().to_sat(), 100_000);
        assert_eq!(
            wallet
                .wallet
                .derivation_index(bdk_wallet::KeychainKind::External),
            Some(123)
        );
        let pending = fetch(&wallet);
        drop(wallet);
        let mut reopened = WalletManager::new_on(&backend, dir.path(), seed).unwrap();
        assert!(reopened.apply_sync(pending).is_err());
        let start = Instant::now();
        reopened.apply_sync(fetch(&reopened)).unwrap();
        eprintln!("resume: {:?}", start.elapsed());
        assert_eq!(reopened.get_balance().unwrap().total().to_sat(), 100_000);
        // The isolated regtest harness submits both signed transactions
        // to its own node. No Electrum client or public broadcaster runs.
        if let Some(output) = std::env::var_os("TEMPLAR_FILTER_OUTPUT") {
            use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
            let recipient = std::env::var("TEMPLAR_FILTER_RECIPIENT").unwrap();
            let mut psbt = reopened
                .create_tx(&recipient, 40_000, 2.0, None, None)
                .unwrap();
            assert!(reopened.sign(&mut psbt).unwrap());
            let tx = psbt.extract_tx().unwrap();
            let txid = tx.compute_txid();
            let output = std::path::Path::new(&output);
            std::fs::write(output.join("payment"), serialize_hex(&tx)).unwrap();
            reopened.record_sent(tx);
            let mut bump = reopened
                .create_rbf_bump(txid, 8.0, &Default::default())
                .unwrap();
            assert!(bump.new_fee_sats > bump.old_fee_sats);
            assert!(reopened.sign(&mut bump.psbt).unwrap());
            let replacement = bump.psbt.extract_tx().unwrap();
            std::fs::write(output.join("replacement"), serialize_hex(&replacement)).unwrap();
        }
    }

    #[test]
    #[ignore = "downloads compact filters from public Testnet4 peers"]
    fn live_public_testnet4_filters() {
        let dir = tempfile::tempdir().unwrap();
        let service = NetworkService::new().unwrap();
        let mut wallet =
            WalletManager::new(dir.path(), &generate_mnemonic_phrase(12).unwrap()).unwrap();
        let start = Instant::now();
        let update = service
            .fetch_filters_with_progress(
                FilterRequest::for_wallet(&wallet, None).unwrap(),
                Duration::from_secs(240),
                |p| {
                    if p.scanned > 0 && p.scanned % 25_000 == 0 {
                        eprintln!("filter sync: {p:?}");
                    }
                },
            )
            .unwrap();
        wallet.apply_sync(update).unwrap();
        eprintln!(
            "public filters: {:?}, height {}",
            start.elapsed(),
            wallet.get_tip_height()
        );
        assert!(wallet.get_tip_height() > 0);
    }
}
