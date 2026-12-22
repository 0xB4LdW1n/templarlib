//! Reusable Templar Wallet application engine.
//!
//! `templar-core` owns chain and wallet primitives. `templarlib` adds the
//! stateful application workflows shared by Flutter, terminal clients, and
//! future enterprise integrations.

#[cfg(feature = "block-filters")]
pub use templar_core::bitcoin::filters;
pub use templar_core::route::{clear_tor, install_tor, tor_enabled};

mod dispatch;
mod handlers;
mod state;
pub mod types;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod test_http;

use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::Value;
use state::AppState;

/// Every method accepted by [`TemplarLib::call`].
pub const METHODS: &[&str] = &[
    "version",
    "get_liquid_network",
    "set_liquid_network",
    "get_test_server",
    "set_test_server",
    "clear_test_server",
    "test_server_faucet",
    "vault_status",
    "setup_vault",
    "unlock_vault",
    "unlock_vault_with_key",
    "export_vault_key",
    "lock_vault",
    "verify_vault_passphrase",
    "verify_vault_key",
    "verify_backup",
    "list_wallets",
    "generate_mnemonic",
    "rename_wallet",
    "delete_wallet",
    "enable_liquid",
    "create_wallet",
    "create_multisig_wallet",
    "derive_cosigner_xpub",
    "derive_liquid_cosigner_xpub",
    "get_liquid_cosigner_xpub",
    "get_cosigner_xpub",
    "get_mnemonic",
    "get_private_key",
    "open_wallet",
    "sync_wallet",
    "get_wallet_summary",
    "generate_receive_address",
    "list_previous_addresses",
    "list_activity",
    "preview_fee_bump",
    "get_balance_history",
    "list_utxos",
    "set_utxos_frozen",
    "build_consolidation_psbt",
    "consolidate_utxos",
    "get_wallet_info",
    "preview_transaction",
    "send_transaction",
    "ur_psbt_encode",
    "ur_pset_encode",
    "repair_multisig_wallet",
    "validate_cosigner_key",
    "ur_decode_parts",
    #[cfg(feature = "protocol")]
    "get_protocol_escrow_xpub",
    #[cfg(feature = "protocol")]
    "protocol_check_pset",
    #[cfg(feature = "protocol")]
    "protocol_is_check_pset",
    "inspect_pset",
    "sign_pset",
    "sign_pset_hw",
    "combine_psets",
    "broadcast_pset",
    "inspect_psbt",
    "sign_psbt",
    "combine_psbts",
    "send_transaction_hw",
    "sign_transaction_hw",
    "sign_psbt_hw",
    "build_unsigned_psbt",
    "broadcast_signed_psbt",
    #[cfg(feature = "payjoin")]
    "parse_bitcoin_uri",
    #[cfg(feature = "payjoin")]
    "payjoin_start",
    #[cfg(feature = "payjoin")]
    "payjoin_step",
    #[cfg(feature = "payjoin")]
    "payjoin_finish",
    #[cfg(feature = "payjoin")]
    "payjoin_fallback",
    #[cfg(feature = "payjoin")]
    "payjoin_list",
    #[cfg(feature = "payjoin")]
    "payjoin_forget",
    #[cfg(feature = "payjoin")]
    "payjoin_cancel_preview",
    #[cfg(feature = "payjoin")]
    "payjoin_cancel",
    #[cfg(feature = "payjoin")]
    "payjoin_relays",
    #[cfg(feature = "payjoin")]
    "payjoin_receive_start",
    #[cfg(feature = "payjoin")]
    "payjoin_receive_step",
    #[cfg(feature = "payjoin")]
    "payjoin_receive_finish",
    #[cfg(feature = "payjoin")]
    "payjoin_receive_fallback",
    #[cfg(feature = "payjoin")]
    "payjoin_receive_list",
    #[cfg(feature = "payjoin")]
    "payjoin_receive_forget",
    "issue_asset",
    "reissue_asset",
    "burn_asset",
    "reregister_asset",
    "enumerate_hw_devices",
    "enumerate_native_devices",
    "jade_ports",
    "import_jade_liquid_wallet",
    "get_hw_cosigner_xpub",
    "get_jade_liquid_cosigner_xpub",
    "derive_liquid_descriptor",
    "get_data_dir",
    "hwi_status",
    "set_hwi_path",
    "import_hw_wallet",
    "add_liquid_to_wallet",
    "create_watch_only_wallet",
    "verify_hw_address",
    "peg_quote",
    "peg_start",
    "peg_status",
    "peg_list",
    "peg_cancel",
    "peg_fund",
    "peg_claim",
    "list_swaps",
    "list_markets",
    "swap_verify",
    "swap_take_preview",
    "swap_take",
    "swap_make",
    "swap_make_prepare",
    "swap_publish",
    "list_my_offers",
    "swap_cancel",
    "atomic_swap_create",
    "atomic_swap_join",
    "atomic_swap_list",
    "atomic_swap_fund",
    "atomic_swap_claim",
    "atomic_swap_refund",
];

/// Thread-safe application engine shared by every host adapter.
pub struct TemplarLib {
    state: Mutex<AppState>,
}

impl TemplarLib {
    /// Use the saved application configuration or the platform default.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AppState::new()),
        }
    }

    /// Keep all wallet data and configuration under `data_dir`.
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            state: Mutex::new(AppState::with_data_dir(data_dir.into())),
        }
    }

    /// Host preferences are validated again here before opening any wallet.
    /// Existing chain handles retain their server, so invalidate them on change.
    pub fn configure_nodes(&self, params: &Value) -> Result<(), String> {
        let field = |key: &str| {
            params
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Missing {key} endpoint"))
        };
        let nodes = templar_core::endpoints::DeveloperNodes::parse(
            field("bitcoin")?,
            field("liquid")?,
            field("orderbook")?,
        )?;
        let mut state = self.state.lock().map_err(|_| "Engine unavailable")?;
        state.book_enabled = params.get("developer").and_then(Value::as_str) == Some("true");
        if state.nodes != nodes {
            state.close_active_wallet();
            state.nodes = nodes;
            handlers::asset_names::reload(&mut state);
        }
        Ok(())
    }

    /// Execute one application method and return the stable JSON envelope.
    ///
    /// Responses are `{"ok": value}` or `{"err": "message"}`. The same
    /// contract is consumed by Flutter and the terminal client.
    pub fn call(&self, method: &str, params: &Value) -> Value {
        // A payjoin round waits on a receiver or a directory for up to 45 s.
        // It takes the lock only to build its request and to read the
        // answer, and touches no wallet in between, so other calls are not
        // held up (docs/ARCHITECTURE.md, "Payjoin rounds and the lock").
        #[cfg(feature = "payjoin")]
        if method == "payjoin_step" {
            return handlers::payjoin::step_unlocked(&self.state, params);
        }
        #[cfg(feature = "payjoin")]
        if method == "payjoin_receive_step" {
            return handlers::payjoin_receive::step_unlocked(&self.state, params);
        }
        // A Bitcoin sync waits on Electrum for seconds: the same shape, the
        // network part without the lock (docs/ARCHITECTURE.md, "Bitcoin
        // sync and the lock").
        if method == "sync_wallet" {
            return handlers::wallet_ops::sync_unlocked(&self.state, params);
        }
        match self.state.lock() {
            Ok(mut state) => dispatch::dispatch(&mut state, method, params),
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                dispatch::dispatch(&mut state, method, params)
            }
        }
    }

    /// Supported method names for adapters, diagnostics, and generated help.
    pub fn methods() -> &'static [&'static str] {
        METHODS
    }
}

impl Default for TemplarLib {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod public_api_tests {
    use std::collections::BTreeSet;

    use super::METHODS;

    #[test]
    fn method_catalog_is_unique_and_points_at_dispatch_routes() {
        let unique: BTreeSet<_> = METHODS.iter().copied().collect();
        assert_eq!(unique.len(), METHODS.len());

        let dispatch = include_str!("dispatch.rs");
        for method in METHODS {
            assert!(
                dispatch.contains(&format!("\"{method}\"")),
                "{method} is missing from dispatch"
            );
        }
    }

    /// A config edited on disk with a test-server profile the fetch would
    /// refuse (a non-hex policy asset, on regtest) used to panic in
    /// `with_data_dir`. It is dropped instead and the engine starts on
    /// testnet.
    #[test]
    fn a_tampered_stored_test_server_does_not_stop_the_engine() {
        let dir = std::env::temp_dir().join(format!(
            "templar-tampered-profile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = serde_json::json!({
            "data_dir": dir,
            "last_wallet_id": null,
            "liquid_network": {"kind": "liquid-regtest", "policy_asset": "33".repeat(32)},
            "test_server": {
                "base_url": "http://127.0.0.1:8096", "name": "lab", "version": 1,
                "fetched_at": 1, "orderbook_url": "http://127.0.0.1:3210",
                "regtest": {
                    "instance_id": "11".repeat(32), "policy_asset": "not hex at all",
                    "genesis_hash": "22".repeat(32),
                    "liquid_electrum_url": "tcp://127.0.0.1:19061",
                    "bitcoin_network": "regtest",
                    "bitcoin_electrum_url": "tcp://127.0.0.1:19060",
                    "bitcoin_esplora_url": "http://127.0.0.1:19070",
                    "faucet_url": "http://127.0.0.1:8096/api/faucet",
                    "peg": {"provider": "native"}
                },
                "testnet": null
            }
        });
        std::fs::write(dir.join("templar_wallet.json"), cfg.to_string()).unwrap();
        let lib = super::TemplarLib::with_data_dir(&dir);
        let v = lib.call("get_test_server", &serde_json::json!({}));
        assert_eq!(v["ok"]["configured"], serde_json::json!(false), "{v}");
        let n = lib.call("get_liquid_network", &serde_json::json!({}));
        assert_eq!(
            n["ok"]["network"],
            serde_json::json!("liquid-testnet"),
            "{n}"
        );
        drop(lib);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
