//! DTO types that cross the application boundary as JSON.
//! Must stay in sync with Flutter model classes.

// Hardware-only DTOs have no reader without the `hardware` feature.
#![cfg_attr(not(feature = "hardware"), allow(dead_code))]

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct TxPreviewDto {
    /// "bitcoin" | "liquid"
    pub chain: String,
    pub recipient_address: String,
    pub amount_display: String,
    pub fee_sats: i64,
    pub fee_display: String,
    pub total_display: String,
    /// Requested fee rate in sat/vB (0 for Liquid flat-fee sends).
    #[serde(default)]
    pub fee_rate: f64,
    /// Estimated virtual size of the signed transaction in vbytes.
    #[serde(default)]
    pub vsize_est: i64,
    /// Concrete coins the transaction will spend.
    #[serde(default)]
    pub inputs: Vec<TxIoDto>,
    /// All outputs including change (flagged via `is_change`).
    #[serde(default)]
    pub outputs: Vec<TxIoDto>,
    /// With `payjoin_uri`: the fee contribution `payjoin_start` would offer
    /// the receiver for this build (sats it may take from the change if it
    /// joins). Null without one, on Liquid, or when the URI does not fit.
    #[serde(default)]
    pub payjoin_fee_allowance_sats: Option<i64>,
}

/// One input or output of a previewed transaction, for the review diagram.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TxIoDto {
    /// "txid:vout" for inputs; None for outputs.
    pub outpoint: Option<String>,
    pub address: String,
    pub amount_sats: i64,
    /// Output pays back to this wallet (change).
    pub is_change: bool,
    /// Liquid asset ID hex (None for Bitcoin).
    #[serde(default)]
    pub asset_id: Option<String>,
    /// Ticker for display ("LBTC", token ticker); None for Bitcoin.
    #[serde(default)]
    pub ticker: Option<String>,
    /// Pre-formatted amount honoring the asset's precision.
    #[serde(default)]
    pub amount_display: Option<String>,
    /// Who named a Liquid asset (`wallet` | `book` | `none`, see
    /// `AssetBalanceDto::metadata_source`); null for Bitcoin.
    #[serde(default)]
    pub metadata_source: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct IssueResultDto {
    pub asset_id: String,
    pub token_id: Option<String>,
    pub txid: String,
    pub registry_registered: bool,
    /// URL where the domain proof file must be placed (Liquid testnet's
    /// public registry); empty on a regtest, which has no domain proof.
    pub proof_url: String,
    /// Content of the proof file (single line, plain text); empty on a
    /// regtest.
    pub proof_content: String,
    /// The active order book's registry stored the asset (`POST
    /// …/api/assets`), so other wallets see its ticker and precision.
    #[serde(default)]
    pub book_registered: bool,
    /// Why it did not, for people (no registry on that book, ticker taken,
    /// book out of reach…); null when it did, or when nothing was asked.
    #[serde(default)]
    pub book_error: Option<String>,
    /// The issuer domain written into the contract: the one given, or on a
    /// regtest without one the reserved `regtest.templar.test`; empty for a
    /// reissuance.
    #[serde(default)]
    pub domain: String,
}

#[derive(Deserialize, Debug)]
pub struct PreviewTxParams {
    pub wallet_id: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub amount_sats: i64,
    /// "BTC" → bitcoin chain; anything else = Liquid asset_id
    pub asset_id: String,
    /// sat/vB, used for BTC only
    pub fee_rate: f32,
    /// Multi-output form. When present, overrides `address`/`amount_sats`.
    #[serde(default)]
    pub outputs: Option<Vec<TxOutputSpec>>,
    /// Manual coin control: outpoints ("txid:vout") to spend. None = auto.
    #[serde(default)]
    pub utxos: Option<Vec<String>>,
    /// A payjoin URI this payment would be made to (Bitcoin): the preview
    /// then carries `payjoin_fee_allowance_sats`. Never makes it fail.
    #[serde(default)]
    pub payjoin_uri: Option<String>,
}

/// One recipient of a transaction (multi-output sends).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TxOutputSpec {
    pub address: String,
    pub amount_sats: i64,
    /// Per-output Liquid asset ID. None inherits the transaction-level
    /// `asset_id` (and is ignored on the Bitcoin chain).
    #[serde(default)]
    pub asset_id: Option<String>,
    /// Send the maximum available amount to this output. Bitcoin: drains the
    /// selected coins (or the whole wallet) minus fee. Liquid tokens: the full
    /// asset balance. LBTC: balance minus fee. At most one output may set it.
    #[serde(default)]
    pub send_max: bool,
}

#[derive(Deserialize, Debug)]
pub struct SendTxParams {
    pub wallet_id: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub amount_sats: i64,
    pub asset_id: String,
    pub fee_rate: f32,
    #[serde(default)]
    pub outputs: Option<Vec<TxOutputSpec>>,
    #[serde(default)]
    pub utxos: Option<Vec<String>>,
}

#[derive(Deserialize, Debug)]
pub struct IssueAssetParams {
    pub wallet_id: String,
    pub name: String,
    pub ticker: String,
    pub precision: u8,
    /// Required on Liquid testnet (its public registry checks a domain
    /// proof); optional on a regtest.
    #[serde(default)]
    pub domain: String,
    pub amount_sats: i64,
    pub reissuance_tokens: i64,
}

#[derive(Deserialize, Debug)]
pub struct ReissueAssetParams {
    pub wallet_id: String,
    pub asset_id: String,
    pub amount_sats: i64,
}

#[derive(Deserialize, Debug)]
pub struct BurnAssetParams {
    pub wallet_id: String,
    pub asset_id: String,
    pub amount_sats: i64,
}

#[derive(Deserialize, Debug)]
pub struct ReregisterAssetParams {
    pub wallet_id: String,
    pub asset_id: String,
    pub name: String,
    pub ticker: String,
    pub precision: u8,
    /// As given at issuance; on a regtest empty means the reserved domain.
    #[serde(default)]
    pub domain: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct WalletSummaryDto {
    pub id: String,
    pub name: String,
    /// "singlesig" | "multisig" | "watch_only" | "policy"
    pub wallet_type: String,
    /// "testnet4" | "regtest"
    pub network: String,
    pub balance_sats: i64,
    pub tx_count: usize,
    /// Unix seconds
    pub last_sync_at: i64,
    pub is_watch_only: bool,
    pub type_label: String,
    /// Whether this wallet has a paired Liquid wallet enabled.
    pub liquid_enabled: bool,
    /// Whether this wallet has a Bitcoin side at all.
    ///
    /// False for a Liquid-only hardware entry. The UI needs it to hide the
    /// Bitcoin surfaces rather than offer a receive address that can only come
    /// back as "Bitcoin wallet not open".
    #[serde(default = "yes")]
    pub bitcoin_enabled: bool,
    /// Device model for hardware wallets ("Blockstream Jade", "Nano S",
    /// "air-gap"), so the picker can badge *which* kind of device this is.
    #[serde(default)]
    pub device_model: Option<String>,
    /// Public identity for the wallet picker — read straight from the registry
    /// (no wallet is opened): master fingerprint and the account xpub.
    #[serde(default)]
    pub master_fingerprint: Option<String>,
    #[serde(default)]
    pub xpub: Option<String>,
    /// Multisig threshold, for the picker's "2-of-3" label.
    #[serde(default)]
    pub required_sigs: Option<usize>,
    #[serde(default)]
    pub total_signers: Option<usize>,
}

/// Serde default for `bitcoin_enabled`: a wallet has Bitcoin unless it says
/// otherwise, which is the safe direction for older payloads.
fn yes() -> bool {
    true
}

/// Hand-written rather than derived so `..Default::default()` fills
/// `bitcoin_enabled` with `true`. Derived, every construction site that forgot
/// the field would silently produce a wallet with its Bitcoin side hidden.
impl Default for WalletSummaryDto {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            wallet_type: String::new(),
            network: String::new(),
            balance_sats: 0,
            tx_count: 0,
            last_sync_at: 0,
            is_watch_only: false,
            type_label: String::new(),
            liquid_enabled: false,
            bitcoin_enabled: true,
            device_model: None,
            master_fingerprint: None,
            xpub: None,
            required_sigs: None,
            total_signers: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AssetBalanceDto {
    pub asset_id: String,
    pub ticker: String,
    pub name: String,
    pub amount: i64,
    pub display_amount: String,
    pub fiat_estimate: Option<String>,
    pub status: String,
    pub utxo_count: usize,
    pub is_native: bool,
    /// Decimal places `display_amount` uses (`amount` is in base units).
    #[serde(default = "eight")]
    pub precision: u8,
    /// Who named the asset: `wallet` (the policy asset, an asset this
    /// wallet issued, the built-in table), `book` (the active order book's
    /// registry: show the short asset id beside it), `none` (nobody: the
    /// ticker is the short asset id, 8 decimals).
    #[serde(default = "from_wallet")]
    pub metadata_source: String,
    /// The order book's own provenance of a `book` name (`admin` |
    /// `contract` | `other`); null otherwise.
    #[serde(default)]
    pub book_source: Option<String>,
}

fn eight() -> u8 {
    8
}

fn from_wallet() -> String {
    "wallet".to_string()
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RecentActivityDto {
    pub txid: String,
    /// "incoming" | "outgoing" | "self"
    pub direction: String,
    /// "bitcoin" | "liquid" — Home splits recent activity per chain, and the
    /// ticker alone cannot carry that (a third-party Liquid token's ticker
    /// says nothing about which chain it lives on).
    pub chain: String,
    pub amount: String,
    pub ticker: String,
    pub timestamp: i64,
    pub confirmations: u32,
    pub note: Option<String>,
    pub counterparty: Option<String>,
    /// The Liquid asset of the row; null for Bitcoin.
    #[serde(default)]
    pub asset_id: Option<String>,
    /// Who named the asset (see `AssetBalanceDto::metadata_source`).
    #[serde(default = "from_wallet")]
    pub metadata_source: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DashboardDto {
    pub wallet_id: String,
    pub wallet_name: String,
    pub total_balance_display: String,
    pub sync_state: String,
    pub assets: Vec<AssetBalanceDto>,
    pub recent_activity: Vec<RecentActivityDto>,
    /// `liquid-testnet` | `liquid-regtest` — the network the Liquid side of
    /// this wallet is open on.
    #[serde(default)]
    pub liquid_network: String,
    /// `bitcoin-testnet4` | `bitcoin-regtest` — the network the Bitcoin side
    /// of this wallet is open on (regtest beside a lab's Liquid regtest).
    #[serde(default)]
    pub bitcoin_network: String,
}

/// The active Liquid network and how the chain is reached.
#[derive(Serialize, Deserialize, Debug)]
pub struct LiquidNetworkDto {
    /// `liquid-testnet` | `liquid-regtest`.
    pub network: String,
    /// `testnet` | `regtest`.
    pub short_name: String,
    /// LBTC asset id (hex) on this network.
    pub policy_asset: String,
    /// `electrum` | `elements_rpc`.
    pub backend: String,
    /// Backend endpoint without credentials, e.g.
    /// `electrum ssl://host:port` or `elements-rpc http://127.0.0.1:18884`.
    pub backend_description: String,
    /// True when `TEMPLAR_LIQUID_NETWORK` fixes the network for this run.
    pub env_locked: bool,
    /// Stock regtest policy asset, for the settings form's default.
    pub regtest_default_policy_asset: String,
    /// Where the backend came from: `env` | `profile` | `default`.
    #[serde(default)]
    pub backend_source: String,
    /// Base URL of the joined test server, null when none.
    #[serde(default)]
    pub test_server: Option<String>,
    /// The peg provider of this network (`native`), null when there is none.
    #[serde(default)]
    pub peg_provider: Option<String>,
    /// Why there is no peg provider (a `PEG_UNAVAILABLE: …` message), null
    /// when there is one.
    #[serde(default)]
    pub peg_unavailable_reason: Option<String>,
}

/// `get_test_server` / `set_test_server` / `clear_test_server`: the joined
/// test server and every server the engine talks to right now.
#[derive(Serialize, Debug)]
pub struct TestServerDto {
    /// True when a test server is joined (`profile` is then non-null).
    pub configured: bool,
    /// The stored, validated `/api/config` of the joined server.
    pub profile: Option<templar_core::TestServerProfile>,
    /// A live look at the server: `set_test_server` always, and
    /// `get_test_server` with `check: true`; null otherwise.
    pub check: Option<TestServerCheckDto>,
    /// What `set_test_server` / `clear_test_server` changed; null on `get`.
    pub applied: Option<TestServerAppliedDto>,
    /// The servers in use after the call.
    pub active: ActiveEndpointsDto,
    /// The joined lab's faucet; null when no lab is joined.
    pub faucet: Option<FaucetInfoDto>,
}

/// `TestServer.faucet`: what the joined lab's faucet pays and whether
/// `test_server_faucet` can ask it now.
#[derive(Serialize, Debug)]
pub struct FaucetInfoDto {
    /// The faucet's `POST` URL (from the lab's config).
    pub url: String,
    /// `profile`: the lab lists what its faucet pays; `default`: an older
    /// lab that does not, so the wallet offers `btc` and `lbtc` only.
    pub assets_source: String,
    /// What the faucet pays.
    pub assets: Vec<templar_core::test_server::FaucetAsset>,
    /// The active network is the lab's regtest, so `test_server_faucet`
    /// may ask it (never on testnet).
    pub available: bool,
}

#[derive(Deserialize, Debug)]
pub struct TestServerFaucetParams {
    pub wallet_id: String,
    /// `btc`, `lbtc`, or the ticker or asset id of a lab asset the faucet
    /// lists (case-insensitive).
    pub asset: String,
}

/// `test_server_faucet`: what the lab's faucet paid to this wallet.
#[derive(Serialize, Debug)]
pub struct FaucetPaymentDto {
    pub txid: String,
    /// The faucet's name of the asset paid (`btc`, `lbtc`, a lab ticker).
    pub asset: String,
    /// `bitcoin-regtest` | `liquid-regtest`.
    pub network: String,
    /// Base units paid.
    pub amount_sat: u64,
    /// The wallet's own fresh receive address the faucet paid.
    pub address: String,
    /// Display metadata of the asset, from the lab's list.
    pub ticker: String,
    pub precision: u8,
    /// The Liquid asset id; null for Bitcoin.
    pub asset_id: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct TestServerCheckDto {
    /// The server answered `/api/config` with a config this wallet accepts.
    pub reachable: bool,
    /// Why not, when `reachable` is false.
    pub error: Option<String>,
    /// The server's current `instance_id`, when it answered.
    pub server_instance_id: Option<String>,
    /// The server's config differs from the stored profile (typically: the
    /// lab's chains were reset). Call `set_test_server` again to apply it.
    pub stale: bool,
}

#[derive(Serialize, Debug)]
pub struct TestServerAppliedDto {
    /// The active Liquid network after the call.
    pub liquid_network: String,
    pub network_switched: bool,
    /// The open wallet was closed; the host reopens it (`open_wallet`).
    pub wallet_closed: bool,
    /// Regtest chain caches were dropped (the lab's chain changed); the next
    /// sync rescans. Keys and the wallet list are never touched.
    pub regtest_cache_reset: bool,
}

/// A URL and where it came from: `env` | `profile` | `setting` | `default`.
#[derive(Serialize, Debug)]
pub struct SourcedUrlDto {
    pub url: String,
    pub source: String,
}

#[derive(Serialize, Debug)]
pub struct OrderbookEndpointsDto {
    /// The order book's origin.
    pub origin: SourcedUrlDto,
    /// `GET` book feed.
    pub book: SourcedUrlDto,
    /// `GET` unified markets feed.
    pub markets: SourcedUrlDto,
    /// Where `swap_publish` posts.
    pub publish: SourcedUrlDto,
    /// The HTLC v1 coordinator.
    pub atomic_swaps: SourcedUrlDto,
    /// The public asset registry (`GET`/`POST …/api/assets`).
    pub assets: SourcedUrlDto,
}

#[derive(Serialize, Debug)]
pub struct LiquidEndpointDto {
    /// `liquid-testnet` | `liquid-regtest`.
    pub network: String,
    pub policy_asset: String,
    /// A regtest's genesis hash when it is not the stock one; else null.
    pub genesis_hash: Option<String>,
    /// Where the network's parameters came from.
    pub params_source: String,
    /// `electrum` | `elements_rpc`.
    pub backend: String,
    /// Without credentials.
    pub backend_description: String,
    pub backend_source: String,
}

#[derive(Serialize, Debug)]
pub struct BitcoinEndpointDto {
    /// `bitcoin-testnet4` | `bitcoin-regtest`.
    pub network: String,
    pub electrum_url: String,
    pub source: String,
}

#[derive(Serialize, Debug)]
pub struct ActiveEndpointsDto {
    /// `liquid-testnet` | `liquid-regtest`.
    pub liquid_network: String,
    /// `TEMPLAR_LIQUID_NETWORK` fixes the network for this run.
    pub env_locked: bool,
    pub orderbook: OrderbookEndpointsDto,
    pub liquid: LiquidEndpointDto,
    pub bitcoin: BitcoinEndpointDto,
    /// The Templar Protocol (lending) site for the active network: the
    /// joined lab's on its own regtest (`source` `profile`); null when there
    /// is none.
    pub protocol: Option<SourcedUrlDto>,
}

#[derive(Deserialize, Debug)]
pub struct SetTestServerParams {
    /// The test server's base URL, e.g. `http://127.0.0.1:8096`.
    pub url: String,
}

#[derive(Deserialize, Debug, Default)]
pub struct GetTestServerParams {
    /// Also fetch the server's `/api/config` now (bounded to 10 s).
    #[serde(default)]
    pub check: bool,
}

#[derive(Deserialize, Debug)]
pub struct SetLiquidNetworkParams {
    /// `testnet` | `regtest` (long forms accepted).
    pub network: String,
    /// Regtest only; empty = the stock `liquidregtest` policy asset.
    #[serde(default)]
    pub policy_asset: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AddressInfoDto {
    pub address: String,
    pub index: u32,
    pub asset: String,
    pub label: Option<String>,
    pub received_sats: i64,
    pub derivation_path: Option<String>,
    /// Liquid only: the address without its blinding key — the form an
    /// explorer shows, since the key never goes on chain. `address` stays
    /// the confidential one to hand out. Absent on Bitcoin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfidential_address: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct TransactionDto {
    pub txid: String,
    /// "incoming" | "outgoing" | "self"
    pub direction: String,
    /// "bitcoin" | "liquid"
    pub chain: String,
    pub amount: String,
    pub ticker: String,
    pub timestamp: i64,
    pub confirmations: u32,
    pub fee: Option<String>,
    /// Raw fee facts for RBF/CPFP review. Incoming transactions may have no
    /// fee until a CPFP preview fetches their foreign prevouts.
    #[serde(default)]
    pub fee_sats: Option<i64>,
    #[serde(default)]
    pub fee_rate: Option<f64>,
    #[serde(default)]
    pub vsize: i64,
    #[serde(default)]
    pub is_replaceable: bool,
    #[serde(default)]
    pub can_rbf: bool,
    #[serde(default)]
    pub can_cpfp: bool,
    #[serde(default)]
    pub can_cancel: bool,
    #[serde(default)]
    pub fee_bump_unavailable_reason: Option<String>,
    pub note: Option<String>,
    pub counterparty: Option<String>,
    pub fiat_estimate: Option<String>,
    /// The Liquid asset of the row; null for Bitcoin.
    #[serde(default)]
    pub asset_id: Option<String>,
    /// Who named the asset (see `AssetBalanceDto::metadata_source`).
    #[serde(default = "from_wallet")]
    pub metadata_source: String,
    /// The transaction is the final one of a completed payjoin session of
    /// this wallet (`payjoin_finish`).
    #[serde(default)]
    pub payjoin: bool,
}

#[derive(Deserialize, Debug)]
pub struct PreviewFeeBumpParams {
    pub wallet_id: String,
    pub txid: String,
    /// `speed_up` | `cancel`.
    pub action: String,
    /// `auto` | `rbf` | `cpfp`. Ignored for cancellation.
    #[serde(default = "default_fee_bump_method")]
    pub method: String,
    pub fee_rate: f32,
}

fn default_fee_bump_method() -> String {
    "auto".to_string()
}

#[derive(Serialize, Deserialize, Debug)]
pub struct FeeBumpPreviewDto {
    /// `rbf` | `cpfp` | `cancel`.
    pub method: String,
    pub original_txid: String,
    pub psbt_base64: String,
    pub old_fee_sats: i64,
    pub old_fee_rate: f64,
    pub old_vsize: i64,
    /// Fee of the replacement or child transaction.
    pub new_fee_sats: i64,
    pub new_fee_rate: f64,
    pub new_vsize: i64,
    /// Additional cost over the original fee. For CPFP this is the whole
    /// child fee; for RBF/cancel it is replacement fee minus original fee.
    pub extra_fee_sats: i64,
    /// Replacement rate, or parent+child package rate for CPFP.
    pub effective_fee_rate: f64,
    /// Replacement fee, or parent+child total for CPFP.
    pub total_fee_sats: i64,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct UtxoDto {
    pub outpoint: String,
    pub amount: i64,
    pub display_amount: String,
    pub confirmations: u32,
    /// "available" | "frozen" | "dusty" | "unconfirmed"
    pub state: String,
    pub label: Option<String>,
    pub address: Option<String>,
    /// Ticker symbol, e.g. "BTC", "LBTC", or custom asset ticker
    pub ticker: Option<String>,
    /// Liquid asset ID hex (None for Bitcoin UTXOs)
    pub asset_id: Option<String>,
    /// Who named the asset (see `AssetBalanceDto::metadata_source`).
    #[serde(default = "from_wallet")]
    pub metadata_source: String,
    /// Bitcoin: an open payjoin session holds the coin (its Original spends
    /// it), so no other transaction may pick it until the session completes,
    /// falls back or is forgotten. Not a frozen coin. Always false on Liquid.
    #[serde(default)]
    pub reserved: bool,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct WalletInfoDto {
    pub id: String,
    pub name: String,
    pub network: String,
    pub master_fingerprint: String,
    pub derivation_path: String,
    pub script_type: String,
    pub xpub: String,
    pub receive_descriptor: String,
    pub change_descriptor: String,
    pub multipath_descriptor: Option<String>,
    pub liquid_descriptor: Option<String>,
    pub master_blinding_key: Option<String>,
    pub has_seed: bool,
    pub has_passphrase: bool,
    pub last_backup_at: Option<i64>,
    /// Cosigner xpubs in `[fingerprint/path]xpub` format (multisig only)
    pub cosigner_keys: Vec<String>,
    /// Signatures this wallet needs (the M of M-of-N). None for singlesig.
    /// Spelled out rather than parsed back out of `script_type`, which is a
    /// display string.
    #[serde(default)]
    pub required_sigs: Option<u32>,
    /// Fingerprints of the cosigner keys this app can sign with, so a roster
    /// can mark which of them lives on this device.
    #[serde(default)]
    pub local_fingerprints: Vec<String>,
    /// `liquid-testnet` | `liquid-regtest`.
    #[serde(default)]
    pub liquid_network: String,
}

/// Per-chain result of `sync_wallet`. Each field is `"ok"`, `"skipped"`
/// (wallet has no side on that chain), or `"error: <reason>"`. The call as a
/// whole only fails when the wallet itself could not be opened.
#[derive(Serialize, Deserialize, Debug)]
pub struct SyncOutcomeDto {
    pub btc: String,
    pub liquid: String,
}

/// Result of pairing a hardware wallet: the one wallet that was created, plus
/// everything the recap screen shows to prove the pairing actually worked.
///
/// One wallet, not two: a device that holds both chains is a single wallet with
/// a Bitcoin and a Liquid side, exactly like a software wallet. The earlier
/// shape created a second `"<name> (Liquid)"` entry whose Bitcoin descriptor
/// slot held a CT descriptor — a wallet whose every Bitcoin screen could only
/// error.
#[derive(Serialize, Deserialize, Debug)]
pub struct HwImportResultDto {
    pub wallet: WalletSummaryDto,
    /// Master fingerprint of the device both sides were read from.
    pub fingerprint: String,
    /// Model as the device reports it.
    pub device_model: String,
    /// The Bitcoin receive descriptor stored for this wallet.
    pub bitcoin_descriptor: String,
    /// The Liquid CT descriptor, when a Liquid side was created.
    pub liquid_descriptor: Option<String>,
    /// Why Liquid is missing, when it was asked for and could not be paired.
    /// Set together with `liquid_descriptor: None` — the Bitcoin wallet still
    /// exists, and the recap says which half is missing and why.
    pub liquid_error: Option<String>,
    /// Whether Liquid was requested at all, so the recap can tell "you asked
    /// for Bitcoin only" apart from "Liquid failed".
    pub liquid_requested: bool,
}

// Params structs for incoming calls

#[derive(Deserialize, Debug)]
pub struct OpenWalletParams {
    pub wallet_id: String,
}

#[derive(Deserialize, Debug)]
pub struct WalletIdParams {
    pub wallet_id: String,
}

#[derive(Deserialize, Debug)]
pub struct CreateMultisigParams {
    pub name: String,
    pub required_sigs: usize,
    pub total_signers: usize,
    /// Cosigner keys in `[fingerprint/path]xpub` format (no wildcard suffix).
    pub cosigner_xpubs: Vec<String>,
    /// Legacy single local signing key — superseded by `local_mnemonics`.
    #[serde(default)]
    pub local_mnemonic: Option<String>,
    /// Mnemonics of every key this device signs with; each must correspond
    /// to one of the xpubs. Empty/None = watch-only coordinator.
    #[serde(default)]
    pub local_mnemonics: Option<Vec<String>>,
    /// BIP87 cosigner keys (`[fp/87h/1h/0h]tpub…`) for the Liquid side, in the
    /// same order as `cosigner_xpubs`. Empty = Bitcoin-only wallet. Liquid
    /// derives from a different account than Bitcoin, so these are collected
    /// alongside — one cannot be computed from the other.
    #[serde(default)]
    pub liquid_xpubs: Vec<String>,
    /// How many of the cosigner keys can actually produce an Elements
    /// signature (keys held in this app, plus Jades). Below the threshold the
    /// Liquid side is refused, because its funds would be unspendable. `None`
    /// skips the check — the caller is asserting it already did it.
    #[serde(default)]
    pub liquid_capable_keys: Option<usize>,
}

#[derive(Deserialize, Debug)]
pub struct DeriveCosignerXpubParams {
    /// Space-separated BIP39 mnemonic phrase.
    pub mnemonic: String,
}

#[derive(Deserialize, Debug)]
pub struct GenerateAddressParams {
    pub wallet_id: String,
    pub asset: String,
    /// True = advance the derivation index ("New address" button). False (the
    /// default) = the current, last-unused address.
    #[serde(default)]
    pub fresh: bool,
}

#[derive(Deserialize, Debug)]
pub struct ListActivityParams {
    pub wallet_id: String,
}

#[derive(Deserialize, Debug)]
pub struct ListUtxosParams {
    pub wallet_id: String,
    pub chain: String,
}

/// Freezes (`frozen: true`) or unfreezes coins of one wallet on one chain.
#[derive(Deserialize, Debug)]
pub struct SetUtxosFrozenParams {
    pub wallet_id: String,
    /// "BTC" | "Liquid"
    pub chain: String,
    /// Each formatted "txid:vout".
    pub outpoints: Vec<String>,
    pub frozen: bool,
}

// ── PSBT DTOs ─────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Debug)]
pub struct PsbtInputDto {
    pub outpoint: String,
    /// `None` when the PSBT gives no usable previous-output data — shown as
    /// "unknown", never as 0.
    pub amount_sats: Option<i64>,
    pub display_amount: String,
    /// `"ok"` | `"missing"` | `"conflicting"` (see `templar_core::UtxoStatus`).
    pub utxo_status: String,
    /// `None` when no wallet was open to judge.
    pub is_mine: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PsbtOutputDto {
    pub address: String,
    pub amount_sats: i64,
    pub display_amount: String,
    pub is_mine: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PsbtSignerDto {
    pub fingerprint: String,
    pub has_signed: bool,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PsbtInspectionDto {
    pub inputs: Vec<PsbtInputDto>,
    pub outputs: Vec<PsbtOutputDto>,
    /// `None` when any input amount is unknown.
    pub fee_sats: Option<i64>,
    pub fee_display: String,
    pub sigs_present: usize,
    pub sigs_required: Option<usize>,
    pub signers: Vec<PsbtSignerDto>,
    pub policy_hint: String,
    pub raw_psbt: String,
    /// Every input already finalized by some signer.
    pub finalized: bool,
    /// Worst input `utxo_status`; anything but `"ok"` is refused at signing.
    pub utxo_check: String,
    /// Whether the `is_mine` flags mean anything (a wallet was open).
    pub ownership_known: bool,
}

#[derive(Deserialize, Debug)]
pub struct InspectPsbtParams {
    pub psbt_base64: String,
}

/// `combine_psbts`: signed copies of one transaction, the one being handed
/// out first. Wallet-independent, unlike its PSET twin.
#[derive(Deserialize, Debug)]
pub struct CombinePsbtsParams {
    pub psbts: Vec<String>,
}

#[derive(Deserialize, Debug)]
pub struct SignPsbtParams {
    pub wallet_id: String,
    pub psbt_base64: String,
}

#[derive(Deserialize, Debug)]
pub struct BuildUnsignedPsbtParams {
    pub wallet_id: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub amount_sats: i64,
    /// Bitcoin-only path — defaults to empty (= BTC) for older callers, and is
    /// rejected by `ensure_bitcoin_asset` when a Liquid asset is passed.
    #[serde(default)]
    pub asset_id: String,
    pub fee_rate: f32,
    #[serde(default)]
    pub outputs: Option<Vec<TxOutputSpec>>,
    #[serde(default)]
    pub utxos: Option<Vec<String>>,
}

#[derive(Deserialize, Debug)]
pub struct BroadcastSignedPsbtParams {
    pub wallet_id: String,
    pub psbt_base64: String,
}

/// One output of a PSET, decoded for review before signing.
#[derive(Serialize, Deserialize, Debug)]
pub struct PsetRecipientDto {
    /// Confidential address, when the script could be decoded.
    pub address: Option<String>,
    pub asset_id: Option<String>,
    /// Resolved ticker (`LBTC`, a token symbol) when the asset is known.
    pub ticker: Option<String>,
    pub amount_sats: Option<i64>,
    /// Amount formatted with the asset's precision.
    pub display_amount: Option<String>,
    /// The PSET's amount/asset for this output could not be verified against
    /// its commitments; `amount_sats` and `asset_id` are then `None`.
    pub unverified: bool,
}

/// A decoded PSET: what it pays, what it costs, and who still has to sign.
/// One PSET input from the wallet's side (see `PsetInputInfo`).
#[derive(Serialize, Deserialize, Debug)]
pub struct PsetInputDto {
    pub index: u32,
    pub outpoint: String,
    pub is_ours: bool,
    pub script_type: String,
    pub witness_script: Option<String>,
    pub witness_script_asm: Option<String>,
    pub asset_id: Option<String>,
    pub ticker: Option<String>,
    pub amount_sats: Option<i64>,
    pub display_amount: Option<String>,
    pub key_fingerprints: Vec<String>,
    pub signed_by: Vec<String>,
    /// `k` of a `k-of-n` multisig witness script, when the input is one.
    #[serde(default)]
    pub threshold: Option<u32>,
    /// Neither the wallet nor a blind proof vouches for this coin's amount.
    pub unverified: bool,
}

/// One PSET output, classified (`own` | `escrow` | `external` | `fee`).
#[derive(Serialize, Deserialize, Debug)]
pub struct PsetOutputDto {
    pub index: u32,
    pub kind: String,
    pub script_type: String,
    pub address: Option<String>,
    pub asset_id: Option<String>,
    pub ticker: Option<String>,
    pub amount_sats: Option<i64>,
    pub display_amount: Option<String>,
    /// See [`PsetRecipientDto::unverified`].
    pub unverified: bool,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PsetInspectionDto {
    /// `liquid-testnet` | `liquid-regtest` — the wallet's network. A PSET
    /// carrying another network's assets is refused before this is built.
    #[serde(default)]
    pub network: String,
    pub fee_sats: i64,
    pub fee_display: String,
    pub recipients: Vec<PsetRecipientDto>,
    /// Every input, with whether it asks for this wallet's signature.
    #[serde(default)]
    pub inputs: Vec<PsetInputDto>,
    /// Every output, classified from the wallet's side.
    #[serde(default)]
    pub outputs: Vec<PsetOutputDto>,
    /// Signatures on the least-signed input — the count that must reach
    /// `sigs_needed`.
    pub sigs_have: u32,
    pub sigs_needed: u32,
    pub signers_present: Vec<String>,
    /// Every key that has not signed. On an M-of-N wallet the N-M keys that
    /// never sign stay listed here, so this is "who could still sign".
    pub signers_missing: Vec<String>,
    pub can_finalize: bool,
    pub raw_pset: String,
    /// Some non-fee output claims an amount or asset its commitment does not
    /// prove. Signing is refused while this is true.
    pub has_unverified_outputs: bool,
    /// What this wallet gains (positive) or pays (negative) per asset id,
    /// from LWK's own unblinding — the one figure a PSET cannot misstate.
    pub net_change: std::collections::BTreeMap<String, i64>,
    /// [`Self::net_change`] with the ticker and the formatted amount, one
    /// line per asset, zeros left out — what the review screen leads with.
    #[serde(default)]
    pub net_change_lines: Vec<NetChangeDto>,
}

/// One asset's net effect on this wallet, ready to display.
#[derive(Serialize, Deserialize, Debug)]
pub struct NetChangeDto {
    pub asset_id: String,
    pub ticker: String,
    /// Signed base units: positive comes in, negative goes out.
    pub amount_sats: i64,
    /// `+9,950 tUSDt` / `-0.01000000 LBTC`: signed, with the asset's precision.
    pub display_amount: String,
}

#[derive(Deserialize, Debug)]
pub struct PsetParams {
    pub wallet_id: String,
    pub pset_base64: String,
}

/// `protocol_check_pset`: build the proof-of-key check (docs/CONNECTOR.md
/// §9.1) for this wallet's loan key and a site's challenge text.
#[derive(Deserialize, Debug)]
pub struct ProtocolCheckParams {
    pub wallet_id: String,
    /// The exact challenge line the site sent (`Templar Protocol · access · …`).
    pub challenge: String,
}

/// `protocol_is_check_pset`: is this PSET exactly the check of `challenge`
/// for this wallet's loan key?
#[derive(Deserialize, Debug)]
pub struct ProtocolIsCheckParams {
    pub wallet_id: String,
    pub challenge: String,
    pub pset_base64: String,
}

/// The unsigned check PSET, and the key it is for.
#[derive(Serialize, Deserialize, Debug)]
pub struct ProtocolCheckDto {
    pub pset_base64: String,
    /// The loan account in keyorigin form, the same value `escrow_xpub` carries.
    pub loan_key: String,
    /// Master fingerprint of that key, lower-case hex.
    pub fingerprint: String,
}

/// The verdict the proof review screen shows and acts on (§9.5).
#[derive(Serialize, Deserialize, Debug)]
pub struct ProtocolCheckVerdictDto {
    pub is_check: bool,
    /// Why not, in words, when `is_check` is false.
    pub reason: Option<String>,
    /// Fingerprint of the loan key the check was judged against.
    pub loan_key_fingerprint: String,
}

#[derive(Deserialize, Debug)]
pub struct CombinePsetsParams {
    pub wallet_id: String,
    /// Signed copies of the same transaction, including the original.
    pub psets: Vec<String>,
}

#[derive(Deserialize, Debug)]
pub struct GenerateMnemonicParams {
    pub word_count: usize,
}

#[derive(Deserialize, Debug)]
pub struct CreateWalletParams {
    pub name: String,
    /// Space-separated BIP39 mnemonic phrase.
    pub mnemonic: String,
    /// Whether to enable a paired Liquid wallet. Defaults to false (Bitcoin only).
    #[serde(default)]
    pub liquid: bool,
}

#[derive(Deserialize, Debug)]
pub struct ConsolidateUtxosParams {
    pub wallet_id: String,
    /// Outpoints to consolidate, each formatted "txid:vout".
    pub outpoints: Vec<String>,
    /// "BTC" | "liquid" — only "BTC" is currently supported.
    pub chain: String,
    pub fee_rate: f32,
}

#[derive(Deserialize, Debug)]
pub struct HwFingerprintParams {
    pub fingerprint: String,
}

/// Create a Liquid-only wallet from a connected Blockstream Jade.
#[derive(Deserialize, Debug)]
pub struct ImportJadeLiquidParams {
    pub name: String,
}

/// Sign an arbitrary PSBT with a connected USB device — the multisig
/// co-signing path, independent of which wallet is open.
#[derive(Deserialize, Debug)]
pub struct SignPsbtHwParams {
    pub fingerprint: String,
    pub psbt_base64: String,
}

#[derive(Deserialize, Debug)]
pub struct DeriveLiquidDescriptorParams {
    /// Bare xpub/tpub or a wpkh(...) Bitcoin descriptor.
    pub btc_desc: String,
}

#[derive(Deserialize, Debug)]
pub struct SetHwiPathParams {
    pub path: String,
}

#[derive(Deserialize, Debug)]
pub struct ImportHwWalletParams {
    pub name: String,
    pub fingerprint: String,
    /// If true, also create a paired Liquid watch-only wallet.
    #[serde(default)]
    pub liquid: bool,
}

#[derive(Deserialize, Debug)]
pub struct CreateWatchOnlyParams {
    pub name: String,
    pub recv_desc: String,
    #[serde(default)]
    pub change_desc: String,
    /// Optional Liquid CT descriptor — pairs a Liquid watch-only wallet.
    #[serde(default)]
    pub liquid_ct_desc: String,
    /// True when created from the air-gap flow (signs via QR); false for a
    /// pure watch-only wallet (no spending at all).
    #[serde(default)]
    pub airgap: bool,
}

#[derive(Deserialize, Debug)]
pub struct RenameWalletParams {
    pub wallet_id: String,
    pub new_name: String,
}

#[derive(Deserialize, Debug)]
pub struct DeleteWalletParams {
    pub wallet_id: String,
}

#[derive(Deserialize, Debug)]
pub struct VerifyHwAddressParams {
    pub wallet_id: String,
}

#[derive(Deserialize, Debug)]
pub struct VerifyBackupParams {
    pub wallet_id: String,
    /// The phrase the user typed off their paper backup. Never logged, never
    /// stored — derived from, compared, dropped.
    pub mnemonic: String,
}

#[derive(Debug, Deserialize)]
pub struct VaultPassphraseParams {
    pub passphrase: String,
}

/// `unlock_vault_with_key`: the vault key a previous `export_vault_key` handed
/// out, as it comes back from the platform keystore — 64 hex characters.
/// No `Debug`: this *is* the key, and must never reach a log line.
#[derive(Deserialize)]
pub struct VaultKeyParams {
    pub key_hex: String,
}

#[derive(Deserialize, Debug)]
pub struct UrPsbtEncodeParams {
    pub psbt_base64: String,
    /// Bytes per QR fragment; smaller = denser animation, easier scanning.
    #[serde(default = "default_fragment_len")]
    pub max_fragment_len: usize,
}

fn default_fragment_len() -> usize {
    100
}

/// `ur_pset_encode`: a Liquid PSET as animated `ur:bytes` frames — Templar's
/// own QR transport for one, since the UR registry has no PSET type.
#[derive(Deserialize, Debug)]
pub struct UrPsetEncodeParams {
    pub pset_base64: String,
    #[serde(default = "default_fragment_len")]
    pub max_fragment_len: usize,
}

#[derive(Deserialize, Debug)]
pub struct ValidateCosignerKeyParams {
    /// Whatever is in the field: a bare keyorigin key, a scanned descriptor,
    /// a Coldcard/Jade export with `h` for hardened steps.
    pub key: String,
    /// Check it as the Liquid (BIP87) key rather than the Bitcoin (BIP48) one.
    #[serde(default)]
    pub liquid: bool,
}

#[derive(Deserialize, Debug)]
pub struct UrDecodePartsParams {
    /// Every QR payload scanned so far, in any order (fountain-coded).
    pub parts: Vec<String>,
}

// ── Payjoin send (BIP 78 / BIP 77) ───────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct ParseBitcoinUriParams {
    pub uri: String,
}

/// A payment request read by `parse_bitcoin_uri`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PaymentUriDto {
    pub address: String,
    pub amount_sats: Option<i64>,
    pub label: Option<String>,
    pub message: Option<String>,
    /// The URI's payjoin endpoint; null for a plain payment.
    pub payjoin: Option<PayjoinUriDto>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PayjoinUriDto {
    /// 1 (BIP 78) | 2 (BIP 77).
    pub version: u8,
    /// Scheme and host of the receiver (v1) or its directory (v2).
    pub endpoint: String,
    /// Unix seconds after which a v2 receiver stops listening; null for v1.
    pub expires_at: Option<i64>,
    /// Whether the receiver may replace or lower its own output.
    pub output_substitution: bool,
}

#[derive(Deserialize, Debug)]
pub struct PayjoinStartParams {
    pub wallet_id: String,
    pub uri: String,
    /// sat/vB for the Original; also the lowest rate the payjoin may have.
    pub fee_rate: f32,
    /// Required when the URI has no amount; must match it when it has one.
    #[serde(default)]
    pub amount_sats: Option<i64>,
    /// Coin control for the Original, as in `send_transaction`.
    #[serde(default)]
    pub utxos: Option<Vec<String>>,
    /// An Original signed elsewhere (hardware, air gap, cosigners).
    #[serde(default)]
    pub signed_psbt: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct PayjoinIdParams {
    pub wallet_id: String,
    pub id: String,
}

/// Why the host falls back to the Original (`payjoin_fallback`).
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FallbackCause {
    /// The user chose to send without payjoin.
    User,
    /// The host's wait for the receiver ran out.
    Timeout,
}

#[derive(Deserialize, Debug)]
pub struct PayjoinFallbackParams {
    pub wallet_id: String,
    pub id: String,
    /// Recorded as the session's `reason_code` when it has none yet.
    #[serde(default)]
    pub cause: Option<FallbackCause>,
}

/// `payjoin_cancel_preview`.
#[derive(Deserialize, Debug)]
pub struct PayjoinCancelPreviewParams {
    pub wallet_id: String,
    pub id: String,
    /// sat/vB; none = the least that replaces the Original.
    #[serde(default)]
    pub fee_rate: Option<f32>,
}

/// `payjoin_cancel`.
#[derive(Deserialize, Debug)]
pub struct PayjoinCancelParams {
    pub wallet_id: String,
    pub id: String,
    /// The previewed cancellation signed elsewhere; none = sign with the
    /// wallet's keys (or send the one already signed).
    #[serde(default)]
    pub signed_psbt: Option<String>,
}

/// `payjoin_cancel_preview`: the transaction that voids an exposed
/// Original, kept for `payjoin_cancel`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PayjoinCancelPreviewDto {
    /// What it pays the network.
    pub fee_sats: i64,
    /// `fee_sats` over `vsize`, sat/vB.
    pub fee_rate: f64,
    /// The least `fee_rate` it may pay, sat/vB.
    pub min_fee_rate: f64,
    /// Its signed size, vB.
    pub vsize: i64,
    /// What comes back to this wallet: the Original's inputs minus the fee.
    pub amount_sats: i64,
    /// The internal address it pays.
    pub address: String,
    /// The Original's inputs it spends (`txid:vout`).
    pub inputs: Vec<String>,
    /// Unsigned, for a signer outside the engine.
    pub psbt: String,
    /// A signed copy is kept: `payjoin_cancel` sends it again as is.
    pub signed: bool,
}

#[derive(Deserialize, Debug)]
pub struct PayjoinFinishParams {
    pub wallet_id: String,
    pub id: String,
    /// The proposal signed elsewhere; none = sign with the wallet's keys.
    #[serde(default)]
    pub signed_psbt: Option<String>,
}

/// One input or output of a payjoin proposal: the `preview_transaction`
/// shape plus whether it is this wallet's.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PayjoinIoDto {
    #[serde(flatten)]
    pub io: TxIoDto,
    /// Input: one of this wallet's coins. Output: pays this wallet.
    pub is_mine: bool,
}

/// The Original as this wallet signed it, in the proposal's shape (the
/// "as you signed it" side of the review).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PayjoinOriginalDto {
    pub inputs: Vec<PayjoinIoDto>,
    pub outputs: Vec<PayjoinIoDto>,
    pub fee_sats: i64,
}

/// The receiver's proposal as the user reviews it before signing.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PayjoinProposalDto {
    pub inputs: Vec<PayjoinIoDto>,
    pub outputs: Vec<PayjoinIoDto>,
    /// Inputs the receiver added.
    pub receiver_inputs: i64,
    /// Fee of the payjoin transaction.
    pub fee_sats: i64,
    /// `fee_sats` minus the Original's fee.
    pub fee_delta_sats: i64,
    /// What leaves this wallet: its inputs minus the outputs that pay it
    /// (the payment and the share of the fee it pays).
    pub amount_sats: i64,
}

/// A payjoin send session (`payjoin_start`, `payjoin_step`, …).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PayjoinSessionDto {
    pub id: String,
    /// 1 (BIP 78) | 2 (BIP 77).
    pub version: u8,
    /// "created" | "waiting" | "proposal_ready" | "completed" | "fallback"
    /// | "failed" | "expired" | "cancelled".
    pub state: String,
    pub address: String,
    pub amount_sats: i64,
    pub fee_rate: f64,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds; null for v1.
    pub expires_at: Option<i64>,
    /// Scheme and host of the receiver (v1) or its directory (v2).
    pub endpoint: String,
    pub original_txid: String,
    pub original_fee_sats: i64,
    /// Base64 proposal, receiver inputs finalized, this wallet's unsigned
    /// with their data restored (state `proposal_ready` and later).
    pub proposal_psbt: Option<String>,
    pub proposal: Option<PayjoinProposalDto>,
    /// The broadcast transaction: the payjoin (`completed`), the Original
    /// (`fallback`) or the cancellation (`cancelled`).
    pub txid: Option<String>,
    /// Why the last round did not get through (the session is unchanged).
    pub last_error: Option<String>,
    /// Why the session failed or expired, or did not end as a payjoin.
    pub reason: Option<String>,
    /// The same as a stable code hosts match (docs/API.md): null while
    /// there is no cause.
    #[serde(default)]
    pub reason_code: Option<String>,
    /// The Original has left this device (a round was sent): the receiver
    /// may broadcast it at any time, so the session can no longer be
    /// forgotten until it is `completed`, `fallback` or `cancelled`.
    #[serde(default)]
    pub original_exposed: bool,
    /// Most the receiver may take from this wallet's change toward the fee
    /// of the input it adds (BIP 78 `maxadditionalfeecontribution`); 0 when
    /// the Original has no change. What `preview_transaction` showed as
    /// `payjoin_fee_allowance_sats` for the same build.
    #[serde(default)]
    pub fee_allowance_sats: i64,
    /// The Original's inputs, outputs and fee, from `payjoin_start` on.
    #[serde(default)]
    pub original: PayjoinOriginalDto,
    /// The user asked to call the payment off: a cancellation built by
    /// `payjoin_cancel_preview` is kept (signed or not) and the session is
    /// not settled. False once it settles, whichever way. The engine still
    /// allows `payjoin_fallback` and `payjoin_finish`; a host does not
    /// call them by itself for such a session.
    #[serde(default)]
    pub cancel_pending: bool,
}

/// `payjoin_relays`: the OHTTP relays a v2 payjoin may use and the
/// directory a receive session's mailbox lives at, as Settings shows them.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct PayjoinRelaysDto {
    /// Origins (`scheme://host[:port]`), in the configured order.
    pub relays: Vec<String>,
    /// Where the list came from: `env` | `default`.
    pub source: String,
    /// Origin of the BIP 77 directory of `payjoin_receive_start`.
    #[serde(default)]
    pub directory: String,
    /// Where the directory came from: `env` | `default`.
    #[serde(default)]
    pub directory_source: String,
}

// ── Payjoin receive (BIP 77) ─────────────────────────────────────────────────

#[derive(Deserialize, Debug)]
pub struct PayjoinReceiveStartParams {
    pub wallet_id: String,
    /// Put in the link as its amount; the sender may pay another.
    #[serde(default)]
    pub amount_sats: Option<i64>,
    /// Put in the link as its BIP 21 label.
    #[serde(default)]
    pub label: Option<String>,
}

/// The coin this wallet adds to a payjoin it receives.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PayjoinContributionDto {
    pub outpoint: String,
    pub amount_sats: i64,
}

/// The proposal a receive session built from the sender's Original, as
/// it was checked: what this wallet signs.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PayjoinReceiveProposalDto {
    pub inputs: Vec<PayjoinIoDto>,
    pub outputs: Vec<PayjoinIoDto>,
    /// Fee of the payjoin transaction.
    pub fee_sats: i64,
    /// Null when no coin of this wallet could be added: the proposal is
    /// then the Original itself.
    pub contributed: Option<PayjoinContributionDto>,
    /// What the payjoin pays this wallet minus the coin it adds.
    pub receive_sats: i64,
    /// What this wallet pays toward the fee for the coin it adds:
    /// `received_sats` minus `receive_sats`.
    pub fee_contribution_sats: i64,
}

/// A payjoin receive session (`payjoin_receive_start`, …).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PayjoinReceiveSessionDto {
    pub id: String,
    /// "waiting" | "request_ready" | "proposal_sent" | "completed" |
    /// "paid_original" | "expired" | "failed".
    pub state: String,
    /// The address the link pays.
    pub address: String,
    pub amount_sats: Option<i64>,
    pub label: Option<String>,
    /// The `bitcoin:…&pj=…` link to show (QR). It carries the mailbox and
    /// its key: never log it.
    pub uri: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds: the directory stops holding the mailbox.
    pub expires_at: i64,
    /// Origin of the directory.
    pub endpoint: String,
    /// A coin of this wallet can be added: when the session was made, then
    /// whether one was added once the Original came.
    pub can_contribute: bool,
    /// The sender's Original, once it came.
    pub original_txid: Option<String>,
    /// What the Original pays this wallet.
    pub received_sats: Option<i64>,
    /// The Original's inputs, outputs and fee, once it came; an input's
    /// amount is 0 and the fee 0 when the Original was rejected before its
    /// inputs were read.
    pub original: Option<PayjoinOriginalDto>,
    pub proposal: Option<PayjoinReceiveProposalDto>,
    /// The transaction that paid: the payjoin (`completed`) or the Original
    /// (`paid_original`).
    pub txid: Option<String>,
    /// Why the last round did not get through (the session is unchanged).
    pub last_error: Option<String>,
    /// Why the session failed or expired, or did not end as a payjoin.
    pub reason: Option<String>,
    /// The same as a stable code hosts match (docs/API.md).
    pub reason_code: Option<String>,
}
