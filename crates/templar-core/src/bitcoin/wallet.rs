//! Bitcoin wallet manager on BDK (`bdk_wallet`).
//!
//! A [`WalletManager`] is one open wallet: its chain state, saved to its own
//! SQLite file ([`super::store`]), and the signers its descriptors carry.
//! Methods that change the wallet take `&mut self`; the engine holds every
//! manager behind its one lock (`CLAUDE.md` §1). A sync is the one exception
//! to working under that lock: [`WalletManager::sync_request`] and
//! [`WalletManager::apply_sync`] run under it, [`BitcoinSyncRequest::fetch`]
//! (the network) without it.

use super::sqlite::WalletDb;
use bdk_electrum::electrum_client::{self, ElectrumApi};
use bdk_electrum::BdkElectrumClient;
use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::script::PushBytesBuf;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, Network, NetworkKind, OutPoint, Psbt, Script, ScriptBuf, Transaction,
    Txid,
};
use bdk_wallet::chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::keys::bip39::Mnemonic;
use bdk_wallet::keys::{DerivableKey, ExtendedKey};
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::{
    AddressInfo, Balance, KeychainKind, LocalOutput, PersistedWallet, SignOptions, TxBuilder,
    Update,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::bitcoin::multisig::MultisigSetupInfo;
use crate::bitcoin::store::{self, LegacySled, OpenError};
use crate::derivation::{xpub_to_vpub_testnet, LiquidDerivationInfo, WalletPubInfo};
use crate::error::{BitcoinError, TemplarError};
use crate::frozen::first_frozen;
use crate::registry::{ProfileStore, WalletProfile};

/// Runs a closure inside `catch_unwind`, so that a panic inside BDK reaches
/// the host as [`BitcoinError::Panicked`] instead of unwinding through it.
fn catch_bdk<F, T>(f: F) -> Result<T, TemplarError>
where
    F: FnOnce() -> Result<T, TemplarError> + std::panic::UnwindSafe,
{
    match std::panic::catch_unwind(f) {
        Ok(result) => result,
        Err(panic) => {
            let msg = if let Some(s) = panic.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = panic.downcast_ref::<String>() {
                s.clone()
            } else {
                "Unknown panic in BDK".to_string()
            };
            Err(BitcoinError::Panicked(msg).into())
        }
    }
}

/// One input or output of a previewed transaction, resolved to an address and
/// amount for review display before signing.
#[derive(Debug, Clone)]
pub struct TxPreviewIo {
    /// `"txid:vout"` for inputs; `None` for outputs.
    pub outpoint: Option<String>,
    pub address: String,
    pub amount_sats: u64,
    /// Output pays back to this wallet (change). Always `false` for inputs.
    pub is_change: bool,
}

/// Where a transaction of the wallet's history sits in the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockTime {
    pub height: u32,
    /// The block's time, in seconds since the Unix epoch.
    pub timestamp: u64,
}

/// One transaction of the wallet's history, as of its last sync: what it
/// moved in and out of the wallet and where it sits in the chain.
#[derive(Debug, Clone)]
pub struct TransactionDetails {
    pub txid: Txid,
    /// The transaction itself.
    pub transaction: Option<Transaction>,
    /// What it pays to this wallet, in sat.
    pub received: u64,
    /// What it spends of this wallet's coins, in sat.
    pub sent: u64,
    /// Its fee, when every input's previous output is known.
    pub fee: Option<u64>,
    /// The block it is in; `None` while unconfirmed.
    pub confirmation_time: Option<BlockTime>,
}

/// What can be done with one unconfirmed Bitcoin transaction.
///
/// Capability discovery is offline: it only reads the synced wallet.
/// Building a CPFP may later fetch the parent's inputs when the wallet does
/// not know its fee.
#[derive(Debug, Clone)]
pub struct FeeBumpCapabilities {
    pub fee_sats: Option<u64>,
    pub fee_rate: Option<f32>,
    pub vsize: usize,
    pub replaceable: bool,
    pub can_rbf: bool,
    pub can_cpfp: bool,
    pub can_cancel: bool,
}

/// Unsigned replacement/child transaction plus the exact fee comparison the
/// review UI must show before asking for a signature.
#[derive(Debug, Clone)]
pub struct FeeBumpPlan {
    pub psbt: Psbt,
    /// `rbf` | `cpfp` | `cancel`.
    pub method: &'static str,
    pub old_fee_sats: u64,
    pub old_fee_rate: f32,
    pub old_vsize: usize,
    /// Fee paid by the replacement or child transaction.
    pub new_fee_sats: u64,
    pub new_fee_rate: f32,
    pub new_vsize_est: usize,
    /// For CPFP this is the parent+child package rate; for RBF/cancel it is
    /// the replacement's rate.
    pub effective_fee_rate: f32,
}

/// A cancellation built by [`WalletManager::create_void`]: unsigned, with
/// the fee it pays and the least it could have paid.
#[derive(Debug, Clone)]
pub struct CancelBuild {
    pub psbt: Psbt,
    pub fee_sats: u64,
    /// Its signed size as the wallet's descriptors predict it (from above).
    pub vsize: usize,
    /// The least fee that replaces the transaction it cancels
    /// ([`cancel_floor`]).
    pub min_fee_sats: u64,
}

/// The least fee of a cancellation of `vsize` vB replacing a transaction
/// that paid `replaced_fee` for `replaced_vsize` vB (BIP 125): the replaced
/// fee plus 1 sat/vB of the cancellation's own size (rule 4 at the default
/// incremental relay fee), and a fee rate strictly above the replaced one
/// (rule 6). The replaced transaction then cannot replace it back.
pub fn cancel_floor(replaced_fee: u64, replaced_vsize: usize, vsize: usize) -> u64 {
    let by_increment = replaced_fee.saturating_add(vsize as u64);
    let by_rate = (u128::from(replaced_fee) * vsize as u128 / replaced_vsize.max(1) as u128)
        .min(u128::from(u64::MAX - 1)) as u64
        + 1;
    by_increment.max(by_rate)
}

/// Bitcoin Testnet4 only. Even a custom server must pass the genesis check.
// Verified against the Testnet4 genesis. The first two also passed a
// full scan through Arti. A manual override always disables this list.
pub const ELECTRUM_URLS: [&str; 3] = [
    "ssl://blackie.c3-soft.com:57010",
    "ssl://bitcoin.stagemole.eu:5010",
    "ssl://mempool.space:40002",
];

/// Environment override of the Bitcoin Electrum server.
pub const ENV_ELECTRUM_URL: &str = "TEMPLAR_ELECTRUM_URL";

/// The environment's Bitcoin Electrum server, if set.
pub fn electrum_env_override() -> Option<String> {
    std::env::var(ENV_ELECTRUM_URL)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Which Bitcoin network a [`WalletManager`] runs on and the Electrum server
/// it reaches it through. Testnet unless a Templar test server says the
/// Liquid regtest it runs is pegged to a Bitcoin regtest (see
/// [`crate::endpoints::Endpoints::bitcoin_backend`]). Key derivation,
/// descriptors, coin selection and signing are the same on both; only
/// address encoding, the chain and the on-disk data differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinBackend {
    pub network: Network,
    /// `ssl://host:port` or `tcp://host:port`: the server tried first.
    pub electrum_url: String,
    /// Servers tried, in order, when the one before does not answer.
    pub electrum_fallbacks: Vec<String>,
}

impl BitcoinBackend {
    /// Bitcoin Testnet4 through [`ELECTRUM_URLS`] or `TEMPLAR_ELECTRUM_URL`.
    pub fn testnet_default() -> Self {
        Self::testnet_with(electrum_env_override())
    }

    /// [`Self::testnet_default`] with the environment's server given.
    fn testnet_with(env: Option<String>) -> Self {
        let (first, rest) = match env {
            Some(url) => (url, Vec::new()),
            None => (
                ELECTRUM_URLS[0].to_string(),
                ELECTRUM_URLS[1..].iter().map(|u| u.to_string()).collect(),
            ),
        };
        Self {
            network: Network::Testnet4,
            electrum_url: first,
            electrum_fallbacks: rest,
        }
    }

    /// Bitcoin regtest through `electrum_url` alone.
    pub fn regtest(electrum_url: &str) -> Self {
        Self {
            network: Network::Regtest,
            electrum_url: electrum_url.to_string(),
            electrum_fallbacks: Vec::new(),
        }
    }

    /// Every server, in the order they are tried.
    pub fn electrum_urls(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.electrum_url.as_str())
            .chain(self.electrum_fallbacks.iter().map(String::as_str))
    }

    /// `bitcoin-testnet4` | `bitcoin-regtest` (legacy `bitcoin-testnet`).
    pub fn network_name(&self) -> &'static str {
        match self.network {
            Network::Regtest => "bitcoin-regtest",
            Network::Testnet4 => "bitcoin-testnet4",
            _ => "bitcoin-testnet",
        }
    }

    /// Keep BDK and Payjoin apart from the old Testnet3 files in the root.
    pub fn data_root(&self, data_dir: &Path) -> PathBuf {
        data_dir.join(self.network_name())
    }
}

/// The Electrum client of a sync, broadcast or lookup.
type Electrum = BdkElectrumClient<electrum_client::Client>;

/// A sync scans each keychain until this many addresses in a row were
/// never used. Deliberately far above the BIP-44 gap limit of 20. Earlier
/// builds revealed a fresh address on every receive-screen visit, so
/// existing wallets have funds at high, sparse indexes (seen in the field:
/// UTXOs at 5, 122, 123). A freshly imported watch-only wallet rescans from
/// scratch and would stop at the first 20-address gap, silently showing a
/// partial balance. 200 covers that legacy inflation with margin.
pub(super) const STOP_GAP: usize = 200;

/// Addresses asked about in one Electrum request.
const BATCH_SIZE: usize = 10;

fn make_electrum_client(url: &str) -> Result<Electrum, TemplarError> {
    crate::route::electrum(url, std::time::Duration::from_secs(5), 3, true)
        .map(BdkElectrumClient::new)
        .map_err(|e| BitcoinError::SyncFailed(format!("Electrum connection failed: {e}")).into())
}

/// Genesis block hash (display hex) of `network`: what a server for it
/// must have at height 0.
pub fn genesis_hash_hex(network: Network) -> String {
    bdk_wallet::bitcoin::constants::genesis_block(network)
        .block_hash()
        .to_string()
}

/// Refuses a server whose block 0 (`got`, display hex) is not `network`'s
/// genesis. Regtest and testnet wallets derive the same keys and scripts:
/// a regtest wallet pointed at a testnet server (`TEMPLAR_ELECTRUM_URL`)
/// would otherwise see, and could spend, real testnet coins — and the
/// reverse.
pub fn require_genesis(network: Network, got: &str) -> Result<(), String> {
    let want = genesis_hash_hex(network);
    if !got.eq_ignore_ascii_case(&want) {
        let name = match network {
            Network::Regtest => "Bitcoin regtest",
            Network::Testnet4 => "Bitcoin testnet4",
            _ => "Bitcoin testnet",
        };
        return Err(format!(
            "the Bitcoin Electrum server is not on {name}: its block 0 is {got}, not {want}"
        ));
    }
    Ok(())
}

/// An Electrum client for `backend`: its first server that answers and is
/// on the backend's chain ([`require_genesis`]), trying them in order
/// ([`BitcoinBackend::electrum_urls`]). Every sync, broadcast and lookup of
/// a [`WalletManager`] goes through here. When none qualifies, the first
/// server's error is returned.
fn electrum_for(backend: &BitcoinBackend) -> Result<Electrum, TemplarError> {
    let mut first_err = None;
    for (n, url) in backend.electrum_urls().enumerate() {
        match electrum_at(url, backend.network) {
            Ok(client) => return Ok(client),
            Err(e) => {
                eprintln!("[bitcoin] Electrum server {} unusable: {e}", n + 1);
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.expect("a backend has at least one server"))
}

/// An Electrum client for the server at `url`, once it shows `network`'s
/// genesis.
fn electrum_at(url: &str, network: Network) -> Result<Electrum, TemplarError> {
    let client = make_electrum_client(url)?;
    let got = client
        .inner
        .block_header(0)
        .map_err(|e| BitcoinError::SyncFailed(format!("Electrum genesis check: {e}")))?
        .block_hash()
        .to_string();
    require_genesis(network, &got).map_err(BitcoinError::SyncFailed)?;
    Ok(client)
}

/// Seconds since the Unix epoch: when a sync saw a mempool transaction.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Tells every opened [`WalletManager`] apart, so a sync fetched for one
/// is never applied to another.
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// The signers a wallet's descriptors carry, one container per keychain:
/// the software keys of a software wallet or of the local cosigners of a
/// multisig, empty for a watch-only or hardware wallet. Kept by the engine,
/// not by BDK: the wallet file holds public descriptors only.
struct Signers {
    external: SignersContainer,
    internal: SignersContainer,
}

impl Signers {
    fn from_descriptors(recv: &str, change: &str) -> Result<Self, TemplarError> {
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let build = |desc: &str| -> Result<SignersContainer, TemplarError> {
            let (descriptor, keymap) = desc
                .into_wallet_descriptor(&secp, NetworkKind::Test)
                .map_err(|e| BitcoinError::InvalidDescriptor(e.to_string()))?;
            Ok(SignersContainer::build(keymap, &descriptor, &secp))
        };
        Ok(Self {
            external: build(recv)?,
            // One descriptor for both keychains is a wallet of one
            // keychain ([`store`]): its signers are the external ones.
            internal: if change == recv {
                SignersContainer::default()
            } else {
                build(change)?
            },
        })
    }
}

/// What a sync asks the Electrum server, built under the engine lock by
/// [`WalletManager::sync_request`]. [`Self::fetch`] is the network part.
pub struct BitcoinSyncRequest {
    #[cfg(feature = "block-filters")]
    filters: Option<Result<Box<super::filters::Request>, String>>,
    instance: u64,
    backend: BitcoinBackend,
    /// Every keychain from index 0, until [`STOP_GAP`] unused addresses.
    full: FullScanRequest<KeychainKind>,
    /// Every address the wallet handed out, with the transactions it knows
    /// on each: one the server no longer shows was replaced or dropped.
    revealed: SyncRequest<(KeychainKind, u32)>,
}

/// What a sync found, for [`WalletManager::apply_sync`].
pub struct BitcoinSyncUpdate {
    instance: u64,
    full: Update,
    revealed: Update,
}

#[cfg(any(feature = "experimental-transports", feature = "block-filters"))]
impl BitcoinSyncUpdate {
    pub fn from_filters(instance: u64, full: Update) -> Self {
        Self {
            instance,
            full,
            revealed: Update::default(),
        }
    }
}

impl BitcoinSyncRequest {
    /// The wallet this request was built for ([`WalletManager::instance`]).
    pub fn instance(&self) -> u64 {
        self.instance
    }

    /// The network and servers it will ask.
    pub fn backend(&self) -> &BitcoinBackend {
        &self.backend
    }

    /// Asks the server. Touches no wallet, so it runs without the engine
    /// lock; every connection carries the 5 s socket timeout.
    pub fn fetch(self) -> Result<BitcoinSyncUpdate, TemplarError> {
        #[cfg(feature = "block-filters")]
        if let Some(request) = self.filters {
            return request
                .and_then(|request| request.fetch(self.instance))
                .map_err(|why| BitcoinError::SyncFailed(why).into());
        }
        // Connect on demand: the wallet must open (and derive addresses)
        // fully offline, so the Electrum connection only exists while
        // syncing. A fresh connection per sync also survives servers
        // dropping idle links.
        let client = electrum_for(&self.backend)?;
        self.fetch_with(client)
    }

    /// A transport supplies a connected stream. TLS, genesis verification
    /// and the wallet instance check stay in the engine. No direct retries.
    #[cfg(feature = "experimental-transports")]
    pub fn fetch_with_transport(
        self,
        connect: impl FnOnce(&str, u16) -> std::io::Result<std::net::TcpStream>,
    ) -> Result<BitcoinSyncUpdate, String> {
        use electrum_client::raw_client::{ElectrumSslStream, RawClient};
        let endpoint = self
            .backend
            .electrum_url
            .strip_prefix("ssl://")
            .ok_or("Transport sync requires an SSL Electrum endpoint")?;
        let (host, port) = endpoint.rsplit_once(':').ok_or("missing Electrum port")?;
        let port = port.parse::<u16>().map_err(|_| "invalid Electrum port")?;
        let stream = connect(host, port).map_err(|e| e.to_string())?;
        let client =
            RawClient::<ElectrumSslStream>::new_ssl_from_stream((host, port), true, stream, None)
                .map_err(|e| e.to_string())?;
        let hash = client
            .block_header(0)
            .map_err(|e| e.to_string())?
            .block_hash();
        require_genesis(self.backend.network, &hash.to_string())?;
        self.fetch_with(BdkElectrumClient::new(client))
            .map_err(|e| e.to_string())
    }

    fn fetch_with<E: ElectrumApi>(
        self,
        client: BdkElectrumClient<E>,
    ) -> Result<BitcoinSyncUpdate, TemplarError> {
        let full = client
            .full_scan(self.full, STOP_GAP, BATCH_SIZE, true)
            .map_err(|e| BitcoinError::SyncFailed(e.to_string()))?;
        let revealed = client
            .sync(self.revealed, BATCH_SIZE, true)
            .map_err(|e| BitcoinError::SyncFailed(e.to_string()))?;
        Ok(BitcoinSyncUpdate {
            instance: self.instance,
            full: full.into(),
            revealed: revealed.into(),
        })
    }
}

/// A transaction the wallet built, before it is signed: the size it will
/// have, how BDK priced it.
fn built_fee(psbt: &Psbt) -> Result<u64, TemplarError> {
    psbt.fee().map(Amount::to_sat).map_err(|e| {
        BitcoinError::TxBuildFailed(format!("Transaction fee unavailable: {e}")).into()
    })
}

/// The transaction version every builder sets: 1, what the engine built on
/// BDK 0.30 (BDK now defaults to 2).
const TX_VERSION: Version = Version::ONE;

/// Bitcoin wallet engine on BDK (`bdk_wallet`).
///
/// Supports singlesig (wpkh), hardware wallet, and multisig (wsh(sortedmulti)) descriptors.
/// Fully offline-capable: the Electrum connection is created on demand by a
/// sync ([`BitcoinSyncRequest::fetch`]) or a broadcast, never at
/// construction.
pub struct WalletManager {
    pub wallet: PersistedWallet<WalletDb>,
    /// The wallet's SQLite file ([`super::store`]).
    db: WalletDb,
    signers: Signers,
    instance: u64,
    /// Receive descriptor without checksum — used for HWI verify-on-device.
    pub receive_descriptor: Option<String>,
    /// Exportable public info (xpub, fingerprint, descriptor).
    pub pub_info: Option<WalletPubInfo>,
    /// True if this wallet uses a multisig descriptor.
    pub is_multisig: bool,
    /// The network and Electrum server this wallet runs on.
    pub(crate) backend: BitcoinBackend,
}

/// Fee rates the builder accepts, in sat/vB. 0.1 is the relay floor since
/// Bitcoin Core 30 and the lowest the send screen offers; above 1000 nothing
/// on testnet has ever needed it, and a slipped decimal point should fail
/// here rather than on chain. A received payjoin is held to the same ceiling
/// (`bitcoin::payjoin_receive`).
const MIN_FEE_RATE_SAT_VB: f32 = 0.1;
pub(crate) const MAX_FEE_RATE_SAT_VB: f32 = 1000.0;

/// A fee the wallet will not pay without an explicit rebuild at a sane rate:
/// above 0.01 BTC and above a tenth of what the transaction moves. The
/// absolute floor keeps small sweeps (where the fee is a large share of a
/// tiny amount) building; the share test catches a fee-rate typo on a large
/// send.
const ABSURD_FEE_FLOOR_SATS: u64 = 1_000_000;

/// `fee_rate` sat/vB as BDK's rate, in sat per 1000 weight units (a vbyte is
/// 4 wu), rounded up to the next whole sat/kwu.
fn checked_fee_rate(fee_rate: f32) -> Result<FeeRate, TemplarError> {
    if !fee_rate.is_finite() || !(MIN_FEE_RATE_SAT_VB..=MAX_FEE_RATE_SAT_VB).contains(&fee_rate) {
        return Err(BitcoinError::TxBuildFailed(format!(
            "Fee rate {fee_rate} sat/vB is outside the accepted range \
             ({MIN_FEE_RATE_SAT_VB}–{MAX_FEE_RATE_SAT_VB} sat/vB)"
        ))
        .into());
    }
    Ok(FeeRate::from_sat_per_kwu(
        (f64::from(fee_rate) * 250.0).ceil() as u64,
    ))
}

fn require_higher_fee_rate(target: f32, current: f32) -> Result<(), TemplarError> {
    if target <= current {
        return Err(BitcoinError::TxBuildFailed(format!(
            "New fee rate must be higher than the current {current:.2} sat/vB"
        ))
        .into());
    }
    Ok(())
}

fn vsize_from_target(fee_sats: u64, fee_rate: f32) -> usize {
    ((fee_sats as f64 / fee_rate as f64).ceil() as usize).max(1)
}

/// Resolve an incoming transaction's fee from its prevouts, when the sync
/// did not bring them. This network lookup runs only when the user opens a
/// CPFP preview.
fn transaction_fee_from_electrum(
    tx: &Transaction,
    backend: &BitcoinBackend,
) -> Result<u64, TemplarError> {
    let client = electrum_for(backend)?;
    let mut input_total = 0u64;
    for input in &tx.input {
        let previous = client
            .inner
            .transaction_get(&input.previous_output.txid)
            .map_err(|e| BitcoinError::SyncFailed(format!("Parent fee lookup failed: {e}")))?;
        let output = previous
            .output
            .get(input.previous_output.vout as usize)
            .ok_or_else(|| {
                BitcoinError::SyncFailed(format!(
                    "Parent input {} points outside its previous transaction",
                    input.previous_output
                ))
            })?;
        input_total = input_total
            .checked_add(output.value.to_sat())
            .ok_or_else(|| BitcoinError::SyncFailed("Parent input amount overflow".into()))?;
    }
    let output_total: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    input_total.checked_sub(output_total).ok_or_else(|| {
        BitcoinError::SyncFailed("Parent transaction outputs exceed its inputs".into()).into()
    })
}

/// Refuses a fee above [`ABSURD_FEE_FLOOR_SATS`] that is also above a
/// tenth of what `psbt` moves. Every builder runs it on what it built; a
/// payjoin proposal, built by the receiver, meets it before signing.
pub fn reject_absurd_fee(psbt: &Psbt, fee: Option<u64>) -> Result<(), TemplarError> {
    let Some(fee) = fee else { return Ok(()) };
    let moved: u64 = psbt
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    let ceiling = ABSURD_FEE_FLOOR_SATS.max(moved / 10);
    if fee > ceiling {
        return Err(BitcoinError::TxBuildFailed(format!(
            "The fee ({fee} sats) is absurdly high for a transaction moving {moved} sats — \
             check the fee rate"
        ))
        .into());
    }
    Ok(())
}

/// A builder failure, with a hint when frozen coins are what made the
/// wallet look short: the balance still counts them, the builder does not.
/// A wallet that is short comes back as [`BitcoinError::InsufficientFunds`]
/// (same text as before, with the amounts kept).
fn build_error(e: bdk_wallet::error::CreateTxError, frozen: &BTreeSet<String>) -> TemplarError {
    if let bdk_wallet::error::CreateTxError::CoinSelection(short) = &e {
        return BitcoinError::InsufficientFunds {
            available: short.available.to_sat(),
            needed: short.needed.to_sat(),
            frozen_left_out: !frozen.is_empty(),
        }
        .into();
    }
    BitcoinError::TxBuildFailed(e.to_string()).into()
}

/// Refuses a PSBT that spends a frozen coin. The builders already leave
/// frozen coins out; this is the check a PSBT built elsewhere (a cosigner,
/// a coordinator) meets before this wallet signs it.
pub fn refuse_frozen_inputs(psbt: &Psbt, frozen: &BTreeSet<String>) -> Result<(), TemplarError> {
    let spent = psbt
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output.to_string());
    match first_frozen(spent, frozen) {
        Some(op) => Err(BitcoinError::FrozenCoin(op).into()),
        None => Ok(()),
    }
}

/// The receive address of a keychain the way BDK 0.30 handed it out
/// (`AddressIndex::LastUnused`): the last one revealed while nothing has
/// paid it, otherwise the next.
fn last_unused(wallet: &mut PersistedWallet<WalletDb>, keychain: KeychainKind) -> AddressInfo {
    match wallet.derivation_index(keychain) {
        Some(index) if !wallet.spk_index().is_used(keychain, index) => {
            wallet.peek_address(keychain, index)
        }
        _ => wallet.reveal_next_address(keychain),
    }
}

impl WalletManager {
    /// Opens the wallet whose sled directory was `base` (its SQLite file
    /// sits beside it, [`store::sqlite_path`]), on `network`, reading the
    /// address indexes from the first of `legacy` that exists when the file
    /// is new.
    fn open(
        base: &Path,
        legacy: &[LegacySled],
        recv: &str,
        change: &str,
        network: Network,
    ) -> Result<(PersistedWallet<WalletDb>, WalletDb, Signers), OpenError> {
        let signers = Signers::from_descriptors(recv, change).map_err(OpenError::Failed)?;
        // No sled-era wallet ever ran on Testnet4.
        let legacy = if network == Network::Testnet4 {
            &[][..]
        } else {
            legacy
        };
        let opened = store::open(&store::sqlite_path(base), legacy, recv, change, network)?;
        Ok((opened.wallet, opened.db, signers))
    }

    fn assemble(
        (wallet, db, signers): (PersistedWallet<WalletDb>, WalletDb, Signers),
        receive_descriptor: Option<String>,
        pub_info: Option<WalletPubInfo>,
        is_multisig: bool,
        backend: &BitcoinBackend,
    ) -> Self {
        Self {
            wallet,
            db,
            signers,
            instance: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
            receive_descriptor,
            pub_info,
            is_multisig,
            backend: backend.clone(),
        }
    }

    /// Saves what changed since the last save (addresses handed out, chain
    /// state, transactions sent) to the wallet's file.
    fn persist(&mut self) -> Result<(), TemplarError> {
        self.wallet
            .persist(&mut self.db)
            .map(|_| ())
            .map_err(|e| BitcoinError::StoreFailed(e.to_string()).into())
    }

    /// Creates a software wallet from a BIP39 mnemonic.
    ///
    /// Each wallet gets its own database keyed by the master fingerprint.
    pub fn new(data_dir: &Path, mnemonic_str: &str) -> Result<Self, TemplarError> {
        Self::new_on(&BitcoinBackend::testnet_default(), data_dir, mnemonic_str)
    }

    /// [`Self::new`] on `backend`'s network. The extended key is encoded
    /// for testnet as before (a regtest `tprv` is the same key); the wallet,
    /// its addresses and its database follow `backend`.
    pub fn new_on(
        backend: &BitcoinBackend,
        data_dir: &Path,
        mnemonic_str: &str,
    ) -> Result<Self, TemplarError> {
        let network = NetworkKind::Test;
        let mnemonic = Mnemonic::parse(mnemonic_str)
            .map_err(|e| BitcoinError::InvalidMnemonic(e.to_string()))?;
        let xkey: ExtendedKey = mnemonic
            .clone()
            .into_extended_key()
            .map_err(|e| BitcoinError::InvalidMnemonic(e.to_string()))?;
        let xprv = xkey
            .into_xprv(network)
            .ok_or_else(|| BitcoinError::InvalidMnemonic("Failed to derive xprv".into()))?;

        let xprv_str = xprv.to_string();
        let descriptor = format!("wpkh({}/84'/1'/0'/0/*)", xprv_str);
        let change_descriptor = format!("wpkh({}/84'/1'/0'/1/*)", xprv_str);

        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let fp = format!("{}", xprv.fingerprint(&secp));
        let base = backend.data_root(data_dir).join(format!("bdk_sw_{}", fp));
        let legacy = [LegacySled {
            dir: base.clone(),
            tree: "main",
        }];
        let parts = Self::open(
            &base,
            &legacy,
            &descriptor,
            &change_descriptor,
            backend.network,
        )
        .map_err(OpenError::into_error)?;

        let pub_desc_str = parts
            .0
            .public_descriptor(KeychainKind::External)
            .to_string();
        let mut pub_info = Self::pub_info_from_descriptor(&pub_desc_str, &[]);
        if let Some(ref mut info) = pub_info {
            info.zpub = xpub_to_vpub_testnet(&info.xpub);
        }

        Ok(Self::assemble(parts, None, pub_info, false, backend))
    }

    /// The BDK database directory of a multisig wallet, under the data dir.
    ///
    /// Keyed by the wallet's registry id. It used to be keyed by the profile
    /// (`bdk_multisig_2_3_My_Multisig_Wallet` — threshold and name), which two
    /// wallets share the moment the second one keeps the wizard's default
    /// name: BDK then found the first wallet's descriptor checksum in the
    /// directory and refused the second at every open with "Descriptor
    /// checksum mismatch", an entry nothing could repair.
    pub fn multisig_db_dir(wallet_id: &str) -> String {
        format!("bdk_ms_{wallet_id}")
    }

    /// The directory a multisig wallet created before [`Self::multisig_db_dir`]
    /// existed used, as long as it was really its own — see
    /// [`Self::from_multisig_profile`].
    pub fn legacy_multisig_db_dir(profile: &WalletProfile) -> String {
        format!("bdk_{}", profile.key())
    }

    /// The files a wallet whose database is named `base` (one of the
    /// `bdk_*` names above, under the data directory) keeps on disk, for
    /// deleting it: its SQLite file and what may lie beside it.
    pub fn store_files(base: &Path) -> Vec<PathBuf> {
        store::files(base)
    }

    /// Opens a multisig wallet from a saved `WalletProfile::Multisig`.
    ///
    /// The database lives beside [`Self::multisig_db_dir`]. A wallet new to
    /// this engine takes its address indexes from its own old directory or,
    /// when it never had one, from the name-keyed one of
    /// [`Self::legacy_multisig_db_dir`]. That one may belong to another
    /// wallet of the same name and threshold: its indexes then only make
    /// this wallet skip addresses, never show one twice.
    pub fn from_multisig_profile(
        data_dir: &Path,
        profile: &WalletProfile,
        wallet_id: &str,
    ) -> Result<Self, TemplarError> {
        Self::from_multisig_profile_on(
            &BitcoinBackend::testnet_default(),
            data_dir,
            profile,
            wallet_id,
        )
    }

    /// [`Self::from_multisig_profile`] on `backend`'s network.
    pub fn from_multisig_profile_on(
        backend: &BitcoinBackend,
        data_dir: &Path,
        profile: &WalletProfile,
        wallet_id: &str,
    ) -> Result<Self, TemplarError> {
        let data_dir = &backend.data_root(data_dir);
        let (recv_desc, change_desc, cosigner_xpubs) = match profile {
            WalletProfile::Multisig {
                receive_descriptor,
                change_descriptor,
                cosigner_xpubs,
                ..
            } => (
                receive_descriptor.as_str(),
                change_descriptor.as_str(),
                cosigner_xpubs.clone(),
            ),
            _ => {
                return Err(BitcoinError::InvalidDescriptor("Not a Multisig profile".into()).into())
            }
        };

        let own = data_dir.join(Self::multisig_db_dir(wallet_id));
        let legacy = [
            LegacySled {
                dir: own.clone(),
                tree: "ms_main",
            },
            LegacySled {
                dir: data_dir.join(Self::legacy_multisig_db_dir(profile)),
                tree: "ms_main",
            },
        ];
        let parts = Self::open(&own, &legacy, recv_desc, change_desc, backend.network)
            .map_err(OpenError::into_error)?;

        let pub_info = Self::pub_info_from_descriptor(recv_desc, &cosigner_xpubs);
        Ok(Self::assemble(
            parts,
            Some(recv_desc.to_string()),
            pub_info,
            true,
            backend,
        ))
    }

    /// Opens a wallet from arbitrary descriptors (hardware, watch-only,
    /// Miniscript policies).
    ///
    /// `db_id` must be unique per wallet: it names the database.
    /// If a descriptor contains an xprv, the wallet can sign locally.
    pub fn from_descriptors(
        data_dir: &Path,
        recv_desc: &str,
        change_desc: &str,
        db_id: &str,
    ) -> Result<Self, TemplarError> {
        Self::from_descriptors_on(
            &BitcoinBackend::testnet_default(),
            data_dir,
            recv_desc,
            change_desc,
            db_id,
        )
    }

    /// [`Self::from_descriptors`] on `backend`'s network.
    pub fn from_descriptors_on(
        backend: &BitcoinBackend,
        data_dir: &Path,
        recv_desc: &str,
        change_desc: &str,
        db_id: &str,
    ) -> Result<Self, TemplarError> {
        let base = backend.data_root(data_dir).join(format!("bdk_{}", db_id));
        let legacy = [LegacySled {
            dir: base.clone(),
            tree: "policy_main",
        }];
        let parts = Self::open(&base, &legacy, recv_desc, change_desc, backend.network)
            .map_err(OpenError::into_error)?;
        let pub_info = Self::pub_info_from_descriptor(recv_desc, &[]);
        Ok(Self::assemble(
            parts,
            Some(recv_desc.to_string()),
            pub_info,
            false,
            backend,
        ))
    }

    /// The Bitcoin network this wallet runs on.
    pub fn network(&self) -> Network {
        self.backend.network
    }

    /// The network and Electrum server this wallet runs on.
    pub fn backend(&self) -> &BitcoinBackend {
        &self.backend
    }

    /// This open wallet, told apart from every other one opened since the
    /// engine started (a wallet reopened is another instance).
    pub fn instance(&self) -> u64 {
        self.instance
    }

    /// Creates a multisig wallet from setup info and the local signing
    /// mnemonics (one per key this device holds).
    ///
    /// Every mnemonic's xpub in the descriptor is replaced with its xprv so a
    /// single sign pass signs with all local keys. An empty slice makes the
    /// wallet a watch-only coordinator (external signers only).
    pub fn create_multisig(
        data_dir: &Path,
        setup: &MultisigSetupInfo,
        mnemonics: &[String],
    ) -> Result<(WalletProfile, Self), TemplarError> {
        let (recv_desc, change_desc) = setup.build_descriptors()?;

        let (sign_recv, sign_change, local_fps) = if mnemonics.is_empty() {
            (recv_desc.clone(), change_desc.clone(), Vec::new())
        } else {
            Self::multisig_descriptors_with_signing_keys(
                mnemonics,
                setup,
                &recv_desc,
                &change_desc,
            )?
        };

        let profile = WalletProfile::Multisig {
            name: setup.name.clone(),
            required_sigs: setup.required_sigs,
            total_signers: setup.total_signers,
            cosigner_xpubs: setup.xpubs.clone(),
            receive_descriptor: sign_recv.clone(),
            change_descriptor: sign_change.clone(),
            local_fingerprint: local_fps.first().cloned(),
            local_fingerprints: local_fps,
            // Bitcoin-only path: the Liquid side is built by the FFI layer,
            // which is where the seeds are known.
            local_mnemonics: Vec::new(),
        };

        let mut store = ProfileStore::load(data_dir);
        store.upsert(profile.clone());
        store
            .save(data_dir)
            .map_err(|e| BitcoinError::TxBuildFailed(format!("Failed to save profile: {e}")))?;

        // This path predates the registry and has no wallet id: the profile
        // key is the only name the database can go by.
        let wm = Self::from_multisig_profile(data_dir, &profile, &profile.key())?;
        Ok((profile, wm))
    }

    // ── Core API ─────────────────────────────────────────────────────────────

    /// The first step of a sync: what to ask the server, from the wallet's
    /// addresses and the transactions it knows. Offline.
    pub fn sync_request(&self) -> BitcoinSyncRequest {
        let now = unix_now();
        BitcoinSyncRequest {
            #[cfg(feature = "block-filters")]
            filters: super::filters::prepare(&self.wallet),
            instance: self.instance,
            backend: self.backend.clone(),
            full: self.wallet.start_full_scan_at(now).build(),
            revealed: self.wallet.start_sync_with_revealed_spks_at(now).build(),
        }
    }

    /// The last step of a sync: takes in what [`BitcoinSyncRequest::fetch`]
    /// found and saves it. Refuses an update fetched for another wallet
    /// (one closed or reopened while the request was out).
    pub fn apply_sync(&mut self, update: BitcoinSyncUpdate) -> Result<(), TemplarError> {
        if update.instance != self.instance {
            return Err(BitcoinError::SyncFailed(
                "the wallet changed while it was syncing; sync again".into(),
            )
            .into());
        }
        for part in [update.full, update.revealed] {
            self.wallet
                .apply_update(part)
                .map_err(|e| BitcoinError::SyncFailed(e.to_string()))?;
        }
        self.persist()
    }

    /// Syncs the wallet with the Electrum server, all three steps at once.
    ///
    /// **Blocking** for as long as the server takes.
    pub fn sync(&mut self) -> Result<(), TemplarError> {
        let update = self.sync_request().fetch()?;
        self.apply_sync(update)
    }

    /// Returns the wallet balance.
    pub fn get_balance(&self) -> Result<Balance, TemplarError> {
        let this = std::panic::AssertUnwindSafe(self);
        catch_bdk(move || Ok(this.wallet.balance()))
    }

    /// Returns the receive address: the last revealed address if it is still
    /// unused, otherwise the next one.
    ///
    /// Last-unused (not always new) on purpose: revealing a fresh address on
    /// every receive-screen visit permanently inflates the derivation index,
    /// and any wallet that later imports this descriptor (watch-only here, or
    /// external software with the standard gap limit of 20) stops scanning at
    /// the first unused gap and misses funds parked at high indexes.
    pub fn get_new_address(&mut self) -> Result<AddressInfo, TemplarError> {
        let mut this = std::panic::AssertUnwindSafe(&mut *self);
        let info = catch_bdk(move || Ok(last_unused(&mut this.wallet, KeychainKind::External)))?;
        self.persist()?;
        Ok(info)
    }

    /// Derives the *next* receive address, bumping the wallet's address index
    /// even when the current one has never been used.
    ///
    /// [`Self::get_new_address`] returns the last unused one, so opening the
    /// receive screen twice shows the same address (correct: an unused
    /// address should be reused rather than burned). The "New address"
    /// button must hand out a genuinely different one.
    pub fn get_fresh_address(&mut self) -> Result<AddressInfo, TemplarError> {
        let mut this = std::panic::AssertUnwindSafe(&mut *self);
        let info = catch_bdk(move || Ok(this.wallet.reveal_next_address(KeychainKind::External)))?;
        self.persist()?;
        Ok(info)
    }

    /// Lists all unspent transaction outputs.
    pub fn list_unspent(&self) -> Result<Vec<LocalOutput>, TemplarError> {
        let this = std::panic::AssertUnwindSafe(self);
        catch_bdk(move || Ok(this.wallet.list_unspent().collect()))
    }

    /// The address a coin sits on, on this wallet's network (`tb1…` on
    /// testnet, `bcrt1…` beside a test server), or `None` when its script
    /// has no address form. Two coins on one address are linked on-chain for
    /// anyone to see, so a host groups them by this. Offline: the script is
    /// all it reads.
    pub fn utxo_address(&self, utxo: &LocalOutput) -> Option<String> {
        Address::from_script(&utxo.txout.script_pubkey, self.backend.network)
            .ok()
            .map(|a| a.to_string())
    }

    /// A transaction builder with what every builder of the engine sets:
    /// the transaction version, and replaceability (BDK's default sequence,
    /// `0xFFFFFFFD`, the one BDK 0.30's `enable_rbf` set), so a transaction
    /// that underpays can be bumped instead of sitting in the mempool for
    /// days.
    fn builder(
        &mut self,
    ) -> TxBuilder<'_, bdk_wallet::coin_selection::DefaultCoinSelectionAlgorithm> {
        let mut b = self.wallet.build_tx();
        b.version(TX_VERSION.0);
        b
    }

    /// Builds an unsigned transaction (PSBT).
    pub fn create_tx(
        &mut self,
        recipient: &str,
        amount: u64,
        fee_rate: f32,
        op_return_msg: Option<String>,
        selected_utxos: Option<Vec<OutPoint>>,
    ) -> Result<Psbt, TemplarError> {
        self.create_tx_multi(
            &[(recipient.to_string(), amount, false)],
            fee_rate,
            op_return_msg,
            selected_utxos.map(|v| v.iter().map(|o| o.to_string()).collect()),
            &BTreeSet::new(),
        )
    }

    /// Builds an unsigned transaction (PSBT) paying multiple recipients.
    ///
    /// Each recipient is `(address, amount_sats, send_max)`. At most one may
    /// set `send_max`: that output receives everything left after the fixed
    /// recipients and the fee (`drain_to`), so no change output is created.
    /// With manual coin selection the drain covers the selected coins;
    /// otherwise the whole wallet is swept (`drain_wallet`).
    ///
    /// When `selected_outpoints` (each `"txid:vout"`) is given, spends only
    /// those coins (`manually_selected_only`); otherwise BDK's coin selection
    /// picks inputs.
    ///
    /// `frozen` coins are never spent: BDK's selection (and MAX) leaves them
    /// out, and a manual selection that names one is refused.
    pub fn create_tx_multi(
        &mut self,
        recipients: &[(String, u64, bool)],
        fee_rate: f32,
        op_return_msg: Option<String>,
        selected_outpoints: Option<Vec<String>>,
        frozen: &BTreeSet<String>,
    ) -> Result<Psbt, TemplarError> {
        if recipients.is_empty() {
            return Err(BitcoinError::TxBuildFailed("No recipients".into()).into());
        }

        let fee_rate = checked_fee_rate(fee_rate)?;
        let network = self.network();
        let mut payments = Vec::with_capacity(recipients.len());
        let mut drain_script = None;
        for (recipient, amount, send_max) in recipients {
            let address = Address::from_str(recipient)
                .map_err(|e| BitcoinError::TxBuildFailed(format!("Invalid address: {e}")))?
                .require_network(network)
                .map_err(|e| BitcoinError::TxBuildFailed(format!("Wrong network: {e}")))?;
            if *send_max {
                if drain_script.is_some() {
                    return Err(BitcoinError::TxBuildFailed(
                        "Only one output can send the maximum".into(),
                    )
                    .into());
                }
                drain_script = Some(address.script_pubkey());
            } else {
                payments.push((address.script_pubkey(), Amount::from_sat(*amount)));
            }
        }
        let data = op_return_msg
            .map(|msg| {
                PushBytesBuf::try_from(msg.into_bytes())
                    .map_err(|e| BitcoinError::TxBuildFailed(format!("OP_RETURN too long: {e}")))
            })
            .transpose()?;
        let manual = match selected_outpoints {
            Some(outpoints) => {
                if let Some(op) = first_frozen(&outpoints, frozen) {
                    return Err(BitcoinError::FrozenCoin(op).into());
                }
                let utxos = Self::parse_outpoints(&outpoints)?;
                self.reject_spent(&utxos)?;
                Some(utxos)
            }
            None => None,
        };
        let unspendable = if manual.is_none() && !frozen.is_empty() {
            Self::parse_outpoints(&frozen.iter().cloned().collect::<Vec<_>>())?
        } else {
            Vec::new()
        };

        let mut b = self.builder();
        for (script, amount) in payments {
            b.add_recipient(script, amount);
        }
        b.fee_rate(fee_rate);
        if let Some(data) = &data {
            b.add_data(data);
        }
        let manual_selection = manual.is_some();
        if let Some(utxos) = manual {
            b.add_utxos(&utxos)
                .map_err(|e| BitcoinError::TxBuildFailed(format!("UTXO selection failed: {e}")))?;
            b.manually_selected_only();
        } else if !unspendable.is_empty() {
            b.unspendable(unspendable);
        }
        if let Some(script) = &drain_script {
            if !manual_selection {
                b.drain_wallet();
            }
            b.drain_to(script.clone());
        }
        let psbt = b.finish().map_err(|e| build_error(e, frozen))?;
        refuse_frozen_inputs(&psbt, frozen)?;
        // BDK folds a MAX output that would end up under the dust limit into
        // the fee and reports success; the recipient the user named would
        // then silently get nothing.
        if let Some(script) = &drain_script {
            let present = psbt
                .unsigned_tx
                .output
                .iter()
                .any(|o| &o.script_pubkey == script);
            if !present {
                return Err(BitcoinError::TxBuildFailed(
                    "The MAX output would be below the dust limit once the fee is paid — \
                     nothing is left to send there"
                        .into(),
                )
                .into());
            }
        }
        reject_absurd_fee(&psbt, Some(built_fee(&psbt)?))?;
        self.persist()?;
        Ok(psbt)
    }

    /// Whether `script` belongs to this wallet (either keychain).
    pub fn is_mine(&self, script: &Script) -> bool {
        self.wallet.is_mine(script.to_owned())
    }

    /// The wallet's own record of the coin at `outpoint`, spent or not.
    pub fn own_utxo(&self, outpoint: &OutPoint) -> Option<LocalOutput> {
        self.wallet.list_output().find(|o| o.outpoint == *outpoint)
    }

    /// The weight `psbt`'s transaction will have once every input is
    /// signed, and the weight of its heaviest input, as BDK predicts them
    /// when it picks coins: each input's largest satisfaction under its
    /// keychain's descriptor (73-byte signatures). An estimate from above,
    /// the same before and after signing. `None` when an input is not a
    /// coin of this wallet.
    pub fn signed_weight_estimate(&self, psbt: &Psbt) -> Option<(u64, u64)> {
        let mut satisfactions = Vec::with_capacity(psbt.unsigned_tx.input.len());
        for txin in &psbt.unsigned_tx.input {
            let utxo = self.own_utxo(&txin.previous_output)?;
            let descriptor = self.wallet.public_descriptor(utxo.keychain);
            let weight = descriptor.max_weight_to_satisfy().ok()?.to_wu();
            satisfactions.push((weight, descriptor.desc_type().segwit_version().is_some()));
        }
        // An unsigned input weighs 164 wu (outpoint, sequence, empty
        // scriptSig). Signed, a segwit transaction adds its marker and flag
        // (2 wu) and every input its witness count (1 wu, even when empty).
        let segwit = satisfactions.iter().any(|(_, s)| *s);
        let per_input = u64::from(segwit);
        let unsigned = psbt.unsigned_tx.weight().to_wu();
        let added: u64 = satisfactions.iter().map(|(w, _)| w + per_input).sum();
        let heaviest = satisfactions.iter().map(|(w, _)| *w).max()?;
        Some((unsigned + 2 * per_input + added, 164 + per_input + heaviest))
    }

    /// One transaction of the wallet's history, as [`TransactionDetails`].
    fn details_of(&self, tx: bdk_wallet::WalletTx<'_>) -> TransactionDetails {
        let raw = tx.tx_node.tx.as_ref();
        let (sent, received) = self.wallet.sent_and_received(raw);
        TransactionDetails {
            txid: tx.tx_node.txid,
            received: received.to_sat(),
            sent: sent.to_sat(),
            fee: self.wallet.calculate_fee(raw).ok().map(Amount::to_sat),
            confirmation_time: match tx.chain_position {
                ChainPosition::Confirmed { anchor, .. } => Some(BlockTime {
                    height: anchor.block_id.height,
                    timestamp: anchor.confirmation_time,
                }),
                ChainPosition::Unconfirmed { .. } => None,
            },
            transaction: Some(raw.clone()),
        }
    }

    /// The transaction `txid` of the wallet's history, if it has it.
    pub fn get_tx(&self, txid: &Txid) -> Option<TransactionDetails> {
        self.wallet.get_tx(*txid).map(|tx| self.details_of(tx))
    }

    /// The transactions of the wallet's history (as of its last sync) that
    /// spend any of `outpoints`, with their raw transaction (always set)
    /// and confirmation.
    pub fn spenders_of(
        &self,
        outpoints: &BTreeSet<OutPoint>,
    ) -> Result<Vec<TransactionDetails>, TemplarError> {
        let this = std::panic::AssertUnwindSafe(self);
        catch_bdk(move || {
            Ok(this
                .wallet
                .transactions()
                .filter(|tx| {
                    tx.tx_node
                        .tx
                        .input
                        .iter()
                        .any(|i| outpoints.contains(&i.previous_output))
                })
                .map(|tx| this.details_of(tx))
                .collect())
        })
    }

    /// Gives every input that spends one of this wallet's coins, and every
    /// output that pays it, the data a signer needs, from the wallet's own
    /// database: the previous transaction and output, the key origins and
    /// the witness script. A PSBT that comes back from someone else (a
    /// payjoin receiver) may have lost them, and a hardware signer cannot
    /// recognise its own coins or change without them. Inputs that are not
    /// this wallet's are left exactly as they are.
    pub fn restore_own_psbt_data(&self, psbt: &mut Psbt) -> Result<(), TemplarError> {
        use bdk_wallet::miniscript::psbt::PsbtExt;

        for i in 0..psbt.unsigned_tx.input.len() {
            let outpoint = psbt.unsigned_tx.input[i].previous_output;
            let Some(utxo) = self.own_utxo(&outpoint) else {
                continue;
            };
            let input = self
                .wallet
                .get_psbt_input(utxo, None, false)
                .map_err(|e| BitcoinError::PsbtError(format!("Input {i}: {e}")))?;
            psbt.inputs[i] = input;
        }
        for i in 0..psbt.unsigned_tx.output.len() {
            let script = psbt.unsigned_tx.output[i].script_pubkey.clone();
            let Some((keychain, child)) = self.wallet.derivation_of_spk(script) else {
                continue;
            };
            let descriptor = self
                .wallet
                .public_descriptor(keychain)
                .at_derivation_index(child)
                .map_err(|e| BitcoinError::PsbtError(format!("Output {i}: {e}")))?;
            psbt.update_output_with_descriptor(i, &descriptor)
                .map_err(|e| BitcoinError::PsbtError(format!("Output {i}: {e:?}")))?;
        }
        Ok(())
    }

    /// Manual coin control must not build a double-spend: a coin the wallet
    /// knows as spent is refused by name.
    fn reject_spent(&self, outpoints: &[OutPoint]) -> Result<(), TemplarError> {
        for op in outpoints {
            if self.own_utxo(op).is_some_and(|utxo| utxo.is_spent) {
                return Err(
                    BitcoinError::TxBuildFailed(format!("Coin {op} is already spent")).into(),
                );
            }
        }
        Ok(())
    }

    /// Parses `"txid:vout"` strings into outpoints.
    pub fn parse_outpoints(outpoints: &[String]) -> Result<Vec<OutPoint>, TemplarError> {
        let mut parsed = Vec::with_capacity(outpoints.len());
        for op in outpoints {
            let (txid_str, vout_str) = op
                .rsplit_once(':')
                .ok_or_else(|| BitcoinError::TxBuildFailed(format!("Invalid outpoint: {op}")))?;
            let txid = Txid::from_str(txid_str)
                .map_err(|e| BitcoinError::TxBuildFailed(format!("Invalid txid in {op}: {e}")))?;
            let vout: u32 = vout_str
                .parse()
                .map_err(|e| BitcoinError::TxBuildFailed(format!("Invalid vout in {op}: {e}")))?;
            parsed.push(OutPoint { txid, vout });
        }
        Ok(parsed)
    }

    /// Extracts the concrete inputs and outputs of an unsigned PSBT for
    /// review display. Inputs carry their outpoint and previous value;
    /// outputs are flagged as change when the script belongs to this wallet
    /// *and* the user did not ask to pay it — `recipients` lists the addresses
    /// explicitly entered in the send form, so paying yourself still reads as
    /// a recipient rather than change.
    /// OP_RETURN / non-address scripts render as a readable placeholder.
    pub fn preview_psbt_io(
        &self,
        psbt: &Psbt,
        recipients: &[String],
    ) -> (Vec<TxPreviewIo>, Vec<TxPreviewIo>) {
        let addr_of = |script: &Script| -> String {
            Address::from_script(script, self.network())
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "(non-address script)".to_string())
        };

        let inputs = psbt
            .unsigned_tx
            .input
            .iter()
            .zip(psbt.inputs.iter())
            .map(|(txin, pin)| {
                // Same resolution as the signer and the inspector: a preview
                // must never quote an amount the signature will not commit to.
                let (address, amount) = crate::bitcoin::psbt::resolve_prevout(txin, pin)
                    .0
                    .map(|u| (addr_of(&u.script_pubkey), u.value.to_sat()))
                    .unwrap_or_else(|| ("(unknown)".to_string(), 0));
                TxPreviewIo {
                    outpoint: Some(txin.previous_output.to_string()),
                    address,
                    amount_sats: amount,
                    is_change: false,
                }
            })
            .collect();

        let outputs = psbt
            .unsigned_tx
            .output
            .iter()
            .map(|o| {
                let address = addr_of(&o.script_pubkey);
                // Paying one of your own addresses on purpose (e.g. steering a
                // MAX output back to the wallet) is a recipient, not change.
                let requested = recipients.iter().any(|r| r == &address);
                TxPreviewIo {
                    outpoint: None,
                    amount_sats: o.value.to_sat(),
                    is_change: !requested && self.is_mine(&o.script_pubkey),
                    address,
                }
            })
            .collect();

        (inputs, outputs)
    }

    /// Builds an unsigned consolidation transaction: spends exactly the given
    /// UTXOs (each formatted `"txid:vout"`) and drains them (minus fee) into a
    /// single output at `recipient`.
    ///
    /// Uses `manually_selected_only` + `drain_to` so there is no change output —
    /// the whole selected value lands in one UTXO at the destination address.
    pub fn create_consolidation_tx(
        &mut self,
        recipient: &str,
        fee_rate: f32,
        outpoints: &[String],
        frozen: &BTreeSet<String>,
    ) -> Result<Psbt, TemplarError> {
        if outpoints.len() < 2 {
            return Err(BitcoinError::TxBuildFailed(
                "Select at least 2 UTXOs to consolidate".into(),
            )
            .into());
        }
        if let Some(op) = first_frozen(outpoints, frozen) {
            return Err(BitcoinError::FrozenCoin(op).into());
        }

        let selected_utxos = Self::parse_outpoints(outpoints)?;

        let address = Address::from_str(recipient)
            .map_err(|e| BitcoinError::TxBuildFailed(format!("Invalid address: {e}")))?
            .require_network(self.network())
            .map_err(|e| BitcoinError::TxBuildFailed(format!("Wrong network: {e}")))?;

        let fee_rate = checked_fee_rate(fee_rate)?;
        self.reject_spent(&selected_utxos)?;
        let mut b = self.builder();
        b.add_utxos(&selected_utxos)
            .map_err(|e| BitcoinError::TxBuildFailed(format!("UTXO selection failed: {e}")))?;
        b.manually_selected_only();
        b.drain_to(address.script_pubkey());
        b.fee_rate(fee_rate);
        let psbt = b
            .finish()
            .map_err(|e| BitcoinError::TxBuildFailed(e.to_string()))?;
        refuse_frozen_inputs(&psbt, frozen)?;
        reject_absurd_fee(&psbt, Some(built_fee(&psbt)?))?;
        self.persist()?;
        Ok(psbt)
    }

    /// Both keychains' signers, for BDK's signing pass.
    fn signers(&self) -> [&SignersContainer; 2] {
        [&self.signers.external, &self.signers.internal]
    }

    /// Signs a PSBT with the wallet's software key(s), and finalizes it
    /// when every input is then complete (the return value).
    pub fn sign(&self, psbt: &mut Psbt) -> Result<bool, TemplarError> {
        self.wallet
            .sign_with_signers(psbt, &self.signers(), SignOptions::default())
            .map_err(|e| BitcoinError::SigningFailed(e.to_string()).into())
    }

    /// Signs a payjoin proposal for an Original this wallet sent, and
    /// finalizes it when every input is then complete (the return value).
    ///
    /// The receiver's coins carry only their witness UTXO (BIP 78), which
    /// BDK refuses to sign beside unless told to trust it. A segwit v0
    /// signature commits to the amount of the coin it signs only, so a
    /// false amount on the receiver's coin cannot move this wallet's money;
    /// this wallet's own coins must match its own record of them.
    pub fn sign_payjoin_proposal(&self, psbt: &mut Psbt) -> Result<bool, TemplarError> {
        let fail = |why: String| TemplarError::from(BitcoinError::SigningFailed(why));
        for (txin, input) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
            let coin = txin.previous_output;
            let Some(own) = self.own_utxo(&coin) else {
                continue;
            };
            let from_parent = input.non_witness_utxo.as_ref().map(|parent| {
                parent.compute_txid() == coin.txid
                    && parent.output.get(coin.vout as usize) == Some(&own.txout)
            });
            let described = match (from_parent, &input.witness_utxo) {
                (Some(false), _) | (None, None) => false,
                (_, Some(txout)) => *txout == own.txout,
                (Some(true), None) => true,
            };
            if !described {
                return Err(fail(format!(
                    "the proposal describes coin {coin} differently from this wallet"
                )));
            }
        }
        self.wallet
            .sign_with_signers(
                psbt,
                &self.signers(),
                SignOptions {
                    trust_witness_utxo: true,
                    ..Default::default()
                },
            )
            .map_err(|e| fail(e.to_string()))
    }

    /// Signs and finalizes `coin`, the one input of this wallet in a payjoin
    /// proposal it received, and nothing else: every other input must be a
    /// coin this wallet does not know, and is left untouched (the sender
    /// signs it). The proposal carries only the coin's witness UTXO, which a
    /// segwit v0 signature commits to; it must match the wallet's own
    /// record of the coin, unspent.
    pub fn sign_payjoin_input(&self, psbt: &mut Psbt, coin: &OutPoint) -> Result<(), TemplarError> {
        let fail = |why: String| TemplarError::from(BitcoinError::SigningFailed(why));
        let index = psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == *coin)
            .ok_or_else(|| fail(format!("the proposal does not spend coin {coin}")))?;
        let utxo = self
            .own_utxo(coin)
            .filter(|u| !u.is_spent)
            .ok_or_else(|| fail(format!("coin {coin} is not an unspent coin of this wallet")))?;
        if psbt.inputs[index].witness_utxo.as_ref() != Some(&utxo.txout) {
            return Err(fail(format!(
                "the proposal describes coin {coin} differently from this wallet"
            )));
        }
        if let Some(other) = psbt
            .unsigned_tx
            .input
            .iter()
            .enumerate()
            .find(|(i, txin)| *i != index && self.own_utxo(&txin.previous_output).is_some())
        {
            return Err(fail(format!(
                "input {} also spends a coin of this wallet",
                other.0
            )));
        }
        let before = psbt.inputs.clone();
        self.wallet
            .sign_with_signers(
                psbt,
                &self.signers(),
                SignOptions {
                    trust_witness_utxo: true,
                    ..Default::default()
                },
            )
            .map_err(|e| fail(e.to_string()))?;
        let input = &psbt.inputs[index];
        if input.final_script_witness.is_none() {
            return Err(fail(format!("coin {coin} could not be signed")));
        }
        let others_untouched = before
            .iter()
            .zip(&psbt.inputs)
            .enumerate()
            .all(|(i, (a, b))| i == index || a == b);
        if !others_untouched {
            return Err(fail("signing changed another party's input".into()));
        }
        Ok(())
    }

    /// Signs a PSBT with the wallet's embedded key(s) WITHOUT attempting
    /// finalization.
    ///
    /// The co-sign flow needs `partial_sigs` and `witness_script` to survive
    /// the pass: BDK's finalizer strips them (per BIP-174) the moment the
    /// threshold is met, which would hide the signature count from the UI and
    /// from later signers. Finalization happens exactly once, in
    /// [`Self::finalize_external`], right before broadcast.
    /// `trust_witness_utxo` because externally created PSBTs (Sparrow, other
    /// coordinators) often carry only the witness UTXO.
    pub fn sign_no_finalize(&self, psbt: &mut Psbt) -> Result<(), TemplarError> {
        self.wallet
            .sign_with_signers(
                psbt,
                &self.signers(),
                SignOptions {
                    try_finalize: false,
                    trust_witness_utxo: true,
                    ..Default::default()
                },
            )
            .map(|_| ())
            .map_err(|e| BitcoinError::SigningFailed(e.to_string()).into())
    }

    /// Finalize a PSBT signed by a hardware wallet or air-gap device and extract
    /// the ready-to-broadcast transaction.
    ///
    /// A watch-only wallet holds no keys to sign with, so the signatures in
    /// `partial_sigs` come from the device; BDK's miniscript satisfier turns
    /// them into each input's final witness.
    pub fn finalize_external(&self, psbt: &mut Psbt) -> Result<Transaction, TemplarError> {
        // Fail fast with a clear message if the device returned no signatures at all.
        let total_sigs: usize = psbt.inputs.iter().map(|i| i.partial_sigs.len()).sum();
        let already_final = psbt
            .inputs
            .iter()
            .all(|i| i.final_script_witness.is_some() || i.final_script_sig.is_some());
        if total_sigs == 0 && !already_final {
            return Err(BitcoinError::SigningFailed(
                "No signatures in the PSBT — the hardware wallet did not sign. \
                 Check that the Bitcoin Testnet app is open on the device and try again."
                    .into(),
            )
            .into());
        }

        // If the device (via HWI) already finalized every input, trust its witness and
        // extract directly — exactly what the egui app does. Re-running BDK's
        // finalize_psbt here would rebuild the witness from the watch-only descriptor and
        // can produce a wrong pubkey ("Witness program hash mismatch") that overwrites the
        // device's correct one. Only fall through to BDK finalize when inputs are NOT yet
        // finalized (e.g. an air-gap signer that returned partial_sigs only).
        if already_final {
            return Ok(psbt.clone().extract_tx_unchecked_fee_rate());
        }

        // Let BDK's miniscript satisfier build the final scriptSig / witness from the
        // descriptor + partial_sigs. This is correct for every script type the wallet
        // can hold (legacy P2PKH, nested P2SH-P2WPKH, native P2WPKH, P2WSH multisig),
        // unlike a hand-rolled witness which only ever works for one of them.
        let finished = self
            .wallet
            .finalize_psbt(
                psbt,
                SignOptions {
                    trust_witness_utxo: true,
                    ..Default::default()
                },
            )
            .map_err(|e| BitcoinError::SigningFailed(format!("Finalize failed: {e}")))?;

        if !finished {
            return Err(BitcoinError::SigningFailed(
                "Could not finalize the transaction — the signature does not satisfy the \
                 wallet's spending policy (wrong device, account, or descriptor)."
                    .into(),
            )
            .into());
        }

        Ok(psbt.clone().extract_tx_unchecked_fee_rate())
    }

    /// Broadcasts a signed transaction, and records it in the wallet's
    /// history as unconfirmed, so the balance and the activity show it
    /// before the next sync does.
    pub fn broadcast(&mut self, tx: Transaction) -> Result<Txid, TemplarError> {
        electrum_for(&self.backend)?
            .transaction_broadcast(&tx)
            .map_err(|e| BitcoinError::BroadcastFailed(e.to_string()))?;
        let txid = tx.compute_txid();
        self.record_sent(tx);
        Ok(txid)
    }

    /// Records `tx`, just sent, in the wallet's history as unconfirmed:
    /// the coins it spends are spent and its change is there before the
    /// next sync shows it. It replaces any unconfirmed transaction of the
    /// history that spends one of its coins (an RBF, a cancellation, a
    /// payjoin over its Original): it is marked seen after each of them,
    /// even within the same second.
    pub fn record_sent(&mut self, tx: Transaction) {
        let txid = tx.compute_txid();
        let graph = self.wallet.tx_graph();
        let newest_conflict = graph
            .direct_conflicts(&tx)
            .filter_map(|(_, other)| graph.get_tx_node(other)?.last_seen)
            .max();
        let seen = unix_now().max(newest_conflict.map_or(0, |s| s.saturating_add(1)));
        self.wallet.apply_unconfirmed_txs([(tx, seen)]);
        // The network already has it: a failed save only means the next
        // sync brings it in.
        if let Err(e) = self.persist() {
            eprintln!("[bitcoin] sent transaction {txid} not saved to the wallet: {e}");
        }
    }

    /// Fetches an arbitrary testnet transaction directly from the configured
    /// Electrum server. Cross-chain swaps use this to verify the counterparty's
    /// HTLC funding output instead of trusting localhost coordinator state.
    pub fn fetch_transaction(&self, txid: &Txid) -> Result<Option<Transaction>, TemplarError> {
        electrum_for(&self.backend)?
            .inner
            .transaction_get(txid)
            .map(Some)
            .map_err(|e| BitcoinError::SyncFailed(format!("Fetch transaction: {e}")).into())
    }

    /// Lists all wallet transactions.
    pub fn list_transactions(&self) -> Result<Vec<TransactionDetails>, TemplarError> {
        let this = std::panic::AssertUnwindSafe(self);
        catch_bdk(move || {
            Ok(this
                .wallet
                .transactions()
                .map(|tx| this.details_of(tx))
                .collect())
        })
    }

    /// Offline capability check for an unconfirmed Bitcoin transaction.
    pub fn fee_bump_capabilities(
        &self,
        txid: Txid,
        frozen: &BTreeSet<String>,
    ) -> Result<FeeBumpCapabilities, TemplarError> {
        let details = self
            .get_tx(&txid)
            .ok_or_else(|| BitcoinError::TxBuildFailed("Transaction not found".into()))?;
        let tx = details
            .transaction
            .as_ref()
            .ok_or_else(|| BitcoinError::TxBuildFailed("Raw transaction unavailable".into()))?;
        let vsize = tx.vsize();
        let fee_rate = details
            .fee
            .filter(|_| vsize > 0)
            .map(|fee| fee as f32 / vsize as f32);
        let pending = details.confirmation_time.is_none();
        let replaceable = tx
            .input
            .iter()
            .any(|i| i.sequence.to_consensus_u32() <= 0xFFFF_FFFD);
        // `sent > 0` means the wallet owns at least one input. An incoming
        // transaction may signal RBF, but only its sender can replace it.
        let owns_inputs = details.sent > 0;
        let has_spendable_child = self
            .wallet
            .list_unspent()
            .any(|u| u.outpoint.txid == txid && !frozen.contains(&u.outpoint.to_string()));

        Ok(FeeBumpCapabilities {
            fee_sats: details.fee,
            fee_rate,
            vsize,
            replaceable,
            can_rbf: pending && replaceable && owns_inputs && details.fee.is_some(),
            can_cpfp: pending && has_spendable_child,
            can_cancel: pending && replaceable && owns_inputs && details.fee.is_some(),
        })
    }

    /// Build an ordinary BIP-125 replacement preserving recipients and
    /// raising the fee. BDK enforces the replacement policy and will shrink
    /// change or add an unfrozen wallet input when required.
    pub fn create_rbf_bump(
        &mut self,
        txid: Txid,
        target_fee_rate: f32,
        frozen: &BTreeSet<String>,
    ) -> Result<FeeBumpPlan, TemplarError> {
        let target = checked_fee_rate(target_fee_rate)?;
        let caps = self.fee_bump_capabilities(txid, frozen)?;
        if !caps.can_rbf {
            return Err(BitcoinError::TxBuildFailed(
                "This transaction cannot be fee-bumped with RBF".into(),
            )
            .into());
        }
        let old_fee = caps.fee_sats.expect("can_rbf requires a known fee");
        let old_rate = caps.fee_rate.expect("can_rbf requires a known fee rate");
        require_higher_fee_rate(target_fee_rate, old_rate)?;
        let unspendable = Self::parse_outpoints(&frozen.iter().cloned().collect::<Vec<_>>())?;

        let mut builder = self
            .wallet
            .build_fee_bump(txid)
            .map_err(|e| BitcoinError::TxBuildFailed(format!("RBF unavailable: {e}")))?;
        builder.fee_rate(target);
        if !unspendable.is_empty() {
            builder.unspendable(unspendable);
        }
        let psbt = builder.finish().map_err(|e| build_error(e, frozen))?;
        refuse_frozen_inputs(&psbt, frozen)?;
        let new_fee = built_fee(&psbt)?;
        reject_absurd_fee(&psbt, Some(new_fee))?;
        self.persist()?;
        let new_vsize = vsize_from_target(new_fee, target_fee_rate);

        Ok(FeeBumpPlan {
            psbt,
            method: "rbf",
            old_fee_sats: old_fee,
            old_fee_rate: old_rate,
            old_vsize: caps.vsize,
            new_fee_sats: new_fee,
            new_fee_rate: new_fee as f32 / new_vsize as f32,
            new_vsize_est: new_vsize,
            effective_fee_rate: new_fee as f32 / new_vsize as f32,
        })
    }

    /// Build a BIP-125 cancellation: spend every original wallet input back
    /// to one internal address. It is a race, not a deletion; whichever valid
    /// transaction confirms first wins.
    pub fn create_rbf_cancel(
        &mut self,
        txid: Txid,
        target_fee_rate: f32,
        frozen: &BTreeSet<String>,
    ) -> Result<FeeBumpPlan, TemplarError> {
        checked_fee_rate(target_fee_rate)?;
        let caps = self.fee_bump_capabilities(txid, frozen)?;
        if !caps.can_cancel {
            return Err(BitcoinError::TxBuildFailed(
                "This transaction cannot be cancelled with RBF".into(),
            )
            .into());
        }
        let old_fee = caps.fee_sats.expect("can_cancel requires a known fee");
        let old_rate = caps.fee_rate.expect("can_cancel requires a known fee rate");
        require_higher_fee_rate(target_fee_rate, old_rate)?;
        let original = self
            .get_tx(&txid)
            .and_then(|d| d.transaction)
            .ok_or_else(|| BitcoinError::TxBuildFailed("Transaction not found".into()))?;
        let destination = last_unused(&mut self.wallet, KeychainKind::Internal).script_pubkey();
        let built = self.build_cancel(
            &original,
            Some(txid),
            old_fee,
            caps.vsize,
            Some(target_fee_rate),
            destination,
            frozen,
        )?;
        let actual_rate = built.fee_sats as f32 / built.vsize as f32;

        Ok(FeeBumpPlan {
            psbt: built.psbt,
            method: "cancel",
            old_fee_sats: old_fee,
            old_fee_rate: old_rate,
            old_vsize: caps.vsize,
            new_fee_sats: built.fee_sats,
            new_fee_rate: actual_rate,
            new_vsize_est: built.vsize,
            effective_fee_rate: actual_rate,
        })
    }

    /// Builds the transaction that voids `replaced`: a signed transaction
    /// spending coins of this wallet that may already be on the network but
    /// is not in the wallet's history (a payjoin Original the receiver
    /// holds). Every input of `replaced`, and nothing else, goes to one
    /// unused internal address that `replaced` does not pay, at
    /// `target_fee_rate` (absent: the least that replaces it), never below
    /// [`cancel_floor`]. `replaced_fee` is what `replaced` pays. Refuses a
    /// rate not above `replaced`'s, a frozen input, an input that is not a
    /// coin of this wallet, and an absurd fee.
    pub fn create_void(
        &mut self,
        replaced: &Transaction,
        replaced_fee: u64,
        target_fee_rate: Option<f32>,
        frozen: &BTreeSet<String>,
    ) -> Result<CancelBuild, TemplarError> {
        let replaced_vsize = replaced.vsize();
        if let Some(target) = target_fee_rate {
            checked_fee_rate(target)?;
            require_higher_fee_rate(target, replaced_fee as f32 / replaced_vsize.max(1) as f32)?;
        }
        let paid: BTreeSet<_> = replaced.output.iter().map(|o| &o.script_pubkey).collect();
        let mut destination = last_unused(&mut self.wallet, KeychainKind::Internal).script_pubkey();
        if paid.contains(&destination) {
            // The replaced transaction's own change: not in the history, so
            // BDK still counts it unused.
            destination = self
                .wallet
                .reveal_next_address(KeychainKind::Internal)
                .script_pubkey();
        }
        // A payjoin Original the receiver broadcast may have reached the
        // history with a sync: its inputs are then spent, by it.
        let txid = replaced.compute_txid();
        let in_history = self.wallet.get_tx(txid).map(|_| txid);
        self.build_cancel(
            replaced,
            in_history,
            replaced_fee,
            replaced_vsize,
            target_fee_rate,
            destination,
            frozen,
        )
    }

    /// A BIP-125 cancellation of `replaced` (which paid `replaced_fee` for
    /// `replaced_vsize` vB): its inputs, all coins of this wallet and none
    /// frozen, drained to `destination` at `target_fee_rate` (absent: the
    /// replaced rate, raised to the floor), never below [`cancel_floor`].
    /// `in_history`: `replaced`'s txid when the wallet has it in its
    /// history (its inputs are then spent, by it).
    #[allow(clippy::too_many_arguments)]
    fn build_cancel(
        &mut self,
        replaced: &Transaction,
        in_history: Option<Txid>,
        replaced_fee: u64,
        replaced_vsize: usize,
        target_fee_rate: Option<f32>,
        destination: ScriptBuf,
        frozen: &BTreeSet<String>,
    ) -> Result<CancelBuild, TemplarError> {
        let inputs: Vec<_> = replaced.input.iter().map(|i| i.previous_output).collect();
        for outpoint in &inputs {
            let coin = self.own_utxo(outpoint).ok_or_else(|| {
                BitcoinError::TxBuildFailed(format!(
                    "Cannot cancel: input {outpoint} is not controlled by this wallet"
                ))
            })?;
            if !self.is_mine(&coin.txout.script_pubkey) {
                return Err(BitcoinError::TxBuildFailed(format!(
                    "Cannot cancel: input {outpoint} is not controlled by this wallet"
                ))
                .into());
            }
        }
        let input_names: Vec<String> = inputs.iter().map(ToString::to_string).collect();
        if let Some(op) = first_frozen(&input_names, frozen) {
            return Err(BitcoinError::FrozenCoin(op).into());
        }

        // A first build at the replaced fee gives the cancellation its
        // shape; its signed size comes from the wallet's descriptors (from
        // above, whatever the fee). An absolute fee, not a rate: BDK holds
        // a replacement built from its history to a rate at least 1 sat/vB
        // above the replaced one, and the floor below is the rule here.
        let (first, first_fee) = self.build_selected_drain(
            &inputs,
            in_history,
            destination.clone(),
            None,
            Some(replaced_fee),
            frozen,
        )?;
        let estimate = self
            .signed_weight_estimate(&first)
            .map(|(weight, _)| weight.div_ceil(4) as usize)
            .ok_or_else(|| {
                BitcoinError::TxBuildFailed("Cannot estimate the cancellation's size".into())
            })?;
        // The final absolute fee also satisfies the default 1 sat/vB
        // incremental relay policy, even when the cancellation is smaller
        // than the original payment.
        let floor = cancel_floor(replaced_fee, replaced_vsize, estimate);
        let requested =
            target_fee_rate.map_or(0, |rate| ((rate as f64) * estimate as f64).ceil() as u64);
        let final_fee = requested.max(floor);
        let (psbt, new_fee) = if final_fee > first_fee {
            self.build_selected_drain(
                &inputs,
                in_history,
                destination,
                None,
                Some(final_fee),
                frozen,
            )?
        } else {
            (first, first_fee)
        };
        Ok(CancelBuild {
            psbt,
            fee_sats: new_fee,
            vsize: estimate,
            min_fee_sats: floor,
        })
    }

    /// Build a child transaction paying enough fee for the parent+child
    /// package to reach `target_fee_rate`.
    pub fn create_cpfp_bump(
        &mut self,
        txid: Txid,
        target_fee_rate: f32,
        frozen: &BTreeSet<String>,
    ) -> Result<FeeBumpPlan, TemplarError> {
        checked_fee_rate(target_fee_rate)?;
        let caps = self.fee_bump_capabilities(txid, frozen)?;
        if !caps.can_cpfp {
            return Err(BitcoinError::TxBuildFailed(
                "CPFP needs an unspent output from this transaction".into(),
            )
            .into());
        }
        let details = self
            .get_tx(&txid)
            .ok_or_else(|| BitcoinError::TxBuildFailed("Transaction not found".into()))?;
        let parent = details
            .transaction
            .as_ref()
            .ok_or_else(|| BitcoinError::TxBuildFailed("Raw transaction unavailable".into()))?;
        let parent_fee = match details.fee {
            Some(fee) => fee,
            None => transaction_fee_from_electrum(parent, &self.backend)?,
        };
        let old_rate = parent_fee as f32 / caps.vsize as f32;
        require_higher_fee_rate(target_fee_rate, old_rate)?;

        // Largest child output gives the package the best chance of covering
        // its fee without consuming another independent wallet coin.
        let coin = self
            .wallet
            .list_unspent()
            .filter(|u| u.outpoint.txid == txid && !frozen.contains(&u.outpoint.to_string()))
            .max_by_key(|u| u.txout.value)
            .ok_or_else(|| {
                BitcoinError::TxBuildFailed(
                    "CPFP needs an unfrozen, unspent output from this transaction".into(),
                )
            })?;
        let destination = last_unused(&mut self.wallet, KeychainKind::Internal).script_pubkey();
        let inputs = [coin.outpoint];

        // First pass estimates the signed child size. Second pass prices the
        // whole package, not just the child, which is the point of CPFP.
        let (first, first_fee) = self.build_selected_drain(
            &inputs,
            None,
            destination.clone(),
            Some(target_fee_rate),
            None,
            frozen,
        )?;
        let child_vsize = vsize_from_target(first_fee, target_fee_rate);
        let package_vsize = caps.vsize.saturating_add(child_vsize);
        let package_target = ((target_fee_rate as f64) * package_vsize as f64).ceil() as u64;
        let required_child_fee = package_target
            .saturating_sub(parent_fee)
            .max(((MIN_FEE_RATE_SAT_VB as f64) * child_vsize as f64).ceil() as u64);
        let (psbt, child_fee) = if required_child_fee != first_fee {
            self.build_selected_drain(
                &inputs,
                None,
                destination,
                None,
                Some(required_child_fee),
                frozen,
            )?
        } else {
            (first, first_fee)
        };
        let child_rate = child_fee as f32 / child_vsize as f32;
        let package_rate = (parent_fee + child_fee) as f32 / package_vsize as f32;

        Ok(FeeBumpPlan {
            psbt,
            method: "cpfp",
            old_fee_sats: parent_fee,
            old_fee_rate: old_rate,
            old_vsize: caps.vsize,
            new_fee_sats: child_fee,
            new_fee_rate: child_rate,
            new_vsize_est: child_vsize,
            effective_fee_rate: package_rate,
        })
    }

    /// Spends exactly `inputs` to `destination`, at a fee rate or an
    /// absolute fee. `replacing`: the transaction of the wallet's history
    /// that already spends them, which this one replaces (BDK then builds
    /// on that transaction's inputs and holds the result to the replacement
    /// rules: a higher fee and fee rate).
    fn build_selected_drain(
        &mut self,
        inputs: &[OutPoint],
        replacing: Option<Txid>,
        destination: ScriptBuf,
        fee_rate: Option<f32>,
        absolute_fee: Option<u64>,
        frozen: &BTreeSet<String>,
    ) -> Result<(Psbt, u64), TemplarError> {
        let names: Vec<String> = inputs.iter().map(ToString::to_string).collect();
        if let Some(op) = first_frozen(&names, frozen) {
            return Err(BitcoinError::FrozenCoin(op).into());
        }
        let fee = match (fee_rate, absolute_fee) {
            (Some(rate), None) => Ok(checked_fee_rate(rate)?),
            (None, Some(fee)) => Err(Amount::from_sat(fee)),
            _ => {
                return Err(
                    BitcoinError::TxBuildFailed("Choose exactly one fee policy".into()).into(),
                )
            }
        };
        let mut builder = match replacing {
            Some(txid) => {
                let mut b = self
                    .wallet
                    .build_fee_bump(txid)
                    .map_err(|e| BitcoinError::TxBuildFailed(format!("RBF unavailable: {e}")))?;
                // The replaced payment's recipients are dropped: everything
                // goes to `destination`.
                b.set_recipients(Vec::new());
                b
            }
            None => {
                let mut b = self.builder();
                b.add_utxos(inputs).map_err(|e| {
                    BitcoinError::TxBuildFailed(format!("UTXO selection failed: {e}"))
                })?;
                b
            }
        };
        builder.manually_selected_only().drain_to(destination);
        match fee {
            Ok(rate) => builder.fee_rate(rate),
            Err(fee) => builder.fee_absolute(fee),
        };
        let psbt = builder.finish().map_err(|e| build_error(e, frozen))?;
        let spent: BTreeSet<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect();
        if spent != inputs.iter().copied().collect() {
            return Err(BitcoinError::TxBuildFailed(
                "The transaction does not spend exactly the coins it replaces".into(),
            )
            .into());
        }
        refuse_frozen_inputs(&psbt, frozen)?;
        let fee = built_fee(&psbt)?;
        reject_absurd_fee(&psbt, Some(fee))?;
        self.persist()?;
        Ok((psbt, fee))
    }

    /// Returns the current sync tip block height, or 0 if never synced.
    pub fn get_tip_height(&self) -> u32 {
        self.wallet.latest_checkpoint().height()
    }

    /// Returns all external-keychain addresses that have received funds (received_sats > 0).
    pub fn list_received_external_addresses(
        &self,
    ) -> Result<Vec<(String, u32, u64)>, TemplarError> {
        let this = std::panic::AssertUnwindSafe(self);
        catch_bdk(move || {
            let mut received_per_addr: std::collections::HashMap<String, (u32, u64)> =
                std::collections::HashMap::new();

            for tx in this.wallet.transactions() {
                for output in &tx.tx_node.tx.output {
                    if let Some((KeychainKind::External, index)) =
                        this.wallet.derivation_of_spk(output.script_pubkey.clone())
                    {
                        let addr = Address::from_script(&output.script_pubkey, this.network())
                            .map(|a| a.to_string())
                            .unwrap_or_else(|_| format!("index-{index}"));

                        let entry = received_per_addr.entry(addr).or_insert((index, 0));
                        entry.0 = index;
                        entry.1 += output.value.to_sat();
                    }
                }
            }

            let mut result: Vec<(String, u32, u64)> = received_per_addr
                .into_iter()
                .filter(|(_, (_, sats))| *sats > 0)
                .map(|(addr, (idx, sats))| (addr, idx, sats))
                .collect();
            result.sort_by_key(|(_, idx, _)| *idx);
            Ok(result)
        })
    }

    /// Derives the Liquid CT descriptor from the wallet's mnemonic.
    pub fn derive_liquid_descriptor(
        &self,
        mnemonic_str: &str,
    ) -> Result<LiquidDerivationInfo, TemplarError> {
        crate::derivation::derive_liquid_descriptor(mnemonic_str)
    }

    // ── Internal helpers ─────────────────────────────────────────────────────

    /// Extracts public info (xpub, fingerprint, path) from a descriptor string.
    pub fn pub_info_from_descriptor(
        desc: &str,
        cosigner_xpubs: &[String],
    ) -> Option<WalletPubInfo> {
        let clean = desc.split('#').next()?.trim();
        let inner = clean.split('[').nth(1)?;
        let fp = inner.split('/').next()?;
        let after = inner.split(']').nth(1)?;
        let xpub = after.split('/').next()?;
        let path_part = inner.split(']').next()?;
        let path_str = path_part
            .split_once('/')
            .map(|(_, p)| format!("m/{}", p))
            .unwrap_or_else(|| "unknown".to_string());

        Some(WalletPubInfo {
            xpub: xpub.to_string(),
            zpub: None,
            receive_descriptor: clean.to_string(),
            fingerprint: fp.to_string(),
            derivation_path: path_str,
            cosigner_xpubs: cosigner_xpubs.to_vec(),
        })
    }

    /// Replaces the local xpub in a multisig descriptor with the xprv
    /// derived from the given mnemonic, enabling software signing.
    pub fn multisig_descriptors_with_signing_key(
        mnemonic_str: &str,
        setup: &MultisigSetupInfo,
        recv_desc: &str,
        change_desc: &str,
    ) -> Result<(String, String, String), TemplarError> {
        let (r, c, fps) = Self::multisig_descriptors_with_signing_keys(
            &[mnemonic_str.to_string()],
            setup,
            recv_desc,
            change_desc,
        )?;
        Ok((r, c, fps.into_iter().next().unwrap_or_default()))
    }

    /// Replaces each matching cosigner xpub in a multisig descriptor with the
    /// xprv derived from the corresponding mnemonic. The wallet then signs
    /// with every embedded key in one pass (its signers hold every
    /// descriptor private key).
    ///
    /// Each xprv is derived along the keyorigin path of its cosigner entry
    /// and checked against the entry's xpub, so the signing descriptor
    /// produces exactly the addresses the co-signers compute from the xpubs.
    /// Returns the descriptors plus the fingerprints of the local keys.
    pub fn multisig_descriptors_with_signing_keys(
        mnemonics: &[String],
        setup: &MultisigSetupInfo,
        recv_desc: &str,
        change_desc: &str,
    ) -> Result<(String, String, Vec<String>), TemplarError> {
        let network = NetworkKind::Test;
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();

        let mut recv_sign = recv_desc.to_string();
        let mut change_sign = change_desc.to_string();
        let mut fingerprints: Vec<String> = Vec::with_capacity(mnemonics.len());

        for mnemonic_str in mnemonics {
            let mnemonic = Mnemonic::parse(mnemonic_str.trim())
                .map_err(|e| BitcoinError::InvalidMnemonic(e.to_string()))?;
            let xkey: ExtendedKey = mnemonic
                .into_extended_key()
                .map_err(|e| BitcoinError::InvalidMnemonic(e.to_string()))?;
            let master: Xpriv = xkey
                .into_xprv(network)
                .ok_or_else(|| BitcoinError::InvalidMnemonic("Failed to derive xprv".into()))?;
            let fp = format!("{}", master.fingerprint(&secp));

            if fingerprints.contains(&fp) {
                return Err(BitcoinError::InvalidDescriptor(format!(
                    "Duplicate local key: fingerprint {fp} appears twice"
                ))
                .into());
            }

            let local_xpub = setup
                .xpubs
                .iter()
                .find(|x| {
                    x.starts_with(&format!("[{}/", fp)) || x.starts_with(&format!("[{}]", fp))
                })
                .ok_or_else(|| {
                    BitcoinError::InvalidDescriptor(format!(
                        "No xpub found for local fingerprint {}. \
                         Make sure you added your xpub as one of the cosigners.",
                        fp
                    ))
                })?;

            // Keyorigin entry: `[fp/48'/1'/0'/2']tpub…` → origin path + xpub.
            let (origin, xpub_str) = local_xpub
                .strip_prefix('[')
                .and_then(|s| s.split_once(']'))
                .ok_or_else(|| {
                    BitcoinError::InvalidDescriptor(format!(
                        "Cosigner key is not in [fingerprint/path]xpub form: {local_xpub}"
                    ))
                })?;
            let path_str = origin
                .split_once('/')
                .map(|(_, p)| p.to_string())
                .unwrap_or_else(|| "48'/1'/0'/2'".to_string());
            let path = DerivationPath::from_str(&format!("m/{path_str}")).map_err(|e| {
                BitcoinError::InvalidDescriptor(format!("Bad keyorigin path {path_str}: {e}"))
            })?;

            // Derive to the keyorigin path — the embedded private key must be
            // the exact counterpart of the shared xpub or the signing wallet
            // would derive different addresses than the co-signers.
            let derived = master.derive_priv(&secp, &path).map_err(|e| {
                BitcoinError::InvalidDescriptor(format!("Derivation {path_str} failed: {e}"))
            })?;
            let derived_pub = Xpub::from_priv(&secp, &derived);
            if derived_pub.to_string() != xpub_str {
                return Err(BitcoinError::InvalidDescriptor(format!(
                    "Mnemonic (fingerprint {fp}) does not match the cosigner xpub at {path_str}"
                ))
                .into());
            }

            let xprv_key = format!("[{}/{}]{}", fp, path_str, derived);
            recv_sign = recv_sign.replace(local_xpub.as_str(), &xprv_key);
            change_sign = change_sign.replace(local_xpub.as_str(), &xprv_key);
            fingerprints.push(fp);
        }

        Ok((recv_sign, change_sign, fingerprints))
    }
}

#[cfg(test)]
use serde_json::json;

/// A loopback Electrum server whose chain is `network`'s: it answers
/// `server.version` and `blockchain.block.header` (with that network's
/// genesis header for every height) and refuses the rest. Returns
/// `tcp://127.0.0.1:port`.
#[cfg(test)]
pub(crate) fn mock_electrum(network: Network) -> String {
    use std::io::{BufRead, BufReader, Write};
    let header = bdk_wallet::bitcoin::consensus::encode::serialize_hex(
        &bdk_wallet::bitcoin::blockdata::constants::genesis_block(network).header,
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("tcp://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let header = header.clone();
            std::thread::spawn(move || {
                let mut out = stream.try_clone().unwrap();
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { return };
                    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else {
                        return;
                    };
                    let id = req["id"].clone();
                    let answer = match req["method"].as_str() {
                        Some("server.version") => {
                            json!({"jsonrpc":"2.0","id":id,"result":["mock","1.4"]})
                        }
                        Some("blockchain.block.header") => {
                            json!({"jsonrpc":"2.0","id":id,"result":header})
                        }
                        _ => json!({"jsonrpc":"2.0","id":id,"error":{"code":-1,"message":"no"}}),
                    };
                    if writeln!(out, "{answer}").is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{BlockHash, CompressedPublicKey, Sequence, TxIn, TxOut, Witness};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxUpdate};
    use bdk_wallet::Wallet;
    use std::sync::Arc;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                           abandon abandon abandon about";

    /// A cancellation pays the replaced fee plus 1 sat/vB of its own size,
    /// and more per vbyte than the replaced transaction.
    #[test]
    fn a_cancellation_floor_beats_both_bip125_rules() {
        // Smaller than the replaced one: the increment decides.
        assert_eq!(cancel_floor(282, 141, 110), 282 + 110);
        // Larger: the rate decides (10 000 sat over 100 vB = 100 sat/vB).
        assert_eq!(cancel_floor(10_000, 100, 200), 20_001);
        for (fee, size, vsize) in [(141, 141, 110), (1, 1, 1), (999, 333, 334)] {
            let floor = cancel_floor(fee, size, vsize);
            assert!(floor >= fee + vsize as u64);
            assert!(floor as f64 / vsize as f64 > fee as f64 / size as f64);
        }
        // Never panics on extremes.
        assert_eq!(cancel_floor(u64::MAX, 1, 1), u64::MAX);
        assert_eq!(cancel_floor(0, 0, 0), 1);
    }

    /// Regtest and testnet derive the same scripts: a regtest wallet must
    /// never sync or broadcast through a testnet server (nor the reverse).
    #[test]
    fn a_server_on_another_bitcoin_chain_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let testnet_server = mock_electrum(Network::Testnet);
        let regtest = BitcoinBackend::regtest(&testnet_server);
        let mut w = WalletManager::new_on(&regtest, dir.path(), ABANDON).unwrap();
        let err = w.sync().unwrap_err().to_string();
        assert!(err.contains("not on Bitcoin regtest"), "{err}");
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let err = w.broadcast(tx).unwrap_err().to_string();
        assert!(err.contains("not on Bitcoin regtest"), "{err}");
        // The genesis check itself.
        assert!(require_genesis(Network::Regtest, &genesis_hash_hex(Network::Regtest)).is_ok());
        let err =
            require_genesis(Network::Testnet, &genesis_hash_hex(Network::Regtest)).unwrap_err();
        assert!(err.contains("not on Bitcoin testnet"), "{err}");
    }

    #[test]
    #[ignore = "uses a public Testnet4 Electrum server with a disposable wallet"]
    fn live_testnet4_sync_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let seed = crate::derivation::generate_mnemonic_phrase(12).unwrap();
        let mut wallet = WalletManager::new(dir.path(), &seed).unwrap();
        let address = wallet.get_new_address().unwrap().address;
        wallet.sync().unwrap();
        let tip = wallet.get_tip_height();
        assert!(tip > 0);
        eprintln!("Testnet4 tip: {tip}");
        drop(wallet);
        let mut wallet = WalletManager::new(dir.path(), &seed).unwrap();
        assert_eq!(wallet.get_tip_height(), tip);
        assert_eq!(wallet.get_new_address().unwrap().address, address);
    }

    #[test]
    fn testnet4_refuses_a_testnet3_server_before_sync_or_broadcast() {
        let backend = BitcoinBackend::testnet_with(Some(mock_electrum(Network::Testnet)));
        assert_eq!(backend.network, Network::Testnet4);
        assert_eq!(
            genesis_hash_hex(backend.network),
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
        );
        let dir = tempfile::tempdir().unwrap();
        let mut wallet = WalletManager::new_on(&backend, dir.path(), ABANDON).unwrap();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        for error in [
            wallet.sync().unwrap_err().to_string(),
            wallet.broadcast(tx).unwrap_err().to_string(),
        ] {
            assert!(error.contains("not on Bitcoin testnet4"), "{error}");
        }
    }

    #[test]
    fn testnet_tries_its_servers_in_order_unless_the_environment_names_one() {
        let b = BitcoinBackend::testnet_with(None);
        assert_eq!(b.electrum_urls().collect::<Vec<_>>(), ELECTRUM_URLS);
        assert_eq!(b.electrum_url, "ssl://blackie.c3-soft.com:57010");
        let b = BitcoinBackend::testnet_with(Some("ssl://own.example:50002".into()));
        assert_eq!(
            b.electrum_urls().collect::<Vec<_>>(),
            ["ssl://own.example:50002"]
        );
        assert_eq!(
            BitcoinBackend::regtest("tcp://lab:1")
                .electrum_urls()
                .count(),
            1
        );
    }

    /// A server that does not answer, or answers on another chain, hands
    /// over to the next; with none left, the first one's error is told.
    #[test]
    fn the_next_server_takes_over_when_one_is_unusable() {
        let regtest = mock_electrum(Network::Regtest);
        let backend = BitcoinBackend {
            network: Network::Regtest,
            electrum_url: "tcp://127.0.0.1:1".into(),
            electrum_fallbacks: vec![mock_electrum(Network::Testnet), regtest],
        };
        assert!(electrum_for(&backend).is_ok());
        let dead = BitcoinBackend {
            network: Network::Regtest,
            electrum_url: mock_electrum(Network::Testnet),
            electrum_fallbacks: vec!["tcp://127.0.0.1:1".into()],
        };
        let err = electrum_for(&dead).err().unwrap().to_string();
        assert!(err.contains("not on Bitcoin regtest"), "{err}");
    }

    // 12-word test vectors (BIP39 "abandon…about" and a second fixed phrase).
    const MN_A: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const MN_B: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    // A third phrase, for a wallet that shares a key with another but is not
    // the same wallet.
    const MN_C: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";

    /// Block `height` of the test chain, with a made-up hash.
    pub(crate) fn block(height: u32) -> BlockId {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&height.to_be_bytes());
        hash[31] = 0xb1;
        BlockId {
            height,
            hash: BlockHash::from_byte_array(hash),
        }
    }

    /// Extends the wallet's chain with block `height`.
    pub(crate) fn add_block(wallet: &mut Wallet, height: u32) {
        let chain = wallet.latest_checkpoint().insert(block(height));
        wallet
            .apply_update(Update {
                chain: Some(chain),
                ..Default::default()
            })
            .unwrap();
    }

    /// Adds `tx` to the wallet's history, confirmed in block `height`.
    pub(crate) fn add_confirmed(wallet: &mut Wallet, tx: Transaction, height: u32, time: u64) {
        add_block(wallet, height);
        let txid = tx.compute_txid();
        let mut tx_update = TxUpdate::default();
        tx_update.txs = vec![Arc::new(tx)];
        tx_update.anchors = [(
            ConfirmationBlockTime {
                block_id: block(height),
                confirmation_time: time,
            },
            txid,
        )]
        .into();
        wallet
            .apply_update(Update {
                tx_update,
                ..Default::default()
            })
            .unwrap();
    }

    /// A manager over a wallet kept in memory, for `recv` / `change`.
    fn in_memory(recv: &str, change: &str) -> WalletManager {
        let mut db = WalletDb::open_in_memory().unwrap();
        let wallet = bdk_wallet::Wallet::create(recv.to_string(), change.to_string())
            .network(Network::Testnet4)
            .create_wallet(&mut db)
            .unwrap();
        let signers = Signers::from_descriptors(recv, change).unwrap();
        WalletManager::assemble(
            (wallet, db, signers),
            None,
            None,
            false,
            &BitcoinBackend::testnet_default(),
        )
    }

    /// The software wallet of `mnemonic` (`m/84'/1'/0'`), in memory.
    fn software_in_memory(mnemonic: &str) -> WalletManager {
        let xkey: ExtendedKey = Mnemonic::parse(mnemonic)
            .unwrap()
            .into_extended_key()
            .unwrap();
        let xprv = xkey.into_xprv(NetworkKind::Test).unwrap();
        in_memory(
            &format!("wpkh({xprv}/84'/1'/0'/0/*)"),
            &format!("wpkh({xprv}/84'/1'/0'/1/*)"),
        )
    }

    /// A software wallet in memory, funded offline: one transaction
    /// confirmed at height 100 (the tip is 200) paying `amounts` to its
    /// first receive addresses. Returns the manager and that transaction's
    /// id (output `i` pays `amounts[i]`).
    fn funded_wallet(amounts: &[u64]) -> (WalletManager, Txid) {
        let mut mgr = software_in_memory(MN_A);
        let output = amounts
            .iter()
            .map(|&value| TxOut {
                value: Amount::from_sat(value),
                script_pubkey: mgr
                    .wallet
                    .reveal_next_address(KeychainKind::External)
                    .script_pubkey(),
            })
            .collect::<Vec<_>>();
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output,
        };
        let txid = funding.compute_txid();
        add_confirmed(&mut mgr.wallet, funding, 100, 1_700_000_000);
        add_block(&mut mgr.wallet, 200);
        (mgr, txid)
    }

    fn spent(psbt: &Psbt) -> Vec<String> {
        psbt.unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output.to_string())
            .collect()
    }

    /// A wallet whose history holds one unconfirmed, signed outgoing RBF
    /// payment and its unspent change. No network required.
    fn pending_outgoing_wallet() -> (WalletManager, Txid, ScriptBuf) {
        let (mut mgr, _) = funded_wallet(&[100_000]);
        let payee = Address::from_str(PAYEE)
            .unwrap()
            .require_network(Network::Testnet)
            .unwrap()
            .script_pubkey();
        let mut psbt = mgr
            .create_tx_multi(
                &[(PAYEE.into(), 40_000, false)],
                1.0,
                None,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        assert!(mgr.sign(&mut psbt).unwrap());
        let tx = psbt.extract_tx_unchecked_fee_rate();
        let txid = tx.compute_txid();
        mgr.wallet.apply_unconfirmed_txs([(tx, 1_700_000_100)]);
        (mgr, txid, payee)
    }

    /// BIP173 test vector, valid on testnet.
    const PAYEE: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

    #[test]
    fn pending_outgoing_exposes_rbf_cancel_and_cpfp() {
        let (mgr, txid, _) = pending_outgoing_wallet();
        let caps = mgr.fee_bump_capabilities(txid, &BTreeSet::new()).unwrap();
        assert!(caps.replaceable);
        assert!(caps.can_rbf);
        assert!(caps.can_cancel);
        assert!(caps.can_cpfp);
        assert!(caps.fee_rate.unwrap() >= 0.9);
    }

    #[test]
    fn rbf_preserves_payment_and_increases_fee() {
        let (mut mgr, txid, payee) = pending_outgoing_wallet();
        let plan = mgr.create_rbf_bump(txid, 8.0, &BTreeSet::new()).unwrap();
        assert_eq!(plan.method, "rbf");
        assert!(plan.new_fee_sats > plan.old_fee_sats);
        assert!(plan.effective_fee_rate > plan.old_fee_rate);
        assert!(plan
            .psbt
            .unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey == payee && o.value == Amount::from_sat(40_000)));
        // The replacement keeps the version of what it replaces.
        assert_eq!(plan.psbt.unsigned_tx.version, Version::ONE);
    }

    #[test]
    fn cancel_reuses_inputs_and_pays_only_the_wallet() {
        let (mut mgr, txid, payee) = pending_outgoing_wallet();
        let original_inputs: BTreeSet<_> = mgr
            .get_tx(&txid)
            .unwrap()
            .transaction
            .unwrap()
            .input
            .into_iter()
            .map(|i| i.previous_output)
            .collect();
        let plan = mgr.create_rbf_cancel(txid, 8.0, &BTreeSet::new()).unwrap();
        let replacement_inputs: BTreeSet<_> = plan
            .psbt
            .unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect();
        assert_eq!(replacement_inputs, original_inputs);
        assert!(plan.new_fee_sats > plan.old_fee_sats);
        assert!(plan
            .psbt
            .unsigned_tx
            .output
            .iter()
            .all(|o| mgr.is_mine(&o.script_pubkey)));
        assert!(!plan
            .psbt
            .unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey == payee));
        // It signs: the inputs are the wallet's, spent by what it replaces.
        let mut psbt = plan.psbt;
        assert!(mgr.sign(&mut psbt).unwrap());
    }

    /// A transaction the history already holds (a payjoin Original the
    /// receiver broadcast, then synced) is voided from its own inputs.
    #[test]
    fn a_void_of_a_transaction_in_the_history_spends_exactly_its_inputs() {
        let (mut mgr, txid, _) = pending_outgoing_wallet();
        let original = mgr.get_tx(&txid).unwrap();
        let tx = original.transaction.unwrap();
        let fee = original.fee.unwrap();
        let built = mgr.create_void(&tx, fee, None, &BTreeSet::new()).unwrap();
        assert_eq!(
            spent(&built.psbt),
            tx.input
                .iter()
                .map(|i| i.previous_output.to_string())
                .collect::<Vec<_>>()
        );
        assert!(built.fee_sats >= built.min_fee_sats);
        assert!(built.min_fee_sats > fee);
        assert_eq!(built.psbt.unsigned_tx.output.len(), 1);
    }

    /// A transaction the history does not hold (a payjoin Original only the
    /// receiver has) is voided from the wallet's unspent coins.
    #[test]
    fn a_void_of_a_transaction_outside_the_history_spends_exactly_its_inputs() {
        let (mut mgr, _) = funded_wallet(&[100_000]);
        let mut psbt = mgr
            .create_tx_multi(
                &[(PAYEE.into(), 40_000, false)],
                2.0,
                None,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        let fee = psbt.fee().unwrap().to_sat();
        assert!(mgr.sign(&mut psbt).unwrap());
        let tx = psbt.extract_tx_unchecked_fee_rate();
        let built = mgr.create_void(&tx, fee, None, &BTreeSet::new()).unwrap();
        assert_eq!(spent(&built.psbt), spent_tx(&tx));
        assert!(built.fee_sats >= built.min_fee_sats);
        // It pays none of the Original's outputs, its change included.
        let paid: BTreeSet<_> = tx.output.iter().map(|o| o.script_pubkey.clone()).collect();
        assert!(built
            .psbt
            .unsigned_tx
            .output
            .iter()
            .all(|o| !paid.contains(&o.script_pubkey) && mgr.is_mine(&o.script_pubkey)));
    }

    fn spent_tx(tx: &Transaction) -> Vec<String> {
        tx.input
            .iter()
            .map(|i| i.previous_output.to_string())
            .collect()
    }

    #[test]
    fn cpfp_spends_parent_change_and_prices_the_package() {
        let (mut mgr, txid, _) = pending_outgoing_wallet();
        let plan = mgr.create_cpfp_bump(txid, 8.0, &BTreeSet::new()).unwrap();
        assert_eq!(plan.method, "cpfp");
        assert!(plan
            .psbt
            .unsigned_tx
            .input
            .iter()
            .all(|i| i.previous_output.txid == txid));
        assert!(plan.effective_fee_rate >= 7.9, "{plan:?}");
    }

    #[test]
    fn fee_bump_rejects_a_rate_not_above_the_parent() {
        let (mut mgr, txid, _) = pending_outgoing_wallet();
        let err = mgr
            .create_rbf_bump(txid, 1.0, &BTreeSet::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be higher"), "{err}");
    }

    #[test]
    fn automatic_selection_and_max_never_spend_a_frozen_coin() {
        let (mut mgr, txid) = funded_wallet(&[50_000, 30_000, 20_000]);
        let whale = format!("{txid}:0");
        let frozen: BTreeSet<String> = [whale.clone()].into();

        // 40k fits in the two unfrozen coins, so the big one — the coin BDK
        // would reach for first — must stay where it is.
        let psbt = mgr
            .create_tx_multi(&[(PAYEE.into(), 40_000, false)], 1.0, None, None, &frozen)
            .unwrap();
        assert!(!spent(&psbt).contains(&whale), "{:?}", spent(&psbt));

        // MAX drains what is spendable: everything but the frozen coin.
        let psbt = mgr
            .create_tx_multi(&[(PAYEE.into(), 0, true)], 1.0, None, None, &frozen)
            .unwrap();
        let inputs = spent(&psbt);
        assert_eq!(inputs.len(), 2, "{inputs:?}");
        assert!(!inputs.contains(&whale), "{inputs:?}");
        let sent: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum();
        assert!(sent < 50_000 && sent > 49_000, "{sent}");

        // Nothing frozen: MAX takes all three.
        let psbt = mgr
            .create_tx_multi(
                &[(PAYEE.into(), 0, true)],
                1.0,
                None,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        assert_eq!(spent(&psbt).len(), 3);
    }

    #[test]
    fn a_payment_only_the_frozen_coin_could_cover_says_why_it_fails() {
        let (mut mgr, txid) = funded_wallet(&[50_000, 30_000, 20_000]);
        let frozen: BTreeSet<String> = [format!("{txid}:0")].into();

        let err = mgr
            .create_tx_multi(&[(PAYEE.into(), 60_000, false)], 1.0, None, None, &frozen)
            .unwrap_err();
        // Typed, with the amounts, and the same text as before.
        let TemplarError::Bitcoin(BitcoinError::InsufficientFunds {
            available,
            needed,
            frozen_left_out: true,
        }) = &err
        else {
            panic!("expected InsufficientFunds, got {err:?}");
        };
        assert_eq!(*available, 50_000);
        assert!(*needed > 60_000, "{needed}");
        let err = err.to_string();
        assert_eq!(
            err,
            format!(
                "Transaction build failed: Insufficient funds: {available} sat available of \
                 {needed} sat needed — frozen coins are left out; unfreeze some on the UTXOs \
                 screen to spend them"
            )
        );
        assert!(err.contains("frozen coins are left out"), "{err}");
        // The same payment builds once the coin is unfrozen.
        mgr.create_tx_multi(
            &[(PAYEE.into(), 60_000, false)],
            1.0,
            None,
            None,
            &BTreeSet::new(),
        )
        .unwrap();
    }

    #[test]
    fn coin_control_and_consolidation_refuse_a_frozen_coin() {
        let (mut mgr, txid) = funded_wallet(&[50_000, 30_000, 20_000]);
        let frozen: BTreeSet<String> = [format!("{txid}:1")].into();
        let picked = vec![format!("{txid}:0"), format!("{txid}:1")];

        let err = mgr
            .create_tx_multi(
                &[(PAYEE.into(), 10_000, false)],
                1.0,
                None,
                Some(picked.clone()),
                &frozen,
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("is frozen"), "{err}");

        let err = mgr
            .create_consolidation_tx(PAYEE, 1.0, &picked, &frozen)
            .unwrap_err()
            .to_string();
        assert!(err.contains("is frozen"), "{err}");

        // The unfrozen pair consolidates, and the PSBT check agrees.
        let ok = vec![format!("{txid}:0"), format!("{txid}:2")];
        let psbt = mgr
            .create_consolidation_tx(PAYEE, 1.0, &ok, &frozen)
            .unwrap();
        assert!(refuse_frozen_inputs(&psbt, &frozen).is_ok());
        let err = refuse_frozen_inputs(&psbt, &[format!("{txid}:2")].into())
            .unwrap_err()
            .to_string();
        assert!(err.contains("is frozen"), "{err}");
    }

    /// Coin control names a coin the history already spends: refused by
    /// name, not built into a double-spend.
    #[test]
    fn coin_control_refuses_a_spent_coin() {
        let (mut mgr, txid, _) = pending_outgoing_wallet();
        let funding = mgr.get_tx(&txid).unwrap().transaction.unwrap().input[0].previous_output;
        let err = mgr
            .create_tx_multi(
                &[(PAYEE.into(), 10_000, false)],
                1.0,
                None,
                Some(vec![funding.to_string()]),
                &BTreeSet::new(),
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("already spent"), "{err}");
    }

    /// Every builder signals replaceability and builds version 1, as the
    /// engine did on BDK 0.30.
    #[test]
    fn built_transactions_are_replaceable_version_1() {
        let (mut mgr, txid) = funded_wallet(&[50_000, 30_000]);
        let pay = mgr
            .create_tx_multi(
                &[(PAYEE.into(), 10_000, false)],
                1.0,
                None,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        let consolidate = mgr
            .create_consolidation_tx(
                PAYEE,
                1.0,
                &[format!("{txid}:0"), format!("{txid}:1")],
                &BTreeSet::new(),
            )
            .unwrap();
        for psbt in [pay, consolidate] {
            assert_eq!(psbt.unsigned_tx.version, Version::ONE);
            assert!(psbt
                .unsigned_tx
                .input
                .iter()
                .all(|i| i.sequence == Sequence::ENABLE_RBF_NO_LOCKTIME));
            // Anti fee-sniping: locked to the tip.
            assert_eq!(psbt.unsigned_tx.lock_time.to_consensus_u32(), 200);
        }
    }

    /// A sync fetched for one opened wallet is never applied to another.
    #[test]
    fn a_sync_fetched_for_another_wallet_is_refused() {
        let (mut mgr, _) = funded_wallet(&[10_000]);
        let other = software_in_memory(MN_B);
        let update = BitcoinSyncUpdate {
            instance: other.instance(),
            full: Update::default(),
            revealed: Update::default(),
        };
        let err = mgr.apply_sync(update).unwrap_err().to_string();
        assert!(err.contains("changed while it was syncing"), "{err}");
        let own = BitcoinSyncUpdate {
            instance: mgr.instance(),
            full: Update::default(),
            revealed: Update::default(),
        };
        mgr.apply_sync(own).unwrap();
        assert_eq!(mgr.get_balance().unwrap().total(), Amount::from_sat(10_000));
    }

    /// The receive address survives a restart: the last one shown while
    /// unpaid, a new one only when asked for.
    #[test]
    fn the_receive_address_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("bdk_sw_73c5da0a.sqlite");
        std::fs::write(&old, b"Testnet3 sentinel").unwrap();
        let shown = WalletManager::new(dir.path(), MN_A)
            .unwrap()
            .get_new_address()
            .unwrap();
        assert_eq!(std::fs::read(old).unwrap(), b"Testnet3 sentinel");
        assert_eq!(shown.index, 0);
        let mut w = WalletManager::new(dir.path(), MN_A).unwrap();
        assert_eq!(w.get_new_address().unwrap().address, shown.address);
        assert_eq!(w.get_fresh_address().unwrap().index, 1);
        drop(w);
        let mut w = WalletManager::new(dir.path(), MN_A).unwrap();
        assert_eq!(w.get_new_address().unwrap().index, 1);
        assert!(dir
            .path()
            .join("bitcoin-testnet4/bdk_sw_73c5da0a.sqlite")
            .exists());
    }

    fn setup_2of2(xpubs: Vec<String>) -> MultisigSetupInfo {
        let mut setup = MultisigSetupInfo::new("Test", 2, 2);
        setup.xpubs = xpubs;
        setup
    }

    /// A watch-only 2-of-2 profile as the registry stores it.
    fn multisig_profile(name: &str, mnemonics: [&str; 2]) -> WalletProfile {
        let xpubs: Vec<String> = mnemonics
            .iter()
            .map(|m| crate::derivation::keyorigin_xpub_bip48(m).unwrap())
            .collect();
        let mut setup = MultisigSetupInfo::new(name, 2, 2);
        setup.xpubs = xpubs.clone();
        let (recv, change) = setup.build_descriptors().unwrap();
        WalletProfile::Multisig {
            name: name.to_string(),
            required_sigs: 2,
            total_signers: 2,
            cosigner_xpubs: xpubs,
            receive_descriptor: recv,
            change_descriptor: change,
            local_fingerprint: None,
            local_fingerprints: Vec::new(),
            local_mnemonics: Vec::new(),
        }
    }

    /// Two multisigs sharing a name and a threshold are the normal case — the
    /// wizard's default name sees to that — and each must open its own
    /// database.
    #[test]
    fn same_name_multisigs_open_separate_databases() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let first = multisig_profile("My Multisig Wallet", [MN_A, MN_B]);
        let second = multisig_profile("My Multisig Wallet", [MN_A, MN_C]);
        assert_eq!(
            first.key(),
            second.key(),
            "the collision this test is about"
        );

        let mut w1 = WalletManager::from_multisig_profile(dir, &first, "wallet-1")
            .expect("first wallet opens");
        let mut w2 = WalletManager::from_multisig_profile(dir, &second, "wallet-2")
            .expect("second wallet opens beside the first");
        assert_ne!(
            w1.get_new_address().unwrap().address,
            w2.get_new_address().unwrap().address
        );
        assert!(dir.join("bitcoin-testnet4/bdk_ms_wallet-1.sqlite").exists());
        assert!(dir.join("bitcoin-testnet4/bdk_ms_wallet-2.sqlite").exists());
    }

    /// An engine on BDK 0.30 left `index` as the last receive index of the
    /// sled tree `tree` in `dir`.
    fn old_sled(dir: &Path, tree: &str, index: u32) {
        let db = sled::open(dir).unwrap();
        db.open_tree(tree)
            .unwrap()
            .insert(b"ce", &index.to_be_bytes())
            .unwrap();
        db.flush().unwrap();
    }

    /// The two Testnet3 sled layouts must not advance a Testnet4 wallet.
    #[test]
    fn testnet4_ignores_both_old_multisig_directories() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let first = multisig_profile("My Multisig Wallet", [MN_A, MN_B]);
        let second = multisig_profile("My Multisig Wallet", [MN_A, MN_C]);
        old_sled(
            &dir.join(WalletManager::legacy_multisig_db_dir(&first)),
            "ms_main",
            3,
        );
        old_sled(
            &dir.join(WalletManager::multisig_db_dir("wallet-2")),
            "ms_main",
            1,
        );

        let mut w1 = WalletManager::from_multisig_profile(dir, &first, "wallet-1").unwrap();
        assert_eq!(w1.get_new_address().unwrap().index, 0);
        let mut w2 = WalletManager::from_multisig_profile(dir, &second, "wallet-2").unwrap();
        assert_eq!(w2.get_new_address().unwrap().index, 0);
        assert!(dir.join("bitcoin-testnet4/bdk_ms_wallet-1.sqlite").exists());
        assert!(dir.join("bitcoin-testnet4/bdk_ms_wallet-2.sqlite").exists());
    }

    #[test]
    fn wallet_opens_and_derives_addresses_without_network() {
        // Regression: constructors used to open an Electrum connection, so a
        // wallet could not even be created offline ("Bitcoin wallet not open"
        // everywhere in the alpha's offline test). Opening + address
        // derivation must stay pure storage + BIP32.
        let dir = tempfile::tempdir().unwrap();
        let mut wm = WalletManager::new(dir.path(), MN_A).expect("offline open must succeed");
        let a0 = wm.get_new_address().expect("offline derive must succeed");
        let a1 = wm.get_fresh_address().unwrap();
        assert!(a0.address.to_string().starts_with("tb1"));
        assert_ne!(a0.address, a1.address);
        let info = wm.pub_info.as_ref().expect("pub info derived offline");
        assert!(!info.fingerprint.is_empty());
        assert!(info.xpub.starts_with("tpub"));
    }

    #[test]
    fn utxo_address_is_the_address_the_coin_was_received_on() {
        // Two coins, each on its own receive address: what a host groups by
        // is the address the wallet handed out, read back from the script.
        let (mut mgr, _) = funded_wallet(&[100_000, 25_000]);
        let utxos = mgr.list_unspent().unwrap();
        assert_eq!(utxos.len(), 2);
        let addresses: Vec<String> = utxos
            .iter()
            .map(|u| mgr.utxo_address(u).expect("a wpkh coin has an address"))
            .collect();
        assert!(addresses.iter().all(|a| a.starts_with("tb1q")));
        assert_ne!(addresses[0], addresses[1]);
        for (u, a) in utxos.iter().zip(&addresses) {
            let script = Address::from_str(a)
                .unwrap()
                .require_network(Network::Testnet)
                .unwrap()
                .script_pubkey();
            assert_eq!(script, u.txout.script_pubkey);
        }
        // The same coin beside a test server reads in regtest encoding.
        mgr.backend = BitcoinBackend::regtest("tcp://127.0.0.1:1");
        let on_regtest = mgr.utxo_address(&utxos[0]).unwrap();
        assert!(on_regtest.starts_with("bcrt1q"), "{on_regtest}");
    }

    #[test]
    fn signing_descriptor_embeds_derived_xprv_for_each_local_key() {
        let xpub_a = crate::derivation::keyorigin_xpub_bip48(MN_A).unwrap();
        let xpub_b = crate::derivation::keyorigin_xpub_bip48(MN_B).unwrap();
        let setup = setup_2of2(vec![xpub_a.clone(), xpub_b.clone()]);
        let (recv, change) = setup.build_descriptors().unwrap();

        let (recv_sign, change_sign, fps) = WalletManager::multisig_descriptors_with_signing_keys(
            &[MN_A.to_string(), MN_B.to_string()],
            &setup,
            &recv,
            &change,
        )
        .unwrap();

        assert_eq!(fps.len(), 2);
        // Both xpubs replaced by tprvs, keyorigin path preserved.
        assert!(!recv_sign.contains(&xpub_a));
        assert!(!recv_sign.contains(&xpub_b));
        assert_eq!(recv_sign.matches("tprv").count(), 2);
        assert_eq!(recv_sign.matches("/48'/1'/0'/2']").count(), 2);
        assert_eq!(change_sign.matches("tprv").count(), 2);

        // The signing descriptor must produce the same script as the
        // xpub-only (co-signer view) descriptor — same first address.
        use bdk_wallet::bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();
        let (pub_desc, _) = recv
            .as_str()
            .into_wallet_descriptor(&secp, NetworkKind::Test)
            .unwrap();
        let (sign_desc, _) = recv_sign
            .as_str()
            .into_wallet_descriptor(&secp, NetworkKind::Test)
            .unwrap();
        let spk_pub = pub_desc.at_derivation_index(0).unwrap().script_pubkey();
        let spk_sign = sign_desc.at_derivation_index(0).unwrap().script_pubkey();
        assert_eq!(
            spk_pub, spk_sign,
            "signing descriptor diverges from cosigner view"
        );
    }

    #[test]
    fn mnemonic_not_matching_any_cosigner_is_rejected() {
        let xpub_b = crate::derivation::keyorigin_xpub_bip48(MN_B).unwrap();
        // Setup contains only B's xpub, but we sign with A.
        let setup = setup_2of2(vec![xpub_b.clone(), xpub_b]);
        let (recv, change) = setup.build_descriptors().unwrap();
        let err = WalletManager::multisig_descriptors_with_signing_keys(
            &[MN_A.to_string()],
            &setup,
            &recv,
            &change,
        )
        .unwrap_err();
        assert!(err.to_string().contains("No xpub found"));
    }

    #[test]
    fn duplicate_local_mnemonic_is_rejected() {
        let xpub_a = crate::derivation::keyorigin_xpub_bip48(MN_A).unwrap();
        let xpub_b = crate::derivation::keyorigin_xpub_bip48(MN_B).unwrap();
        let setup = setup_2of2(vec![xpub_a, xpub_b]);
        let (recv, change) = setup.build_descriptors().unwrap();
        let err = WalletManager::multisig_descriptors_with_signing_keys(
            &[MN_A.to_string(), MN_A.to_string()],
            &setup,
            &recv,
            &change,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Duplicate local key"));
    }

    /// Derives the pubkey + master fingerprint a cosigner contributes at the
    /// given absolute path (used to hand-build the PSBT's bip32_derivation).
    fn ms_key_at(
        mnemonic_str: &str,
        path: &str,
    ) -> (
        bdk_wallet::bitcoin::secp256k1::PublicKey,
        bdk_wallet::bitcoin::bip32::Fingerprint,
    ) {
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let xkey: ExtendedKey = Mnemonic::parse(mnemonic_str)
            .unwrap()
            .into_extended_key()
            .unwrap();
        let master = xkey.into_xprv(NetworkKind::Test).unwrap();
        let fp = master.fingerprint(&secp);
        let child = master
            .derive_priv(&secp, &DerivationPath::from_str(path).unwrap())
            .unwrap();
        let pk =
            bdk_wallet::bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &child.private_key);
        (pk, fp)
    }

    #[test]
    fn undersigned_multisig_psbt_must_not_finalize() {
        // Audit B7: send_bitcoin used to extract_tx() unconditionally, turning
        // a 1-of-2-signed multisig PSBT into a witness-less transaction that
        // Electrum rejects. sign() must report finalized=false so the send
        // path exports the partial PSBT instead of broadcasting.
        use bdk_wallet::bitcoin::secp256k1::Secp256k1;

        let xpub_a = crate::derivation::keyorigin_xpub_bip48(MN_A).unwrap();
        let xpub_b = crate::derivation::keyorigin_xpub_bip48(MN_B).unwrap();
        let setup = setup_2of2(vec![xpub_a, xpub_b]);
        let (recv, change) = setup.build_descriptors().unwrap();

        // Wallet holding ONLY key A of the 2-of-2.
        let (recv_a, change_a, _) = WalletManager::multisig_descriptors_with_signing_keys(
            &[MN_A.to_string()],
            &setup,
            &recv,
            &change,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let wm =
            WalletManager::from_descriptors(dir.path(), &recv_a, &change_a, "partial_ms").unwrap();

        // Hand-built PSBT spending a synthetic multisig UTXO at index 0.
        let secp = Secp256k1::new();
        let (pub_desc, _) = recv
            .as_str()
            .into_wallet_descriptor(&secp, NetworkKind::Test)
            .unwrap();
        let d0 = pub_desc.at_derivation_index(0).unwrap();
        let spk = d0.script_pubkey();
        let witness_script = d0.explicit_script().unwrap();

        let prev_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: spk.clone(),
            }],
        };
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: prev_tx.compute_txid(),
                    vout: 0,
                },
                script_sig: Default::default(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: spk,
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        psbt.inputs[0].witness_utxo = Some(prev_tx.output[0].clone());
        psbt.inputs[0].non_witness_utxo = Some(prev_tx);
        psbt.inputs[0].witness_script = Some(witness_script);
        for mn in [MN_A, MN_B] {
            let (pk, fp) = ms_key_at(mn, "m/48'/1'/0'/2'/0/0");
            psbt.inputs[0].bip32_derivation.insert(
                pk,
                (fp, DerivationPath::from_str("m/48'/1'/0'/2'/0/0").unwrap()),
            );
        }

        // One of two signatures: NOT finalized, and extracting anyway yields a
        // witness-less transaction — exactly what must never be broadcast.
        let finalized = wm.sign(&mut psbt).expect("partial signing must not error");
        assert!(
            !finalized,
            "1 of 2 signatures must not finalize a 2-of-2 PSBT"
        );
        assert_eq!(psbt.inputs[0].partial_sigs.len(), 1);
        assert!(psbt.clone().extract_tx_unchecked_fee_rate().input[0]
            .witness
            .is_empty());

        // A wallet holding BOTH keys completes the same PSBT.
        let (recv_ab, change_ab, _) = WalletManager::multisig_descriptors_with_signing_keys(
            &[MN_A.to_string(), MN_B.to_string()],
            &setup,
            &recv,
            &change,
        )
        .unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let wm2 =
            WalletManager::from_descriptors(dir2.path(), &recv_ab, &change_ab, "full_ms").unwrap();
        let finalized2 = wm2
            .sign(&mut psbt)
            .expect("completing signing must not error");
        assert!(finalized2, "2 of 2 signatures must finalize");
        assert!(!psbt.clone().extract_tx_unchecked_fee_rate().input[0]
            .witness
            .is_empty());
    }

    /// Regression: a singlesig P2WPKH input carries no witness_script. The
    /// sign handler runs the cosigner pass on software wallets to pick up any
    /// foreign multisig inputs, so that pass must SKIP a P2WPKH input, not fail
    /// the whole PSBT. It used to return "missing witness_script", which broke
    /// every normal singlesig send at the signing step.
    #[test]
    fn cosigner_pass_skips_p2wpkh_inputs() {
        let (pk, fp) = ms_key_at(MN_A, "m/84'/1'/0'/0/0");
        let spk = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet).script_pubkey();

        let prev = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: spk.clone(),
            }],
        };
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: prev.compute_txid(),
                    vout: 0,
                },
                script_sig: Default::default(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: spk,
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());
        // Matching fingerprint, but no witness_script — a normal P2WPKH input.
        psbt.inputs[0].bip32_derivation.insert(
            pk,
            (fp, DerivationPath::from_str("m/84'/1'/0'/0/0").unwrap()),
        );

        let added = WalletManager::sign_psbt_as_cosigner(MN_A, &mut psbt)
            .expect("cosigner pass must skip a P2WPKH input, not fail on it");
        assert_eq!(added, 0, "no wsh input to cosign, so nothing is added");
    }

    #[test]
    fn catch_bdk_returns_ok_on_success() {
        let result: Result<i32, TemplarError> = catch_bdk(|| Ok(42));
        assert_eq!(result.unwrap(), 42);
    }

    #[test]
    fn catch_bdk_returns_err_on_error() {
        let result: Result<i32, TemplarError> =
            catch_bdk(|| Err(BitcoinError::WalletNotAvailable.into()));
        assert!(result.is_err());
    }

    #[test]
    fn catch_bdk_catches_str_panic() {
        let result: Result<i32, TemplarError> = catch_bdk(|| panic!("RefCell already borrowed"));
        let err = result.unwrap_err();
        assert!(err.to_string().contains("RefCell"));
    }

    #[test]
    fn catch_bdk_catches_string_panic() {
        let result: Result<i32, TemplarError> =
            catch_bdk(|| panic!("{}", "dynamic panic message".to_string()));
        let err = result.unwrap_err();
        assert!(err.to_string().contains("dynamic panic"));
    }

    #[test]
    fn catch_bdk_catches_unknown_panic() {
        let result: Result<i32, TemplarError> = catch_bdk(|| {
            std::panic::panic_any(42i32); // not a string
        });
        let err = result.unwrap_err();
        assert!(err.to_string().contains("Unknown panic"));
    }

    // Network debug probe: scan the field-test tpub and print each UTXO's
    // keychain + derivation index. Run manually:
    // cargo test -p templar-core debug_watch_only_scan -- --ignored --nocapture
    #[test]
    #[ignore]
    fn debug_watch_only_scan() {
        let tpub = "tpubDCVwWj4hEpeWNFcWe3Eo1DrkLnPC4c2iitjw5wAuTkSZgofJbRMD4KESh1uhsqLCCjcjR36JooEFwfWf1ezwmAfjcPCxc7KNtnfBCrMPdtT";
        let recv = format!("wpkh([f0b68896/84'/1'/0']{tpub}/0/*)");
        let change = format!("wpkh([f0b68896/84'/1'/0']{tpub}/1/*)");
        let dir = tempfile::tempdir().unwrap();
        let mut wm =
            WalletManager::from_descriptors(dir.path(), &recv, &change, "dbgscan").unwrap();
        let client = electrum_for(&wm.backend).unwrap();
        let shallow = client
            .full_scan(wm.wallet.start_full_scan().build(), 20, BATCH_SIZE, true)
            .unwrap();
        wm.wallet.apply_update(shallow).unwrap();
        println!("after gap-20 scan: {:?}", wm.get_balance().unwrap());
        wm.sync().unwrap(); // stop gap 200
        println!("after gap-200 sync: {:?}", wm.get_balance().unwrap());
        for u in wm.wallet.list_unspent() {
            println!(
                "utxo {}:{} {} keychain={:?} index={}",
                u.outpoint.txid, u.outpoint.vout, u.txout.value, u.keychain, u.derivation_index
            );
        }
    }

    #[test]
    fn pub_info_from_descriptor_valid() {
        let desc = "wpkh([aabbccdd/84'/1'/0']tpubDEF123/0/*)#checksum";
        let info = WalletManager::pub_info_from_descriptor(desc, &[]);
        assert!(info.is_some());
        let info = info.unwrap();
        assert_eq!(info.fingerprint, "aabbccdd");
        assert!(info.xpub.starts_with("tpubDEF123"));
    }

    #[test]
    fn pub_info_from_descriptor_no_checksum() {
        let desc = "wpkh([abcd1234/84'/1'/0']tpubXYZ/0/*)";
        let info = WalletManager::pub_info_from_descriptor(desc, &[]);
        assert!(info.is_some());
        let info = info.unwrap();
        assert_eq!(info.fingerprint, "abcd1234");
    }

    #[test]
    fn pub_info_from_descriptor_invalid() {
        let info = WalletManager::pub_info_from_descriptor("invalid", &[]);
        assert!(info.is_none());
    }

    #[test]
    fn pub_info_with_cosigner_xpubs() {
        let desc = "wsh(sortedmulti(2,[aabb/48'/1'/0'/2']tpubA/0/*,[ccdd/48'/1'/0'/2']tpubB/0/*))";
        let cosigners = vec!["tpubB".to_string()];
        let info = WalletManager::pub_info_from_descriptor(desc, &cosigners);
        assert!(info.is_some());
        let info = info.unwrap();
        assert_eq!(info.cosigner_xpubs.len(), 1);
    }
}
