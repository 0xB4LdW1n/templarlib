//! Payjoin receive sessions (BIP 77): the `payjoin_receive_*` methods, over
//! `templar_core::bitcoin::payjoin_receive`.
//!
//! A session is one JSON file, `<bitcoin data root>/payjoin/<wallet id>/
//! receive/<session id>.json` (written whole, temp file then rename): the
//! public session object, the crate's event log (it holds the mailbox's
//! HPKE secret key: the file is never logged), the sender's signed Original
//! once it passed the checks (what `payjoin_receive_fallback` broadcasts),
//! the proposal as it was checked, and a revision number.
//!
//! Only single-signature software wallets receive with payjoin: the engine
//! signs the one coin it adds by itself (`payjoin_receive_finish`), right
//! after checking the stored proposal again. That coin is held (see
//! [`super::payjoin::Reservations`]) from `request_ready` until the session
//! ends; its proposal may be signed, nothing else may spend it.
//!
//! The Original's inputs are remembered per wallet (`seen_inputs.txt`), so
//! an Original that offers a coin an earlier one offered is refused.
//!
//! `payjoin_receive_step` makes one network round, a poll of the mailbox or
//! the post of a signed proposal whose first post failed, outside the
//! engine mutex ([`step_unlocked`]) exactly like `payjoin_step`. When the
//! Original arrives, its checks run under the lock in the same call.
//! `payjoin_receive_finish` signs and posts under the lock (30 s bound).
//! Step, finish, fallback and forget first read the wallet's history: the
//! payjoin or the Original found there settles the session.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};

use bdk_wallet::bitcoin::consensus::encode::{deserialize, serialize_hex};
use bdk_wallet::bitcoin::hashes::hex::FromHex;
use bdk_wallet::bitcoin::psbt::Psbt;
use bdk_wallet::bitcoin::{OutPoint, Script, Transaction, TxOut, Txid};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use templar_core::bitcoin::payjoin::{
    self as pj, PrepareError, ERR_PAYJOIN_AMOUNT, ERR_PAYJOIN_BUSY, ERR_PAYJOIN_NOT_FOUND,
    ERR_PAYJOIN_NO_RELAY, ERR_PAYJOIN_STATE, ERR_PAYJOIN_UNREACHABLE,
    ERR_PAYJOIN_UNSUPPORTED_WALLET, REASON_EXPIRED, REASON_ORIGINAL_SEEN, REASON_SPENT_ELSEWHERE,
    REASON_USER,
};
use templar_core::bitcoin::payjoin_receive::{
    self as recv, ReceiveOutcome, REASON_DIRECTORY_ERROR, REASON_PROPOSAL_FAILED,
};
use templar_core::{WalletManager, WalletProfile};

use super::payjoin::{
    already_broadcast, now_secs, record_payjoin, send_tx, spent_by_another, tagged, transport,
    unsigned, wallet_dir, InflightGuard, Reservations, Transport,
};
use crate::handlers::bitcoin::{io_to_dto, DUST_THRESHOLD};
use crate::handlers::holds::BtcHolds;
use crate::state::AppState;
use crate::types::{
    PayjoinContributionDto, PayjoinIdParams, PayjoinIoDto, PayjoinOriginalDto,
    PayjoinReceiveProposalDto, PayjoinReceiveSessionDto, PayjoinReceiveStartParams,
};

const WAITING: &str = "waiting";
const REQUEST_READY: &str = "request_ready";
const PROPOSAL_SENT: &str = "proposal_sent";
const COMPLETED: &str = "completed";
const PAID_ORIGINAL: &str = "paid_original";
const EXPIRED: &str = "expired";
const FAILED: &str = "failed";

/// Subfolder of a wallet's payjoin folder for receive sessions.
const RECEIVE_DIR: &str = "receive";
/// The coins Originals offered, one `txid:vout session-id` per line.
const SEEN_FILE: &str = "seen_inputs.txt";

/// Version of the session file layout.
const FILE_FORMAT: u32 = 1;

/// Longest label put in a link, in characters.
const MAX_LABEL_CHARS: usize = 120;

/// A transaction paid this wallet: the session is over.
fn is_settled(state: &str) -> bool {
    matches!(state, COMPLETED | PAID_ORIGINAL)
}

// ── Session files ────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Clone)]
struct ReceiveFile {
    format: u32,
    wallet_id: String,
    /// Bumped by every write: a round whose session changed while it ran
    /// drops its answer.
    revision: u64,
    session: PayjoinReceiveSessionDto,
    /// Which OHTTP relay the next round uses; moves on after a failure.
    relay_cursor: u32,
    /// The crate's event log.
    log: recv::ReceiveLog,
    /// The sender's signed Original (hex), once it passed the checks.
    #[serde(default)]
    original_tx: Option<String>,
    /// The proposal as it was checked (base64, unsigned).
    #[serde(default)]
    proposal_psbt: Option<String>,
}

fn receive_dir(state: &AppState, wallet_id: &str) -> Result<PathBuf, String> {
    Ok(wallet_dir(state, wallet_id)?.join(RECEIVE_DIR))
}

fn session_path(state: &AppState, wallet_id: &str, id: &str) -> Result<PathBuf, String> {
    if !pj::is_session_id(id) {
        return Err(tagged(ERR_PAYJOIN_NOT_FOUND, "no session has that id"));
    }
    Ok(receive_dir(state, wallet_id)?.join(format!("{id}.json")))
}

fn load(path: &Path) -> Result<ReceiveFile, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(tagged(ERR_PAYJOIN_NOT_FOUND, "no session has that id"))
        }
        Err(e) => return Err(format!("Cannot read the payjoin session: {e}")),
    };
    serde_json::from_str(&raw)
        .map_err(|e| format!("The payjoin session file is corrupt ({e}); it was left untouched."))
}

fn save(path: &Path, file: &mut ReceiveFile) -> Result<(), String> {
    file.revision += 1;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Cannot create the payjoin receive folder: {e}"))?;
    }
    let json = serde_json::to_string_pretty(file)
        .map_err(|e| format!("Cannot serialize the payjoin session: {e}"))?;
    templar_core::registry::atomic_write(path, &json).map_err(|e| e.to_string())
}

/// Every readable receive session of `wallet_id`.
fn all_sessions(state: &AppState, wallet_id: &str) -> Result<Vec<ReceiveFile>, String> {
    let dir = receive_dir(state, wallet_id)?;
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Cannot read the payjoin receive sessions: {e}")),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        match load(&path) {
            Ok(f) if f.wallet_id == wallet_id => out.push(f),
            Ok(_) => {}
            Err(e) => eprintln!("[payjoin] skipped a receive session file: {e}"),
        }
    }
    Ok(out)
}

/// The coin a session adds, and its value.
fn contributed(file: &ReceiveFile) -> Result<Option<(OutPoint, u64)>, String> {
    let Some(c) = file
        .session
        .proposal
        .as_ref()
        .and_then(|p| p.contributed.as_ref())
    else {
        return Ok(None);
    };
    let op = OutPoint::from_str(&c.outpoint).map_err(|e| format!("the added coin: {e}"))?;
    Ok(Some((op, c.amount_sats.max(0) as u64)))
}

fn original_tx(file: &ReceiveFile) -> Result<Option<Transaction>, String> {
    let Some(hex) = &file.original_tx else {
        return Ok(None);
    };
    let bytes = Vec::<u8>::from_hex(hex).map_err(|e| format!("the stored Original: {e}"))?;
    deserialize(&bytes)
        .map(Some)
        .map_err(|e| format!("the stored Original: {e}"))
}

fn stored_proposal(file: &ReceiveFile) -> Option<Psbt> {
    file.proposal_psbt
        .as_deref()
        .and_then(|p| WalletManager::psbt_from_base64(p).ok())
}

// ── Held coins, the history flag ─────────────────────────────────────────────

/// Holds the coin each open receive session of `wallet_id` adds
/// (`request_ready`, `proposal_sent`), and lets a `request_ready` session's
/// proposal be signed.
pub(crate) fn hold_coins(state: &AppState, wallet_id: &str, out: &mut Reservations) {
    let Ok(files) = all_sessions(state, wallet_id) else {
        return;
    };
    for file in files {
        if !matches!(file.session.state.as_str(), REQUEST_READY | PROPOSAL_SENT) {
            continue;
        }
        match contributed(&file) {
            Ok(Some((op, _))) => out.hold(op.to_string(), file.session.id.clone()),
            Ok(None) => {}
            Err(e) => eprintln!("[payjoin] receive session {}: {e}", file.session.id),
        }
        if file.session.state == REQUEST_READY {
            if let Some(p) = stored_proposal(&file) {
                out.allow_signing(p.unsigned_tx.compute_txid());
            }
        }
    }
}

/// Txids of `wallet_id`'s completed receive sessions.
pub(crate) fn completed_txids(state: &AppState, wallet_id: &str) -> Vec<String> {
    all_sessions(state, wallet_id)
        .unwrap_or_default()
        .into_iter()
        .filter(|f| f.session.state == COMPLETED)
        .filter_map(|f| f.session.txid)
        .collect()
}

// ── Seen inputs ──────────────────────────────────────────────────────────────

fn seen_path(state: &AppState, wallet_id: &str) -> Result<PathBuf, String> {
    Ok(receive_dir(state, wallet_id)?.join(SEEN_FILE))
}

/// Outpoint → the session whose Original offered it first.
fn load_seen(path: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(op, id)| (op.trim().to_string(), id.trim().to_string()))
        .collect()
}

/// Remembers the coins `original` offers, for session `id`.
fn record_seen(path: &Path, original: &Transaction, id: &str) -> Result<(), String> {
    let seen = load_seen(path);
    let mut text = std::fs::read_to_string(path).unwrap_or_default();
    let before = text.len();
    for txin in &original.input {
        let op = txin.previous_output.to_string();
        if !seen.contains_key(&op) {
            text.push_str(&format!("{op} {id}\n"));
        }
    }
    if text.len() == before {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Cannot create the payjoin receive folder: {e}"))?;
    }
    templar_core::registry::atomic_write(path, &text).map_err(|e| e.to_string())
}

// ── payjoin_receive_start ────────────────────────────────────────────────────

/// Only a single-signature software wallet: the engine signs its coin.
fn require_software(state: &AppState, wallet_id: &str) -> Result<(), String> {
    match state.registry.find(wallet_id).map(|e| &e.profile) {
        Some(WalletProfile::Software { .. }) => Ok(()),
        Some(_) => Err(tagged(
            ERR_PAYJOIN_UNSUPPORTED_WALLET,
            "only a single-signature software wallet can receive with payjoin for now; \
             hardware, multisig and policy wallets cannot",
        )),
        None => Err("Wallet not found".into()),
    }
}

/// The coins this wallet may add to a payjoin: unspent, confirmed, native
/// segwit single-key, above dust, neither frozen nor held by a payjoin
/// session.
fn candidates(state: &AppState, btc: &WalletManager) -> Result<Vec<(OutPoint, TxOut)>, String> {
    let left_out = BtcHolds::of(state).left_out();
    let confirmed: BTreeSet<Txid> = btc
        .list_transactions()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|t| t.confirmation_time.is_some())
        .map(|t| t.txid)
        .collect();
    Ok(btc
        .list_unspent()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|u| !u.is_spent)
        .filter(|u| confirmed.contains(&u.outpoint.txid))
        .filter(|u| u.txout.value.to_sat() > DUST_THRESHOLD)
        .filter(|u| u.txout.script_pubkey.is_p2wpkh())
        .filter(|u| !left_out.contains(&u.outpoint.to_string()))
        .map(|u| (u.outpoint, u.txout))
        .collect())
}

/// The directory's keys, through one relay after another until one
/// answers.
fn fetch_keys(state: &AppState, directory: &str) -> Result<recv::DirectoryKeys, String> {
    let relays = state.endpoints().payjoin_ohttp_relays().value;
    let send = transport(state);
    let start = pj::random_cursor();
    let mut last = None;
    let mut tried = BTreeSet::new();
    for k in 0..relays.len().max(1) as u32 {
        let Some(relay) = pj::pick_relay(&relays, directory, start.wrapping_add(k)) else {
            break;
        };
        if !tried.insert(relay.clone()) {
            continue;
        }
        let request = recv::keys_request(directory, &relay)?;
        match recv::decode_keys(send(&request)) {
            Ok(keys) => return Ok(keys),
            Err(why) => last = Some(why),
        }
    }
    Err(match last {
        Some(why) => tagged(
            ERR_PAYJOIN_UNREACHABLE,
            format!("no OHTTP relay could fetch the payjoin directory's keys ({why})"),
        ),
        None => tagged(
            ERR_PAYJOIN_NO_RELAY,
            "no OHTTP relay on another domain than the payjoin directory",
        ),
    })
}

pub fn start(
    state: &mut AppState,
    p: &PayjoinReceiveStartParams,
) -> Result<PayjoinReceiveSessionDto, String> {
    if state.bitcoin.is_none() {
        return Err("Bitcoin wallet not open".into());
    }
    require_software(state, &p.wallet_id)?;
    let amount_sats = match p.amount_sats {
        None => None,
        Some(v) if v > 0 => Some(v as u64),
        Some(_) => return Err(tagged(ERR_PAYJOIN_AMOUNT, "the amount must be positive")),
    };
    let label = p
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.chars().take(MAX_LABEL_CHARS).collect::<String>());

    // The last unused address, unless an open link already shows it.
    let open: BTreeSet<String> = all_sessions(state, &p.wallet_id)?
        .into_iter()
        .filter(|f| !is_settled(&f.session.state) && f.session.state != EXPIRED)
        .map(|f| f.session.address)
        .collect();
    let btc = state.bitcoin.as_mut().ok_or("Bitcoin wallet not open")?;
    let mut address = btc
        .get_new_address()
        .map_err(|e| e.to_string())?
        .address
        .to_string();
    if open.contains(&address) {
        address = btc
            .get_fresh_address()
            .map_err(|e| e.to_string())?
            .address
            .to_string();
    }

    let network = btc.network();
    let directory = state.endpoints().payjoin_directory().value;
    let keys = fetch_keys(state, &directory)?;
    let made = recv::new_receiver(
        &address,
        network,
        &directory,
        keys,
        amount_sats,
        label.as_deref(),
    )?;
    let id = pj::new_session_id();
    let mut file = ReceiveFile {
        format: FILE_FORMAT,
        wallet_id: p.wallet_id.clone(),
        revision: 0,
        session: PayjoinReceiveSessionDto {
            id: id.clone(),
            state: WAITING.into(),
            address,
            amount_sats: amount_sats.map(|a| a as i64),
            label,
            uri: made.uri,
            created_at: now_secs() as i64,
            expires_at: made.expires_at as i64,
            endpoint: pj::origin(&directory).unwrap_or_default(),
            can_contribute: !candidates(
                state,
                state.bitcoin.as_ref().ok_or("Bitcoin wallet not open")?,
            )?
            .is_empty(),
            original_txid: None,
            received_sats: None,
            original: None,
            proposal: None,
            txid: None,
            last_error: None,
            reason: None,
            reason_code: None,
        },
        relay_cursor: pj::random_cursor(),
        log: made.log,
        original_tx: None,
        proposal_psbt: None,
    };
    save(&session_path(state, &p.wallet_id, &id)?, &mut file)?;
    eprintln!("[payjoin] receive session {id} {WAITING}");
    Ok(file.session)
}

// ── The history ──────────────────────────────────────────────────────────────

/// What the wallet's history shows of a session that holds an Original.
#[derive(Debug, PartialEq)]
enum OnChain {
    Unseen,
    /// The Original paid this wallet (txid).
    Original(String),
    /// The payjoin paid this wallet (txid).
    Payjoin(String),
    /// Another transaction spends `coin`: this wallet's own coin (`ours`:
    /// the Original can still confirm) or one of the sender's (neither can).
    Elsewhere {
        coin: OutPoint,
        txid: String,
        ours: bool,
    },
}

fn on_chain(btc: &WalletManager, file: &ReceiveFile) -> OnChain {
    let Ok(Some(original)) = original_tx(file) else {
        return OnChain::Unseen;
    };
    let own = contributed(file).ok().flatten().map(|(op, _)| op);
    let mut coins: BTreeSet<OutPoint> = original.input.iter().map(|i| i.previous_output).collect();
    coins.extend(own);
    let proposal = stored_proposal(file).map(|p| p.unsigned_tx);
    let original = unsigned(&original);
    let spenders = btc.spenders_of(&coins).unwrap_or_else(|e| {
        eprintln!(
            "[payjoin] receive session {}: history unreadable ({e})",
            file.session.id
        );
        Vec::new()
    });
    let mut best: Option<((bool, u8), OnChain)> = None;
    for details in spenders {
        let Some(tx) = details.transaction else {
            continue;
        };
        let txid = tx.compute_txid().to_string();
        let bare = unsigned(&tx);
        let found = if bare == original {
            (3, OnChain::Original(txid))
        } else if proposal.as_ref() == Some(&bare) {
            (2, OnChain::Payjoin(txid))
        } else {
            let coin = tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .find(|op| coins.contains(op))
                .unwrap_or_default();
            (
                1,
                OnChain::Elsewhere {
                    coin,
                    txid,
                    ours: own == Some(coin),
                },
            )
        };
        let rank = (details.confirmation_time.is_some(), found.0);
        if best.as_ref().is_none_or(|(r, _)| rank > *r) {
            best = Some((rank, found.1));
        }
    }
    best.map_or(OnChain::Unseen, |(_, found)| found)
}

/// Records why the session does not end as a payjoin. The first cause
/// stays, except `spent_elsewhere`, which replaces any.
fn set_cause(session: &mut PayjoinReceiveSessionDto, code: &str, reason: String) {
    if session.reason_code.is_none() || code == REASON_SPENT_ELSEWHERE {
        session.reason_code = Some(code.into());
        session.reason = Some(reason);
    }
}

fn close(
    path: &Path,
    file: &mut ReceiveFile,
    state: &str,
    code: &str,
    reason: &str,
) -> Result<(), String> {
    file.session.state = state.into();
    set_cause(&mut file.session, code, reason.into());
    file.session.last_error = None;
    save(path, file)?;
    eprintln!("[payjoin] receive session {} {state}", file.session.id);
    Ok(())
}

/// Records the transaction that paid this wallet.
fn settle(path: &Path, file: &mut ReceiveFile, state: &str, txid: String) -> Result<(), String> {
    file.session.state = state.into();
    file.session.txid = Some(txid.clone());
    file.session.last_error = None;
    save(path, file)?;
    if state == COMPLETED {
        if let Some(dir) = path.parent().and_then(Path::parent) {
            record_payjoin(dir, &txid);
        }
    }
    eprintln!(
        "[payjoin] receive session {} {state}: {txid}",
        file.session.id
    );
    Ok(())
}

/// Brings a session that holds an Original in line with the history: the
/// payjoin there → `completed`, the Original → `paid_original`, a coin
/// spent by another transaction → `failed`. A `failed` session is not
/// settled: the payjoin found later completes it, and clears a
/// `spent_elsewhere` it contradicts (a refused broadcast's guess).
fn reconcile(btc: &WalletManager, path: &Path, file: &mut ReceiveFile) -> Result<OnChain, String> {
    if is_settled(&file.session.state) {
        return Ok(OnChain::Unseen);
    }
    let found = on_chain(btc, file);
    if matches!(found, OnChain::Payjoin(_))
        && file.session.reason_code.as_deref() == Some(REASON_SPENT_ELSEWHERE)
    {
        file.session.reason_code = None;
        file.session.reason = None;
    }
    match &found {
        OnChain::Unseen => {}
        OnChain::Original(txid) => {
            set_cause(
                &mut file.session,
                REASON_ORIGINAL_SEEN,
                "the sender's Original is in the wallet's history: it paid this wallet \
                 without the payjoin"
                    .into(),
            );
            settle(path, file, PAID_ORIGINAL, txid.clone())?;
        }
        OnChain::Payjoin(txid) => settle(path, file, COMPLETED, txid.clone())?,
        OnChain::Elsewhere { coin, txid, ours } => {
            let why = if *ours {
                format!(
                    "this wallet's coin {coin} was spent by transaction {txid}: the payjoin \
                     can no longer confirm; payjoin_receive_fallback broadcasts the sender's \
                     Original"
                )
            } else {
                format!(
                    "the sender's coin {coin} was spent by transaction {txid}: neither the \
                     payjoin nor the Original can confirm"
                )
            };
            if file.session.state != FAILED || file.session.reason.as_deref() != Some(&why) {
                close(path, file, FAILED, REASON_SPENT_ELSEWHERE, &why)?;
            }
        }
    }
    Ok(found)
}

/// Past the link's expiry, a session still waiting for the Original or for
/// this wallet's signature ends: the sender can no longer fetch a
/// proposal. Returns whether it ended now.
fn expire(path: &Path, file: &mut ReceiveFile, now: u64) -> Result<bool, String> {
    let open = matches!(file.session.state.as_str(), WAITING | REQUEST_READY);
    if !open || now < file.session.expires_at.max(0) as u64 {
        return Ok(false);
    }
    let reason = if file.original_tx.is_some() {
        "the link expired before the proposal reached the sender; payjoin_receive_fallback \
         broadcasts the sender's Original"
    } else {
        "the link expired before a sender paid it"
    };
    close(path, file, EXPIRED, REASON_EXPIRED, reason)?;
    Ok(true)
}

/// The open wallet, when it is `file`'s.
fn wallet_of<'a>(state: &'a AppState, file: &ReceiveFile) -> Option<&'a WalletManager> {
    state
        .bitcoin
        .as_ref()
        .filter(|_| state.active_wallet_id.as_deref() == Some(file.wallet_id.as_str()))
}

// ── The Original's checks ────────────────────────────────────────────────────

/// `psbt`'s inputs and outputs as the review shows them; `own` is the
/// coin this wallet adds.
fn io_rows(
    btc: &WalletManager,
    psbt: &Psbt,
    address: &str,
    own: Option<OutPoint>,
) -> (Vec<PayjoinIoDto>, Vec<PayjoinIoDto>) {
    let (inputs, outputs) = btc.preview_psbt_io(psbt, &[address.to_string()]);
    let inputs = inputs
        .into_iter()
        .zip(&psbt.unsigned_tx.input)
        .map(|(io, txin)| PayjoinIoDto {
            io: io_to_dto(io),
            is_mine: own == Some(txin.previous_output),
        })
        .collect();
    let outputs = outputs
        .into_iter()
        .zip(&psbt.unsigned_tx.output)
        .map(|(io, out)| PayjoinIoDto {
            io: io_to_dto(io),
            is_mine: btc.is_mine(&out.script_pubkey),
        })
        .collect();
    (inputs, outputs)
}

/// The Original as a PSBT for its review: its inputs carry what they spend
/// when the proposal says it.
fn original_view(original: &Transaction, proposal: Option<&Psbt>) -> Result<Psbt, String> {
    let mut psbt = Psbt::from_unsigned_tx(unsigned(original)).map_err(|e| e.to_string())?;
    if let Some(p) = proposal {
        for (i, txin) in original.input.iter().enumerate() {
            if let Some(j) = p
                .unsigned_tx
                .input
                .iter()
                .position(|x| x.previous_output == txin.previous_output)
            {
                psbt.inputs[i].witness_utxo = p.inputs[j].witness_utxo.clone();
                psbt.inputs[i].non_witness_utxo = p.inputs[j].non_witness_utxo.clone();
            }
        }
    }
    Ok(psbt)
}

/// Runs the checks on the Original that arrived (needs the session's
/// wallet open): `request_ready` with the proposal, or `failed` /
/// `expired` with the reason.
fn judge(state: &AppState, path: &Path, file: &mut ReceiveFile) -> Result<(), String> {
    let Some(btc) = wallet_of(state, file) else {
        file.session.last_error = Some(
            "the wallet was closed before the sender's payment could be checked: call \
             payjoin_receive_step with the wallet open"
                .into(),
        );
        return save(path, file);
    };
    let candidates = match candidates(state, btc) {
        Ok(c) => c,
        Err(e) => {
            file.session.last_error = Some(format!("the wallet's coins are unreadable: {e}"));
            return save(path, file);
        }
    };
    let seen_file = seen_path(state, &file.wallet_id)?;
    let seen = load_seen(&seen_file);
    let id = file.session.id.clone();
    let is_own_coin = |op: &OutPoint| btc.own_utxo(op).is_some();
    let seen_before = |op: &OutPoint| seen.get(&op.to_string()).is_some_and(|s| *s != id);
    let is_mine = |s: &Script| btc.is_mine(s);
    let view = recv::WalletView {
        is_own_coin: &is_own_coin,
        seen_before: &seen_before,
        is_mine: &is_mine,
        candidates,
    };
    let report = recv::check_original(&mut file.log, &view);
    if let Some(arrived) = &report.original {
        if let Err(e) = record_seen(&seen_file, &arrived.tx, &id) {
            eprintln!(
                "[payjoin] receive session {id}: could not record the Original's coins ({e})"
            );
        }
        file.session.original_txid = Some(arrived.tx.compute_txid().to_string());
        file.session.received_sats = Some(arrived.received_sats as i64);
    }
    let address = file.session.address.clone();
    match report.result {
        Ok(proposal) => {
            let arrived = report.original.ok_or("the Original is missing")?;
            let facts = &proposal.facts;
            let own = facts.contributed.map(|(op, _)| op);
            let view = original_view(&arrived.tx, Some(&proposal.psbt))?;
            let (inputs, outputs) = io_rows(btc, &view, &address, None);
            file.session.original = Some(PayjoinOriginalDto {
                inputs,
                outputs,
                fee_sats: facts.original_fee_sats as i64,
            });
            let (inputs, outputs) = io_rows(btc, &proposal.psbt, &address, own);
            file.session.proposal = Some(PayjoinReceiveProposalDto {
                inputs,
                outputs,
                fee_sats: facts.fee_sats as i64,
                contributed: facts.contributed.map(|(op, v)| PayjoinContributionDto {
                    outpoint: op.to_string(),
                    amount_sats: v as i64,
                }),
                receive_sats: facts.receive_sats as i64,
                fee_contribution_sats: facts.fee_contribution_sats as i64,
            });
            file.session.can_contribute = own.is_some();
            file.original_tx = Some(serialize_hex(&arrived.tx));
            file.proposal_psbt = Some(WalletManager::psbt_to_base64(&proposal.psbt));
            file.session.state = REQUEST_READY.into();
            file.session.last_error = None;
            save(path, file)?;
            eprintln!("[payjoin] receive session {id} {REQUEST_READY}");
            Ok(())
        }
        Err((code, why)) => {
            if let Some(arrived) = &report.original {
                if code == REASON_PROPOSAL_FAILED {
                    // The Original passed every check: it can still pay.
                    file.original_tx = Some(serialize_hex(&arrived.tx));
                }
                if let Ok(view) = original_view(&arrived.tx, None) {
                    let (inputs, outputs) = io_rows(btc, &view, &address, None);
                    file.session.original = Some(PayjoinOriginalDto {
                        inputs,
                        outputs,
                        fee_sats: 0,
                    });
                }
            }
            let end = if code == REASON_EXPIRED {
                EXPIRED
            } else {
                FAILED
            };
            close(path, file, end, code, &why)
        }
    }
}

// ── payjoin_receive_step ─────────────────────────────────────────────────────

/// A round built under the lock, to be sent outside it.
pub(crate) struct Round {
    id: String,
    path: PathBuf,
    revision: u64,
    prepared: recv::ReceivePrepared,
    transport: Transport,
}

pub(crate) enum Begin {
    Done(PayjoinReceiveSessionDto),
    Round(Round),
}

/// Under the lock: the session's next request, or why there is none.
pub(crate) fn begin_step(state: &mut AppState, p: &PayjoinIdParams) -> Result<Begin, String> {
    let path = session_path(state, &p.wallet_id, &p.id)?;
    if state.payjoin_inflight.contains(&p.id) {
        return Err(tagged(
            ERR_PAYJOIN_BUSY,
            "a round of this session is still running",
        ));
    }
    let mut file = load(&path)?;
    if let Some(btc) = wallet_of(state, &file) {
        reconcile(btc, &path, &mut file)?;
    }
    let now = now_secs();
    if expire(&path, &mut file, now)? {
        return Ok(Begin::Done(file.session));
    }
    if file.session.state == WAITING && file.log.awaits_checks() {
        judge(state, &path, &mut file)?;
        return Ok(Begin::Done(file.session));
    }
    let sends = match file.session.state.as_str() {
        WAITING => true,
        // A signed proposal whose post did not get through.
        REQUEST_READY => file.log.is_finalized(),
        _ => false,
    };
    if !sends {
        return Ok(Begin::Done(file.session));
    }
    match prepare(state, &file, now) {
        Ok(prepared) => {
            state.payjoin_inflight.insert(p.id.clone());
            Ok(Begin::Round(Round {
                id: p.id.clone(),
                path,
                revision: file.revision,
                prepared,
                transport: transport(state),
            }))
        }
        Err(e) => end_unprepared(&path, &mut file, e).map(Begin::Done),
    }
}

fn prepare(
    state: &AppState,
    file: &ReceiveFile,
    now: u64,
) -> Result<recv::ReceivePrepared, PrepareError> {
    let relays = state.endpoints().payjoin_ohttp_relays().value;
    let relay = pj::pick_relay(&relays, &file.session.endpoint, file.relay_cursor);
    recv::prepare(
        &file.log,
        relay.as_deref(),
        now,
        file.session.expires_at.max(0) as u64,
    )
}

/// A round that could not be built: the session as it ends, or the error.
fn end_unprepared(
    path: &Path,
    file: &mut ReceiveFile,
    e: PrepareError,
) -> Result<PayjoinReceiveSessionDto, String> {
    match e {
        PrepareError::Expired => {
            close(
                path,
                file,
                EXPIRED,
                REASON_EXPIRED,
                "the link expired before the payjoin was made",
            )?;
        }
        PrepareError::Closed => {
            close(
                path,
                file,
                FAILED,
                REASON_DIRECTORY_ERROR,
                "the session was closed",
            )?;
        }
        PrepareError::Invalid(why) if why.starts_with(ERR_PAYJOIN_NO_RELAY) => return Err(why),
        PrepareError::Invalid(why) => close(path, file, FAILED, REASON_DIRECTORY_ERROR, &why)?,
    }
    Ok(file.session.clone())
}

/// Reads one round's answer into `file` (saved), and runs the Original's
/// checks when it came.
fn apply(
    state: &AppState,
    path: &Path,
    file: &mut ReceiveFile,
    outcome: ReceiveOutcome,
) -> Result<(), String> {
    match outcome {
        ReceiveOutcome::NothingYet => file.session.last_error = None,
        ReceiveOutcome::Original => {
            file.session.last_error = None;
            save(path, file)?;
            return judge(state, path, file);
        }
        ReceiveOutcome::Posted => {
            file.session.state = PROPOSAL_SENT.into();
            file.session.last_error = None;
            save(path, file)?;
            eprintln!(
                "[payjoin] receive session {} {PROPOSAL_SENT}",
                file.session.id
            );
            return Ok(());
        }
        ReceiveOutcome::Transient(why) => {
            file.session.last_error = Some(why);
            file.relay_cursor = file.relay_cursor.wrapping_add(1);
        }
        ReceiveOutcome::Fatal(code, why) => return close(path, file, FAILED, code, &why),
    }
    save(path, file)
}

/// Under the lock again: reads the round's answer into the session.
pub(crate) fn finish_round(
    state: &mut AppState,
    round: Round,
    answer: Result<pj::HttpAnswer, String>,
) -> Result<PayjoinReceiveSessionDto, String> {
    state.payjoin_inflight.remove(&round.id);
    let mut file = load(&round.path)?;
    if file.revision != round.revision {
        // Forgotten or otherwise changed while the round ran.
        return Ok(file.session);
    }
    let outcome = recv::process(&mut file.log, round.prepared, answer);
    apply(state, &round.path, &mut file, outcome)?;
    Ok(file.session)
}

/// `payjoin_receive_step` with the round inside the lock (dispatch; the
/// host path is [`step_unlocked`]).
pub fn step_locked(
    state: &mut AppState,
    p: &PayjoinIdParams,
) -> Result<PayjoinReceiveSessionDto, String> {
    match begin_step(state, p)? {
        Begin::Done(session) => Ok(session),
        Begin::Round(round) => {
            let answer = (round.transport)(&round.prepared.request);
            finish_round(state, round, answer)
        }
    }
}

/// `payjoin_receive_step` as [`crate::TemplarLib::call`] runs it: the
/// request is built under the lock, sent without it (a directory holds a
/// poll up to 30 s), and its answer read under the lock again. Returns the
/// `{"ok"}` / `{"err"}` envelope.
pub fn step_unlocked(lock: &Mutex<AppState>, params: &Value) -> Value {
    let relock = || lock.lock().unwrap_or_else(PoisonError::into_inner);
    let begun = {
        let mut state = relock();
        begin_from_params(&mut state, params)
    };
    let round = match begun {
        Ok(Begin::Done(session)) => return envelope(Ok(session)),
        Ok(Begin::Round(round)) => round,
        Err(e) => return envelope(Err(e)),
    };
    let mut guard = InflightGuard::new(lock, &round.id);
    let answer = (round.transport)(&round.prepared.request);
    guard.disarm();
    let mut state = relock();
    let result = finish_round(&mut state, round, answer);
    drop(state);
    envelope(result)
}

fn begin_from_params(state: &mut AppState, params: &Value) -> Result<Begin, String> {
    // The same gate `dispatch` puts in front of every method but `version`.
    if let Some(err) = &state.startup_error {
        return Err(err.clone());
    }
    let p: PayjoinIdParams = serde_json::from_value(params.clone()).map_err(|e| e.to_string())?;
    crate::dispatch::ensure_wallet_open(state, &p.wallet_id)?;
    begin_step(state, &p)
}

fn envelope(result: Result<PayjoinReceiveSessionDto, String>) -> Value {
    match result {
        Ok(session) => serde_json::json!({ "ok": session }),
        Err(e) => serde_json::json!({ "err": e }),
    }
}

// ── payjoin_receive_finish ───────────────────────────────────────────────────

fn busy(state: &AppState, id: &str) -> Result<(), String> {
    if state.payjoin_inflight.contains(id) {
        return Err(tagged(
            ERR_PAYJOIN_BUSY,
            "a round of this session is still running",
        ));
    }
    Ok(())
}

/// Checks the stored proposal again, right before the signature, then
/// signs this wallet's coin into the session's log: the proposal is the
/// one the crate holds; the coin is still an unspent coin of this wallet
/// worth what was checked, neither frozen nor held by another session; the
/// proposal still pays this wallet at least what the Original paid plus
/// the coin, minus the capped fee share.
fn sign_checked(
    state: &AppState,
    btc: &WalletManager,
    path: &Path,
    file: &mut ReceiveFile,
) -> Result<(), String> {
    let refuse = |file: &mut ReceiveFile, why: String| -> String {
        if let Err(e) = close(path, file, FAILED, REASON_PROPOSAL_FAILED, &why) {
            return e;
        }
        tagged(ERR_PAYJOIN_STATE, why)
    };
    let Some(stored) = stored_proposal(file) else {
        return Err(refuse(file, "the checked proposal is unreadable".into()));
    };
    let pending = match recv::pending_proposal(&file.log) {
        Ok(p) => p,
        Err(e) => return Err(refuse(file, e)),
    };
    if pending != stored {
        return Err(refuse(
            file,
            "the proposal is not the one that was checked".into(),
        ));
    }
    let original = match original_tx(file) {
        Ok(Some(tx)) => tx,
        Ok(None) => return Err(refuse(file, "the sender's Original is missing".into())),
        Err(e) => return Err(refuse(file, e)),
    };
    let own = match contributed(file) {
        Ok(c) => c,
        Err(e) => return Err(refuse(file, e)),
    };
    if let Some((op, value)) = own {
        match btc.own_utxo(&op).filter(|u| !u.is_spent) {
            None => {
                return Err(refuse(
                    file,
                    format!("coin {op} is no longer an unspent coin of this wallet"),
                ))
            }
            Some(u) if u.txout.value.to_sat() != value => {
                return Err(refuse(
                    file,
                    format!("coin {op} is not worth what was checked"),
                ))
            }
            Some(_) => {}
        }
    }
    // Frozen since, or held by another session: refused, the session
    // unchanged (unfreezing lets it go on).
    BtcHolds::of(state).refuse_psbt(&stored, true)?;
    let is_mine = |s: &Script| btc.is_mine(s);
    if let Err((_, why)) = recv::proposal_facts(&stored, &original, own, &is_mine) {
        return Err(refuse(file, why));
    }
    let mut signed = stored;
    if let Some((op, _)) = own {
        btc.sign_payjoin_input(&mut signed, &op)
            .map_err(|e| e.to_string())?;
    }
    recv::finalize(&mut file.log, &signed)?;
    save(path, file)
}

/// Signs the proposal (checked again first) and posts it to the sender
/// through the directory, under the lock (30 s bound): `proposal_sent`. A
/// post that did not get through leaves `request_ready` with `last_error`;
/// finish or step posts the signed proposal again.
pub fn finish(state: &AppState, p: &PayjoinIdParams) -> Result<PayjoinReceiveSessionDto, String> {
    let btc = state.bitcoin.as_ref().ok_or("Bitcoin wallet not open")?;
    let path = session_path(state, &p.wallet_id, &p.id)?;
    busy(state, &p.id)?;
    let mut file = load(&path)?;
    reconcile(btc, &path, &mut file)?;
    let now = now_secs();
    expire(&path, &mut file, now)?;
    match file.session.state.as_str() {
        REQUEST_READY => {}
        PROPOSAL_SENT | COMPLETED | PAID_ORIGINAL => return Ok(file.session),
        other => {
            return Err(tagged(
                ERR_PAYJOIN_STATE,
                match &file.session.reason {
                    Some(why) => format!("the session is {other}: {why}"),
                    None => {
                        format!("the session is {other}; finishing needs a request_ready session")
                    }
                },
            ))
        }
    }
    if !file.log.is_finalized() {
        sign_checked(state, btc, &path, &mut file)?;
    }
    match prepare(state, &file, now) {
        Ok(prepared) => {
            let answer = transport(state)(&prepared.request);
            let outcome = recv::process(&mut file.log, prepared, answer);
            apply(state, &path, &mut file, outcome)?;
            Ok(file.session)
        }
        Err(e) => end_unprepared(&path, &mut file, e),
    }
}

// ── payjoin_receive_fallback ─────────────────────────────────────────────────

/// Broadcasts the sender's Original: it pays this wallet without the
/// payjoin. Allowed while the session holds an Original that no other
/// transaction made invalid. A node refusing it because another
/// transaction spends its coins ends the session `failed`
/// (`spent_elsewhere`), its coin released; the node's answer is returned.
pub fn fallback(state: &mut AppState, p: &PayjoinIdParams) -> Result<Value, String> {
    let btc = state.bitcoin.as_ref().ok_or("Bitcoin wallet not open")?;
    let path = session_path(state, &p.wallet_id, &p.id)?;
    busy(state, &p.id)?;
    let mut file = load(&path)?;
    let found = reconcile(btc, &path, &mut file)?;
    match file.session.state.as_str() {
        PAID_ORIGINAL => return Ok(serde_json::json!({ "txid": file.session.txid })),
        COMPLETED => {
            return Err(tagged(
                ERR_PAYJOIN_STATE,
                "the payjoin paid this wallet; the Original spends the same coins",
            ))
        }
        _ => {}
    }
    if let OnChain::Elsewhere {
        coin,
        txid,
        ours: false,
    } = &found
    {
        return Err(tagged(
            ERR_PAYJOIN_STATE,
            format!("the sender's coin {coin} was spent by transaction {txid}"),
        ));
    }
    let Some(original) = original_tx(&file)? else {
        return Err(tagged(
            ERR_PAYJOIN_STATE,
            format!(
                "the session is {} and holds no Original that can be broadcast",
                file.session.state
            ),
        ));
    };
    let txid = original.compute_txid().to_string();
    match send_tx(state, original) {
        Ok(()) => {}
        Err(e) if already_broadcast(&e) => {}
        // The sender spent its coins in another transaction (it cancelled,
        // or paid twice): that one is not this wallet's, so the history
        // never shows it, and the session ends here. Signed, the proposal
        // may be that transaction: the history then completes the session.
        Err(e) if spent_by_another(&e) => {
            let why = if file.log.is_finalized() {
                "the node refused the sender's Original: another transaction spends its coins. \
                 The sender withdrew the payment, or broadcast the payjoin, which the synced \
                 history then records"
            } else {
                "the node refused the sender's Original: the sender spent its coins in another \
                 transaction, so the payment was withdrawn"
            };
            close(&path, &mut file, FAILED, REASON_SPENT_ELSEWHERE, why)?;
            return Err(e);
        }
        Err(e) => {
            file.session.last_error = Some(e.clone());
            save(&path, &mut file)?;
            return Err(e);
        }
    }
    set_cause(
        &mut file.session,
        REASON_USER,
        "the sender's Original was broadcast at the user's request".into(),
    );
    settle(&path, &mut file, PAID_ORIGINAL, txid.clone())?;
    Ok(serde_json::json!({ "txid": txid }))
}

// ── payjoin_receive_list / payjoin_receive_forget ────────────────────────────

pub fn list(state: &AppState, wallet_id: &str) -> Result<Vec<PayjoinReceiveSessionDto>, String> {
    let mut sessions: Vec<PayjoinReceiveSessionDto> = all_sessions(state, wallet_id)?
        .into_iter()
        .map(|f| f.session)
        .collect();
    sessions.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
    Ok(sessions)
}

/// Deletes a session's record, which releases its coin. Refused while the
/// sender may still complete the payjoin (`request_ready`, `proposal_sent`
/// before the link expires): end it with `payjoin_receive_fallback`, or
/// wait. The coins its Original offered stay remembered.
pub fn forget(state: &AppState, p: &PayjoinIdParams) -> Result<(), String> {
    let path = session_path(state, &p.wallet_id, &p.id)?;
    busy(state, &p.id)?;
    let mut file = load(&path)?;
    if let Some(btc) = wallet_of(state, &file) {
        reconcile(btc, &path, &mut file)?;
    }
    let now = now_secs();
    expire(&path, &mut file, now)?;
    let live = matches!(file.session.state.as_str(), REQUEST_READY | PROPOSAL_SENT)
        && now < file.session.expires_at.max(0) as u64;
    if live {
        return Err(tagged(
            ERR_PAYJOIN_STATE,
            format!(
                "the session is {} and the sender may still pay with the payjoin; \
                 payjoin_receive_fallback broadcasts its Original, or forget the session \
                 once the link has expired",
                file.session.state
            ),
        ));
    }
    std::fs::remove_file(&path).map_err(|e| format!("Cannot remove the payjoin session: {e}"))?;
    eprintln!("[payjoin] receive session {} forgotten", file.session.id);
    Ok(())
}
