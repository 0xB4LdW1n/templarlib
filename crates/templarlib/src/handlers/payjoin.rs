//! Payjoin send sessions (BIP 78 v1, BIP 77 v2): `parse_bitcoin_uri` and
//! the `payjoin_*` methods, over `templar_core::bitcoin::payjoin`.
//!
//! A session is one JSON file, `<bitcoin data root>/payjoin/<wallet id>/
//! <session id>.json` (written whole, temp file then rename): the public
//! session object, the signed Original (the fallback), the fee terms, the
//! protocol state (the v1 sender or the v2 event log) and a revision
//! number. It holds no wallet secret; the v2 log holds the HPKE key that
//! decrypts the receiver's reply.
//!
//! The inputs of a session's Original are reserved (see [`Reservations`])
//! from `payjoin_start` until the session is `completed`, `fallback` or
//! forgotten: no other transaction may spend them while the receiver may
//! still broadcast the Original or its payjoin. A session can be forgotten
//! before its Original leaves the device, or once one of the two
//! transactions was broadcast; in between the exits are `payjoin_finish`
//! and `payjoin_fallback` (`PAYJOIN_ORIGINAL_EXPOSED`), unless another
//! transaction spent a coin of the Original. Step, finish, fallback and
//! forget first read the wallet's history (`reconcile`): the Original or
//! the payjoin found there settles the session without a broadcast.
//!
//! An exposed session can also be cancelled: `payjoin_cancel_preview`
//! builds (and keeps) a transaction spending the Original's inputs back to
//! this wallet at a fee that replaces the Original, and `payjoin_cancel`
//! signs and broadcasts it (`cancelled`). It is a race the history settles:
//! the Original or the payjoin confirmed instead makes the session
//! `fallback` or `completed` after all.
//!
//! `payjoin_step` makes one network round. [`crate::TemplarLib::call`] runs
//! that round outside the engine mutex ([`step_unlocked`]): the request is
//! built under the lock, sent without it, and its answer read under the
//! lock again. Nothing outside the lock touches a wallet or `AppState`; a
//! session whose file changed meanwhile (fallback, forget, wallet deleted)
//! drops the answer. One round per session at a time
//! (`AppState::payjoin_inflight`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use bdk_wallet::bitcoin::psbt::Psbt;
use bdk_wallet::bitcoin::{OutPoint, Transaction, Txid};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use templar_core::bitcoin::payjoin::{
    self as pj, OriginalTerms, PrepareError, StepOutcome, ERR_PAYJOIN_AMOUNT, ERR_PAYJOIN_BUSY,
    ERR_PAYJOIN_INVALID_PSBT, ERR_PAYJOIN_INVALID_URI, ERR_PAYJOIN_NEEDS_SIGNED_PSBT,
    ERR_PAYJOIN_NOT_FOUND, ERR_PAYJOIN_NO_RELAY, ERR_PAYJOIN_ORIGINAL_EXPOSED,
    ERR_PAYJOIN_RESERVED, ERR_PAYJOIN_STATE, REASON_CANCELLED, REASON_EXPIRED,
    REASON_ORIGINAL_SEEN, REASON_PROPOSAL_REJECTED, REASON_RECEIVER_CLOSED, REASON_RECEIVER_ERROR,
    REASON_SPENT_ELSEWHERE, REASON_TIMEOUT, REASON_USER,
};
use templar_core::bitcoin::psbt::check_input_utxos;
use templar_core::bitcoin::wallet::{refuse_frozen_inputs, reject_absurd_fee};
use templar_core::{CoinChain, WalletManager};

use crate::handlers::bitcoin::io_to_dto;
use crate::handlers::holds::BtcHolds;
use crate::handlers::PAYJOIN_DIR;
use crate::state::AppState;
use crate::types::{
    FallbackCause, ParseBitcoinUriParams, PayjoinCancelParams, PayjoinCancelPreviewDto,
    PayjoinCancelPreviewParams, PayjoinFallbackParams, PayjoinFinishParams, PayjoinIdParams,
    PayjoinIoDto, PayjoinOriginalDto, PayjoinProposalDto, PayjoinRelaysDto, PayjoinSessionDto,
    PayjoinStartParams, PayjoinUriDto, PaymentUriDto,
};

const CREATED: &str = "created";
const WAITING: &str = "waiting";
const PROPOSAL_READY: &str = "proposal_ready";
const COMPLETED: &str = "completed";
const FALLBACK: &str = "fallback";
const FAILED: &str = "failed";
const EXPIRED: &str = "expired";
const CANCELLED: &str = "cancelled";

const EXPIRED_REASON: &str = "the receiver's payjoin endpoint expired before its proposal came";

/// Version of the session file layout.
const FILE_FORMAT: u32 = 1;

/// A transaction of the session was broadcast: its coins are free again.
fn is_settled(state: &str) -> bool {
    matches!(state, COMPLETED | FALLBACK | CANCELLED)
}

pub(crate) fn tagged(tag: &str, text: impl std::fmt::Display) -> String {
    format!("{tag}: {text}")
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Sends one round's request. Real HTTP outside tests; a test may put an
/// in-process receiver in its place (`AppState::payjoin_transport`).
pub(crate) type Transport =
    Arc<dyn Fn(&pj::HttpRequest) -> Result<pj::HttpAnswer, String> + Send + Sync>;

/// Broadcasts a session's transaction. The wallet's Electrum backend outside
/// tests; a test may record the transaction instead
/// (`AppState::payjoin_broadcast`).
#[cfg(test)]
pub(crate) type Broadcaster = Arc<dyn Fn(&Transaction) -> Result<(), String> + Send + Sync>;

/// Sends `tx` and records it in the open wallet's history, as unconfirmed.
pub(crate) fn send_tx(state: &mut AppState, tx: Transaction) -> Result<(), String> {
    #[cfg(test)]
    if let Some(hook) = state.payjoin_broadcast.clone() {
        hook(&tx)?;
        if let Some(btc) = state.bitcoin.as_mut() {
            btc.record_sent(tx);
        }
        return Ok(());
    }
    let btc = state.bitcoin.as_mut().ok_or("Bitcoin wallet not open")?;
    btc.broadcast(tx).map(|_| ()).map_err(|e| e.to_string())
}

pub(crate) fn transport(_state: &AppState) -> Transport {
    #[cfg(test)]
    if let Some(t) = &_state.payjoin_transport {
        return t.clone();
    }
    Arc::new(http_transport)
}

/// The request through the engine's HTTP client: no redirects, the
/// round's timeout, a bounded answer, error texts without the URL. A GET
/// with a proxy (a directory's keys) is tunnelled through that relay.
fn http_transport(request: &pj::HttpRequest) -> Result<pj::HttpAnswer, String> {
    #[cfg(feature = "block-filters")]
    if let Some(relay) = &request.proxy {
        if templar_core::route::tor_enabled() && request.method == "GET" {
            let answer = templar_core::http::keys_via_tor(
                relay,
                &request.url,
                request.content_type,
                request.max_answer_bytes,
            )?;
            return Ok(pj::HttpAnswer {
                status: answer.status.as_u16(),
                body: answer.body,
            });
        }
    }
    let client = match &request.proxy {
        Some(relay) => templar_core::http::client_through(request.timeout, relay)?,
        None => templar_core::http::client(request.timeout)?,
    };
    let builder = match request.method {
        "GET" => client
            .get(&request.url)
            .header(reqwest::header::ACCEPT, request.content_type),
        _ => client
            .post(&request.url)
            .header(reqwest::header::CONTENT_TYPE, request.content_type)
            .body(request.body.clone()),
    };
    let answer = templar_core::http::send_bytes(builder, request.max_answer_bytes)?;
    Ok(pj::HttpAnswer {
        status: answer.status.as_u16(),
        body: answer.body,
    })
}

// ── Session files ────────────────────────────────────────────────────────────

/// One session on disk.
#[derive(Serialize, Deserialize, Clone)]
struct SessionFile {
    format: u32,
    wallet_id: String,
    /// Bumped by every write: a round whose session changed while it ran
    /// drops its answer.
    revision: u64,
    session: PayjoinSessionDto,
    /// The signed Original (base64): the fallback, and the terms a
    /// proposal is judged against.
    original_psbt: String,
    output_substitution: bool,
    /// Which OHTTP relay the next v2 round uses; moves on after a failure.
    relay_cursor: u32,
    protocol: pj::Protocol,
    /// A proposal that passed the crate's checklist and still waits for the
    /// wallet's own checks (the wallet was closed when it arrived).
    #[serde(default)]
    received_proposal: Option<String>,
    /// The transaction that voids the Original, as `payjoin_cancel_preview`
    /// built it.
    #[serde(default)]
    cancel: Option<CancelDraft>,
    /// Every cancellation ever signed: any of them may be on the network,
    /// and the history check recognises them.
    #[serde(default)]
    cancel_txids: Vec<String>,
}

/// A cancellation kept between `payjoin_cancel_preview` and
/// `payjoin_cancel`.
#[derive(Serialize, Deserialize, Clone)]
struct CancelDraft {
    /// Unsigned (base64), with the data a signer needs.
    psbt: String,
    /// Its signed size as built, vB.
    vsize: u64,
    /// The least fee it may pay.
    min_fee_sats: u64,
    /// Signed (consensus hex), once `payjoin_cancel` signed it: sent again
    /// as is after a failed broadcast.
    #[serde(default)]
    signed_tx: Option<String>,
}

/// `<bitcoin data root>/payjoin/<wallet_id>`: per wallet, per network.
pub(crate) fn wallet_dir(state: &AppState, wallet_id: &str) -> Result<PathBuf, String> {
    if wallet_id.is_empty()
        || !wallet_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(tagged(ERR_PAYJOIN_NOT_FOUND, "invalid wallet id"));
    }
    Ok(state
        .bitcoin_backend()
        .data_root(&state.data_dir)
        .join(PAYJOIN_DIR)
        .join(wallet_id))
}

fn session_path(state: &AppState, wallet_id: &str, id: &str) -> Result<PathBuf, String> {
    if !pj::is_session_id(id) {
        return Err(tagged(ERR_PAYJOIN_NOT_FOUND, "no session has that id"));
    }
    Ok(wallet_dir(state, wallet_id)?.join(format!("{id}.json")))
}

fn load(path: &Path) -> Result<SessionFile, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(tagged(ERR_PAYJOIN_NOT_FOUND, "no session has that id"))
        }
        Err(e) => return Err(format!("Cannot read the payjoin session: {e}")),
    };
    let mut file: SessionFile = serde_json::from_str(&raw).map_err(|e| {
        format!("The payjoin session file is corrupt ({e}); it was left untouched.")
    })?;
    file.derive();
    Ok(file)
}

impl SessionFile {
    /// Sets what the session object derives from the file:
    /// `cancel_pending`, a kept cancellation of a session not settled.
    fn derive(&mut self) {
        self.session.cancel_pending = self.cancel.is_some() && !is_settled(&self.session.state);
    }
}

fn save(path: &Path, file: &mut SessionFile) -> Result<(), String> {
    file.revision += 1;
    file.derive();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("Cannot create {PAYJOIN_DIR}: {e}"))?;
    }
    let json = serde_json::to_string_pretty(file)
        .map_err(|e| format!("Cannot serialize the payjoin session: {e}"))?;
    templar_core::registry::atomic_write(path, &json).map_err(|e| e.to_string())
}

/// Every readable session of the open wallet.
fn all_sessions(state: &AppState, wallet_id: &str) -> Result<Vec<SessionFile>, String> {
    let dir = wallet_dir(state, wallet_id)?;
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Cannot read the payjoin sessions: {e}")),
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
            Err(e) => eprintln!("[payjoin] skipped a session file: {e}"),
        }
    }
    Ok(out)
}

// ── Reserved coins ───────────────────────────────────────────────────────────

/// The coins a wallet's open payjoin sessions hold: the inputs of every
/// Original whose session is not `completed`, `fallback` or `cancelled` and
/// has not been forgotten. Not frozen coins (the user's list is untouched): they
/// are left out of automatic selection and refused everywhere else
/// (`PAYJOIN_RESERVED`), and released when the session settles.
#[derive(Default)]
pub(crate) struct Reservations {
    /// Outpoint (`txid:vout`) → id of the session that holds it.
    coins: BTreeMap<String, String>,
    /// Unsigned txids of the transactions a session waits to have signed
    /// by this wallet — a `proposal_ready` proposal, a previewed
    /// cancellation: signing one is the session's own business.
    proposals: BTreeSet<Txid>,
}

impl Reservations {
    /// Holds `outpoint` for session `id` (a receive session's coin).
    pub(crate) fn hold(&mut self, outpoint: String, id: String) {
        self.coins.insert(outpoint, id);
    }

    /// Lets the proposal whose unsigned txid is `txid` be signed although
    /// it spends a held coin: its session signs it.
    pub(crate) fn allow_signing(&mut self, txid: Txid) {
        self.proposals.insert(txid);
    }

    /// Every reserved outpoint.
    pub(crate) fn coins(&self) -> impl Iterator<Item = &String> {
        self.coins.keys()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.coins.is_empty()
    }

    pub(crate) fn holds(&self, outpoint: &str) -> bool {
        templar_core::canonical_outpoint(outpoint).is_some_and(|op| self.coins.contains_key(&op))
    }

    /// Refuses the first reserved outpoint of `spent`.
    pub(crate) fn refuse<I, S>(&self, spent: I) -> Result<(), String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.refuse_held_by_others(spent, None)
    }

    /// Refuses the first outpoint of `spent` held by a session other than
    /// `own` (none: by any session).
    fn refuse_held_by_others<I, S>(&self, spent: I, own: Option<&str>) -> Result<(), String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        if self.coins.is_empty() {
            return Ok(());
        }
        for op in spent {
            let Some(op) = templar_core::canonical_outpoint(op.as_ref()) else {
                continue;
            };
            if let Some(id) = self.coins.get(&op).filter(|id| Some(id.as_str()) != own) {
                return Err(tagged(
                    ERR_PAYJOIN_RESERVED,
                    format!(
                        "coin {op} is held by payjoin session {id}; it is released when that \
                         session completes, falls back, is cancelled or is forgotten"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Refuses a PSBT that spends a reserved coin. `signing`: a proposal a
    /// session waits to have signed passes (signing is not spending; only
    /// `payjoin_finish` broadcasts it).
    pub(crate) fn refuse_psbt(&self, psbt: &Psbt, signing: bool) -> Result<(), String> {
        if signing && self.proposals.contains(&psbt.unsigned_tx.compute_txid()) {
            return Ok(());
        }
        self.refuse(
            psbt.unsigned_tx
                .input
                .iter()
                .map(|i| i.previous_output.to_string()),
        )
    }

    /// Refuses replacing (RBF, cancel) a transaction an Original spends
    /// from: the replacement would take the reserved coin away.
    pub(crate) fn refuse_replacing(&self, txid: &Txid) -> Result<(), String> {
        let prefix = format!("{txid}:");
        self.refuse(self.coins.keys().filter(|op| op.starts_with(&prefix)))
    }
}

/// The reservations of `wallet_id`'s sessions, sent and received. An
/// unreadable session file is skipped (and logged): its coins are not held.
pub(crate) fn reservations(state: &AppState, wallet_id: &str) -> Reservations {
    let mut out = Reservations::default();
    crate::handlers::payjoin_receive::hold_coins(state, wallet_id, &mut out);
    let Ok(files) = all_sessions(state, wallet_id) else {
        return out;
    };
    for file in files.iter().filter(|f| !is_settled(&f.session.state)) {
        let Ok(original) = WalletManager::psbt_from_base64(&file.original_psbt) else {
            eprintln!("[payjoin] session {}: unreadable Original", file.session.id);
            continue;
        };
        for txin in &original.unsigned_tx.input {
            out.coins
                .insert(txin.previous_output.to_string(), file.session.id.clone());
        }
        if file.session.state == PROPOSAL_READY {
            let proposal = file.session.proposal_psbt.as_deref().unwrap_or_default();
            if let Ok(p) = WalletManager::psbt_from_base64(proposal) {
                out.proposals.insert(p.unsigned_tx.compute_txid());
            }
        }
        // A signer outside the engine may sign the previewed cancellation
        // (sign_psbt, sign_psbt_hw); only payjoin_cancel broadcasts it.
        if let Some(draft) = &file.cancel {
            if let Ok(p) = WalletManager::psbt_from_base64(&draft.psbt) {
                out.proposals.insert(p.unsigned_tx.compute_txid());
            }
        }
    }
    out
}

// ── parse_bitcoin_uri ────────────────────────────────────────────────────────

pub fn parse_uri(state: &AppState, p: &ParseBitcoinUriParams) -> Result<PaymentUriDto, String> {
    let uri = pj::parse_payment_uri(&p.uri, state.bitcoin_backend().network)?;
    Ok(PaymentUriDto {
        address: uri.address,
        amount_sats: uri.amount_sats.map(|a| a as i64),
        label: uri.label,
        message: uri.message,
        payjoin: uri.payjoin.map(|e| PayjoinUriDto {
            version: e.version,
            endpoint: e.endpoint,
            expires_at: e.expires_at.map(|t| t as i64),
            output_substitution: e.output_substitution,
        }),
    })
}

// ── payjoin_relays ───────────────────────────────────────────────────────────

/// The OHTTP relays a v2 round may use (`Endpoints::payjoin_ohttp_relays`)
/// and the directory a receive session's mailbox lives at
/// (`Endpoints::payjoin_directory`), with where each came from, as
/// origins: a URL may carry a path, which Settings does not show. Offline.
pub fn relays(state: &AppState) -> PayjoinRelaysDto {
    let endpoints = state.endpoints();
    let resolved = endpoints.payjoin_ohttp_relays();
    let directory = endpoints.payjoin_directory();
    PayjoinRelaysDto {
        relays: resolved
            .value
            .iter()
            .filter_map(|r| pj::origin(r))
            .collect(),
        source: resolved.source.as_str().to_string(),
        directory: pj::origin(&directory.value).unwrap_or_default(),
        directory_source: directory.source.as_str().to_string(),
    }
}

// ── payjoin_start ────────────────────────────────────────────────────────────

/// The amount to pay: the URI's, or the caller's when the URI has none.
fn resolve_amount(uri: Option<u64>, given: Option<i64>) -> Result<u64, String> {
    let given = match given {
        None => None,
        Some(v) if v > 0 => Some(v as u64),
        Some(_) => return Err(tagged(ERR_PAYJOIN_AMOUNT, "the amount must be positive")),
    };
    match (uri, given) {
        (Some(u), Some(g)) if u != g => Err(tagged(
            ERR_PAYJOIN_AMOUNT,
            format!("the URI asks for {u} sats, not {g}"),
        )),
        (Some(u), _) => Ok(u),
        (None, Some(g)) => Ok(g),
        (None, None) => Err(tagged(
            ERR_PAYJOIN_AMOUNT,
            "the URI names no amount: pass amount_sats",
        )),
    }
}

/// Sum of what `psbt`'s inputs spend, from their own data.
fn input_total(psbt: &Psbt) -> Result<u64, String> {
    check_input_utxos(psbt).map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, e))?;
    let mut total = 0u64;
    for (txin, input) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
        let vout = txin.previous_output.vout as usize;
        let value = match (&input.non_witness_utxo, &input.witness_utxo) {
            (Some(tx), _) => tx.output.get(vout).map(|o| o.value.to_sat()),
            (None, Some(out)) => Some(out.value.to_sat()),
            (None, None) => None,
        }
        .ok_or_else(|| {
            tagged(
                ERR_PAYJOIN_INVALID_PSBT,
                format!("input {} does not say what it spends", txin.previous_output),
            )
        })?;
        total = total
            .checked_add(value)
            .ok_or_else(|| tagged(ERR_PAYJOIN_INVALID_PSBT, "the inputs overflow"))?;
    }
    Ok(total)
}

/// The Original must be this payment, fully signed, spending only this
/// wallet's unspent coins, none frozen or held by another session, at a
/// sane fee. Returns its fee.
fn verify_original(
    btc: &WalletManager,
    psbt: &Psbt,
    payee: &bdk_wallet::bitcoin::Script,
    amount: u64,
    holds: &BtcHolds,
) -> Result<u64, String> {
    let invalid = |why: String| Err(tagged(ERR_PAYJOIN_INVALID_PSBT, why));
    holds.refuse_psbt(psbt, false)?;
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() || psbt.unsigned_tx.input.is_empty() {
        return invalid("the Original has no inputs or is malformed".into());
    }
    for (txin, input) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
        let op = txin.previous_output;
        match btc.own_utxo(&op) {
            Some(u) if !u.is_spent => {}
            Some(_) => return invalid(format!("the Original spends {op}, which is already spent")),
            None => {
                return invalid(format!(
                    "the Original spends {op}, which is not a coin of this wallet"
                ))
            }
        }
        if input.final_script_witness.is_none() && input.final_script_sig.is_none() {
            return invalid("the Original is not fully signed".into());
        }
    }
    let to_payee: Vec<u64> = psbt
        .unsigned_tx
        .output
        .iter()
        .filter(|o| o.script_pubkey.as_script() == payee)
        .map(|o| o.value.to_sat())
        .collect();
    if to_payee != [amount] {
        return invalid(format!(
            "the Original must pay the URI's address exactly once, {amount} sats"
        ));
    }
    let out: u64 = psbt
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    let fee = input_total(psbt)?.checked_sub(out).ok_or_else(|| {
        tagged(
            ERR_PAYJOIN_INVALID_PSBT,
            "the Original pays out more than it spends",
        )
    })?;
    reject_absurd_fee(psbt, Some(fee)).map_err(|e| e.to_string())?;
    Ok(fee)
}

/// A payjoin payment this wallet can make: what the URI asks, checked.
struct Payment {
    uri: pj::PaymentUri,
    endpoint: pj::PayjoinEndpoint,
    amount: u64,
    payee: bdk_wallet::bitcoin::ScriptBuf,
}

/// Reads `uri` for a payjoin payment of `amount_sats` (none = the URI's):
/// a `pj` endpoint that has not expired, an amount, and a payee that is not
/// this wallet.
fn payment(
    btc: &WalletManager,
    uri: &str,
    amount_sats: Option<i64>,
    now: u64,
) -> Result<Payment, String> {
    let network = btc.network();
    let uri = pj::parse_payment_uri(uri, network)?;
    let Some(endpoint) = uri.payjoin.clone() else {
        return Err(tagged(
            ERR_PAYJOIN_INVALID_URI,
            "the URI has no payjoin endpoint: pay it with send_transaction",
        ));
    };
    let amount = resolve_amount(uri.amount_sats, amount_sats)?;
    if endpoint.expires_at.is_some_and(|t| now >= t) {
        return Err(tagged(
            ERR_PAYJOIN_INVALID_URI,
            "the receiver's payjoin endpoint has expired: ask for a new URI",
        ));
    }
    let payee = pj::payee_script(&uri.address, network)?;
    if btc.is_mine(&payee) {
        return Err(tagged(
            ERR_PAYJOIN_INVALID_URI,
            "the address belongs to this wallet",
        ));
    }
    Ok(Payment {
        uri,
        endpoint,
        amount,
        payee,
    })
}

/// The fee contribution offered for the Original `psbt` (signed or not)
/// with fee `fee_sats`, and the output it comes from: this wallet's first
/// output that does not pay `payee`. The one rule for `preview_transaction`
/// and `payjoin_start` ([`pj::fee_allowance`] over the wallet's weight
/// prediction), so a preview shows what the session will offer.
fn fee_allowance(
    btc: &WalletManager,
    psbt: &Psbt,
    payee: &bdk_wallet::bitcoin::Script,
    fee_sats: u64,
) -> (u64, Option<usize>) {
    let change_index = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.script_pubkey.as_script() != payee && btc.is_mine(&o.script_pubkey));
    let change = change_index.map(|i| psbt.unsigned_tx.output[i].value.to_sat());
    let allowance = match btc.signed_weight_estimate(psbt) {
        Some((weight, input)) => pj::fee_allowance(fee_sats, weight, input, change),
        None => 0,
    };
    (allowance, change_index)
}

/// `preview_transaction`'s `payjoin_fee_allowance_sats`: what
/// `payjoin_start` would offer the receiver for the previewed build, when
/// `uri` is a payjoin URI this one-recipient payment pays as `payjoin_start`
/// would; `None` otherwise (never an error: the preview stands either way).
pub(crate) fn preview_allowance(
    btc: &WalletManager,
    psbt: &Psbt,
    outputs: &crate::handlers::bitcoin::BtcOutputs,
    uri: &str,
) -> Option<i64> {
    let [(address, amount, false)] = outputs.as_slice() else {
        return None;
    };
    let payment = payment(btc, uri, Some(i64::try_from(*amount).ok()?), now_secs()).ok()?;
    if pj::payee_script(address, btc.network()).ok()? != payment.payee {
        return None;
    }
    let out: u64 = psbt
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    let fee = input_total(psbt).ok()?.checked_sub(out)?;
    let (allowance, _) = fee_allowance(btc, psbt, &payment.payee, fee);
    i64::try_from(allowance).ok()
}

pub fn start(state: &mut AppState, p: &PayjoinStartParams) -> Result<PayjoinSessionDto, String> {
    let holds = BtcHolds::of(state);
    let btc = state.bitcoin.as_mut().ok_or("Bitcoin wallet not open")?;
    let wallet_id = state
        .active_wallet_id
        .clone()
        .ok_or("Bitcoin wallet not open")?;
    let network = btc.network();
    let now = now_secs();
    let Payment {
        uri,
        endpoint,
        amount,
        payee,
    } = payment(btc, &p.uri, p.amount_sats, now)?;
    if !p.fee_rate.is_finite() || p.fee_rate <= 0.0 {
        return Err("The fee rate must be a positive number".into());
    }
    // Coins another open session holds are left out (or refused when
    // picked): two Originals must never spend the same coin.

    let original = match &p.signed_psbt {
        None => {
            holds.refuse_picked(p.utxos.as_deref())?;
            let mut psbt = btc
                .create_tx_multi(
                    &[(uri.address.clone(), amount, false)],
                    p.fee_rate,
                    None,
                    p.utxos.clone(),
                    &holds.left_out(),
                )
                .map_err(|e| holds.explain(e))?;
            let finalized = btc.sign(&mut psbt).map_err(|e| e.to_string())?;
            if !finalized {
                return Err(tagged(
                    ERR_PAYJOIN_NEEDS_SIGNED_PSBT,
                    "this wallet cannot sign alone: build the Original with build_unsigned_psbt, \
                     sign it, and pass it as signed_psbt",
                ));
            }
            psbt
        }
        Some(b64) => {
            let mut psbt = WalletManager::psbt_from_base64(b64)
                .map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, e))?;
            holds.refuse_psbt(&psbt, false)?;
            btc.finalize_external(&mut psbt)
                .map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, e))?;
            psbt
        }
    };
    let original_fee = verify_original(btc, &original, &payee, amount, &holds)?;
    let (allowance, change_index) = fee_allowance(btc, &original, &payee, original_fee);
    let contribution = change_index.map(|index| (allowance, index));
    let started = pj::start_sender(&p.uri, network, &original, amount, contribution, p.fee_rate)?;

    let id = pj::new_session_id();
    let (inputs, outputs) = io_rows(btc, &original, &original, &uri.address);
    let session = PayjoinSessionDto {
        id: id.clone(),
        version: started.protocol.version(),
        state: CREATED.into(),
        address: uri.address,
        amount_sats: amount as i64,
        fee_rate: f64::from(p.fee_rate),
        created_at: now as i64,
        expires_at: endpoint.expires_at.map(|t| t as i64),
        endpoint: endpoint.endpoint,
        original_txid: original.unsigned_tx.compute_txid().to_string(),
        original_fee_sats: original_fee as i64,
        proposal_psbt: None,
        proposal: None,
        txid: None,
        last_error: None,
        reason: None,
        reason_code: None,
        original_exposed: false,
        fee_allowance_sats: started.offered_contribution_sats as i64,
        original: PayjoinOriginalDto {
            inputs,
            outputs,
            fee_sats: original_fee as i64,
        },
        cancel_pending: false,
    };
    let mut file = SessionFile {
        format: FILE_FORMAT,
        wallet_id: wallet_id.clone(),
        revision: 0,
        session,
        original_psbt: WalletManager::psbt_to_base64(&original),
        output_substitution: started.output_substitution,
        relay_cursor: pj::random_cursor(),
        protocol: started.protocol,
        received_proposal: None,
        cancel: None,
        cancel_txids: Vec::new(),
    };
    save(&session_path(state, &wallet_id, &id)?, &mut file)?;
    eprintln!(
        "[payjoin] session {id} created (v{}, {})",
        file.session.version, file.session.endpoint
    );
    Ok(file.session)
}

// ── What the chain already shows ─────────────────────────────────────────────

/// What the wallet's history (as of its last sync) shows of a session's
/// coins. Only this wallet can sign for them, so a transaction spending
/// one is the Original, the payjoin, or another transaction of ours.
#[derive(Debug, PartialEq)]
enum OnChain {
    /// No transaction of the history spends a coin of the Original.
    Unseen,
    /// The Original (the receiver, or a fallback whose answer was lost,
    /// broadcast it).
    Original,
    /// The payjoin: the session's proposal (`proposal_ready`), signed, with
    /// its txid.
    Payjoin(String),
    /// Another transaction spends `coin`: neither the Original nor the
    /// payjoin can ever confirm.
    Elsewhere { coin: OutPoint, txid: String },
    /// A cancellation of the session (`payjoin_cancel`), with its txid.
    Cancel(String),
}

/// Reads [`OnChain`] for `file`, and whether that transaction is
/// confirmed. A history that cannot be read shows nothing. Several
/// spenders (one may be a stale unconfirmed entry): confirmed first, then a
/// cancellation (it outbids the Original), the Original, the payjoin,
/// another.
fn on_chain(btc: &WalletManager, file: &SessionFile) -> (OnChain, bool) {
    let Ok(original) = WalletManager::psbt_from_base64(&file.original_psbt) else {
        return (OnChain::Unseen, false);
    };
    let coins: BTreeSet<OutPoint> = original
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    let proposal = file
        .session
        .proposal_psbt
        .as_deref()
        .and_then(|p| WalletManager::psbt_from_base64(p).ok())
        .map(|p| p.unsigned_tx);
    let spenders = btc.spenders_of(&coins).unwrap_or_else(|e| {
        eprintln!(
            "[payjoin] session {}: history unreadable ({e})",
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
        let found = if file.cancel_txids.contains(&txid) {
            (4, OnChain::Cancel(txid))
        } else if txid == file.session.original_txid {
            (3, OnChain::Original)
        } else if proposal.as_ref().is_some_and(|p| *p == unsigned(&tx)) {
            (2, OnChain::Payjoin(txid))
        } else {
            let coin = tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .find(|op| coins.contains(op))
                .unwrap_or_default();
            (1, OnChain::Elsewhere { coin, txid })
        };
        let rank = (details.confirmation_time.is_some(), found.0);
        if best.as_ref().is_none_or(|(r, _)| rank > *r) {
            best = Some((rank, found.1));
        }
    }
    best.map_or((OnChain::Unseen, false), |((confirmed, _), found)| {
        (found, confirmed)
    })
}

/// `tx` without its signatures: what a PSBT's `unsigned_tx` is.
pub(crate) fn unsigned(tx: &Transaction) -> Transaction {
    let mut tx = tx.clone();
    for input in &mut tx.input {
        input.script_sig = Default::default();
        input.witness = Default::default();
    }
    tx
}

/// Brings an open session in line with what the wallet's history shows:
/// the Original there → `fallback`, the payjoin → `completed`, one of its
/// cancellations → `cancelled` (nothing is broadcast), a coin spent by
/// another transaction → `failed`, with the reason. A `cancelled` session
/// becomes `fallback` or `completed` once the Original or the payjoin is
/// confirmed instead: it was paid after all. Another settled session, or
/// one the history says nothing about, is left as it is. Returns what the
/// history shows.
fn reconcile(btc: &WalletManager, path: &Path, file: &mut SessionFile) -> Result<OnChain, String> {
    if file.session.state == CANCELLED {
        return overturn_cancel(btc, path, file);
    }
    if is_settled(&file.session.state) {
        return Ok(OnChain::Unseen);
    }
    let (found, _) = on_chain(btc, file);
    match &found {
        OnChain::Cancel(txid) => {
            set_cause(&mut file.session, REASON_CANCELLED, cancelled_reason(txid));
            settle(path, file, CANCELLED, txid.clone())?;
        }
        OnChain::Unseen => {}
        OnChain::Original => {
            set_cause(
                &mut file.session,
                REASON_ORIGINAL_SEEN,
                "the Original is in the wallet's history: the receiver, or someone holding it, \
                 broadcast it"
                    .into(),
            );
            settle(path, file, FALLBACK, file.session.original_txid.clone())?;
        }
        OnChain::Payjoin(txid) => settle(path, file, COMPLETED, txid.clone())?,
        OnChain::Elsewhere { coin, txid } => {
            let why = spent_elsewhere(coin, txid);
            if file.session.state != FAILED || file.session.reason.as_deref() != Some(&why) {
                close(path, file, FAILED, REASON_SPENT_ELSEWHERE, &why)?;
            }
        }
    }
    Ok(found)
}

/// A cancellation is a race, not a deletion: while it is unconfirmed the
/// Original (outbid) or a payjoin may still win. Only a confirmed one
/// overturns `cancelled`; an unconfirmed Original in the history is a
/// stale entry the cancellation replaced.
fn overturn_cancel(
    btc: &WalletManager,
    path: &Path,
    file: &mut SessionFile,
) -> Result<OnChain, String> {
    let (found, confirmed) = on_chain(btc, file);
    if !confirmed {
        return Ok(found);
    }
    match &found {
        OnChain::Original => {
            file.session.reason_code = Some(REASON_ORIGINAL_SEEN.into());
            file.session.reason = Some(
                "the Original confirmed before the cancellation could replace it: the payment \
                 went out"
                    .into(),
            );
            settle(path, file, FALLBACK, file.session.original_txid.clone())?;
        }
        OnChain::Payjoin(txid) => {
            file.session.reason_code = None;
            file.session.reason = None;
            settle(path, file, COMPLETED, txid.clone())?;
        }
        _ => {}
    }
    Ok(found)
}

fn cancelled_reason(txid: &str) -> String {
    format!("cancelled: transaction {txid} spends the Original's coins back to this wallet")
}

/// The `reason` of a session whose `coin` another transaction spent.
fn spent_elsewhere(coin: &OutPoint, txid: &str) -> String {
    format!(
        "coin {coin} of the Original was spent by transaction {txid}: neither the payjoin nor \
         the Original can confirm; payjoin_forget removes the session"
    )
}

/// Records the broadcast transaction of a settled session.
fn settle(path: &Path, file: &mut SessionFile, state: &str, txid: String) -> Result<(), String> {
    file.session.state = state.into();
    file.session.txid = Some(txid);
    file.session.last_error = None;
    file.received_proposal = None;
    save(path, file)?;
    if state == COMPLETED {
        if let (Some(dir), Some(txid)) = (path.parent(), file.session.txid.as_deref()) {
            record_payjoin(dir, txid);
        }
    }
    eprintln!(
        "[payjoin] session {} {state}: {}",
        file.session.id,
        file.session.txid.as_deref().unwrap_or_default()
    );
    Ok(())
}

/// The open wallet, when it is `file`'s.
fn wallet_of<'a>(state: &'a AppState, file: &SessionFile) -> Option<&'a WalletManager> {
    state
        .bitcoin
        .as_ref()
        .filter(|_| state.active_wallet_id.as_deref() == Some(file.wallet_id.as_str()))
}

// ── payjoin_step ─────────────────────────────────────────────────────────────

/// A round built under the lock, to be sent outside it.
pub(crate) struct Round {
    id: String,
    path: PathBuf,
    revision: u64,
    prepared: pj::Prepared,
    transport: Transport,
}

pub(crate) enum Begin {
    /// Nothing to send: the session as it now is.
    Done(PayjoinSessionDto),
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
    if !matches!(file.session.state.as_str(), CREATED | WAITING) {
        return Ok(Begin::Done(file.session));
    }
    if file.received_proposal.is_some() {
        judge_received(state, &path, &mut file)?;
        return Ok(Begin::Done(file.session));
    }
    let now = now_secs();
    let expires_at = file.session.expires_at.map(|t| t.max(0) as u64);
    if expires_at.is_some_and(|t| now >= t) {
        // Past the receiver's expiry nothing is sent: it no longer listens.
        close(&path, &mut file, EXPIRED, REASON_EXPIRED, EXPIRED_REASON)?;
        return Ok(Begin::Done(file.session));
    }
    let relay = match &file.protocol {
        pj::Protocol::V1(_) => None,
        pj::Protocol::V2(_) => {
            let relays = state.endpoints().payjoin_ohttp_relays().value;
            pj::pick_relay(&relays, &file.session.endpoint, file.relay_cursor)
        }
    };
    match pj::prepare(&file.protocol, relay.as_deref(), now, expires_at) {
        Ok(prepared) => {
            if !file.session.original_exposed {
                // Written before the request leaves: even a round that fails
                // may have reached the receiver, who can then broadcast the
                // Original whenever it likes.
                file.session.original_exposed = true;
                save(&path, &mut file)?;
            }
            state.payjoin_inflight.insert(p.id.clone());
            Ok(Begin::Round(Round {
                id: p.id.clone(),
                path,
                revision: file.revision,
                prepared,
                transport: transport(state),
            }))
        }
        Err(PrepareError::Expired) => {
            close(&path, &mut file, EXPIRED, REASON_EXPIRED, EXPIRED_REASON)?;
            Ok(Begin::Done(file.session))
        }
        Err(PrepareError::Closed) => {
            close(
                &path,
                &mut file,
                FAILED,
                REASON_RECEIVER_CLOSED,
                "the receiver closed the session",
            )?;
            Ok(Begin::Done(file.session))
        }
        Err(PrepareError::Invalid(why)) if why.starts_with(ERR_PAYJOIN_NO_RELAY) => Err(why),
        Err(PrepareError::Invalid(why)) => {
            close(&path, &mut file, FAILED, REASON_RECEIVER_ERROR, &why)?;
            Ok(Begin::Done(file.session))
        }
    }
}

/// Records why the session does not end as a payjoin: `reason_code` and
/// `reason` together. The first cause stays (an engine-determined one
/// before a host's), except `spent_elsewhere`, which replaces any: the
/// session can then only be forgotten.
fn set_cause(session: &mut PayjoinSessionDto, code: &str, reason: String) {
    if session.reason_code.is_none() || code == REASON_SPENT_ELSEWHERE {
        session.reason_code = Some(code.into());
        session.reason = Some(reason);
    }
}

fn close(
    path: &Path,
    file: &mut SessionFile,
    state: &str,
    code: &str,
    reason: &str,
) -> Result<(), String> {
    file.session.state = state.into();
    set_cause(&mut file.session, code, reason.into());
    file.session.last_error = None;
    save(path, file)?;
    eprintln!("[payjoin] session {} {state}", file.session.id);
    Ok(())
}

/// Under the lock again: reads the round's answer into the session.
pub(crate) fn finish_round(
    state: &mut AppState,
    round: Round,
    answer: Result<pj::HttpAnswer, String>,
) -> Result<PayjoinSessionDto, String> {
    state.payjoin_inflight.remove(&round.id);
    let mut file = load(&round.path)?;
    if file.revision != round.revision {
        // Fallen back, forgotten or otherwise changed while the round ran:
        // its answer no longer applies.
        return Ok(file.session);
    }
    match pj::process(&mut file.protocol, round.prepared, answer) {
        StepOutcome::Posted | StepOutcome::NothingYet => {
            file.session.state = WAITING.into();
            file.session.last_error = None;
        }
        StepOutcome::Transient(why) => {
            file.session.last_error = Some(why);
            file.relay_cursor = file.relay_cursor.wrapping_add(1);
        }
        StepOutcome::Fatal(code, why) => {
            return close(&round.path, &mut file, FAILED, code, &why).map(|_| file.session);
        }
        StepOutcome::Proposal(psbt) => {
            file.received_proposal = Some(psbt.to_string());
            file.session.last_error = None;
        }
    }
    save(&round.path, &mut file)?;
    if file.received_proposal.is_some() {
        judge_received(state, &round.path, &mut file)?;
    }
    Ok(file.session)
}

/// The wallet's own checks on a received proposal (needs the session's
/// wallet open): `proposal_ready`, or `failed` with the reason.
fn judge_received(state: &AppState, path: &Path, file: &mut SessionFile) -> Result<(), String> {
    let open = state.active_wallet_id.as_deref() == Some(file.wallet_id.as_str());
    let Some(btc) = state.bitcoin.as_ref().filter(|_| open) else {
        file.session.last_error = Some(
            "the wallet was closed before the proposal could be checked: call payjoin_step \
             with the wallet open"
                .into(),
        );
        return save(path, file);
    };
    let raw = file.received_proposal.take().unwrap_or_default();
    match judge(state, btc, file, &raw) {
        Ok((psbt, proposal)) => {
            file.session.state = PROPOSAL_READY.into();
            file.session.proposal_psbt = Some(psbt);
            file.session.proposal = Some(proposal);
            file.session.last_error = None;
            save(path, file)?;
            eprintln!("[payjoin] session {} {PROPOSAL_READY}", file.session.id);
            Ok(())
        }
        Err(why) => close(path, file, FAILED, REASON_PROPOSAL_REJECTED, &why),
    }
}

fn judge(
    state: &AppState,
    btc: &WalletManager,
    file: &SessionFile,
    raw: &str,
) -> Result<(String, PayjoinProposalDto), String> {
    let mut proposal = WalletManager::psbt_from_base64(raw).map_err(|e| e.to_string())?;
    let original =
        WalletManager::psbt_from_base64(&file.original_psbt).map_err(|e| e.to_string())?;
    let payee = pj::payee_script(&file.session.address, btc.network())?;
    let terms = OriginalTerms {
        original: &original,
        payee: &payee,
        amount_sats: file.session.amount_sats.max(0) as u64,
        output_substitution: file.output_substitution,
        offered_contribution_sats: file.session.fee_allowance_sats.max(0) as u64,
    };
    let frozen = state.frozen_on(CoinChain::Bitcoin);
    let facts = pj::check_proposal(
        &terms,
        &proposal,
        &frozen,
        |op| btc.own_utxo(op).is_some(),
        |s| btc.is_mine(s),
    )?;
    btc.restore_own_psbt_data(&mut proposal)
        .map_err(|e| e.to_string())?;

    let (inputs, outputs) = io_rows(btc, &proposal, &original, &file.session.address);
    Ok((
        WalletManager::psbt_to_base64(&proposal),
        PayjoinProposalDto {
            inputs,
            outputs,
            receiver_inputs: facts.receiver_inputs as i64,
            fee_sats: facts.fee_sats as i64,
            fee_delta_sats: facts.fee_sats as i64 - facts.original_fee_sats as i64,
            amount_sats: facts.net_outflow_sats as i64,
        },
    ))
}

/// `psbt`'s inputs and outputs as the review shows them: an input is
/// this wallet's when the Original spends it, an output when it pays this
/// wallet.
fn io_rows(
    btc: &WalletManager,
    psbt: &Psbt,
    original: &Psbt,
    payee: &str,
) -> (Vec<PayjoinIoDto>, Vec<PayjoinIoDto>) {
    let own: BTreeSet<OutPoint> = original
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    let (inputs, outputs) = btc.preview_psbt_io(psbt, &[payee.to_string()]);
    let inputs = inputs
        .into_iter()
        .zip(&psbt.unsigned_tx.input)
        .map(|(io, txin)| PayjoinIoDto {
            io: io_to_dto(io),
            is_mine: own.contains(&txin.previous_output),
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

/// `payjoin_step` with the round inside the lock (dispatch; the host path
/// is [`step_unlocked`]).
pub fn step_locked(state: &mut AppState, p: &PayjoinIdParams) -> Result<PayjoinSessionDto, String> {
    match begin_step(state, p)? {
        Begin::Done(session) => Ok(session),
        Begin::Round(round) => {
            let answer = (round.transport)(&round.prepared.request);
            finish_round(state, round, answer)
        }
    }
}

/// Clears a session's in-flight mark when a round ends without
/// [`finish_round`] (a panic while sending).
pub(crate) struct InflightGuard<'a> {
    lock: &'a Mutex<AppState>,
    id: Option<String>,
}

impl<'a> InflightGuard<'a> {
    pub(crate) fn new(lock: &'a Mutex<AppState>, id: &str) -> Self {
        Self {
            lock,
            id: Some(id.to_string()),
        }
    }

    /// The round came back: its own code clears the mark.
    pub(crate) fn disarm(&mut self) {
        self.id = None;
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.payjoin_inflight.remove(&id);
        }
    }
}

/// `payjoin_step` as [`crate::TemplarLib::call`] runs it: the request is
/// built under the lock, sent without it, and its answer read under the
/// lock again, so a 30-second directory poll does not stop every other
/// call. Returns the `{"ok"}` / `{"err"}` envelope.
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

fn envelope(result: Result<PayjoinSessionDto, String>) -> Value {
    match result {
        Ok(session) => serde_json::json!({ "ok": session }),
        Err(e) => serde_json::json!({ "err": e }),
    }
}

// ── payjoin_finish / payjoin_fallback ────────────────────────────────────────

/// A node that already has the transaction answers with an error; for a
/// retried broadcast that is success.
pub(crate) fn already_broadcast(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    [
        "already in block chain",
        "already in utxo set",
        "already-in-mempool",
        "already in mempool",
        "already known",
        "already-known",
        "txn-same-nonwitness-data-in-mempool",
    ]
    .iter()
    .any(|s| e.contains(s))
}

/// A node's refusal saying that another transaction already spends an
/// input: one in a block (the inputs are gone) or one in its mempool that
/// this broadcast cannot replace. Bitcoin Core's reject reasons, which
/// Electrum servers (electrs, Fulcrum, ElectrumX) pass on inside their own
/// wrapping; check [`already_broadcast`] first (the same transaction known
/// is not a conflict).
pub(crate) fn spent_by_another(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    [
        // In a block, or unknown: TX_MISSING_INPUTS ("missing-inputs"
        // before Core 0.20; the RPC's own words when no reason is given).
        "bad-txns-inputs-missingorspent",
        "missing-inputs",
        "missing inputs",
        "inputs missing or spent",
        // In the mempool: a BIP 125 refusal ("insufficient fee, rejecting
        // replacement <txid>, less fees than conflicting txs; …", rules 3,
        // 4 and 6), a conflict that cannot be replaced, rule 5.
        "insufficient fee",
        "rejecting replacement",
        "txn-mempool-conflict",
        "too many potential replacements",
    ]
    .iter()
    .any(|s| e.contains(s))
}

/// Broadcasts `tx`; on failure records the error in the session.
fn broadcast(
    state: &mut AppState,
    path: &Path,
    file: &mut SessionFile,
    tx: Transaction,
) -> Result<String, String> {
    let txid = tx.compute_txid().to_string();
    match send_tx(state, tx) {
        Ok(()) => Ok(txid),
        Err(e) if already_broadcast(&e) => Ok(txid),
        Err(e) => {
            file.session.last_error = Some(e.clone());
            save(path, file)?;
            Err(e)
        }
    }
}

pub fn finish(state: &mut AppState, p: &PayjoinFinishParams) -> Result<Value, String> {
    let btc = state.bitcoin.as_ref().ok_or("Bitcoin wallet not open")?;
    let path = session_path(state, &p.wallet_id, &p.id)?;
    if state.payjoin_inflight.contains(&p.id) {
        return Err(tagged(
            ERR_PAYJOIN_BUSY,
            "a round of this session is still running",
        ));
    }
    let mut file = load(&path)?;
    // The payjoin already in the history (a broadcast whose answer was
    // lost) completes the session; the Original there (the receiver broadcast
    // it while the proposal waited for signatures) makes it a fallback.
    reconcile(btc, &path, &mut file)?;
    match file.session.state.as_str() {
        PROPOSAL_READY => {}
        COMPLETED => return Ok(serde_json::json!({ "txid": file.session.txid })),
        FALLBACK => {
            return Err(tagged(
                ERR_PAYJOIN_STATE,
                format!(
                    "the Original is on the network ({}): the session is fallback",
                    file.session.original_txid
                ),
            ))
        }
        other => {
            return Err(tagged(
                ERR_PAYJOIN_STATE,
                match &file.session.reason {
                    Some(why) => format!("the session is {other}: {why}"),
                    None => {
                        format!("the session is {other}; finishing needs a proposal_ready session")
                    }
                },
            ))
        }
    }
    let proposal_b64 = file.session.proposal_psbt.clone().unwrap_or_default();
    let proposal = WalletManager::psbt_from_base64(&proposal_b64).map_err(|e| e.to_string())?;
    let frozen = state.frozen_on(CoinChain::Bitcoin);
    let tx = match &p.signed_psbt {
        None => {
            let mut psbt = proposal;
            refuse_frozen_inputs(&psbt, &frozen).map_err(|e| e.to_string())?;
            check_input_utxos(&psbt).map_err(|e| e.to_string())?;
            let finalized = btc
                .sign_payjoin_proposal(&mut psbt)
                .map_err(|e| e.to_string())?;
            if !finalized {
                return Err(tagged(
                    ERR_PAYJOIN_NEEDS_SIGNED_PSBT,
                    "this wallet cannot sign alone: sign proposal_psbt and pass it as signed_psbt",
                ));
            }
            psbt.extract_tx_unchecked_fee_rate()
        }
        Some(b64) => {
            let mut signed = WalletManager::psbt_from_base64(b64)
                .map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, e))?;
            if signed.unsigned_tx != proposal.unsigned_tx {
                return Err(tagged(
                    ERR_PAYJOIN_INVALID_PSBT,
                    "the signed PSBT is not the validated proposal",
                ));
            }
            refuse_frozen_inputs(&signed, &frozen).map_err(|e| e.to_string())?;
            btc.finalize_external(&mut signed)
                .map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, e))?
        }
    };
    let txid = broadcast(state, &path, &mut file, tx)?;
    settle(&path, &mut file, COMPLETED, txid.clone())?;
    Ok(serde_json::json!({ "txid": txid }))
}

pub fn fallback(state: &mut AppState, p: &PayjoinFallbackParams) -> Result<Value, String> {
    let btc = state.bitcoin.as_ref().ok_or("Bitcoin wallet not open")?;
    let path = session_path(state, &p.wallet_id, &p.id)?;
    let mut file = load(&path)?;
    // The Original already in the history (the receiver broadcast it) is
    // recorded without sending anything.
    let found = reconcile(btc, &path, &mut file)?;
    match file.session.state.as_str() {
        COMPLETED => {
            return Err(tagged(
                ERR_PAYJOIN_STATE,
                "the payjoin was broadcast; the Original spends the same coins",
            ))
        }
        FALLBACK => return Ok(serde_json::json!({ "txid": file.session.txid })),
        CANCELLED => {
            return Err(tagged(
                ERR_PAYJOIN_STATE,
                format!(
                    "the payment was cancelled by transaction {}; the Original spends the same \
                     coins",
                    file.session.txid.as_deref().unwrap_or_default()
                ),
            ))
        }
        _ => {}
    }
    if let OnChain::Elsewhere { coin, txid } = &found {
        return Err(tagged(ERR_PAYJOIN_STATE, spent_elsewhere(coin, txid)));
    }
    let original =
        WalletManager::psbt_from_base64(&file.original_psbt).map_err(|e| e.to_string())?;
    // Signed before a coin may have been frozen: a frozen coin still does
    // not move.
    refuse_frozen_inputs(&original, &state.frozen_on(CoinChain::Bitcoin))
        .map_err(|e| e.to_string())?;
    let txid = broadcast(
        state,
        &path,
        &mut file,
        original.extract_tx_unchecked_fee_rate(),
    )?;
    match p.cause {
        Some(FallbackCause::User) => set_cause(
            &mut file.session,
            REASON_USER,
            "sent without payjoin at the user's request".into(),
        ),
        Some(FallbackCause::Timeout) => set_cause(
            &mut file.session,
            REASON_TIMEOUT,
            "the receiver did not answer before the wait ran out".into(),
        ),
        None => {}
    }
    settle(&path, &mut file, FALLBACK, txid.clone())?;
    Ok(serde_json::json!({ "txid": txid }))
}

// ── payjoin_cancel_preview / payjoin_cancel ──────────────────────────────────

/// Refuses a cancellation of `file` (reconciled: `found`) unless its
/// Original has left the device and may still confirm.
fn cancellable(file: &SessionFile, found: &OnChain) -> Result<(), String> {
    let state = file.session.state.as_str();
    let refuse = |why: String| Err(tagged(ERR_PAYJOIN_STATE, why));
    match state {
        COMPLETED => refuse(format!(
            "the payjoin {} was broadcast: the payment went out",
            file.session.txid.as_deref().unwrap_or_default()
        )),
        FALLBACK => refuse(format!(
            "the Original {} is on the network: the payment went out; its Activity row offers a \
             cancel while it can still be replaced",
            file.session.original_txid
        )),
        CANCELLED => refuse(format!(
            "the session is already cancelled by transaction {}",
            file.session.txid.as_deref().unwrap_or_default()
        )),
        _ if !file.session.original_exposed => refuse(
            "the Original never left this device: payjoin_forget ends the session and frees its \
             coins at no cost"
                .into(),
        ),
        _ => match found {
            OnChain::Elsewhere { coin, txid } => refuse(spent_elsewhere(coin, txid)),
            _ => Ok(()),
        },
    }
}

/// Reads a session for a cancellation: wallet open, no round running,
/// reconciled with the history.
fn load_for_cancel<'a>(
    state: &'a AppState,
    wallet_id: &str,
    id: &str,
) -> Result<(&'a WalletManager, PathBuf, SessionFile, OnChain), String> {
    let btc = state.bitcoin.as_ref().ok_or("Bitcoin wallet not open")?;
    let path = session_path(state, wallet_id, id)?;
    if state.payjoin_inflight.contains(id) {
        return Err(tagged(
            ERR_PAYJOIN_BUSY,
            "a round of this session is still running",
        ));
    }
    let mut file = load(&path)?;
    let found = reconcile(btc, &path, &mut file)?;
    Ok((btc, path, file, found))
}

/// What `draft` pays and returns, as the preview shows it.
fn cancel_view(
    btc: &WalletManager,
    draft: &CancelDraft,
) -> Result<PayjoinCancelPreviewDto, String> {
    let psbt = WalletManager::psbt_from_base64(&draft.psbt).map_err(|e| e.to_string())?;
    let spent = input_total(&psbt)?;
    let back: u64 = psbt
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    let fee = spent
        .checked_sub(back)
        .ok_or("the cancellation pays out more than it spends")?;
    let address = psbt
        .unsigned_tx
        .output
        .first()
        .and_then(|o| {
            bdk_wallet::bitcoin::Address::from_script(&o.script_pubkey, btc.network()).ok()
        })
        .map(|a| a.to_string())
        .unwrap_or_default();
    let vsize = draft.vsize.max(1);
    // Rounded up to the hundredth: passing it back builds at least the floor.
    let min_fee_rate = (draft.min_fee_sats as f64 / vsize as f64 * 100.0).ceil() / 100.0;
    Ok(PayjoinCancelPreviewDto {
        fee_sats: fee as i64,
        fee_rate: fee as f64 / vsize as f64,
        min_fee_rate,
        vsize: vsize as i64,
        amount_sats: back as i64,
        address,
        inputs: psbt
            .unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output.to_string())
            .collect(),
        psbt: draft.psbt.clone(),
        signed: draft.signed_tx.is_some(),
    })
}

fn signed_cancel(draft: &CancelDraft) -> Result<Option<Transaction>, String> {
    draft
        .signed_tx
        .as_deref()
        .map(|hex| {
            use bdk_wallet::bitcoin::hashes::hex::FromHex;
            let bytes = Vec::<u8>::from_hex(hex)
                .map_err(|e| format!("the kept cancellation is unreadable: {e}"))?;
            bdk_wallet::bitcoin::consensus::deserialize::<Transaction>(&bytes)
                .map_err(|e| format!("the kept cancellation is unreadable: {e}"))
        })
        .transpose()
}

/// Builds the transaction that voids an exposed Original — all its inputs,
/// nothing else, to one unused internal address, at a fee that replaces it
/// ([`WalletManager::create_void`]) — and keeps it for `payjoin_cancel`. A
/// cancellation signed earlier is answered as is without `fee_rate`; with
/// one, the new build must replace that one too.
pub fn cancel_preview(
    state: &mut AppState,
    p: &PayjoinCancelPreviewParams,
) -> Result<PayjoinCancelPreviewDto, String> {
    let (btc, path, mut file, found) = load_for_cancel(state, &p.wallet_id, &p.id)?;
    cancellable(&file, &found)?;
    let original =
        WalletManager::psbt_from_base64(&file.original_psbt).map_err(|e| e.to_string())?;
    let inputs: Vec<String> = original
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output.to_string())
        .collect();
    reservations(state, &p.wallet_id).refuse_held_by_others(&inputs, Some(&p.id))?;
    let frozen = state.frozen_on(CoinChain::Bitcoin);

    // What a new build must replace: the last signed cancellation, which
    // may be on the network, else the Original.
    let signed = match &file.cancel {
        Some(draft) => signed_cancel(draft)?.map(|tx| (draft, tx)),
        None => None,
    };
    let (replaced, replaced_fee) = match signed {
        Some((draft, _)) if p.fee_rate.is_none() => {
            let psbt = WalletManager::psbt_from_base64(&draft.psbt).map_err(|e| e.to_string())?;
            refuse_frozen_inputs(&psbt, &frozen).map_err(|e| e.to_string())?;
            return cancel_view(btc, draft);
        }
        Some((draft, tx)) => {
            let view = cancel_view(btc, draft)?;
            (tx, view.fee_sats as u64)
        }
        None => (
            original.clone().extract_tx_unchecked_fee_rate(),
            file.session.original_fee_sats.max(0) as u64,
        ),
    };
    let btc = state.bitcoin.as_mut().ok_or("Bitcoin wallet not open")?;
    let built = btc
        .create_void(&replaced, replaced_fee, p.fee_rate, &frozen)
        .map_err(|e| e.to_string())?;
    let draft = CancelDraft {
        psbt: WalletManager::psbt_to_base64(&built.psbt),
        vsize: built.vsize as u64,
        min_fee_sats: built.min_fee_sats,
        signed_tx: None,
    };
    let view = cancel_view(btc, &draft)?;
    file.cancel = Some(draft);
    save(&path, &mut file)?;
    Ok(view)
}

/// Signs the previewed cancellation (or takes it signed elsewhere, or the
/// one signed before) and broadcasts it: the session is `cancelled` and its
/// coins free. A failed broadcast leaves the session as it was, with
/// `last_error`, the signed cancellation kept for the next try.
pub fn cancel(state: &mut AppState, p: &PayjoinCancelParams) -> Result<Value, String> {
    let (btc, path, mut file, found) = load_for_cancel(state, &p.wallet_id, &p.id)?;
    if file.session.state == CANCELLED {
        return Ok(serde_json::json!({ "txid": file.session.txid }));
    }
    cancellable(&file, &found)?;
    let Some(mut draft) = file.cancel.clone() else {
        return Err(tagged(
            ERR_PAYJOIN_STATE,
            "no cancellation was prepared: call payjoin_cancel_preview first",
        ));
    };
    let built = WalletManager::psbt_from_base64(&draft.psbt).map_err(|e| e.to_string())?;
    // Still exactly the Original's inputs (a session file is not trusted
    // further than that), none held elsewhere or frozen since.
    let original =
        WalletManager::psbt_from_base64(&file.original_psbt).map_err(|e| e.to_string())?;
    let coins = |tx: &Transaction| -> BTreeSet<OutPoint> {
        tx.input.iter().map(|i| i.previous_output).collect()
    };
    if coins(&built.unsigned_tx) != coins(&original.unsigned_tx)
        || built.unsigned_tx.input.len() != original.unsigned_tx.input.len()
        || !built
            .unsigned_tx
            .output
            .iter()
            .all(|o| btc.is_mine(&o.script_pubkey))
    {
        return Err(tagged(
            ERR_PAYJOIN_STATE,
            "the kept cancellation does not spend the Original's coins back to this wallet: \
             call payjoin_cancel_preview again",
        ));
    }
    let inputs: Vec<String> = built
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output.to_string())
        .collect();
    reservations(state, &p.wallet_id).refuse_held_by_others(&inputs, Some(&p.id))?;
    let frozen = state.frozen_on(CoinChain::Bitcoin);
    refuse_frozen_inputs(&built, &frozen).map_err(|e| e.to_string())?;

    let tx = match (&p.signed_psbt, signed_cancel(&draft)?) {
        (Some(b64), _) => {
            let mut signed = WalletManager::psbt_from_base64(b64)
                .map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, e))?;
            if signed.unsigned_tx != built.unsigned_tx {
                return Err(tagged(
                    ERR_PAYJOIN_INVALID_PSBT,
                    "the signed PSBT is not the previewed cancellation",
                ));
            }
            refuse_frozen_inputs(&signed, &frozen).map_err(|e| e.to_string())?;
            btc.finalize_external(&mut signed)
                .map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, e))?
        }
        (None, Some(tx)) => tx,
        (None, None) => {
            let mut psbt = built.clone();
            check_input_utxos(&psbt).map_err(|e| e.to_string())?;
            let finalized = btc.sign(&mut psbt).map_err(|e| e.to_string())?;
            if !finalized {
                return Err(tagged(
                    ERR_PAYJOIN_NEEDS_SIGNED_PSBT,
                    "this wallet cannot sign alone: sign the preview's psbt and pass it as \
                     signed_psbt",
                ));
            }
            psbt.extract_tx_unchecked_fee_rate()
        }
    };
    if unsigned(&tx) != built.unsigned_tx {
        return Err(tagged(
            ERR_PAYJOIN_INVALID_PSBT,
            "the signed transaction is not the previewed cancellation",
        ));
    }
    // Kept before it leaves: a broadcast whose answer is lost is still
    // recognised in the history, and a retry sends the same transaction.
    let txid = tx.compute_txid().to_string();
    draft.signed_tx = Some(bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx));
    file.cancel = Some(draft);
    if !file.cancel_txids.contains(&txid) {
        file.cancel_txids.push(txid.clone());
    }
    save(&path, &mut file)?;
    broadcast(state, &path, &mut file, tx)?;
    set_cause(&mut file.session, REASON_CANCELLED, cancelled_reason(&txid));
    settle(&path, &mut file, CANCELLED, txid.clone())?;
    Ok(serde_json::json!({ "txid": txid }))
}

// ── payjoin_list / payjoin_forget ────────────────────────────────────────────

pub fn list(state: &AppState, wallet_id: &str) -> Result<Vec<PayjoinSessionDto>, String> {
    let mut sessions: Vec<PayjoinSessionDto> = all_sessions(state, wallet_id)?
        .into_iter()
        .map(|f| f.session)
        .collect();
    sessions.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
    Ok(sessions)
}

/// Deletes a session's record, which releases its coins. Refused once the
/// Original has left the device and neither transaction was broadcast: the
/// receiver can still broadcast the Original, so its coins must stay held
/// and the session must end by `payjoin_finish` or `payjoin_fallback` —
/// unless the wallet's history shows a coin of the Original spent by
/// another transaction, after which neither can ever confirm.
pub fn forget(state: &AppState, p: &PayjoinIdParams) -> Result<(), String> {
    let path = session_path(state, &p.wallet_id, &p.id)?;
    let mut file = load(&path)?;
    let found = match wallet_of(state, &file) {
        Some(btc) => reconcile(btc, &path, &mut file)?,
        None => OnChain::Unseen,
    };
    let dead = matches!(found, OnChain::Elsewhere { .. });
    if file.session.original_exposed && !is_settled(&file.session.state) && !dead {
        return Err(tagged(
            ERR_PAYJOIN_ORIGINAL_EXPOSED,
            format!(
                "the session is {} and its Original was sent to the receiver, who can \
                 broadcast it at any time; end it with payjoin_finish, payjoin_fallback or \
                 payjoin_cancel (or forget it once the synced history shows one of its coins \
                 spent by another transaction)",
                file.session.state
            ),
        ));
    }
    std::fs::remove_file(&path).map_err(|e| format!("Cannot remove the payjoin session: {e}"))?;
    eprintln!("[payjoin] session {} forgotten", file.session.id);
    Ok(())
}

/// The record of a wallet's completed payjoins, sent and received, that
/// outlives their sessions: one txid per line.
const PAYJOINS_FILE: &str = "payjoins.txt";

/// Adds `txid` to the record in `wallet_dir`. Best effort: a failure is
/// logged, and the session's own file still says it.
pub(crate) fn record_payjoin(wallet_dir: &Path, txid: &str) {
    let path = wallet_dir.join(PAYJOINS_FILE);
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    if text.lines().any(|l| l.trim() == txid) {
        return;
    }
    text.push_str(txid);
    text.push('\n');
    if let Err(e) = templar_core::registry::atomic_write(&path, &text) {
        eprintln!("[payjoin] could not record payjoin {txid}: {e}");
    }
}

/// Txids of the open wallet's completed payjoins, sent and received, for
/// the history's `payjoin` flag: the record, which keeps them after their
/// sessions are forgotten, and the sessions themselves. Best effort: an
/// unreadable session is left out.
pub fn completed_txids(state: &AppState) -> BTreeSet<String> {
    let Some(wallet_id) = state.active_wallet_id.as_deref() else {
        return BTreeSet::new();
    };
    let mut out: BTreeSet<String> = wallet_dir(state, wallet_id)
        .ok()
        .and_then(|dir| std::fs::read_to_string(dir.join(PAYJOINS_FILE)).ok())
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    out.extend(
        all_sessions(state, wallet_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|f| f.session.state == COMPLETED)
            .filter_map(|f| f.session.txid),
    );
    out.extend(crate::handlers::payjoin_receive::completed_txids(
        state, wallet_id,
    ));
    out
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::{OutPoint, Transaction, TxIn};

    use super::*;

    /// The refusals that mean another transaction holds the coins, as the
    /// servers word them, and answers that do not.
    #[test]
    fn a_refusal_for_coins_spent_elsewhere_is_told_apart() {
        let spent = [
            // As a scratch lab's electrs answered `payjoin_receive_fallback`
            // (2026-12-10): the sender's cancellation in the mempool, then
            // in a block.
            r#"Broadcast failed: Electrum client error: Electrum server error: {"code":2,"message":"sendrawtransaction RPC error -26: insufficient fee, rejecting replacement 1a2a72e0054be904db7253bfa4c97d739ab8bf90bd61e4035f11367e7116ab6e, less fees than conflicting txs; 0.00000282 < 0.00000392"}"#,
            r#"Broadcast failed: Electrum client error: Electrum server error: {"code":2,"message":"sendrawtransaction RPC error -25: bad-txns-inputs-missingorspent"}"#,
            // Core's other replacement refusal (rule 6).
            "sendrawtransaction RPC error -26: insufficient fee, rejecting replacement 5b3e…; \
             new feerate 0.00002000 BTC/kvB <= old feerate 0.00003520 BTC/kvB",
            // Blockstream electrs and Esplora: Core's JSON error.
            r#"sendrawtransaction RPC error: {"code":-26,"message":"txn-mempool-conflict"}"#,
            r#"sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}"#,
            // ElectrumX / Fulcrum: the node's message inside their own.
            "the transaction was rejected by network rules.\n\nmissing-inputs\n[0200…]",
            "Missing inputs",
            "Inputs missing or spent",
            "too many potential replacements",
        ];
        for e in spent {
            assert!(spent_by_another(e), "{e}");
            assert!(!already_broadcast(e), "{e}");
        }
        for e in [
            "electrum: connection timed out",
            "Electrum client error: IOError(Os { code: 61, kind: ConnectionRefused })",
            "sendrawtransaction RPC error -26: min relay fee not met, 100 < 141",
            "sendrawtransaction RPC error -26: mempool min fee not met",
            "sendrawtransaction RPC error -26: non-mandatory-script-verify-flag",
            "Transaction already in block chain",
            "txn-already-known",
        ] {
            assert!(!spent_by_another(e), "{e}");
        }
    }

    const PARENT: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

    fn psbt_spending(outpoints: &[&str]) -> Psbt {
        let tx = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: outpoints
                .iter()
                .map(|op| TxIn {
                    previous_output: OutPoint::from_str(op).unwrap(),
                    ..Default::default()
                })
                .collect(),
            output: vec![],
        };
        Psbt::from_unsigned_tx(tx).unwrap()
    }

    fn held(proposal: Option<&Psbt>) -> Reservations {
        let mut r = Reservations::default();
        r.coins
            .insert(format!("{PARENT}:1"), "00112233aabbccdd".into());
        if let Some(p) = proposal {
            r.proposals.insert(p.unsigned_tx.compute_txid());
        }
        r
    }

    #[test]
    fn a_reserved_coin_is_refused_with_its_session() {
        let r = held(None);
        assert!(r.holds(&format!("{}:1", PARENT.to_ascii_uppercase())));
        assert!(!r.holds(&format!("{PARENT}:0")));
        let err = r
            .refuse([format!("{PARENT}:0"), format!("{PARENT}:1")])
            .unwrap_err();
        assert!(err.starts_with("PAYJOIN_RESERVED: "), "{err}");
        assert!(err.contains("00112233aabbccdd"), "{err}");
        assert!(r.refuse([format!("{PARENT}:2"), "garbage".into()]).is_ok());
    }

    #[test]
    fn only_the_sessions_own_proposal_may_be_signed() {
        let proposal = psbt_spending(&[&format!("{PARENT}:1"), &format!("{}:0", "ab".repeat(32))]);
        let r = held(Some(&proposal));
        assert!(
            r.refuse_psbt(&proposal, true).is_ok(),
            "signing the proposal"
        );
        assert!(r.refuse_psbt(&proposal, false).is_err(), "broadcasting it");
        let other = psbt_spending(&[&format!("{PARENT}:1")]);
        assert!(r.refuse_psbt(&other, true).is_err());
        let unrelated = psbt_spending(&[&format!("{PARENT}:0")]);
        assert!(r.refuse_psbt(&unrelated, false).is_ok());
    }

    #[test]
    fn replacing_the_parent_of_a_reserved_coin_is_refused() {
        let r = held(None);
        let err = r
            .refuse_replacing(&Txid::from_str(PARENT).unwrap())
            .unwrap_err();
        assert!(err.starts_with("PAYJOIN_RESERVED: "), "{err}");
        assert!(r
            .refuse_replacing(&Txid::from_str(&"ab".repeat(32)).unwrap())
            .is_ok());
    }
}
