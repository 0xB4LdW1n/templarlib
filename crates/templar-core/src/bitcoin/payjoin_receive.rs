//! Payjoin receive: BIP 77 (v2), on top of the `payjoin` crate's receiver
//! typestate. Like the sender ([`super::payjoin`]) it works without a
//! wallet and without the engine lock: the caller hands in what it knows of
//! the wallet as values and callbacks.
//!
//! - [`keys_request`] / [`decode_keys`]: the directory's OHTTP keys, fetched
//!   with a GET tunnelled through an OHTTP relay (`CONNECT`, as BIP 77
//!   says), so the directory never sees this device's address;
//! - [`new_receiver`]: a receiver session and its `bitcoin:` URI;
//! - [`prepare`] / [`process`]: one network round, a poll for the sender's
//!   Original or the post of the proposal, split like the sender's so the
//!   caller can send the request wherever it likes;
//! - [`check_original`]: every check the crate offers on the Original, in
//!   the crate's order, then this wallet's coin, the fee, and the wallet's
//!   own check of what it receives ([`proposal_facts`]);
//! - [`finalize`]: the signed proposal into the session.
//!
//! What a session remembers is a [`ReceiveLog`], the crate's event log. It
//! holds the receiver's HPKE secret key (the mailbox's): a session file is
//! never logged.
//!
//! The wallet contributes exactly one coin when it has an eligible one
//! (confirmed, P2WPKH, neither frozen nor held by another payjoin), picked
//! by the crate's privacy-preserving selection, which falls back to the
//! first candidate. Its fee share is at most that coin's weight at the
//! Original's fee rate; nothing is signed unless the proposal pays this
//! wallet at least what the Original paid it plus the whole coin, minus
//! that share.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Duration;

use bdk::bitcoin::psbt::PartiallySignedTransaction as BdkPsbt;
use bdk::bitcoin::{Network, OutPoint, Script, Transaction, TxOut};
use payjoin::bitcoin as pjb;
use payjoin::persist::OptionalTransitionOutcome;
use payjoin::receive::v2::{
    replay_event_log, Initialized, PayjoinProposal, ReceiveSession, Receiver, ReceiverBuilder,
    SessionEvent,
};
use payjoin::receive::{InputPair, ProtocolError};
use payjoin::{OhttpKeys, OhttpResponse};
use serde::{Deserialize, Serialize};

use super::payjoin::{
    bounded, from_payjoin_psbt, origin, parse_payment_uri, payjoin_network, relay_answer, tagged,
    to_payjoin_psbt, v2_request, EventLog, HttpAnswer, HttpRequest, PrepareError,
    ERR_PAYJOIN_INVALID_PSBT, ERR_PAYJOIN_NO_RELAY, ERR_PAYJOIN_STATE, REASON_EXPIRED,
    V2_POLL_TIMEOUT, V2_POST_TIMEOUT,
};
use super::wallet::{reject_absurd_fee, MAX_FEE_RATE_SAT_VB};

// Why a receive session did not end as a payjoin, on top of the sender's
// `expired`, `original_seen`, `user` and `spent_elsewhere` (docs/API.md).

/// The sender's Original failed a check: malformed, spends a coin of this
/// wallet, spends a coin an earlier Original offered, or pays this wallet
/// nothing.
pub const REASON_ORIGINAL_REJECTED: &str = "original_rejected";
/// The proposal could not be built or no longer passes this wallet's checks
/// (the sender's minimum fee rate, the value check, the contributed coin).
pub const REASON_PROPOSAL_FAILED: &str = "proposal_failed";
/// The directory answered with an error the session cannot recover from.
pub const REASON_DIRECTORY_ERROR: &str = "directory_error";

/// Whole-request bound of the GET of a directory's keys.
pub const KEYS_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest key configuration a directory may answer (the crate's own
/// bound: one K-256 key and a `u16`-bounded list of suites).
const MAX_KEYS_BYTES: u64 = 1 + 2 + 65 + 2 + u16::MAX as u64 - 3;

/// The weight a P2WPKH input adds to a transaction once signed, as the
/// crate and BDK's coin selection both count it: outpoint and sequence
/// (160 wu), an empty scriptSig (4), the witness count (1) and the largest
/// witness (a 73-byte signature push and a 34-byte key push).
const P2WPKH_INPUT_WEIGHT_WU: u64 = 160 + 4 + 1 + 73 + 34;

/// The highest fee rate at which this wallet adds its coin: the most any of
/// its builders pays ([`MAX_FEE_RATE_SAT_VB`], 1000 sat/vB = 250 000
/// sat/kwu). The sender picks the Original's rate, and this wallet's fee
/// share is its coin's weight at that rate, so this bounds the share at
/// 272 wu × 250 sat/wu / 1000 = 68 000 sats.
const MAX_FEE_RATE: pjb::FeeRate = pjb::FeeRate::from_sat_per_kwu(MAX_FEE_RATE_SAT_VB as u64 * 250);

/// A receive session's protocol state: the crate's event log, replayed to
/// get the receiver back.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReceiveLog(Vec<SessionEvent>);

impl ReceiveLog {
    /// The Original has arrived and waits for [`check_original`].
    pub fn awaits_checks(&self) -> bool {
        matches!(
            self.0.last(),
            Some(SessionEvent::RetrievedOriginalPayload { .. })
        )
    }

    /// This wallet's signature is in the proposal ([`finalize`] ran).
    pub fn is_finalized(&self) -> bool {
        self.0
            .iter()
            .any(|e| matches!(e, SessionEvent::FinalizedProposal(_)))
    }
}

// ── The directory's keys ─────────────────────────────────────────────────────

/// The GET of `directory`'s OHTTP keys (`/.well-known/ohttp-gateway`),
/// tunnelled through `relay`. Only an `https://` directory can be reached
/// that way: a proxy forwards a plain `http://` request itself instead of
/// opening a tunnel, which would read the relay's own keys.
pub fn keys_request(directory: &str, relay: &str) -> Result<HttpRequest, String> {
    let origin = origin(directory).ok_or("the payjoin directory is not a URL")?;
    if !origin.starts_with("https://") {
        return Err(
            "the payjoin directory must be an https:// URL: its keys are fetched through an \
             OHTTP relay's tunnel"
                .into(),
        );
    }
    Ok(HttpRequest {
        method: "GET",
        url: format!("{origin}/.well-known/ohttp-gateway"),
        content_type: "application/ohttp-keys",
        body: Vec::new(),
        timeout: KEYS_TIMEOUT,
        max_answer_bytes: MAX_KEYS_BYTES,
        proxy: Some(relay.to_string()),
    })
}

/// A directory's OHTTP keys, read from the answer to [`keys_request`].
pub struct DirectoryKeys(OhttpKeys);

/// Reads the keys in `answer`; the error says why there are none.
pub fn decode_keys(answer: Result<HttpAnswer, String>) -> Result<DirectoryKeys, String> {
    let answer = answer.map_err(|e| format!("the relay could not be reached: {}", bounded(e)))?;
    if answer.status != 200 {
        return Err(format!(
            "the directory's keys answered HTTP {}",
            answer.status
        ));
    }
    OhttpKeys::decode(&answer.body)
        .map(DirectoryKeys)
        .map_err(|e| format!("the directory's keys are unreadable: {}", bounded(e)))
}

// ── A new session ────────────────────────────────────────────────────────────

/// A receiver session just made.
pub struct NewReceiver {
    pub log: ReceiveLog,
    /// The `bitcoin:` URI to show (QR): it carries the mailbox and its key.
    pub uri: String,
    /// When the directory stops holding the mailbox (unix seconds).
    pub expires_at: u64,
}

/// A BIP 77 receiver for `address` on `network`, its mailbox at
/// `directory`: the crate's default expiry (24 hours), output substitution
/// off (`pjos=0`: this wallet never changes the sender's outputs), and the
/// amount and BIP 21 label when given.
pub fn new_receiver(
    address: &str,
    network: Network,
    directory: &str,
    keys: DirectoryKeys,
    amount_sats: Option<u64>,
    label: Option<&str>,
) -> Result<NewReceiver, String> {
    let net = payjoin_network(network)?;
    let checked = pjb::Address::from_str(address)
        .map_err(bounded)?
        .require_network(net)
        .map_err(bounded)?;
    let mut builder = ReceiverBuilder::new(checked, directory, keys.0).map_err(bounded)?;
    if let Some(amount) = amount_sats {
        builder = builder.with_amount(pjb::Amount::from_sat(amount));
    }
    let log = EventLog::<SessionEvent>::default();
    let Ok(receiver) = builder.build().save(&log);
    let mut uri = receiver.pj_uri().to_string();
    if let Some(label) = label.map(str::trim).filter(|l| !l.is_empty()) {
        uri.push_str("&label=");
        uri.push_str(&percent_encode(label));
    }
    let expires_at = parse_payment_uri(&uri, network)?
        .payjoin
        .and_then(|p| p.expires_at)
        .ok_or("the receiver's URI carries no expiry")?;
    Ok(NewReceiver {
        log: ReceiveLog(log.into_events()),
        uri,
        expires_at,
    })
}

/// RFC 3986 percent-encoding of everything but the unreserved characters.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ── One network round ────────────────────────────────────────────────────────

/// A request built and the context that reads its answer; one round, in
/// memory only (an OHTTP request is never sent twice).
pub struct ReceivePrepared {
    pub request: HttpRequest,
    pending: Pending,
}

enum Pending {
    Poll(Box<Receiver<Initialized>>, OhttpResponse),
    Post(Box<Receiver<PayjoinProposal>>, OhttpResponse),
}

/// What the session in `log` sends next through `relay`: a poll of the
/// mailbox while it waits for the Original, the proposal once
/// [`finalize`]d. `now` and `expires_at` are unix seconds.
pub fn prepare(
    log: &ReceiveLog,
    relay: Option<&str>,
    now: u64,
    expires_at: u64,
) -> Result<ReceivePrepared, PrepareError> {
    if now >= expires_at {
        return Err(PrepareError::Expired);
    }
    let events = EventLog::new(&log.0);
    let (session, _) = replay_event_log(&events).map_err(|e| {
        if e.is_expired() {
            PrepareError::Expired
        } else {
            PrepareError::Invalid(format!("the session log: {}", bounded(e)))
        }
    })?;
    let relay = relay.ok_or_else(|| {
        PrepareError::Invalid(tagged(
            ERR_PAYJOIN_NO_RELAY,
            "no OHTTP relay on another domain than the payjoin directory",
        ))
    })?;
    let expired = |e: &dyn std::fmt::Display| {
        if e.to_string().contains("expired") {
            PrepareError::Expired
        } else {
            PrepareError::Invalid(bounded(e))
        }
    };
    match session {
        ReceiveSession::Initialized(receiver) => {
            let (request, ctx) = receiver
                .create_poll_request(relay)
                .map_err(|e| expired(&e))?;
            Ok(ReceivePrepared {
                request: v2_request(request, V2_POLL_TIMEOUT),
                pending: Pending::Poll(Box::new(receiver), ctx),
            })
        }
        ReceiveSession::PayjoinProposal(receiver) => {
            let (request, ctx) = receiver
                .create_post_request(relay)
                .map_err(|e| expired(&e))?;
            Ok(ReceivePrepared {
                request: v2_request(request, V2_POST_TIMEOUT),
                pending: Pending::Post(Box::new(receiver), ctx),
            })
        }
        ReceiveSession::Closed(_) => Err(PrepareError::Closed),
        _ => Err(PrepareError::Invalid(tagged(
            ERR_PAYJOIN_STATE,
            "the session has nothing to send now",
        ))),
    }
}

/// What one round gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveOutcome {
    /// The sender has not posted its Original yet.
    NothingYet,
    /// The Original arrived (recorded in the log): [`check_original`] next.
    Original,
    /// The proposal is at the directory, for the sender to fetch.
    Posted,
    /// Try again later: nothing was recorded.
    Transient(String),
    /// The session cannot go on: [`REASON_ORIGINAL_REJECTED`] or
    /// [`REASON_DIRECTORY_ERROR`], and why.
    Fatal(&'static str, String),
}

/// The reason code of a fatal protocol error: the Original's payload, or
/// the directory and the session's own keys.
fn protocol_code(error: Option<&ProtocolError>) -> &'static str {
    match error {
        Some(ProtocolError::OriginalPayload(_)) => REASON_ORIGINAL_REJECTED,
        _ => REASON_DIRECTORY_ERROR,
    }
}

/// Reads `answer` (or the transport error) for the round `prepared`, and
/// records in `log` what the protocol must remember.
pub fn process(
    log: &mut ReceiveLog,
    prepared: ReceivePrepared,
    answer: Result<HttpAnswer, String>,
) -> ReceiveOutcome {
    let body = match relay_answer(answer) {
        Ok(body) => body,
        Err(why) => return ReceiveOutcome::Transient(why),
    };
    let events = EventLog::new(&log.0);
    let outcome = match prepared.pending {
        Pending::Poll(receiver, ctx) => match receiver.process_response(&body, ctx).save(&events) {
            Ok(OptionalTransitionOutcome::Progress(_)) => ReceiveOutcome::Original,
            Ok(OptionalTransitionOutcome::Stasis(_)) => ReceiveOutcome::NothingYet,
            Err(e) if e.is_transient() => {
                return ReceiveOutcome::Transient(bounded(
                    e.api_error_ref()
                        .map_or_else(|| e.to_string(), |a| a.to_string()),
                ))
            }
            Err(e) => ReceiveOutcome::Fatal(
                protocol_code(e.api_error_ref()),
                bounded(
                    e.api_error_ref()
                        .map_or_else(|| e.to_string(), |a| a.to_string()),
                ),
            ),
        },
        Pending::Post(receiver, ctx) => match receiver.process_response(&body, ctx).save(&events) {
            Ok(_) => ReceiveOutcome::Posted,
            Err(e) if e.is_transient() => {
                return ReceiveOutcome::Transient(bounded(
                    e.api_error_ref()
                        .map_or_else(|| e.to_string(), |a| a.to_string()),
                ))
            }
            Err(e) => ReceiveOutcome::Fatal(
                REASON_DIRECTORY_ERROR,
                bounded(
                    e.api_error_ref()
                        .map_or_else(|| e.to_string(), |a| a.to_string()),
                ),
            ),
        },
    };
    *log = ReceiveLog(events.into_events());
    outcome
}

// ── The Original's checks and the proposal ───────────────────────────────────

/// What the receiving wallet knows, for [`check_original`]. Plain BDK
/// types: the caller holds the wallet, this module does not.
pub struct WalletView<'a> {
    /// A coin of this wallet, spent or not.
    pub is_own_coin: &'a dyn Fn(&OutPoint) -> bool,
    /// A coin an Original of another session of this wallet offered.
    pub seen_before: &'a dyn Fn(&OutPoint) -> bool,
    /// A script of this wallet.
    pub is_mine: &'a dyn Fn(&Script) -> bool,
    /// The coins this wallet may add: confirmed, unspent, neither frozen
    /// nor held by a payjoin session. Only P2WPKH ones are used.
    pub candidates: Vec<(OutPoint, TxOut)>,
}

/// The sender's Original as it arrived.
#[derive(Debug, Clone)]
pub struct ArrivedOriginal {
    /// Signed by the sender: broadcasting it pays this wallet the plain
    /// way.
    pub tx: Transaction,
    /// What its outputs pay this wallet.
    pub received_sats: u64,
}

/// The facts of a proposal, as [`proposal_facts`] establishes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalFacts {
    pub original_fee_sats: u64,
    /// What the Original pays this wallet.
    pub received_sats: u64,
    /// The coin this wallet adds and its value.
    pub contributed: Option<(OutPoint, u64)>,
    pub fee_sats: u64,
    /// What the proposal's outputs pay this wallet minus the coin it adds.
    pub receive_sats: u64,
    /// What this wallet pays toward the fee: `received_sats` minus
    /// `receive_sats` (0 when the proposal pays more), never more than its
    /// cap nor than `received_sats`.
    pub fee_contribution_sats: u64,
}

/// A proposal built, waiting for this wallet's signature.
#[derive(Debug, Clone)]
pub struct Proposal {
    /// The sender's inputs unsigned (their signatures no longer apply),
    /// this wallet's coin unsigned.
    pub psbt: BdkPsbt,
    pub facts: ProposalFacts,
}

/// [`check_original`]'s answer: the Original when it could be read, and the
/// proposal or why there is none (a reason code and a reason).
pub struct CheckReport {
    pub original: Option<ArrivedOriginal>,
    pub result: Result<Proposal, (&'static str, String)>,
}

fn to_bdk_tx(tx: &pjb::Transaction) -> Result<Transaction, String> {
    bdk::bitcoin::consensus::deserialize(&pjb::consensus::serialize(tx)).map_err(bounded)
}

fn bdk_outpoint(op: &pjb::OutPoint) -> OutPoint {
    OutPoint::new(
        bdk::bitcoin::Txid::from_str(&op.txid.to_string()).expect("a txid reads back"),
        op.vout,
    )
}

fn pj_outpoint(op: &OutPoint) -> pjb::OutPoint {
    pjb::OutPoint {
        txid: pjb::Txid::from_str(&op.txid.to_string()).expect("a txid reads back"),
        vout: op.vout,
    }
}

/// The crate's input pair for a P2WPKH coin of this wallet.
fn input_pair(outpoint: &OutPoint, txout: &TxOut) -> Option<InputPair> {
    let txout = pjb::TxOut {
        value: pjb::Amount::from_sat(txout.value),
        script_pubkey: pjb::ScriptBuf::from_bytes(txout.script_pubkey.to_bytes()),
    };
    if !txout.script_pubkey.is_p2wpkh() {
        return None;
    }
    InputPair::new_p2wpkh(txout, pj_outpoint(outpoint)).ok()
}

/// Runs the checks on the Original that arrived in `log`, in the crate's
/// order — it can be broadcast (this wallet is an interactive receiver: the
/// user made the link and confirms the payment, so the crate's broadcast
/// check is assumed; `payjoin_receive_fallback` broadcasts it), it spends
/// no coin of this wallet, none of its coins was offered by an earlier
/// Original, it pays this wallet — and builds the proposal: this wallet's
/// coin (at most one), the fee at the Original's rate with this wallet's
/// share capped at that coin's weight, and [`proposal_facts`]. What the
/// crate records goes into `log`.
pub fn check_original(log: &mut ReceiveLog, wallet: &WalletView<'_>) -> CheckReport {
    let events = EventLog::new(&log.0);
    let unchecked = match replay_event_log(&events) {
        Ok((ReceiveSession::UncheckedOriginalPayload(r), _)) => r,
        Ok(_) => {
            return CheckReport {
                original: None,
                result: Err((
                    REASON_ORIGINAL_REJECTED,
                    "no Original waits for its checks".into(),
                )),
            }
        }
        Err(e) => {
            let code = if e.is_expired() {
                REASON_EXPIRED
            } else {
                REASON_ORIGINAL_REJECTED
            };
            return CheckReport {
                original: None,
                result: Err((code, format!("the session log: {}", bounded(e)))),
            };
        }
    };
    let signed = unchecked.extract_tx_to_check_broadcast_suitability();
    let original = to_bdk_tx(&signed).ok().map(|tx| {
        let received_sats = tx
            .output
            .iter()
            .filter(|o| (wallet.is_mine)(&o.script_pubkey))
            .map(|o| o.value)
            .sum();
        ArrivedOriginal { tx, received_sats }
    });
    let result = match &original {
        None => Err((
            REASON_ORIGINAL_REJECTED,
            "the Original's transaction is unreadable".to_string(),
        )),
        Some(arrived) => build_proposal(&events, unchecked, &arrived.tx, wallet),
    };
    *log = ReceiveLog(events.into_events());
    CheckReport { original, result }
}

fn rejected<E: std::fmt::Display>(check: &str, e: E) -> (&'static str, String) {
    (
        REASON_ORIGINAL_REJECTED,
        format!("the Original failed the check that {check}: {}", bounded(e)),
    )
}

fn build_proposal(
    events: &EventLog<SessionEvent>,
    unchecked: Receiver<payjoin::receive::v2::UncheckedOriginalPayload>,
    original: &Transaction,
    wallet: &WalletView<'_>,
) -> Result<Proposal, (&'static str, String)> {
    let api = |e: &dyn std::fmt::Display| e.to_string();
    let Ok(r) = unchecked.assume_interactive_receiver().save(events);
    let r = r
        .check_inputs_not_owned(&mut |op| Ok((wallet.is_own_coin)(&bdk_outpoint(op))))
        .save(events)
        .map_err(|e| rejected("it spends no coin of this wallet", api(&e)))?;
    let r = r
        .check_no_inputs_seen_before(&mut |op| Ok((wallet.seen_before)(&bdk_outpoint(op))))
        .save(events)
        .map_err(|e| {
            rejected(
                "none of its coins was offered by an earlier Original",
                api(&e),
            )
        })?;
    let r = r
        .identify_receiver_outputs(&mut |s| Ok((wallet.is_mine)(Script::from_bytes(s.as_bytes()))))
        .save(events)
        .map_err(|e| rejected("it pays this wallet", api(&e)))?;
    let Ok(r) = r.commit_outputs().save(events);

    let candidates: Vec<(InputPair, OutPoint, u64)> = wallet
        .candidates
        .iter()
        .filter_map(|(op, out)| input_pair(op, out).map(|p| (p, *op, out.value)))
        .collect();
    let failed = |what: &str, e: &dyn std::fmt::Display| {
        (REASON_PROPOSAL_FAILED, format!("{what}: {}", bounded(e)))
    };
    let (r, contributed) = if candidates.is_empty() {
        (r, None)
    } else {
        let pick = r
            .try_preserving_privacy(candidates.iter().map(|(p, _, _)| p.clone()))
            .map_err(|e| failed("no coin of this wallet could be picked", &e))?;
        let (_, outpoint, value) = candidates
            .iter()
            .find(|(p, _, _)| p.outpoint() == pick.outpoint())
            .cloned()
            .ok_or_else(|| failed("the picked coin", &"is not a candidate"))?;
        let r = r
            .contribute_inputs([pick])
            .map_err(|e| failed("this wallet's coin could not be added", &e))?;
        (r, Some((outpoint, value)))
    };
    let Ok(r) = r.commit_inputs().save(events);

    // The Original's fee rate, from its inputs as the committed proposal
    // carries them.
    let committed = events
        .load_last_committed()
        .ok_or_else(|| failed("the proposal", &"no committed inputs"))?;
    let original_fee = original_fee(&committed, original)
        .map_err(|e| rejected("every input says what it spends", e))?;
    let rate = fee_rate(original_fee, original);
    let r = r
        .apply_fee_range(Some(rate), Some(rate))
        .save(events)
        .map_err(|e| failed("the proposal's fee", &api(&e)))?;

    let psbt = from_payjoin_psbt(&r.psbt_to_sign()).map_err(|e| failed("the proposal", &e))?;
    let facts = proposal_facts(&psbt, original, contributed, wallet.is_mine)?;
    Ok(Proposal { psbt, facts })
}

trait LastCommitted {
    fn load_last_committed(&self) -> Option<pjb::Psbt>;
}

impl LastCommitted for EventLog<SessionEvent> {
    /// The proposal as its inputs were committed: the sender's inputs with
    /// the data their Original gave, and this wallet's.
    fn load_last_committed(&self) -> Option<pjb::Psbt> {
        use payjoin::persist::SessionPersister;
        let Ok(events) = self.load();
        events
            .filter_map(|e| match e {
                SessionEvent::CommittedInputs { payjoin_psbt, .. } => Some(payjoin_psbt),
                _ => None,
            })
            .last()
    }
}

/// The value of the coin `outpoint` that input `index` of `psbt` spends,
/// from the input's own data.
fn input_value(psbt: &pjb::Psbt, index: usize) -> Option<u64> {
    let input = psbt.inputs.get(index)?;
    let vout = psbt.unsigned_tx.input.get(index)?.previous_output.vout as usize;
    match (&input.witness_utxo, &input.non_witness_utxo) {
        (Some(out), _) => Some(out.value.to_sat()),
        (None, Some(tx)) => tx.output.get(vout).map(|o| o.value.to_sat()),
        (None, None) => None,
    }
}

/// `fee` over the signed `original`'s weight, rounded down, as the crate
/// and a BIP 78 sender compute the Original's fee rate.
fn fee_rate(fee: u64, original: &Transaction) -> pjb::FeeRate {
    pjb::Amount::from_sat(fee) / pjb::Weight::from_wu(original.weight().to_wu())
}

/// The Original's fee: what its inputs spend (their data in `committed`)
/// minus what its outputs pay.
fn original_fee(committed: &pjb::Psbt, original: &Transaction) -> Result<u64, String> {
    let mut spent = 0u64;
    for txin in &original.input {
        let op = pj_outpoint(&txin.previous_output);
        let index = committed
            .unsigned_tx
            .input
            .iter()
            .position(|i| i.previous_output == op)
            .ok_or("an input of the Original is missing from the proposal")?;
        let value = input_value(committed, index)
            .ok_or_else(|| format!("input {op} does not say what it spends"))?;
        spent = spent.checked_add(value).ok_or("the inputs overflow")?;
    }
    let paid: u64 = original.output.iter().map(|o| o.value).sum();
    spent
        .checked_sub(paid)
        .ok_or_else(|| "the Original pays out more than it spends".to_string())
}

/// The wallet's own check of `proposal` (a [`Proposal::psbt`]) against the
/// signed `original` and the coin it adds, `contributed`: it spends the
/// Original's inputs and, at most, that coin; with a coin, the Original's
/// fee rate is at most [`MAX_FEE_RATE`]; its outputs pay this wallet at
/// least what the Original paid it plus the whole coin, minus this wallet's
/// fee share, capped at the coin's weight ([`P2WPKH_INPUT_WEIGHT_WU`]) at
/// the Original's fee rate, and never less than the coin itself; and its
/// fee passes [`reject_absurd_fee`]. It fails closed: a sum that overflows
/// or a cap above the payment and the coin is a refusal, never a lower
/// floor. Run when the proposal is built and again right before it is
/// signed.
pub fn proposal_facts(
    proposal: &BdkPsbt,
    original: &Transaction,
    contributed: Option<(OutPoint, u64)>,
    is_mine: &dyn Fn(&Script) -> bool,
) -> Result<ProposalFacts, (&'static str, String)> {
    let fail = |why: String| (REASON_PROPOSAL_FAILED, why);
    let psbt = to_payjoin_psbt(proposal).map_err(fail)?;
    let theirs: BTreeSet<OutPoint> = original.input.iter().map(|i| i.previous_output).collect();
    let mut inputs: BTreeSet<OutPoint> = proposal
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    let ours = contributed.map(|(op, _)| op);
    if let Some(op) = ours {
        if !inputs.remove(&op) {
            return Err(fail(
                "the proposal does not spend this wallet's coin".into(),
            ));
        }
    }
    if inputs != theirs || proposal.unsigned_tx.input.len() != theirs.len() + ours.iter().count() {
        return Err(fail(
            "the proposal's inputs are not the Original's plus this wallet's coin".into(),
        ));
    }
    let original_fee = original_fee(&psbt, original).map_err(fail)?;

    let received: u64 = original
        .output
        .iter()
        .filter(|o| is_mine(&o.script_pubkey))
        .map(|o| o.value)
        .sum();
    let paid_to_us: u64 = proposal
        .unsigned_tx
        .output
        .iter()
        .filter(|o| is_mine(&o.script_pubkey))
        .map(|o| o.value)
        .sum();
    let coin = contributed.map_or(0, |(_, v)| v);
    let rate = fee_rate(original_fee, original);
    let cap = match contributed {
        Some(_) if rate > MAX_FEE_RATE => {
            return Err(fail(format!(
                "the Original pays {} sat/vB, above the {} sat/vB this wallet ever pays: no \
                 coin of this wallet is added at that rate",
                rate.to_sat_per_vb_floor(),
                MAX_FEE_RATE.to_sat_per_vb_floor()
            )))
        }
        Some(_) => rate
            .checked_mul_by_weight(pjb::Weight::from_wu(P2WPKH_INPUT_WEIGHT_WU))
            .map(|a| a.to_sat())
            .ok_or_else(|| fail("the fee cap overflows".into()))?,
        None => 0,
    };
    // At least: what the Original paid us, plus our coin, minus the capped
    // fee share. Never less, and never a floor that does not hold.
    let floor = received
        .checked_add(coin)
        .ok_or_else(|| fail("the payment and the coin overflow".into()))?
        .checked_sub(cap)
        .ok_or_else(|| {
            fail(format!(
                "this wallet's fee share could reach {cap} sats, more than the Original's \
                 {received} sats and the coin's {coin} together"
            ))
        })?;
    if paid_to_us < floor {
        return Err(fail(format!(
            "the proposal pays this wallet {paid_to_us} sats, less than the {floor} sats it \
             must (the Original's {received} plus the coin's {coin}, minus a fee share of at \
             most {cap})"
        )));
    }
    let mut spent = 0u64;
    for index in 0..psbt.unsigned_tx.input.len() {
        let value = input_value(&psbt, index)
            .ok_or_else(|| fail(format!("input {index} does not say what it spends")))?;
        spent = spent
            .checked_add(value)
            .ok_or_else(|| fail("the inputs overflow".into()))?;
    }
    let out: u64 = proposal.unsigned_tx.output.iter().map(|o| o.value).sum();
    let fee_sats = spent
        .checked_sub(out)
        .ok_or_else(|| fail("the proposal pays out more than it spends".into()))?;
    reject_absurd_fee(proposal, Some(fee_sats)).map_err(|e| fail(format!("the proposal: {e}")))?;
    // A payment that costs this wallet more than it brings is no payment.
    let receive_sats = paid_to_us.checked_sub(coin).ok_or_else(|| {
        fail(format!(
            "the proposal pays this wallet {paid_to_us} sats, less than the {coin} sats of the \
             coin it adds"
        ))
    })?;
    Ok(ProposalFacts {
        original_fee_sats: original_fee,
        received_sats: received,
        contributed,
        fee_sats,
        receive_sats,
        fee_contribution_sats: received.saturating_sub(receive_sats),
    })
}

/// The proposal waiting in `log` for this wallet's signature, unsigned, as
/// the crate holds it (to compare with the stored one before signing).
pub fn pending_proposal(log: &ReceiveLog) -> Result<BdkPsbt, String> {
    let events = EventLog::new(&log.0);
    match replay_event_log(&events) {
        Ok((ReceiveSession::ProvisionalProposal(r), _)) => from_payjoin_psbt(&r.psbt_to_sign()),
        Ok(_) => Err(tagged(
            ERR_PAYJOIN_STATE,
            "no proposal waits for this wallet's signature",
        )),
        Err(e) if e.is_expired() => Err(tagged(ERR_PAYJOIN_STATE, "the session has expired")),
        Err(e) => Err(format!("the session log: {}", bounded(e))),
    }
}

/// Puts `signed` — the pending proposal with this wallet's input signed
/// and finalized, the sender's untouched — into `log`, ready to post. The
/// crate refuses another transaction or a signature on a sender's input.
/// The signed input keeps only its witness UTXO: its previous transaction
/// would make the message bigger than a directory takes.
pub fn finalize(log: &mut ReceiveLog, signed: &BdkPsbt) -> Result<(), String> {
    let events = EventLog::new(&log.0);
    let receiver = match replay_event_log(&events) {
        Ok((ReceiveSession::ProvisionalProposal(r), _)) => r,
        Ok((ReceiveSession::PayjoinProposal(_), _)) => return Ok(()),
        Ok(_) => {
            return Err(tagged(
                ERR_PAYJOIN_STATE,
                "no proposal waits for this wallet's signature",
            ))
        }
        Err(e) if e.is_expired() => {
            return Err(tagged(ERR_PAYJOIN_STATE, "the session has expired"))
        }
        Err(e) => return Err(format!("the session log: {}", bounded(e))),
    };
    let mut psbt = to_payjoin_psbt(signed)?;
    for input in &mut psbt.inputs {
        if input.final_script_witness.is_some() && input.witness_utxo.is_some() {
            input.non_witness_utxo = None;
        }
    }
    receiver
        .finalize_signed_proposal(&psbt)
        .save(&events)
        .map_err(|e| tagged(ERR_PAYJOIN_INVALID_PSBT, bounded(e)))?;
    *log = ReceiveLog(events.into_events());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_percent_encoded() {
        assert_eq!(percent_encode("Café 1/2 ok~"), "Caf%C3%A9%201%2F2%20ok~");
    }

    #[test]
    fn keys_go_through_the_relay_to_an_https_directory_only() {
        let req = keys_request("https://payjo.in", "https://relay.example").unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "https://payjo.in/.well-known/ohttp-gateway");
        assert_eq!(req.proxy.as_deref(), Some("https://relay.example"));
        assert!(keys_request("http://127.0.0.1:8080", "http://127.0.0.1:8081").is_err());
    }

    #[test]
    fn a_p2wpkh_input_weighs_what_the_crate_counts() {
        // The crate's own prediction for the input it is given.
        let out = TxOut {
            value: 50_000,
            script_pubkey: bdk::bitcoin::ScriptBuf::from_bytes(
                [&[0x00, 0x14][..], &[7u8; 20][..]].concat(),
            ),
        };
        let op = OutPoint::new(bdk::bitcoin::Txid::from_str(&"cd".repeat(32)).unwrap(), 1);
        let pair = input_pair(&op, &out).expect("p2wpkh");
        let weight = serde_json::to_value(&pair).unwrap()["expected_weight"]
            .as_u64()
            .unwrap();
        assert_eq!(weight, P2WPKH_INPUT_WEIGHT_WU);
        // Other script types are not offered.
        let wsh = TxOut {
            value: 50_000,
            script_pubkey: bdk::bitcoin::ScriptBuf::from_bytes(
                [&[0x00, 0x20][..], &[7u8; 32][..]].concat(),
            ),
        };
        assert!(input_pair(&op, &wsh).is_none());
    }

    // ── The value check ──────────────────────────────────────────────────

    use bdk::bitcoin::absolute::LockTime;
    use bdk::bitcoin::{ScriptBuf, Sequence, TxIn, Witness};

    fn script(byte: u8) -> ScriptBuf {
        ScriptBuf::from_bytes([&[0x00, 0x14][..], &[byte; 20][..]].concat())
    }

    fn outpoint(byte: u8, vout: u32) -> OutPoint {
        OutPoint::new(
            bdk::bitcoin::Txid::from_str(&format!("{byte:02x}").repeat(32)).unwrap(),
            vout,
        )
    }

    fn txin(op: OutPoint, signed: bool) -> TxIn {
        TxIn {
            previous_output: op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: if signed {
                Witness::from_slice(&[vec![1u8; 72], vec![2u8; 33]])
            } else {
                Witness::new()
            },
        }
    }

    const OURS: u8 = 0xaa;
    const SENDER_COIN: u64 = 200_000;
    const PAID: u64 = 60_000;
    const OUR_COIN: u64 = 80_000;
    const ORIGINAL_FEE: u64 = 282;

    /// A payment: the sender's coin, what its Original pays us and its fee,
    /// and the value of the coin we add.
    #[derive(Clone, Copy)]
    struct Case {
        sender_coin: u64,
        paid: u64,
        fee: u64,
        coin: u64,
    }

    const CASE: Case = Case {
        sender_coin: SENDER_COIN,
        paid: PAID,
        fee: ORIGINAL_FEE,
        coin: OUR_COIN,
    };

    fn is_mine(s: &Script) -> bool {
        s == script(OURS).as_script()
    }

    impl Case {
        /// The sender's Original: one coin, the payment and its change.
        fn original(self) -> Transaction {
            Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: vec![txin(outpoint(1, 0), true)],
                output: vec![
                    TxOut {
                        value: self.paid,
                        script_pubkey: script(OURS),
                    },
                    TxOut {
                        value: self.sender_coin - self.paid - self.fee,
                        script_pubkey: script(0xbb),
                    },
                ],
            }
        }

        /// The Original's fee rate, sat/kwu, rounded down.
        fn rate_kwu(self) -> u64 {
            self.fee * 1000 / self.original().weight().to_wu()
        }

        /// The most this wallet may pay toward the fee for its coin.
        fn cap(self) -> u64 {
            (self.rate_kwu() * P2WPKH_INPUT_WEIGHT_WU).div_ceil(1000)
        }

        /// A proposal adding our coin and paying us `to_us`, the sender's
        /// change as in the Original.
        fn proposal(self, to_us: u64, extra_input: bool) -> BdkPsbt {
            let o = self.original();
            let mut input = vec![txin(outpoint(1, 0), false), txin(outpoint(9, 1), false)];
            if extra_input {
                input.push(txin(outpoint(7, 0), false));
            }
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input,
                output: vec![
                    TxOut {
                        value: to_us,
                        script_pubkey: script(OURS),
                    },
                    o.output[1].clone(),
                ],
            };
            let mut psbt = BdkPsbt::from_unsigned_tx(tx).unwrap();
            let values = [self.sender_coin, self.coin, 10_000];
            for (i, value) in values.iter().take(psbt.inputs.len()).enumerate() {
                psbt.inputs[i].witness_utxo = Some(TxOut {
                    value: *value,
                    script_pubkey: script(if i == 1 { OURS } else { 0xcc }),
                });
            }
            psbt
        }

        fn facts(self, to_us: u64) -> Result<ProposalFacts, (&'static str, String)> {
            proposal_facts(
                &self.proposal(to_us, false),
                &self.original(),
                Some((outpoint(9, 1), self.coin)),
                &is_mine,
            )
        }
    }

    fn original() -> Transaction {
        CASE.original()
    }

    fn cap() -> u64 {
        CASE.cap()
    }

    fn proposal(to_us: u64, extra_input: bool) -> BdkPsbt {
        CASE.proposal(to_us, extra_input)
    }

    fn facts(to_us: u64, extra_input: bool) -> Result<ProposalFacts, (&'static str, String)> {
        proposal_facts(
            &proposal(to_us, extra_input),
            &original(),
            Some((outpoint(9, 1), OUR_COIN)),
            &is_mine,
        )
    }

    #[test]
    fn the_proposal_pays_at_least_the_original_plus_the_coin_minus_the_capped_share() {
        let cap = cap();
        assert!(cap > 0);
        let floor = PAID + OUR_COIN - cap;
        let ok = facts(floor, false).expect("at the floor");
        assert_eq!(ok.received_sats, PAID);
        assert_eq!(ok.original_fee_sats, ORIGINAL_FEE);
        assert_eq!(ok.contributed, Some((outpoint(9, 1), OUR_COIN)));
        assert_eq!(ok.receive_sats, PAID - cap);
        assert_eq!(ok.fee_contribution_sats, cap);
        assert_eq!(ok.fee_sats, ORIGINAL_FEE + cap);
        // Paying us more is fine; one sat under the floor is not.
        assert_eq!(
            facts(PAID + OUR_COIN, false).unwrap().fee_contribution_sats,
            0
        );
        let (code, why) = facts(floor - 1, false).unwrap_err();
        assert_eq!(code, REASON_PROPOSAL_FAILED);
        assert!(why.contains("less than"), "{why}");
    }

    #[test]
    fn the_proposal_spends_only_the_original_and_our_coin() {
        let floor = PAID + OUR_COIN - cap();
        let (code, why) = facts(floor, true).unwrap_err();
        assert_eq!(code, REASON_PROPOSAL_FAILED);
        assert!(why.contains("inputs"), "{why}");
        // Our coin missing from the proposal.
        let is_mine = |s: &Script| s == script(OURS).as_script();
        let (_, why) = proposal_facts(
            &proposal(floor, false),
            &original(),
            Some((outpoint(5, 0), OUR_COIN)),
            &is_mine,
        )
        .unwrap_err();
        assert!(why.contains("does not spend"), "{why}");
        // Without a coin of ours, nothing may be taken from the payment.
        let mut same = proposal(PAID, false);
        same.unsigned_tx.input.pop();
        same.inputs.pop();
        let none = proposal_facts(&same, &original(), None, &is_mine).unwrap();
        assert_eq!(none.receive_sats, PAID);
        assert_eq!(none.fee_contribution_sats, 0);
        same.unsigned_tx.output[0].value = PAID - 1;
        assert!(proposal_facts(&same, &original(), None, &is_mine).is_err());
    }

    #[test]
    fn a_fee_share_cap_above_the_payment_and_the_coin_fails_closed() {
        // About 500 sat/vB on a small payment: the share for our coin could
        // reach more than the payment and the coin together.
        let case = Case {
            sender_coin: SENDER_COIN,
            paid: 10_000,
            fee: 70_250,
            coin: 10_000,
        };
        assert!(case.rate_kwu() <= MAX_FEE_RATE.to_sat_per_kwu());
        assert!(case.cap() > case.paid + case.coin);
        // Refused whatever the proposal pays us, even all of it: the
        // floor is never taken as 0.
        for to_us in [0, case.paid + case.coin] {
            let (code, why) = case.facts(to_us).unwrap_err();
            assert_eq!(code, REASON_PROPOSAL_FAILED);
            assert!(why.contains("more than the Original's"), "{why}");
        }

        // A cap above the payment alone: the floor holds, but a proposal
        // paying us less than the coin we add costs us money.
        let case = Case {
            coin: OUR_COIN,
            ..case
        };
        let floor = case.paid + case.coin - case.cap();
        assert!(floor < case.coin);
        let (code, why) = case.facts(floor).unwrap_err();
        assert_eq!(code, REASON_PROPOSAL_FAILED);
        assert!(why.contains("less than the"), "{why}");
        let ok = case.facts(case.coin).unwrap();
        assert_eq!(ok.receive_sats, 0);
        assert_eq!(ok.fee_contribution_sats, case.paid);
    }

    #[test]
    fn no_coin_is_added_above_the_highest_fee_rate_and_the_share_stays_bounded() {
        // Just under 1000 sat/vB: the share is capped at our coin's weight
        // at that rate, under 68 000 sats.
        let under = Case {
            sender_coin: 300_000,
            paid: 100_000,
            fee: 140_000,
            coin: OUR_COIN,
        };
        assert!(under.rate_kwu() <= MAX_FEE_RATE.to_sat_per_kwu());
        let ok = under
            .facts(under.paid + under.coin - under.cap())
            .expect("under the ceiling");
        assert_eq!(ok.fee_contribution_sats, under.cap());
        assert!(ok.fee_contribution_sats <= 68_000);
        let most = MAX_FEE_RATE
            .checked_mul_by_weight(pjb::Weight::from_wu(P2WPKH_INPUT_WEIGHT_WU))
            .unwrap();
        assert_eq!(most.to_sat(), 68_000);

        // Above it: refused, even when the sender pays the whole share.
        let above = Case {
            fee: 150_000,
            sender_coin: 310_000,
            ..under
        };
        assert!(above.rate_kwu() > MAX_FEE_RATE.to_sat_per_kwu());
        for to_us in [
            above.paid + above.coin - above.cap(),
            above.paid + above.coin,
        ] {
            let (code, why) = above.facts(to_us).unwrap_err();
            assert_eq!(code, REASON_PROPOSAL_FAILED);
            assert!(why.contains("sat/vB this wallet ever pays"), "{why}");
        }
    }

    #[test]
    fn an_absurd_fee_is_refused_even_without_a_coin_of_ours() {
        // The Original proposed as is, with a fee no builder would pay.
        let case = Case {
            sender_coin: 3_000_000,
            paid: PAID,
            fee: 1_500_000,
            coin: OUR_COIN,
        };
        let mut same = case.proposal(case.paid, false);
        same.unsigned_tx.input.pop();
        same.inputs.pop();
        let (code, why) = proposal_facts(&same, &case.original(), None, &is_mine).unwrap_err();
        assert_eq!(code, REASON_PROPOSAL_FAILED);
        assert!(why.contains("absurdly high"), "{why}");
    }
}
