//! Payjoin send: BIP 78 (v1, a direct HTTPS round with the receiver) and
//! BIP 77 (v2, asynchronous, through an OHTTP relay and a directory
//! mailbox), on top of the `payjoin` crate.
//!
//! Everything here works without a wallet and without the engine lock:
//!
//! - [`parse_payment_uri`]: a BIP 21 URI (or a plain address) on the
//!   wallet's test network;
//! - [`start_sender`]: the sender state machine around a signed Original
//!   PSBT, with the fee contribution this wallet offers;
//! - [`prepare`] / [`process`]: one network round, split so the caller can
//!   run the HTTP request wherever it likes (the engine runs it outside its
//!   mutex) — [`prepare`] builds the request, [`process`] reads the answer;
//! - [`check_proposal`]: what a receiver's proposal must pass on top of the
//!   crate's BIP 78 checklist before this wallet signs it.
//!
//! The crate speaks rust-bitcoin 0.32, BDK 0.30 speaks 0.30: the two meet
//! only as base64 PSBTs ([`to_payjoin_psbt`], [`from_payjoin_psbt`]).
//!
//! What a session must remember between rounds is a [`Protocol`]: the v1
//! sender, or the v2 event log. It holds the signed Original PSBT and, for
//! v2, the HPKE key that decrypts the receiver's reply; no wallet secret.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Duration;

use bdk_wallet::bitcoin::psbt::Psbt as BdkPsbt;
use bdk_wallet::bitcoin::{Address, Network, OutPoint, Script};
use payjoin::bitcoin as pjb;
use payjoin::persist::{OptionalTransitionOutcome, SessionPersister};
use payjoin::send::v2::{
    replay_event_log, PollingForProposal, SendSession, Sender, SessionEvent, WithReplyKey,
};
use payjoin::send::{v1, v2};
use payjoin::{OhttpResponse, OutputSubstitution, PjParam};
use serde::{Deserialize, Serialize};

use crate::bitcoin::psbt::resolve_prevout;
use crate::bitcoin::wallet::{refuse_frozen_inputs, reject_absurd_fee};
use crate::http::printable;

/// The text is not a payment URI or address this wallet can read.
pub const ERR_PAYJOIN_INVALID_URI: &str = "PAYJOIN_INVALID_URI";
/// The address belongs to another network than the wallet's.
pub const ERR_PAYJOIN_WRONG_NETWORK: &str = "PAYJOIN_WRONG_NETWORK";
/// The amount is missing, zero, or contradicts the URI's.
pub const ERR_PAYJOIN_AMOUNT: &str = "PAYJOIN_AMOUNT";
/// The wallet cannot sign on its own: sign the PSBT elsewhere and pass it
/// back as `signed_psbt`.
pub const ERR_PAYJOIN_NEEDS_SIGNED_PSBT: &str = "PAYJOIN_NEEDS_SIGNED_PSBT";
/// A PSBT handed in does not qualify (not this payment, not fully signed,
/// spends a coin that is not this wallet's, or not the validated proposal).
pub const ERR_PAYJOIN_INVALID_PSBT: &str = "PAYJOIN_INVALID_PSBT";
/// No payjoin session of this wallet has that id.
pub const ERR_PAYJOIN_NOT_FOUND: &str = "PAYJOIN_NOT_FOUND";
/// The session's state does not allow the call.
pub const ERR_PAYJOIN_STATE: &str = "PAYJOIN_STATE";
/// A network round of the same session is still running.
pub const ERR_PAYJOIN_BUSY: &str = "PAYJOIN_BUSY";
/// No OHTTP relay is usable for this receiver's directory.
pub const ERR_PAYJOIN_NO_RELAY: &str = "PAYJOIN_NO_RELAY";
/// The coin is held by an open payjoin session: its Original spends it.
pub const ERR_PAYJOIN_RESERVED: &str = "PAYJOIN_RESERVED";
/// The Original has left this device, so the receiver can broadcast it at
/// any time: the session ends only by broadcasting a transaction.
pub const ERR_PAYJOIN_ORIGINAL_EXPOSED: &str = "PAYJOIN_ORIGINAL_EXPOSED";
/// Receive: no OHTTP relay could fetch the payjoin directory's keys; try
/// again later.
pub const ERR_PAYJOIN_UNREACHABLE: &str = "PAYJOIN_UNREACHABLE";
/// Receive: this kind of wallet cannot receive with payjoin (only
/// single-signature software wallets, which sign in the engine, can).
pub const ERR_PAYJOIN_UNSUPPORTED_WALLET: &str = "PAYJOIN_UNSUPPORTED_WALLET";

// Why a session did not end as a payjoin: the session's `reason_code`,
// matched by hosts (docs/API.md).

/// The receiver's answer was not an acceptable proposal: malformed, or
/// refused by the crate's BIP 78 checklist or the wallet's own checks.
pub const REASON_PROPOSAL_REJECTED: &str = "proposal_rejected";
/// The receiver or its directory answered with a protocol error, or its
/// endpoint cannot be used.
pub const REASON_RECEIVER_ERROR: &str = "receiver_error";
/// The receiver closed the v2 session.
pub const REASON_RECEIVER_CLOSED: &str = "receiver_closed";
/// The receiver's v2 expiry passed before its proposal came.
pub const REASON_EXPIRED: &str = "expired";
/// The Original turned up in the wallet's history while the session was
/// open: the receiver, or someone holding it, broadcast it.
pub const REASON_ORIGINAL_SEEN: &str = "original_seen";
/// Another transaction of this wallet spent a coin of the Original:
/// neither the payjoin nor the Original can confirm.
pub const REASON_SPENT_ELSEWHERE: &str = "spent_elsewhere";
/// `payjoin_fallback` with `cause: "user"`: the user chose to send
/// without payjoin.
pub const REASON_USER: &str = "user";
/// `payjoin_fallback` with `cause: "timeout"`: the host's wait ran out.
pub const REASON_TIMEOUT: &str = "timeout";
/// `payjoin_cancel`: a transaction spending the Original's inputs back to
/// this wallet voided the payment.
pub const REASON_CANCELLED: &str = "cancelled";

/// Whole-request bound of a BIP 78 POST: the receiver signs before it
/// answers.
pub const V1_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole-request bound of a BIP 77 POST of the Original PSBT.
pub const V2_POST_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole-request bound of a BIP 77 poll. A directory holds a poll on an
/// empty mailbox for up to 30 s (BIP 77) before it answers 202; relays cut
/// a request at 60 s.
pub const V2_POLL_TIMEOUT: Duration = Duration::from_secs(45);
/// Largest answer read from a relay. A BIP 77 answer is exactly
/// [`payjoin::directory::ENCAPSULATED_MESSAGE_BYTES`].
pub(crate) const V2_MAX_ANSWER_BYTES: u64 =
    2 * payjoin::directory::ENCAPSULATED_MESSAGE_BYTES as u64;
/// Largest error text kept from a receiver or relay.
const MAX_REASON_CHARS: usize = 240;

/// `TAG: text`.
pub(crate) fn tagged(tag: &str, text: impl std::fmt::Display) -> String {
    format!("{tag}: {text}")
}

pub(crate) fn bounded(text: impl std::fmt::Display) -> String {
    printable(&text.to_string(), MAX_REASON_CHARS)
}

/// The rust-bitcoin 0.32 network of a wallet network. Mainnet is refused:
/// this wallet runs on test networks only.
pub(crate) fn payjoin_network(network: Network) -> Result<pjb::Network, String> {
    match network {
        Network::Testnet => Ok(pjb::Network::Testnet),
        Network::Regtest => Ok(pjb::Network::Regtest),
        Network::Signet => Ok(pjb::Network::Signet),
        _ => Err(tagged(
            ERR_PAYJOIN_WRONG_NETWORK,
            "this wallet runs on test networks only",
        )),
    }
}

// ── URIs ─────────────────────────────────────────────────────────────────────

/// A payment request: a BIP 21 URI or a plain address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentUri {
    pub address: String,
    pub amount_sats: Option<u64>,
    pub label: Option<String>,
    pub message: Option<String>,
    /// The URI's `pj` endpoint, when it asks for a payjoin.
    pub payjoin: Option<PayjoinEndpoint>,
}

/// The payjoin part of a URI, as a host may show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayjoinEndpoint {
    /// 1 (BIP 78) or 2 (BIP 77).
    pub version: u8,
    /// Scheme and host of the receiver (v1) or the directory (v2) only:
    /// the rest of a `pj` URL is a mailbox id and keys.
    pub endpoint: String,
    /// When a v2 receiver stops listening (unix seconds); none for v1.
    pub expires_at: Option<u64>,
    /// Whether the receiver may replace or lower its own output (`pjos`,
    /// default on).
    pub output_substitution: bool,
}

/// Reads `input` (a `bitcoin:` URI or a plain address) on `network`.
/// Offline. A URI without `pj` is a plain payment (`payjoin` none); an
/// address of another network is refused.
pub fn parse_payment_uri(input: &str, network: Network) -> Result<PaymentUri, String> {
    let input = input.trim();
    let net = payjoin_network(network)?;
    if !input
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("bitcoin:"))
    {
        let address = pjb::Address::from_str(input)
            .map_err(|e| tagged(ERR_PAYJOIN_INVALID_URI, bounded(e)))?;
        let address = address.require_network(net).map_err(|_| wrong_network())?;
        return Ok(PaymentUri {
            address: address.to_string(),
            amount_sats: None,
            label: None,
            message: None,
            payjoin: None,
        });
    }
    let uri =
        payjoin::Uri::try_from(input).map_err(|e| tagged(ERR_PAYJOIN_INVALID_URI, bounded(e)))?;
    if !uri.address().is_valid_for_network(net) {
        return Err(wrong_network());
    }
    let uri = uri
        .require_network(net)
        .map_err(|e| tagged(ERR_PAYJOIN_INVALID_URI, bounded(e)))?;
    let address = uri.address().to_string();
    let amount_sats = uri.amount().map(|a| a.to_sat());
    let label = uri.label();
    let message = uri.message();
    let payjoin = match uri.check_pj_supported() {
        Ok(pj) => Some(endpoint_info(pj.extras())?),
        Err(_) => None,
    };
    if amount_sats == Some(0) {
        return Err(tagged(ERR_PAYJOIN_AMOUNT, "the URI asks for zero"));
    }
    Ok(PaymentUri {
        address,
        amount_sats,
        label,
        message,
        payjoin,
    })
}

fn wrong_network() -> String {
    tagged(
        ERR_PAYJOIN_WRONG_NETWORK,
        "the address is for another Bitcoin network than this wallet's",
    )
}

fn endpoint_info(extras: &payjoin::uri::PayjoinExtras) -> Result<PayjoinEndpoint, String> {
    let full = extras.endpoint();
    let (version, expires_at) = match extras.pj_param() {
        PjParam::V1(_) => (1, None),
        PjParam::V2(_) => (
            2,
            Some(v2_expires_at(&full).ok_or_else(|| {
                tagged(
                    ERR_PAYJOIN_INVALID_URI,
                    "the v2 endpoint has no readable expiry",
                )
            })?),
        ),
        _ => {
            return Err(tagged(
                ERR_PAYJOIN_INVALID_URI,
                "unsupported payjoin version",
            ))
        }
    };
    Ok(PayjoinEndpoint {
        version,
        endpoint: origin(&full)
            .ok_or_else(|| tagged(ERR_PAYJOIN_INVALID_URI, "the payjoin endpoint is not a URL"))?,
        expires_at,
        output_substitution: extras.output_substitution() == OutputSubstitution::Enabled,
    })
}

/// `scheme://host[:port]` of `url`, lower-case (BIP 77 URIs are written in
/// upper case for QR codes).
pub fn origin(url: &str) -> Option<String> {
    let u = payjoin::Url::parse(url).ok()?;
    let base = format!("{}://{}", u.scheme(), u.host_str()).to_ascii_lowercase();
    Some(match u.port() {
        Some(p) => format!("{base}:{p}"),
        None => base,
    })
}

/// The expiry a BIP 77 endpoint carries in its fragment (`EX1…`, a
/// bech32 without checksum of a consensus-encoded `u32`), in unix seconds.
/// The crate keeps its own copy private.
fn v2_expires_at(endpoint: &str) -> Option<u64> {
    use pjb::bech32::primitives::decode::CheckedHrpstring;
    use pjb::bech32::{Hrp, NoChecksum};

    let fragment = endpoint.split_once('#')?.1;
    let delimiter = if fragment.contains('-') { '-' } else { '+' };
    let param = fragment.split(delimiter).find(|p| p.starts_with("EX1"))?;
    let parsed = CheckedHrpstring::new::<NoChecksum>(param).ok()?;
    if parsed.hrp() != Hrp::parse("EX").ok()? {
        return None;
    }
    let bytes: [u8; 4] = parsed.byte_iter().collect::<Vec<u8>>().try_into().ok()?;
    Some(u64::from(u32::from_le_bytes(bytes)))
}

/// The payjoin URI behind `input`, on `network`.
fn pj_uri(input: &str, network: Network) -> Result<payjoin::PjUri, String> {
    let net = payjoin_network(network)?;
    let uri = payjoin::Uri::try_from(input.trim())
        .map_err(|e| tagged(ERR_PAYJOIN_INVALID_URI, bounded(e)))?;
    if !uri.address().is_valid_for_network(net) {
        return Err(wrong_network());
    }
    uri.require_network(net)
        .map_err(|e| tagged(ERR_PAYJOIN_INVALID_URI, bounded(e)))?
        .check_pj_supported()
        .map_err(|_| tagged(ERR_PAYJOIN_INVALID_URI, "the URI has no payjoin endpoint"))
}

// ── PSBTs of the wallet and of the crate ─────────────────────────────────────

/// The wallet's PSBT as the crate's. One type since the engine moved to
/// `bdk_wallet` (both on rust-bitcoin 0.32); kept as the one place the two
/// meet.
pub fn to_payjoin_psbt(psbt: &BdkPsbt) -> Result<pjb::Psbt, String> {
    Ok(psbt.clone())
}

/// The crate's PSBT as the wallet's.
pub fn from_payjoin_psbt(psbt: &pjb::Psbt) -> Result<BdkPsbt, String> {
    Ok(psbt.clone())
}

// ── The sender ───────────────────────────────────────────────────────────────

/// What a session remembers of the protocol between rounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "state", rename_all = "lowercase")]
pub enum Protocol {
    /// BIP 78: the sender (Original PSBT, endpoint, fee terms).
    V1(Box<v1::Sender>),
    /// BIP 77: the crate's event log; replaying it gives the state.
    V2(Vec<SessionEvent>),
}

impl Protocol {
    /// 1 or 2.
    pub fn version(&self) -> u8 {
        match self {
            Protocol::V1(_) => 1,
            Protocol::V2(_) => 2,
        }
    }
}

/// A started sender and the terms it offered.
#[derive(Debug, Clone)]
pub struct Started {
    pub protocol: Protocol,
    /// Most the receiver may take from this wallet's change for the fee of
    /// the input it adds (BIP 78 `maxadditionalfeecontribution`).
    pub offered_contribution_sats: u64,
    /// Whether the receiver may replace or lower its own output.
    pub output_substitution: bool,
}

/// An event log kept in memory (a sender's or a receiver's): the session
/// file is the durable copy, and the caller writes it before it returns.
pub(crate) struct EventLog<E>(RefCell<Vec<E>>);

impl<E: Clone> EventLog<E> {
    pub(crate) fn new(events: &[E]) -> Self {
        Self(RefCell::new(events.to_vec()))
    }

    pub(crate) fn into_events(self) -> Vec<E> {
        self.0.into_inner()
    }
}

impl<E> Default for EventLog<E> {
    fn default() -> Self {
        Self(RefCell::new(Vec::new()))
    }
}

impl<E: Clone + 'static> SessionPersister for EventLog<E> {
    type InternalStorageError = std::convert::Infallible;
    type SessionEvent = E;

    fn save_event(&self, event: E) -> Result<(), Self::InternalStorageError> {
        self.0.borrow_mut().push(event);
        Ok(())
    }

    fn load(&self) -> Result<Box<dyn Iterator<Item = E>>, Self::InternalStorageError> {
        Ok(Box::new(self.0.borrow().clone().into_iter()))
    }

    fn close(&self) -> Result<(), Self::InternalStorageError> {
        Ok(())
    }
}

/// The fee contribution BIP 78 recommends a sender offer: the Original's
/// fee rate (`fee_sats` over `signed_weight_wu`, in sat/kwu rounded down)
/// times the weight of one of its inputs (`input_weight_wu`), rounded up,
/// taken from this wallet's change (`change_sats`) and never more than it
/// holds. Zero without change. The weights are the wallet's prediction
/// (`WalletManager::signed_weight_estimate`), so the figure a preview shows
/// before any signature is the one `payjoin_start` offers for that build.
pub fn fee_allowance(
    fee_sats: u64,
    signed_weight_wu: u64,
    input_weight_wu: u64,
    change_sats: Option<u64>,
) -> u64 {
    let Some(change) = change_sats else {
        return 0;
    };
    if signed_weight_wu == 0 {
        return 0;
    }
    let rate = pjb::Amount::from_sat(fee_sats) / pjb::Weight::from_wu(signed_weight_wu);
    rate.checked_mul_by_weight(pjb::Weight::from_wu(input_weight_wu))
        .unwrap_or(pjb::Amount::ZERO)
        .to_sat()
        .min(change)
}

/// Starts the sender for `uri` around `original`, a fully signed Original
/// PSBT of this wallet that pays the URI's address exactly `amount_sats`.
///
/// `contribution` is the fee contribution offered and the output it comes
/// from (this wallet's change; see [`fee_allowance`]); none or zero = no
/// contribution. The minimum fee rate asked of the payjoin is the
/// Original's rate, or `fee_rate_sat_vb` if lower. The receiver's `pjos` is
/// honoured in both versions: with `pjos=0` it may not touch its own output
/// (the crate would otherwise always allow it in v2).
pub fn start_sender(
    uri: &str,
    network: Network,
    original: &BdkPsbt,
    amount_sats: u64,
    contribution: Option<(u64, usize)>,
    fee_rate_sat_vb: f32,
) -> Result<Started, String> {
    let pj = pj_uri(uri, network)?;
    let psbt = to_payjoin_psbt(original)?;
    let invalid = |e: &dyn std::fmt::Display| tagged(ERR_PAYJOIN_INVALID_PSBT, bounded(e));

    let fee = psbt.fee().map_err(|e| invalid(&e))?;
    let weight = psbt.clone().extract_tx_unchecked_fee_rate().weight();
    let original_rate = fee / weight;
    let requested = pjb::FeeRate::from_sat_per_kwu((f64::from(fee_rate_sat_vb) * 250.0) as u64);
    let min_fee_rate = original_rate.min(requested);

    let contribution = match contribution {
        Some((sats, index)) if sats > 0 => {
            let change = psbt
                .unsigned_tx
                .output
                .get(index)
                .map(|o| o.value)
                .ok_or_else(|| invalid(&"the change output index is out of range"))?;
            Some((pjb::Amount::from_sat(sats).min(change), index))
        }
        _ => None,
    };

    let address = pj.address().clone();
    let amount = Some(pjb::Amount::from_sat(amount_sats));
    let output_substitution = pj.extras().output_substitution() == OutputSubstitution::Enabled;
    let protocol = match pj.extras().pj_param() {
        PjParam::V1(param) => {
            let mut builder = v1::SenderBuilder::from_parts(psbt, param, &address, amount);
            if !output_substitution {
                builder = builder.always_disable_output_substitution();
            }
            let sender = match contribution {
                Some((max, index)) => {
                    builder.build_with_additional_fee(max, Some(index), min_fee_rate, false)
                }
                None => builder.build_non_incentivizing(min_fee_rate),
            }
            .map_err(|e| invalid(&e))?;
            Protocol::V1(Box::new(sender))
        }
        PjParam::V2(param) => {
            let mut builder = v2::SenderBuilder::from_parts(psbt, param, &address, amount);
            if !output_substitution {
                builder = builder.always_disable_output_substitution();
            }
            let transition = match contribution {
                Some((max, index)) => {
                    builder.build_with_additional_fee(max, Some(index), min_fee_rate, false)
                }
                None => builder.build_non_incentivizing(min_fee_rate),
            }
            .map_err(|e| invalid(&e))?;
            let log = EventLog::<SessionEvent>::default();
            let Ok(_) = transition.save(&log);
            Protocol::V2(log.into_events())
        }
        _ => {
            return Err(tagged(
                ERR_PAYJOIN_INVALID_URI,
                "unsupported payjoin version",
            ))
        }
    };
    Ok(Started {
        protocol,
        offered_contribution_sats: contribution.map_or(0, |(a, _)| a.to_sat()),
        output_substitution,
    })
}

// ── One network round ────────────────────────────────────────────────────────

/// An HTTP request to send, with its bounds.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// `POST`, or `GET` (a directory's OHTTP keys).
    pub method: &'static str,
    pub url: String,
    /// The body's type for a POST; what is asked for (`Accept`) for a GET.
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_answer_bytes: u64,
    /// An HTTP proxy the request is tunnelled through (`CONNECT`): the
    /// OHTTP relay that fetches a directory's keys, so the directory never
    /// sees this device's address.
    pub proxy: Option<String>,
}

/// What came back: an HTTP status and body.
#[derive(Debug, Clone)]
pub struct HttpAnswer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// A request built and the context that reads its answer. Lives for one
/// round, in memory only: an OHTTP request is never sent twice.
pub struct Prepared {
    pub request: HttpRequest,
    pending: Pending,
}

enum Pending {
    V1(v1::V1Context),
    V2Post(Box<Sender<WithReplyKey>>, OhttpResponse),
    V2Poll(Box<Sender<PollingForProposal>>, OhttpResponse),
}

/// Why no request could be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareError {
    /// The v2 receiver's expiry has passed.
    Expired,
    /// The protocol has nothing left to send (a closed v2 log).
    Closed,
    /// Anything else (no relay, a broken log): the text says what.
    Invalid(String),
}

/// Builds the next request of `protocol`. `relay` is the OHTTP relay of
/// this round (v2 only); `now` and `expires_at` are unix seconds.
pub fn prepare(
    protocol: &Protocol,
    relay: Option<&str>,
    now: u64,
    expires_at: Option<u64>,
) -> Result<Prepared, PrepareError> {
    match protocol {
        Protocol::V1(sender) => {
            let (request, ctx) = sender.create_v1_post_request();
            Ok(Prepared {
                request: HttpRequest {
                    method: "POST",
                    url: request.url,
                    content_type: request.content_type,
                    body: request.body,
                    timeout: V1_TIMEOUT,
                    max_answer_bytes: payjoin::MAX_CONTENT_LENGTH as u64,
                    proxy: None,
                },
                pending: Pending::V1(ctx),
            })
        }
        Protocol::V2(events) => {
            if expires_at.is_some_and(|t| now >= t) {
                return Err(PrepareError::Expired);
            }
            let log = EventLog::new(events);
            let (session, _) = replay_event_log(&log).map_err(|e| {
                if e.is_expired() {
                    PrepareError::Expired
                } else {
                    PrepareError::Invalid(format!("the session log: {}", bounded(e)))
                }
            })?;
            let relay = relay.ok_or_else(|| {
                PrepareError::Invalid(tagged(
                    ERR_PAYJOIN_NO_RELAY,
                    "no OHTTP relay on another domain than the receiver's directory",
                ))
            })?;
            let create_error = |e: v2::CreateRequestError| {
                if expires_at.is_some_and(|t| now >= t) || e.to_string().contains("expired") {
                    PrepareError::Expired
                } else {
                    PrepareError::Invalid(bounded(e))
                }
            };
            match session {
                SendSession::WithReplyKey(sender) => {
                    let (request, ctx) =
                        sender.create_v2_post_request(relay).map_err(create_error)?;
                    Ok(Prepared {
                        request: v2_request(request, V2_POST_TIMEOUT),
                        pending: Pending::V2Post(Box::new(sender), ctx),
                    })
                }
                SendSession::PollingForProposal(sender) => {
                    let (request, ctx) = sender.create_poll_request(relay).map_err(create_error)?;
                    Ok(Prepared {
                        request: v2_request(request, V2_POLL_TIMEOUT),
                        pending: Pending::V2Poll(Box::new(sender), ctx),
                    })
                }
                SendSession::PendingFallback(_) | SendSession::Closed(_) => {
                    Err(PrepareError::Closed)
                }
            }
        }
    }
}

pub(crate) fn v2_request(request: payjoin::Request, timeout: Duration) -> HttpRequest {
    HttpRequest {
        method: "POST",
        url: request.url,
        content_type: request.content_type,
        body: request.body,
        timeout,
        max_answer_bytes: V2_MAX_ANSWER_BYTES,
        proxy: None,
    }
}

/// What one round gave.
#[derive(Debug, Clone)]
pub enum StepOutcome {
    /// v2: the directory holds the Original PSBT; polling comes next.
    Posted,
    /// v2: the receiver has not answered yet.
    NothingYet,
    /// The receiver's proposal; it passed the crate's BIP 78 checklist and
    /// carries this wallet's input data again (not yet [`check_proposal`]).
    Proposal(Box<pjb::Psbt>),
    /// Try again later: nothing was recorded.
    Transient(String),
    /// The session cannot go on; the Original stays broadcastable. The
    /// code is [`REASON_RECEIVER_ERROR`] or [`REASON_PROPOSAL_REJECTED`].
    Fatal(&'static str, String),
}

/// The reason code of a fatal answer the crate decoded: a malformed or
/// invalid proposal is rejected; a BIP 78 error, well known or not, is the
/// receiver's.
fn fatal_code(error: Option<&payjoin::send::ResponseError>) -> &'static str {
    match error {
        Some(payjoin::send::ResponseError::Validation(_)) => REASON_PROPOSAL_REJECTED,
        _ => REASON_RECEIVER_ERROR,
    }
}

/// Reads `answer` (or the transport error) for the round `prepared`, and
/// records in `protocol` what the protocol must remember (v2 events).
pub fn process(
    protocol: &mut Protocol,
    prepared: Prepared,
    answer: Result<HttpAnswer, String>,
) -> StepOutcome {
    match prepared.pending {
        Pending::V1(ctx) => {
            let answer = match answer {
                Ok(a) => a,
                Err(e) => {
                    return StepOutcome::Transient(format!(
                        "the receiver could not be reached: {}",
                        bounded(e)
                    ))
                }
            };
            if answer.status >= 500 || answer.status == 429 {
                return StepOutcome::Transient(format!(
                    "the receiver answered HTTP {}",
                    answer.status
                ));
            }
            match ctx.process_response(&answer.body) {
                Ok(psbt) if (200..300).contains(&answer.status) => {
                    StepOutcome::Proposal(Box::new(psbt))
                }
                Ok(_) => StepOutcome::Fatal(
                    REASON_RECEIVER_ERROR,
                    format!("the receiver answered HTTP {}", answer.status),
                ),
                Err(e) => StepOutcome::Fatal(fatal_code(Some(&e)), bounded(e)),
            }
        }
        Pending::V2Post(sender, ctx) => {
            let Protocol::V2(events) = protocol else {
                return StepOutcome::Fatal(
                    REASON_RECEIVER_ERROR,
                    "the session is not a v2 session".into(),
                );
            };
            let body = match relay_body(answer) {
                Ok(body) => body,
                Err(outcome) => return outcome,
            };
            let log = EventLog::new(events);
            match sender.process_response(&body, ctx).save(&log) {
                Ok(_) => {
                    *events = log.into_events();
                    StepOutcome::Posted
                }
                Err(e) => {
                    let reason = bounded(
                        e.api_error_ref()
                            .map_or_else(|| e.to_string(), |a| a.to_string()),
                    );
                    if e.is_transient() {
                        StepOutcome::Transient(reason)
                    } else {
                        *events = log.into_events();
                        StepOutcome::Fatal(REASON_RECEIVER_ERROR, reason)
                    }
                }
            }
        }
        Pending::V2Poll(sender, ctx) => {
            let Protocol::V2(events) = protocol else {
                return StepOutcome::Fatal(
                    REASON_RECEIVER_ERROR,
                    "the session is not a v2 session".into(),
                );
            };
            let body = match relay_body(answer) {
                Ok(body) => body,
                Err(outcome) => return outcome,
            };
            let log = EventLog::new(events);
            match sender.process_response(&body, ctx).save(&log) {
                Ok(OptionalTransitionOutcome::Progress(psbt)) => {
                    *events = log.into_events();
                    StepOutcome::Proposal(Box::new(psbt))
                }
                Ok(OptionalTransitionOutcome::Stasis(_)) => StepOutcome::NothingYet,
                Err(e) => {
                    let code = fatal_code(e.api_error_ref());
                    let reason = bounded(
                        e.api_error_ref()
                            .map_or_else(|| e.to_string(), |a| a.to_string()),
                    );
                    if e.is_transient() {
                        StepOutcome::Transient(reason)
                    } else {
                        *events = log.into_events();
                        StepOutcome::Fatal(code, reason)
                    }
                }
            }
        }
    }
}

/// The body of a relay's 200 answer; anything else is transient (another
/// relay may do better next round).
fn relay_body(answer: Result<HttpAnswer, String>) -> Result<Vec<u8>, StepOutcome> {
    relay_answer(answer).map_err(StepOutcome::Transient)
}

/// The body of a relay's 200 answer, or why there is none (transient).
pub(crate) fn relay_answer(answer: Result<HttpAnswer, String>) -> Result<Vec<u8>, String> {
    match answer {
        Err(e) => Err(format!(
            "the OHTTP relay could not be reached: {}",
            bounded(e)
        )),
        Ok(a) if a.status != 200 => Err(format!("the OHTTP relay answered HTTP {}", a.status)),
        Ok(a) => Ok(a.body),
    }
}

// ── Relays ───────────────────────────────────────────────────────────────────

/// The registrable part of a host name, approximated as its last two
/// labels (`pj.bobspacebkk.com` → `bobspacebkk.com`). Conservative under
/// multi-label public suffixes: two hosts under `co.uk` count as one
/// operator, which only drops a relay.
fn registrable(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host;
    }
    labels[labels.len() - 2..].join(".")
}

/// The relay for round `cursor` of a session whose receiver uses
/// `directory`: relays run by the directory's own operator (same
/// registrable domain) are skipped, since relay and directory together
/// could link a wallet's IP address to its mailbox. IP literals (a local
/// test mailroom) are not compared. `cursor` advances after a failed round,
/// so the next round tries the next relay.
pub fn pick_relay(relays: &[String], directory: &str, cursor: u32) -> Option<String> {
    let host = |url: &str| {
        payjoin::Url::parse(url)
            .ok()
            .map(|u| (u.domain().map(registrable), u))
    };
    let directory_domain = host(directory).and_then(|(d, _)| d);
    let eligible: Vec<&String> = relays
        .iter()
        .filter(|r| match (host(r), &directory_domain) {
            (None, _) => false,
            (Some((Some(relay), _)), Some(dir)) => &relay != dir,
            (Some(_), _) => true,
        })
        .collect();
    if eligible.is_empty() {
        return None;
    }
    Some(eligible[cursor as usize % eligible.len()].clone())
}

/// A random starting point in the relay list.
pub fn random_cursor() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = getrandom::getrandom(&mut bytes);
    u32::from_le_bytes(bytes)
}

/// A new session id: 16 hex characters.
pub fn new_session_id() -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

/// Whether `id` is shaped like a session id (safe in a file name).
pub fn is_session_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// ── The proposal, before this wallet signs it ────────────────────────────────

/// What the Original promised, for judging a proposal.
pub struct OriginalTerms<'a> {
    /// The signed Original PSBT.
    pub original: &'a BdkPsbt,
    /// The payee's script and the amount paid to it.
    pub payee: &'a Script,
    pub amount_sats: u64,
    /// Whether the receiver may replace or lower its own output.
    pub output_substitution: bool,
    /// The fee contribution this wallet offered.
    pub offered_contribution_sats: u64,
}

/// Facts about a proposal that passed [`check_proposal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalFacts {
    /// Fee of the payjoin transaction.
    pub fee_sats: u64,
    /// Fee of the Original.
    pub original_fee_sats: u64,
    /// Inputs the receiver added.
    pub receiver_inputs: usize,
    /// What leaves this wallet: its inputs minus the outputs that pay it.
    pub net_outflow_sats: u64,
}

/// Judges a receiver's proposal for this wallet, on top of the crate's
/// BIP 78 checklist (already run by [`process`]):
///
/// - it spends no frozen coin, and this wallet's inputs are exactly the
///   Original's: every Original input is there, and an input the receiver
///   added is not this wallet's, by outpoint (`is_own_coin`) or by script
///   (`is_mine`);
/// - every input says what it spends;
/// - what leaves this wallet is at most what the Original sent plus the
///   offered fee contribution;
/// - without output substitution the payee still gets at least the amount;
/// - the fee passes the same absurd-fee guard as every builder.
pub fn check_proposal(
    terms: &OriginalTerms<'_>,
    proposal: &BdkPsbt,
    frozen: &BTreeSet<String>,
    is_own_coin: impl Fn(&OutPoint) -> bool,
    is_mine: impl Fn(&Script) -> bool,
) -> Result<ProposalFacts, String> {
    let reject = |why: String| Err(format!("the proposal {why}"));
    refuse_frozen_inputs(proposal, frozen).map_err(|e| format!("the proposal: {e}"))?;
    if proposal.inputs.len() != proposal.unsigned_tx.input.len()
        || proposal.outputs.len() != proposal.unsigned_tx.output.len()
    {
        return reject("is malformed".into());
    }

    let original = terms.original;
    let mut ours = std::collections::BTreeMap::new();
    for (txin, input) in original.unsigned_tx.input.iter().zip(&original.inputs) {
        let prev = resolve_prevout(txin, input)
            .0
            .ok_or_else(|| "the Original lost its input data".to_string())?;
        ours.insert(txin.previous_output, prev.value.to_sat());
    }
    let original_in: u64 = ours.values().sum();
    let original_out: u64 = original
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    let original_fee = original_in
        .checked_sub(original_out)
        .ok_or_else(|| "the Original pays out more than it spends".to_string())?;
    let original_own_out: u64 = original
        .unsigned_tx
        .output
        .iter()
        .filter(|o| is_mine(&o.script_pubkey))
        .map(|o| o.value.to_sat())
        .sum();
    let original_outflow = original_in.saturating_sub(original_own_out);

    let mut seen = BTreeSet::new();
    let mut own_in = 0u64;
    let mut receiver_in = 0u64;
    let mut receiver_inputs = 0usize;
    for (i, (txin, input)) in proposal
        .unsigned_tx
        .input
        .iter()
        .zip(&proposal.inputs)
        .enumerate()
    {
        let op = txin.previous_output;
        if !seen.insert(op) {
            return reject(format!("spends {op} twice"));
        }
        if let Some(value) = ours.get(&op) {
            own_in += value;
            continue;
        }
        let Some(prev) = resolve_prevout(txin, input).0 else {
            return reject(format!("does not say what its input {i} spends"));
        };
        if is_own_coin(&op) || is_mine(&prev.script_pubkey) {
            return reject(format!(
                "adds {op}, a coin of this wallet: only the Original's coins may be spent"
            ));
        }
        receiver_in = receiver_in
            .checked_add(prev.value.to_sat())
            .ok_or_else(|| "the proposal's inputs overflow".to_string())?;
        receiver_inputs += 1;
    }
    if let Some(missing) = ours.keys().find(|op| !seen.contains(*op)) {
        return reject(format!("drops {missing}, an input of the Original"));
    }

    let out_total: u64 = proposal
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum();
    let fee = (own_in + receiver_in)
        .checked_sub(out_total)
        .ok_or_else(|| "the proposal pays out more than it spends".to_string())?;
    let own_out: u64 = proposal
        .unsigned_tx
        .output
        .iter()
        .filter(|o| is_mine(&o.script_pubkey))
        .map(|o| o.value.to_sat())
        .sum();
    let outflow = own_in.saturating_sub(own_out);
    let allowed = original_outflow.saturating_add(terms.offered_contribution_sats);
    if outflow > allowed {
        return reject(format!(
            "takes {outflow} sats from this wallet; the Original took {original_outflow} and \
             the offered fee contribution is {} sats",
            terms.offered_contribution_sats
        ));
    }
    if !terms.output_substitution
        && !proposal.unsigned_tx.output.iter().any(|o| {
            o.script_pubkey.as_script() == terms.payee && o.value.to_sat() >= terms.amount_sats
        })
    {
        return reject(format!(
            "no longer pays the payee {} sats, and the payee did not allow it to change its \
             output",
            terms.amount_sats
        ));
    }
    reject_absurd_fee(proposal, Some(fee)).map_err(|e| format!("the proposal: {e}"))?;
    Ok(ProposalFacts {
        fee_sats: fee,
        original_fee_sats: original_fee,
        receiver_inputs,
        net_outflow_sats: outflow,
    })
}

/// The payee's script for `address` on `network`.
pub fn payee_script(
    address: &str,
    network: Network,
) -> Result<bdk_wallet::bitcoin::ScriptBuf, String> {
    Address::from_str(address)
        .map_err(|e| tagged(ERR_PAYJOIN_INVALID_URI, bounded(e)))?
        .require_network(network)
        .map(|a| a.script_pubkey())
        .map_err(|_| wrong_network())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::{
        Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };

    /// Expired BIP 77 URI from the crate's own test vectors (BIP 77).
    const V2_URI: &str = "bitcoin:2N47mmrWXsNBvQR6k78hWJoTji57zXwNcU7?pjos=0&pj=HTTPS://PAYJO.IN/TXJCGKTKXLUUZ%23EX1WKV8CEC-OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
    const PAYEE: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

    #[test]
    fn plain_addresses_and_uris_without_pj_are_plain_payments() {
        let p = parse_payment_uri(PAYEE, Network::Testnet).unwrap();
        assert_eq!(p.address, PAYEE);
        assert_eq!(p.payjoin, None);
        assert_eq!(p.amount_sats, None);
        let p = parse_payment_uri(
            &format!("bitcoin:{PAYEE}?amount=0.0001&label=Shop&message=Order%2042"),
            Network::Testnet,
        )
        .unwrap();
        assert_eq!(p.amount_sats, Some(10_000));
        assert_eq!(p.label.as_deref(), Some("Shop"));
        assert_eq!(p.message.as_deref(), Some("Order 42"));
        assert_eq!(p.payjoin, None);
    }

    #[test]
    fn a_v1_uri_gives_its_origin_and_pjos() {
        let p = parse_payment_uri(
            &format!(
                "bitcoin:{PAYEE}?amount=0.001&pj=https://pay.example.org:8443/pj/abc%3Fx%3D1&pjos=0"
            ),
            Network::Testnet,
        )
        .unwrap();
        let pj = p.payjoin.unwrap();
        assert_eq!(pj.version, 1);
        assert_eq!(pj.endpoint, "https://pay.example.org:8443");
        assert_eq!(pj.expires_at, None);
        assert!(!pj.output_substitution);
        // pjos defaults to on.
        let p = parse_payment_uri(
            &format!("bitcoin:{PAYEE}?pj=https://pay.example.org/pj"),
            Network::Testnet,
        )
        .unwrap();
        assert!(p.payjoin.unwrap().output_substitution);
    }

    #[test]
    fn a_v1_endpoint_must_be_https() {
        let err = parse_payment_uri(
            &format!("bitcoin:{PAYEE}?pj=http://pay.example.org/pj"),
            Network::Testnet,
        )
        .unwrap_err();
        assert!(err.starts_with("PAYJOIN_INVALID_URI:"), "{err}");
    }

    #[test]
    fn a_v2_uri_gives_its_directory_and_expiry() {
        let p = parse_payment_uri(V2_URI, Network::Testnet).unwrap();
        let pj = p.payjoin.unwrap();
        assert_eq!(pj.version, 2);
        assert_eq!(pj.endpoint, "https://payjo.in");
        assert!(!pj.output_substitution);
        // EX1WKV8CEC: the bech32 bytes of 1736218741 (2025-01-07), little-endian.
        assert_eq!(pj.expires_at, Some(1_736_218_741));
    }

    #[test]
    fn another_networks_address_is_refused() {
        let mainnet = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
        for input in [mainnet.to_string(), format!("bitcoin:{mainnet}?amount=1")] {
            let err = parse_payment_uri(&input, Network::Testnet).unwrap_err();
            assert!(err.starts_with("PAYJOIN_WRONG_NETWORK:"), "{err}");
        }
        // A testnet address is not a regtest one.
        let err = parse_payment_uri(PAYEE, Network::Regtest).unwrap_err();
        assert!(err.starts_with("PAYJOIN_WRONG_NETWORK:"), "{err}");
        // And mainnet itself is never a wallet network.
        let err = parse_payment_uri(mainnet, Network::Bitcoin).unwrap_err();
        assert!(err.starts_with("PAYJOIN_WRONG_NETWORK:"), "{err}");
    }

    #[test]
    fn bad_amounts_and_garbage_are_refused() {
        for bad in [
            format!("bitcoin:{PAYEE}?amount=abc"),
            format!("bitcoin:{PAYEE}?amount=-1"),
            format!("bitcoin:{PAYEE}?amount=0.000000001"),
            "bitcoin:".to_string(),
            "not an address".to_string(),
        ] {
            let err = parse_payment_uri(&bad, Network::Testnet).unwrap_err();
            assert!(err.starts_with("PAYJOIN_INVALID_URI:"), "{bad}: {err}");
        }
        let err =
            parse_payment_uri(&format!("bitcoin:{PAYEE}?amount=0"), Network::Testnet).unwrap_err();
        assert!(err.starts_with("PAYJOIN_AMOUNT:"), "{err}");
    }

    #[test]
    fn relays_skip_the_directorys_own_operator_and_rotate() {
        let relays: Vec<String> = [
            "https://pj.bobspacebkk.com",
            "https://pj.pow.plan-b.foundation",
            "https://payjoin.lab.vinteum.org",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let dir = "https://other.bobspacebkk.com/ABCD#EX1";
        let picked: Vec<String> = (0..4)
            .map(|c| pick_relay(&relays, dir, c).unwrap())
            .collect();
        assert!(picked.iter().all(|r| !r.contains("bobspacebkk")));
        assert_ne!(picked[0], picked[1], "the cursor moves to the next relay");
        assert_eq!(picked[0], picked[2]);
        // Only the directory's operator: no relay.
        assert_eq!(pick_relay(&relays[..1], dir, 0), None);
        // IP literals (a local mailroom) are not compared.
        let local = vec!["http://127.0.0.1:3000".to_string()];
        assert_eq!(
            pick_relay(&local, "http://127.0.0.1:3000/ABCD", 7).as_deref(),
            Some("http://127.0.0.1:3000")
        );
        assert_eq!(registrable("PJ.Example.COM."), "example.com");
        assert_eq!(registrable("payjo.in"), "payjo.in");
    }

    #[test]
    fn session_ids_are_hex_and_checked() {
        let id = new_session_id();
        assert!(is_session_id(&id), "{id}");
        for bad in [
            "../../etc/pass",
            "ABCDEFABCDEFABCD",
            "abc",
            "0123456789abcdeg",
        ] {
            assert!(!is_session_id(bad), "{bad}");
        }
    }

    // ── check_proposal, on hand-built PSBTs ──────────────────────────────────

    fn script(byte: u8) -> ScriptBuf {
        // A P2WPKH script with a recognisable hash.
        let mut s = vec![0x00, 0x14];
        s.extend([byte; 20]);
        ScriptBuf::from(s)
    }

    fn outpoint(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_str(&format!("{byte:02x}").repeat(32)).unwrap(),
            vout: 0,
        }
    }

    const OURS_A: u8 = 0xa1;
    const OURS_B: u8 = 0xa2;
    const THEIRS: u8 = 0xb1;
    const CHANGE: u8 = 0xc1;
    const PAYEE_B: u8 = 0xd1;

    fn is_mine(s: &Script) -> bool {
        s == script(OURS_A).as_script()
            || s == script(OURS_B).as_script()
            || s == script(CHANGE).as_script()
    }

    fn is_own_coin(op: &OutPoint) -> bool {
        *op == outpoint(OURS_A) || *op == outpoint(OURS_B)
    }

    /// A PSBT spending `inputs` (outpoint byte, script byte, value) into
    /// `outputs` (script byte, value), each input with its witness UTXO.
    fn psbt(inputs: &[(u8, u8, u64)], outputs: &[(u8, u64)]) -> BdkPsbt {
        let tx = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|(op, _, _)| TxIn {
                    previous_output: outpoint(*op),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs
                .iter()
                .map(|(s, v)| TxOut {
                    value: Amount::from_sat(*v),
                    script_pubkey: script(*s),
                })
                .collect(),
        };
        let mut p = BdkPsbt::from_unsigned_tx(tx).unwrap();
        for (input, (_, s, v)) in p.inputs.iter_mut().zip(inputs) {
            input.witness_utxo = Some(TxOut {
                value: Amount::from_sat(*v),
                script_pubkey: script(*s),
            });
        }
        p
    }

    /// Original: 100_000 from OURS_A → payee 60_000, change 39_000, fee 1_000.
    fn original() -> BdkPsbt {
        psbt(
            &[(OURS_A, OURS_A, 100_000)],
            &[(PAYEE_B, 60_000), (CHANGE, 39_000)],
        )
    }

    fn judge(proposal: &BdkPsbt, substitution: bool) -> Result<ProposalFacts, String> {
        let original = original();
        let payee = script(PAYEE_B);
        let terms = OriginalTerms {
            original: &original,
            payee: payee.as_script(),
            amount_sats: 60_000,
            output_substitution: substitution,
            offered_contribution_sats: 300,
        };
        check_proposal(&terms, proposal, &BTreeSet::new(), is_own_coin, is_mine)
    }

    #[test]
    fn an_honest_payjoin_passes() {
        // The receiver adds 50_000 and folds it into its own output; it
        // takes 250 of the offered 300 from our change for its input's fee.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 50_000)],
            &[(PAYEE_B, 110_000), (CHANGE, 38_750)],
        );
        let facts = judge(&p, false).unwrap();
        assert_eq!(facts.receiver_inputs, 1);
        assert_eq!(facts.fee_sats, 1_250);
        assert_eq!(facts.original_fee_sats, 1_000);
        assert_eq!(facts.net_outflow_sats, 61_250);
    }

    #[test]
    fn a_receiver_adding_our_own_coin_is_refused() {
        // By outpoint: a coin of this wallet the Original did not spend.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (OURS_B, THEIRS, 50_000)],
            &[(PAYEE_B, 110_000), (CHANGE, 39_000)],
        );
        let err = judge(&p, true).unwrap_err();
        assert!(err.contains("a coin of this wallet"), "{err}");
        // By script: an outpoint the database does not know, on our address.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, OURS_B, 50_000)],
            &[(PAYEE_B, 110_000), (CHANGE, 39_000)],
        );
        let err = judge(&p, true).unwrap_err();
        assert!(err.contains("a coin of this wallet"), "{err}");
    }

    #[test]
    fn dropping_or_changing_our_input_is_refused() {
        let p = psbt(&[(THEIRS, THEIRS, 100_000)], &[(PAYEE_B, 99_000)]);
        let err = judge(&p, true).unwrap_err();
        assert!(err.contains("drops"), "{err}");
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (OURS_A, OURS_A, 100_000)],
            &[(PAYEE_B, 160_000), (CHANGE, 39_000)],
        );
        let err = judge(&p, true).unwrap_err();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn taking_more_fee_than_offered_is_refused() {
        // 301 sats from our change: one more than offered.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 50_000)],
            &[(PAYEE_B, 110_000), (CHANGE, 38_699)],
        );
        let err = judge(&p, true).unwrap_err();
        assert!(err.contains("offered fee contribution is 300"), "{err}");
        // Moving our change to the payee is the same thing.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 50_000)],
            &[(PAYEE_B, 149_000)],
        );
        assert!(judge(&p, true).is_err());
    }

    #[test]
    fn the_payee_output_may_shrink_only_with_substitution() {
        // The payee keeps 59_000 and adds nothing: cheaper for us, but the
        // payee did not allow its output to change.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 50_000)],
            &[(PAYEE_B, 59_000), (THEIRS, 50_000), (CHANGE, 39_000)],
        );
        let err = judge(&p, false).unwrap_err();
        assert!(err.contains("no longer pays the payee"), "{err}");
        assert!(judge(&p, true).is_ok());
        // Dropped entirely.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 50_000)],
            &[(THEIRS, 110_000), (CHANGE, 39_000)],
        );
        assert!(judge(&p, false).is_err());
    }

    #[test]
    fn frozen_coins_and_absurd_fees_are_refused() {
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 50_000)],
            &[(PAYEE_B, 110_000), (CHANGE, 38_750)],
        );
        let original = original();
        let payee = script(PAYEE_B);
        let terms = OriginalTerms {
            original: &original,
            payee: payee.as_script(),
            amount_sats: 60_000,
            output_substitution: true,
            offered_contribution_sats: 300,
        };
        let frozen: BTreeSet<String> = [outpoint(OURS_A).to_string()].into();
        let err = check_proposal(&terms, &p, &frozen, is_own_coin, is_mine).unwrap_err();
        assert!(err.to_lowercase().contains("frozen"), "{err}");

        // The receiver burns 2 BTC of its own as fee: not our money, still
        // absurd, and a signature would put our coin in that transaction.
        let p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 200_000_000)],
            &[(PAYEE_B, 60_000), (CHANGE, 39_000)],
        );
        let err = judge(&p, true).unwrap_err();
        assert!(err.contains("absurdly high"), "{err}");
    }

    #[test]
    fn a_receiver_input_must_say_what_it_spends() {
        let mut p = psbt(
            &[(OURS_A, OURS_A, 100_000), (THEIRS, THEIRS, 50_000)],
            &[(PAYEE_B, 110_000), (CHANGE, 38_750)],
        );
        p.inputs[1].witness_utxo = None;
        let err = judge(&p, true).unwrap_err();
        assert!(err.contains("does not say what"), "{err}");
    }

    /// A finalized Original: 100_000 from OURS_A → PAYEE 60_000, change
    /// 39_000, fee 1_000, with a P2WPKH-shaped witness.
    fn finalized_original() -> BdkPsbt {
        let mut p = original();
        p.unsigned_tx.output[0].script_pubkey = payee_script(PAYEE, Network::Testnet).unwrap();
        p.inputs[0].final_script_witness =
            Some(Witness::from_slice(&[vec![0x30; 72], vec![2; 33]]));
        p
    }

    #[test]
    fn the_fee_allowance_is_one_input_at_the_originals_rate() {
        // 1_000 sats over 562 wu: 1779 sat/kwu (floored); one P2WPKH input
        // of 272 wu at that rate is 483.9, rounded up.
        assert_eq!(fee_allowance(1_000, 562, 272, Some(39_000)), 484);
        // Never more than the change holds; nothing without change.
        assert_eq!(fee_allowance(1_000, 562, 272, Some(300)), 300);
        assert_eq!(fee_allowance(1_000, 562, 272, None), 0);
        assert_eq!(fee_allowance(1_000, 0, 272, Some(39_000)), 0);
        assert_eq!(fee_allowance(0, 562, 272, Some(39_000)), 0);
    }

    #[test]
    fn a_v1_sender_offers_the_given_contribution() {
        let uri = format!("bitcoin:{PAYEE}?amount=0.0006&pj=https://pay.example.org/pj");
        let original = finalized_original();
        let started = start_sender(
            &uri,
            Network::Testnet,
            &original,
            60_000,
            Some((484, 1)),
            2.0,
        )
        .unwrap();
        assert_eq!(started.protocol.version(), 1);
        assert!(started.output_substitution);
        assert_eq!(started.offered_contribution_sats, 484);

        // The session survives a round trip through its file format.
        let json = serde_json::to_string(&started.protocol).unwrap();
        let protocol: Protocol = serde_json::from_str(&json).unwrap();
        let prepared = prepare(&protocol, None, 0, None).unwrap();
        let url = &prepared.request.url;
        assert!(url.starts_with("https://pay.example.org/pj?"), "{url}");
        assert!(url.contains("additionalfeeoutputindex=1"), "{url}");
        assert!(
            url.contains(&format!(
                "maxadditionalfeecontribution={}",
                started.offered_contribution_sats
            )),
            "{url}"
        );
        assert_eq!(prepared.request.content_type, "text/plain");
        assert_eq!(prepared.request.timeout, V1_TIMEOUT);

        // The amount must be the one paid.
        let err = start_sender(
            &uri,
            Network::Testnet,
            &original,
            61_000,
            Some((484, 1)),
            2.0,
        )
        .unwrap_err();
        assert!(err.starts_with("PAYJOIN_INVALID_PSBT:"), "{err}");
        // Capped by the output it comes from; none or zero offers nothing.
        let started = start_sender(
            &uri,
            Network::Testnet,
            &original,
            60_000,
            Some((90_000, 1)),
            2.0,
        )
        .unwrap();
        assert_eq!(started.offered_contribution_sats, 39_000);
        let started = start_sender(&uri, Network::Testnet, &original, 60_000, None, 2.0).unwrap();
        assert_eq!(started.offered_contribution_sats, 0);
        let started =
            start_sender(&uri, Network::Testnet, &original, 60_000, Some((0, 1)), 2.0).unwrap();
        assert_eq!(started.offered_contribution_sats, 0);
        let err = start_sender(
            &uri,
            Network::Testnet,
            &original,
            60_000,
            Some((484, 7)),
            2.0,
        )
        .unwrap_err();
        assert!(err.starts_with("PAYJOIN_INVALID_PSBT:"), "{err}");
    }

    #[test]
    fn a_v2_sender_past_its_expiry_sends_nothing() {
        let mut original = finalized_original();
        let payee = parse_payment_uri(V2_URI, Network::Testnet).unwrap();
        original.unsigned_tx.output[0].script_pubkey =
            payee_script(&payee.address, Network::Testnet).unwrap();
        let started = start_sender(
            V2_URI,
            Network::Testnet,
            &original,
            60_000,
            Some((484, 1)),
            2.0,
        )
        .unwrap();
        assert_eq!(started.protocol.version(), 2);
        assert!(!started.output_substitution, "pjos=0 is honoured in v2");
        let Protocol::V2(events) = &started.protocol else {
            panic!("v2 expected")
        };
        assert_eq!(events.len(), 1, "the Created event");
        let expiry = payee.payjoin.unwrap().expires_at;
        let relay = "https://relay.example.net";
        assert_eq!(
            prepare(&started.protocol, Some(relay), expiry.unwrap(), expiry).err(),
            Some(PrepareError::Expired)
        );
        // Before the expiry by our clock, the crate's own clock still says
        // expired: the vector is in the past.
        assert_eq!(
            prepare(&started.protocol, Some(relay), 0, expiry).err(),
            Some(PrepareError::Expired)
        );
    }

    #[test]
    fn psbts_cross_the_bitcoin_versions_unchanged() {
        let p = original();
        let there = to_payjoin_psbt(&p).unwrap();
        let back = from_payjoin_psbt(&there).unwrap();
        assert_eq!(back, p);
    }
}
