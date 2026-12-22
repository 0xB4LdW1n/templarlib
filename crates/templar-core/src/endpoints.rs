//! The one place that decides which servers the wallet talks to: the order
//! book, the Liquid chain backend, the Bitcoin network and its Electrum
//! server, the parameters of a Liquid regtest, and the OHTTP relays and the
//! directory of a BIP 77 payjoin.
//!
//! Every value is resolved with the same precedence:
//!
//! 1. **env** — an environment variable (kept for developers and old setups);
//! 2. **profile** — a Templar test server's `/api/config`
//!    ([`crate::test_server`]), which only ever applies to the regtest side
//!    and to the order book;
//! 3. **setting** — the Liquid regtest policy asset the user set by hand
//!    (only for [`Endpoints::regtest_network`]);
//! 4. **default** — the built-in value (the public testnet servers, the
//!    local order book on `127.0.0.1:3210`, a local `elementsd`).
//!
//! Each answer carries its [`Source`], so a host can show where a value came
//! from. Nothing here contacts the network.

use serde::Serialize;

use crate::bitcoin::wallet::{electrum_env_override, BitcoinBackend};
use crate::error::{PegError, TemplarError};
use crate::liquid::chain::LiquidBackend;
use crate::liquid::network::{env_non_empty, LiquidNetwork, ENV_REGTEST_POLICY_ASSET};

use crate::test_server::TestServerProfile;

/// Origin of the local order book (`templar-orderbook` on its default port).
pub const LOCAL_ORDERBOOK_URL: &str = "http://127.0.0.1:3210";
/// Overrides the book feed URL (`GET …/api/book`).
pub const ENV_SWAP_BOOK_URL: &str = "TEMPLAR_SWAP_BOOK_URL";
/// Overrides the unified markets feed URL (`GET …/api/markets`).
pub const ENV_SWAP_MARKETS_URL: &str = "TEMPLAR_SWAP_MARKETS_URL";
/// Overrides the publish URL. Kept for old setups that publish through the
/// order book's admin route (`…/api/admin/offers`).
pub const ENV_SWAP_ADMIN_URL: &str = "TEMPLAR_SWAP_ADMIN_URL";

/// Overrides the OHTTP relays a BIP 77 payjoin is sent through: one URL or
/// several, separated by commas (for instance a local mailroom beside a
/// Bitcoin regtest).
#[cfg(feature = "payjoin")]
pub const ENV_PAYJOIN_OHTTP_RELAYS: &str = "TEMPLAR_PAYJOIN_OHTTP_RELAYS";

/// Overrides the BIP 77 directory a payjoin receive session's mailbox
/// lives at (`payjoin_receive_start`).
#[cfg(feature = "payjoin")]
pub const ENV_PAYJOIN_DIRECTORY: &str = "TEMPLAR_PAYJOIN_DIRECTORY";

/// The directory payjoin.org runs: where this wallet's receive mailboxes
/// live unless `TEMPLAR_PAYJOIN_DIRECTORY` says otherwise. Its keys are
/// fetched through one of the relays, never directly.
#[cfg(feature = "payjoin")]
pub const DEFAULT_PAYJOIN_DIRECTORY: &str = "https://payjo.in";

/// The Payjoin Mailroom operators payjoin.org lists
/// (<https://payjoin.org/mailroom>, "Payjoin Mailroom Operators", checked
/// 2026-12-10). Each serves an OHTTP relay and a BIP 77 directory from one
/// URL. A relay forwards encrypted requests and is network-agnostic: it
/// sees the wallet's IP address and the directory's origin, never a
/// payment. payjoin.org asks wallets to use every listed operator and pick
/// one at random per session, so the session starts at a random one.
#[cfg(feature = "payjoin")]
pub const DEFAULT_PAYJOIN_OHTTP_RELAYS: &[&str] = &[
    "https://pj.bobspacebkk.com",
    "https://pj.pow.plan-b.foundation",
    "https://payjoin.lab.vinteum.org",
];

/// Where a resolved value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Env,
    Profile,
    Setting,
    Default,
}

impl Source {
    /// Wire name: `env` | `profile` | `setting` | `default`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Source::Env => "env",
            Source::Profile => "profile",
            Source::Setting => "setting",
            Source::Default => "default",
        }
    }
}

/// A value and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved<T> {
    pub value: T,
    pub source: Source,
}

impl<T> Resolved<T> {
    fn new(value: T, source: Source) -> Self {
        Self { value, source }
    }
}

/// Optional overrides for the public test networks. Never replace a
/// regtest chain or an environment-pinned endpoint with a testnet node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeveloperNodes {
    bitcoin: Option<String>,
    liquid: Option<String>,
    book: Option<String>,
}
impl DeveloperNodes {
    pub fn parse(btc: &str, liquid: &str, book: &str) -> Result<Self, String> {
        let node = |raw: &str| -> Result<Option<String>, String> {
            if raw.is_empty() {
                return Ok(None);
            }
            let (host, tls) = crate::test_server::split_electrum_url(raw)?;
            if !tls || host.matches(':').count() != 1 || host.contains('_') {
                return Err("Use ssl://hostname:port".into());
            }
            Ok(Some(host))
        };
        let book = if book.is_empty() {
            None
        } else {
            let url = crate::test_server::normalize_base_url(book).map_err(|e| e.to_string())?;
            if !url.starts_with("https://")
                && !matches!(
                    reqwest::Url::parse(&url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .as_deref(),
                    Some("localhost" | "127.0.0.1" | "[::1]")
                )
            {
                return Err("Use HTTPS for remote order books".into());
            }
            Some(url)
        };
        Ok(Self {
            bitcoin: node(btc)?.map(|s| format!("ssl://{s}")),
            liquid: node(liquid)?,
            book,
        })
    }
}

/// The resolver: the environment, plus the stored test-server profile when
/// there is one.
#[derive(Debug, Clone, Copy, Default)]
pub struct Endpoints<'a> {
    profile: Option<&'a TestServerProfile>,
    nodes: Option<&'a DeveloperNodes>,
}

impl<'a> Endpoints<'a> {
    /// The resolver over `profile` (none = environment and defaults only).
    pub fn new(profile: Option<&'a TestServerProfile>) -> Self {
        Self {
            profile,
            nodes: None,
        }
    }
    pub fn with_nodes(mut self, nodes: &'a DeveloperNodes) -> Self {
        self.nodes = Some(nodes);
        self
    }

    /// The test-server profile in use, if any.
    pub fn profile(&self) -> Option<&'a TestServerProfile> {
        self.profile
    }

    /// Origin of the order book (no environment variable names it; the
    /// per-route variables below override single routes).
    pub fn orderbook_url(&self) -> Resolved<String> {
        if let Some(book) = self.nodes.and_then(|n| n.book.as_ref()) {
            return Resolved::new(book.clone(), Source::Setting);
        }
        match self.profile {
            Some(p) => Resolved::new(p.orderbook_url.clone(), Source::Profile),
            None => Resolved::new(LOCAL_ORDERBOOK_URL.to_string(), Source::Default),
        }
    }

    /// A route on the order book's origin, unless `env` overrides it.
    fn route(&self, env: Option<&str>, path: &str) -> Resolved<String> {
        if let Some(url) = env.and_then(env_non_empty) {
            return Resolved::new(url, Source::Env);
        }
        let origin = self.orderbook_url();
        Resolved::new(format!("{}{path}", origin.value), origin.source)
    }

    /// The wallet-compatible book feed, `GET …/api/book`.
    pub fn book_url(&self) -> Resolved<String> {
        self.route(Some(ENV_SWAP_BOOK_URL), "/api/book")
    }

    /// The unified markets feed, `GET …/api/markets`.
    pub fn markets_url(&self) -> Resolved<String> {
        self.route(Some(ENV_SWAP_MARKETS_URL), "/api/markets")
    }

    /// Where a signed proposal is published: the public
    /// `POST …/api/offers`, or the admin route `TEMPLAR_SWAP_ADMIN_URL`
    /// names.
    pub fn publish_url(&self) -> Resolved<String> {
        self.route(Some(ENV_SWAP_ADMIN_URL), "/api/offers")
    }

    /// The HTLC v1 coordinator, `…/api/atomic-swaps`.
    pub fn atomic_swaps_url(&self) -> Resolved<String> {
        self.route(None, "/api/atomic-swaps")
    }

    /// The order book's public asset registry, `…/api/assets` (same origin
    /// as the book, the markets and publish; no variable overrides it).
    pub fn assets_url(&self) -> Resolved<String> {
        self.route(None, "/api/assets")
    }

    /// Whether `liquid` is the joined test server's own regtest (an
    /// environment policy asset pointing elsewhere is not).
    pub fn is_lab_regtest(&self, liquid: &LiquidNetwork) -> bool {
        self.profile.is_some_and(|p| {
            liquid.is_regtest() && p.regtest.liquid_network().ok().as_ref() == Some(liquid)
        })
    }

    /// The Templar Protocol (lending) site of the network `liquid`: the
    /// joined lab's `protocol_url` on its own regtest; none otherwise.
    /// Today the protocol runs on a test regtest; in beta it will run on a
    /// server of ours; then Liquid mainnet.
    pub fn protocol_url(&self, liquid: &LiquidNetwork) -> Option<Resolved<String>> {
        let p = self.profile?;
        let url = p.protocol_url.clone()?;
        self.is_lab_regtest(liquid)
            .then(|| Resolved::new(url, Source::Profile))
    }

    /// The joined lab's faucet when `liquid` is the lab's own regtest: its
    /// URL and the assets it pays. Never on testnet.
    pub fn faucet(
        &self,
        liquid: &LiquidNetwork,
    ) -> Option<(String, Vec<crate::test_server::FaucetAsset>)> {
        let p = self.profile?;
        self.is_lab_regtest(liquid)
            .then(|| (p.regtest.faucet_url.clone(), p.regtest.faucet_assets()))
    }

    /// The Liquid regtest to run on: the environment's policy asset
    /// (`TEMPLAR_LIQUID_REGTEST_POLICY_ASSET`), else the test server's
    /// policy asset and genesis, else `setting` (a regtest the user chose by
    /// hand), else the stock `liquidregtest`. An unparsable environment value
    /// is logged and skipped, as [`LiquidNetwork::from_env`] does.
    pub fn regtest_network(&self, setting: Option<&LiquidNetwork>) -> Resolved<LiquidNetwork> {
        if let Some(asset) = env_non_empty(ENV_REGTEST_POLICY_ASSET) {
            match LiquidNetwork::regtest(&asset) {
                Ok(n) => return Resolved::new(n, Source::Env),
                Err(e) => eprintln!("[liquid] {ENV_REGTEST_POLICY_ASSET}: {e}; ignored"),
            }
        }
        if let Some(p) = self.profile {
            match p.regtest.liquid_network() {
                Ok(n) => return Resolved::new(n, Source::Profile),
                Err(e) => eprintln!("[liquid] the test server's regtest: {e}; ignored"),
            }
        }
        match setting {
            Some(n) if n.is_regtest() => Resolved::new(n.clone(), Source::Setting),
            _ => Resolved::new(LiquidNetwork::regtest_default(), Source::Default),
        }
    }

    /// The chain backend of `network` (see [`LiquidBackend::resolve`]).
    pub fn liquid_backend(
        &self,
        network: &LiquidNetwork,
    ) -> Result<Resolved<LiquidBackend>, TemplarError> {
        let regtest = self.profile.map(|p| &p.regtest);
        let (backend, source) = LiquidBackend::resolve(network, regtest)?;
        if !network.is_regtest() && source == Source::Default {
            if let Some(url) = self.nodes.and_then(|n| n.liquid.as_ref()) {
                return Ok(Resolved::new(
                    LiquidBackend::Electrum {
                        url: url.clone(),
                        tls: true,
                        validate_domain: true,
                    },
                    Source::Setting,
                ));
            }
        }
        Ok(Resolved::new(backend, source))
    }

    /// The Bitcoin side that goes with the Liquid network `liquid`: Bitcoin
    /// regtest through the lab's Electrum when `liquid` is regtest and the
    /// test server's `bitcoin_network` is `regtest`; Bitcoin Testnet4
    /// otherwise. `TEMPLAR_ELECTRUM_URL` overrides the
    /// Electrum server of whichever network that is.
    pub fn bitcoin_backend(&self, liquid: &LiquidNetwork) -> Resolved<BitcoinBackend> {
        let env = electrum_env_override();
        let lab = self
            .profile
            .filter(|p| liquid.is_regtest() && p.regtest.bitcoin_is_regtest());
        match (lab, env) {
            (Some(_), Some(url)) => Resolved::new(BitcoinBackend::regtest(&url), Source::Env),
            (Some(p), None) => Resolved::new(
                BitcoinBackend::regtest(&p.regtest.bitcoin_electrum_url),
                Source::Profile,
            ),
            (None, Some(_)) => Resolved::new(BitcoinBackend::testnet_default(), Source::Env),
            (None, None) => {
                let mut backend = BitcoinBackend::testnet_default();
                if let Some(url) = self.nodes.and_then(|n| n.bitcoin.as_ref()) {
                    backend.electrum_url = url.clone();
                    backend.electrum_fallbacks.clear();
                    return Resolved::new(backend, Source::Setting);
                }
                Resolved::new(backend, Source::Default)
            }
        }
    }
}

#[cfg(feature = "payjoin")]
impl Endpoints<'_> {
    /// The OHTTP relays for a BIP 77 payjoin: `TEMPLAR_PAYJOIN_OHTTP_RELAYS`
    /// (comma-separated; entries that are not `http(s)://host…` are logged
    /// and skipped), else [`DEFAULT_PAYJOIN_OHTTP_RELAYS`]. A test-server
    /// profile names no relay: a relay is a privacy choice, not a property
    /// of a lab, and the profile never names a server outside its regtest.
    pub fn payjoin_ohttp_relays(&self) -> Resolved<Vec<String>> {
        if let Some(raw) = env_non_empty(ENV_PAYJOIN_OHTTP_RELAYS) {
            let relays = parse_relay_list(&raw);
            if !relays.is_empty() {
                return Resolved::new(relays, Source::Env);
            }
            eprintln!("[payjoin] {ENV_PAYJOIN_OHTTP_RELAYS} names no usable URL; ignored");
        }
        Resolved::new(
            DEFAULT_PAYJOIN_OHTTP_RELAYS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            Source::Default,
        )
    }

    /// The BIP 77 directory of a receive session: `TEMPLAR_PAYJOIN_DIRECTORY`
    /// when it is an `http(s)://host…` URL (else logged and ignored), else
    /// [`DEFAULT_PAYJOIN_DIRECTORY`]. Like the relays, never from a
    /// test-server profile.
    pub fn payjoin_directory(&self) -> Resolved<String> {
        if let Some(raw) = env_non_empty(ENV_PAYJOIN_DIRECTORY) {
            match http_url(raw.trim()) {
                Some(url) => return Resolved::new(url, Source::Env),
                None => {
                    eprintln!("[payjoin] {ENV_PAYJOIN_DIRECTORY} is not an http(s) URL; ignored")
                }
            }
        }
        Resolved::new(DEFAULT_PAYJOIN_DIRECTORY.to_string(), Source::Default)
    }
}

/// `s` without a trailing slash when it is an `http(s)://host…` URL with no
/// credentials in it.
#[cfg(feature = "payjoin")]
fn http_url(s: &str) -> Option<String> {
    let ok = s.split_once("://").is_some_and(|(scheme, rest)| {
        matches!(scheme, "http" | "https") && !rest.is_empty() && !rest.contains('@')
    });
    ok.then(|| s.trim_end_matches('/').to_string())
}

/// The `http(s)://host…` entries of a comma-separated list, trimmed and
/// without a trailing slash.
#[cfg(feature = "payjoin")]
fn parse_relay_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            let url = http_url(s);
            if url.is_none() {
                eprintln!("[payjoin] {ENV_PAYJOIN_OHTTP_RELAYS}: skipped an entry that is not an http(s) URL");
            }
            url
        })
        .collect()
}

/// A test server's native Elements peg: its regtest `peg` block, complete,
/// and where the claim evidence comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativePegTerms {
    /// The test server's base URL (orders remember which lab they belong to).
    pub lab_url: String,
    /// The lab's chain instance; a reset changes it.
    pub instance_id: String,
    /// Esplora REST of the lab's Bitcoin regtest (raw transactions and
    /// merkle proofs for claims).
    pub esplora_url: String,
    /// Bitcoin confirmations a peg-in deposit needs before its claim.
    pub pegin_confirmations: u32,
    /// Liquid confirmations after which the lab pays a peg-out.
    pub pegout_confirmations: u32,
    /// Largest peg-out the lab pays on its own.
    pub pegout_max_sat: u64,
    /// Smallest peg-out the lab pays (its config's `pegout_min_sat`, else
    /// [`crate::test_server::DEFAULT_PEGOUT_MIN_SAT`]); smaller ones would
    /// be burned.
    pub pegout_min_sat: u64,
}

/// Who performs peg-ins and peg-outs on the active network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PegProvider {
    /// The Elements peg of a Templar test server's regtest.
    Native(NativePegTerms),
    /// SideSwap's service on Liquid testnet: a custodial swap by a third
    /// party, not a peg (testnet has no parent chain).
    SideSwap {
        /// The WebSocket endpoint (`TEMPLAR_SIDESWAP_URL`, else the
        /// testnet default).
        url: String,
    },
}

impl PegProvider {
    /// Wire name: `native` | `sideswap`.
    pub fn name(&self) -> &'static str {
        match self {
            PegProvider::Native(_) => "native",
            PegProvider::SideSwap { .. } => "sideswap",
        }
    }
}

impl Endpoints<'_> {
    /// The peg provider of the Liquid network `liquid`, or why there is
    /// none (a [`PegError::Unavailable`]):
    ///
    /// - on regtest: the joined test server's native peg, when its config
    ///   names `"native"` with all three terms and the regtest in use is the
    ///   lab's own (an environment policy asset that points elsewhere is
    ///   not);
    /// - on Liquid testnet: no native peg. A SideSwap profile does not
    ///   establish which Bitcoin testnet the service uses.
    pub fn peg_provider(
        &self,
        liquid: &LiquidNetwork,
    ) -> Result<Resolved<PegProvider>, TemplarError> {
        let unavailable = |why: String| -> TemplarError { PegError::Unavailable(why).into() };
        if !liquid.is_regtest() {
            let named = self
                .profile
                .and_then(|p| p.testnet.as_ref())
                .and_then(|t| t.peg.as_ref())
                .map(|peg| peg.provider.as_str());
            return match named {
                Some("sideswap") => Err(unavailable(
                    "SideSwap has no verified Bitcoin Testnet4 peg. Testnet3 and Testnet4 share address formats.".into(),
                )),
                Some(other) => Err(unavailable(format!(
                    "the test server names peg provider {other:?} for Liquid testnet, which \
                     this wallet does not support."
                ))),
                None => Err(unavailable(
                    "Liquid testnet has no parent chain or native peg.".into(),
                )),
            };
        }
        let Some(p) = self.profile else {
            return Err(unavailable(
                "a plain Liquid regtest has no peg. Join a Templar test server (Settings → \
                 Test server) to use its native peg."
                    .into(),
            ));
        };
        let peg = &p.regtest.peg;
        if peg.provider != "native" {
            return Err(unavailable(format!(
                "the test server names peg provider {:?} for its regtest, which this wallet \
                 does not support there.",
                peg.provider
            )));
        }
        if p.regtest.liquid_network().ok().as_ref() != Some(liquid)
            || !p.regtest.bitcoin_is_regtest()
        {
            return Err(unavailable(format!(
                "the Liquid regtest in use is not the test server's own chain (check \
                 {ENV_REGTEST_POLICY_ASSET})."
            )));
        }
        let (Some(pegin), Some(pegout), Some(max)) = (
            peg.pegin_confirmations,
            peg.pegout_confirmations,
            peg.pegout_max_sat,
        ) else {
            return Err(unavailable(
                "the test server's peg terms are incomplete (pegin_confirmations, \
                 pegout_confirmations and pegout_max_sat are all needed)."
                    .into(),
            ));
        };
        if pegin == 0 || pegout == 0 {
            return Err(unavailable(
                "the test server's peg asks for zero confirmations.".into(),
            ));
        }
        Ok(Resolved::new(
            PegProvider::Native(NativePegTerms {
                lab_url: p.base_url.clone(),
                instance_id: p.regtest.instance_id.clone(),
                esplora_url: p.regtest.bitcoin_esplora_url.clone(),
                pegin_confirmations: pegin,
                pegout_confirmations: pegout,
                pegout_max_sat: max,
                pegout_min_sat: peg
                    .pegout_min_sat
                    .unwrap_or(crate::test_server::DEFAULT_PEGOUT_MIN_SAT),
            }),
            Source::Profile,
        ))
    }
}

/// `scheme://user:pass@host…` → `scheme://***@host…`: for describing a URL
/// that may carry credentials (an RPC URL from the environment).
pub fn redact_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}://***@{}", &rest[at + 1..]),
        None => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_server::{parse_config, tests_example};
    use bdk_wallet::bitcoin::Network;

    fn profile() -> TestServerProfile {
        parse_config("http://127.0.0.1:8096", tests_example(), 0).unwrap()
    }

    // The gate runs without the TEMPLAR_* variables; setting them here would
    // race the parallel test runner, so only the levels below env are tested.

    #[test]
    fn the_order_book_follows_the_profile() {
        let none = Endpoints::default();
        assert_eq!(
            none.book_url(),
            Resolved::new(
                "http://127.0.0.1:3210/api/book".to_string(),
                Source::Default
            )
        );
        assert_eq!(none.publish_url().value, "http://127.0.0.1:3210/api/offers");
        let mut p = profile();
        p.orderbook_url = "https://book.lab.example.org".into();
        let e = Endpoints::new(Some(&p));
        for (r, path) in [
            (e.book_url(), "/api/book"),
            (e.markets_url(), "/api/markets"),
            (e.publish_url(), "/api/offers"),
            (e.atomic_swaps_url(), "/api/atomic-swaps"),
        ] {
            assert_eq!(r.source, Source::Profile);
            assert_eq!(r.value, format!("https://book.lab.example.org{path}"));
        }
    }

    #[test]
    fn regtest_parameters_come_from_the_profile_before_the_setting() {
        let p = profile();
        let custom = LiquidNetwork::regtest(&"cc".repeat(32)).unwrap();
        let with = Endpoints::new(Some(&p)).regtest_network(Some(&custom));
        assert_eq!(with.source, Source::Profile);
        assert_eq!(with.value, p.regtest.liquid_network().unwrap());
        let without = Endpoints::default().regtest_network(Some(&custom));
        assert_eq!(without, Resolved::new(custom, Source::Setting));
        let none = Endpoints::default().regtest_network(Some(&LiquidNetwork::testnet()));
        assert_eq!(
            none,
            Resolved::new(LiquidNetwork::regtest_default(), Source::Default)
        );
    }

    #[test]
    fn bitcoin_runs_on_regtest_only_beside_the_labs_liquid_regtest() {
        let p = profile();
        let e = Endpoints::new(Some(&p));
        let lab = e.bitcoin_backend(&p.regtest.liquid_network().unwrap());
        assert_eq!(lab.source, Source::Profile);
        assert_eq!(lab.value.network, Network::Regtest);
        assert_eq!(lab.value.electrum_url, "ssl://lab.example.org:50012");
        // Liquid testnet keeps Bitcoin testnet, profile or not.
        let t = e.bitcoin_backend(&LiquidNetwork::testnet());
        assert_eq!(
            t,
            Resolved::new(BitcoinBackend::testnet_default(), Source::Default)
        );
        // A plain regtest without a lab: Bitcoin stays testnet, as before.
        let r = Endpoints::default().bitcoin_backend(&LiquidNetwork::regtest_default());
        assert_eq!(r.value.network, Network::Testnet4);
    }

    #[test]
    fn regtest_data_lives_apart_from_testnet_data() {
        let dir = std::path::Path::new("/data");
        assert_eq!(
            BitcoinBackend::testnet_default().data_root(dir),
            dir.join("bitcoin-testnet4")
        );
        assert_eq!(
            BitcoinBackend::regtest("tcp://h:1").data_root(dir),
            dir.join("bitcoin-regtest")
        );
    }

    #[test]
    fn the_native_peg_is_the_labs_and_only_on_its_regtest() {
        let p = profile();
        let lab = p.regtest.liquid_network().unwrap();
        let r = Endpoints::new(Some(&p)).peg_provider(&lab).unwrap();
        assert_eq!(r.source, Source::Profile);
        assert_eq!(r.value.name(), "native");
        let PegProvider::Native(t) = r.value else {
            panic!("native expected");
        };
        assert_eq!(t.pegin_confirmations, 2);
        assert_eq!(t.pegout_confirmations, 2);
        assert_eq!(t.pegout_max_sat, 100_000_000);
        assert_eq!(t.pegout_min_sat, 100_000, "the documented default");
        let mut q = p.clone();
        q.regtest.peg.pegout_min_sat = Some(30_000);
        let PegProvider::Native(t) = Endpoints::new(Some(&q)).peg_provider(&lab).unwrap().value
        else {
            panic!("native expected");
        };
        assert_eq!(t.pegout_min_sat, 30_000);
        assert_eq!(t.esplora_url, "https://lab.example.org/bitcoin-esplora");
        assert_eq!(t.instance_id, p.regtest.instance_id);

        let why = |e: &Endpoints<'_>, n: &LiquidNetwork| e.peg_provider(n).unwrap_err().to_string();
        let err = why(&Endpoints::default(), &LiquidNetwork::testnet());
        assert!(err.starts_with("PEG_UNAVAILABLE: Liquid testnet"), "{err}");
        let err = why(&Endpoints::new(Some(&p)), &LiquidNetwork::testnet());
        assert!(
            err.starts_with("PEG_UNAVAILABLE: SideSwap") && err.contains("Testnet4"),
            "{err}"
        );
        let mut q = p.clone();
        q.testnet = None;
        let err = why(&Endpoints::new(Some(&q)), &LiquidNetwork::testnet());
        assert!(err.starts_with("PEG_UNAVAILABLE: Liquid testnet"), "{err}");
        // A regtest without a lab.
        let err = why(&Endpoints::default(), &LiquidNetwork::regtest_default());
        assert!(err.contains("Join a Templar test server"), "{err}");
        // Another regtest than the lab's.
        let err = why(&Endpoints::new(Some(&p)), &LiquidNetwork::regtest_default());
        assert!(err.contains("not the test server's own chain"), "{err}");
        // Incomplete or foreign terms.
        let mut q = p.clone();
        q.regtest.peg.pegout_max_sat = None;
        let err = why(&Endpoints::new(Some(&q)), &lab);
        assert!(err.contains("incomplete"), "{err}");
        let mut q = p.clone();
        q.regtest.peg.provider = "sideswap".into();
        let err = why(&Endpoints::new(Some(&q)), &lab);
        assert!(err.contains("does not support"), "{err}");
        let mut q = p.clone();
        q.regtest.peg.pegin_confirmations = Some(0);
        let err = why(&Endpoints::new(Some(&q)), &lab);
        assert!(err.contains("zero confirmations"), "{err}");
    }

    #[cfg(feature = "payjoin")]
    #[test]
    fn payjoin_relays_default_to_the_listed_operators() {
        let r = Endpoints::default().payjoin_ohttp_relays();
        assert_eq!(r.source, Source::Default);
        assert_eq!(r.value.len(), DEFAULT_PAYJOIN_OHTTP_RELAYS.len());
        assert!(r.value.iter().all(|u| u.starts_with("https://")));
        // A lab profile does not change them.
        let p = profile();
        assert_eq!(Endpoints::new(Some(&p)).payjoin_ohttp_relays(), r);
    }

    #[cfg(feature = "payjoin")]
    #[test]
    fn the_payjoin_directory_defaults_to_payjo_in() {
        let d = Endpoints::default().payjoin_directory();
        assert_eq!(d.source, Source::Default);
        assert_eq!(d.value, DEFAULT_PAYJOIN_DIRECTORY);
        let p = profile();
        assert_eq!(Endpoints::new(Some(&p)).payjoin_directory(), d);
        assert_eq!(
            http_url("https://d.example/").as_deref(),
            Some("https://d.example")
        );
        assert_eq!(http_url("ftp://d.example"), None);
        assert_eq!(http_url("https://u:p@d.example"), None);
    }

    #[cfg(feature = "payjoin")]
    #[test]
    fn relay_lists_keep_only_http_urls() {
        assert_eq!(
            parse_relay_list(
                " https://a.example/ ,http://127.0.0.1:3000, ftp://x, nope,https://u:p@h"
            ),
            vec![
                "https://a.example".to_string(),
                "http://127.0.0.1:3000".to_string()
            ]
        );
        assert!(parse_relay_list(" , ").is_empty());
    }

    #[test]
    fn credentials_in_urls_are_masked() {
        assert_eq!(
            redact_userinfo("http://user:secret@127.0.0.1:18884/wallet"),
            "http://***@127.0.0.1:18884/wallet"
        );
        assert_eq!(redact_userinfo("http://h:1/a@b"), "http://h:1/a@b");
        assert_eq!(redact_userinfo("h:1"), "h:1");
    }
}
