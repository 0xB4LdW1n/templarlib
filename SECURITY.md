# Security

This library holds keys and decides what gets signed, so security reports
come before any other work.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting
instead: the repository's **Security** tab → **Report a vulnerability**.
Include what you did, what happened, and the commit you tested.

You will get an answer within a few days. A fix lands on `main` and in the
next release, and the report is credited in [CHANGELOG.md](CHANGELOG.md)
unless you ask otherwise.

## Scope

Both crates in this repository, `templar-core` and `templarlib`, with
default features and with `hardware`, `protocol` or `payjoin` turned off.

The library runs on Bitcoin testnet and Liquid testnet, plus a local Liquid
regtest for development, and refuses mainnet by design. No report can put
real funds at risk today; the key handling, the vault and the signing checks
are the ones mainnet will use, and that is what matters. Templar Protocol: Today the protocol runs on a test regtest; in beta it will run on a server of ours; then Liquid mainnet.

Particularly interesting:

- reading a recovery phrase, a private key or the vault key without the
  passphrase, or finding one written to disk or to a log in plaintext (the
  vault is Argon2id + XChaCha20-Poly1305, `crates/templar-core/src/vault.rs`);
- a transaction that inspection reports one way while the signature commits
  to another (`crates/templar-core/src/bitcoin/psbt.rs`,
  `crates/templar-core/src/liquid/pset.rs`, the `inspect_*` and `sign_*`
  methods);
- spending a frozen coin or a coin an open payjoin session holds, or making the library sign for a coin or a key it
  should not, sign one of its inputs with a sighash type other than
  SIGHASH_ALL, or sign a taproot input at all — the wallet does not sign
  taproot inputs on Liquid (`refuse_unsafe_signing` in
  `crates/templar-core/src/liquid/pset.rs`);
- a Liquid input whose signature spends a coin other than the one the PSET
  names: a key of the wallet signs a coin of the wallet only as the coin
  its descriptor derives at that key's path, and any other key of ours
  only a P2WPKH or P2WSH coin whose declared script is the one the
  signature commits to (no P2SH wrapper, no P2PKH script code inside a
  P2WSH, a `non_witness_utxo` that agrees). A wallet coin that inspection
  does not count as the wallet's but a key of the wallet signs is a bug
  ([Liquid signing checks](docs/ARCHITECTURE.md#liquid-signing-checks));
- a peg-in input signed by any route but `peg_claim` for one of the
  wallet's own orders (`LiquidWalletManager::sign_own_pegin_claim`);
- a Templar Protocol check PSET ([docs/CONNECTOR.md §9](docs/CONNECTOR.md#9-proof-of-key--the-check-pset))
  that the wallet accepts as a proof but that can move funds, or that is
  valid for another site or challenge;
- a payjoin receiver that gets the wallet to sign a proposal spending more
  than the Original plus the fee contribution it offered, adding or
  changing one of the wallet's inputs, spending a frozen coin, or paying
  the payee less without output substitution; or a session that ends
  with neither the payjoin nor the Original broadcastable
  ([Payjoin](#payjoin));
- a payjoin sender that gets a receiving wallet to sign anything but its
  one added coin, to sign a proposal that pays it less than the Original
  plus that coin minus the capped fee share, to add a frozen or held coin,
  or to reveal which coins it owns by replaying Originals
  ([Payjoin receive](#payjoin-receive));
- a mainnet key, coin or proposal that gets signed;
- a server the wallet reads (a test server, the order book or HTLC
  coordinator, SideSwap, an Electrum or Esplora server) that makes it pay,
  claim or sign something other than what the user asked for, or that
  holds the engine beyond its deadlines (see
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#untrusted-servers)). Known
  and accepted: a peg-out names the parent genesis LWK knows for the lab's
  chain (Bitcoin regtest), checked against the lab's published Bitcoin
  server, not read from the Liquid chain itself
  ([Peg](docs/ARCHITECTURE.md#peg)).

## Payjoin

Payjoin send (feature `payjoin`, BIP 78 v1 and BIP 77 v2) talks to
parties the user does not control. What each one learns:

- **The receiver** gets the Original: a fully signed transaction paying
  it, which shows the wallet's inputs and change. It can broadcast it at
  any time; that is what BIP 78 asks of it when a payjoin does not happen.
  It is the payment the user agreed to, so the sender loses nothing, but
  once the Original has left the device the session is not over until
  one of the two transactions is broadcast, or a cancellation spends its
  coins back to the wallet: `payjoin_forget` is refused
  (`PAYJOIN_ORIGINAL_EXPOSED`) until the session is `completed`,
  `fallback` or `cancelled`, or another transaction has spent its coins.
- **A v1 receiver's endpoint** (`pj=`, HTTPS or `.onion` only) sees the
  sender's IP address and the Original in the clear inside TLS.
- **A v2 OHTTP relay** sees the sender's IP address and which directory
  it talks to, never the content: requests are OHTTP-encapsulated to the
  directory's key and padded to one size.
- **A v2 directory** sees the mailbox ids and when they are written and
  read, never the sender's IP (the relay hides it) nor the content (the
  Original is encrypted to the receiver's key, the proposal to the
  sender's one-time reply key).

The engine never logs a `pj` URL (its path and fragment carry the
receiver's mailbox and keys), a PSBT or a session file; it logs a session
id, its state, the endpoint's scheme and host, and txids. A session file
holds the signed Original and, for v2, the HPKE key that decrypts the
receiver's reply; no wallet key. It is written owner-only, like every
store, and is not sealed by the vault.

**Reserved coins.** While a session can still end with either
transaction on chain, the Original's coins are reserved: no other
transaction of the wallet may spend them (`PAYJOIN_RESERVED`), so a
receiver that broadcasts the Original late never meets a double spend
from the sender's side. They are released only when the session is
`completed`, `fallback` or `cancelled`, or forgotten before the Original
left the device (or after another transaction spent them, below). A v2 session forgotten after its Original was posted would leave
the receiver holding a fully signed Original that it can broadcast at any
time (inherent to BIP 77 and BIP 78) while the wallet believed the coins
free; releasing them then is unsafe, which is why `payjoin_forget`
refuses it (`PAYJOIN_ORIGINAL_EXPOSED`) and the exits are
`payjoin_finish`, `payjoin_fallback` and `payjoin_cancel`. The one other way out is when
the wallet's synced history shows a coin of the Original spent by a transaction that is
neither the Original nor the payjoin: neither can confirm then, and the
coins are spent anyway. The same history check records a session as
`fallback` or `completed` when the Original or the payjoin is already
there, without broadcasting. A session file that cannot be read holds
nothing (it is skipped and logged).

**Cancelling an exposed Original.** `payjoin_cancel` voids the Original
the receiver may hold by spending all its inputs, and nothing else, back
to one fresh internal address, at a fee that replaces the Original under
BIP 125 (more in total by at least 1 sat/vB of its own size, and a
strictly higher rate), so a node that has the Original takes the
cancellation and one that has the cancellation refuses the Original. It
is a race, not a deletion: an Original already mined, or mined before the
cancellation propagates, is the payment; the history check then turns
the session from `cancelled` to `fallback` (`original_seen`). Only the
session's own cancellation may spend its reserved coins; frozen coins
stay refused. The signed cancellation is written to the session file
before it is broadcast, so a lost answer is recognised in the history and
a retry sends the same transaction instead of signing a second one. The
session file then holds that signed transaction too.

**The fallback guarantee.** `payjoin_start` signs and stores the
Original before anything is sent, and keeps it until the session settles.
Every failure path (an unreachable receiver, a refusal, a proposal that
fails a check, expiry) leaves `payjoin_fallback` able to broadcast it, and
a retry of a broadcast that already reached a node counts as success.
`payjoin_finish` and `payjoin_fallback` exclude each other: after one has
broadcast, the other is refused.

**Checks on a proposal.** The payjoin crate's BIP 78 checklist, plus the
wallet's own: no input of the wallet's added by the receiver, the
Original's inputs all present and unchanged, no frozen coin, what leaves
the wallet at most the Original's outflow plus the offered contribution,
the payee output not lowered without output substitution, and no absurd
fee. Only then is the proposal shown, and signed on `payjoin_finish`.

## Payjoin receive

Payjoin receive (feature `payjoin`, BIP 77 only) lets a sender's
transaction spend one coin of this wallet, signed by the engine without
a further confirmation (the host asks the user once, when the link is
made). Only single-signature software wallets receive this way.

- **The sender** learns one coin of the wallet (the one added) and its
  address; that is what payjoin trades for the privacy it gives both
  sides. An Original that offers a coin an earlier Original offered is
  refused (the offered coins are remembered per wallet, also after a
  session is forgotten), so a sender cannot probe the wallet's coins by
  replaying one payment to many links. An Original that spends a coin of
  this wallet is refused.
- **The relay and the directory** learn what they learn for a sender
  (above). The directory's keys are fetched through a relay too (a GET
  tunnelled with `CONNECT`), so the directory never sees this device's
  address; that is why the directory must be an `https://` URL.
- **What gets signed.** One input: the coin the engine picked
  (confirmed, P2WPKH, neither frozen nor held by another session), with
  `WalletManager::sign_payjoin_input`, which refuses a proposal where that
  coin is described differently from the wallet's own record or another
  input is the wallet's, and leaves every other input untouched. Right
  before signing, `payjoin_receive_finish` checks again, under the lock,
  that the proposal is the one that was checked, that the coin is still an
  unspent coin of the wallet worth the same, that it is not frozen or held
  (`BtcHolds`), and that the proposal spends the Original's inputs and
  that coin only and pays this wallet at least what the Original paid
  plus the whole coin, minus a fee share capped at the coin's weight
  (272 wu) at the Original's fee rate. The sender picks that rate, so it
  is held to the most any builder of this wallet pays, 1000 sat/vB: the
  share is at most 68 000 sats, and never more than the payment itself;
  the proposal's fee also passes the builders' absurd-fee guard. Every
  bound fails closed: an overflow or a cap above the payment and the coin
  is a refusal, never a lower floor. A failed check signs nothing, and
  the Original still pays the plain way.
- **The fallback.** The sender's Original, once it passed the checks, is
  stored and stays broadcastable (`payjoin_receive_fallback`) whatever
  happens to the payjoin; the coin added is held from the moment the
  proposal is built until the session ends, so no other transaction of
  the wallet can make the payjoin invalid behind the sender's back.
- **The session file** holds the link, the crate's event log with the
  mailbox's HPKE secret key (it reads that link's messages, nothing
  else), the Original and the proposal; no wallet key. It is never
  logged, nor is the link: the engine logs a session id, its state and
  txids.

Out of scope: the hosts (the Templar Wallet app, its terminal client, the
Templar Protocol server) live in their own repositories; report there. A
host that logs a response carrying a secret is a host bug.

## Known advisories, accepted

`cargo deny check` and `cargo audit` run in CI and on a daily schedule. The
advisories below are ignored, with the same list in [deny.toml](deny.toml)
(with reasons) and [.cargo/audit.toml](.cargo/audit.toml). An entry is
removed as soon as its crate leaves `Cargo.lock`. `cargo audit` also prints
informational warnings about unmaintained or unsound crates deeper in the
graph; those do not fail CI, and `cargo deny` fails on an unmaintained
crate only when this workspace depends on it directly.

**Old TLS stack pinned by the Bitcoin Electrum client.** BDK 0.30 pulls
`electrum-client` 0.18 (rustls 0.21, rustls-webpki 0.101, webpki-roots
0.22), and that line has no fixed release. This stack is used only for
Electrum connections to the configured Bitcoin servers. LWK 0.20, and
`templar-core` in step with it, use `electrum-client` 0.25 on the same
rustls 0.23, rustls-webpki 0.103 and webpki-roots 1.x as every other HTTPS
client (reqwest), kept on fixed versions by `Cargo.lock`.

| Advisory | Crate | Issue | Removed by |
|---|---|---|---|
| RUSTSEC-2026-0346 | rustls 0.21 | `Debug` output of client session values exposes TLS secrets | BDK upgrade off `electrum-client` 0.18 |
| RUSTSEC-2026-0349 | rustls 0.21 | an unauthenticated ServerHello can downgrade later connections to classical key exchange | BDK upgrade off `electrum-client` 0.18 |
| RUSTSEC-2026-0098 | rustls-webpki 0.101 | name constraints for URI names incorrectly accepted | BDK upgrade off `electrum-client` 0.18 |
| RUSTSEC-2026-0099 | rustls-webpki 0.101 | name constraints accepted for certificates asserting a wildcard name | BDK upgrade off `electrum-client` 0.18 |
| RUSTSEC-2026-0104 | rustls-webpki 0.101 | reachable panic in certificate revocation list parsing | BDK upgrade off `electrum-client` 0.18 |
| RUSTSEC-2026-0382 | rustls-webpki 0.101 | certificate verification may accept distrusted intermediates | BDK upgrade off `electrum-client` 0.18 |
| RUSTSEC-2026-0381 | webpki-roots 0.22 | bundled roots allow trust in distrusted emSign intermediates | BDK upgrade off `electrum-client` 0.18 |

**Unmaintained crate.**

| Advisory | Crate | Issue | Removed by |
|---|---|---|---|
| RUSTSEC-2021-0127 | serde_cbor 0.11 | unmaintained (informational) | `templar-core`'s Jade dialect and `lwk_jade` both moving to a maintained CBOR crate. Only in builds with the `hardware` feature. |

The upgrades that remove them are tracked here. BDK and LWK upgrades are
deliberate projects ([CLAUDE.md](CLAUDE.md) §1–2): the BDK major changes
the wallet API and the sync model, and the LWK version must move together
with the Templar Protocol server. No date is set.
