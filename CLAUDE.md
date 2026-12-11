# CLAUDE.md — templarlib

The rules a change to this repository must keep. Each one exists because
breaking it loses funds, leaks a key or breaks a host silently. How the code
is laid out: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The method
contract: [docs/API.md](docs/API.md).

## 1. One lock around the engine

The wallets (`bdk_wallet`, LWK), the registry and the session files change
together on a sync, a build or a broadcast, so the whole engine sits behind
one `Mutex<AppState>` (`crates/templarlib/src/lib.rs`), and every call holds
it for its full duration, with three named exceptions of one shape:

- `payjoin_step` and `payjoin_receive_step` build their request and apply
  the answer under the lock, and send the request without it (a received
  Original is checked under the lock; see
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#payjoin-rounds-and-the-lock),
  "Payjoin rounds and the lock");
- `sync_wallet` builds the Bitcoin sync request under the lock, asks the
  Electrum server without it, and applies the answer and syncs Liquid under
  the lock again; an answer for a wallet closed or reopened meanwhile is
  refused (see
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#bitcoin-sync-and-the-lock),
  "Bitcoin sync and the lock").

While unlocked they touch no wallet and no `AppState`, and start no thread.
They are the only exceptions; a new one needs the owner's decision.

- Never call into a `WalletManager` outside `TemplarLib::call`, and never
  hand a reference to `AppState`, a `WalletManager` or a
  `LiquidWalletManager` out of the lock.
- No background threads that touch wallet state, no async runtime inside a
  call.
- `TemplarLib::call` recovers a poisoned mutex on purpose: one panicking
  call must not lock a user out of their wallets. Keep it that way.
- Miniscript policies are built inside `wsh()` only. `tr()` script paths
  and `musig()` are a design change of their own (signing, devices, the
  policy compiler); do not add them in passing.

## 2. LWK stays on 0.20

`lwk_wollet`, `lwk_signer`, `lwk_common` and `lwk_jade` stay on the 0.20
line, in step with the Templar Protocol server, which builds the same
escrow descriptors and PSETs from `templar-core`. Use the 0.20 API:
`WolletBuilder::with_legacy_fs_store` under the data directory (a cache
only: on an inconsistent cache it is deleted and rebuilt),
`Wollet::new(network, FakeStore)` when there is no data directory,
`get_details(&pset)`, `combine()`, `finalize(&mut pset)`; never the
deprecated `with_fs_persist` / `without_persist`. Software signers are
`SwSigner::new_with_network(…, Network::TestnetLiquid)`.

- A Liquid `ct()` descriptor wraps Elements scripts only (`elwpkh`,
  `elwsh`); plain `wpkh` inside `ct()` is rejected.
- Jade descriptors use the device's own SLIP-77 key, never ELIP-151.
- Liquid hardware signing is Jade only.

An LWK (or BDK) upgrade is a project of its own: it changes the Electrum
client and therefore the TLS stack (see [SECURITY.md](SECURITY.md)).

## 3. Offline-first

Opening a wallet, deriving addresses, inspecting and signing PSBTs / PSETs
must work with no network. Electrum and Elements RPC clients are built only
in the sync and broadcast paths (`make_electrum_client` in
`bitcoin/wallet.rs`, used by `BitcoinSyncRequest::fetch` and the broadcast;
`LiquidChain` in `liquid/chain.rs`), never in a wallet constructor. The
Electrum clients carry a socket timeout (5 s on Bitcoin, 8 s on Liquid); a
new network client needs one too, because a stalled server would otherwise
hold the engine mutex, and every host call, forever (or, for the Bitcoin
sync's unlocked round, keep the sync from ever finishing).

## 4. The vault

Recovery phrases and signing descriptors are sealed at rest with Argon2id
and XChaCha20-Poly1305 (`crates/templar-core/src/vault.rs`).

- A recovery phrase is never written in plaintext. `create_wallet`, and
  `create_multisig_wallet` with local keys, refuse without a vault
  (`require_encryption_for_seed`).
- Every handler that reads a secret or saves the registry calls
  `ensure_unlocked` first. Saving while a vault is locked would write a
  plaintext `registry.json` beside `registry.enc` and lose the wallet on
  the next unlock.
- `setup_vault` writes the header (salt) before the sealed registry, and
  rolls back on failure. Keep that order.
- `KdfParams::CURRENT` is checked at compile time (≥ 64 MiB, ≥ 3 passes).
  `KdfParams::FAST_FOR_TESTS` is for tests only.
- Secrets live in `Zeroizing` buffers. A type that carries a key has no
  `Debug` derive (`VaultKeyParams`).
- `verify_vault_passphrase` stays throttled (5 wrong tries, 60 s lockout)
  and grants no session.

## 5. Frozen coins are never spent

The frozen set lives on the registry entry (`WalletEntry.frozen`,
`crates/templar-core/src/frozen.rs`). Every transaction builder takes it
(`AppState::frozen_on`; on Bitcoin through `BtcHolds`, below): BDK leaves the
coins out as unspendable, LWK
through `set_wallet_utxos` where LWK allows it (payments that move only
L-BTC) and refuses otherwise. Every signer runs `refuse_frozen_inputs`
before a key touches the transaction, including PSBTs and PSETs built by
someone else. A new spend or sign path must do both.

- On Bitcoin, builders and signers take `BtcHolds`
  (`crates/templarlib/src/handlers/holds.rs`): the frozen coins plus the
  coins reserved by open payjoin sessions (`PAYJOIN_RESERVED`), and the coin
  a payjoin receive session adds while it is `request_ready` or
  `proposal_sent`. A new
  Bitcoin spend or sign path must use `BtcHolds`, not `frozen_on` alone.

## 6. Test networks only

Bitcoin testnet; Liquid testnet or a local Liquid regtest. Mainnet is
refused: keys on a mainnet coin type are refused at signing
(`liquid/pset.rs`), LiquiDEX proposals on mainnet L-BTC are refused, BDK
wallets are built for testnet (or Bitcoin regtest beside a Templar test
server's Liquid regtest). Do not add a mainnet path, a mainnet
default, or a setting that unlocks one.

- Which servers the engine talks to is decided in one place,
  `templar_core::endpoints` (env > test-server profile > setting >
  default). Add a server or backend there, not as another env lookup. A
  test-server profile is a trust boundary (`templar_core::test_server`):
  it is applied whole or not at all, and it never changes how Liquid
  testnet is reached. Its testnet block can only switch the SideSwap peg
  provider on; it names no server.

- Peg methods need a provider for the active network
  (`Endpoints::peg_provider`): the native Elements peg on a joined test
  server's regtest, SideSwap on Liquid testnet when the profile names it,
  none otherwise (`PEG_UNAVAILABLE`). Only `peg_fund` and `peg_claim` sign;
  reading an order never does.
- Liquid testnet only: Blockstream's public asset registry (never asked
  on regtest), SideSwap, and the BTC ↔ Liquid HTLC swaps
  (`cross_swaps::available_on`: elsewhere the list is `[]` and nothing is
  contacted, the steps refuse). The order book and its asset registry
  serve both networks, partitioned by `network`; a lab's faucet is asked
  only on that lab's own regtest (`Endpoints::faucet`).
- Switching the Liquid network closes the open wallet. A wallet opened on
  one network must never be driven against the other's chain.
- Templar Protocol: Today the protocol runs on a test regtest; in beta it will run on a server of ours; then Liquid mainnet.

## 7. Feature gates

`hardware`, `protocol` and `payjoin` are all default and all optional. CI
builds with them off; a change must too:

```bash
cargo check  --locked -p templar-core --no-default-features
cargo clippy --locked -p templarlib --no-default-features --all-targets -- -D warnings
```

- `hardware` off: the USB methods **stay** in `METHODS` and answer the
  stable tag `HW_UNSUPPORTED: …` (`dispatch.rs`), so a host can explain
  instead of showing "Unknown method". QR air-gap signing is pure Rust and
  stays.
- `protocol` off: `liquid::protocol` and the three methods
  `get_protocol_escrow_xpub`, `protocol_check_pset`,
  `protocol_is_check_pset` are **absent** from `METHODS` and from dispatch.
- `payjoin` off: the `payjoin` crate, `bitcoin::payjoin`,
  `bitcoin::payjoin_receive`, and the methods `parse_bitcoin_uri`,
  `payjoin_*` and `payjoin_receive_*` are **absent** from `METHODS` and from
  dispatch.
- Gate a feature's method name in `METHODS`, its dispatch arm, its
  handler and its tests together; only the plain DTOs in `types.rs` may
  stay ungated.

## 8. The JSON contract

`TemplarLib::call` returns `{"ok": value}` or `{"err": "message"}` and
nothing else. Hosts (the Flutter app, the terminal client, server hosts)
decode these shapes by key name.

- Adding a method: add it to `METHODS` and to `dispatch.rs`
  (`method_catalog_is_unique_and_points_at_dispatch_routes` checks both),
  document it in [docs/API.md](docs/API.md), add a contract test.
- Never rename or remove a response key, or change its type. Add new keys
  with `#[serde(default)]` on the DTO so older payloads still decode.
- Error strings that start with a tag (`HW_UNSUPPORTED:`,
  `LIQUID_HW_UNSUPPORTED:`, the hardware tags `HWI_MISSING`,
  `HWI_PERMISSION`, `DEVICE_NOT_READY`, `DEVICE_NOT_FOUND`,
  `SIGNING_FAILED`, and the payjoin tags `PAYJOIN_INVALID_URI`,
  `PAYJOIN_WRONG_NETWORK`, `PAYJOIN_AMOUNT`, `PAYJOIN_NEEDS_SIGNED_PSBT`,
  `PAYJOIN_INVALID_PSBT`, `PAYJOIN_NOT_FOUND`, `PAYJOIN_STATE`,
  `PAYJOIN_BUSY`, `PAYJOIN_NO_RELAY`, `PAYJOIN_ORIGINAL_EXPOSED`,
  `PAYJOIN_RESERVED`, `PAYJOIN_UNREACHABLE`, `PAYJOIN_UNSUPPORTED_WALLET`) are matched by hosts. Keep the tag; the text after it may change.
- `version` answers before the startup-error gate; every other method fails
  with the startup error when the data directory is locked by another
  process or the registry is unreadable. Keep both.
- `crates/templarlib/src/contract_tests.rs` drives `dispatch()` against a
  throwaway data directory, offline, and asserts the exact keys hosts read.
  A shape change without a contract test change is a bug.

## 9. Never log

Logging goes to stderr with `eprintln!("[templarlib] …")`. Never log, print,
put in an error message or in a panic message:

- recovery phrases, passphrases, the vault key (`key_hex`), master private
  keys (`get_private_key`), descriptors that embed a `tprv` (use
  `templar_core::public_descriptor` before a descriptor reaches a device
  or an error);
- Elements RPC credentials (`LiquidBackend::describe` leaves them out);
- Templar Protocol bearer tokens, one-time link secrets, challenge
  signatures and proof PSETs;
- whole responses of `get_mnemonic`, `get_private_key`, `export_vault_key`
  and `verify_backup` parameters;
- a payjoin `pj` URL or a receive session's `uri` (its path and fragment
  carry the mailbox and keys), a PSBT, or a payjoin session file, send or
  receive (a receive file holds the mailbox's HPKE secret key).

Logging a data directory path, a network name, a wallet count or a txid is
fine.

## 10. Before a commit

The gate CI runs, in [CONTRIBUTING.md](CONTRIBUTING.md#the-gate). Code,
comments and docs are in English. Docs follow the code: when they disagree,
fix the doc.
