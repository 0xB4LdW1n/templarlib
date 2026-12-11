# Method reference

Every method `TemplarLib::call` accepts, read from
`crates/templarlib/src/dispatch.rs`, the handlers in
`crates/templarlib/src/handlers/` and the DTOs in
`crates/templarlib/src/types.rs`. When this page and the code disagree, the
code is right and this page has a bug.

**119 methods** with the default features (`METHODS` in
`crates/templarlib/src/lib.rs`, also `TemplarLib::methods()`):

- 100 always present;
- 3 only with the `protocol` feature, marked **[protocol]**: without it they
  are absent from `METHODS` and answer `Unknown method`;
- 16 only with the `payjoin` feature, marked **[payjoin]**: the same,
  absent and `Unknown method` without it;
- 14 of the 100 marked **[hardware]** need the `hardware` feature: without it
  they stay in `METHODS` and answer `HW_UNSUPPORTED: Hardware wallets over
  USB are not available on this platform. Use a QR air-gap wallet to sign
  instead.`

## Conventions

**Envelope.** Every call returns exactly one of

```json
{"ok": <value>}
{"err": "<human-readable message>"}
```

A method that has nothing to return answers `{"ok": null}`.

**Parameters** are one JSON object. Unknown keys are ignored. A missing
required key, or a value of the wrong type, fails with serde's message, e.g.
`{"err": "missing field `wallet_id`"}`. Methods listed with "Params: none"
ignore whatever they are given; pass `{}`.

**Types** in the tables: `string`, `bool`, `int` (JSON integer; `i64`
unless noted), `u64` / `u32` / `u8` / `usize` (non-negative integers; a
negative value is a parameter error), `f32` (JSON number), `[T]` (array),
`T?` (may be `null` or absent). Amounts are in base units (satoshis, or the
asset's smallest unit). Outpoints are `"txid:vout"`. PSBTs and PSETs are
base64.

**Opens the wallet.** Methods marked *opens* take a `wallet_id` and make
that wallet the open one first if it is not already (closing the previous
one). An unknown id then fails with `Wallet not found: <id>`.

**Network.** Methods marked *network* talk to an Electrum server, an
`elementsd` node, the order book service or a device, and hold the engine
for as long as that takes. Everything else is local.

### Liquid testnet and a lab's regtest

Joining a Templar test server (`set_test_server`) puts the engine on the
lab's Liquid regtest beside its Bitcoin regtest; `set_liquid_network
testnet` goes back to the public testnets. What changes with the network:

| Method | Liquid testnet (Bitcoin testnet) | A lab's regtest (Bitcoin regtest) |
|---|---|---|
| `get_liquid_network`, `get_test_server` | testnet ids and public servers | the lab's policy asset, Electrum servers, order book; `active.protocol` and `faucet.available` |
| `list_wallets`, `create_*`, `import_*`, `repair_multisig_wallet` | summaries say `network: "testnet"` | `"regtest"` |
| `get_wallet_info` | `network: "Testnet"` | `"Regtest"` |
| `get_wallet_summary` | `liquid_network`/`bitcoin_network` testnet | regtest; the L-BTC row is the lab's policy asset |
| `generate_receive_address`, `list_previous_addresses` | `tb1…` / `tlq1…` | `bcrt1…` / `el1…` |
| `open_wallet`, `sync_wallet`, sends, PSBT/PSET, `list_*` reads | public Electrum servers | the lab's servers, Bitcoin data under `bitcoin-regtest/` |
| `inspect_psbt` with no wallet open | `tb1…` outputs | `bcrt1…` outputs |
| `test_server_faucet` | `FAUCET_UNAVAILABLE` (never asked) | the lab's faucet |
| `issue_asset` | `domain` required, public registry + domain proof, book announcement | `domain` optional, no public registry, no proof, book announcement |
| `reregister_asset` | public registry and the book's registry | the book's registry only |
| `list_markets`, `list_swaps`, `swap_*`, `list_my_offers` | the book with `network=liquid-testnet` | the lab's book with `network=liquid-regtest`; HTLC rows never takeable |
| `swap_cancel` | testnet offers only | regtest offers only |
| `peg_*` | SideSwap when the lab names it, else `PEG_UNAVAILABLE` | the lab's native Elements peg |
| `atomic_swap_*` | available | list `[]`; the steps refuse (`… require Liquid testnet`) |
| `protocol_check_pset`, `protocol_is_check_pset`, `inspect_pset` | testnet policy asset | the lab's policy asset |

Never contacted on a lab's regtest: the public asset registry, SideSwap,
the HTLC coordinator, public Electrum servers.

### Errors every method can return

| Error | When |
|---|---|
| the startup error, e.g. `Another Templar Wallet instance is already using this wallet data. …` or `Wallet storage could not be read: …` | Another engine holds the data directory, or the registry is unreadable. Every method except `version` fails with it. |
| `Unknown method: <name>` | Not in `METHODS` (including the protocol methods when the feature is off). |
| serde messages (`missing field …`, `invalid type …`) | Bad parameters. |
| `Vault is locked — unlock with your passphrase first` | A vault exists and is locked, and the method reads a secret or saves the registry. |
| `Wallet not found` / `Wallet not found: <id>` | Unknown `wallet_id`. |
| `Bitcoin wallet not open` / `Liquid wallet not open` | The wallet has no side on that chain (a Bitcoin-only wallet asked for Liquid, a Liquid-only device entry asked for Bitcoin). |
| `Cross-chain swaps v1 require Liquid testnet` | An HTLC swap step off Liquid testnet ([Bitcoin ↔ Liquid HTLC swaps](#bitcoin--liquid-htlc-swaps)). |
| Peg tags `PEG_UNAVAILABLE`, `PEG_NOT_READY`, `PEG_EXPIRED`, `PEG_PROOF_REJECTED`, `PEG_INSUFFICIENT_FUNDS` | Prefixes of peg refusals ([Peg-in / peg-out](#peg-in--peg-out)). |
| Faucet tags `FAUCET_UNAVAILABLE`, `FAUCET_RATE_LIMITED`, `FAUCET_REFUSED`, `FAUCET_UNREACHABLE` | Prefixes of `test_server_faucet` refusals ([`test_server_faucet`](#test_server_faucet)). |
| `HW_UNSUPPORTED: …` | A [hardware] method in a build without `hardware`. |
| `LIQUID_HW_UNSUPPORTED: …` | A Liquid asset on a Bitcoin-only hardware or air-gap path. |
| Hardware tags `HWI_MISSING`, `HWI_PERMISSION`, `DEVICE_NOT_READY`, `DEVICE_NOT_FOUND`, `SIGNING_FAILED` | Prefixes of device errors; the text after the tag explains. |
| Payjoin tags `PAYJOIN_INVALID_URI`, `PAYJOIN_WRONG_NETWORK`, `PAYJOIN_AMOUNT`, `PAYJOIN_NEEDS_SIGNED_PSBT`, `PAYJOIN_INVALID_PSBT`, `PAYJOIN_NOT_FOUND`, `PAYJOIN_STATE`, `PAYJOIN_BUSY`, `PAYJOIN_NO_RELAY`, `PAYJOIN_ORIGINAL_EXPOSED`, `PAYJOIN_RESERVED`, `PAYJOIN_UNREACHABLE`, `PAYJOIN_UNSUPPORTED_WALLET` | Prefixes of payjoin refusals ([Payjoin send](#payjoin-send-bip-78--bip-77), [Payjoin receive](#payjoin-receive-bip-77)). `PAYJOIN_RESERVED` also comes from every Bitcoin builder and signer ([Reserved coins](#reserved-coins)). |
| Order-book tags `BOOK_RATE_LIMITED`, `BOOK_CHAIN_UNREACHABLE`, `BOOK_DUPLICATE`, `BOOK_PUBLISH_DISABLED`, `BOOK_REJECTED`, `BOOK_UNAVAILABLE`, `BOOK_UNREACHABLE` | Prefixes of `swap_publish` refusals ([`swap_publish`](#swap_publish)). |

Hosts should key on the tags, not on the text after them.

## Shared types

Response objects used by several methods. Fields are listed as `name:
type`; optional ones may be `null`.

**WalletSummary** (`WalletSummaryDto`): `id: string`, `name: string`,
`wallet_type: "singlesig" | "multisig" | "watch_only" | "policy"`,
`network: string` (the test network the wallet opens on now: `regtest`
beside a joined lab's regtest, else `testnet`), `balance_sats: int`, `tx_count: usize`,
`last_sync_at: int` (Unix s), `is_watch_only: bool`, `type_label: string`,
`liquid_enabled: bool`, `bitcoin_enabled: bool`, `device_model: string?`,
`master_fingerprint: string?`, `xpub: string?`, `required_sigs: usize?`,
`total_signers: usize?`.

**TxOutputSpec** (a send recipient, parameter): `address: string`
(required), `amount_sats: int` (required; 0 allowed only with `send_max`),
`asset_id: string?` (Liquid; defaults to the call's `asset_id`),
`send_max: bool?` (at most one output).

**TxPreview** (`TxPreviewDto`): `chain: "bitcoin" | "liquid"`,
`recipient_address`, `amount_display`, `fee_sats: int`, `fee_display`,
`total_display`, `fee_rate: f64` (0 on Liquid), `vsize_est: int`,
`inputs: [TxIo]`, `outputs: [TxIo]`, `payjoin_fee_allowance_sats: int?`
(see [`preview_transaction`](#preview_transaction); null otherwise).
**TxIo**: `outpoint: string?` (inputs
only), `address`, `amount_sats: int`, `is_change: bool`, `asset_id?`,
`ticker?`, `amount_display?`, `metadata_source?` (Liquid outputs of a
send preview: who named the asset, see [Asset names](#asset-names)).

**Partial send**: a send that this device cannot finish alone (multisig
below threshold) returns, instead of a txid string,
`{"partial_psbt": string, "sigs_have": usize, "sigs_needed": usize?}` on
Bitcoin or
`{"partial_pset": string, "sigs_have": u32, "sigs_needed": usize, "chain": "liquid"}`
on Liquid. Nothing was broadcast.

**AddressInfo** (`AddressInfoDto`): `address`, `index: u32`, `asset`,
`label: string?`, `received_sats: int`, `derivation_path: string?`,
`unconfidential_address: string?`. On Liquid `address` is the confidential
form to hand out (`tlq1…`, `el1…` on regtest) and `unconfidential_address`
the same script without the blinding key (`tex1…`, `ert1…`): the form an
explorer shows, since the key never goes on chain. Absent on Bitcoin.

**PsbtInspection** (`PsbtInspectionDto`): `inputs: [{outpoint,
amount_sats: int?, display_amount, utxo_status: "ok" | "missing" |
"conflicting", is_mine: bool?}]`, `outputs: [{address, amount_sats,
display_amount, is_mine: bool?}]`, `fee_sats: int?` (null when an input
amount is unknown), `fee_display`, `sigs_present: usize`,
`sigs_required: usize?`, `signers: [{fingerprint, has_signed}]`,
`policy_hint`, `raw_psbt`, `finalized: bool`, `utxo_check` (worst input
status; anything but `"ok"` is refused at signing), `ownership_known: bool`
(a Bitcoin wallet was open).

**PsetInspection** (`PsetInspectionDto`): `network` (`liquid-testnet` |
`liquid-regtest`), `fee_sats: int`, `fee_display`, `recipients:
[{address?, asset_id?, ticker?, amount_sats?, display_amount?,
unverified}]`, `inputs: [{index, outpoint, is_ours, script_type,
witness_script?, witness_script_asm?, asset_id?, ticker?, amount_sats?,
display_amount?, key_fingerprints: [string], signed_by: [string],
threshold: u32?, unverified}]`, `outputs: [{index, kind: "own" | "escrow"
| "external" | "fee", script_type, address?, asset_id?, ticker?,
amount_sats?, display_amount?, unverified}]`, `sigs_have: u32`,
`sigs_needed: u32`, `signers_present: [string]`, `signers_missing:
[string]`, `can_finalize: bool`, `raw_pset`, `has_unverified_outputs: bool`
(signing is refused while true), `net_change: {asset_id: int}` (what this
wallet gains, negative = pays), `net_change_lines: [{asset_id, ticker,
amount_sats: int, display_amount}]`.

**IssueResult** (`IssueResultDto`): `asset_id`, `token_id: string?`,
`txid`, `registry_registered: bool` (Liquid testnet's public registry),
`proof_url`, `proof_content` (the testnet domain proof; empty on a
regtest and for a reissuance), `book_registered: bool` (the active order
book's registry stored the asset), `book_error: string?` (why not, for
people: no registry on that book, ticker taken, book out of reach…; null
when stored or not asked), `domain` (the issuer domain in the contract;
empty for a reissuance).

**Asset names.** Wherever the engine names a Liquid asset it resolves it
the same way: the wallet's own knowledge first (the network's policy asset,
always `LBTC` with 8 decimals; assets this wallet issued; the built-in
table), then the active order book's public registry (`GET
…/api/assets`, read by `sync_wallet` and `list_markets` and cached on disk
per book and network, so offline calls keep the names), else the asset
id's first 8 hex digits with 8 decimals. A registry entry never renames or
re-scales the policy asset, never calls another asset `BTC`/`LBTC`, and
never overrides the wallet. Precedence: the wallet's own knowledge, then
the book's registry, then a feed row's own text. Objects that name assets carry, additively,
`metadata_source`: `wallet` | `book` (from the registry: show the short
asset id beside it) | `feed` (a market or book row's own display data,
when neither knows the asset) | `none`; where there is room also
`precision: u8` (the decimals `display_amount` uses) and `book_source:
string?` (the book's own provenance of a `book` name: `admin` |
`contract` | `other`). Amounts in base units (`amount`, `amount_sats`)
are the source of truth everywhere. The review of a PSET built elsewhere
(`inspect_pset`) uses the wallet's own names only.

**LiquidNetwork** (`LiquidNetworkDto`): `network` (`liquid-testnet` |
`liquid-regtest`), `short_name` (`testnet` | `regtest`), `policy_asset`
(L-BTC id), `backend` (`electrum` | `elements_rpc`),
`backend_description` (no credentials), `env_locked: bool`,
`regtest_default_policy_asset`, `backend_source` (`env` | `profile` |
`default`: where the backend came from), `test_server: string?` (base URL
of the joined test server), `peg_provider: string?` (`native` |
`sideswap`, or null when no peg serves this network), `peg_unavailable_reason: string?` (the
`PEG_UNAVAILABLE: …` message when `peg_provider` is null).

**TestServer** (`TestServerDto`), the answer of the three test-server
methods:

- `configured: bool`: a test server is joined.
- `profile: TestServerProfile?`: what the server's `/api/config` said,
  validated and normalised (no trailing slashes, lowercase hex):
  `base_url`, `name`, `version: u32`, `fetched_at: u64` (Unix s),
  `orderbook_url`, `regtest: {instance_id, policy_asset, genesis_hash,
  liquid_electrum_url, bitcoin_network, bitcoin_electrum_url,
  bitcoin_esplora_url, faucet_url, peg: {provider, pegin_confirmations:
  u32?, pegout_confirmations: u32?, pegout_max_sat: u64?, pegout_min_sat:
  u64?}}` (confirmations are at most 1000; `pegout_min_sat` absent means
  100 000),
  `testnet: {faucet_url: string?, peg: {provider, …}?}?` (display only),
  and, optional in version 1 and null on older labs: `protocol_url:
  string?` (the lab's Templar Protocol site, http(s) without credentials)
  and `regtest.faucet: [FaucetAsset]?` (what the faucet pays, as the lab
  lists it: at most 32 entries; `asset` (the faucet's name for it: `btc`,
  `lbtc`, a lab ticker), `network` (`bitcoin-regtest` |
  `liquid-regtest`), `ticker`, `name`, `precision: u8` (0–8), `asset_id:
  string?` (Liquid), `default_sat: u64?`, `max_sat: u64?`; entries of
  networks this wallet does not know are ignored, one that renames BTC or
  the chain's L-BTC refuses the config).
- `check: {reachable: bool, error: string?, server_instance_id: string?,
  stale: bool}?`: a live look at the server (`set_test_server`, and
  `get_test_server` with `check: true`). `stale` = the server now says
  something else than the stored profile (its chains were reset); call
  `set_test_server` again to apply it.
- `applied: {liquid_network, network_switched: bool, wallet_closed: bool,
  regtest_cache_reset: bool}?`: what `set_test_server` / `clear_test_server`
  changed; null on `get_test_server`. With `wallet_closed`, reopen the
  wallet (`open_wallet`); with `regtest_cache_reset`, its next sync
  rescans the regtest chains.
- `active`: the servers in use now, each with where it came from
  (`env` | `profile` | `setting` | `default`):
  `{liquid_network, env_locked: bool,
  orderbook: {origin, book, markets, publish, atomic_swaps, assets} (each
  {url, source}; `assets` is the book's public asset registry), liquid: {network, policy_asset, genesis_hash: string? (a
  custom regtest genesis), params_source, backend (`electrum` |
  `elements_rpc`), backend_description, backend_source}, bitcoin:
  {network (`bitcoin-testnet` | `bitcoin-regtest`), electrum_url,
  source}, protocol: {url, source}?}`: `protocol` is the joined lab's
  `protocol_url` (`source: "profile"`) while the active network is the
  lab's own regtest, null otherwise. Today the protocol runs on a test
  regtest; in beta it will run on a server of ours; then Liquid mainnet.
  No credentials appear.
- `faucet: {url, assets_source, assets: [FaucetAsset], available:
  bool}?`: the joined lab's faucet, null when no lab is joined.
  `assets_source` is `profile` when the lab lists its faucet, `default`
  for an older lab (then `btc` and `lbtc` only); `available` is true when
  the active network is the lab's own regtest, so `test_server_faucet` may
  ask it.

**PegOrder** (`PegOrderDto`): `order_id`, `wallet_id`, `direction` (`in` =
BTC → L-BTC, `out` = L-BTC → BTC), `status` (see
[statuses](#peg-statuses)), `deposit_address` (peg-in: the Bitcoin address
to pay; native peg-out: empty, `peg_fund` makes the peg-out),
`deposit_expected_sats: u64`, `payout_address`, `payout_expected_sats:
u64` (after a claim: the claim's actual output), `created_at: u64`,
`updated_at: u64`, `eta_minutes: u32`, `txid_deposit?` (peg-in: the
Bitcoin deposit; peg-out: the Liquid peg-out), `txid_payout?` (peg-in: the
claim; peg-out: the federation's Bitcoin payment), `simulated: bool`
(false for real orders), `status_history: [{status, at: u64}]`, and since
the native peg: `provider` (`native` | `sideswap` | `simulated`),
`confirmations: u32`
(of the deposit: Bitcoin for a peg-in, Liquid for a peg-out),
`confirmations_required: u32`, `deposit_received_sats: u64?`,
`txid_claim?`, `valid_until_liquid_height: u32?` (native peg-in: the
deposit address is guaranteed valid through this Liquid height; renewed
while the federation is unchanged), `last_error: string?` (why the last
status check could not read the chains; null when it could), `expires_at:
u64?` (SideSwap: Unix seconds after which it no longer takes the deposit;
null when the order does not expire), `deposits: [PegDeposit]` (native
peg-in: every output that paid the deposit address; empty otherwise).

**PegDeposit** (`PegDepositDto`): `outpoint` (`txid:vout`), `amount_sats:
u64`, `confirmations: u32` (Bitcoin), `status` (`deposit_seen` |
`confirming` | `claimable` | `settling` (claim signed, not yet in a
block) | `completed` (claimed) | `unclaimable`), `txid_claim?`, `primary:
bool` (the deposit the order itself follows), `note?` (why it is
`unclaimable`). The order follows the deposit this wallet paid with
`peg_fund`, else the first that carries at least `deposit_expected_sats`;
any other payment to the address (smaller, later, from anyone) is listed
and claimable on its own with `peg_claim {order_id, outpoint}`, also after
the order completes. A transaction that pays the deposit address more
than once is `unclaimable` (LWK claims only a transaction paying it once);
the test server's operator can recover it.

**SwapLeg** (`SwapLegDto`): `asset_id`, `ticker`, `amount_sats: u64`,
`display_amount`, and ([Asset names](#asset-names)) `name`, `precision:
u8`, `metadata_source`, `book_source: string?`.

**SwapAnalysis** (`SwapAnalysisDto`): `valid: bool`, `checks: [{name, ok:
bool?, note: string?}]`, `maker_offers: SwapLeg`, `maker_wants: SwapLeg`,
`network` (`testnet` | `mainnet` | `regtest` | `unknown`), `takeable:
bool`, `take_block_reason: string?`.

**MyOffer** (`MyOfferDto`): `offer_id` (`of_<8 hex>`), `kind`, `status`
(`open` | `closed` | `cancelled`), `created_at: u64`, `offers: SwapLeg`,
`wants: SwapLeg`, `proposal_json`, `utxo`.

**AtomicSwap** (`MyAtomicSwap`): `offer_id: u64`, `wallet_id`, `role`,
`key_index: u32`, `row: {id: u64, network, status, state, created_at,
updated_at}`, `next_action`, `can_fund: bool`, `can_claim: bool`,
`can_refund: bool`, `availability` (`live` | `not_on_this_book` |
`book_mismatch` | `other_book` | `book_unreachable`, see
[`atomic_swap_list`](#atomic_swap_list)), `availability_note: string?`
(why the row is not live, for people), `coordinator: string?` (the
coordinator the stored record names, credentials masked; null for a
record written before coordinators were kept). `row.state` carries both legs (`offered_*`,
`wanted_*`: chain, asset id, ticker, name, precision, amount), the
`payment_hash`, both parties' keys and timeouts, contract addresses and
scripts, funding, claim and refund txids, `preimage_hex` once published,
and `note`.

---

## Engine and network

### `version`

The crate version, e.g. `"0.1.0"`. Answered before the startup-error gate,
so a host can tell "engine loaded, init failed" from "engine missing".
Params: none. Returns: `string`. Errors: none.

### `get_data_dir`

Params: none. Returns: `string`, the data directory in use. Errors: the
common ones.

### `get_liquid_network`

Params: none. Returns: **LiquidNetwork**. Errors: the common ones.

### `set_liquid_network`

Switch the Liquid network. Persists the choice and, when the network
changes, closes the open wallet: reopen and resync it. With a test server
joined, `regtest` is the server's regtest (its policy asset and genesis);
testnet is never changed by a test server.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `network` | string | yes | `testnet` \| `regtest` (`liquid-testnet` / `liquid-regtest` accepted) |
| `policy_asset` | string? | no | regtest only: the node's L-BTC asset id (hex); empty = the stock `liquidregtest` one |

Returns: **LiquidNetwork** after the switch. Errors: unknown network or bad
asset id; `The Liquid network is fixed by TEMPLAR_LIQUID_NETWORK for this
session; …`; `Could not save the network setting: …`; a `policy_asset`
other than the joined test server's (`Liquid regtest is the test server's
(…) … Clear the test server to use another regtest.`).

### `get_test_server`

The joined Templar test server ("testlab") and the servers in use.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `check` | bool | no | also fetch the server's `/api/config` now (*network*, at most 10 s) and report `check` |

Returns: **TestServer** (`applied` null; `check` null unless asked and a
server is joined). Errors: the common ones. An unreachable server is not
an error: `check.reachable` is false and the stored profile stays in use.

### `set_test_server`

*network*. Join a test server with one setting: fetch
`<url>/api/config`, validate it, store it in the app config and apply it.
After the call the Liquid network is the lab's regtest (unless
`TEMPLAR_LIQUID_NETWORK` fixes it), the regtest chain is reached through
the lab's Liquid Electrum server, the Bitcoin side runs on the lab's
Bitcoin regtest (`bcrt1…` addresses, its own data under
`bitcoin-regtest/`), and the order book (book, markets, publish, HTLC
coordinator) is the lab's. Liquid testnet keeps its own servers. The open
wallet is closed. When the lab's `instance_id` differs from the one the
regtest data was synced against, the regtest chain caches and regtest swap
offers are dropped (never keys or the wallet list). Call it again to
refresh a stale profile.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `url` | string | yes | the server's base URL, e.g. `http://127.0.0.1:8096`; one trailing slash is ignored |

Returns: **TestServer**. Errors (nothing is applied):
`Invalid test server URL: …` (not `http`/`https`, credentials, query or
fragment, or the server redirects); `Cannot reach the test server: …`;
`The test server answered HTTP <n> for /api/config`; `The test server's
/api/config is larger than 65536 bytes`; `This test server needs a newer
wallet (its config is version <n>; …)`; `The test server's config is
invalid: <field> …` (the field is named); `The test server's config names a
mainnet (…)`; `Could not save the settings: …`.

### `clear_test_server`

Leave the joined test server: the profile is forgotten, the order book and
backends return to the environment and defaults, a Liquid network on the
lab's regtest returns to testnet, the open wallet is closed and the lab's
regtest caches are dropped. Params: none. Returns: **TestServer**. Errors:
`Could not save the settings: …`.

### `test_server_faucet`

*opens*, *network*. Test coins from the joined lab's public faucet, paid
to this wallet: the engine derives a fresh receive address of the wallet on
the asset's chain (Bitcoin regtest for `btc`, Liquid regtest otherwise) and
POSTs `{network, address, asset}` — nothing else, no amount (the faucet's
default) — to the profile's `faucet_url`, bounded (20 s, 64 KiB, no
redirect). Only on the lab's own regtest: never on testnet. Nothing is
signed. The lab confirms faucet payments in batches; the coins show after
its next block and a sync.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset` | string | yes | `btc`, `lbtc`, or the ticker, faucet name or asset id of an asset in `TestServer.faucet.assets` (any case) |

Returns: `{txid, asset (the faucet's name for it), network
("bitcoin-regtest" | "liquid-regtest"), amount_sat: u64, address,
ticker, precision: u8, asset_id: string?}`. Errors, tagged:

| Tag | When |
|---|---|
| `FAUCET_UNAVAILABLE:` | no test server joined; the active network is not the lab's regtest (testnet included); the faucet does not pay that asset (an older lab: `btc` and `lbtc` only) or pays nothing; the wallet has no side on that chain; the faucet answered 404/405/421/501, 5xx (its node refused) or something unreadable. Checked before the wallet is opened where possible. |
| `FAUCET_RATE_LIMITED:` | 429: a limit is reached (per client, per address, the lab's budget); the text gives the faucet's reason and `Try again in N seconds.` from `Retry-After`, else `Try again later.` |
| `FAUCET_REFUSED:` | 400 or another 4xx, or `ok: false`: the faucet's reason, printable and at most 240 characters |
| `FAUCET_UNREACHABLE:` | no answer: connection refused, timeout, redirect, oversize answer |

## Vault

### `vault_status`

Params: none. Returns: `{initialized: bool, unlocked: bool, state: "none" |
"locked" | "unlocked", needs_migration: bool, plaintext_seed_wallets:
usize}`. `needs_migration` is true when recovery phrases are stored in
plaintext (an install that predates the vault): the host should require a
passphrase before anything else. Errors: the common ones.

### `setup_vault`

Create the vault, migrate any plaintext registry into it and shred the
plaintext files. Leaves the vault unlocked. Argon2id runs with the
production parameters (≥ 64 MiB): expect it to take a noticeable moment.

| Param | Type | Req. |
|---|---|---|
| `passphrase` | string | yes |

Returns: `null`. Errors: `A vault is already set up on this device. Use
unlock instead.`; `Encryption setup failed, nothing was changed: …`.

### `unlock_vault`

| Param | Type | Req. |
|---|---|---|
| `passphrase` | string | yes |

Returns: `null`; the registry is loaded. Errors: `No vault is set up on this
device`; wrong passphrase (the vault's error message); a registry that fails
to decrypt or parse (the session stays locked).

### `unlock_vault_with_key`

Unlock from the key a previous `export_vault_key` returned (the biometric
path: no passphrase, no Argon2id).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `key_hex` | string | yes | 64 hex characters |

Returns: `null`. Errors: `No vault is set up on this device`; `Vault key
must be 64 hex characters (32 bytes), got N`; `Vault key is not valid hex`;
`The stored vault key does not match this vault — unlock with your
passphrase`.

### `export_vault_key`

Params: none. Returns: `{key_hex: string}`, the unlocked vault key. Treat the
response as a secret: store it only in a platform keystore and wipe it.
Errors: `No vault is set up on this device`; `Vault is locked — unlock with
your passphrase before exporting its key`.

### `lock_vault`

Drop the key and every decrypted secret and close the open wallet. Params:
none. Returns: `null`. Errors: the common ones.

### `verify_vault_passphrase`

Prove the passphrase without changing the session (the gate in front of a
seed reveal). Five wrong tries lock it for 60 seconds.

| Param | Type | Req. |
|---|---|---|
| `passphrase` | string | yes |

Returns: `null`. Errors: `No vault is set up on this device`; `Wrong app
password — N attempts left`; `Too many wrong attempts — locked for 60s`;
`Too many wrong attempts — try again in Ns`.

### `verify_vault_key`

The stored-key twin of `verify_vault_passphrase`; not throttled.

| Param | Type | Req. |
|---|---|---|
| `key_hex` | string | yes |

Returns: `null`. Errors: as `unlock_vault_with_key`, ending in `— confirm
with your passphrase`.

## Wallets and keys

### `list_wallets`

Reloads the registry from disk, then lists it. Params: none. Returns:
`[WalletSummary]`. Errors: vault locked; registry read errors.

### `generate_mnemonic`

| Param | Type | Req. | Notes |
|---|---|---|---|
| `word_count` | usize | yes | 12 or 24 |

Returns: `[string]`, the words. A secret: never log it. Errors: `… word
count must be 12 or 24, got N`.

### `create_wallet`

A software single-sig wallet (BIP84 on Bitcoin; optionally a Liquid side
from the same phrase).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `name` | string | yes | |
| `mnemonic` | string | yes | space-separated BIP39 phrase |
| `liquid` | bool | no | default `false` |

Returns: **WalletSummary**. Errors: vault locked; `Set an app password first
— Templar will not store a recovery phrase on this computer unencrypted
(Settings → Security).` when no vault exists; invalid mnemonic.

### `create_multisig_wallet`

An M-of-N multisig (P2WSH, BIP48 keys), optionally with a Liquid side
(BIP87 keys, shared blinding key).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `name` | string | yes | |
| `required_sigs` | usize | yes | M |
| `total_signers` | usize | yes | N |
| `cosigner_xpubs` | [string] | yes | `[fingerprint/path]xpub`, no wildcard |
| `local_mnemonics` | [string]? | no | phrases of the keys this device signs with; each must match one xpub; empty = watch-only coordinator |
| `local_mnemonic` | string? | no | legacy single key, used when `local_mnemonics` is absent |
| `liquid_xpubs` | [string] | no | BIP87 keys `[fp/87h/1h/0h]tpub…`, same order as `cosigner_xpubs`; empty = Bitcoin only |
| `liquid_capable_keys` | usize? | no | keys able to sign on Liquid; below M the Liquid side is refused; absent = not checked |

Returns: **WalletSummary**. Errors: vault locked; no vault while
`local_mnemonics` is non-empty; key normalization errors; a local phrase
that matches no xpub; a Liquid side below threshold.

### `repair_multisig_wallet`

Rebuild a multisig descriptor saved in a broken shape (a nested key
descriptor) from its normalized keys; same wallet, same addresses.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: **WalletSummary**. Errors: vault locked; not a multisig; a local
signing key the registry cannot rebuild (refused rather than turned
watch-only).

### `rename_wallet`

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `new_name` | string | yes |

Returns: `null`. Errors: vault locked; wallet not found.

### `delete_wallet`

Remove the wallet from the registry and its BDK database. Irreversible
for a software wallet without a backup of its phrase.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `null`. Errors: vault locked; wallet not found.

### `enable_liquid`

Add the Liquid side to a software wallet created Bitcoin-only, from its
stored phrase.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `null`. Errors: vault locked; wallet not found; not a software
wallet.

### `validate_cosigner_key`

Normalize whatever a co-signer sent (bare keyorigin key, descriptor, `h`
for hardened, SLIP-132 versions) to `[fingerprint/path]tpub…`.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `key` | string | yes | |
| `liquid` | bool | no | check as the Liquid (BIP87) key instead of BIP48 |

Returns: `{normalized: string, fingerprint: string, path: string, warning:
string?}`. `warning` is set when the key parses but is probably not the one
meant. Errors: the reason the key is unusable.

### `derive_cosigner_xpub`

| Param | Type | Req. |
|---|---|---|
| `mnemonic` | string | yes |

Returns: `string`, the BIP48 cosigner key `[fp/48'/1'/0'/2']tpub…`.
Errors: invalid mnemonic.

### `derive_liquid_cosigner_xpub`

| Param | Type | Req. |
|---|---|---|
| `mnemonic` | string | yes |

Returns: `string`, the BIP87 Liquid cosigner key `[fp/87'/1'/0']tpub…`.
Errors: invalid mnemonic.

### `get_cosigner_xpub`

`derive_cosigner_xpub` for a stored software wallet.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `string`. Errors: vault locked; wallet not found; `Only software
wallets can export a cosigner key`.

### `get_liquid_cosigner_xpub`

`derive_liquid_cosigner_xpub` for a stored software wallet.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `string`. Errors: as `get_cosigner_xpub`.

### `get_mnemonic`

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `[string]`, the recovery phrase. A secret: gate it behind
`verify_vault_passphrase` and never log it. Errors: vault locked; wallet
not found; `This wallet has no seed phrase stored on this device`.

### `get_private_key`

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `string`, the master extended private key (`tprv…`). A secret, as
above. Errors: vault locked; wallet not found; `This wallet has no private
key stored on this device`.

### `verify_backup`

Check a phrase typed back from a paper backup against the wallet, without
storing it.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `mnemonic` | string | yes |

Returns: `{matched: bool, reason: "ok" | "checksum" | "mismatch" |
"no_reference", derived_fingerprint: string, expected_fingerprint: string,
fingerprint_match: bool}`. Errors: vault locked; wallet not found.

## Open, sync and read

### `open_wallet`

Build the wallet's BDK and LWK managers. Offline.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `null`. Errors: `Wallet not found: <id>`; descriptor or database
errors.

### `sync_wallet`

*opens*, *network*. Sync both chains; one failing does not stop the
other.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `{btc: string, liquid: string}`, each `"ok"`, `"skipped"` (no
side on that chain) or `"error: <reason>"`. Errors: only when the wallet
cannot be opened. The Bitcoin server is asked without holding the engine,
so other calls go on meanwhile; if another wallet was opened (or this one
reopened) in that time, both outcomes are `"error: the wallet changed
while it was syncing; sync again"` and nothing is applied
([Bitcoin sync and the lock](ARCHITECTURE.md#bitcoin-sync-and-the-lock)). With a Liquid side it also reads the active order
book's asset registry ([Asset names](#asset-names)), best-effort and at
most every 20 s: a book without one, or out of reach, changes nothing.

### `get_wallet_summary`

*opens*. The dashboard: balances per asset and recent activity.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `{wallet_id, wallet_name, total_balance_display, sync_state:
"never" | "synced" | "partial" | "error", assets: [{asset_id, ticker,
name, amount: int, display_amount, fiat_estimate: string?, status,
utxo_count: usize, is_native: bool, precision: u8, metadata_source,
book_source: string?}], recent_activity: [{txid, direction: "incoming" |
"outgoing" | "self", chain: "bitcoin" | "liquid", amount, ticker,
timestamp: int, confirmations: u32, note?, counterparty?, asset_id:
string? (Liquid rows), metadata_source}], liquid_network, bitcoin_network
("bitcoin-testnet" | "bitcoin-regtest")}`. Offline: an asset the wallet
does not know is named from the cached registry ([Asset
names](#asset-names)). Errors: the common ones.

### `get_wallet_info`

*opens*. Keys and descriptors (public).

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `{id, name, network ("Testnet" | "Regtest": the Bitcoin network
the wallet runs on now), master_fingerprint, derivation_path,
script_type, xpub, receive_descriptor, change_descriptor,
multipath_descriptor: string?, liquid_descriptor: string?,
master_blinding_key: string?, has_seed: bool, has_passphrase: bool,
last_backup_at: int?, cosigner_keys: [string], required_sigs: u32?,
local_fingerprints: [string], liquid_network}`. Errors: the common ones.

### `generate_receive_address`

*opens*. Offline.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset` | string | yes | `LBTC`, `L-BTC` or `liquid` for Liquid; anything else is Bitcoin |
| `fresh` | bool | no | `true` advances the index; default: the current unused address |

Both chains alike: without `fresh`, the last address handed out while it
has received nothing, else the next unused one; with `fresh`, the one after
it, even when the current one never received. On Liquid the advanced index
is saved under the data directory (`<network>/revealed_external/`) and
every sync scans at least up to it.

Returns: **AddressInfo**. Errors: the chain's side is missing.

### `list_previous_addresses`

*opens*. External addresses that have received funds, from the wallet's
whole synced history: on Liquid every address that received an output of
any asset (`received_sats` counts L-BTC only).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset` | string | yes | as `generate_receive_address` |
| `fresh` | bool | no | ignored |

Returns: `[AddressInfo]`. Errors: the chain's side is missing.

### `list_activity`

*opens*. Both chains, from the last sync.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `[{txid, direction, chain, amount, ticker, timestamp: int,
confirmations: u32, fee: string?, fee_sats: int?, fee_rate: f64?, vsize:
int, is_replaceable: bool, can_rbf: bool, can_cpfp: bool, can_cancel: bool,
fee_bump_unavailable_reason: string?, note?, counterparty?,
fiat_estimate?, asset_id: string? (Liquid rows), metadata_source,
payjoin: bool}]`. `payjoin` is true on the Bitcoin row of a transaction
that is the final one of a `completed` payjoin session of this wallet,
sent ([`payjoin_finish`](#payjoin_finish)) or received
([Payjoin receive](#payjoin-receive-bip-77)), also after the session is
forgotten; false otherwise and on Liquid rows.
A payjoin also spends the other party's coins, so it is never replaced or
cancelled: its row has `can_rbf` and `can_cancel` false. `can_cpfp`
follows the usual rule (true while it is unconfirmed and this wallet has
a spendable output of it, its change), and then
`fee_bump_unavailable_reason` is null as for any transaction a child can
speed up. With no such output it reads `This transaction is a payjoin: it
also spends the other party's coins, so only a child transaction (CPFP) can
speed it up, and no spendable output of this wallet is available`.
Errors: the common ones.

### `get_balance_history`

*opens*. Points for a balance chart, from the last sync.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `{points: [{ts: int, btc_sats: int, lbtc_sats: int}], btc_sats:
int, lbtc_sats: int, has_bitcoin: bool, has_liquid: bool}`. Errors: the
common ones.

## Coins

### `list_utxos`

*opens*.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `chain` | string | yes | `liquid` (any case) for Liquid; anything else is Bitcoin |

Returns: `[{outpoint, amount: int, display_amount, confirmations: u32,
state: "available" | "frozen" | "dusty" | "unconfirmed", label?, address?,
ticker?, asset_id?, metadata_source, reserved: bool}]`. `reserved` is true
on a Bitcoin coin an open payjoin session holds ([Reserved
coins](#reserved-coins)): no other transaction may pick it, whatever
`state` says; always false on Liquid. `address` is the address the coin sits on, on both
chains and in the wallet's network encoding (absent only for a script with
no address form): coins that share one are linked on-chain, and a host
groups them by it. Errors: the chain's side is missing.

### `set_utxos_frozen`

Freeze or unfreeze coins. A frozen coin is never spent and never signed for.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `chain` | string | yes | `btc` / `bitcoin` or `liquid` / `lbtc` / `l-btc` (any case) |
| `outpoints` | [string] | yes | |
| `frozen` | bool | yes | |

Returns: `null`. Errors: vault locked; `Unknown chain: <chain>`; malformed
outpoint; wallet not found.

### `build_consolidation_psbt`

*opens*. An unsigned PSBT spending exactly the given coins to one fresh
address of the wallet. Sign with `sign_psbt`, send with
`broadcast_signed_psbt`.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `outpoints` | [string] | yes | |
| `chain` | string | yes | Bitcoin only (`BTC`) |
| `fee_rate` | f32 | yes | sat/vB |

Returns: `string`, the PSBT. Errors: Liquid chain; frozen or unknown coins;
fee rate out of range.

### `consolidate_utxos`

*opens*, *network*. The one-shot form: build, sign with the software key,
broadcast. Params as `build_consolidation_psbt`. Returns: `string`, the
txid. Errors: as above, plus signing and broadcast errors.

## Sending

### `preview_transaction`

*opens*. Build the transaction and report it, without signing.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset_id` | string | yes | `BTC` for Bitcoin; otherwise the Liquid asset id |
| `fee_rate` | f32 | yes | sat/vB, Bitcoin only (Liquid uses a flat fee) |
| `outputs` | [TxOutputSpec]? | no | the recipients; overrides `address` / `amount_sats` |
| `address` | string | no | legacy single recipient |
| `amount_sats` | int | no | legacy single amount |
| `utxos` | [string]? | no | coins to spend (manual coin control); absent = automatic |
| `payjoin_uri` | string | no | **[payjoin]** the URI this payment is for; see below |

With `payjoin_uri`, the preview also answers
`payjoin_fee_allowance_sats`: the most the receiver may take from this
wallet's change toward the fee of the input it adds if it joins, i.e. the
`fee_allowance_sats` that [`payjoin_start`](#payjoin_start) offers for this
same build (same coins, same fee rate). A host shows it before any
signature ("if they join: fee up to +N sats"). It is a number only when
the URI reads on this network, has a `pj` endpoint that has not expired,
pays an address that is not this wallet's, and the payment is exactly one
recipient, not MAX, paying that address the URI's amount (if it names
one) on `BTC`; `0` when the build has no change. Otherwise it is null,
and a `payjoin_uri` that does not fit, or does not parse, changes nothing
else: the preview never fails because of it. Without the `payjoin`
feature the parameter is ignored and the key is always null.

Returns: **TxPreview**. Errors: `No outputs given`; `Every output needs an
address`; `Every output needs a non-zero amount (or MAX)`; `Only one output
can send the maximum`; `MAX resolves to zero — …`; fee rate outside
0.1–1000 sat/vB; insufficient funds; frozen coins requested; on Liquid, a
non-L-BTC payment while coins are frozen.

### `send_transaction`

*opens*, *network*. Build, sign with the keys on this device, broadcast.
Params as `preview_transaction`.

Returns: `string`, the txid, or a **Partial send** object when more
signatures are needed. Errors: as `preview_transaction`, plus signing and
broadcast errors.

### `preview_fee_bump`

*opens*. Build (not sign) a replacement or child transaction for a
Bitcoin transaction of this wallet.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `txid` | string | yes | |
| `action` | string | yes | `speed_up` \| `cancel` |
| `method` | string | no | `auto` (default) \| `rbf` \| `cpfp`; ignored for `cancel` |
| `fee_rate` | f32 | yes | new rate, sat/vB |

Returns: `{method: "rbf" | "cpfp" | "cancel", original_txid, psbt_base64,
old_fee_sats: int, old_fee_rate: f64, old_vsize: int, new_fee_sats: int,
new_fee_rate: f64, new_vsize: int, extra_fee_sats: int,
effective_fee_rate: f64, total_fee_sats: int}`. Sign the PSBT with
`sign_psbt`. Errors: `Invalid transaction id: …`; `This transaction cannot
be sped up with RBF or CPFP`; the reason RBF / CPFP / cancel is not
possible; `PAYJOIN_RESERVED` for an RBF or cancel of a transaction whose
output an open payjoin session's Original spends; `This transaction is a
payjoin: it also spends the other party's coins, so only a child
transaction (CPFP) can speed it up` for `cancel` or method `rbf` on a
completed payjoin. On a payjoin `auto` means CPFP; the child spends this wallet's
change of it, an ordinary coin once the session is `completed`.

### `build_unsigned_psbt`

*opens*. Bitcoin only: the unsigned PSBT for an air-gap or external signer.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset_id` | string | no | empty, `BTC` or `bitcoin`; a Liquid id is refused |
| `fee_rate` | f32 | yes | |
| `outputs`, `address`, `amount_sats`, `utxos` | | no | as `preview_transaction` |

Returns: `string`, the PSBT. Errors: `LIQUID_HW_UNSUPPORTED: …`; as
`preview_transaction`.

### `broadcast_signed_psbt`

*opens*, *network*. Finalize and broadcast a fully signed PSBT.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `psbt_base64` | string | yes |

Returns: `string`, the txid. Errors: not finalizable; broadcast errors.

## Payjoin send (BIP 78 / BIP 77)

**[payjoin]**: the ten methods below, absent without the feature.
Pay a payjoin URI: the receiver adds one of its own coins to the payment,
so the transaction does not show which coins are whose. This section is
the sending side; [Payjoin receive](#payjoin-receive-bip-77) is the other.
Both protocol versions: v1 (BIP 78, a `pj=` HTTPS endpoint
the receiver runs) and v2 (BIP 77, asynchronous through a directory and an
OHTTP relay). The app offers v2; v1 stays in the engine.

The flow: `parse_bitcoin_uri` → `payjoin_start` (builds and signs the
**Original**, an ordinary payment of the URI, and stores the session) →
`payjoin_step`, repeated, one network round each → `proposal_ready` →
the user reviews `proposal` → `payjoin_finish` signs and broadcasts the
payjoin. At any moment before `completed`, `payjoin_fallback` broadcasts
the Original instead: the payment always goes through. The host decides
how long to wait (the app waits as long as the session lives and sends
the Original only when the user chooses to). Once the
Original has left this device, the user may also call the payment off:
`payjoin_cancel_preview` and `payjoin_cancel` spend its coins back to the
wallet at a small fee, which voids it.

Every wallet kind can pay this way. A wallet that cannot sign alone
(multisig below threshold, air-gap, hardware) signs the Original before
`payjoin_start` (`signed_psbt`) and the proposal before `payjoin_finish`
(`signed_psbt`); a session may stay open for hours between the two.

| Tag | When |
|---|---|
| `PAYJOIN_INVALID_URI` | Not an address or `bitcoin:` URI this engine reads; a `pj` endpoint that is not HTTPS (v1, except `.onion`) or malformed; no `pj` at all (`payjoin_start`); the receiver's v2 endpoint already expired; the address is this wallet's. |
| `PAYJOIN_WRONG_NETWORK` | The address belongs to another network than the wallet's (mainnet is never accepted). |
| `PAYJOIN_AMOUNT` | No amount in the URI and none given, a zero or negative amount, or `amount_sats` contradicting the URI's. |
| `PAYJOIN_NEEDS_SIGNED_PSBT` | The wallet cannot sign alone: build the transaction, sign it elsewhere, pass it as `signed_psbt`. |
| `PAYJOIN_INVALID_PSBT` | A `signed_psbt` that is not this payment, not fully signed, spends a coin that is not an unspent coin of this wallet, pays out more than it spends, or is not the validated proposal (`payjoin_finish`) or the previewed cancellation (`payjoin_cancel`). |
| `PAYJOIN_NOT_FOUND` | No session of this wallet has that id (an id is 16 lower-case hex digits). |
| `PAYJOIN_STATE` | The session's state does not allow the call (see the table below). |
| `PAYJOIN_BUSY` | A round of this session is still running. |
| `PAYJOIN_NO_RELAY` | v2: no OHTTP relay is configured outside the directory's own domain. |
| `PAYJOIN_ORIGINAL_EXPOSED` | `payjoin_forget` after the Original was sent, before a transaction of the session was broadcast, and while no other transaction in the history spends its coins: end it with `payjoin_finish`, `payjoin_fallback` or `payjoin_cancel`. |
| `PAYJOIN_RESERVED` | A coin an open session holds, picked by hand, named by a PSBT, or under a transaction being replaced ([Reserved coins](#reserved-coins)). |

**PayjoinSession** (`PayjoinSessionDto`): `id: string`, `version: 1 | 2`,
`state` (below), `address: string` (the payee), `amount_sats: int`,
`fee_rate: f64` (sat/vB asked for the Original), `created_at: int` (Unix s),
`expires_at: int?` (v2: when the receiver stops listening; null for v1),
`endpoint: string` (scheme and host of the v1 receiver or the v2
directory; the path, which carries the receiver's secrets, is never
shown), `original_txid: string`, `original_fee_sats: int`,
`proposal_psbt: string?`, `proposal: PayjoinProposal?`, `txid: string?`
(what was broadcast: the payjoin when `completed`, the Original when
`fallback`, the cancellation when `cancelled`), `last_error: string?` (why the last round or broadcast did
not get through; the session is otherwise unchanged and the call can be
repeated), `reason: string?` (why it `failed` or `expired`, or went out
without payjoin; words, may change), `reason_code: string?` (the same as
a stable code, below; null while there is none), `original_exposed: bool` (the Original has left this device; see
`payjoin_forget`), `fee_allowance_sats: int` (the most the receiver may
take from this wallet's change toward the fee of the input it adds, BIP 78
`maxadditionalfeecontribution`; 0 without change; what
`preview_transaction` showed for the same build), `original:
PayjoinOriginal` (always present), `cancel_pending: bool` (the user asked
to call the payment off: a cancellation built by `payjoin_cancel_preview`
is kept, signed or not, and the session is not settled; false once it
settles, whichever way. The engine still allows `payjoin_fallback` and
`payjoin_finish`; a host that sends sessions by itself after a wait does
not send one with `cancel_pending: true`).

**PayjoinOriginal**: the Original as this wallet signed it, in the
proposal's shape, for the "as you signed it" side of the review:
`inputs: [PayjoinIo]` (all `is_mine: true`), `outputs: [PayjoinIo]` (the
payee's with `is_mine: false`; this wallet's change with `is_mine: true`,
`is_change: true`), `fee_sats: int` (= `original_fee_sats`: the inputs
minus the outputs).

**PayjoinProposal**: `inputs: [PayjoinIo]`, `outputs: [PayjoinIo]`,
`receiver_inputs: int`, `fee_sats: int` (of the payjoin),
`fee_delta_sats: int` (`fee_sats` minus the Original's fee),
`amount_sats: int` (what leaves this wallet: its inputs minus the outputs
that pay it back, i.e. the payment plus the fee share it pays).
**PayjoinIo** is a **TxIo** with `is_mine: bool` (an input that is this
wallet's coin, an output that pays this wallet).

**Reason codes** (`reason_code`). Hosts match these; `reason` says the
same in words. The first cause recorded stays, so a session that failed
and then fell back keeps the failure's code; `spent_elsewhere` alone
replaces an earlier one (the session can then only be forgotten).

| Code | Set when | State |
|---|---|---|
| `proposal_rejected` | the receiver's answer was not an acceptable proposal: malformed, or refused by the crate's BIP 78 checklist or the wallet's own checks | `failed` |
| `receiver_error` | the receiver or its directory answered with a protocol error (a BIP 78 error, well known or not; a refused post; a non-2xx v1 answer), or its endpoint cannot be used | `failed` |
| `receiver_closed` | the receiver closed the v2 session | `failed` |
| `expired` | the receiver's v2 expiry passed before its proposal came | `expired` |
| `original_seen` | the Original turned up in the wallet's history while the session was open: the receiver, or someone holding it, broadcast it | `fallback` |
| `spent_elsewhere` | another transaction of this wallet spent a coin of the Original | `failed` |
| `user` | `payjoin_fallback` with `cause: "user"`, when no code was set before | `fallback` |
| `timeout` | `payjoin_fallback` with `cause: "timeout"`, when no code was set before | `fallback` |
| `cancelled` | `payjoin_cancel` voided the Original, when no code was set before | `cancelled` |

A round that does not get through sets `last_error`, never a code. A
`completed` session has no code; a `fallback` without one went out by
`payjoin_fallback` without a `cause`. A `cancelled` session overturned by
the history (below) takes `original_seen` (`fallback`) or no code
(`completed`) in place of its own.

| State | Meaning | `step` | `finish` | `fallback` | `forget` | `cancel` |
|---|---|---|---|---|---|---|
| `created` | Original signed and stored; v2: not yet posted; v1: no answer yet | sends | `PAYJOIN_STATE` | broadcasts the Original | yes until a round was sent, then `PAYJOIN_ORIGINAL_EXPOSED` | once a round was sent (before: `PAYJOIN_STATE`, forget it) |
| `waiting` | v2: Original posted, polling for the proposal | polls | `PAYJOIN_STATE` | broadcasts the Original | `PAYJOIN_ORIGINAL_EXPOSED` | yes |
| `proposal_ready` | a proposal passed every check | no-op | signs, broadcasts | broadcasts the Original | `PAYJOIN_ORIGINAL_EXPOSED` | yes |
| `completed` | the payjoin was broadcast | no-op | answers its `txid` | `PAYJOIN_STATE` | yes | `PAYJOIN_STATE` |
| `fallback` | the Original was broadcast | no-op | `PAYJOIN_STATE` | answers its `txid` | yes | `PAYJOIN_STATE` |
| `failed` | the receiver refused or sent a proposal that failed a check; or a coin of the Original was spent by another transaction | no-op | `PAYJOIN_STATE` | broadcasts the Original (spent elsewhere: `PAYJOIN_STATE`) | if never sent, or spent elsewhere | if sent (spent elsewhere: `PAYJOIN_STATE`) |
| `expired` | v2: the receiver's expiry passed before its proposal came | no-op | `PAYJOIN_STATE` | broadcasts the Original | only if never sent | if sent |
| `cancelled` | a transaction spending the Original's coins back to this wallet was broadcast | no-op | `PAYJOIN_STATE` | `PAYJOIN_STATE` | yes | answers its `txid` |

`cancel` is `payjoin_cancel_preview`, then `payjoin_cancel`.

Each row is the state *after* the history check below; `step`,
`finish`, `fallback` and `forget` run it first.

### How a session ends

Only this wallet can sign for the Original's coins, so the wallet's own
history (as of its last sync, `sync_wallet`) says how a session ended
even when an answer was lost: a transaction spending one of those coins
is the Original, the payjoin (the session's `proposal_psbt`, signed), or
one of the session's cancellations, or another transaction of this
wallet. `payjoin_step`, `payjoin_finish`, `payjoin_fallback`,
`payjoin_forget`, `payjoin_cancel_preview` and `payjoin_cancel` look
first, on any session that is neither `completed` nor `fallback`, and
record what they find without broadcasting anything:

| The history shows | The session becomes | Then `step` | `finish` | `fallback` | `forget` |
|---|---|---|---|---|---|
| nothing | (unchanged) | as in the table above | as above | as above | as above |
| the Original | `fallback`, `txid` = `original_txid` | no-op | `PAYJOIN_STATE` (it is a fallback) | answers that `txid` | yes |
| the payjoin | `completed`, `txid` = the payjoin's | no-op | answers that `txid` | `PAYJOIN_STATE` | yes |
| a cancellation the session signed (a broadcast whose answer was lost) | `cancelled`, `txid` = the cancellation's | no-op | `PAYJOIN_STATE` | `PAYJOIN_STATE` | yes |
| another transaction spending a coin of the Original | `failed`, `reason` names the coin and the txid | no-op | `PAYJOIN_STATE` | `PAYJOIN_STATE` | yes: neither the payjoin nor the Original can ever confirm |

On a `cancelled` session only a confirmed transaction counts: the
Original confirmed makes it `fallback` (`original_seen`, `txid` =
`original_txid`), the payjoin confirmed `completed`; anything
unconfirmed leaves it `cancelled` (an Original still listed is the entry
the cancellation outbid).

When several transactions spend those coins (a mempool entry the last
sync has not dropped yet), a confirmed one wins, then a cancellation, the
Original, the payjoin, another. The ways out, in short:

- **The payjoin goes out**: `payjoin_finish` → `completed`. If its answer
  was lost, `payjoin_finish` again: the node's "already known" counts as
  success, and once synced the history settles it without a broadcast.
- **The Original goes out**: `payjoin_fallback` (the app when the user chooses), or
  the receiver broadcasts it; either way `fallback`.
- **Neither can**: another transaction took a coin; once the history
  shows it, `payjoin_forget`.
- **Called off after it was sent**: `payjoin_cancel_preview`, then
  `payjoin_cancel` → `cancelled`; the coins come back minus a small fee.
- **Nothing was sent yet** (`original_exposed: false`): `payjoin_forget`.

Until one of these, the session holds its coins and
`payjoin_forget` answers `PAYJOIN_ORIGINAL_EXPOSED`.

### Reserved coins

From `payjoin_start` until the session is `completed`, `fallback` or
forgotten, the inputs of its Original are **reserved**: the receiver may
still broadcast the Original (or, once signed, the payjoin), so no other
transaction of this wallet may spend them. A receive session holds the
one coin it adds the same way, from `request_ready` until it ends
([Payjoin receive](#payjoin-receive-bip-77)).

| States that hold their coins | States that release them |
|---|---|
| `created`, `waiting`, `proposal_ready`, `failed`, `expired` | `completed`, `fallback`, `cancelled`, and a forgotten session |

`failed` and `expired` hold their coins because the receiver may already
have the Original; they end with `payjoin_fallback` (broadcast it),
`payjoin_cancel` (void it) or, if the Original was never sent or another
transaction spent its coins, `payjoin_forget` ([How a session ends](#how-a-session-ends)). A reserved coin is not a
frozen coin: the frozen list is untouched, `list_utxos` shows `reserved`
beside `state`, and nothing needs undoing by hand.

- Automatic selection leaves reserved coins out (every Bitcoin send,
  preview, unsigned PSBT, hardware send, consolidation, fee bump, CPFP
  child, peg deposit, and `payjoin_start` itself); a wallet short only
  because of them says so (`… coins held by an open payjoin session are
  left out …`).
- A reserved coin picked by hand (`utxos`, consolidation `outpoints`), or
  spent by a PSBT handed to `sign_psbt`, `sign_psbt_hw`,
  `broadcast_signed_psbt` or `payjoin_start` (`signed_psbt`), is refused
  with `PAYJOIN_RESERVED: coin <outpoint> is held by payjoin session
  <id>; …`. So is replacing (RBF, cancel) a transaction whose output an
  Original spends; `list_activity` shows no RBF or cancel for it.
- Exempt: the session's own `payjoin_finish`, `payjoin_fallback` and
  `payjoin_cancel`, and signing (not broadcasting) the `proposal_psbt` of
  a `proposal_ready` session or the `psbt` of its previewed cancellation
  through `sign_psbt` or `sign_psbt_hw`; a receive session's own proposal
  while it is `request_ready`.

The release is immediate: until the next sync the wallet still lists the
coin, now spent by the broadcast transaction, as unspent (as after any
send).

Sessions are kept per wallet and network, one file each
(`<data root>/payjoin/<wallet id>/<id>.json`; see
[Storage](ARCHITECTURE.md#storage)), and are removed with the wallet by
`delete_wallet`.

### `parse_bitcoin_uri`

**[payjoin]**. Read an address or a BIP 21 `bitcoin:` URI. Offline; no
wallet needed, only the network: the address must belong to the engine's
Bitcoin network (testnet, or regtest beside a lab's regtest).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `uri` | string | yes | a plain address, or `bitcoin:<address>?amount=…&label=…&message=…&pj=…&pjos=…` |

Returns: `{address, amount_sats: int?, label: string?, message: string?,
payjoin: {version: 1 | 2, endpoint, expires_at: int?,
output_substitution: bool}?}`. `payjoin` is null for a plain address or a
URI without `pj`; `output_substitution` is false when the URI says
`pjos=0` (the receiver may then not change its own output). Errors:
`PAYJOIN_INVALID_URI`, `PAYJOIN_WRONG_NETWORK`, `PAYJOIN_AMOUNT` (zero).

### `payjoin_start`

**[payjoin]**, *opens*. Build and sign the Original, check it, store the
session (before answering) and return it in state `created`. Offline:
nothing is sent until `payjoin_step`.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `uri` | string | yes | must carry `pj` |
| `fee_rate` | f32 | yes | sat/vB of the Original; the payjoin may not pay less |
| `amount_sats` | int | no | required when the URI has no amount; refused when it differs from it |
| `utxos` | [string]? | no | coin control for the Original, as `send_transaction` |
| `signed_psbt` | string | no | an Original signed elsewhere; then `utxos` is ignored |

Without `signed_psbt` the Original is built like `send_transaction`
(frozen coins left out, RBF signalled) and signed with the keys on this
device. With it, the PSBT must be fully signed (it is finalized here),
pay the URI's address exactly the amount once, and spend only unspent,
unfrozen coins of this wallet that no other session holds. The engine
offers the receiver, from the change output (the first output paying this
wallet), `fee_allowance_sats` toward the extra fee: the Original's fee
rate over its weight as the wallet predicts it once signed (73-byte
signatures, the estimate BDK picks coins with), times the heaviest of its
inputs, rounded up, at most the change, nothing without change. The same
function answers `preview_transaction`'s `payjoin_fee_allowance_sats`, so
the figure shown before signing is the one offered. `pjos=0` is honoured
in both versions.

Returns: **PayjoinSession**; its Original's coins are now reserved.
Errors: the tags above (`PAYJOIN_RESERVED` for a coin another session
holds); insufficient funds, frozen coins, fee rate (as
`send_transaction`).

### `payjoin_step`

**[payjoin]**, *opens*, *network*. One network round, then the session.
`TemplarLib::call` sends it without holding the engine: other calls go
on while it waits (see [Threading](ARCHITECTURE.md#threading)). A round
waits at most 30 s for a v1 receiver or a v2 post, 45 s for a v2 poll
(a directory holds an empty poll up to 30 s and then answers "nothing
yet").

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `id` | string | yes |

- `created`, v1: posts the Original to the receiver; its answer is
  checked and the session becomes `proposal_ready` or `failed`.
- `created`, v2: posts the Original to the receiver's mailbox through an
  OHTTP relay → `waiting`.
- `waiting`: polls the directory for the proposal → `proposal_ready`,
  `failed`, or still `waiting`.
- Past `expires_at` (v2): `expired`, without any round.
- `proposal_ready` and the final states: the session as it is, nothing
  sent.
- Before any of these, the history check ([How a session
  ends](#how-a-session-ends)): the Original, the payjoin or another
  spender of its coins in the wallet's history settles the session
  without a round.

A round that does not get through (unreachable, timeout, a 5xx or 429,
a relay error) leaves the session as it was with `last_error` set; the
next v2 round tries another relay. A refusal by the receiver, a malformed
answer, or a proposal that fails a check makes it `failed` with `reason`.
The checks are the payjoin crate's (BIP 78 sender checklist) and this
wallet's own: the receiver must not add a coin of this wallet or a frozen
one, drop or change the Original's inputs, take more than the offered fee
contribution, lower the payee output without output substitution, or set
an absurd fee.

Returns: **PayjoinSession**. Errors: `PAYJOIN_NOT_FOUND`,
`PAYJOIN_BUSY`, `PAYJOIN_NO_RELAY`.

### `payjoin_finish`

**[payjoin]**, *opens*, *network*. Sign the validated proposal and
broadcast it; the session becomes `completed`.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `id` | string | yes | |
| `signed_psbt` | string | no | `proposal_psbt` signed elsewhere; absent = sign with the keys on this device |

`proposal_psbt` carries the receiver's inputs finalized and this wallet's
unsigned, with their UTXO and derivation data restored for a hardware or
air-gap signer (`sign_psbt` and `sign_psbt_hw` accept it). A
`signed_psbt` must be that same transaction. Frozen coins are refused. On
a `completed` session it answers the same `txid` again without
broadcasting; so it does when the wallet's history already has the
payjoin (a broadcast whose answer was lost), recording `completed`.

Returns: `{txid}`. Errors: `PAYJOIN_STATE` (not `proposal_ready`; or the
wallet's history has the Original, which the receiver may broadcast
while the proposal waits for signatures: the session is then recorded as
`fallback`; or another transaction spent a coin of the Original),
`PAYJOIN_BUSY`, `PAYJOIN_NEEDS_SIGNED_PSBT`, `PAYJOIN_INVALID_PSBT`,
broadcast errors (the session keeps its state and `last_error`; retry).

### `payjoin_fallback`

**[payjoin]**, *opens*, *network*. Broadcast the Original; the session
becomes `fallback`. Allowed in every state but `completed` (the payjoin
spends the same coins). Retry-safe: a node that already has the
transaction counts as success, and when the wallet's history already has
the Original (the receiver broadcast it) nothing is sent. On a `fallback`
session it answers the same `txid` again.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `id` | string | yes | |
| `cause` | string | no | `"user"` (the user chose to send without payjoin) or `"timeout"` (the host's wait ran out); null = none. Anything else is refused before anything happens. Recorded as `reason_code` only when the session has none yet: an engine-determined code (`receiver_error`, `original_seen`, …) wins. |

Returns: `{txid}`. Errors: an unknown `cause` (`unknown variant …`),
`PAYJOIN_STATE` (`completed`, including a
payjoin the history shows; or a coin of the Original spent by another
transaction), a coin of the Original frozen since, broadcast errors
(state kept, `last_error` set).

### `payjoin_cancel_preview`

**[payjoin]**, *opens*. Build the transaction that voids the Original
and keep it in the session for `payjoin_cancel`; nothing is signed or
sent, and the session's state and coins do not change. For a session
whose Original has left this device (`original_exposed: true`) and may
still confirm: `created` after a round was sent, `waiting`,
`proposal_ready`, `failed` (not `spent_elsewhere`), `expired`. The
history check runs first ([How a session ends](#how-a-session-ends)).

The cancellation spends every input of the Original, and nothing else, to
one unused internal address of this wallet that the Original does not
pay. Its fee replaces the Original on a node that already has it (the
Original signals RBF) and keeps the Original from replacing it back
(BIP 125):

- fee ≥ the Original's fee + 1 sat/vB × the cancellation's size (rule 4
  at the default incremental relay fee);
- fee ≥ ⌊the Original's fee × the cancellation's size ÷ the Original's
  size⌋ + 1, so its rate is strictly higher (rule 6);
- with `fee_rate`: fee ≥ ⌈`fee_rate` × size⌉, `fee_rate` strictly above
  the Original's rate and within 0.1–1000 sat/vB;
- then the absurd-fee guard every builder runs.

The size is the signed size the wallet's descriptors predict (from
above). A `fee_rate` above the Original's but under the floor is raised
to the floor: `fee_sats` and `fee_rate` say what it pays.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `id` | string | yes | |
| `fee_rate` | f32 | no | sat/vB; absent = `min_fee_rate` |

The session then answers `cancel_pending: true` until it settles. A new
preview replaces the kept one. Once `payjoin_cancel` has signed one (its
broadcast failed, or its answer was lost), a preview without `fee_rate`
answers that one as is (`signed: true`); with `fee_rate`, the new build
must also replace the signed one, by the same rule measured against it.

Returns: **PayjoinCancelPreview** `{fee_sats: int, fee_rate: f64
(fee_sats ÷ vsize), min_fee_rate: f64 (the least fee_rate accepted, the
floor rounded up to the hundredth), vsize: int, amount_sats: int (what
comes back to this wallet: the inputs minus the fee), address: string
(where it goes), inputs: [string] (the Original's inputs), psbt: string
(unsigned, with what a signer needs: for a wallet that cannot sign alone;
a host must not log it), signed: bool}`. Errors: `PAYJOIN_STATE` (the
Original never left this device: `payjoin_forget` ends the session at no
cost; the Original or the payjoin is in the history: the payment went
out, and the Original's Activity row offers a cancel while it can still
be replaced; a coin of the Original spent elsewhere; `completed`,
`fallback`, `cancelled`), `PAYJOIN_BUSY`, `PAYJOIN_RESERVED` (another
session holds one of the inputs), the frozen-coin error (an input frozen
since), `New fee rate must be higher than the current … sat/vB`, `Fee
rate … is outside the accepted range …`, the absurd-fee error.

### `payjoin_cancel`

**[payjoin]**, *opens*, *network*. Sign the kept cancellation with the
keys on this device, or take it signed elsewhere, and broadcast it: the
session becomes `cancelled`, `txid` = the cancellation's, and its coins
are released. Same states as the preview, which must come first.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `id` | string | yes | |
| `signed_psbt` | string | no | the preview's `psbt` signed elsewhere (`sign_psbt` and `sign_psbt_hw` accept it); it must be that transaction |

The signed cancellation is written to the session before it is
broadcast. A broadcast that fails leaves the session as it was, with
`last_error` and its coins held; `payjoin_cancel` again sends the same
signed transaction without signing again (no `signed_psbt` needed). A
node that already has it counts as success. On a `cancelled` session it
answers the same `txid` again without broadcasting.

It is a race, not a deletion: until it confirms, the Original (outbid)
cannot replace it, but one already in a block wins. The history check
records that: a confirmed Original turns `cancelled` into `fallback`
(`reason_code: "original_seen"`), a confirmed payjoin into `completed`.
In `list_activity` the cancellation is an ordinary transfer to the
wallet itself, like an RBF cancel: an `outgoing` row of minus its fee,
with RBF and CPFP as for any other transaction.

Returns: `{txid}`. Errors: those of the preview; `PAYJOIN_STATE` (`no
cancellation was prepared: call payjoin_cancel_preview first`),
`PAYJOIN_NEEDS_SIGNED_PSBT` (the wallet cannot sign alone),
`PAYJOIN_INVALID_PSBT` (`signed_psbt` is not the previewed
cancellation, or cannot be finalized), broadcast errors (state kept,
`last_error` set).

### `payjoin_relays`

**[payjoin]**. The OHTTP relays a v2 round may go through and the
directory a receive link's mailbox lives at, for display (Settings).
Offline; no wallet needed; no parameters.

Returns: `{relays: [string], source: "env" | "default", directory:
string, directory_source: "env" | "default"}`. `directory` is the origin
of the directory `payjoin_receive_start` uses
(`TEMPLAR_PAYJOIN_DIRECTORY`, else `https://payjo.in`). `relays` are
origins (`scheme://host[:port]`, no path or credentials) in the
configured order; a round starts from a random one per session and skips
any on the directory's own domain. `source` follows the
[endpoint precedence](ARCHITECTURE.md#networks-and-chain-access), with the same wire
names as the `source` of `get_test_server`'s `active` servers:
`TEMPLAR_PAYJOIN_OHTTP_RELAYS` (`env`) or the built-in list (`default`);
a test-server profile and the settings name no relay.

### `payjoin_list`

**[payjoin]**, *opens*. The wallet's sessions on the current network,
newest first.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `[PayjoinSession]`.

### `payjoin_forget`

**[payjoin]**, *opens*. Delete a session's record and release its
coins. Allowed before the Original has left this device
(`original_exposed: false`), once a transaction was broadcast
(`completed`, `fallback`, including what the history check records), and
when the wallet's synced history shows a coin of the Original spent by a
transaction that is neither the Original nor the payjoin: neither can
ever confirm. Otherwise it is refused with `PAYJOIN_ORIGINAL_EXPOSED`:
the receiver holds a fully signed Original it can broadcast at any time,
so the session ends only with `payjoin_finish`, `payjoin_fallback` or
`payjoin_cancel`.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `id` | string | yes |

Returns: `null`. Errors: `PAYJOIN_NOT_FOUND`, `PAYJOIN_ORIGINAL_EXPOSED`.

## Payjoin receive (BIP 77)

**[payjoin]**: the six methods below, absent without the feature.
Receive with a payjoin link: a sender pays a `bitcoin:<address>?pj=…`
link, this wallet adds one of its own coins to the payment, and the
transaction no longer shows which coins are whose. BIP 77 (v2) only: the
link's mailbox lives at a directory, every request goes through an OHTTP
relay, and sender and receiver need not be online together. The sending
side is [Payjoin send](#payjoin-send-bip-78--bip-77).

The flow: `payjoin_receive_start` (makes the link: an address of this
wallet, a mailbox at the directory, its keys) → the host shows `uri` →
`payjoin_receive_step`, repeated, one poll each → the sender's
**Original** (an ordinary, signed payment of the link) arrives and is
checked → `request_ready` → `payjoin_receive_finish` checks the stored
proposal again, signs this wallet's coin and posts the proposal →
`proposal_sent` → the sender broadcasts the payjoin, and the next step
after a sync records `completed`. The sender's Original stays the
fallback: whatever goes wrong, `payjoin_receive_fallback` broadcasts it
and the payment arrives without payjoin (`paid_original`); a sender also
broadcasts it by itself when no proposal comes.

Only a single-signature software wallet receives this way: the engine
signs the coin it adds by itself, in `payjoin_receive_finish`, with no
further confirmation, so a host may call it as soon as a session is
`request_ready` (the app asks the user once, when the link is made).
Hardware, multisig (even with every key on this device) and policy
wallets are refused with `PAYJOIN_UNSUPPORTED_WALLET`.

The coin added is one coin of this wallet that is confirmed, a native
segwit single-key output (P2WPKH) above dust (546 sat), and neither frozen
nor held by another payjoin session; among them the payjoin crate's
privacy-preserving selection picks one, else the first. With no such coin
the link is still made (`can_contribute: false`), and the proposal is the
Original itself: the payment arrives as an ordinary one.

| Tag | When |
|---|---|
| `PAYJOIN_UNSUPPORTED_WALLET` | `payjoin_receive_start` on a hardware, multisig or policy wallet. |
| `PAYJOIN_UNREACHABLE` | `payjoin_receive_start`: no relay could fetch the directory's keys (every relay was tried once). Try again later. |
| `PAYJOIN_AMOUNT` | A zero or negative `amount_sats`. |
| `PAYJOIN_NOT_FOUND` | No receive session of this wallet has that id. |
| `PAYJOIN_STATE` | The session's state does not allow the call (see the table below), or the stored proposal no longer passes the checks before signing. |
| `PAYJOIN_BUSY` | A round of this session is still running. |
| `PAYJOIN_NO_RELAY` | No OHTTP relay is configured outside the directory's own domain. |

**PayjoinReceiveSession** (`PayjoinReceiveSessionDto`): `id: string`,
`state: string`, `address: string` (what the link pays), `amount_sats:
int?`, `label: string?` (as put in the link), `uri: string` (the link to
show; it carries the mailbox and its key: a host must not log it),
`created_at: int`, `expires_at: int` (unix seconds; a link is good for
24 hours, the payjoin crate's default), `endpoint: string` (the directory's origin),
`can_contribute: bool` (a coin could be added: when the link was made,
then whether one was added once the Original came), `original_txid:
string?`, `received_sats: int?` (what the Original pays this wallet),
`original: PayjoinOriginal?` (the Original's inputs, outputs and fee once
it came; all inputs `is_mine: false`; when the session failed on it, the
inputs' amounts and `fee_sats` are 0: unknown), `proposal:
PayjoinReceiveProposal?`, `txid: string?` (what paid: the payjoin when
`completed`, the Original when `paid_original`), `last_error: string?`,
`reason: string?`, `reason_code: string?` (below).

**PayjoinReceiveProposal**: `inputs: [PayjoinIo]` (the sender's, then
this wallet's coin with `is_mine: true`), `outputs: [PayjoinIo]`,
`fee_sats: int` (of the payjoin), `contributed: {outpoint, amount_sats:
int}?` (the coin added; null when none could be), `receive_sats: int`
(what the payjoin pays this wallet minus the coin it adds),
`fee_contribution_sats: int` (`received_sats` minus `receive_sats`: what
this wallet pays toward the fee for its coin).

**The checks.** When the Original arrives, in the payjoin crate's order:
it can be broadcast (this wallet is an interactive receiver: the user
made the link and `payjoin_receive_fallback` broadcasts the Original, so
the crate's broadcast check is assumed; the engine has no
`testmempoolaccept` over Electrum), it spends no coin of this wallet, none
of its coins was offered by an earlier Original to this wallet (the
coins are remembered per wallet, also after a session is forgotten), and
it pays this wallet. Then the coin is added and the fee set at the
Original's fee rate: this wallet pays at most its coin's weight (272 wu)
at that rate, and the sender's change pays the rest, up to what its
Original offered. Then the wallet's own check, run again right before
the signature: the proposal spends the Original's inputs and that coin,
nothing else; the Original's fee rate is at most 1000 sat/vB, the most any
builder of this wallet pays, so this wallet's share is at most 68 000 sats;
its outputs pay this wallet at least what the Original paid plus the whole
coin, minus that capped share, and never less than the coin itself (the
share never exceeds the payment); and its fee passes the absurd-fee guard
every builder runs (above 1 000 000 sats and above a tenth of what the
outputs move). A share cap above the payment and the coin together is a
refusal too. A failed check ends the session `failed`
(`proposal_failed`) with nothing signed; the Original stays available to
`payjoin_receive_fallback`. `payjoin_receive_finish`
also checks that the proposal is the one that was checked, and that the
coin is still an unspent coin of this wallet worth the same, not frozen
and not held by another session, before the key touches it; it signs
that one input only.

**Reason codes** (`reason_code`): the first cause stays, except
`spent_elsewhere`, which replaces any.

| Code | Cause | State |
|---|---|---|
| `expired` | The link expired before a sender paid it, or before the proposal left | `expired` |
| `original_rejected` | The Original failed a check: malformed, spends a coin of this wallet, offers a coin an earlier Original offered, pays this wallet nothing | `failed` |
| `proposal_failed` | The proposal could not be built (the sender's minimum fee rate, no coin could be added, the Original's fee rate above 1000 sat/vB, a fee share above the payment, an absurd fee), or failed the checks before signing | `failed` |
| `directory_error` | The directory answered an error the session cannot recover from | `failed` |
| `original_seen` | The Original is in the wallet's history: it paid without the payjoin | `paid_original` |
| `user` | `payjoin_receive_fallback` broadcast the Original | `paid_original` |
| `spent_elsewhere` | Another transaction spent a coin of the Original (neither can confirm) or this wallet's added coin (the Original still can); or the node refused the Original in `payjoin_receive_fallback` because another transaction spends its coins (the sender cancelled or paid twice: a transaction the wallet's history never shows, since it does not pay this wallet). The payjoin found in the history later still makes it `completed`, without a code | `failed` |

| State | Meaning | `payjoin_receive_step` | `payjoin_receive_finish` | `payjoin_receive_fallback` | `payjoin_receive_forget` |
|---|---|---|---|---|---|
| `waiting` | The link is out; no Original yet | polls; an Original is checked at once | `PAYJOIN_STATE` | `PAYJOIN_STATE` | yes |
| `request_ready` | The Original passed every check; the proposal waits for the signature (or its post did not get through) | no-op; posts a signed proposal whose post failed | checks, signs, posts → `proposal_sent` | broadcasts the Original | `PAYJOIN_STATE` until `expires_at` |
| `proposal_sent` | The proposal waits at the directory for the sender | no-op | answers the session | broadcasts the Original | `PAYJOIN_STATE` until `expires_at` |
| `completed` | The payjoin is in the wallet's history | no-op | answers the session | `PAYJOIN_STATE` | yes |
| `paid_original` | The Original is in the history, or was broadcast | no-op | answers the session | answers its `txid` | yes |
| `expired` | The link expired first | no-op | `PAYJOIN_STATE` | broadcasts the Original if one passed the checks | yes |
| `failed` | See `reason_code` | no-op | `PAYJOIN_STATE` | broadcasts the Original if it passed the checks and its coins are unspent | yes |

Before any of these, `payjoin_receive_step`, `_finish`, `_fallback` and
`_forget` read the wallet's synced history for a session that holds an
Original: the payjoin there records `completed`, the Original
`paid_original`, another transaction spending one of their coins
`failed` (`spent_elsewhere`). Past `expires_at`, a `waiting` or
`request_ready` session becomes `expired` without a round. Nothing is
broadcast by these checks. `payjoin_receive_list` reads the files only.

**The coin held.** From `request_ready` until the session is
`completed`, `paid_original`, `expired`, `failed` or forgotten, its added
coin is reserved ([Reserved coins](#reserved-coins)): left out of every
builder, refused when picked or named by a PSBT (`PAYJOIN_RESERVED`), and
shown `reserved: true` by `list_utxos`. The session's own proposal may be
signed.

A completed payjoin, received or sent, is also recorded beside the
sessions (`payjoins.txt`), so its `list_activity` row keeps `payjoin:
true` after the session is forgotten. Sessions are kept per wallet and
network (`<data root>/payjoin/<wallet id>/receive/<id>.json`) and removed
with the wallet.

### `payjoin_receive_start`

**[payjoin]**, *opens*, *network*. Make a link: the wallet's last unused
address (a new one when an open link already shows it), a mailbox at the
directory (`Endpoints::payjoin_directory`: `TEMPLAR_PAYJOIN_DIRECTORY`,
else `https://payjo.in`), and the directory's OHTTP keys, fetched with a
GET tunnelled through an OHTTP relay (`CONNECT`): the directory never
sees this device's address. Each relay is tried at most once, 10 s each,
under the engine lock. The directory must be an `https://` URL (a relay
cannot tunnel to a plain-HTTP one).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `amount_sats` | int | no | put in the link; the sender may still pay another amount |
| `label` | string | no | put in the link (BIP 21 `label`), trimmed and cut to 120 characters |

Returns: **PayjoinReceiveSession** in state `waiting`. Errors:
`PAYJOIN_UNSUPPORTED_WALLET`, `PAYJOIN_AMOUNT`, `PAYJOIN_UNREACHABLE`,
`PAYJOIN_NO_RELAY`, `the payjoin directory must be an https:// URL: …`.

### `payjoin_receive_step`

**[payjoin]**, *opens*, *network*. One network round, then the session.
`TemplarLib::call` sends it without holding the engine, like
`payjoin_step` ([Threading](ARCHITECTURE.md#payjoin-rounds-and-the-lock)).
A poll waits at most 45 s (a directory holds an empty poll up to 30 s),
a post 30 s.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `id` | string | yes |

- `waiting`: polls the mailbox. Nothing yet → `waiting`. The Original →
  its checks, under the lock in the same call → `request_ready` or
  `failed`. If the wallet was closed meanwhile, the Original is kept and
  checked by the next step (`last_error` says so).
- `request_ready` whose signed proposal was not posted: posts it.
- Any other state: the session after the history check, nothing sent.

A round that does not get through leaves the session as it was with
`last_error`; the next round tries another relay.

Returns: **PayjoinReceiveSession**. Errors: `PAYJOIN_NOT_FOUND`,
`PAYJOIN_BUSY`, `PAYJOIN_NO_RELAY`.

### `payjoin_receive_finish`

**[payjoin]**, *opens*, *network*. Check the stored proposal again (see
the checks above), sign this wallet's coin with the keys on this device,
and post the proposal to the directory (under the engine lock, 30 s at
most) → `proposal_sent`. A post that does not get through leaves
`request_ready` with `last_error`, already signed: `payjoin_receive_finish`
or `payjoin_receive_step` posts it again without signing again. On
`proposal_sent`, `completed` and `paid_original` it answers the session.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `id` | string | yes |

Returns: **PayjoinReceiveSession**. Errors: `PAYJOIN_STATE` (another
state; or a check before signing failed: the session is then `failed`
with `proposal_failed`), the frozen-coin error or `PAYJOIN_RESERVED` when
the coin was frozen or held since (the session waits; unfrozen, finish
goes on), `PAYJOIN_BUSY`, `PAYJOIN_NO_RELAY`, signing errors.

### `payjoin_receive_fallback`

**[payjoin]**, *opens*, *network*. Broadcast the sender's Original: the
payment arrives without payjoin; the session becomes `paid_original`
with `reason_code: "user"` unless it had a code. Allowed while the session
holds an Original that passed the checks and no other transaction spent
the sender's coins. Retry-safe; on `paid_original` it answers the same
`txid` again.

When the node refuses the Original because another transaction already
spends its coins (Bitcoin Core's `bad-txns-inputs-missingorspent` or
`missing-inputs` for one in a block; `insufficient fee` / `rejecting
replacement`, `txn-mempool-conflict` or `too many potential
replacements` for one in its mempool), the session ends `failed` with
`reason_code: "spent_elsewhere"`, its coin is released and it can be
forgotten; the call still answers the node's error. That transaction is
the sender's (a cancellation, a second payment), or, once this wallet has
signed its proposal, possibly the payjoin itself: the synced history then
makes the session `completed`. Any other broadcast error keeps the state
and sets `last_error`.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `id` | string | yes |

Returns: `{txid}`. Errors: `PAYJOIN_STATE` (`completed`; no Original
that can be broadcast; a coin of the sender's spent elsewhere),
`PAYJOIN_BUSY`, broadcast errors (state kept, `last_error` set; a refusal
for coins spent elsewhere ends the session as above).

### `payjoin_receive_list`

**[payjoin]**, *opens*. The wallet's receive sessions on the current
network, newest first. Reads the files only: no history check, no
network.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `[PayjoinReceiveSession]`.

### `payjoin_receive_forget`

**[payjoin]**, *opens*. Delete a session's record and release its coin.
Refused with `PAYJOIN_STATE` while the sender may still complete the
payjoin (`request_ready` or `proposal_sent` before `expires_at`): end it
with `payjoin_receive_fallback`, or wait. The coins its Original offered
stay remembered against replays.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `id` | string | yes |

Returns: `null`. Errors: `PAYJOIN_NOT_FOUND`, `PAYJOIN_STATE`,
`PAYJOIN_BUSY`.

## PSBT (Bitcoin co-signing)

### `inspect_psbt`

Decode a PSBT. Uses the open Bitcoin wallet, if any, to mark own inputs and
outputs; opens nothing. Output addresses are rendered on the open
wallet's network, else on the active Bitcoin network (`bcrt1…` beside a
lab's regtest).

| Param | Type | Req. |
|---|---|---|
| `psbt_base64` | string | yes |

Returns: **PsbtInspection**. Errors: not a PSBT.

### `sign_psbt`

Add this wallet's software signature(s). Refuses inputs whose previous
outputs are missing or inconsistent, and frozen coins.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `psbt_base64` | string | yes |

Returns: `string`, the signed PSBT. Errors: wallet not found; a watch-only
wallet; a frozen input; an input whose previous output is missing or
conflicting; `This wallet's key signs none of the inputs in this
transaction — …`.

### `combine_psbts`

Merge signed copies of one transaction. No wallet needed.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `psbts` | [string] | yes | the copy being handed out first |

Returns: `string`, the combined PSBT. Errors: copies of different
transactions; unreadable PSBT.

## PSET (Liquid co-signing)

All four need the wallet's Liquid side: amounts in a PSET are blinded and
only the wallet's blinding key reads them.

### `inspect_pset`

*opens*.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `pset_base64` | string | yes |

Returns: **PsetInspection**. Errors: unreadable PSET; a PSET of another
network or with keys on a mainnet path; an output whose blind proofs do not
match its commitments.

### `sign_pset`

*opens*. Add this wallet's software signature(s): a software wallet, or a
multisig's local keys. Matches on the master fingerprint in the PSET, so it
also signs PSETs built elsewhere (multisig co-signing, Templar Protocol
escrows and check PSETs).

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `pset_base64` | string | yes |

Returns: `string`, the signed PSET. Errors: `Open this wallet's Liquid side
before signing a Liquid transaction`; `PSET inspection failed: PSET doesn't
contain a fee output` and `PSET inspection failed: Multiple fee outputs`
(exactly one fee output is signed; `inspect_pset` still describes the
others); `Signing failed: refusing to sign input <n>: it is a taproot
input, …` (the wallet does not sign taproot inputs on Liquid);
`Signing failed: refusing to sign input <n>: it asks for sighash type
0x<hh>, …` (an input this wallet signs may declare no sighash type or
SIGHASH_ALL only); `Signing failed: refusing to sign input <n>: it claims a
peg-in, …` (no peg-in input is co-signed; the wallet's own claim is
`peg_claim`); `Signing failed: refusing to sign input <n>: …` when an input
this wallet signs does not name the coin the signature would spend — a
coin of this wallet that is not the one its descriptor derives at the
key's path (`… the coin it names is not the coin this wallet derives at
that path`, `… its witness_script is not the one this wallet's coin
has`, …), a P2SH-wrapped coin, a P2PKH script code as witness script, a
P2WPKH coin of another key or with a witness script, a P2WSH coin without
its witness script, any other script, no `witness_utxo`, or a
`non_witness_utxo` that disagrees with it (see [Liquid signing
checks](ARCHITECTURE.md#liquid-signing-checks)); `Refusing to sign: an output of this transaction claims
an amount or asset its commitment does not prove, …`; a frozen input; `This wallet's key lives on a device — use the device to
sign.`; a multisig holding no local key; a policy wallet; `No signature
was added — …`.

### `combine_psets`

*opens*.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `psets` | [string] | yes | signed copies of the same transaction, original included; at least two |

Returns: `string`, the combined PSET. Errors: `Combining needs at least two
signed copies of the transaction.`; LWK combine errors.

### `broadcast_pset`

*opens*, *network*. Finalize and broadcast.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `pset_base64` | string | yes |

Returns: `string`, the txid. Errors: missing signatures; broadcast errors.

## QR (BC-UR)

### `ur_psbt_encode`

| Param | Type | Req. | Notes |
|---|---|---|---|
| `psbt_base64` | string | yes | |
| `max_fragment_len` | usize | no | bytes per frame, default 100 |

Returns: `[string]`, animated `ur:crypto-psbt` frames. Errors: not base64.

### `ur_pset_encode`

| Param | Type | Req. | Notes |
|---|---|---|---|
| `pset_base64` | string | yes | |
| `max_fragment_len` | usize | no | default 100 |

Returns: `[string]`, `ur:bytes` frames (the UR registry has no PSET type).
Errors: not base64; not a PSET.

### `ur_decode_parts`

| Param | Type | Req. | Notes |
|---|---|---|---|
| `parts` | [string] | yes | every frame scanned so far, any order |

Returns: `{progress: f64, complete: bool, kind: "psbt" | "pset" |
"descriptor" | "", psbt_base64: string?, pset_base64: string?, descriptor:
string?, keyorigin: string?}`. Errors: `No QR data`; frames that are not
UR.

## Liquid assets

### `issue_asset`

*opens*, *network*. Issue an asset. On Liquid testnet submit it to the
public asset registry (unchanged). On any network, right after the
broadcast, announce it to the active order book's registry (`POST
…/api/assets` with the contract exactly as LWK hashed it, the issuance
txid and input 0), best-effort, so other wallets and the book name it.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `name` | string | yes | |
| `ticker` | string | yes | 3–24 of `A-Z a-z 0-9 . -` (LWK); an order book may accept fewer (the Templar book: 16) |
| `precision` | u8 | yes | |
| `domain` | string | testnet | the issuer's domain, for the registry proof. Required on Liquid testnet; optional on a regtest, where an absent one is the reserved `regtest.templar.test` (a domain proof means nothing on a private chain) |
| `amount_sats` | int | yes | > 0 |
| `reissuance_tokens` | int | yes | ≥ 0 |

Returns: **IssueResult**. `registry_registered` is false when the
submission did not go through (on regtest it is not attempted); publish
`proof_content` at `proof_url` and call `reregister_asset`.
`book_registered` / `book_error` report the order book's answer; a
refusal there never fails the issuance. Errors: `A domain is required to
issue an asset on Liquid testnet …`; `The amount must be a positive
number`; `The reissuance tokens cannot be negative`; `Precision must be
between 0 and 8`; build and broadcast errors.

### `reissue_asset`

*opens*, *network*.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset_id` | string | yes | |
| `amount_sats` | int | yes | > 0 |

Returns: **IssueResult**. Errors: reissuance errors (no reissuance token
in the wallet, a frozen token); as `issue_asset`.

### `burn_asset`

*opens*, *network*.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset_id` | string | yes | |
| `amount_sats` | int | yes | > 0 |

Returns: `string`, the txid. Errors: insufficient balance; as above.

### `reregister_asset`

*opens*, *network*. Submit an issued asset again: on Liquid testnet to the
public registry (as before), and on any network to the active order
book's registry. For the book, the issuance is found offline in the
wallet's own history (sync first) and the contract rebuilt from the
parameters and the wallet's issuer key must be the one the asset id
commits to; nothing is signed.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset_id` | string | yes | |
| `name` | string | yes | as issued |
| `ticker` | string | yes | as issued |
| `precision` | u8 | yes | as issued |
| `domain` | string | no | as issued; on a regtest an empty one is `regtest.templar.test` |

Returns: `{registered: bool, book_registered: bool, book_error: string?}`
(`registered` is always false on a regtest). Never an error beyond the
common ones: a watch-only wallet, an asset not issued by this wallet (`…
is not in this wallet's history …`), parameters that do not match the
issuance, or a book refusal land in `book_error`.

## Hardware, watch-only and air-gap

### `hwi_status`

Diagnostics for the hardware setup. Present in every build.

Params: none. Returns: `{hardware_supported: bool, resolved_bin: string?,
version: string?, platform: "macos" | "windows" | "linux" | "android" |
"unknown", udev_rules_installed: bool?, liquid_hw_signing: bool,
hid_device_count: usize, native_families: [string], hwi_usable: bool}`.
`udev_rules_installed` is null outside Linux. Without `hardware`:
`hardware_supported: false` and everything off. Errors: the common ones.

### `set_hwi_path`

**[hardware]**

| Param | Type | Req. |
|---|---|---|
| `path` | string | yes |

Returns: `null`. Errors: `No hwi binary at <path>`.

### `enumerate_hw_devices`

**[hardware]**, *network* (USB, through HWI). Params: none. Returns:
`[{model, fingerprint, path}]`. Errors: `HWI_MISSING: …`, `HWI_PERMISSION:
…` and the other device tags.

### `enumerate_native_devices`

**[hardware]**. Devices this build talks to in-process. Params: none.
Returns: `[{family: "ledger" | "trezor" | "coldcard" | …, model, transport:
"hid" | "serial", path, vendor_id: u16, product_id: u16, serial_number:
string?, drivable: bool}]`. Errors: device tags.

### `jade_ports`

**[hardware]**. Serial ports that may carry a Jade, without opening them.
Params: none. Returns: `[string]`. Errors: none beyond the common ones.

### `import_hw_wallet`

**[hardware]**, *network* (device). Pair a device as one wallet with a
Bitcoin side and, optionally, a Liquid side (Jade only).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `name` | string | yes | |
| `fingerprint` | string | yes | the device's master fingerprint |
| `liquid` | bool | no | also pair Liquid |

Returns: `{wallet: WalletSummary, fingerprint, device_model,
bitcoin_descriptor, liquid_descriptor: string?, liquid_error: string?,
liquid_requested: bool}`. A Liquid failure does not fail the call: the
Bitcoin wallet exists and `liquid_error` says why. Errors: vault locked;
device tags.

### `import_jade_liquid_wallet`

**[hardware]**, *network* (device). A Liquid-only wallet from a connected
Jade.

| Param | Type | Req. |
|---|---|---|
| `name` | string | yes |

Returns: **WalletSummary** (`bitcoin_enabled: false`). Errors: vault
locked; device errors.

### `add_liquid_to_wallet`

**[hardware]**, *network* (device). Pair the Liquid side onto a hardware
wallet set up Bitcoin-only.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: **WalletSummary**. Errors: vault locked; `This wallet already has
a Liquid side.`; `Only a hardware wallet can read a Liquid descriptor from
its device.`; `LIQUID_HW_UNSUPPORTED: …` for an air-gapped or non-Jade
device; device errors.

### `create_watch_only_wallet`

A wallet from public descriptors; with `airgap` it signs over QR.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `name` | string | yes | |
| `recv_desc` | string | yes | receive descriptor, or a multipath one |
| `change_desc` | string | no | |
| `liquid_ct_desc` | string | no | pairs a Liquid watch-only side |
| `airgap` | bool | no | `true` = signs via QR; `false` = no spending |

Returns: **WalletSummary**. Errors: vault locked; invalid descriptors.

### `derive_liquid_descriptor`

Present in every build. The Liquid CT descriptor matching a Bitcoin
single-sig key.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `btc_desc` | string | yes | bare xpub / tpub or a `wpkh(...)` descriptor |

Returns: `string`. Errors: unsupported descriptor.

### `get_hw_cosigner_xpub`

**[hardware]**, *network* (device). The device's BIP48 cosigner key.

| Param | Type | Req. |
|---|---|---|
| `fingerprint` | string | yes |

Returns: `string`. Errors: device tags.

### `get_jade_liquid_cosigner_xpub`

**[hardware]**, *network* (device). A Jade's BIP87 Liquid key.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `fingerprint` | string | yes | the Jade expected; empty = whichever is connected |

Returns: `string`. Errors: a different Jade; device errors.

### `verify_hw_address`

**[hardware]**, *opens*, *network* (device). Show the next receive address
on the device and return it once confirmed.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `string`. Errors: not a hardware wallet; device tags.

### `send_transaction_hw`

**[hardware]**, *opens*, *network*. Bitcoin only: build, sign on the
device, broadcast. Params as `preview_transaction` (`asset_id` empty,
`BTC` or `bitcoin`). Returns: `string`, the txid. Errors:
`LIQUID_HW_UNSUPPORTED: …`; device tags; as `send_transaction`.

### `sign_transaction_hw`

**[hardware]**, *opens*, *network* (device). As `send_transaction_hw` but
stops after signing, so a failed broadcast does not cost another approval
on the device. Returns: `string`, the signed PSBT; send it with
`broadcast_signed_psbt`. Errors: as `send_transaction_hw`.

### `sign_psbt_hw`

**[hardware]**, *network* (device). Sign any PSBT with the device whose
fingerprint is given (multisig co-signing). Uses the open wallet's public
descriptor when there is one.

| Param | Type | Req. |
|---|---|---|
| `fingerprint` | string | yes |
| `psbt_base64` | string | yes |

Returns: `string`, the signed PSBT. Errors: frozen input; device tags.

### `sign_pset_hw`

**[hardware]**, *opens*, *network* (device). Sign a PSET with a Jade;
registers a multisig on the device first.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `pset_base64` | string | yes |

Returns: `string`, the signed PSET. Errors: as `sign_pset`'s checks,
including every `Signing failed: refusing to sign input <n>: …` above (a
multisig's inputs are judged against its own descriptor, before the
device is asked to register it); `This multisig wallet has no Liquid
side.`; device errors.

## Templar Protocol

The wallet side of [CONNECTOR.md](CONNECTOR.md). HTTP to the site is the
host's job; these methods supply the keys and the checks.

### `get_protocol_escrow_xpub`

**[protocol]**. The loan key the `templar://connect` callback sends as
`escrow_xpub`: `[fp/2121h/1h/0h]tpub…` for a software wallet, the BIP87
account `[fp/87h/1h/0h]tpub…` for a Jade (plugged in and unlocked).
Does not open the wallet.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `string`. Errors: wallet not found; a non-Jade hardware wallet;
`Templar Protocol escrow keys come from a single-seed software wallet; …`
for multisig and policy wallets.

### `protocol_check_pset`

**[protocol]**. Build the unsigned check PSET of
[CONNECTOR.md §9.1](CONNECTOR.md#91-challenge-and-shape) for the site's
challenge and this wallet's loan key, on the active Liquid network. Sign it
with `sign_pset` and send it as `proof`. Does not open the wallet.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `challenge` | string | yes | the exact challenge text the site sent |

Returns: `{pset_base64, loan_key, fingerprint}` (`fingerprint` lower-case
hex). Errors: `Proof of key through a Jade is not supported yet: …`; `Only
a single-seed software wallet can prove a Templar Protocol loan key.`;
`check PSET: empty challenge`.

### `protocol_is_check_pset`

**[protocol]**. Whether a PSET is exactly the check of `challenge` for this
wallet's key on the active network ([§9.5](CONNECTOR.md#95-what-the-wallet-must-show-and-refuse)).
Recomputed here, never taken from the site.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `challenge` | string | yes |
| `pset_base64` | string | yes |

Returns: `{is_check: bool, reason: string?, loan_key_fingerprint: string}`.
A wrong shape, an unreadable PSET or an unsupported wallet is a `false`
verdict with the reason, not an error. Errors: wallet not found; an
invalid stored key.

## Peg-in / peg-out

Pegs go through the **provider** of the active network
(`get_liquid_network` → `peg_provider`):

- **native**, on the joined test server's Liquid regtest when its config
  names `"native"` with `pegin_confirmations`, `pegout_confirmations` and
  `pegout_max_sat`: the Elements peg between the lab's Bitcoin regtest and
  its Liquid regtest. Real coins, a real claim, a real federation payment.
  Needs a software wallet with Liquid (it signs with this app's keys).
- **sideswap**, on Liquid testnet when the joined test server's config
  names `"sideswap"` for testnet: SideSwap's service at
  `wss://api-testnet.sideswap.io/json-rpc-ws` (`TEMPLAR_SIDESWAP_URL`
  overrides it; `wss://` only, `ws://` on loopback). **Not a peg**: a
  custodial swap by a third party (testnet has no parent chain), on
  Bitcoin testnet3 — the chain the wallet's testnet Electrum serves.
  SideSwap gives a deposit address per order and pays out by itself; there
  is no `peg_claim`. Only the receive address, the direction and a fee
  rate are sent to SideSwap. Hosts should label these orders as SideSwap
  swaps.
- none elsewhere: Liquid testnet without such a test server, and a plain
  regtest without a test server, have no peg. `peg_quote`, `peg_start`,
  `peg_fund` and `peg_claim` then answer `PEG_UNAVAILABLE: <why>`.

Orders are kept in `peg_orders.json` and survive network switches;
`peg_status`, `peg_list` and `peg_cancel` work without a provider (an order
of another chain is read but not followed: `last_error` says which test
server it needs). Orders of the retired simulated provider still list
(`simulated: true`, `provider: "simulated"`); an open one is closed as
`expired` once, and nothing can be paid to it or claimed from it.

**Nothing is signed while polling.** `peg_status` and `peg_list` only read
the chains (*network*). Signing happens in `peg_fund` and `peg_claim`, the
steps the user confirms; like `sign_pset` they reload the registry first
(so a locked vault refuses: `Vault is locked …`), open the order's wallet
and sign with its software signers, so the Liquid signing guard (SIGHASH_ALL
only, one fee output, no taproot input, each input the coin it names) and
the frozen-coin rules apply. `peg_claim` is the only route that signs a
peg-in input, and only the claim it built for the order's own deposit,
claim index and claim script.
Each signed transaction is written to the order before its broadcast; a
retry of the same call rebroadcasts those bytes rather than paying twice.

### Peg statuses

| Status | Peg-in (native) | Peg-out (native) |
|---|---|---|
| `awaiting_deposit` | waiting for BTC at `deposit_address` (pay it with `peg_fund` or from anywhere) | waiting for `peg_fund` |
| `deposit_seen` | the deposit is in the Bitcoin mempool | the peg-out is in the Liquid mempool |
| `confirming` | the deposit has fewer than `confirmations_required` Bitcoin confirmations | the peg-out has fewer than `confirmations_required` Liquid confirmations |
| `claimable` | the order's deposit is deep enough: waiting for `peg_claim` (a payment to the address that is not the order's own leaves it in `awaiting_deposit`, listed in `deposits`) | — |
| `settling` | the claim is signed (and broadcast, or to be sent again by `peg_claim`), not yet in a block | deep enough: waiting for the federation's payment (`txid_payout` appears with it) and its first Bitcoin confirmation; a payment over the lab's hourly budget waits for its operator — the order just stays here longer |
| `completed` | the claim is in a block | the payment is in a block |
| `cancelled` | `peg_cancel` before any deposit | `peg_cancel` before `peg_fund` |
| `expired` | the federation changed before a deposit: never pay this address; or the test server reset its chains | the test server reset its chains |
| `failed` | — | — |
| `unclaimable` | (a `deposits` row only) a payment this wallet cannot claim; `note` says why | — |

SideSwap orders use the same statuses: `awaiting_deposit` (no deposit
reported), `deposit_seen` / `confirming` (SideSwap's `Detected`, with its
`detected_confs` / `total_confs` as `confirmations` /
`confirmations_required`), `settling` (`Processing`, or `Done` while the
payout does not yet count), `completed` (paid, and seen so), `cancelled`
(locally; SideSwap has no cancel), `expired` (past `expires_at` with no
deposit), `failed` (`InsufficientAmount`: the deposit does not cover
SideSwap's fees and is not paid out; `last_error` quotes SideSwap). A
payout counts only if it is new to the receive address (its history is
recorded when the order opens), not counted by another order, in a block
on the wallet's own chain view, and worth at least the quoted
`payout_expected_sats` — on Liquid, read from the wallet that owns the
receive address once it is open and synced; until then the order stays
`settling` and `last_error` says why. SideSwap's reports only move an
order forward, never replace a deposit txid the order follows, and never
fail an order whose deposit this wallet paid (the refusal is then only in
`last_error`).

`completed`, `cancelled`, `expired` and `failed` are final (a completed
native peg-in is still followed while one of its `deposits` can be
claimed). A native status can step back (`claimable` → `confirming`) if a
Bitcoin reorg makes the deposit shallower.

**Peg tags.** `PEG_UNAVAILABLE` (no provider here, or the order belongs to
another provider or chain), `PEG_NOT_READY` (the order is not where the
step needs it: no deposit yet, too few confirmations, already funded or
claimed, cancelled), `PEG_EXPIRED` (the deposit address expired),
`PEG_PROOF_REJECTED` (the deposit's merkle proof or block does not match
the wallet's own Bitcoin chain view — the claim is not built). Other
failures are plain text: limits (`Amount is below the minimum of N sats` /
`above the maximum`), bad addresses, chain servers unreachable, builder
and broadcast errors.

### `peg_quote`

| Param | Type | Req. | Notes |
|---|---|---|---|
| `direction` | string | yes | `in` \| `out` |
| `amount_sats` | u64 | yes | peg-in: the BTC deposit; peg-out: the L-BTC to peg out (what the federation pays) |

Returns: `{direction, amount_sats: u64, rate: f64, service_fee_sats: u64,
network_fee_sats: u64, receive_sats: u64, min_sats: u64, max_sats: u64,
eta_minutes: u32, simulated: bool, provider, confirmations_required: u32,
network_fee_included: bool}`. Native: `rate` 1, no service fee;
`network_fee_sats` is the estimated Liquid fee — of the claim, taken out of
the deposit (`network_fee_included: true`, `receive_sats = amount − fee`),
or of the peg-out, paid on top (`false`, `receive_sats = amount`); the
Bitcoin fee of a deposit is paid on top by whoever sends it. `min_sats`
10 000 for a peg-in and the larger of 10 000 and the lab's
`pegout_min_sat` (default 100 000: the lab never pays a smaller peg-out,
its L-BTC would be burned) for a peg-out; `max_sats` 21 million BTC for a
peg-in, the lab's `pegout_max_sat` for a peg-out. `eta_minutes` assumes nominal block
intervals (10 min Bitcoin, 1 min Liquid) over `confirmations_required`.
Reads no chain. SideSwap (*network*): its `server_status` terms —
`service_fee_sats` its percentage of the amount, `network_fee_sats` 0 for
a peg-in and, for a peg-out, the Bitcoin fee of its payout
(`peg_out_bitcoin_tx_vsize` × its fastest quoted fee rate), both taken out
(`network_fee_included: true`); `min_sats` its minimum per direction, no
maximum; `confirmations_required` 2 (nominal: each deposit's real count
comes with the order). Errors: `Unknown peg direction …`; the limits;
`PEG_UNAVAILABLE`; for SideSwap, `Peg chain access failed: SideSwap: …`
when it cannot be reached or answers out of contract.

### `peg_start`

*opens*, *network* (peg-in).

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | a software wallet with Liquid |
| `direction` | string | yes | |
| `amount_sats` | u64 | yes | |
| `payout_address` | string | yes | peg-in: a Liquid address of the active network; peg-out: a Bitcoin regtest address |

Returns: **PegOrder** in `awaiting_deposit`. A native peg-in reads the
federation from the Liquid chain and returns the deposit address with
`valid_until_liquid_height`; a native peg-out reads no chain. SideSwap
(*network*): the order is opened at SideSwap (payout: a Liquid testnet
address for a peg-in, a Bitcoin testnet address for a peg-out) and its
deposit address must be an address of the chain the deposit is paid on.
Errors: as `peg_quote`; wallet not found or not a software wallet;
`Payout address …` / `Bitcoin address of another network`; the Liquid
chain unreachable; SideSwap's refusal, e.g. `Peg chain access failed:
SideSwap: the server refused: disabled on testnet` (nothing is stored).

### `peg_fund`

*opens*, *network*. The user-confirmed signing step that pays an order's
deposit from its own wallet.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `order_id` | string | yes | |
| `fee_rate` | f32 | no | peg-in: Bitcoin sat/vB of the deposit, default 1; ignored for a peg-out |

- Peg-in: a Bitcoin payment of `deposit_expected_sats` to
  `deposit_address`, from coins that are not frozen. (The deposit may
  also be paid from elsewhere; the order follows whatever arrives.)
- Peg-out: the Liquid transaction with the peg-out output (`OP_RETURN
  <Bitcoin genesis> <payout scriptPubKey>`, explicit L-BTC), change and one
  fee output, from coins that are not frozen. The Bitcoin genesis is
  checked against the wallet's Bitcoin server first, and the signed
  transaction is checked to carry exactly that output.

- SideSwap: a plain payment of `deposit_expected_sats` to SideSwap's
  deposit address — BTC for a peg-in, L-BTC for a peg-out — after the
  order is re-read at SideSwap.

Returns: **PegOrder** in `deposit_seen` with `txid_deposit`. Errors:
`PEG_NOT_READY` (already funded, cancelled), `PEG_EXPIRED`,
`PEG_UNAVAILABLE` (no provider, a simulated order, another chain or
provider), `PEG_INSUFFICIENT_FUNDS` (the wallet cannot pay the deposit or
the peg-out and its fee: `PEG_INSUFFICIENT_FUNDS: this wallet has 0 sat of
BTC on Bitcoin regtest; the deposit and its fee need 100043 sat.` — the
chain, the asset (BTC for a peg-in, L-BTC for a peg-out), what it has and
what is needed (for L-BTC "at least"), and a note when frozen coins were
left out; both providers), the limits, other builder errors, signing and
broadcast errors, `Vault is locked …`.

### `peg_claim`

*opens*, *network*. Native peg-in only: the user-confirmed signing step
that claims a deposit once it is `claimable`.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `order_id` | string | yes | |
| `outpoint` | string | no | the deposit to claim (`txid:vout` from `deposits`); default the order's own |

A claim already signed for that deposit and not yet in a block is sent
again as is, never signed a second time; only if the node refuses it and
the deposit's block changed (a reorg) is a new claim built.

Before anything is signed the wallet reads, from its own Bitcoin Electrum
server, the deposit's height, the block hash at that height and the tip;
fetches the raw deposit and its merkle-block proof from the lab's Esplora;
and checks that the transaction pays the deposit address exactly once,
that the proof commits to it, that it is the transaction the Electrum
server listed, that the proof's block is the Electrum server's block at
that height, and that it has `confirmations_required` confirmations. The
claim spends the peg-in alone and pays everything but its fee to
`payout_address`.

Returns: **PegOrder** — in `settling` with `txid_claim` for the order's
own deposit; for another deposit, its row in `deposits` shows the claim.
Errors: `PEG_NOT_READY` (no deposit, or none of the expected amount yet
when no `outpoint` is given; an unknown `outpoint`; too few confirmations
— e.g. `PEG_NOT_READY: the deposit has 1 of the 2 Bitcoin confirmations a
claim needs.` —; a peg-out; already claimed), `PEG_UNAVAILABLE` for an
`unclaimable` deposit, `PEG_PROOF_REJECTED`, `PEG_EXPIRED` (the
federation changed), `PEG_UNAVAILABLE` (also for a SideSwap order: SideSwap
pays out by itself), signing and broadcast errors, `Vault is locked …`.

### `peg_status`

*network*.

| Param | Type | Req. |
|---|---|---|
| `order_id` | string | yes |

Returns: **PegOrder**, read from the chains first (an open order of the
active provider, or a completed native peg-in with a deposit still to
claim). A chain that cannot be read is `last_error`, not an error.
Errors: unknown order.

### `peg_list`

*network*.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `[PegOrder]`, newest first; open orders are read from the chains
as in `peg_status`.

### `peg_cancel`

| Param | Type | Req. |
|---|---|---|
| `order_id` | string | yes |

Returns: **PegOrder** in `cancelled`. A native peg-in is read from the
chain first. Errors: unknown order; `PEG_NOT_READY: this order's deposit
was signed (<txid>) and may already be on its way …` while a deposit this
wallet signed is not yet seen (either provider; `peg_fund` sends it
again); `PEG_NOT_READY: a payment already reached this order's deposit
address …` (native peg-in: claim it instead); `Order can no longer be
cancelled (status: …)` once anything was paid; `Order cannot be cancelled
now: its deposit could not be checked (…)`.

## LiquiDEX swaps

Swaps through signed LiquiDEX proposals. The order book is the joined test
server's, else the local order book service on `127.0.0.1:3210`;
`TEMPLAR_SWAP_BOOK_URL`, `TEMPLAR_SWAP_MARKETS_URL` and
`TEMPLAR_SWAP_ADMIN_URL` override single routes (see
[ARCHITECTURE.md](ARCHITECTURE.md#networks-and-chain-access); the URLs in
use are in **TestServer** `active.orderbook`). The active Liquid network is
sent with every read. Chain checks, takes and cancels go through the active
Liquid network's backend. Mainnet proposals are never signed.

A proposal made here carries, on its output leg, the optional
`blinding_nonce`: the secret the taker seals the maker's output rangeproof
with, so the maker's wallet can unblind the payment. It reveals nothing the
legs do not already reveal; proposals without it are still taken (the
maker's wallet may then not see the payment).

### `list_swaps`

*network*.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `include_unavailable` | bool | no | include taken / unavailable rows |

Returns: `[{id: u64, available: bool, receive: SwapLeg, pay: SwapLeg,
price: f64, price_display, created, verified: bool, verify_note: string?,
proposal_json, network, takeable: bool, kind}]`. A leg whose asset the
wallet or the registry knows is named their way; otherwise the row's own
display data (`metadata_source: "feed"`, `precision` from the published
amount's decimals). Errors: the book cannot be reached or parsed.

### `list_markets`

*network*. The unified market feed.

| Param | Type | Req. |
|---|---|---|
| `include_unavailable` | bool | no |

Returns: `[{id, source_id: u64, status, settlement, demo: bool, available:
bool, maker_gives: Leg, maker_wants: Leg, price_display, note, created_at:
u64, proposal_json, verified: bool, takeable: bool, block_reason:
string?}]`, where `Leg` = `{chain, network, asset_id, ticker, name,
precision: u8, amount_sats: u64, display_amount, metadata_source,
book_source: string?}`. It first reads the active order book's asset
registry, every time (best-effort; never fails the list), so an asset
registered seconds ago is already named from it: a Liquid leg the wallet
or the registry knows is named and scaled their way
(the policy asset is always `LBTC`, 8 decimals, whatever the feed says),
otherwise the feed's own values are kept, printable and bounded, with
`metadata_source: "feed"`. Rows with `demo: true` are display data only.
Errors: as `list_swaps`.

### `swap_verify`

| Param | Type | Req. | Notes |
|---|---|---|---|
| `proposal_json` | string | yes | |
| `deep` | bool | no | also check prevouts and unspent state on chain (*network*) |

Returns: **SwapAnalysis**. Errors: unparsable proposal.

### `swap_take_preview`

*opens*, *network*.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `proposal_json` | string | yes | |
| `fee_rate` | f32? | no | |

Returns: `{you_receive: SwapLeg, you_pay: SwapLeg, fee_sats: u64,
fee_display, change: [SwapLeg], analysis: SwapAnalysis}`. Errors: a
non-takeable proposal (the block reason); insufficient funds.

### `swap_take`

*opens*, *network*. Take the proposal: verify deeply, sign, broadcast.
Params as `swap_take_preview`. Returns: `string`, the txid. Errors: the
block reason; frozen coins; as above.

### `swap_make`

*opens*. Offer one UTXO's full amount for an asset. Offline: signs the
proposal and stores it; nothing is broadcast until a taker takes it.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `utxo` | string | yes | outpoint of the coin to offer |
| `want_asset_id` | string | yes | |
| `want_amount_sats` | u64 | yes | |

Returns: **MyOffer**. Errors: a frozen or unknown coin; mainnet L-BTC
asked for.

### `swap_make_prepare`

*opens*, *network*. Self-send to create a coin of exactly `amount_sats`,
for offering an amount no single coin holds.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `asset_id` | string | yes | |
| `amount_sats` | u64 | yes | |
| `fee_rate` | f32? | no | accepted and ignored (Liquid flat fee) |

Returns: `string`, the txid. Errors: `Amount must be greater than zero`;
insufficient funds; broadcast errors.

### `swap_publish`

*network*. Publish a signed proposal to the order book's public
`POST /api/offers`, which verifies it against the chain before storing it
(`TEMPLAR_SWAP_ADMIN_URL` replaces the URL, for old setups that publish
through the admin route).

| Param | Type | Req. |
|---|---|---|
| `proposal_json` | string | yes |
| `note` | string | no |

Returns: `u64`, the book's id. Errors: a proposal that fails verification
(the first failing check); `Liquid mainnet proposals cannot be published`;
the book refusing, tagged by its HTTP status (the text after the tag
includes the book's own message and may change):

| Tag | Status | Meaning |
|---|---|---|
| `BOOK_REJECTED:` | 400, 401, 413, 415, 422 | the offer or the request was refused (bad proposal, coin spent, wrong network, too large; 401: the admin route of a protected book) |
| `BOOK_PUBLISH_DISABLED:` | 403 | the book takes no public offers for this network |
| `BOOK_DUPLICATE:` | 409 | the same proposal is already in the book |
| `BOOK_RATE_LIMITED:` | 429 | too many publishes; the text says when to retry |
| `BOOK_CHAIN_UNREACHABLE:` | 503 | the book cannot verify on the chain now (or is full); nothing stored |
| `BOOK_UNAVAILABLE:` | 404, 405, other | no publish route, or another server error |
| `BOOK_UNREACHABLE:` | none | the book could not be reached |

### `list_my_offers`

*opens*. This wallet's offers on the active Liquid network, newest first
(offers stored before the network was recorded show on both); open ones get
a best-effort status refresh (*network*).

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `[MyOffer]`, each leg named now ([Asset names](#asset-names): the
wallet's own asset store first, then the registry), not as it was stored.
Errors: the store cannot be read.

### `swap_cancel`

*opens*, *network*. Cancel an open offer by spending its coin back to the
wallet (allowed even when the coin is frozen: it is the only way to stop
the signed offer).

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `offer_id` | string | yes |

Returns: `string`, the txid. Errors: `Unknown swap offer on <network>: …`
(an unknown offer, or one of the other Liquid network); a closed offer;
broadcast errors.

## Bitcoin ↔ Liquid HTLC swaps

Testnet only, software wallets with both chains. The order book service
(`active.orderbook.atomic_swaps`) coordinates the public state; keys and the maker's preimage are
derived from the seed and never sent. The five steps are *opens* and
*network*, and fail with `Cross-chain swaps v1 require Liquid testnet`, `Cross-chain
swaps v1 currently require a software wallet` or `Open a wallet with both
Bitcoin and Liquid enabled` when those conditions are not met.

The coordinator is not trusted. The terms a wallet creates or accepts
(legs, assets, amounts, payment hash, keys, timeouts) are kept locally;
fund, claim and refund rebuild both HTLCs from them and the wallet's own
key, pay and verify against the rebuilt addresses, and refuse a row that
disagrees: `The swap coordinator's record of swap N no longer matches the
terms this wallet accepted (<fields>); nothing was signed.` A maker also
refuses a taker timeout that leaves it no time to claim (`… leaves this
wallet no safe time to claim …`); other refusals: `The swap coordinator
answered for another swap`, `This swap lives on another swap coordinator;
…`, `The preimage does not match the swap's payment hash`, and for a
swap recorded before terms were kept, `… does not carry this wallet's
key; nothing was signed.`

### `atomic_swap_create`

Publish an offer.

| Param | Type | Req. | Notes |
|---|---|---|---|
| `wallet_id` | string | yes | |
| `direction` | string | yes | `btc-to-liquid` \| `liquid-to-btc` (what you offer → what you want) |
| `btc_amount_sats` | u64 | yes | |
| `liquid_asset_id` | string | yes | |
| `liquid_ticker` | string | yes | |
| `liquid_name` | string | yes | |
| `liquid_precision` | u8 | no | default 8 |
| `liquid_amount_sats` | u64 | yes | |
| `note` | string | no | |

Returns: **AtomicSwap**. Errors: `Direction must be btc-to-liquid or
liquid-to-btc`; amounts; the service refusing.

### `atomic_swap_join`

Join an offer as taker.

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |
| `offer_id` | u64 | yes |

Returns: **AtomicSwap**. Errors: `Offer is no longer open`; `This wallet
already participates in the swap`; `Maker refund window is too short;
create a fresh offer`; the service refusing.

### `atomic_swap_list`

| Param | Type | Req. |
|---|---|---|
| `wallet_id` | string | yes |

Returns: `[AtomicSwap]`, this wallet's swaps. Off Liquid testnet (a lab's
regtest, any regtest): `[]` at once — no wallet opened, no server
contacted, no stored record read. On testnet (*opens*, *network*) each
stored record is judged on its own and one record never fails the list:

| Record | Listed as |
|---|---|
| names another coordinator | `availability: "other_book"`, built from the stored terms; not contacted |
| the active coordinator's row is this wallet's swap (the accepted terms hold, or for a record without terms the row carries this wallet's key) | `live`: the coordinator's row, as before |
| 404, or the row with that id is someone else's swap | `not_on_this_book` when the record kept its terms; **left out** when it kept none (no terms: no contract to rebuild, so nothing to fund, claim or refund) |
| the row contradicts the accepted terms | `book_mismatch` (nothing would be signed against it) |
| no answer, timeout, 5xx, an unreadable answer | `book_unreachable` (terms or not: it may be live); after a connection failure the remaining records are not tried again |
| a record this engine cannot read | left out (it has no usable key index or swap id) |

A row that is not `live` has `row.status: "unavailable"`, `created_at` and
`updated_at` 0, legs from the stored terms (empty for a record without
terms), every `can_*` false and `next_action: "wait"`. Listing never
writes: no record is deleted or rewritten (one may hold the key index
needed to refund a funded HTLC), and a record that cannot be read is kept
byte for byte when the store is written by another step. Swap ids are per
coordinator: joining and saving match a record by coordinator too.

### `atomic_swap_fund`

Fund this side's HTLC. Params: `wallet_id: string`, `offer_id: u64` (both
required). Returns: **AtomicSwap**. Errors: `<role> cannot fund while swap
is <status>`; funding errors.

### `atomic_swap_claim`

Claim the other side's HTLC (the maker reveals the preimage; the taker
uses the published one). Params as `atomic_swap_fund`. Returns:
**AtomicSwap**. Errors: `<role> cannot claim while swap is <status>`;
`Maker preimage is not published`; claim errors.

### `atomic_swap_refund`

Refund this side's HTLC after its timeout. Params as `atomic_swap_fund`.
Returns: **AtomicSwap**. Errors: `Refund unlocks at Unix time N`; refund
errors.
