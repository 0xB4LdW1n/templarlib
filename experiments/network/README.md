# Bitcoin transport experiments

This workspace is separate from the shipping wallet. Its lockfile includes
Arti and Kyoto. Do not copy it into the engine or add advisory exceptions
to make it ship. The engine exposes its transport hooks only with
`experimental-transports`.

## Boundaries

Construct one `NetworkService` outside the engine lock. Its two Tokio
workers own network tasks. Prepare an Electrum or filter request under the
lock, release the lock for the blocking fetch, then reacquire it to call
`WalletManager::apply_sync`. Updates for a closed or reopened wallet are
rejected. Kyoto receives a cloned public script index and chain checkpoints.
The networking tasks never receive a wallet manager or signing keys.

- Arti reports bootstrap progress. Readiness is distinct from reachability
  of any specific Electrum server. Bootstrap times out after 120 seconds.
  Each exit can take 30 seconds. A second isolated circuit is tried only
  before a stream is established. The overall connection limit is 70 seconds.
  Electrum still checks the TLS hostname and Testnet4 genesis. Its first
  endpoint is tried over Tor, with no direct DNS or network retry.
- Direct Kyoto recovery starts from genesis or the wallet's previous
  checkpoint. It checks a 200-address lookahead even on newly imported
  wallets. No history is skipped based on an empty local database.
  `fetch_filters_with_progress` reports peer availability, header and
  filter heights. It stops on the caller's deadline. A supplied peer
  disables discovery. Regtest requires an explicit peer. While Tor is
  starting, ready or failed, direct filter requests are refused.
- The standalone demo never opens a wallet. In the unified macOS Testnet4
  build, the app runs the helper with `--session` and supplies a random
  64-character hexadecimal string on stdin. The helper reports its loopback
  port before reporting 100 percent readiness. The app supplies that same
  token to both the native engine and Flutter. Closing stdin stops all
  tunnels. HTTPS clients use CONNECT and the two Electrum clients use
  authenticated SOCKS5 with remote hostname resolution. No server name or
  wallet secrets are passed via command-line arguments. The helper sees
  destination names and port numbers. TLS terminates inside the wallet.
  The desktop helper uses temporary Arti state, so guards are not retained
  between launches. This is a local test configuration.

## Reproduce from the engine root

```sh
cargo test --locked --manifest-path experiments/network/Cargo.toml --target-dir target
cargo clippy --locked --manifest-path experiments/network/Cargo.toml --target-dir target --all-targets -- -D warnings
cargo audit --file experiments/network/Cargo.lock
```

With Bitcoin Core on PATH, run `python3 experiments/network/regtest.py`.
Alternatively set `BITCOIN_BIN` to the directory containing bitcoind and
bitcoin-cli. The script starts a temporary loopback-only regtest node with
compact filter serving. It mines a 100,000 sat payment to index 123 of a
public test vector, checks recovery, stale update rejection and reopening,
then submits a signed 40,000 sat payment and confirms its RBF replacement.
The temporary node is stopped on exit.

The following opt-in tests contact public peers with disposable data.

```sh
cargo test --locked -p templar-core live_testnet4_sync_and_reopen -- --ignored --nocapture
for test in live_tor_exit live_tor_testnet4 live_public_testnet4_filters
do
  cargo test --locked --manifest-path experiments/network/Cargo.toml --target-dir target "$test" -- --ignored --nocapture
done
```

## Observations on macOS, 2026-12-21

- The Tor Project's exit check passed. The default `blackie.c3-soft.com:57010`
  completed a fresh Testnet4 scan at height 167575 in 13.5 s directly and
  20.2 s through Tor including bootstrap. `bitcoin.stagemole.eu:5010` also
  passed both. These are individual runs, not latency guarantees. The
  [Electrum Testnet4 list](https://raw.githubusercontent.com/spesmilo/electrum/master/electrum/chains/testnet4/servers.json)
  supplied both endpoints. `mempool.space:40002` worked intermittently
  directly and timed out through Tor. Its separate HTTPS diagnostic is
  `live_tor_https_genesis`.
- Public Testnet4 filter recovery reached height 167575 in 140 s. Another
  attempt lost its peer at header 60000. A private peer is optional for
  testing. Peer availability, repeat recovery, reorgs, fee estimates and
  broadcast still need validation before exposing this as a wallet backend.
- The standalone audit reports RUSTSEC-2023-0071 and RUSTSEC-2026-0387.
  Resolve those upstream dependencies and review licenses before integrating.
  Test every network path for leaks, prove filter routing over Tor, then
  verify Android and iOS builds before enabling the controls.
