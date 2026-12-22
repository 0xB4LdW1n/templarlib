"""Exercise Kyoto against an isolated, temporary Bitcoin Core regtest node."""

import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(tmp):
    binaries = Path(os.environ.get("BITCOIN_BIN", ""))
    rpc, p2p = free_port(), free_port()
    while p2p == rpc:
        p2p = free_port()
    common = ["-regtest", f"-datadir={tmp}", f"-rpcport={rpc}"]

    def cli(*args):
        return subprocess.check_output(
            [binaries / "bitcoin-cli", *common, "-rpcclienttimeout=60", *args],
            text=True,
        ).strip()

    def mine(height):
        cli("generatetoaddress", "1", miner)
        for _ in range(100):
            index = json.loads(cli("getindexinfo")).get("basic block filter index", {})
            if index.get("best_block_height") == height:
                return
            time.sleep(0.1)
        raise TimeoutError("compact filter index did not catch up")

    node = subprocess.Popen([
        binaries / "bitcoind", *common, "-server", "-listen=1",
        f"-bind=127.0.0.1:{p2p}", f"-port={p2p}", "-connect=0", "-listenonion=0",
        "-dnsseed=0", "-discover=0", "-blockfilterindex=1", "-peerblockfilters=1",
        "-printtoconsole=0", "-persistmempool=0", "-fallbackfee=0.00002",
    ])
    try:
        cli("-rpcwait", "-rpcwaittimeout=15", "getblockcount")
        assert json.loads(cli("getblockchaininfo"))["chain"] == "regtest"
        cli("createwallet", "miner")
        miner = cli("getnewaddress")
        cli("generatetoaddress", "101", miner)
        # Independently derive index 123 from the public BIP84 fixture.
        # No earlier payment can advance the wallet's recovery window.
        fixture = ROOT / "crates/templar-core/tests/fixtures/bdk030_parity.json"
        xpub = json.loads(fixture.read_text())["software"]["pub_info"]["xpub"]
        descriptor = json.loads(cli("getdescriptorinfo", f"wpkh({xpub}/0/123)"))["descriptor"]
        deposit = json.loads(cli("deriveaddresses", descriptor))[0]
        cli("sendtoaddress", deposit, "0.001")
        mine(102)
        subprocess.run(
            ["cargo", "test", "--manifest-path", "experiments/network/Cargo.toml",
             "--target-dir", "target", "--locked", "live_local_filter_recovery",
             "--", "--ignored", "--nocapture"],
            cwd=ROOT, check=True,
            env={**os.environ, "TEMPLAR_FILTER_PEER": f"127.0.0.1:{p2p}",
                 "TEMPLAR_FILTER_RECIPIENT": miner, "TEMPLAR_FILTER_OUTPUT": tmp},
        )
        for name in ("payment", "replacement"):
            tx = (Path(tmp) / name).read_text()
            txid = cli("sendrawtransaction", tx)
            assert json.loads(cli("getrawmempool")) == [txid]
        mine(103)
        assert json.loads(cli("gettransaction", txid))["confirmations"] == 1
        print("Regtest accepted the signed payment and confirmed its RBF replacement.")
    finally:
        if node.poll() is None:
            node.terminate()
        node.wait(timeout=30)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="templar-filters-") as directory:
        run(directory)
