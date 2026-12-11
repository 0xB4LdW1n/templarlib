//! What the engine derives and builds on `bdk_wallet`, against what it
//! derived and built on BDK 0.30 for the same inputs
//! (`tests/fixtures/bdk030_parity.json`, recorded on templar-core 0.5.0).
//!
//! Where the two may differ, the test says why and checks the rule instead
//! of the bytes:
//! - the change address: BDK 0.30 took a new one for every build, even one
//!   never sent; `bdk_wallet` hands out the first unused one. The test
//!   checks the change pays an internal address of the wallet.
//! - the fee, by less than one vbyte's worth: BDK 0.30 priced a build at
//!   the rate times its size in whole vbytes (rounded up), `bdk_wallet`
//!   at the rate times its exact weight. The change (or the drained
//!   amount) takes the difference. At 1 sat/vB the fee still covers the
//!   rounded size, the minimum a node relays.
//! - the policy tree as BDK serializes it (no host sees it): its id is a
//!   hash of that serialization, and a relative timelock is now written
//!   `{"Blocks": n}`.

use std::collections::BTreeSet;
use std::str::FromStr;

use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    absolute::LockTime, Amount, NetworkKind, Psbt, Transaction, TxIn, TxOut,
};
use bdk_wallet::descriptor::policy::BuildSatisfaction;
use bdk_wallet::descriptor::ExtractPolicy;
use bdk_wallet::keys::bip39::Mnemonic;
use bdk_wallet::keys::{DerivableKey, ExtendedKey};
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::KeychainKind;
use serde_json::{json, Value};

use super::wallet::tests::{add_block, add_confirmed};
use super::wallet::WalletManager;

const MN_A: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const MN_B: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const MN_C: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const PAYEE: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const FUNDING: [u64; 3] = [100_000, 50_000, 20_000];

fn fixture() -> Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bdk030_parity.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// `[fp/path]tpub` of `mnemonic` at `path` (without `m/`).
fn origin_xpub(mnemonic: &str, path: &str) -> String {
    let secp = Secp256k1::new();
    let xkey: ExtendedKey = Mnemonic::parse(mnemonic)
        .unwrap()
        .into_extended_key()
        .unwrap();
    let m: Xpriv = xkey.into_xprv(NetworkKind::Test).unwrap();
    let derived = m
        .derive_priv(
            &secp,
            &DerivationPath::from_str(&format!("m/{path}")).unwrap(),
        )
        .unwrap();
    format!(
        "[{}/{path}]{}",
        m.fingerprint(&secp),
        Xpub::from_priv(&secp, &derived)
    )
}

fn addresses(wallet: &WalletManager, keychain: KeychainKind, n: u32) -> Vec<String> {
    (0..n)
        .map(|i| wallet.wallet.peek_address(keychain, i).address.to_string())
        .collect()
}

/// The external policy of a wallet with no keys, as BDK serializes it,
/// without its id.
fn policy(wallet: &WalletManager) -> Value {
    let secp = Secp256k1::new();
    let policy = wallet
        .wallet
        .public_descriptor(KeychainKind::External)
        .extract_policy(&SignersContainer::default(), BuildSatisfaction::None, &secp)
        .unwrap();
    without_ids(serde_json::to_value(policy).unwrap())
}

fn without_ids(mut v: Value) -> Value {
    match &mut v {
        // A relative timelock: `older(n)` in blocks, which BDK 0.30 wrote
        // as `n`.
        Value::Object(map) if map.len() == 1 && map.contains_key("Blocks") => {
            return map.remove("Blocks").unwrap();
        }
        Value::Object(map) => {
            map.remove("id");
            for item in map.values_mut() {
                *item = without_ids(item.take());
            }
        }
        Value::Array(items) => {
            for item in items {
                *item = without_ids(item.take());
            }
        }
        _ => {}
    }
    v
}

/// The software wallet on `MN_A`, funded as the recording was: one
/// transaction confirmed at height 100 paying `FUNDING[i]` to receive
/// address `i`, the tip at 200.
fn funded(dir: &std::path::Path) -> WalletManager {
    let mut mgr = WalletManager::new(dir, MN_A).unwrap();
    let output = FUNDING
        .iter()
        .map(|&value| TxOut {
            value: Amount::from_sat(value),
            // A new address each, as BDK 0.30's `AddressIndex::New` gave.
            script_pubkey: mgr
                .wallet
                .reveal_next_address(KeychainKind::External)
                .address
                .script_pubkey(),
        })
        .collect();
    let funding = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output,
    };
    add_block(&mut mgr.wallet, 200);
    add_confirmed(&mut mgr.wallet, funding, 100, 1_700_000_000);
    mgr
}

/// A build's shape with its change output (if any) set apart: the
/// recording's change address is not comparable (module docs).
fn shape(mgr: &WalletManager, tx: &Transaction) -> (Value, Option<u64>) {
    let mut inputs: Vec<String> = tx
        .input
        .iter()
        .map(|i| i.previous_output.to_string())
        .collect();
    inputs.sort();
    let funding_total: u64 = tx
        .input
        .iter()
        .map(|i| FUNDING[i.previous_output.vout as usize])
        .sum();
    let fee = funding_total - tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
    let mut change = None;
    let mut outputs: Vec<(String, u64)> = Vec::new();
    for o in &tx.output {
        let internal = mgr
            .wallet
            .derivation_of_spk(o.script_pubkey.clone())
            .is_some_and(|(k, _)| k == KeychainKind::Internal);
        if internal {
            assert!(change.is_none(), "one change output");
            change = Some(o.value.to_sat());
        } else {
            outputs.push((o.script_pubkey.to_hex_string(), o.value.to_sat()));
        }
    }
    outputs.sort();
    let shape = json!({
        "version": tx.version.0,
        "lock_time": tx.lock_time.to_consensus_u32(),
        "sequences": tx.input.iter().map(|i| i.sequence.to_consensus_u32()).collect::<BTreeSet<_>>(),
        "inputs": inputs,
        "outputs": outputs,
        "fee": fee,
    });
    (shape, change)
}

/// The recorded shape in the same form: its change is the output that
/// does not pay a script the build was asked to pay.
fn recorded(build: &Value, paid: &[String]) -> (Value, Option<u64>) {
    let mut v = build.clone();
    let mut change = None;
    let outputs: Vec<Value> = v["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| {
            let script = o[0].as_str().unwrap().to_string();
            if paid.contains(&script) {
                true
            } else {
                assert!(change.is_none(), "one change output in {build}");
                change = o[1].as_u64();
                false
            }
        })
        .cloned()
        .collect();
    v["outputs"] = json!(outputs);
    let obj = v.as_object_mut().unwrap();
    obj.remove("signed_hex");
    obj.remove("unsigned_hex");
    (v, change)
}

#[test]
fn addresses_and_descriptors_are_those_of_bdk_0_30() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();

    let sw = WalletManager::new(dir.path(), MN_A).unwrap();
    assert_eq!(
        json!(addresses(&sw, KeychainKind::External, 10)),
        f["software"]["external"]
    );
    assert_eq!(
        json!(addresses(&sw, KeychainKind::Internal, 5)),
        f["software"]["internal"]
    );
    let info = sw.pub_info.as_ref().unwrap();
    assert_eq!(
        json!({
            "xpub": info.xpub, "zpub": info.zpub, "fingerprint": info.fingerprint,
            "derivation_path": info.derivation_path, "receive_descriptor": info.receive_descriptor,
        }),
        f["software"]["pub_info"]
    );

    let keys: Vec<String> = [MN_A, MN_B, MN_C]
        .iter()
        .map(|m| origin_xpub(m, "48'/1'/0'/2'"))
        .collect();
    let ms_recv = format!("wsh(sortedmulti(2,{}/0/*))", keys.join("/0/*,"));
    let ms_change = format!("wsh(sortedmulti(2,{}/1/*))", keys.join("/1/*,"));
    assert_eq!(json!(ms_recv), f["multisig"]["receive_descriptor"]);
    assert_eq!(json!(ms_change), f["multisig"]["change_descriptor"]);
    let ms = WalletManager::from_descriptors(dir.path(), &ms_recv, &ms_change, "ms").unwrap();
    assert_eq!(
        json!(addresses(&ms, KeychainKind::External, 5)),
        f["multisig"]["external"]
    );
    assert_eq!(
        json!(addresses(&ms, KeychainKind::Internal, 5)),
        f["multisig"]["internal"]
    );
    assert_eq!(
        policy(&ms),
        without_ids(f["multisig"]["policy_external"].clone())
    );

    let wo_key = origin_xpub(MN_B, "84'/1'/0'");
    let wo_recv = format!("wpkh({wo_key}/0/*)");
    assert_eq!(json!(wo_recv), f["watch_only"]["receive_descriptor"]);
    let wo =
        WalletManager::from_descriptors(dir.path(), &wo_recv, &format!("wpkh({wo_key}/1/*)"), "wo")
            .unwrap();
    assert_eq!(
        json!(addresses(&wo, KeychainKind::External, 5)),
        f["watch_only"]["external"]
    );
    assert_eq!(
        json!(addresses(&wo, KeychainKind::Internal, 3)),
        f["watch_only"]["internal"]
    );

    let pol_recv = f["policy"]["receive_descriptor"].as_str().unwrap();
    let pol_change = f["policy"]["change_descriptor"].as_str().unwrap();
    let pol = WalletManager::from_descriptors(dir.path(), pol_recv, pol_change, "pol").unwrap();
    assert_eq!(
        json!(addresses(&pol, KeychainKind::External, 3)),
        f["policy"]["external"]
    );
    assert_eq!(
        policy(&pol),
        without_ids(f["policy"]["policy_external"].clone())
    );
}

#[test]
fn builds_are_those_of_bdk_0_30() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let mut mgr = funded(dir.path());
    let txid = f["funding"]["txid"].as_str().unwrap().to_string();
    let coin = |vout: u32| format!("{txid}:{vout}");
    let none = BTreeSet::new();
    let payee = bdk_wallet::bitcoin::Address::from_str(PAYEE)
        .unwrap()
        .assume_checked()
        .script_pubkey()
        .to_hex_string();
    // The same build but for the fee (module docs): lower by less than
    // one vbyte's worth, the difference left in the change or the drain.
    let compare =
        |name: &str, rate: f64, mgr: &WalletManager, tx: &Transaction, paid: &[String]| {
            let (mut now, change_now) = shape(mgr, tx);
            let (mut then, change_then) = recorded(&f["builds"][name], paid);
            let fee_now = now["fee"].take().as_u64().unwrap();
            let fee_then = then["fee"].take().as_u64().unwrap();
            let less = fee_then
                .checked_sub(fee_now)
                .unwrap_or_else(|| panic!("{name}: fee {fee_now}, was {fee_then}"));
            assert!(
                (less as f64) < rate.max(1.0),
                "{name}: fee {fee_now}, was {fee_then}"
            );
            match (change_now, change_then) {
                (Some(now), Some(then)) => assert_eq!(now, then + less, "{name}: the change"),
                (None, None) => {
                    let drained = |v: &mut Value| v["outputs"][0][1].take().as_u64().unwrap();
                    assert_eq!(drained(&mut now), drained(&mut then) + less, "{name}");
                }
                other => panic!("{name}: change {other:?}"),
            }
            assert_eq!(now, then, "{name}");
        };

    // One coin drained to the payee: the same bytes, signed the same.
    let mut drain = mgr
        .create_tx_multi(
            &[(PAYEE.into(), 0, true)],
            2.0,
            None,
            Some(vec![coin(1)]),
            &none,
        )
        .unwrap_or_else(|e| panic!("drain: {e}"));
    compare(
        "drain_one_r2",
        2.0,
        &mgr,
        &drain.unsigned_tx,
        std::slice::from_ref(&payee),
    );
    // The very transaction BDK 0.30 built, signed here: the same bytes
    // (RFC 6979 nonces, low-R signatures).
    let rec = &f["builds"]["drain_one_r2"];
    let then: Transaction = deserialize_hex(rec["unsigned_hex"].as_str().unwrap()).unwrap();
    assert_eq!(then.input, drain.unsigned_tx.input);
    let mut psbt = Psbt::from_unsigned_tx(then).unwrap();
    psbt.inputs = drain.inputs.clone();
    assert!(mgr.sign(&mut psbt).unwrap());
    let signed = psbt.extract_tx_unchecked_fee_rate();
    assert_eq!(json!(serialize_hex(&signed)), rec["signed_hex"]);
    assert!(mgr.sign(&mut drain).unwrap());

    for (name, amount, rate, coins) in [
        ("pay_30k_r1", 30_000, 1.0, vec![1]),
        ("pay_30k_r5_5", 30_000, 5.5, vec![1]),
        ("pay_30k_r0_1", 30_000, 0.1, vec![1]),
        ("pay_120k_r2", 120_000, 2.0, vec![0, 1]),
    ] {
        let psbt = mgr
            .create_tx_multi(
                &[(PAYEE.into(), amount, false)],
                rate,
                None,
                Some(coins.into_iter().map(coin).collect()),
                &none,
            )
            .unwrap();
        compare(
            name,
            f64::from(rate),
            &mgr,
            &psbt.unsigned_tx,
            std::slice::from_ref(&payee),
        );
    }

    let psbt = mgr
        .create_tx_multi(&[(PAYEE.into(), 0, true)], 3.0, None, None, &none)
        .unwrap();
    compare(
        "max_r3",
        3.0,
        &mgr,
        &psbt.unsigned_tx,
        std::slice::from_ref(&payee),
    );

    let psbt = mgr
        .create_tx_multi(
            &[(PAYEE.into(), 10_000, false)],
            1.0,
            Some("templar".into()),
            Some(vec![coin(2)]),
            &none,
        )
        .unwrap();
    let op_return = "6a0774656d706c6172".to_string();
    compare(
        "op_return_r1",
        1.0,
        &mgr,
        &psbt.unsigned_tx,
        &[payee.clone(), op_return],
    );

    let psbt = mgr
        .create_consolidation_tx(PAYEE, 1.5, &[coin(0), coin(1), coin(2)], &none)
        .unwrap();
    compare("consolidate_r1_5", 1.5, &mgr, &psbt.unsigned_tx, &[payee]);
}
