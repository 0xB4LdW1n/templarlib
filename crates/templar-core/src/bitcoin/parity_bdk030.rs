//! Records what BDK 0.30 derives and builds for fixed inputs, so the
//! migration to `bdk_wallet` can be checked against it
//! (`tests/fixtures/bdk030_parity.json`). Run once, on the BDK 0.30 engine:
//!
//! ```bash
//! cargo test -p templar-core --lib record_bdk030_parity -- --ignored
//! ```

use std::collections::BTreeSet;
use std::str::FromStr;

use bdk::bitcoin::bip32::{DerivationPath, ExtendedPrivKey, ExtendedPubKey};
use bdk::bitcoin::consensus::encode::serialize_hex;
use bdk::bitcoin::secp256k1::Secp256k1;
use bdk::bitcoin::{absolute::LockTime, Network, OutPoint, Transaction, TxIn, TxOut, Txid};
use bdk::database::{BatchOperations, SyncTime};
use bdk::keys::bip39::Mnemonic;
use bdk::keys::{DerivableKey, ExtendedKey};
use bdk::wallet::AddressIndex;
use bdk::{BlockTime, KeychainKind, LocalUtxo, TransactionDetails};
use serde_json::{json, Value};

use super::wallet::WalletManager;

pub(crate) const MN_A: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub(crate) const MN_B: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
pub(crate) const MN_C: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
/// BIP173 test vector, valid on testnet.
pub(crate) const PAYEE: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
pub(crate) const FUNDING: [u64; 3] = [100_000, 50_000, 20_000];
pub(crate) const FUNDING_HEIGHT: u32 = 100;
pub(crate) const TIP_HEIGHT: u32 = 200;

fn master(mnemonic: &str) -> ExtendedPrivKey {
    let xkey: ExtendedKey = Mnemonic::parse(mnemonic)
        .unwrap()
        .into_extended_key()
        .unwrap();
    xkey.into_xprv(Network::Testnet).unwrap()
}

/// `[fp/path]tpub` of `mnemonic` at `path` (without `m/`).
fn origin_xpub(mnemonic: &str, path: &str) -> String {
    let secp = Secp256k1::new();
    let m = master(mnemonic);
    let derived = m
        .derive_priv(
            &secp,
            &DerivationPath::from_str(&format!("m/{path}")).unwrap(),
        )
        .unwrap();
    format!(
        "[{}/{path}]{}",
        m.fingerprint(&secp),
        ExtendedPubKey::from_priv(&secp, &derived)
    )
}

fn addresses(wallet: &WalletManager, keychain: KeychainKind, n: u32) -> Vec<String> {
    (0..n)
        .map(|i| {
            let a = match keychain {
                KeychainKind::External => wallet.wallet.get_address(AddressIndex::Peek(i)),
                KeychainKind::Internal => wallet.wallet.get_internal_address(AddressIndex::Peek(i)),
            };
            a.unwrap().to_string()
        })
        .collect()
}

/// A software wallet on `MN_A`, funded by one transaction confirmed at
/// `FUNDING_HEIGHT` paying `FUNDING[i]` to receive address `i`, synced to
/// `TIP_HEIGHT`.
fn funded() -> (WalletManager, Txid, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mgr = WalletManager::new(dir.path(), MN_A).unwrap();
    let output = FUNDING
        .iter()
        .enumerate()
        .map(|(i, &value)| {
            // `New` also caches the script, which the builder needs to
            // recognise the coin.
            let a = mgr.wallet.get_address(AddressIndex::New).unwrap();
            assert_eq!(a.index, i as u32);
            TxOut {
                value,
                script_pubkey: a.script_pubkey(),
            }
        })
        .collect::<Vec<_>>();
    let funding = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output,
    };
    let txid = funding.txid();
    let mut db = (*mgr.wallet.database()).clone();
    db.set_tx(&TransactionDetails {
        transaction: Some(funding.clone()),
        txid,
        received: FUNDING.iter().sum(),
        sent: 0,
        fee: None,
        confirmation_time: Some(BlockTime {
            height: FUNDING_HEIGHT,
            timestamp: 1_700_000_000,
        }),
    })
    .unwrap();
    for (vout, txout) in funding.output.iter().enumerate() {
        db.set_utxo(&LocalUtxo {
            outpoint: OutPoint::new(txid, vout as u32),
            txout: txout.clone(),
            keychain: KeychainKind::External,
            is_spent: false,
        })
        .unwrap();
    }
    db.set_sync_time(SyncTime {
        block_time: BlockTime {
            height: TIP_HEIGHT,
            timestamp: 1_700_100_000,
        },
    })
    .unwrap();
    (mgr, txid, dir)
}

/// The parts of a built transaction that do not depend on BDK's random
/// output and input ordering.
fn shape(tx: &Transaction) -> Value {
    let mut inputs: Vec<String> = tx
        .input
        .iter()
        .map(|i| i.previous_output.to_string())
        .collect();
    inputs.sort();
    let mut outputs: Vec<(String, u64)> = tx
        .output
        .iter()
        .map(|o| (o.script_pubkey.to_hex_string(), o.value))
        .collect();
    outputs.sort();
    let funding_total: u64 = tx
        .input
        .iter()
        .map(|i| FUNDING[i.previous_output.vout as usize])
        .sum();
    let fee = funding_total - tx.output.iter().map(|o| o.value).sum::<u64>();
    json!({
        "version": tx.version,
        "lock_time": tx.lock_time.to_consensus_u32(),
        "sequences": tx.input.iter().map(|i| i.sequence.to_consensus_u32()).collect::<BTreeSet<_>>(),
        "inputs": inputs,
        "outputs": outputs,
        "fee": fee,
    })
}

#[test]
#[ignore = "records the BDK 0.30 parity fixture; run once on the 0.30 engine"]
fn record_bdk030_parity() {
    let none = BTreeSet::new();

    // Software wallet: addresses on both keychains.
    let dir = tempfile::tempdir().unwrap();
    let sw = WalletManager::new(dir.path(), MN_A).unwrap();
    let software = json!({
        "external": addresses(&sw, KeychainKind::External, 10),
        "internal": addresses(&sw, KeychainKind::Internal, 5),
        "pub_info": sw.pub_info.as_ref().map(|p| json!({
            "xpub": p.xpub, "zpub": p.zpub, "fingerprint": p.fingerprint,
            "derivation_path": p.derivation_path, "receive_descriptor": p.receive_descriptor,
        })),
    });

    // 2-of-3 multisig, sortedmulti, BIP48 keys.
    let keys: Vec<String> = [MN_A, MN_B, MN_C]
        .iter()
        .map(|m| origin_xpub(m, "48'/1'/0'/2'"))
        .collect();
    let ms_recv = format!("wsh(sortedmulti(2,{}/0/*))", keys.join("/0/*,"));
    let ms_change = format!("wsh(sortedmulti(2,{}/1/*))", keys.join("/1/*,"));
    let dir_ms = tempfile::tempdir().unwrap();
    let ms = WalletManager::from_descriptors(dir_ms.path(), &ms_recv, &ms_change, "ms").unwrap();
    let multisig = json!({
        "receive_descriptor": ms_recv,
        "change_descriptor": ms_change,
        "external": addresses(&ms, KeychainKind::External, 5),
        "internal": addresses(&ms, KeychainKind::Internal, 5),
        "policy_external": serde_json::to_value(
            ms.wallet.policies(KeychainKind::External).unwrap()
        ).unwrap(),
    });

    // Watch-only single key.
    let wo_key = origin_xpub(MN_B, "84'/1'/0'");
    let wo_recv = format!("wpkh({wo_key}/0/*)");
    let wo_change = format!("wpkh({wo_key}/1/*)");
    let dir_wo = tempfile::tempdir().unwrap();
    let wo = WalletManager::from_descriptors(dir_wo.path(), &wo_recv, &wo_change, "wo").unwrap();
    let watch_only = json!({
        "receive_descriptor": wo_recv,
        "external": addresses(&wo, KeychainKind::External, 5),
        "internal": addresses(&wo, KeychainKind::Internal, 3),
    });

    // A Miniscript policy wallet: the recovery template.
    use crate::policy::{
        engine::{PolicyCompiler, PolicyKeyResolver},
        fragments::PolicyKey,
        templates::PolicyTemplate,
    };
    let resolver = PolicyKeyResolver::new(vec![
        origin_xpub(MN_A, "84'/1'/0'"),
        origin_xpub(MN_C, "84'/1'/0'"),
    ]);
    let policy_keys = [0, 1].map(|i| PolicyKey::Software { mnemonic_index: i });
    let fragment = PolicyTemplate::default_recovery()
        .to_fragment(&policy_keys)
        .unwrap();
    let (pol_recv, pol_change) = PolicyCompiler::compile(&fragment, &resolver).unwrap();
    let dir_pol = tempfile::tempdir().unwrap();
    let pol =
        WalletManager::from_descriptors(dir_pol.path(), &pol_recv, &pol_change, "pol").unwrap();
    let policy = json!({
        "receive_descriptor": pol_recv,
        "change_descriptor": pol_change,
        "external": addresses(&pol, KeychainKind::External, 3),
        "policy_external": serde_json::to_value(
            pol.wallet.policies(KeychainKind::External).unwrap()
        ).unwrap(),
    });

    // Builders, on coins chosen by hand (BDK picks the rest at random).
    let (mgr, txid, _funded_dir) = funded();
    let coin = |vout: u32| format!("{txid}:{vout}");
    let mut builds = serde_json::Map::new();

    let mut drain = mgr
        .create_tx_multi(
            &[(PAYEE.into(), 0, true)],
            2.0,
            None,
            Some(vec![coin(1)]),
            &none,
        )
        .unwrap();
    let unsigned = drain.unsigned_tx.clone();
    assert!(mgr.sign(&mut drain).unwrap());
    let signed = drain.extract_tx();
    let mut v = shape(&unsigned);
    v["unsigned_hex"] = json!(serialize_hex(&unsigned));
    v["signed_hex"] = json!(serialize_hex(&signed));
    builds.insert("drain_one_r2".into(), v);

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
        builds.insert(name.into(), shape(&psbt.unsigned_tx));
    }

    let psbt = mgr
        .create_tx_multi(&[(PAYEE.into(), 0, true)], 3.0, None, None, &none)
        .unwrap();
    builds.insert("max_r3".into(), shape(&psbt.unsigned_tx));

    let psbt = mgr
        .create_tx_multi(
            &[(PAYEE.into(), 10_000, false)],
            1.0,
            Some("templar".into()),
            Some(vec![coin(2)]),
            &none,
        )
        .unwrap();
    builds.insert("op_return_r1".into(), shape(&psbt.unsigned_tx));

    let psbt = mgr
        .create_consolidation_tx(PAYEE, 1.5, &[coin(0), coin(1), coin(2)], &none)
        .unwrap();
    builds.insert("consolidate_r1_5".into(), shape(&psbt.unsigned_tx));

    let fixture = json!({
        "recorded_with": "bdk 0.30.2, templar-core 0.5.0",
        "funding": { "txid": txid.to_string(), "amounts": FUNDING,
                     "height": FUNDING_HEIGHT, "tip": TIP_HEIGHT },
        "software": software,
        "multisig": multisig,
        "watch_only": watch_only,
        "policy": policy,
        "builds": builds,
    });
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bdk030_parity.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&fixture).unwrap() + "\n",
    )
    .unwrap();
}
