//! Liquid-specific operations — send, issue, reissue, burn, registry.

use std::collections::BTreeSet;

use templar_core::liquid::assets::AssetMetadata;
use templar_core::liquid::wallet::refuse_frozen_inputs;
use templar_core::registry::{LiquidWalletConfig, WalletProfile};
use templar_core::{CoinChain, LiquidMultisigSetup, LiquidWalletManager};

use templar_core::{LiquidBackend, LiquidNetwork, Source, REGTEST_DEFAULT_POLICY_ASSET};

use crate::state::AppState;
use crate::types::{
    IssueResultDto, LiquidNetworkDto, NetChangeDto, PsetInputDto, PsetInspectionDto, PsetOutputDto,
    PsetRecipientDto, TxIoDto, TxOutputSpec, TxPreviewDto,
};
#[cfg(feature = "protocol")]
use crate::types::{ProtocolCheckDto, ProtocolCheckVerdictDto};

#[cfg(feature = "protocol")]
/// The clear message every proof route gives a Jade-backed wallet until the
/// check has been exercised on a device: Jade signs confidential inputs, and
/// the zero-value check carries an explicit one.
pub const JADE_PROOF_UNSUPPORTED: &str =
    "Proof of key through a Jade is not supported yet: the check needs a zero-value input the \
     device has not been tested with. Connect a software wallet, or sign the proof with one.";

#[cfg(feature = "protocol")]
/// The wallet's Templar Protocol loan key in keyorigin form — what the
/// `templar://connect` callback sends as `escrow_xpub`.
///
/// A software wallet derives its escrow account `[fp/2121h/1h/0h]tpub…`
/// from the seed. A Jade exports its BIP87 account `[fp/87h/1h/0h]tpub…`
/// instead (the same key its Liquid multisigs enrol), which the site
/// accepts as a loan key too; the device must be plugged in and unlocked.
/// Multisig and policy wallets have no single key to offer.
pub fn protocol_escrow_xpub(state: &AppState, wallet_id: &str) -> Result<String, String> {
    let entry = state.registry.find(wallet_id).ok_or("Wallet not found")?;
    match &entry.profile {
        WalletProfile::Software { mnemonic } => {
            templar_core::escrow_xpub_from_mnemonic(mnemonic).map_err(|e| e.to_string())
        }
        #[cfg(feature = "hardware")]
        WalletProfile::HardwareWallet {
            device_model,
            device_fingerprint,
            ..
        } if templar_core::is_jade_model(device_model) => {
            crate::handlers::hw::get_jade_liquid_cosigner_xpub(
                &state.liquid_network,
                Some(device_fingerprint),
            )
        }
        WalletProfile::HardwareWallet { .. } => Err(
            "This wallet's keys live on a device that cannot offer a Liquid loan key. Only a \
             Jade can take part in Templar Protocol loans; otherwise connect a software wallet."
                .into(),
        ),
        WalletProfile::Multisig { .. } | WalletProfile::Policy { .. } => Err(
            "Templar Protocol escrow keys come from a single-seed software wallet; this wallet \
             has no single seed to derive one from."
                .into(),
        ),
    }
}

#[cfg(feature = "protocol")]
/// The loan key a proof is built or judged with, from the registry alone:
/// a software wallet's escrow account. A Jade would have to be asked for
/// its 87h key on every call and cannot sign the check yet, so every proof
/// route gives it [`JADE_PROOF_UNSUPPORTED`] instead.
fn protocol_proof_key(state: &AppState, wallet_id: &str) -> Result<String, String> {
    let entry = state.registry.find(wallet_id).ok_or("Wallet not found")?;
    match &entry.profile {
        WalletProfile::Software { mnemonic } => {
            templar_core::escrow_xpub_from_mnemonic(mnemonic).map_err(|e| e.to_string())
        }
        WalletProfile::HardwareWallet { .. } => Err(JADE_PROOF_UNSUPPORTED.into()),
        WalletProfile::Multisig { .. } | WalletProfile::Policy { .. } => {
            Err("Only a single-seed software wallet can prove a Templar Protocol loan key.".into())
        }
    }
}

#[cfg(feature = "protocol")]
/// Builds the unsigned check PSET of docs/CONNECTOR.md §9.1 for this
/// wallet's loan key and the site's `challenge` — what a v1.1 connect signs
/// (with `sign_pset`, like any PSET naming the key) and sends as `proof`.
pub fn protocol_check_pset(
    state: &AppState,
    wallet_id: &str,
    challenge: &str,
) -> Result<ProtocolCheckDto, String> {
    let loan_key = protocol_proof_key(state, wallet_id)?;
    let pset = templar_core::check_pset(challenge, &loan_key, &state.liquid_network)
        .map_err(|e| e.to_string())?;
    let (_, fingerprint, _) =
        templar_core::loan_key_at_zero(&loan_key).map_err(|e| e.to_string())?;
    Ok(ProtocolCheckDto {
        pset_base64: LiquidWalletManager::pset_to_base64(&pset).map_err(|e| e.to_string())?,
        loan_key,
        fingerprint: fingerprint.to_string().to_lowercase(),
    })
}

#[cfg(feature = "protocol")]
/// §9.5: whether `pset_base64` is exactly the check of `challenge` for this
/// wallet's loan key on the active network — recomputed here, never taken
/// from the site. A false verdict carries the reason the review shows.
pub fn protocol_is_check_pset(
    state: &AppState,
    wallet_id: &str,
    challenge: &str,
    pset_base64: &str,
) -> Result<ProtocolCheckVerdictDto, String> {
    let loan_key = match protocol_proof_key(state, wallet_id) {
        Ok(k) => k,
        Err(reason) => {
            return Ok(ProtocolCheckVerdictDto {
                is_check: false,
                reason: Some(reason),
                loan_key_fingerprint: String::new(),
            })
        }
    };
    let (_, fingerprint, _) =
        templar_core::loan_key_at_zero(&loan_key).map_err(|e| e.to_string())?;
    let fingerprint = fingerprint.to_string().to_lowercase();
    let pset = match LiquidWalletManager::pset_from_base64(pset_base64) {
        Ok(p) => p,
        Err(e) => {
            return Ok(ProtocolCheckVerdictDto {
                is_check: false,
                reason: Some(format!("The request's PSET cannot be read: {e}")),
                loan_key_fingerprint: fingerprint,
            })
        }
    };
    let verdict =
        templar_core::check_pset_shape(&pset, challenge, &loan_key, &state.liquid_network);
    Ok(ProtocolCheckVerdictDto {
        is_check: verdict.is_ok(),
        reason: verdict.err().map(|e| e.to_string()),
        loan_key_fingerprint: fingerprint,
    })
}

/// The active Liquid network and chain backend, for the settings screen and
/// for anything that must refuse to act across networks.
pub fn network_info(state: &AppState) -> LiquidNetworkDto {
    let network = &state.liquid_network;
    // A bad `TEMPLAR_LIQUID_BACKEND` value is reported by sync; here it only
    // needs a description, so fall back to the network's natural backend.
    let (backend, source) = match state.liquid_backend() {
        Ok(r) => (r.value, r.source),
        Err(_) => (LiquidBackend::default_for(network), Source::Default),
    };
    let (peg_provider, peg_unavailable_reason) = crate::handlers::peg::provider_info(state);
    LiquidNetworkDto {
        network: network.name().to_string(),
        short_name: network.short_name().to_string(),
        policy_asset: network.policy_asset_hex(),
        backend: backend.kind().to_string(),
        backend_description: backend.describe(),
        env_locked: state.liquid_network_env_locked,
        regtest_default_policy_asset: REGTEST_DEFAULT_POLICY_ASSET.to_string(),
        backend_source: source.as_str().to_string(),
        test_server: state.test_server.as_ref().map(|p| p.base_url.clone()),
        peg_provider,
        peg_unavailable_reason,
    }
}

/// Switches the Liquid network. Closes the open wallet: the UI reopens it
/// (on the new network) and syncs.
pub fn set_network(
    state: &mut AppState,
    network: &str,
    policy_asset: Option<&str>,
) -> Result<(), String> {
    let parsed = LiquidNetwork::parse(network, policy_asset).map_err(|e| e.to_string())?;
    let network = if parsed.is_regtest() {
        // With a test server joined, regtest means the lab's regtest.
        if let Some(lab) = &state.test_server {
            let asked = policy_asset.map(str::trim).filter(|a| !a.is_empty());
            if asked.is_some_and(|a| !a.eq_ignore_ascii_case(&lab.regtest.policy_asset)) {
                return Err(format!(
                    "Liquid regtest is the test server's ({}), whose policy asset is {}. \
                     Clear the test server to use another regtest.",
                    lab.base_url, lab.regtest.policy_asset
                ));
            }
        }
        state.endpoints().regtest_network(Some(&parsed)).value
    } else {
        parsed
    };
    state.set_liquid_network(network)
}

/// A Liquid send after MAX resolution: fixed recipients plus an optional
/// LBTC drain destination (the "send MAX LBTC" output).
struct ResolvedLiquidSend {
    recipients: Vec<(String, u64, String)>,
    drain_lbtc_to: Option<String>,
}

/// Turn the wire outputs into concrete `(address, amount, asset)` triples.
///
/// Per-output `asset_id` falls back to the transaction-level asset. MAX
/// outputs resolve here: tokens get their full balance (fees are paid in
/// LBTC, so the whole token balance is spendable); LBTC MAX becomes the
/// builder's drain destination so LWK computes `balance − fee` exactly.
fn resolve_liquid_outputs(
    liq: &LiquidWalletManager,
    outputs: &[TxOutputSpec],
    default_asset: &str,
) -> Result<ResolvedLiquidSend, String> {
    let mut recipients = Vec::with_capacity(outputs.len());
    let mut drain_lbtc_to = None;

    let policy_asset = liq.policy_asset_hex();
    // Balance is only needed to resolve token MAX outputs.
    let needs_balance = outputs
        .iter()
        .any(|o| o.send_max && o.asset_id.as_deref().unwrap_or(default_asset) != policy_asset);
    let balance = if needs_balance {
        Some(liq.get_balance().map_err(|e| e.to_string())?)
    } else {
        None
    };

    for out in outputs {
        let asset = out
            .asset_id
            .clone()
            .unwrap_or_else(|| default_asset.to_string());
        if !out.send_max {
            recipients.push((out.address.clone(), out.amount_sats.max(0) as u64, asset));
            continue;
        }
        if asset == policy_asset {
            drain_lbtc_to = Some(out.address.clone());
            continue;
        }
        // Token MAX: full balance minus whatever the fixed outputs already
        // send of the same asset.
        let total = balance
            .as_ref()
            .and_then(|b| b.assets.get(&asset).copied())
            .unwrap_or(0);
        let already: u64 = outputs
            .iter()
            .filter(|o| !o.send_max && o.asset_id.as_deref().unwrap_or(default_asset) == asset)
            .map(|o| o.amount_sats.max(0) as u64)
            .sum();
        let max = total.saturating_sub(already);
        if max == 0 {
            return Err("MAX resolves to zero — no spendable balance for this asset".into());
        }
        recipients.push((out.address.clone(), max, asset));
    }

    Ok(ResolvedLiquidSend {
        recipients,
        drain_lbtc_to,
    })
}

/// Ticker and display amount for the wallet's own send preview: the
/// wallet's name first, then the active order book's registry, as the
/// dashboard shows the same asset ([`crate::handlers::asset_names`]).
fn send_display(state: &AppState, asset_id: &str, amount: u64) -> (String, String, &'static str) {
    let shown_as = crate::handlers::asset_names::display(state, asset_id);
    let display = format!("{} {}", shown_as.format(amount), shown_as.ticker);
    (shown_as.ticker, display, shown_as.source)
}

/// Ticker and precision-aware display amount from the wallet's own
/// knowledge only, for reviewing a PSET built elsewhere before signing: a
/// server's naming never reaches a signing review.
fn asset_display(state: &AppState, asset_id: &str, amount: u64) -> (String, String) {
    if state.is_policy_asset(asset_id) {
        (
            "LBTC".to_string(),
            format!("{:.8} LBTC", amount as f64 / 1e8),
        )
    } else {
        (
            state.asset_registry.ticker(asset_id).to_string(),
            state
                .asset_registry
                .format_amount_with_fallback(asset_id, amount),
        )
    }
}

/// Preview a Liquid send without broadcasting.
/// Uses LWK PSET builder + get_details for exact fee.
pub fn preview_send(
    state: &AppState,
    outputs: &[TxOutputSpec],
    default_asset: &str,
) -> Result<TxPreviewDto, String> {
    let frozen = state.frozen_on(CoinChain::Liquid);
    let liq = state.liquid.as_ref().ok_or("Liquid wallet not open")?;
    let resolved = resolve_liquid_outputs(liq, outputs, default_asset)?;
    let pset = liq
        .create_tx_multi(
            &resolved.recipients,
            resolved.drain_lbtc_to.as_deref(),
            &frozen,
        )
        .map_err(|e| e.to_string())?;
    let details = liq.inspect_pset(&pset).map_err(|e| e.to_string())?;
    let fee_sats = details.fee as i64;

    // Outputs for the review diagram — one row per external recipient, each
    // carrying its own asset. Liquid inputs stay auto-selected and blinded,
    // so only the recipient side is listed. MAX outputs (including the LBTC
    // drain) show their concrete resolved amount here.
    let out_rows: Vec<TxIoDto> = details
        .recipients
        .iter()
        .map(|r| {
            let amount = r.amount.unwrap_or(0);
            let (ticker, display, source) = match r.asset.as_deref() {
                Some(aid) => {
                    let (t, d, from) = send_display(state, aid, amount);
                    (Some(t), Some(d), Some(from.to_string()))
                }
                None => (None, None, None),
            };
            TxIoDto {
                outpoint: None,
                address: r.address.clone().unwrap_or_else(|| "(confidential)".into()),
                amount_sats: amount as i64,
                is_change: false,
                asset_id: r.asset.clone(),
                ticker,
                amount_display: display,
                metadata_source: source,
            }
        })
        .collect();

    let distinct_assets: BTreeSet<&str> = out_rows
        .iter()
        .filter_map(|o| o.asset_id.as_deref())
        .collect();
    let amount_display = if distinct_assets.len() == 1 {
        let aid = distinct_assets.iter().next().unwrap();
        let total: u64 = out_rows.iter().map(|o| o.amount_sats.max(0) as u64).sum();
        send_display(state, aid, total).1
    } else {
        format!(
            "{} outputs · {} assets",
            out_rows.len(),
            distinct_assets.len()
        )
    };

    let lbtc_out: i64 = out_rows
        .iter()
        .filter(|o| o.asset_id.as_deref() == Some(liq.policy_asset_hex().as_str()))
        .map(|o| o.amount_sats)
        .sum();
    let total_display = if lbtc_out > 0 {
        format!("{} sats total", lbtc_out + fee_sats)
    } else {
        format!("{} sats fee", fee_sats)
    };

    Ok(TxPreviewDto {
        chain: "liquid".to_string(),
        recipient_address: outputs
            .first()
            .map(|o| o.address.clone())
            .unwrap_or_default(),
        amount_display,
        fee_sats,
        fee_display: format!("{} sats", fee_sats),
        total_display,
        fee_rate: 0.0,
        vsize_est: 0,
        inputs: Vec::new(),
        outputs: out_rows,
        payjoin_fee_allowance_sats: None,
    })
}

/// Build, sign, and broadcast a Liquid send.
///
/// Returns the txid as a JSON string, except for a multisig that this app
/// cannot finish alone: that returns `{partial_pset, sigs_have, sigs_needed,
/// chain}` for the co-signing flow, mirroring what `send_bitcoin` does with a
/// PSBT.
pub fn send_liquid(
    state: &mut AppState,
    wallet_id: &str,
    outputs: &[TxOutputSpec],
    default_asset: &str,
) -> Result<serde_json::Value, String> {
    // Decide who signs before building anything: a hardware wallet has no
    // software key, and discovering that after the PSET is built would waste
    // the user's time and leave a half-finished transaction around.
    let signer = liquid_signer_for(state, wallet_id)?;
    #[cfg(feature = "hardware")]
    let network = state.liquid_network.clone();
    let frozen = state.frozen_on(CoinChain::Liquid);

    let liq = state.liquid.as_mut().ok_or("Liquid wallet not open")?;
    let resolved = resolve_liquid_outputs(liq, outputs, default_asset)?;
    let mut pset = liq
        .create_tx_multi(
            &resolved.recipients,
            resolved.drain_lbtc_to.as_deref(),
            &frozen,
        )
        .map_err(|e| e.to_string())?;

    match signer {
        LiquidSigner::Software => {
            liq.sign(&mut pset).map_err(|e| e.to_string())?;
        }
        LiquidSigner::Jade => {
            // Connect at signing time, not at wallet open: the device is
            // typically plugged in only when the user is about to spend, and
            // holding the serial port open would block Green and every other
            // Jade-aware app for the whole session.
            #[cfg(feature = "hardware")]
            {
                let jade = templar_core::JadeLiquidSigner::connect_on(&network)
                    .map_err(|e| e.to_string())?;
                jade.sign_pset(&mut pset, liq.signing_descriptor())
                    .map_err(|e| e.to_string())?;
            }
            #[cfg(not(feature = "hardware"))]
            return Err(crate::handlers::hw::HW_UNSUPPORTED.to_string());
        }
        LiquidSigner::Multisig {
            mnemonics,
            required_sigs,
        } => {
            LiquidMultisigSetup::sign_pset_with_mnemonics(
                &mut pset,
                &mnemonics,
                liq.signing_descriptor(),
            )
            .map_err(|e| e.to_string())?;
            let have = signatures_on_weakest_input(liq, &pset)?;
            if (have as usize) < required_sigs {
                // Not a failure: the transaction is built and carries whatever
                // this app could add. Hand it back so the remaining keys —
                // another app instance, a Jade, a co-signer across the room —
                // can sign it. Broadcasting is a separate, explicit step.
                let b64 = LiquidWalletManager::pset_to_base64(&pset).map_err(|e| e.to_string())?;
                return Ok(serde_json::json!({
                    "partial_pset": b64,
                    "sigs_have": have,
                    "sigs_needed": required_sigs,
                    "chain": "liquid",
                }));
            }
        }
    };

    let txid = liq.broadcast(&mut pset).map_err(|e| e.to_string())?;
    Ok(serde_json::Value::String(txid))
}

/// Which key signs this wallet's Liquid transactions.
enum LiquidSigner {
    Software,
    Jade,
    /// M-of-N: sign with every seed held here, then let the rest of the
    /// co-signers finish the PSET.
    Multisig {
        mnemonics: Vec<String>,
        required_sigs: usize,
    },
}

/// Pick the signer from the wallet's profile, and refuse the combinations that
/// cannot work.
///
/// A Liquid wallet paired with a Bitcoin-only device is the dangerous case: it
/// can derive addresses and receive, so funds arrive, but no signature can
/// ever be produced for them. That pairing is blocked at creation, and blocked
/// again here in case an older registry entry carries one.
fn liquid_signer_for(state: &AppState, wallet_id: &str) -> Result<LiquidSigner, String> {
    let entry = state.registry.find(wallet_id).ok_or("Wallet not found")?;
    match &entry.profile {
        WalletProfile::HardwareWallet { device_model, .. } => {
            if templar_core::is_jade_model(device_model) {
                Ok(LiquidSigner::Jade)
            } else {
                Err(format!(
                    "{}: {}",
                    templar_core::ERR_LIQUID_HW_UNSUPPORTED,
                    templar_core::liquid_hw_unsupported_reason()
                ))
            }
        }
        WalletProfile::Multisig {
            local_mnemonics,
            required_sigs,
            ..
        } => Ok(LiquidSigner::Multisig {
            mnemonics: local_mnemonics.clone(),
            required_sigs: *required_sigs,
        }),
        _ => Ok(LiquidSigner::Software),
    }
}

/// How many signatures the least-signed input carries — the number that has to
/// reach the threshold before a PSET can be finalized.
fn signatures_on_weakest_input(
    liq: &LiquidWalletManager,
    pset: &templar_core::Pset,
) -> Result<u32, String> {
    Ok(liq
        .inspect_pset(pset)
        .map_err(|e| e.to_string())?
        .sigs_present_min)
}

/// How many signatures this wallet needs before its PSETs can be finalized.
fn required_sigs_for(state: &AppState, wallet_id: &str) -> usize {
    match state.registry.find(wallet_id).map(|e| &e.profile) {
        Some(WalletProfile::Multisig { required_sigs, .. }) => *required_sigs,
        _ => 1,
    }
}

/// Decode a PSET and describe it: fee, where the money goes, and how close it
/// is to being spendable. The pre-signature safety check for every multi-party
/// Liquid transaction — the co-signer sees the real recipients, not a blob.
///
/// Needs the wallet open: amounts and assets in a PSET are blinded, and only a
/// wallet holding the blinding key can read them.
pub fn inspect_pset(
    state: &AppState,
    wallet_id: &str,
    pset_base64: &str,
) -> Result<PsetInspectionDto, String> {
    let liq = state.liquid.as_ref().ok_or("Liquid wallet not open")?;
    let pset = LiquidWalletManager::pset_from_base64(pset_base64).map_err(|e| e.to_string())?;
    let details = liq.inspect_pset(&pset).map_err(|e| e.to_string())?;
    // The quorum is the transaction's, not the inspecting wallet's: a
    // co-signer reading a 2-of-3 from their own single-key wallet used to be
    // told one signature was enough, and offered to finalize after theirs.
    // Read `k` off the multisig scripts this wallet is asked to sign; fall
    // back to the wallet's own threshold when the PSET does not say.
    let needed = details
        .inputs
        .iter()
        .filter(|i| i.is_ours)
        .filter_map(|i| i.threshold)
        .max()
        .map(|k| k as usize)
        .unwrap_or_else(|| required_sigs_for(state, wallet_id));

    let recipients = details
        .recipients
        .iter()
        .map(|r| {
            let (ticker, display_amount) = match (&r.asset, r.amount) {
                (Some(asset), Some(amount)) => {
                    let (t, d) = asset_display(state, asset, amount);
                    (Some(t), Some(d))
                }
                _ => (None, None),
            };
            PsetRecipientDto {
                address: r.address.clone(),
                asset_id: r.asset.clone(),
                ticker,
                amount_sats: r.amount.map(|v| v as i64),
                display_amount,
                unverified: r.unverified,
            }
        })
        .collect();

    let (_, fee_display) = asset_display(state, &liq.policy_asset_hex(), details.fee);

    let display = |asset: &Option<String>, amount: Option<u64>| match (asset, amount) {
        (Some(asset), Some(amount)) => {
            let (t, d) = asset_display(state, asset, amount);
            (Some(t), Some(d))
        }
        (Some(asset), None) => (Some(asset_display(state, asset, 0).0), None),
        _ => (None, None),
    };
    let inputs = details
        .inputs
        .iter()
        .map(|i| {
            let (ticker, display_amount) = display(&i.asset, i.amount);
            PsetInputDto {
                index: i.index,
                outpoint: i.outpoint.clone(),
                is_ours: i.is_ours,
                script_type: i.script_type.clone(),
                witness_script: i.witness_script.clone(),
                witness_script_asm: i.witness_script_asm.clone(),
                asset_id: i.asset.clone(),
                ticker,
                amount_sats: i.amount.map(|v| v as i64),
                display_amount,
                key_fingerprints: i.key_fingerprints.clone(),
                signed_by: i.signed_by.clone(),
                threshold: i.threshold,
                unverified: i.unverified,
            }
        })
        .collect();
    let outputs = details
        .outputs
        .iter()
        .map(|o| {
            let (ticker, display_amount) = display(&o.asset, o.amount);
            PsetOutputDto {
                index: o.index,
                kind: o.kind.clone(),
                script_type: o.script_type.clone(),
                address: o.address.clone(),
                asset_id: o.asset.clone(),
                ticker,
                amount_sats: o.amount.map(|v| v as i64),
                display_amount,
                unverified: o.unverified,
            }
        })
        .collect();

    let has_unverified_outputs = details.has_unverified_outputs();
    // The net effect per asset, as a sentence: the only figure a PSET cannot
    // misstate, so the review leads with it instead of raw inputs/outputs.
    let net_change_lines = details
        .net_change
        .iter()
        .filter(|(_, v)| **v != 0)
        .map(|(asset, v)| {
            let (ticker, magnitude) = asset_display(state, asset, v.unsigned_abs());
            NetChangeDto {
                asset_id: asset.clone(),
                ticker,
                amount_sats: *v,
                display_amount: format!("{}{magnitude}", if *v < 0 { "-" } else { "+" }),
            }
        })
        .collect();
    Ok(PsetInspectionDto {
        network: details.network.clone(),
        fee_sats: details.fee as i64,
        fee_display,
        recipients,
        inputs,
        outputs,
        net_change_lines,
        sigs_have: details.sigs_present_min,
        sigs_needed: needed as u32,
        signers_present: details.signers_present.clone(),
        signers_missing: details.signers_missing.clone(),
        can_finalize: !has_unverified_outputs && details.sigs_present_min as usize >= needed,
        raw_pset: pset_base64.trim().to_string(),
        has_unverified_outputs,
        net_change: details.net_change.clone(),
    })
}

/// Add this wallet's software signature(s) to a PSET. Returns the PSET back as
/// base64.
///
/// Works for a multisig holding local seeds and for a plain software wallet
/// whose key is enrolled in someone else's multisig — signing matches on the
/// master fingerprint recorded in the PSET, so the signer does not need the
/// wallet the transaction was built from.
/// The checks every Liquid signing route runs before a key touches the PSET,
/// whoever the caller is: the PSET belongs to this wallet's network and
/// derivations ([`LiquidWalletManager::inspect_pset`]), it has exactly one
/// fee output, no peg-in input, and the inputs this wallet signs ask for
/// SIGHASH_ALL only and name the coin the key's signature would spend — a
/// coin of this wallet exactly as its descriptor derives it
/// ([`templar_core::refuse_unsafe_signing`]; the signers check again) — and
/// every output it asks the key to pay says what it pays in a way the
/// commitments prove.
fn ensure_pset_signable(state: &AppState, pset_base64: &str) -> Result<(), String> {
    let liq = state
        .liquid
        .as_ref()
        .ok_or("Open this wallet's Liquid side before signing a Liquid transaction")?;
    let pset = LiquidWalletManager::pset_from_base64(pset_base64).map_err(|e| e.to_string())?;
    let details = liq.inspect_pset(&pset).map_err(|e| e.to_string())?;
    // LWK 0.9 refused these while inspecting; 0.20 describes them, so the
    // signing routes refuse them here, whoever the inputs belong to.
    templar_core::refuse_bad_fee_outputs(&pset).map_err(|e| e.to_string())?;
    liq.refuse_unsafe_signing(&pset)
        .map_err(|e| e.to_string())?;
    if details.has_unverified_outputs() {
        return Err(
            "Refusing to sign: an output of this transaction claims an amount or asset its \
             commitment does not prove, so what it really pays cannot be shown."
                .into(),
        );
    }
    Ok(())
}

pub fn sign_pset(state: &AppState, wallet_id: &str, pset_base64: &str) -> Result<String, String> {
    let entry = state.registry.find(wallet_id).ok_or("Wallet not found")?;
    let mut pset = LiquidWalletManager::pset_from_base64(pset_base64).map_err(|e| e.to_string())?;
    ensure_pset_signable(state, pset_base64)?;
    // A PSET built elsewhere may reach for a coin the user froze here.
    refuse_frozen_inputs(&pset, entry.frozen.on(CoinChain::Liquid), true)
        .map_err(|e| e.to_string())?;

    let mnemonics: Vec<String> = match &entry.profile {
        WalletProfile::Software { mnemonic } => vec![mnemonic.clone()],
        WalletProfile::Multisig {
            local_mnemonics, ..
        } => {
            if local_mnemonics.is_empty() {
                return Err(
                    "This multisig wallet holds no local key for Liquid — it can \
                            only coordinate. Sign with a wallet or Jade that holds one of \
                            the cosigner keys."
                        .into(),
                );
            }
            local_mnemonics.clone()
        }
        WalletProfile::HardwareWallet { .. } => {
            return Err("This wallet's key lives on a device — use the device to sign.".into())
        }
        WalletProfile::Policy { .. } => {
            return Err("Liquid does not support Miniscript policy wallets here.".into())
        }
    };

    // The keys sign for the open wallet (`dispatch` opened `wallet_id`):
    // its descriptor decides which coins are its own.
    let wallet = state.liquid.as_ref().and_then(|l| l.signing_descriptor());
    let added = LiquidMultisigSetup::sign_pset_with_mnemonics(&mut pset, &mnemonics, wallet)
        .map_err(|e| e.to_string())?;
    if added == 0 {
        return Err(
            "No signature was added — this wallet's key(s) either already signed \
                    this transaction or are not part of its spending policy."
                .into(),
        );
    }
    LiquidWalletManager::pset_to_base64(&pset).map_err(|e| e.to_string())
}

/// Sign a PSET with a connected Jade — the hardware half of the co-signing
/// flow.
///
/// A multisig has to be registered on the device before it will sign, so the
/// wallet's CT descriptor is sent first; the device shows the wallet once and
/// remembers it. Singlesig skips straight to signing.
#[cfg(feature = "hardware")]
pub fn sign_pset_hw(
    state: &AppState,
    wallet_id: &str,
    pset_base64: &str,
) -> Result<String, String> {
    let entry = state.registry.find(wallet_id).ok_or("Wallet not found")?;
    let mut pset = LiquidWalletManager::pset_from_base64(pset_base64).map_err(|e| e.to_string())?;
    ensure_pset_signable(state, pset_base64)?;
    // A PSET built elsewhere may reach for a coin the user froze here.
    refuse_frozen_inputs(&pset, entry.frozen.on(CoinChain::Liquid), true)
        .map_err(|e| e.to_string())?;
    let jade = templar_core::JadeLiquidSigner::connect_on(&state.liquid_network)
        .map_err(|e| e.to_string())?;

    match (&entry.profile, entry.liquid_descriptor()) {
        (WalletProfile::Multisig { .. }, Some(desc)) => {
            let name = LiquidMultisigSetup::jade_multisig_name(&entry.name, desc);
            jade.sign_multisig_pset(&name, desc, &mut pset)
                .map_err(|e| e.to_string())?;
        }
        (WalletProfile::Multisig { .. }, None) => {
            return Err("This multisig wallet has no Liquid side.".into())
        }
        _ => {
            let wallet = state.liquid.as_ref().and_then(|l| l.signing_descriptor());
            jade.sign_pset(&mut pset, wallet)
                .map_err(|e| e.to_string())?;
        }
    }
    LiquidWalletManager::pset_to_base64(&pset).map_err(|e| e.to_string())
}

/// Merge signed copies of one PSET into a single transaction.
///
/// Co-signers who sign in parallel each return the same transaction carrying
/// their own signature; this is what puts them back together. Signing in a
/// chain (A → B → C) does not need it.
pub fn combine_psets(state: &AppState, psets_base64: &[String]) -> Result<String, String> {
    if psets_base64.len() < 2 {
        return Err("Combining needs at least two signed copies of the transaction.".into());
    }
    let liq = state.liquid.as_ref().ok_or("Liquid wallet not open")?;
    let psets = psets_base64
        .iter()
        .map(|b| LiquidWalletManager::pset_from_base64(b).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, String>>()?;
    let combined = liq.combine(&psets).map_err(|e| e.to_string())?;
    LiquidWalletManager::pset_to_base64(&combined).map_err(|e| e.to_string())
}

/// Finalize a fully-signed PSET and broadcast it. Returns the txid.
pub fn broadcast_pset(state: &AppState, pset_base64: &str) -> Result<String, String> {
    let liq = state.liquid.as_ref().ok_or("Liquid wallet not open")?;
    let mut pset = LiquidWalletManager::pset_from_base64(pset_base64).map_err(|e| e.to_string())?;
    liq.broadcast(&mut pset).map_err(|e| e.to_string())
}

/// The issuer domain written into an asset contract on a regtest when none
/// is given: a domain proof means nothing on a private chain, and LWK's
/// contract rules need a valid domain. Under `.test`, a TLD reserved for
/// testing (RFC 2606), so it can never name a real issuer.
pub const REGTEST_ISSUER_DOMAIN: &str = "regtest.templar.test";

/// The domain of a contract on the active network: required on Liquid
/// testnet, [`REGTEST_ISSUER_DOMAIN`] on a regtest when absent.
fn issuer_domain(state: &AppState, given: &str) -> Result<String, String> {
    let given = given.trim();
    match (given.is_empty(), state.liquid_network.is_regtest()) {
        (false, _) => Ok(given.to_string()),
        (true, true) => Ok(REGTEST_ISSUER_DOMAIN.to_string()),
        (true, false) => Err(
            "A domain is required to issue an asset on Liquid testnet (its public asset \
             registry checks a proof on it)."
                .to_string(),
        ),
    }
}

/// Announces an issuance to the active order book's registry, best-effort:
/// `(book_registered, book_error)`. A stored row is remembered at once, so
/// this wallet shows it like any other book name.
fn announce_to_book(
    state: &mut AppState,
    asset_id: &str,
    contract: Option<&serde_json::Value>,
    txid: &str,
    vin: u32,
) -> (bool, Option<String>) {
    if !state.book_enabled {
        return (false, None);
    }
    use templar_core::liquid::book_assets::{register_asset, BookAssetsError};
    let Some(contract) = contract else {
        return (
            false,
            Some("the issuance contract is not known".to_string()),
        );
    };
    let url = state.endpoints().assets_url().value;
    let network = state.liquid_network.name().to_string();
    match register_asset(&url, &network, asset_id, contract, txid, vin) {
        Ok(row) => {
            eprintln!("[templarlib] asset {asset_id} registered with the order book");
            crate::handlers::asset_names::remember(state, row);
            (true, None)
        }
        Err(BookAssetsError::NotAvailable) => (
            false,
            Some("this order book has no asset registry".to_string()),
        ),
        Err(BookAssetsError::Failed(e)) => {
            eprintln!("[templarlib] asset {asset_id} not registered with the order book: {e}");
            (false, Some(e))
        }
    }
}

/// Issue a new Liquid asset; on Liquid testnet submit it to the public
/// registry, and on any network announce it to the active order book's
/// registry (best-effort, reported in `book_registered` / `book_error`).
pub fn issue_asset(
    state: &mut AppState,
    name: &str,
    ticker: &str,
    precision: u8,
    domain: &str,
    amount_sats: u64,
    reissuance_tokens: u64,
) -> Result<IssueResultDto, String> {
    // Cheap guard; templar-core re-validates the full contract before signing.
    if precision > 8 {
        return Err("Precision must be between 0 and 8".to_string());
    }
    let domain = issuer_domain(state, domain)?;
    let domain = domain.as_str();
    let frozen = state.frozen_on(CoinChain::Liquid);
    let liq = state.liquid.as_mut().ok_or("Liquid wallet not open")?;
    let result = liq
        .issue_asset(
            name,
            ticker,
            precision,
            domain,
            amount_sats,
            reissuance_tokens,
            &frozen,
        )
        .map_err(|e| e.to_string())?;

    // Persist the asset's metadata (and its reissuance token's) so ticker and
    // precision survive a restart — dashboard, history, and send formatting
    // all resolve through AssetRegistry.local_metadata, which open_wallet
    // reloads from the registry entry. The issuance already succeeded
    // on-chain, so persistence is best-effort and never fails the call.
    let mut metas = vec![AssetMetadata {
        asset_id: result.asset_id.clone(),
        name: name.to_string(),
        ticker: Some(ticker.to_string()),
        precision,
        domain: Some(domain.to_string()),
        is_reissuance_token: false,
        parent_asset_id: None,
    }];
    if let Some(token_id) = &result.token_id {
        metas.push(AssetMetadata {
            asset_id: token_id.clone(),
            name: format!("{name} Reissuance Token"),
            ticker: Some(format!("{ticker}-RT")),
            precision: 0,
            domain: Some(domain.to_string()),
            is_reissuance_token: true,
            parent_asset_id: Some(result.asset_id.clone()),
        });
    }
    persist_asset_metadata(state, &metas);

    // A domain proof exists only for Liquid testnet's public registry.
    let (proof_url, proof_content) = if state.liquid_network.is_regtest() {
        (String::new(), String::new())
    } else {
        (
            format!(
                "https://{}/.well-known/liquid-asset-proof-{}",
                domain, result.asset_id
            ),
            format!(
                "Authorize linking the domain name {} to the Liquid asset {}",
                domain, result.asset_id
            ),
        )
    };
    let (book_registered, book_error) = announce_to_book(
        state,
        &result.asset_id,
        result.contract.as_ref(),
        &result.txid,
        result.issuance_vin,
    );

    Ok(IssueResultDto {
        asset_id: result.asset_id,
        token_id: result.token_id,
        txid: result.txid,
        registry_registered: result.registry_registered,
        proof_url,
        proof_content,
        book_registered,
        book_error,
        domain: domain.to_string(),
    })
}

/// Stores asset metadata in the live `AssetRegistry` (immediate display) and
/// in the active wallet's liquid config in the registry (survives restart —
/// `open_wallet` reloads it). A wallet whose liquid side was auto-derived and
/// never saved gets its config created from the open manager's descriptor.
/// Best-effort: a failed save is logged, never surfaced.
fn persist_asset_metadata(state: &mut AppState, metas: &[AssetMetadata]) {
    for meta in metas {
        state.asset_registry.add_local_metadata(meta.clone());
    }
    let descriptor = state.liquid.as_ref().map(|l| l.descriptor.clone());
    let Some(wallet_id) = state.active_wallet_id.clone() else {
        return;
    };
    let Some(entry) = state.registry.find_mut(&wallet_id) else {
        return;
    };
    if entry.liquid.is_none() {
        let Some(descriptor) = descriptor else { return };
        entry.liquid = Some(LiquidWalletConfig {
            descriptor,
            ever_synced: false,
            asset_metadata: Vec::new(),
        });
    }
    let Some(liq_cfg) = entry.liquid.as_mut() else {
        return;
    };
    for meta in metas {
        match liq_cfg
            .asset_metadata
            .iter_mut()
            .find(|m| m.asset_id == meta.asset_id)
        {
            Some(existing) => *existing = meta.clone(),
            None => liq_cfg.asset_metadata.push(meta.clone()),
        }
    }
    if let Err(e) = state.save_registry() {
        eprintln!("[templarlib] Failed to persist issued-asset metadata: {e}");
    }
}

/// Reissue (mint more supply of) an existing Liquid asset.
pub fn reissue_asset(
    state: &mut AppState,
    asset_id: &str,
    amount_sats: u64,
) -> Result<IssueResultDto, String> {
    let frozen = state.frozen_on(CoinChain::Liquid);
    let liq = state.liquid.as_mut().ok_or("Liquid wallet not open")?;
    let result = liq
        .reissue_asset(asset_id, amount_sats, &frozen)
        .map_err(|e| e.to_string())?;
    Ok(IssueResultDto {
        asset_id: result.asset_id,
        token_id: result.token_id,
        txid: result.txid,
        registry_registered: false,
        proof_url: String::new(),
        proof_content: String::new(),
        book_registered: false,
        book_error: None,
        domain: String::new(),
    })
}

/// Burn (permanently destroy) units of a Liquid asset.
pub fn burn_asset(
    state: &mut AppState,
    asset_id: &str,
    amount_sats: u64,
) -> Result<String, String> {
    let frozen = state.frozen_on(CoinChain::Liquid);
    let liq = state.liquid.as_mut().ok_or("Liquid wallet not open")?;
    liq.burn_asset(asset_id, amount_sats, &frozen)
        .map_err(|e| e.to_string())
}

/// Re-submits an asset contract: to Liquid testnet's public registry
/// (after the domain proof is live; unchanged, testnet only), and on any
/// network to the active order book's registry, from the issuance found in
/// this wallet's own history. Never fails: `{registered, book_registered,
/// book_error}`. Nothing is signed.
pub fn reregister_asset(
    state: &mut AppState,
    asset_id: &str,
    name: &str,
    ticker: &str,
    precision: u8,
    domain: &str,
) -> serde_json::Value {
    let regtest = state.liquid_network.is_regtest();
    let domain = if regtest {
        issuer_domain(state, domain).unwrap_or_default()
    } else {
        domain.to_string()
    };
    let Some(liq) = state.liquid.as_ref() else {
        return serde_json::json!({
            "registered": false,
            "book_registered": false,
            "book_error": "Liquid wallet not open",
        });
    };
    let registered = !regtest && liq.reregister_asset(asset_id, name, ticker, precision, &domain);
    let record = liq.issuance_record(asset_id, name, ticker, precision, &domain);
    let (book_registered, book_error) = match record {
        Ok(r) => announce_to_book(state, asset_id, Some(&r.contract), &r.txid, r.vin),
        Err(e) => (false, Some(e.to_string())),
    };
    serde_json::json!({
        "registered": registered,
        "book_registered": book_registered,
        "book_error": book_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{MockHttp, Reply};

    fn test_state(tag: &str) -> AppState {
        let dir = std::env::temp_dir().join(format!(
            "templar_liquid_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        AppState::new_for_test(dir)
    }

    /// An engine whose order book is `book` (as a joined lab would name it).
    fn with_book(state: &mut AppState, book: &str) {
        let mut profile = templar_core::test_server::parse_config(
            "http://127.0.0.1:8096",
            &crate::contract_tests::lab_config_text(&"79".repeat(32)),
            0,
        )
        .unwrap();
        profile.orderbook_url = book.to_string();
        state.test_server = Some(profile);
    }

    #[test]
    fn the_reserved_regtest_domain_passes_lwks_contract_rules() {
        let contract = lwk_wollet::Contract::builder()
            .entity(lwk_wollet::Entity::Domain(REGTEST_ISSUER_DOMAIN.into()))
            .issuer_pubkey({
                use bdk_wallet::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
                let secret = SecretKey::from_slice(&[7; 32]).unwrap();
                PublicKey::from_secret_key(&Secp256k1::new(), &secret)
                    .serialize()
                    .to_vec()
            })
            .name("Templar Token".into())
            .precision(2)
            .ticker("TMPL".into())
            .version(0)
            .build()
            .unwrap();
        contract.validate().unwrap();
        // Required on testnet, defaulted on a regtest.
        let mut state = test_state("domain");
        assert!(issuer_domain(&state, " ").unwrap_err().contains("required"));
        assert_eq!(issuer_domain(&state, "example.com").unwrap(), "example.com");
        state.liquid_network = LiquidNetwork::regtest_default();
        assert_eq!(issuer_domain(&state, "").unwrap(), REGTEST_ISSUER_DOMAIN);
    }

    #[test]
    fn an_issuance_is_announced_to_the_books_registry_best_effort() {
        let asset = "80d249a8".repeat(8);
        let row = serde_json::json!({"asset_id": asset, "ticker": "TMPL",
            "name": "Templar Token", "precision": 2, "source": "contract"});
        let contract = serde_json::json!({"entity": {"domain": REGTEST_ISSUER_DOMAIN},
            "issuer_pubkey": "02".to_string() + &"11".repeat(32), "name": "Templar Token",
            "precision": 2, "ticker": "TMPL", "version": 0});
        let answer = std::sync::Arc::new(std::sync::Mutex::new((
            201u16,
            None::<String>,
            row.to_string(),
        )));
        let slot = answer.clone();
        let book = MockHttp::start(move |_| {
            let (status, retry, body) = slot.lock().unwrap().clone();
            let reply = Reply::json(status, body);
            match retry {
                Some(r) => reply.with_header("Retry-After", &r),
                None => reply,
            }
        });
        let mut state = test_state("announce");
        with_book(&mut state, &book.url);
        state.liquid_network = state
            .test_server
            .as_ref()
            .unwrap()
            .regtest
            .liquid_network()
            .unwrap();
        let txid = "cd".repeat(32);
        assert_eq!(
            announce_to_book(&mut state, &asset, Some(&contract), &txid, 0),
            (true, None)
        );
        // Exactly the registry's request, contract as an object.
        let sent: serde_json::Value = serde_json::from_str(&book.requests()[0].body).unwrap();
        assert_eq!(book.requests()[0].target, "/api/assets");
        assert_eq!(
            sent,
            serde_json::json!({"network": "liquid-regtest", "asset_id": asset,
                "contract": contract, "issuance_txid": txid, "issuance_vin": 0})
        );
        // Remembered at once: this wallet names it like the book does.
        let shown = crate::handlers::asset_names::display(&state, &asset);
        assert_eq!((shown.ticker.as_str(), shown.precision), ("TMPL", 2));
        // Already registered by the lab's admin with the same data: 200.
        *answer.lock().unwrap() = (200, None, {
            let mut r = row.clone();
            r["source"] = "admin".into();
            r.to_string()
        });
        assert_eq!(
            announce_to_book(&mut state, &asset, Some(&contract), &txid, 0),
            (true, None)
        );
        // Refusals are reported, never raised.
        for (status, retry, body, want) in [
            (
                400,
                None,
                r#"{"error":"Invalid issuance contract: ticker too long"}"#,
                "ticker too long",
            ),
            (
                409,
                None,
                r#"{"error":"The ticker TMPL is already used"}"#,
                "already used",
            ),
            (
                429,
                Some("60"),
                r#"{"error":"Too many requests"}"#,
                "60 seconds",
            ),
            (
                503,
                Some("30"),
                r#"{"error":"Cannot reach the chain backend"}"#,
                "30 seconds",
            ),
            (503, None, r#"{"error":"The registry is full"}"#, "full"),
            (403, None, r#"{"error":"disabled"}"#, "does not register"),
            (404, None, "not found", "no asset registry"),
        ] {
            *answer.lock().unwrap() = (status, retry.map(str::to_string), body.to_string());
            let (ok, why) = announce_to_book(&mut state, &asset, Some(&contract), &txid, 0);
            let why = why.unwrap();
            assert!(!ok && why.contains(want), "{status}: {why}");
        }
        with_book(&mut state, &crate::test_http::closed_port_url());
        let (ok, why) = announce_to_book(&mut state, &asset, Some(&contract), &txid, 0);
        assert!(!ok && why.is_some());
    }
}
