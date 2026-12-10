//! The Bitcoin coins a builder must leave out and a signer must refuse
//! (CLAUDE.md §5): the user's frozen coins and, with the `payjoin` feature,
//! the coins an open payjoin session holds (`handlers::payjoin::
//! Reservations`).
//!
//! The two stay apart. Frozen is the user's choice, stored on the registry
//! entry and changed only by them. Reserved follows the payjoin sessions on
//! disk and goes away on its own when a session settles; it is never
//! written into the frozen set. Both are left out of automatic selection;
//! a hand-picked coin or a PSBT that names one is refused, a frozen coin
//! with the frozen error, a reserved one with `PAYJOIN_RESERVED: …`.

use std::collections::BTreeSet;

use bdk::bitcoin::psbt::PartiallySignedTransaction;
use bdk::bitcoin::Txid;
use templar_core::bitcoin::wallet::refuse_frozen_inputs;
use templar_core::{BitcoinError, CoinChain, TemplarError};

use crate::state::AppState;

pub(crate) struct BtcHolds {
    frozen: BTreeSet<String>,
    #[cfg(feature = "payjoin")]
    reserved: crate::handlers::payjoin::Reservations,
}

impl BtcHolds {
    /// The open wallet's holds.
    pub(crate) fn of(state: &AppState) -> Self {
        Self::of_wallet(state, state.active_wallet_id.as_deref())
    }

    /// The holds of `wallet_id`, open or not (`sign_psbt` signs for any
    /// wallet of the registry).
    pub(crate) fn of_wallet(state: &AppState, wallet_id: Option<&str>) -> Self {
        let frozen = wallet_id
            .and_then(|id| state.registry.find(id))
            .map(|e| e.frozen.on(CoinChain::Bitcoin).clone())
            .unwrap_or_default();
        Self {
            frozen,
            #[cfg(feature = "payjoin")]
            reserved: wallet_id
                .map(|id| crate::handlers::payjoin::reservations(state, id))
                .unwrap_or_default(),
        }
    }

    /// What automatic selection leaves out: frozen and reserved coins.
    pub(crate) fn left_out(&self) -> BTreeSet<String> {
        #[allow(unused_mut)]
        let mut out = self.frozen.clone();
        #[cfg(feature = "payjoin")]
        out.extend(self.reserved.coins().cloned());
        out
    }

    /// An open payjoin session holds `outpoint`.
    pub(crate) fn is_reserved(&self, _outpoint: &str) -> bool {
        #[cfg(feature = "payjoin")]
        return self.reserved.holds(_outpoint);
        #[cfg(not(feature = "payjoin"))]
        false
    }

    fn has_reserved(&self) -> bool {
        #[cfg(feature = "payjoin")]
        return !self.reserved.is_empty();
        #[cfg(not(feature = "payjoin"))]
        false
    }

    /// Refuses hand-picked coins a session holds. Frozen ones the builders
    /// refuse themselves, with their own error.
    pub(crate) fn refuse_picked(&self, _picked: Option<&[String]>) -> Result<(), String> {
        #[cfg(feature = "payjoin")]
        if let Some(picked) = _picked {
            self.reserved.refuse(picked)?;
        }
        Ok(())
    }

    /// Refuses a PSBT built elsewhere that spends a frozen or a reserved
    /// coin. `signing`: the PSBT is about to be signed, not broadcast, so a
    /// payjoin proposal waiting for this wallet's signatures passes.
    pub(crate) fn refuse_psbt(
        &self,
        psbt: &PartiallySignedTransaction,
        _signing: bool,
    ) -> Result<(), String> {
        refuse_frozen_inputs(psbt, &self.frozen).map_err(|e| e.to_string())?;
        #[cfg(feature = "payjoin")]
        self.reserved.refuse_psbt(psbt, _signing)?;
        Ok(())
    }

    /// Refuses a signed PSBT about to be broadcast that spends a reserved
    /// coin: a session's own transactions go out through `payjoin_finish`
    /// and `payjoin_fallback`, which keep its state.
    pub(crate) fn refuse_reserved(&self, _psbt: &PartiallySignedTransaction) -> Result<(), String> {
        #[cfg(feature = "payjoin")]
        self.reserved.refuse_psbt(_psbt, false)?;
        Ok(())
    }

    /// Refuses replacing `txid` (RBF, cancel) when an Original spends one
    /// of its outputs: the replacement would take the coin away.
    pub(crate) fn refuse_replacing(&self, _txid: &Txid) -> Result<(), String> {
        #[cfg(feature = "payjoin")]
        self.reserved.refuse_replacing(_txid)?;
        Ok(())
    }

    /// A builder's error with the right hint. The builders were handed
    /// [`Self::left_out`], so their "frozen coins are left out" hint fires
    /// for reserved coins too; this puts it back on the frozen set alone and
    /// says when coins held by a payjoin are what is missing.
    pub(crate) fn explain(&self, e: TemplarError) -> String {
        let short = matches!(
            e,
            TemplarError::Bitcoin(BitcoinError::InsufficientFunds { .. })
        );
        let text = self.relabel(e).to_string();
        if !short || !self.has_reserved() {
            return text;
        }
        if self.frozen.is_empty() {
            format!(
                "{text} — coins held by an open payjoin session are left out until it \
                 completes, falls back, is cancelled or is forgotten"
            )
        } else {
            format!("{text}; coins held by an open payjoin session are left out too")
        }
    }

    /// `e` with its frozen hint set from the frozen coins alone (for callers
    /// that word the shortfall themselves, like the peg).
    pub(crate) fn relabel(&self, e: TemplarError) -> TemplarError {
        match e {
            TemplarError::Bitcoin(BitcoinError::InsufficientFunds {
                available, needed, ..
            }) => BitcoinError::InsufficientFunds {
                available,
                needed,
                frozen_left_out: !self.frozen.is_empty(),
            }
            .into(),
            other => other,
        }
    }
}
