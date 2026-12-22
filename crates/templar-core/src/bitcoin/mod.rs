//! Bitcoin wallet engine — BDK (`bdk_wallet`) singlesig, multisig, hardware, and Miniscript wallets.

#[cfg(feature = "hardware")]
pub mod device;
#[cfg(feature = "block-filters")]
pub mod filters;
#[cfg(feature = "hardware")]
pub mod hardware;
pub mod multisig;
#[cfg(test)]
mod parity;
#[cfg(feature = "payjoin")]
pub mod payjoin;
#[cfg(feature = "payjoin")]
pub mod payjoin_receive;
pub mod psbt;
mod sqlite;
mod store;
pub mod wallet;
pub mod watch_only;
