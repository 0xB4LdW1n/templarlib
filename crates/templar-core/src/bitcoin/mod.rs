//! Bitcoin wallet engine — BDK 0.30 singlesig, multisig, hardware, and Miniscript wallets.

#[cfg(feature = "hardware")]
pub mod device;
#[cfg(feature = "hardware")]
pub mod hardware;
pub mod multisig;
#[cfg(test)]
mod parity_bdk030;
#[cfg(feature = "payjoin")]
pub mod payjoin;
#[cfg(feature = "payjoin")]
pub mod payjoin_receive;
pub mod psbt;
pub mod wallet;
pub mod watch_only;
