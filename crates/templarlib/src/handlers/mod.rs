/// Folder of the payjoin session files under a Bitcoin data root, one
/// subfolder per wallet (`handlers::payjoin`). Named here, ungated, because
/// deleting a wallet removes it whether or not this build speaks payjoin.
pub const PAYJOIN_DIR: &str = "payjoin";

pub mod asset_names;
pub mod backup;
pub mod bitcoin;
pub mod cross_swaps;
pub mod history;
pub(crate) mod holds;
pub mod hw;
pub mod liquid;
#[cfg(feature = "payjoin")]
pub mod payjoin;
#[cfg(feature = "payjoin")]
pub mod payjoin_receive;
pub mod peg;
pub mod registry;
pub mod swaps;
pub mod test_server;
pub mod vault;
pub mod wallet_ops;
