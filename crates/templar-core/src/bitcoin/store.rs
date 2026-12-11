//! Where a Bitcoin wallet keeps its chain state between runs: one SQLite
//! file per wallet, written by `bdk_wallet`, next to the sled directory
//! engines 0.5 and older used (`<name>/` → `<name>.sqlite`).
//!
//! The file is a cache of chain state plus the receive and change indexes
//! the wallet has handed out; the keys stay in the registry (a signing
//! descriptor is given again at every open, only its public form is
//! stored). What must survive a rebuild is the last index shown: a wallet
//! rebuilt from the chain alone finds only addresses that were paid, and
//! would hand out again one that was shown and not yet paid. So:
//!
//! - A wallet without a file takes its indexes from its old sled directory
//!   when there is one ([`legacy_last_indexes`]), and the file is written
//!   whole before it is used (a `.tmp` renamed into place), so a crash
//!   leaves either no file or a complete one.
//! - A file that will not open is set aside (`.broken`) and the wallet is
//!   rebuilt as above. A file holding another wallet is refused.
//! - The sled directory is opened only to read those indexes and is left
//!   in place, so engine 0.5 still finds it (with chain state as old as its
//!   last run there).

use std::path::{Path, PathBuf};

use bdk_wallet::bitcoin::Network;
use bdk_wallet::rusqlite::Connection;
use bdk_wallet::{CreateParams, KeychainKind, LoadMismatch, PersistedWallet, Wallet};

use crate::error::{BitcoinError, TemplarError};

/// A wallet and the file it is saved to.
pub(crate) struct Opened {
    pub wallet: PersistedWallet<Connection>,
    pub db: Connection,
}

/// Why a wallet's file did not open.
#[derive(Debug)]
pub(crate) enum OpenError {
    /// The file holds another wallet (other descriptors, or another
    /// network).
    Foreign,
    /// The file is not a wallet database this engine can read.
    Unreadable(String),
    Failed(TemplarError),
}

impl OpenError {
    pub fn into_error(self) -> TemplarError {
        match self {
            Self::Foreign => BitcoinError::InvalidDescriptor(
                "The wallet database belongs to another wallet.".into(),
            )
            .into(),
            Self::Unreadable(e) => {
                BitcoinError::InvalidDescriptor(format!("Wallet database unreadable: {e}")).into()
            }
            Self::Failed(e) => e,
        }
    }
}

/// A sled directory of an older engine and the tree a wallet used in it.
#[derive(Debug, Clone)]
pub(crate) struct LegacySled {
    pub dir: PathBuf,
    pub tree: &'static str,
}

/// The SQLite file of the wallet whose sled directory was `base`.
pub fn sqlite_path(base: &Path) -> PathBuf {
    let mut name = base.file_name().unwrap_or_default().to_os_string();
    name.push(".sqlite");
    base.with_file_name(name)
}

/// Every file a wallet saved beside `base` may leave: the database, its
/// journal, a half-written new one and one set aside as unreadable.
pub fn files(base: &Path) -> Vec<PathBuf> {
    let db = sqlite_path(base);
    [
        ".tmp",
        ".tmp-journal",
        ".tmp-wal",
        ".tmp-shm",
        ".broken",
        "-journal",
        "-wal",
        "-shm",
    ]
    .iter()
    .map(|s| with_suffix(&db, s))
    .chain(std::iter::once(db.clone()))
    .collect()
}

/// `path` with `suffix` added to its file name.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Removes a write-ahead log (`-wal`, `-shm`) beside the database `db`
/// before it opens. The engine never puts a wallet database in WAL mode,
/// so such files are not its own; and SQLite before 3.54 can hand out
/// stale memory when it opens a database together with a crafted `-wal`
/// (RUSTSEC-2026-0459: the SQLite here is the one `bdk_chain`'s rusqlite
/// 0.31 bundles).
fn remove_foreign_wal(db: &Path) -> Result<(), OpenError> {
    for suffix in ["-wal", "-shm"] {
        let file = with_suffix(db, suffix);
        if file.exists() {
            eprintln!(
                "[bitcoin] removing {}: wallet databases never use a write-ahead log",
                file.display()
            );
            std::fs::remove_file(&file).map_err(|e| failed("Wallet database", e))?;
        }
    }
    Ok(())
}

fn failed(what: &str, e: impl std::fmt::Display) -> OpenError {
    OpenError::Failed(BitcoinError::InvalidDescriptor(format!("{what}: {e}")).into())
}

/// Opens the wallet saved at `path` (a [`sqlite_path`]) for `recv` /
/// `change` on `network`, creating it when there is none. A new file takes
/// the indexes of the first `legacy` directory that exists.
pub(crate) fn open(
    path: &Path,
    legacy: &[LegacySled],
    recv: &str,
    change: &str,
    network: Network,
) -> Result<Opened, OpenError> {
    remove_foreign_wal(path)?;
    if path.exists() {
        match load(path, recv, change, network) {
            Ok(Some(opened)) => return Ok(opened),
            // A file without a wallet in it: nothing to keep.
            Ok(None) => {
                std::fs::remove_file(path).map_err(|e| failed("Wallet database", e))?;
            }
            Err(OpenError::Unreadable(e)) => {
                let aside = with_suffix(path, ".broken");
                eprintln!(
                    "[bitcoin] wallet database {} unreadable ({e}); set aside as {}, rebuilding",
                    path.display(),
                    aside.display()
                );
                std::fs::rename(path, &aside).map_err(|e| failed("Wallet database", e))?;
            }
            Err(foreign) => return Err(foreign),
        }
    }
    create(path, legacy, recv, change, network)?;
    match load(path, recv, change, network)? {
        Some(opened) => Ok(opened),
        None => Err(failed("Wallet database", "written but empty")),
    }
}

/// A wallet for `recv` / `change`. The same descriptor twice (a
/// watch-only descriptor without a `/0/*` branch) makes a wallet of one
/// keychain, which pays its change to that same keychain, as BDK 0.30 did
/// when given it twice.
fn params(recv: &str, change: &str) -> CreateParams {
    if recv == change {
        Wallet::create_single(recv.to_string())
    } else {
        Wallet::create(recv.to_string(), change.to_string())
    }
}

/// Parses `recv` / `change` exactly the way opening the wallet will,
/// without a file.
pub(crate) fn check_descriptors(recv: &str, change: &str, network: Network) -> Result<(), String> {
    params(recv, change)
        .network(network)
        .create_wallet_no_persist()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn load(
    path: &Path,
    recv: &str,
    change: &str,
    network: Network,
) -> Result<Option<Opened>, OpenError> {
    let mut db = Connection::open(path).map_err(|e| failed("Database open failed", e))?;
    let change = (recv != change).then(|| change.to_string());
    let loaded = Wallet::load()
        .descriptor(KeychainKind::External, Some(recv.to_string()))
        .descriptor(KeychainKind::Internal, change)
        .check_network(network)
        .load_wallet(&mut db);
    match loaded {
        Ok(Some(wallet)) => Ok(Some(Opened { wallet, db })),
        Ok(None) => Ok(None),
        Err(bdk_wallet::LoadWithPersistError::InvalidChangeSet(
            bdk_wallet::LoadError::Mismatch(
                LoadMismatch::Descriptor { .. }
                | LoadMismatch::Network { .. }
                | LoadMismatch::Genesis { .. },
            ),
        )) => Err(OpenError::Foreign),
        // A descriptor the caller passed that does not parse is the
        // caller's error, not the file's.
        Err(bdk_wallet::LoadWithPersistError::InvalidChangeSet(
            bdk_wallet::LoadError::Descriptor(e),
        )) => Err(OpenError::Failed(
            BitcoinError::InvalidDescriptor(e.to_string()).into(),
        )),
        Err(e) => Err(OpenError::Unreadable(e.to_string())),
    }
}

/// Writes a new wallet to `path`: into `<path>.tmp` first, renamed into
/// place once complete.
fn create(
    path: &Path,
    legacy: &[LegacySled],
    recv: &str,
    change: &str,
    network: Network,
) -> Result<(), OpenError> {
    let tmp = with_suffix(path, ".tmp");
    if tmp.exists() {
        std::fs::remove_file(&tmp).map_err(|e| failed("Wallet database", e))?;
    }
    remove_foreign_wal(&tmp)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| failed("Wallet database", e))?;
    }
    {
        let mut db = Connection::open(&tmp).map_err(|e| failed("Database open failed", e))?;
        let mut wallet = params(recv, change)
            .network(network)
            .create_wallet(&mut db)
            .map_err(|e| match e {
                bdk_wallet::CreateWithPersistError::Descriptor(e) => {
                    OpenError::Failed(BitcoinError::InvalidDescriptor(e.to_string()).into())
                }
                e => failed("Wallet database", e),
            })?;
        if let Some(source) = legacy.iter().find(|l| l.dir.exists()) {
            match legacy_last_indexes(source) {
                Ok(indexes) => {
                    for (keychain, index) in indexes {
                        let _ = wallet.reveal_addresses_to(keychain, index).count();
                    }
                }
                // Logged, not fatal: the wallet still opens, and the sync
                // finds every address that was paid.
                Err(e) => eprintln!(
                    "[bitcoin] could not read the address index from {}: {e}",
                    source.dir.display()
                ),
            }
        }
        wallet
            .persist(&mut db)
            .map_err(|e| failed("Wallet database", e))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| failed("Wallet database", e))
}

/// The last index handed out on each keychain, as an engine on BDK 0.30
/// recorded it in `source` (`LastIndex`: key `c` + `e`/`i`, a big-endian
/// `u32`). A keychain that never handed one out is left out.
pub(crate) fn legacy_last_indexes(source: &LegacySled) -> Result<Vec<(KeychainKind, u32)>, String> {
    let db = sled::open(&source.dir).map_err(|e| e.to_string())?;
    let tree = db.open_tree(source.tree).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for (keychain, byte) in [
        (KeychainKind::External, b'e'),
        (KeychainKind::Internal, b'i'),
    ] {
        let Some(value) = tree.get([b'c', byte]).map_err(|e| e.to_string())? else {
            continue;
        };
        let bytes: [u8; 4] = value
            .as_ref()
            .try_into()
            .map_err(|_| format!("index of {keychain:?} is {} bytes", value.len()))?;
        out.push((keychain, u32::from_be_bytes(bytes)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECV: &str = "wpkh(tpubDCVwWj4hEpeWNFcWe3Eo1DrkLnPC4c2iitjw5wAuTkSZgofJbRMD4KESh1uhsqLCCjcjR36JooEFwfWf1ezwmAfjcPCxc7KNtnfBCrMPdtT/0/*)";
    const CHANGE: &str = "wpkh(tpubDCVwWj4hEpeWNFcWe3Eo1DrkLnPC4c2iitjw5wAuTkSZgofJbRMD4KESh1uhsqLCCjcjR36JooEFwfWf1ezwmAfjcPCxc7KNtnfBCrMPdtT/1/*)";

    /// A sled tree as BDK 0.30 left it: the last index handed out on each
    /// keychain (and nothing else this module reads).
    fn legacy_sled(
        dir: &Path,
        tree: &'static str,
        external: Option<u32>,
        internal: Option<u32>,
    ) -> LegacySled {
        let db = sled::open(dir).unwrap();
        let t = db.open_tree(tree).unwrap();
        if let Some(i) = external {
            t.insert(b"ce", &i.to_be_bytes()).unwrap();
        }
        if let Some(i) = internal {
            t.insert(b"ci", &i.to_be_bytes()).unwrap();
        }
        t.insert(b"de", b"checksum").unwrap();
        db.flush().unwrap();
        LegacySled {
            dir: dir.to_path_buf(),
            tree,
        }
    }

    #[test]
    fn a_new_file_continues_after_the_last_index_the_old_database_handed_out() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("bdk_hw_w1");
        let legacy = legacy_sled(&base, "policy_main", Some(7), Some(2));
        let path = sqlite_path(&base);
        let mut opened = open(&path, &[legacy], RECV, CHANGE, Network::Testnet).unwrap();
        assert_eq!(
            opened.wallet.derivation_index(KeychainKind::External),
            Some(7)
        );
        assert_eq!(
            opened.wallet.derivation_index(KeychainKind::Internal),
            Some(2)
        );
        assert_eq!(
            opened
                .wallet
                .reveal_next_address(KeychainKind::External)
                .index,
            8
        );
        opened.wallet.persist(&mut opened.db).unwrap();
        drop(opened);
        // The old directory is untouched; the new file carries on alone.
        assert!(base.join("db").exists());
        let opened = open(&path, &[], RECV, CHANGE, Network::Testnet).unwrap();
        assert_eq!(
            opened.wallet.derivation_index(KeychainKind::External),
            Some(8)
        );
        assert!(!with_suffix(&path, ".tmp").exists());
    }

    #[test]
    fn without_an_old_database_a_wallet_starts_at_index_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = sqlite_path(&dir.path().join("bdk_sw_x"));
        assert_eq!(path.file_name().unwrap(), "bdk_sw_x.sqlite");
        let gone = LegacySled {
            dir: dir.path().join("bdk_sw_x"),
            tree: "main",
        };
        let mut opened = open(&path, &[gone], RECV, CHANGE, Network::Testnet).unwrap();
        assert_eq!(opened.wallet.derivation_index(KeychainKind::External), None);
        assert_eq!(
            opened
                .wallet
                .reveal_next_address(KeychainKind::External)
                .index,
            0
        );
    }

    #[test]
    fn the_first_old_database_that_exists_is_the_one_read() {
        let dir = tempfile::tempdir().unwrap();
        let own = legacy_sled(&dir.path().join("own"), "ms_main", Some(3), None);
        let other = legacy_sled(&dir.path().join("other"), "ms_main", Some(40), None);
        let missing = LegacySled {
            dir: dir.path().join("missing"),
            tree: "ms_main",
        };
        let path = sqlite_path(&dir.path().join("new"));
        let opened = open(
            &path,
            &[missing, own, other],
            RECV,
            CHANGE,
            Network::Testnet,
        )
        .unwrap();
        assert_eq!(
            opened.wallet.derivation_index(KeychainKind::External),
            Some(3)
        );
        assert_eq!(opened.wallet.derivation_index(KeychainKind::Internal), None);
    }

    #[test]
    fn a_file_of_another_wallet_or_network_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = sqlite_path(&dir.path().join("w"));
        drop(open(&path, &[], RECV, CHANGE, Network::Testnet).unwrap());
        // Same keys, receive and change swapped: another wallet.
        assert!(matches!(
            open(&path, &[], CHANGE, RECV, Network::Testnet),
            Err(OpenError::Foreign)
        ));
        assert!(matches!(
            open(&path, &[], RECV, CHANGE, Network::Regtest),
            Err(OpenError::Foreign)
        ));
        // Still there, still the first wallet's.
        assert!(open(&path, &[], RECV, CHANGE, Network::Testnet).is_ok());
    }

    #[test]
    fn an_unreadable_file_is_set_aside_and_the_wallet_rebuilt_from_the_old_index() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("bdk_sw_y");
        let legacy = legacy_sled(&base, "main", Some(4), None);
        let path = sqlite_path(&base);
        std::fs::write(&path, b"not a database at all, just some bytes").unwrap();
        let opened = open(&path, &[legacy], RECV, CHANGE, Network::Testnet).unwrap();
        assert_eq!(
            opened.wallet.derivation_index(KeychainKind::External),
            Some(4)
        );
        assert_eq!(
            std::fs::read(with_suffix(&path, ".broken")).unwrap(),
            b"not a database at all, just some bytes"
        );
    }

    /// One descriptor for both keychains, as some watch-only imports give
    /// it: a wallet of one keychain, which opens again as itself.
    #[test]
    fn one_descriptor_for_both_keychains_makes_a_wallet_of_one_keychain() {
        let dir = tempfile::tempdir().unwrap();
        let path = sqlite_path(&dir.path().join("single"));
        assert!(check_descriptors(RECV, RECV, Network::Testnet).is_ok());
        let mut opened = open(&path, &[], RECV, RECV, Network::Testnet).unwrap();
        assert_eq!(opened.wallet.keychains().count(), 1);
        opened.wallet.reveal_next_address(KeychainKind::External);
        opened.wallet.persist(&mut opened.db).unwrap();
        drop(opened);
        let opened = open(&path, &[], RECV, RECV, Network::Testnet).unwrap();
        assert_eq!(
            opened.wallet.derivation_index(KeychainKind::External),
            Some(0)
        );
        // Opened with a change descriptor, it is another wallet.
        assert!(matches!(
            open(&path, &[], RECV, CHANGE, Network::Testnet),
            Err(OpenError::Foreign)
        ));
    }

    /// RUSTSEC-2026-0459: a `-wal` beside a wallet database is not the
    /// engine's, and never reaches SQLite.
    #[test]
    fn a_write_ahead_log_beside_the_database_is_removed_before_it_opens() {
        let dir = tempfile::tempdir().unwrap();
        let path = sqlite_path(&dir.path().join("w"));
        drop(open(&path, &[], RECV, CHANGE, Network::Testnet).unwrap());
        for suffix in ["-wal", "-shm"] {
            std::fs::write(with_suffix(&path, suffix), b"crafted").unwrap();
        }
        assert!(open(&path, &[], RECV, CHANGE, Network::Testnet).is_ok());
        assert!(!with_suffix(&path, "-wal").exists());
        assert!(!with_suffix(&path, "-shm").exists());
        assert!(files(&dir.path().join("w")).contains(&with_suffix(&path, "-wal")));
    }

    #[test]
    fn a_half_written_file_from_a_crash_is_redone() {
        let dir = tempfile::tempdir().unwrap();
        let path = sqlite_path(&dir.path().join("w"));
        std::fs::write(with_suffix(&path, ".tmp"), b"half").unwrap();
        assert!(open(&path, &[], RECV, CHANGE, Network::Testnet).is_ok());
        assert!(!with_suffix(&path, ".tmp").exists());
    }

    #[test]
    fn the_file_keeps_no_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = sqlite_path(&dir.path().join("sw"));
        let xprv = "tprv8ZgxMBicQKsPd1EzCPZcQSPhsotX5HvRDCivA7ASNQFmjWuTsW3WWEwUNKFAZrnD9qpz55rtyLdphqkwRZUqNWYXwSEzd6P4pYvXGByRim3";
        let recv = format!("wpkh({xprv}/84'/1'/0'/0/*)");
        let change = format!("wpkh({xprv}/84'/1'/0'/1/*)");
        drop(open(&path, &[], &recv, &change, Network::Testnet).unwrap());
        // Opens again from the signing descriptors: they are checked against
        // the public form the file holds.
        assert!(open(&path, &[], &recv, &change, Network::Testnet).is_ok());
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(4).any(|w| w == b"tprv"));
    }
}
