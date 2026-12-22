//! SQLite adapter for the BDK wallet schema used by engine 0.6.
//!
//! Adapted from Bitcoin Dev Kit Developers, MIT OR Apache-2.0:
//! bdk_chain 0.23.4 (src/rusqlite_impl.rs), bdk_wallet 3.2.1
//! (src/wallet/changeset.rs and src/wallet/persisted.rs).
//! Local modules replace inherent methods on external types. Keep schema
//! versions, encoding and transaction boundaries compatible with BDK until
//! its SQLite feature can link the same SQLite as Arti.

use bdk_wallet::bitcoin::consensus::{Decodable, Encodable};
use bdk_wallet::chain::{
    keychain_txout, local_chain, tx_graph, Anchor, BlockId, ConfirmationBlockTime, DescriptorId,
};
use bdk_wallet::{bitcoin, miniscript, ChangeSet, WalletPersister};
use miniscript::{Descriptor, DescriptorPublicKey};
use rusqlite::named_params;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use rusqlite::OptionalExtension;
use rusqlite::Transaction;
use std::{path::Path, str::FromStr, sync::Arc};

/// One connection per open wallet. Each BDK change set is atomic.
pub struct WalletDb(rusqlite::Connection);

impl WalletDb {
    pub(super) fn open(path: &Path) -> rusqlite::Result<Self> {
        rusqlite::Connection::open(path).map(Self)
    }

    #[cfg(test)]
    pub(super) fn open_in_memory() -> rusqlite::Result<Self> {
        rusqlite::Connection::open_in_memory().map(Self)
    }
}

impl WalletPersister for WalletDb {
    type Error = rusqlite::Error;

    fn initialize(db: &mut Self) -> rusqlite::Result<ChangeSet> {
        let tx = db.0.transaction()?;
        wallet::init_sqlite_tables(&tx)?;
        let changeset = wallet::from_sqlite(&tx)?;
        tx.commit()?;
        Ok(changeset)
    }

    fn persist(db: &mut Self, changeset: &ChangeSet) -> rusqlite::Result<()> {
        let tx = db.0.transaction()?;
        wallet::persist_to_sqlite(changeset, &tx)?;
        tx.commit()
    }
}

struct Sql<T>(T);
impl<T> From<T> for Sql<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}
impl<T> std::ops::Deref for Sql<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// Table name for schemas.
const SCHEMAS_TABLE_NAME: &str = "bdk_schemas";

/// Initialize the schema table.
fn init_schemas_table(db_tx: &Transaction) -> rusqlite::Result<()> {
    let sql = format!("CREATE TABLE IF NOT EXISTS {SCHEMAS_TABLE_NAME}( name TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL ) STRICT");
    db_tx.execute(&sql, ())?;
    Ok(())
}

/// Get schema version of `schema_name`.
fn schema_version(db_tx: &Transaction, schema_name: &str) -> rusqlite::Result<Option<u32>> {
    let sql = format!("SELECT version FROM {SCHEMAS_TABLE_NAME} WHERE name=:name");
    db_tx
        .query_row(&sql, named_params! { ":name": schema_name }, |row| {
            row.get::<_, u32>("version")
        })
        .optional()
}

/// Set the `schema_version` of `schema_name`.
fn set_schema_version(
    db_tx: &Transaction,
    schema_name: &str,
    schema_version: u32,
) -> rusqlite::Result<()> {
    let sql = format!("REPLACE INTO {SCHEMAS_TABLE_NAME}(name, version) VALUES(:name, :version)");
    db_tx.execute(
        &sql,
        named_params! { ":name": schema_name, ":version": schema_version },
    )?;
    Ok(())
}

/// Runs logic that initializes/migrates the table schemas.
fn migrate_schema(
    db_tx: &Transaction,
    schema_name: &str,
    versioned_scripts: &[&str],
) -> rusqlite::Result<()> {
    init_schemas_table(db_tx)?;
    let current_version = schema_version(db_tx, schema_name)?;
    let exec_from = current_version.map_or(0_usize, |v| v as usize + 1);
    let scripts_to_exec = versioned_scripts.iter().enumerate().skip(exec_from);
    for (version, script) in scripts_to_exec {
        set_schema_version(db_tx, schema_name, version as u32)?;
        db_tx.execute_batch(script)?;
    }
    Ok(())
}

impl FromSql for Sql<bitcoin::Txid> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        bitcoin::Txid::from_str(value.as_str()?)
            .map(Self)
            .map_err(from_sql_error)
    }
}

impl ToSql for Sql<bitcoin::Txid> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(self.to_string().into())
    }
}

impl FromSql for Sql<bitcoin::BlockHash> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        bitcoin::BlockHash::from_str(value.as_str()?)
            .map(Self)
            .map_err(from_sql_error)
    }
}

impl ToSql for Sql<bitcoin::BlockHash> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(self.to_string().into())
    }
}

impl FromSql for Sql<DescriptorId> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        DescriptorId::from_str(value.as_str()?)
            .map(Self)
            .map_err(from_sql_error)
    }
}

impl ToSql for Sql<DescriptorId> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(self.to_string().into())
    }
}

impl FromSql for Sql<bitcoin::Transaction> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        bitcoin::Transaction::consensus_decode_from_finite_reader(&mut value.as_bytes()?)
            .map(Self)
            .map_err(from_sql_error)
    }
}

impl ToSql for Sql<bitcoin::Transaction> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        let mut bytes = Vec::<u8>::new();
        self.consensus_encode(&mut bytes).map_err(to_sql_error)?;
        Ok(bytes.into())
    }
}

impl FromSql for Sql<bitcoin::ScriptBuf> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        Ok(bitcoin::Script::from_bytes(value.as_bytes()?)
            .to_owned()
            .into())
    }
}

impl ToSql for Sql<bitcoin::ScriptBuf> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(self.as_bytes().into())
    }
}

impl FromSql for Sql<bitcoin::Amount> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        Ok(bitcoin::Amount::from_sat(value.as_i64()?.try_into().map_err(from_sql_error)?).into())
    }
}

impl ToSql for Sql<bitcoin::Amount> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        let amount: i64 = self.to_sat().try_into().map_err(to_sql_error)?;
        Ok(amount.into())
    }
}

impl FromSql for Sql<miniscript::Descriptor<miniscript::DescriptorPublicKey>> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        miniscript::Descriptor::from_str(value.as_str()?)
            .map(Self)
            .map_err(from_sql_error)
    }
}

impl ToSql for Sql<miniscript::Descriptor<miniscript::DescriptorPublicKey>> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(self.to_string().into())
    }
}

impl FromSql for Sql<bitcoin::Network> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        bitcoin::Network::from_str(value.as_str()?)
            .map(Self)
            .map_err(from_sql_error)
    }
}

impl ToSql for Sql<bitcoin::Network> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(self.to_string().into())
    }
}

fn from_sql_error<E: std::error::Error + Send + Sync + 'static>(err: E) -> FromSqlError {
    FromSqlError::Other(Box::new(err))
}

fn to_sql_error<E: std::error::Error + Send + Sync + 'static>(err: E) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(err))
}

mod graph {
    use super::*;

    const SCHEMA_NAME: &str = "bdk_txgraph";
    const TXS_TABLE_NAME: &str = "bdk_txs";
    const TXOUTS_TABLE_NAME: &str = "bdk_txouts";
    const ANCHORS_TABLE_NAME: &str = "bdk_anchors";

    fn schema_v0() -> String {
        // full transactions
        let create_txs_table = format!(
            "CREATE TABLE {} ( \
            txid TEXT PRIMARY KEY NOT NULL, \
            raw_tx BLOB, \
            last_seen INTEGER \
            ) STRICT",
            TXS_TABLE_NAME,
        );
        // floating txouts
        let create_txouts_table = format!(
            "CREATE TABLE {} ( \
            txid TEXT NOT NULL, \
            vout INTEGER NOT NULL, \
            value INTEGER NOT NULL, \
            script BLOB NOT NULL, \
            PRIMARY KEY (txid, vout) \
            ) STRICT",
            TXOUTS_TABLE_NAME,
        );
        // anchors
        let create_anchors_table = format!(
            "CREATE TABLE {} ( \
            txid TEXT NOT NULL REFERENCES {} (txid), \
            block_height INTEGER NOT NULL, \
            block_hash TEXT NOT NULL, \
            anchor BLOB NOT NULL, \
            PRIMARY KEY (txid, block_height, block_hash) \
            ) STRICT",
            ANCHORS_TABLE_NAME, TXS_TABLE_NAME,
        );

        format!("{create_txs_table}; {create_txouts_table}; {create_anchors_table}")
    }

    fn schema_v1() -> String {
        let add_confirmation_time_column = format!(
            "ALTER TABLE {} ADD COLUMN confirmation_time INTEGER DEFAULT -1 NOT NULL",
            ANCHORS_TABLE_NAME,
        );
        let extract_confirmation_time_from_anchor_column = format!(
            "UPDATE {} SET confirmation_time = json_extract(anchor, '$.confirmation_time')",
            ANCHORS_TABLE_NAME,
        );
        let drop_anchor_column = format!("ALTER TABLE {} DROP COLUMN anchor", ANCHORS_TABLE_NAME,);
        format!("{add_confirmation_time_column}; {extract_confirmation_time_from_anchor_column}; {drop_anchor_column}")
    }

    fn schema_v2() -> String {
        format!(
            "ALTER TABLE {} ADD COLUMN last_evicted INTEGER",
            TXS_TABLE_NAME,
        )
    }

    fn schema_v3() -> String {
        format!(
            "ALTER TABLE {} ADD COLUMN first_seen INTEGER",
            TXS_TABLE_NAME,
        )
    }

    pub(super) fn init_sqlite_tables(db_tx: &rusqlite::Transaction) -> rusqlite::Result<()> {
        migrate_schema(
            db_tx,
            SCHEMA_NAME,
            &[&schema_v0(), &schema_v1(), &schema_v2(), &schema_v3()],
        )
    }

    pub(super) fn from_sqlite(
        db_tx: &rusqlite::Transaction,
    ) -> rusqlite::Result<tx_graph::ChangeSet<ConfirmationBlockTime>> {
        let mut changeset = tx_graph::ChangeSet::default();

        let mut statement = db_tx.prepare(&format!(
            "SELECT txid, raw_tx, first_seen, last_seen, last_evicted FROM {}",
            TXS_TABLE_NAME,
        ))?;
        let row_iter = statement.query_map([], |row| {
            Ok((
                row.get::<_, Sql<bitcoin::Txid>>("txid")?,
                row.get::<_, Option<Sql<bitcoin::Transaction>>>("raw_tx")?,
                row.get::<_, Option<u64>>("first_seen")?,
                row.get::<_, Option<u64>>("last_seen")?,
                row.get::<_, Option<u64>>("last_evicted")?,
            ))
        })?;
        for row in row_iter {
            let (Sql(txid), tx, first_seen, last_seen, last_evicted) = row?;
            if let Some(Sql(tx)) = tx {
                changeset.txs.insert(Arc::new(tx));
            }
            if let Some(first_seen) = first_seen {
                changeset.first_seen.insert(txid, first_seen);
            }
            if let Some(last_seen) = last_seen {
                changeset.last_seen.insert(txid, last_seen);
            }
            if let Some(last_evicted) = last_evicted {
                changeset.last_evicted.insert(txid, last_evicted);
            }
        }

        let mut statement = db_tx.prepare(&format!(
            "SELECT txid, vout, value, script FROM {}",
            TXOUTS_TABLE_NAME,
        ))?;
        let row_iter = statement.query_map([], |row| {
            Ok((
                row.get::<_, Sql<bitcoin::Txid>>("txid")?,
                row.get::<_, u32>("vout")?,
                row.get::<_, Sql<bitcoin::Amount>>("value")?,
                row.get::<_, Sql<bitcoin::ScriptBuf>>("script")?,
            ))
        })?;
        for row in row_iter {
            let (Sql(txid), vout, Sql(value), Sql(script_pubkey)) = row?;
            changeset.txouts.insert(
                bitcoin::OutPoint { txid, vout },
                bitcoin::TxOut {
                    value,
                    script_pubkey,
                },
            );
        }

        let mut statement = db_tx.prepare(&format!(
            "SELECT block_hash, block_height, confirmation_time, txid FROM {}",
            ANCHORS_TABLE_NAME,
        ))?;
        let row_iter = statement.query_map([], |row| {
            Ok((
                row.get::<_, Sql<bitcoin::BlockHash>>("block_hash")?,
                row.get::<_, u32>("block_height")?,
                row.get::<_, u64>("confirmation_time")?,
                row.get::<_, Sql<bitcoin::Txid>>("txid")?,
            ))
        })?;
        for row in row_iter {
            let (hash, height, confirmation_time, Sql(txid)) = row?;
            changeset.anchors.insert((
                ConfirmationBlockTime {
                    block_id: BlockId::from((&height, &hash.0)),
                    confirmation_time,
                },
                txid,
            ));
        }

        Ok(changeset)
    }

    pub(super) fn persist_to_sqlite(
        data: &tx_graph::ChangeSet<ConfirmationBlockTime>,
        db_tx: &rusqlite::Transaction,
    ) -> rusqlite::Result<()> {
        let mut statement = db_tx.prepare(&format!(
            "INSERT INTO {}(txid, raw_tx) VALUES(:txid, :raw_tx) ON CONFLICT(txid) DO UPDATE SET raw_tx=:raw_tx",
            TXS_TABLE_NAME,
        ))?;
        for tx in &data.txs {
            statement.execute(named_params! {
                ":txid": Sql(tx.compute_txid()),
                ":raw_tx": Sql(tx.as_ref().clone()),
            })?;
        }

        let mut statement = db_tx.prepare(&format!(
            "INSERT INTO {}(txid, first_seen) VALUES(:txid, :first_seen) ON CONFLICT(txid) DO UPDATE SET first_seen=:first_seen",
            TXS_TABLE_NAME,
        ))?;
        for (&txid, &first_seen) in &data.first_seen {
            let checked_time = first_seen.to_sql()?;
            statement.execute(named_params! {
                ":txid": Sql(txid),
                ":first_seen": Some(checked_time),
            })?;
        }

        let mut statement = db_tx
            .prepare(&format!(
                "INSERT INTO {}(txid, last_seen) VALUES(:txid, :last_seen) ON CONFLICT(txid) DO UPDATE SET last_seen=:last_seen",
                TXS_TABLE_NAME,
            ))?;
        for (&txid, &last_seen) in &data.last_seen {
            let checked_time = last_seen.to_sql()?;
            statement.execute(named_params! {
                ":txid": Sql(txid),
                ":last_seen": Some(checked_time),
            })?;
        }

        let mut statement = db_tx
            .prepare(&format!(
                "INSERT INTO {}(txid, last_evicted) VALUES(:txid, :last_evicted) ON CONFLICT(txid) DO UPDATE SET last_evicted=:last_evicted",
                TXS_TABLE_NAME,
            ))?;
        for (&txid, &last_evicted) in &data.last_evicted {
            let checked_time = last_evicted.to_sql()?;
            statement.execute(named_params! {
                ":txid": Sql(txid),
                ":last_evicted": Some(checked_time),
            })?;
        }

        let mut statement = db_tx.prepare(&format!(
            "REPLACE INTO {}(txid, vout, value, script) VALUES(:txid, :vout, :value, :script)",
            TXOUTS_TABLE_NAME,
        ))?;
        for (op, txo) in &data.txouts {
            statement.execute(named_params! {
                ":txid": Sql(op.txid),
                ":vout": op.vout,
                ":value": Sql(txo.value),
                ":script": Sql(txo.script_pubkey.clone()),
            })?;
        }

        let mut statement = db_tx.prepare(&format!(
            "REPLACE INTO {}(txid, block_height, block_hash, confirmation_time) VALUES(:txid, :block_height, :block_hash, :confirmation_time)",
            ANCHORS_TABLE_NAME,
        ))?;
        let mut statement_txid = db_tx.prepare(&format!(
            "INSERT OR IGNORE INTO {}(txid) VALUES(:txid)",
            TXS_TABLE_NAME,
        ))?;
        for (anchor, txid) in &data.anchors {
            let anchor_block = anchor.anchor_block();
            statement_txid.execute(named_params! {
                ":txid": Sql(*txid)
            })?;
            statement.execute(named_params! {
                ":txid": Sql(*txid),
                ":block_height": anchor_block.height,
                ":block_hash": Sql(anchor_block.hash),
                ":confirmation_time": anchor.confirmation_time,
            })?;
        }

        Ok(())
    }
}

mod blocks {
    use super::*;

    const SCHEMA_NAME: &str = "bdk_localchain";
    const BLOCKS_TABLE_NAME: &str = "bdk_blocks";

    fn schema_v0() -> String {
        // blocks
        format!(
            "CREATE TABLE {} ( \
            block_height INTEGER PRIMARY KEY NOT NULL, \
            block_hash TEXT NOT NULL \
            ) STRICT",
            BLOCKS_TABLE_NAME,
        )
    }

    pub(super) fn init_sqlite_tables(db_tx: &rusqlite::Transaction) -> rusqlite::Result<()> {
        migrate_schema(db_tx, SCHEMA_NAME, &[&schema_v0()])
    }

    pub(super) fn from_sqlite(
        db_tx: &rusqlite::Transaction,
    ) -> rusqlite::Result<local_chain::ChangeSet> {
        let mut changeset = local_chain::ChangeSet::default();

        let mut statement = db_tx.prepare(&format!(
            "SELECT block_height, block_hash FROM {}",
            BLOCKS_TABLE_NAME,
        ))?;
        let row_iter = statement.query_map([], |row| {
            Ok((
                row.get::<_, u32>("block_height")?,
                row.get::<_, Sql<bitcoin::BlockHash>>("block_hash")?,
            ))
        })?;
        for row in row_iter {
            let (height, Sql(hash)) = row?;
            changeset.blocks.insert(height, Some(hash));
        }

        Ok(changeset)
    }

    pub(super) fn persist_to_sqlite(
        data: &local_chain::ChangeSet,
        db_tx: &rusqlite::Transaction,
    ) -> rusqlite::Result<()> {
        let mut replace_statement = db_tx.prepare(&format!(
            "REPLACE INTO {}(block_height, block_hash) VALUES(:block_height, :block_hash)",
            BLOCKS_TABLE_NAME,
        ))?;
        let mut delete_statement = db_tx.prepare(&format!(
            "DELETE FROM {} WHERE block_height=:block_height",
            BLOCKS_TABLE_NAME,
        ))?;
        for (&height, &hash) in &data.blocks {
            match hash {
                Some(hash) => replace_statement.execute(named_params! {
                    ":block_height": height,
                    ":block_hash": Sql(hash),
                })?,
                None => delete_statement.execute(named_params! {
                    ":block_height": height,
                })?,
            };
        }

        Ok(())
    }
}

mod keys {
    use super::*;

    const SCHEMA_NAME: &str = "bdk_keychaintxout";
    const LAST_REVEALED_TABLE_NAME: &str = "bdk_descriptor_last_revealed";
    const DERIVED_SPKS_TABLE_NAME: &str = "bdk_descriptor_derived_spks";

    fn schema_v0() -> String {
        format!(
            "CREATE TABLE {} ( \
            descriptor_id TEXT PRIMARY KEY NOT NULL, \
            last_revealed INTEGER NOT NULL \
            ) STRICT",
            LAST_REVEALED_TABLE_NAME,
        )
    }

    fn schema_v1() -> String {
        format!(
            "CREATE TABLE {} ( \
            descriptor_id TEXT NOT NULL, \
            spk_index INTEGER NOT NULL, \
            spk BLOB NOT NULL, \
            PRIMARY KEY (descriptor_id, spk_index) \
            ) STRICT",
            DERIVED_SPKS_TABLE_NAME,
        )
    }

    pub(super) fn init_sqlite_tables(db_tx: &rusqlite::Transaction) -> rusqlite::Result<()> {
        migrate_schema(db_tx, SCHEMA_NAME, &[&schema_v0(), &schema_v1()])
    }

    pub(super) fn from_sqlite(
        db_tx: &rusqlite::Transaction,
    ) -> rusqlite::Result<keychain_txout::ChangeSet> {
        let mut changeset = keychain_txout::ChangeSet::default();

        let mut statement = db_tx.prepare(&format!(
            "SELECT descriptor_id, last_revealed FROM {}",
            LAST_REVEALED_TABLE_NAME,
        ))?;
        let row_iter = statement.query_map([], |row| {
            Ok((
                row.get::<_, Sql<DescriptorId>>("descriptor_id")?,
                row.get::<_, u32>("last_revealed")?,
            ))
        })?;
        for row in row_iter {
            let (Sql(descriptor_id), last_revealed) = row?;
            changeset.last_revealed.insert(descriptor_id, last_revealed);
        }

        let mut statement = db_tx.prepare(&format!(
            "SELECT descriptor_id, spk_index, spk FROM {}",
            DERIVED_SPKS_TABLE_NAME
        ))?;
        let row_iter = statement.query_map([], |row| {
            Ok((
                row.get::<_, Sql<DescriptorId>>("descriptor_id")?,
                row.get::<_, u32>("spk_index")?,
                row.get::<_, Sql<bitcoin::ScriptBuf>>("spk")?,
            ))
        })?;
        for row in row_iter {
            let (Sql(descriptor_id), spk_index, Sql(spk)) = row?;
            changeset
                .spk_cache
                .entry(descriptor_id)
                .or_default()
                .insert(spk_index, spk);
        }

        Ok(changeset)
    }

    pub(super) fn persist_to_sqlite(
        data: &keychain_txout::ChangeSet,
        db_tx: &rusqlite::Transaction,
    ) -> rusqlite::Result<()> {
        let mut statement = db_tx.prepare(&format!(
            "REPLACE INTO {}(descriptor_id, last_revealed) VALUES(:descriptor_id, :last_revealed)",
            LAST_REVEALED_TABLE_NAME,
        ))?;
        for (&descriptor_id, &last_revealed) in &data.last_revealed {
            statement.execute(named_params! {
                ":descriptor_id": Sql(descriptor_id),
                ":last_revealed": last_revealed,
            })?;
        }

        let mut statement = db_tx.prepare(&format!(
            "REPLACE INTO {}(descriptor_id, spk_index, spk) VALUES(:descriptor_id, :spk_index, :spk)",
            DERIVED_SPKS_TABLE_NAME,
        ))?;
        for (&descriptor_id, spks) in &data.spk_cache {
            for (&spk_index, spk) in spks {
                statement.execute(named_params! {
                    ":descriptor_id": Sql(descriptor_id),
                    ":spk_index": spk_index,
                    ":spk": Sql(spk.clone()),
                })?;
            }
        }

        Ok(())
    }
}

mod wallet {
    use super::*;

    const WALLET_SCHEMA_NAME: &str = "bdk_wallet";
    const WALLET_TABLE_NAME: &str = "bdk_wallet";
    const WALLET_OUTPOINT_LOCK_TABLE_NAME: &str = "bdk_wallet_locked_outpoints";

    fn schema_v0() -> String {
        format!(
            "CREATE TABLE {} ( \
                id INTEGER PRIMARY KEY NOT NULL CHECK (id = 0), \
                descriptor TEXT, \
                change_descriptor TEXT, \
                network TEXT \
                ) STRICT;",
            WALLET_TABLE_NAME,
        )
    }

    fn schema_v1() -> String {
        format!(
            "CREATE TABLE {} ( \
                txid TEXT NOT NULL, \
                vout INTEGER NOT NULL, \
                PRIMARY KEY(txid, vout) \
                ) STRICT;",
            WALLET_OUTPOINT_LOCK_TABLE_NAME,
        )
    }

    pub(super) fn init_sqlite_tables(db_tx: &rusqlite::Transaction) -> rusqlite::Result<()> {
        migrate_schema(db_tx, WALLET_SCHEMA_NAME, &[&schema_v0(), &schema_v1()])?;

        blocks::init_sqlite_tables(db_tx)?;
        graph::init_sqlite_tables(db_tx)?;
        keys::init_sqlite_tables(db_tx)?;

        Ok(())
    }

    pub(super) fn from_sqlite(db_tx: &rusqlite::Transaction) -> rusqlite::Result<ChangeSet> {
        use bitcoin::{OutPoint, Txid};

        let mut changeset = ChangeSet::default();

        let mut wallet_statement = db_tx.prepare(&format!(
            "SELECT descriptor, change_descriptor, network FROM {}",
            WALLET_TABLE_NAME,
        ))?;
        let row = wallet_statement
            .query_row([], |row| {
                Ok((
                    row.get::<_, Option<Sql<Descriptor<DescriptorPublicKey>>>>("descriptor")?,
                    row.get::<_, Option<Sql<Descriptor<DescriptorPublicKey>>>>(
                        "change_descriptor",
                    )?,
                    row.get::<_, Option<Sql<bitcoin::Network>>>("network")?,
                ))
            })
            .optional()?;
        if let Some((desc, change_desc, network)) = row {
            changeset.descriptor = desc.map(|v| v.0);
            changeset.change_descriptor = change_desc.map(|v| v.0);
            changeset.network = network.map(|v| v.0);
        }

        // Select locked outpoints.
        let mut stmt = db_tx.prepare(&format!(
            "SELECT txid, vout FROM {}",
            WALLET_OUTPOINT_LOCK_TABLE_NAME,
        ))?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, Sql<Txid>>("txid")?, row.get::<_, u32>("vout")?))
        })?;
        let locked_outpoints = &mut changeset.locked_outpoints.outpoints;
        for row in rows {
            let (Sql(txid), vout) = row?;
            let outpoint = OutPoint::new(txid, vout);
            locked_outpoints.insert(outpoint, true);
        }

        changeset.local_chain = blocks::from_sqlite(db_tx)?;
        changeset.tx_graph = graph::from_sqlite(db_tx)?;
        changeset.indexer = keys::from_sqlite(db_tx)?;

        Ok(changeset)
    }

    pub(super) fn persist_to_sqlite(
        data: &ChangeSet,
        db_tx: &rusqlite::Transaction,
    ) -> rusqlite::Result<()> {
        let mut descriptor_statement = db_tx.prepare(&format!(
            "INSERT INTO {}(id, descriptor) VALUES(:id, :descriptor) ON CONFLICT(id) DO UPDATE SET descriptor=COALESCE({}.descriptor, :descriptor)",
            WALLET_TABLE_NAME,
            WALLET_TABLE_NAME,
        ))?;
        if let Some(descriptor) = &data.descriptor {
            descriptor_statement.execute(named_params! {
                ":id": 0,
                ":descriptor": Sql(descriptor.clone()),
            })?;
        }

        let mut change_descriptor_statement = db_tx.prepare(&format!(
            "INSERT INTO {}(id, change_descriptor) VALUES(:id, :change_descriptor) ON CONFLICT(id) DO UPDATE SET change_descriptor=COALESCE({}.change_descriptor, :change_descriptor)",
            WALLET_TABLE_NAME,
            WALLET_TABLE_NAME,
        ))?;
        if let Some(change_descriptor) = &data.change_descriptor {
            change_descriptor_statement.execute(named_params! {
                ":id": 0,
                ":change_descriptor": Sql(change_descriptor.clone()),
            })?;
        }

        let mut network_statement = db_tx.prepare(&format!(
            "INSERT INTO {}(id, network) VALUES(:id, :network) ON CONFLICT(id) DO UPDATE SET network=COALESCE({}.network, :network)",
            WALLET_TABLE_NAME,
            WALLET_TABLE_NAME,
        ))?;
        if let Some(network) = data.network {
            network_statement.execute(named_params! {
                ":id": 0,
                ":network": Sql(network),
            })?;
        }

        // Insert or delete locked outpoints.
        let mut insert_stmt = db_tx.prepare(&format!(
            "INSERT OR IGNORE INTO {}(txid, vout) VALUES(:txid, :vout)",
            WALLET_OUTPOINT_LOCK_TABLE_NAME
        ))?;
        let mut delete_stmt = db_tx.prepare(&format!(
            "DELETE FROM {} WHERE txid=:txid AND vout=:vout",
            WALLET_OUTPOINT_LOCK_TABLE_NAME,
        ))?;
        for (&outpoint, &is_locked) in &data.locked_outpoints.outpoints {
            let bitcoin::OutPoint { txid, vout } = outpoint;
            if is_locked {
                insert_stmt.execute(named_params! {
                    ":txid": Sql(txid),
                    ":vout": vout,
                })?;
            } else {
                delete_stmt.execute(named_params! {
                    ":txid": Sql(txid),
                    ":vout": vout,
                })?;
            }
        }

        blocks::persist_to_sqlite(&data.local_chain, db_tx)?;
        graph::persist_to_sqlite(&data.tx_graph, db_tx)?;
        keys::persist_to_sqlite(&data.indexer, db_tx)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{hashes::Hash, OutPoint};

    #[test]
    fn sqlite_version_and_schema_match_the_wallet_contract() {
        assert!(rusqlite::version_number() >= 3_054_000);
        let mut db = WalletDb::open_in_memory().unwrap();
        WalletDb::initialize(&mut db).unwrap();
        let tx = db.0.transaction().unwrap();
        for (name, version) in [
            ("bdk_wallet", 1),
            ("bdk_txgraph", 3),
            ("bdk_keychaintxout", 1),
            ("bdk_localchain", 0),
        ] {
            assert_eq!(schema_version(&tx, name).unwrap(), Some(version), "{name}");
        }
    }

    #[test]
    fn one_failed_change_rolls_back_the_whole_transaction() {
        let mut db = WalletDb::open_in_memory().unwrap();
        WalletDb::initialize(&mut db).unwrap();
        let mut delta = ChangeSet::default();
        let op = OutPoint::null();
        delta.locked_outpoints.outpoints.insert(op, true);
        delta
            .tx_graph
            .last_seen
            .insert(bitcoin::Txid::all_zeros(), u64::MAX);
        assert!(WalletDb::persist(&mut db, &delta).is_err());
        assert_eq!(WalletDb::initialize(&mut db).unwrap(), ChangeSet::default());
        delta.tx_graph.last_seen.clear();
        WalletDb::persist(&mut db, &delta).unwrap();
        assert_eq!(WalletDb::initialize(&mut db).unwrap(), delta);
    }
}
