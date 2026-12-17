//! The record of cosigner accounts, policies and issued addresses in the wallet database.
//!
//! Devtool keeps three append-only tables in the wallet's SQLite file:
//!
//! - `devtool_bonsai_multisig_accounts`: a row when the wallet issues the key batch of a
//!   new threshold wallet. Each threshold wallet gets its own account, so no account serves
//!   two policies.
//! - `devtool_bonsai_multisig_policies`: a row when the cosigner accepts a policy. It binds
//!   the account to that one policy.
//! - `devtool_bonsai_multisig_addresses`: a row before the wallet shows the address of an
//!   index of a policy, as ZIP 48 Revision 1 requires.
//!
//! The tables belong to devtool, not to `zcash_client_sqlite`. They move into the wallet
//! crates when those crates support post-quantum threshold wallets.

use rusqlite::{OptionalExtension, Transaction, named_params};
use time::OffsetDateTime;
use zcash_keys::keys::transparent::pq::PqKeyIndex;
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::messages::{CosignerId, MessageError, Name, Policy, PolicyId};

/// The tables, created when they do not exist yet.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS devtool_bonsai_multisig_accounts (
        seed_fingerprint BLOB NOT NULL,
        account INTEGER NOT NULL,
        cosigner_name TEXT NOT NULL,
        key_count INTEGER NOT NULL,
        issued_at TEXT NOT NULL,
        PRIMARY KEY (seed_fingerprint, account)
    );
    CREATE TABLE IF NOT EXISTS devtool_bonsai_multisig_policies (
        seed_fingerprint BLOB NOT NULL,
        account INTEGER NOT NULL,
        policy_id BLOB NOT NULL,
        policy BLOB NOT NULL,
        accepted_at TEXT NOT NULL,
        PRIMARY KEY (seed_fingerprint, account),
        FOREIGN KEY (seed_fingerprint, account)
            REFERENCES devtool_bonsai_multisig_accounts (seed_fingerprint, account)
    );
    CREATE TABLE IF NOT EXISTS devtool_bonsai_multisig_addresses (
        policy_id BLOB NOT NULL,
        address_index INTEGER NOT NULL,
        issued_at TEXT NOT NULL,
        PRIMARY KEY (policy_id, address_index)
    );
";

/// A failure of the store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum StoreError {
    /// The database refused an operation.
    #[error("wallet database: {0}")]
    Database(#[from] rusqlite::Error),
    /// The seed has used every account below 2^31.
    #[error("the seed has no unused multisig account left")]
    NoAccountLeft,
    /// The account is already bound to another policy.
    #[error(
        "multisig account {0} is already in another policy; run `key-batch` again to issue a new multisig account"
    )]
    AccountInOtherPolicy(u32),
    /// A stored value does not decode.
    #[error("a stored row does not decode: {0}")]
    CorruptRow(#[from] MessageError),
    /// A stored integer is out of its range.
    #[error("a stored account, count or index is out of range")]
    CorruptInteger,
}

/// Whether a write added a row or found the same row already there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// The row is new.
    New,
    /// The same row was already there.
    AlreadyKnown,
}

/// A policy that the wallet accepted, with the cosigner that the wallet is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredPolicy {
    own: CosignerId,
    policy: Policy,
}

impl StoredPolicy {
    pub(crate) fn own(&self) -> &CosignerId {
        &self.own
    }

    pub(crate) fn policy(&self) -> &Policy {
        &self.policy
    }
}

/// The record of the cosigner accounts, policies and addresses of one wallet.
pub(crate) trait ThresholdStore {
    /// The failure of the store.
    type Error;

    /// The lowest account above every multisig account that the seed has issued.
    fn next_account(&self, seed_fingerprint: &SeedFingerprint) -> Result<AccountId, Self::Error>;

    /// The number of keys that the wallet issued for `cosigner`, if it issued any.
    fn issued_key_count(&self, cosigner: &CosignerId) -> Result<Option<u32>, Self::Error>;

    /// Records that the wallet issued `key_count` keys for `cosigner`.
    fn record_account(
        &self,
        cosigner: &CosignerId,
        name: &Name,
        key_count: u32,
        issued_at: OffsetDateTime,
    ) -> Result<(), Self::Error>;

    /// Binds the account of `cosigner` to `policy`. Refuses an account that another policy
    /// uses.
    fn record_policy(
        &self,
        cosigner: &CosignerId,
        policy: &Policy,
        accepted_at: OffsetDateTime,
    ) -> Result<Recorded, Self::Error>;

    /// The policies that the wallet accepted, oldest first.
    fn policies(&self) -> Result<Vec<StoredPolicy>, Self::Error>;

    /// Records that the wallet shows the address at `index` of a policy.
    fn record_address(
        &self,
        policy_id: &PolicyId,
        index: PqKeyIndex,
        issued_at: OffsetDateTime,
    ) -> Result<Recorded, Self::Error>;

    /// The address indices of a policy that the wallet has shown, in increasing order.
    fn issued_addresses(&self, policy_id: &PolicyId) -> Result<Vec<PqKeyIndex>, Self::Error>;
}

/// The store in the wallet's SQLite file, inside one database transaction.
pub(crate) struct SqliteThresholdStore<'a> {
    transaction: &'a Transaction<'a>,
}

impl<'a> SqliteThresholdStore<'a> {
    /// Creates the tables if they do not exist, and returns the store.
    pub(crate) fn open(transaction: &'a Transaction<'a>) -> Result<Self, StoreError> {
        transaction.execute_batch(SCHEMA)?;
        Ok(Self { transaction })
    }
}

/// The name of the table that records the issued multisig accounts.
const ACCOUNTS_TABLE: &str = "devtool_bonsai_multisig_accounts";

/// Returns the number of multisig accounts that the wallet database records.
///
/// This function does not create the tables: a wallet that never used the multisig
/// commands has no table, and the count is then 0.
pub(crate) fn recorded_account_count(connection: &rusqlite::Connection) -> Result<u64, StoreError> {
    let has_table: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [ACCOUNTS_TABLE],
        |row| row.get(0),
    )?;
    if !has_table {
        return Ok(0);
    }
    let count: i64 = connection.query_row(
        &format!("SELECT COUNT(*) FROM {ACCOUNTS_TABLE}"),
        [],
        |row| row.get(0),
    )?;
    u64::try_from(count).map_err(|_| StoreError::CorruptInteger)
}

fn account_from_row(value: i64) -> Result<AccountId, StoreError> {
    u32::try_from(value)
        .ok()
        .and_then(|value| AccountId::try_from(value).ok())
        .ok_or(StoreError::CorruptInteger)
}

fn index_from_row(value: i64) -> Result<PqKeyIndex, StoreError> {
    u32::try_from(value)
        .ok()
        .and_then(PqKeyIndex::from_u32)
        .ok_or(StoreError::CorruptInteger)
}

impl ThresholdStore for SqliteThresholdStore<'_> {
    type Error = StoreError;

    fn next_account(&self, seed_fingerprint: &SeedFingerprint) -> Result<AccountId, StoreError> {
        let highest: Option<i64> = self.transaction.query_row(
            "SELECT MAX(account) FROM devtool_bonsai_multisig_accounts
             WHERE seed_fingerprint = :seed_fingerprint",
            named_params! { ":seed_fingerprint": seed_fingerprint.to_bytes() },
            |row| row.get(0),
        )?;
        match highest {
            None => Ok(AccountId::ZERO),
            Some(highest) => u32::from(account_from_row(highest)?)
                .checked_add(1)
                .and_then(|next| AccountId::try_from(next).ok())
                .ok_or(StoreError::NoAccountLeft),
        }
    }

    fn issued_key_count(&self, cosigner: &CosignerId) -> Result<Option<u32>, StoreError> {
        let count: Option<i64> = self
            .transaction
            .query_row(
                "SELECT key_count FROM devtool_bonsai_multisig_accounts
                 WHERE seed_fingerprint = :seed_fingerprint AND account = :account",
                named_params! {
                    ":seed_fingerprint": cosigner.seed_fingerprint().to_bytes(),
                    ":account": u32::from(cosigner.account()),
                },
                |row| row.get(0),
            )
            .optional()?;
        count
            .map(|count| u32::try_from(count).map_err(|_| StoreError::CorruptInteger))
            .transpose()
    }

    fn record_account(
        &self,
        cosigner: &CosignerId,
        name: &Name,
        key_count: u32,
        issued_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.transaction.execute(
            "INSERT INTO devtool_bonsai_multisig_accounts
                 (seed_fingerprint, account, cosigner_name, key_count, issued_at)
             VALUES (:seed_fingerprint, :account, :cosigner_name, :key_count, :issued_at)",
            named_params! {
                ":seed_fingerprint": cosigner.seed_fingerprint().to_bytes(),
                ":account": u32::from(cosigner.account()),
                ":cosigner_name": name.as_str(),
                ":key_count": key_count,
                ":issued_at": issued_at,
            },
        )?;
        Ok(())
    }

    fn record_policy(
        &self,
        cosigner: &CosignerId,
        policy: &Policy,
        accepted_at: OffsetDateTime,
    ) -> Result<Recorded, StoreError> {
        let stored: Option<Vec<u8>> = self
            .transaction
            .query_row(
                "SELECT policy_id FROM devtool_bonsai_multisig_policies
                 WHERE seed_fingerprint = :seed_fingerprint AND account = :account",
                named_params! {
                    ":seed_fingerprint": cosigner.seed_fingerprint().to_bytes(),
                    ":account": u32::from(cosigner.account()),
                },
                |row| row.get(0),
            )
            .optional()?;
        let id = policy.id();
        match stored {
            Some(stored) if stored.as_slice() == id.as_bytes().as_slice() => {
                Ok(Recorded::AlreadyKnown)
            }
            Some(_) => Err(StoreError::AccountInOtherPolicy(u32::from(
                cosigner.account(),
            ))),
            None => {
                self.transaction.execute(
                    "INSERT INTO devtool_bonsai_multisig_policies
                         (seed_fingerprint, account, policy_id, policy, accepted_at)
                     VALUES (:seed_fingerprint, :account, :policy_id, :policy, :accepted_at)",
                    named_params! {
                        ":seed_fingerprint": cosigner.seed_fingerprint().to_bytes(),
                        ":account": u32::from(cosigner.account()),
                        ":policy_id": id.as_bytes().as_slice(),
                        ":policy": policy.encode(),
                        ":accepted_at": accepted_at,
                    },
                )?;
                Ok(Recorded::New)
            }
        }
    }

    fn policies(&self) -> Result<Vec<StoredPolicy>, StoreError> {
        let mut statement = self.transaction.prepare(
            "SELECT seed_fingerprint, account, policy FROM devtool_bonsai_multisig_policies
             ORDER BY accepted_at, rowid",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut policies = Vec::new();
        for row in rows {
            let (seed_fingerprint, account, policy) = row?;
            let seed_fingerprint: [u8; 32] = seed_fingerprint
                .try_into()
                .map_err(|_| StoreError::CorruptInteger)?;
            policies.push(StoredPolicy {
                own: CosignerId::new(
                    SeedFingerprint::from_bytes(seed_fingerprint),
                    account_from_row(account)?,
                ),
                policy: Policy::decode(&policy)?,
            });
        }
        Ok(policies)
    }

    fn record_address(
        &self,
        policy_id: &PolicyId,
        index: PqKeyIndex,
        issued_at: OffsetDateTime,
    ) -> Result<Recorded, StoreError> {
        let inserted = self.transaction.execute(
            "INSERT OR IGNORE INTO devtool_bonsai_multisig_addresses
                 (policy_id, address_index, issued_at)
             VALUES (:policy_id, :address_index, :issued_at)",
            named_params! {
                ":policy_id": policy_id.as_bytes().as_slice(),
                ":address_index": index.to_u32(),
                ":issued_at": issued_at,
            },
        )?;
        Ok(if inserted == 0 {
            Recorded::AlreadyKnown
        } else {
            Recorded::New
        })
    }

    fn issued_addresses(&self, policy_id: &PolicyId) -> Result<Vec<PqKeyIndex>, StoreError> {
        let mut statement = self.transaction.prepare(
            "SELECT address_index FROM devtool_bonsai_multisig_addresses
             WHERE policy_id = :policy_id ORDER BY address_index",
        )?;
        let rows = statement.query_map(
            named_params! { ":policy_id": policy_id.as_bytes().as_slice() },
            |row| row.get::<_, i64>(0),
        )?;
        let mut indices = Vec::new();
        for row in rows {
            indices.push(index_from_row(row?)?);
        }
        Ok(indices)
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;
    use crate::commands::wallet::bonsai::multisig::messages::tests::{
        vector_batches, vector_policy,
    };

    #[test]
    fn the_recorded_account_count_needs_no_table() {
        let mut connection = Connection::open_in_memory().unwrap();
        // A wallet that never used the multisig commands has no table.
        assert_eq!(recorded_account_count(&connection).unwrap(), 0);
        {
            let transaction = connection.transaction().unwrap();
            let store = SqliteThresholdStore::open(&transaction).unwrap();
            let batch = vector_batches().remove(0);
            store
                .record_account(
                    batch.cosigner(),
                    batch.name(),
                    2,
                    OffsetDateTime::UNIX_EPOCH,
                )
                .unwrap();
            transaction.commit().unwrap();
        }
        assert_eq!(recorded_account_count(&connection).unwrap(), 1);
    }

    #[test]
    fn accounts_are_issued_once_and_bound_to_one_policy() {
        let mut connection = Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        let now = OffsetDateTime::UNIX_EPOCH;
        let batch = vector_batches().remove(0);
        let own = *batch.cosigner();
        let fingerprint = own.seed_fingerprint();

        assert_eq!(store.next_account(fingerprint).unwrap(), AccountId::ZERO);
        store.record_account(&own, batch.name(), 2, now).unwrap();
        assert_eq!(u32::from(store.next_account(fingerprint).unwrap()), 1);
        assert_eq!(store.issued_key_count(&own).unwrap(), Some(2));
        assert!(store.record_account(&own, batch.name(), 2, now).is_err());

        let policy = vector_policy();
        assert_eq!(
            store.record_policy(&own, &policy, now).unwrap(),
            Recorded::New
        );
        assert_eq!(
            store.record_policy(&own, &policy, now).unwrap(),
            Recorded::AlreadyKnown
        );
        let other =
            Policy::from_batches(Name::new("Other".into()).unwrap(), 1, vector_batches()).unwrap();
        assert!(matches!(
            store.record_policy(&own, &other, now),
            Err(StoreError::AccountInOtherPolicy(0))
        ));
        let policies = store.policies().unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].policy(), &policy);
        assert_eq!(policies[0].own(), &own);
    }

    #[test]
    fn shown_addresses_are_recorded_once() {
        let mut connection = Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        let now = OffsetDateTime::UNIX_EPOCH;
        let id = vector_policy().id();
        let one = PqKeyIndex::from_u32(1).unwrap();
        assert_eq!(store.record_address(&id, one, now).unwrap(), Recorded::New);
        assert_eq!(
            store.record_address(&id, PqKeyIndex::ZERO, now).unwrap(),
            Recorded::New
        );
        assert_eq!(
            store.record_address(&id, one, now).unwrap(),
            Recorded::AlreadyKnown
        );
        assert_eq!(
            store.issued_addresses(&id).unwrap(),
            [PqKeyIndex::ZERO, one]
        );
    }
}
