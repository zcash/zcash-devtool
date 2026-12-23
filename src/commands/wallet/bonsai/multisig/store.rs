//! The record of cosigner accounts, policies and issued addresses in the wallet database.
//!
//! Devtool keeps four append-only tables in the wallet's SQLite file:
//!
//! - `devtool_bonsai_multisig_accounts`: a row when the wallet issues the key batch of a
//!   new threshold wallet. Each threshold wallet gets its own account, so no account serves
//!   two policies.
//! - `devtool_bonsai_multisig_policies`: a row when the cosigner accepts a policy. It binds
//!   the account to that one policy.
//! - `devtool_bonsai_multisig_addresses`: a row before the wallet shows the address of an
//!   index of a policy, as ZIP 48 Revision 1 requires.
//! - `devtool_bonsai_multisig_hardware_keys`: a row for each public key that a hardware
//!   signer returned for an account. A wallet that holds the seed derives its keys, and
//!   has no row here.
//!
//! The tables belong to devtool, not to `zcash_client_sqlite`. They move into the wallet
//! crates when those crates support post-quantum threshold wallets.

use rusqlite::{OptionalExtension, Transaction, named_params};
use time::OffsetDateTime;
use transparent::bundle::pq::bonsai::PublicKey;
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
    CREATE TABLE IF NOT EXISTS devtool_bonsai_multisig_hardware_keys (
        seed_fingerprint BLOB NOT NULL,
        account INTEGER NOT NULL,
        key_index INTEGER NOT NULL,
        public_key BLOB NOT NULL,
        recorded_at TEXT NOT NULL,
        PRIMARY KEY (seed_fingerprint, account, key_index),
        FOREIGN KEY (seed_fingerprint, account)
            REFERENCES devtool_bonsai_multisig_accounts (seed_fingerprint, account)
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
    /// A stored public key does not have the size of a Bonsai public key.
    #[error("a stored public key does not have the size of a Bonsai public key")]
    CorruptKey,
    /// The wallet did not issue as many keys for the account as the hardware signer
    /// returned.
    #[error(
        "the wallet issued {issued} keys for multisig account {account}, but the hardware signer returned {returned}"
    )]
    HardwareKeyCount {
        /// The multisig account.
        account: u32,
        /// The number of keys that the wallet issued for the account.
        issued: u32,
        /// The number of keys that the hardware signer returned.
        returned: usize,
    },
    /// The wallet already recorded another key of the hardware signer at this key index.
    #[error(
        "the wallet already recorded another key at key index {index} of multisig account {account}; do not use these keys, and check which hardware signer answered"
    )]
    HardwareKeyConflict {
        /// The multisig account.
        account: u32,
        /// The key index.
        index: u32,
    },
}

/// Whether a write added a row or found the same row already there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// The row is new.
    New,
    /// The same row was already there.
    AlreadyKnown,
}

/// A multisig account that the wallet issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IssuedAccount {
    cosigner: CosignerId,
    name: Name,
    key_count: u32,
}

impl IssuedAccount {
    /// The seed and the multisig account.
    pub(crate) fn cosigner(&self) -> &CosignerId {
        &self.cosigner
    }

    /// The name of the cosigner, as the other cosigners see it.
    pub(crate) fn name(&self) -> &Name {
        &self.name
    }

    /// The number of keys that the wallet issued for the account.
    pub(crate) fn key_count(&self) -> u32 {
        self.key_count
    }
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

    /// The multisig accounts that the wallet issued for the seed, in increasing order of
    /// the account.
    fn issued_accounts(
        &self,
        seed_fingerprint: &SeedFingerprint,
    ) -> Result<Vec<IssuedAccount>, Self::Error>;

    /// Records the keys that a hardware signer returned for `cosigner`.
    ///
    /// - Preconditions: the wallet issued the account of `cosigner`.
    /// - Inputs: `keys` holds the key at key index `i` at position `i`.
    /// - Outputs: [`Recorded::New`] if the keys are new, or [`Recorded::AlreadyKnown`] if
    ///   the wallet already recorded the same keys. It is an error if the wallet did not
    ///   issue exactly `keys.len()` keys for the account, or if the wallet already
    ///   recorded another key at a key index.
    /// - Side effects: adds a row for each new key.
    fn record_hardware_keys(
        &self,
        cosigner: &CosignerId,
        keys: &[PublicKey],
        recorded_at: OffsetDateTime,
    ) -> Result<Recorded, Self::Error>;

    /// The keys that a hardware signer returned for `cosigner`, with the key at key index
    /// `i` at position `i`. The list is empty if the wallet recorded no such key.
    fn hardware_keys(&self, cosigner: &CosignerId) -> Result<Vec<PublicKey>, Self::Error>;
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

/// The name of the table that records the accepted policies.
const POLICIES_TABLE: &str = "devtool_bonsai_multisig_policies";

/// Returns whether the wallet database has the table `table`.
fn has_table(connection: &rusqlite::Connection, table: &str) -> Result<bool, StoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )?)
}

/// Returns the number of multisig accounts that the wallet database records.
///
/// This function does not create the tables: a wallet that never used the multisig
/// commands has no table, and the count is then 0.
pub(crate) fn recorded_account_count(connection: &rusqlite::Connection) -> Result<u64, StoreError> {
    if !has_table(connection, ACCOUNTS_TABLE)? {
        return Ok(0);
    }
    let count: i64 = connection.query_row(
        &format!("SELECT COUNT(*) FROM {ACCOUNTS_TABLE}"),
        [],
        |row| row.get(0),
    )?;
    u64::try_from(count).map_err(|_| StoreError::CorruptInteger)
}

/// Returns the policies that the wallet database records as accepted, oldest first.
///
/// This function does not create the tables, so a command that is no multisig command can
/// call it: a wallet that never used the multisig commands has no table, and the list is
/// then empty.
pub(crate) fn accepted_policies(
    connection: &rusqlite::Connection,
) -> Result<Vec<StoredPolicy>, StoreError> {
    if !has_table(connection, POLICIES_TABLE)? {
        return Ok(Vec::new());
    }
    read_policies(connection)
}

/// Reads the accepted policies, oldest first.
///
/// - Preconditions: the table of the policies exists.
fn read_policies(connection: &rusqlite::Connection) -> Result<Vec<StoredPolicy>, StoreError> {
    let mut statement = connection.prepare(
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
        read_policies(self.transaction)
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

    fn issued_accounts(
        &self,
        seed_fingerprint: &SeedFingerprint,
    ) -> Result<Vec<IssuedAccount>, StoreError> {
        let mut statement = self.transaction.prepare(
            "SELECT account, cosigner_name, key_count FROM devtool_bonsai_multisig_accounts
             WHERE seed_fingerprint = :seed_fingerprint ORDER BY account",
        )?;
        let rows = statement.query_map(
            named_params! { ":seed_fingerprint": seed_fingerprint.to_bytes() },
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )?;
        let mut accounts = Vec::new();
        for row in rows {
            let (account, name, key_count) = row?;
            accounts.push(IssuedAccount {
                cosigner: CosignerId::new(*seed_fingerprint, account_from_row(account)?),
                name: Name::new(name)?,
                key_count: u32::try_from(key_count).map_err(|_| StoreError::CorruptInteger)?,
            });
        }
        Ok(accounts)
    }

    fn record_hardware_keys(
        &self,
        cosigner: &CosignerId,
        keys: &[PublicKey],
        recorded_at: OffsetDateTime,
    ) -> Result<Recorded, StoreError> {
        let account = u32::from(cosigner.account());
        let issued = self.issued_key_count(cosigner)?.unwrap_or(0);
        if usize::try_from(issued).ok() != Some(keys.len()) {
            return Err(StoreError::HardwareKeyCount {
                account,
                issued,
                returned: keys.len(),
            });
        }
        let stored = self.hardware_keys(cosigner)?;
        if stored.is_empty() {
            for (index, key) in (0u32..).zip(keys) {
                self.transaction.execute(
                    "INSERT INTO devtool_bonsai_multisig_hardware_keys
                         (seed_fingerprint, account, key_index, public_key, recorded_at)
                     VALUES (:seed_fingerprint, :account, :key_index, :public_key, :recorded_at)",
                    named_params! {
                        ":seed_fingerprint": cosigner.seed_fingerprint().to_bytes(),
                        ":account": account,
                        ":key_index": index,
                        ":public_key": key.as_bytes().as_slice(),
                        ":recorded_at": recorded_at,
                    },
                )?;
            }
            return Ok(Recorded::New);
        }
        // The count check above and the same check at the first record give both lists
        // the same length.
        match (0u32..)
            .zip(stored.iter().zip(keys))
            .find(|(_, (stored, returned))| stored != returned)
        {
            Some((index, _)) => Err(StoreError::HardwareKeyConflict { account, index }),
            None => Ok(Recorded::AlreadyKnown),
        }
    }

    fn hardware_keys(&self, cosigner: &CosignerId) -> Result<Vec<PublicKey>, StoreError> {
        let mut statement = self.transaction.prepare(
            "SELECT key_index, public_key FROM devtool_bonsai_multisig_hardware_keys
             WHERE seed_fingerprint = :seed_fingerprint AND account = :account
             ORDER BY key_index",
        )?;
        let rows = statement.query_map(
            named_params! {
                ":seed_fingerprint": cosigner.seed_fingerprint().to_bytes(),
                ":account": u32::from(cosigner.account()),
            },
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?;
        let mut keys = Vec::new();
        for (position, row) in rows.enumerate() {
            let (index, key) = row?;
            // The rows of an account are written together, from key index 0 without a gap.
            if usize::try_from(index).ok() != Some(position) {
                return Err(StoreError::CorruptInteger);
            }
            keys.push(PublicKey::from_bytes(&key).map_err(|_| StoreError::CorruptKey)?);
        }
        Ok(keys)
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
    fn the_accepted_policies_need_no_table() {
        let mut connection = Connection::open_in_memory().unwrap();
        // A wallet that never used the multisig commands has no table, and gets none.
        assert_eq!(accepted_policies(&connection).unwrap(), []);
        assert!(!has_table(&connection, POLICIES_TABLE).unwrap());

        let policy = vector_policy();
        let own = *policy.cosigners()[0].id();
        {
            let transaction = connection.transaction().unwrap();
            let store = SqliteThresholdStore::open(&transaction).unwrap();
            let now = OffsetDateTime::UNIX_EPOCH;
            store
                .record_account(&own, policy.cosigners()[0].name(), 2, now)
                .unwrap();
            store.record_policy(&own, &policy, now).unwrap();
            transaction.commit().unwrap();
        }
        let accepted = accepted_policies(&connection).unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].policy(), &policy);
        assert_eq!(accepted[0].own(), &own);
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
    fn hardware_keys_are_recorded_once_for_an_issued_account() {
        let mut connection = Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        let now = OffsetDateTime::UNIX_EPOCH;
        let batch = vector_batches().remove(0);
        let own = *batch.cosigner();
        let keys = batch.keys().to_vec();
        assert_eq!(keys.len(), 2);

        // The wallet did not issue the account yet.
        assert!(matches!(
            store.record_hardware_keys(&own, &keys, now),
            Err(StoreError::HardwareKeyCount {
                account: 0,
                issued: 0,
                returned: 2
            })
        ));
        store.record_account(&own, batch.name(), 2, now).unwrap();
        assert_eq!(
            store.issued_accounts(own.seed_fingerprint()).unwrap(),
            [IssuedAccount {
                cosigner: own,
                name: batch.name().clone(),
                key_count: 2
            }]
        );
        assert_eq!(store.hardware_keys(&own).unwrap(), []);

        // One key less than the wallet issued.
        assert!(matches!(
            store.record_hardware_keys(&own, &keys[..1], now),
            Err(StoreError::HardwareKeyCount {
                account: 0,
                issued: 2,
                returned: 1
            })
        ));
        assert_eq!(
            store.record_hardware_keys(&own, &keys, now).unwrap(),
            Recorded::New
        );
        assert_eq!(store.hardware_keys(&own).unwrap(), keys);
        assert_eq!(
            store.record_hardware_keys(&own, &keys, now).unwrap(),
            Recorded::AlreadyKnown
        );

        // Another key at key index 1 is refused, and the record does not change.
        let other = [keys[0], keys[0]];
        assert!(matches!(
            store.record_hardware_keys(&own, &other, now),
            Err(StoreError::HardwareKeyConflict {
                account: 0,
                index: 1
            })
        ));
        assert_eq!(store.hardware_keys(&own).unwrap(), keys);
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
