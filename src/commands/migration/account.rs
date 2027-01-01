//! The account that a `migration` command acts on, and the state of the chain as its wallet
//! knows it.

use anyhow::anyhow;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rusqlite::Connection;
use uuid::Uuid;

use zcash_client_backend::data_api::{Account as _, WalletRead};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock, wallet::Account};
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_pool_migration::{satisfiability::DuenessTargets, wallet::WalletMigration};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    zip315::{self, TargetHeight},
};

use crate::{commands::select_account, config::WalletConfig, spend_authority::KeyStore};

use super::{crossing::MigrationWalletDb, store::InMemoryStore};

/// The adapter through which the migration engine reads the wallet to plan, build and rebuild.
pub(crate) type Adapter<'w, 'c, C, P> =
    WalletMigration<'w, MigrationWalletDb<'c, P>, InMemoryStore<C>>;

/// Wraps a connection as the wallet database that the migration engine reads.
///
/// - Preconditions: `conn` meets the requirements of [`WalletDb::from_connection`].
/// - Inputs: `params` is the network of the wallet.
/// - Outputs: the wallet database. It borrows the connection, so drop it before you open a
///   migration store over the same connection.
/// - Side effects: none.
pub(crate) fn wallet_db<P>(params: P, conn: &mut Connection) -> MigrationWalletDb<'_, P> {
    WalletDb::from_connection(conn, params, SystemClock, UnwrapErr(SysRng))
}

/// The account of a migration.
pub(crate) struct MigrationAccount {
    pub(crate) id: AccountUuid,
    /// The key that views the notes of the account.
    pub(crate) ufvk: UnifiedFullViewingKey,
    /// The account, from which the wallet finds the spending key.
    account: Account,
}

impl MigrationAccount {
    /// Selects the account of a migration.
    ///
    /// - Preconditions: none.
    /// - Inputs: `params` is the network of the wallet, `conn` is a connection to its database,
    ///   and `account_id` is the account that the user named.
    /// - Outputs: the account. An error if the wallet does not hold it, if the user named none
    ///   and the wallet does not hold exactly one, or if it has no unified full viewing key.
    /// - Side effects: none.
    pub(crate) fn select<P>(
        params: P,
        conn: &mut Connection,
        account_id: Option<Uuid>,
    ) -> anyhow::Result<Self>
    where
        P: Parameters + zip315::Parameters + 'static,
    {
        let account = select_account(&wallet_db(params, conn), account_id)?;
        let ufvk = account
            .ufvk()
            .cloned()
            .ok_or_else(|| anyhow!("the account has no unified full viewing key"))?;
        Ok(Self {
            id: account.id(),
            ufvk,
            account,
        })
    }

    /// Derives the spending key of the account.
    ///
    /// - Preconditions: none.
    /// - Inputs: `config` is the configuration of the wallet, and `identity` is the path of the
    ///   age identity file that decrypts the seed of the account.
    /// - Outputs: the key. An error if the wallet does not hold the seed that the account records,
    ///   if `identity` does not decrypt it, if the seed does not derive the viewing key of the
    ///   account, or if the account spends with an imported Sapling key.
    /// - Side effects: reads the file `identity`. The age plugin of a hardware identity can ask
    ///   the user for input.
    pub(crate) fn decrypt_spending_key(
        &self,
        config: &WalletConfig,
        identity: &str,
    ) -> anyhow::Result<UnifiedSpendingKey> {
        let params = config.network();
        let identities = age::IdentityFile::from_file(identity.to_owned())?.into_identities()?;
        let (usk, _) = KeyStore::for_accounts(config, &identities, [&self.account])?
            .authority(&params, &self.account)?
            .into_seed_keys()?;
        Ok(usk)
    }
}

/// The heights from which the migration engine decides which steps are due.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChainView {
    /// The height to which the wallet is fully scanned.
    pub(crate) scanned: BlockHeight,
    /// The latest chain tip that the wallet knows of.
    tip: BlockHeight,
}

impl ChainView {
    /// Reads the heights from the wallet.
    ///
    /// - Preconditions: none.
    /// - Inputs: `wallet` is the wallet database.
    /// - Outputs: the heights. An error if the wallet has not scanned any block.
    /// - Side effects: none.
    pub(crate) fn read<P>(wallet: &MigrationWalletDb<'_, P>) -> anyhow::Result<Self>
    where
        P: Parameters + zip315::Parameters + 'static,
    {
        let scanned = wallet
            .block_fully_scanned()
            .map_err(|e| anyhow!("wallet read failed: {e:?}"))?
            .ok_or_else(|| anyhow!("wallet has not scanned any blocks yet"))?
            .block_height();
        let tip = wallet
            .chain_height()
            .map_err(|e| anyhow!("wallet read failed: {e:?}"))?
            .ok_or_else(|| anyhow!("wallet is not synced"))?;
        Ok(Self { scanned, tip })
    }

    /// Converts the heights to those that the migration engine takes.
    ///
    /// - Preconditions: none.
    /// - Inputs: none.
    /// - Outputs: for each height, the height of the next block.
    /// - Side effects: none.
    pub(crate) fn targets(&self) -> DuenessTargets {
        DuenessTargets::new(
            TargetHeight::from(self.scanned + 1),
            TargetHeight::from(self.tip + 1),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use zcash_client_backend::data_api::AccountPurpose;

    use crate::{
        config::NewKeys,
        data::Network,
        spend_authority::{SeedRequired, SpendAuthorityError},
        testing::{DiskWallet, derived_from, seed, usk},
        wallet_db::open_wallet_connection,
    };

    /// The spending key with which `migration` signs for an account.
    fn spending_key(wallet: &DiskWallet, account: &Account) -> anyhow::Result<UnifiedSpendingKey> {
        let mut conn = open_wallet_connection(Some(&wallet.dir())).unwrap();
        MigrationAccount::select(Network::Main, &mut conn, Some(account.id().expose_uuid()))
            .unwrap()
            .decrypt_spending_key(&wallet.config(), &wallet.identity())
    }

    #[test]
    fn a_migration_signs_with_the_seed_that_the_account_records() {
        let wallet = DiskWallet::new(Network::Main, None);
        wallet.store_seeds(&[&seed(1), &seed(2)]);
        for byte in [1, 2] {
            let account = wallet.import_account_of(&seed(byte), 5);
            let key = spending_key(&wallet, &account).unwrap();
            assert!(
                key.to_unified_full_viewing_key()
                    .is_equivalent_to(account.ufvk().unwrap())
            );
        }
        let account = wallet.import_account_of(&seed(3), 0);
        assert!(matches!(
            spending_key(&wallet, &account).err().unwrap().downcast(),
            Ok(SpendAuthorityError::SeedNotHeld)
        ));
        let account = wallet.import(
            &usk(Network::Main, &seed(4), 0),
            derived_from(&seed(1), 0, None),
        );
        assert!(matches!(
            spending_key(&wallet, &account).err().unwrap().downcast(),
            Ok(SpendAuthorityError::ViewingKeyMismatch)
        ));
    }

    #[test]
    fn a_migration_refuses_an_account_of_an_imported_sapling_key() {
        let wallet = DiskWallet::new(Network::Main, None);
        let key = usk(Network::Main, &seed(1), 0).sapling().unwrap().clone();
        wallet.store(&NewKeys {
            seeds: vec![],
            sapling: vec![key.clone()],
            transparent: vec![],
        });
        let account = wallet.import(
            &UnifiedSpendingKey::from_parts(None, Some(key), None).unwrap(),
            AccountPurpose::Spending { derivation: None },
        );
        assert!(
            spending_key(&wallet, &account)
                .err()
                .unwrap()
                .is::<SeedRequired>()
        );
    }
}
