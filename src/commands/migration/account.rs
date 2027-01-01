//! The account that a `migration` command acts on, and the state of the chain as its wallet
//! knows it.

use anyhow::anyhow;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rusqlite::Connection;
use secrecy::ExposeSecret;
use uuid::Uuid;

use zcash_client_backend::data_api::{Account as _, WalletRead};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock};
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_pool_migration::{satisfiability::DuenessTargets, wallet::WalletMigration};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    zip315::{self, TargetHeight},
};

use crate::{commands::select_account, config::WalletConfig};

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
    /// The ZIP 32 index of the account, or `None` for an account that the wallet did not derive
    /// from a seed, such as an account of a hardware signer.
    account_index: Option<zip32::AccountId>,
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
            account_index: account.source().key_derivation().map(|d| d.account_index()),
        })
    }

    /// Derives the spending key of the account.
    ///
    /// - Preconditions: none.
    /// - Inputs: `config` is the configuration of the wallet, and `identity` is the path of the
    ///   age identity file that decrypts its mnemonic phrase.
    /// - Outputs: the key. An error if the wallet holds no seed, if `identity` does not decrypt
    ///   it, or if the wallet did not derive the account from a seed.
    /// - Side effects: reads the file `identity`. The age plugin of a hardware identity can ask
    ///   the user for input.
    pub(crate) fn decrypt_spending_key(
        &self,
        config: &mut WalletConfig,
        identity: &str,
    ) -> anyhow::Result<UnifiedSpendingKey> {
        let account_index = self.account_index.ok_or_else(|| {
            anyhow!("Cannot sign a migration in-process for an account with no key derivation")
        })?;
        let params = config.network();
        let identities = age::IdentityFile::from_file(identity.to_owned())?.into_identities()?;
        let seed = config
            .decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
            .ok_or_else(|| anyhow!("Seed must be present to sign a migration in-process"))?;
        UnifiedSpendingKey::from_seed(&params, seed.expose_secret(), account_index)
            .map_err(|e| anyhow!("{e:?}"))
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
