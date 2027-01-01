use std::borrow::BorrowMut;

use anyhow::anyhow;
use clap::Args;
use rand::{Rng, rand_core::UnwrapErr, rngs::SysRng};
use schemerz::MigratorError;
use zcash_client_backend::data_api::{SeedRelevance, WalletRead as _};
use zcash_client_sqlite::{
    FsBlockDb, WalletDb,
    chain::init::init_blockmeta_db,
    util::{Clock, SystemClock},
    wallet::init::{WalletMigrationError, init_wallet_db},
};
use zcash_protocol::{consensus::Parameters, zip315};

use crate::{
    config::WalletConfig,
    data::get_db_paths,
    error,
    seed::Seed,
    spend_authority::{imported_sapling_viewing_key, seed_derivation},
};

// Options accepted for the `upgrade` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the seeds of the wallet with
    #[arg(short, long)]
    identity: Option<String>,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let (fsblockdb_root, db_data) = get_db_paths(wallet_dir.as_ref());
        let mut db_cache = FsBlockDb::for_path(fsblockdb_root).map_err(error::Error::from)?;
        let mut db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;

        init_blockmeta_db(&mut db_cache)?;

        let seeds = match self.identity {
            Some(identity) => {
                let identities = age::IdentityFile::from_file(identity)?.into_identities()?;
                config.decrypt_seeds(&identities)?
            }
            None => vec![],
        };
        let seeds: Vec<_> = seeds.into_iter().map(|(_, seed)| seed).collect();
        let without_receivers = upgrade(&mut db_data, &seeds)?;

        if without_receivers > 0 {
            println!(
                "WARNING: {without_receivers} account(s) have no post-quantum receivers. The \
                 wallet library adds receivers to an account that was imported by its viewing key \
                 only if the wallet derived another account from the same seed."
            );
        }
        println!("Wallet successfully upgraded!");
        Ok(())
    }
}

/// Migrates the wallet database, and adds the post-quantum receivers that the accounts of the given
/// seeds lack.
///
/// The migrations receive the first seed from the start. A migration that uses a seed when it has
/// one (for example, to store the post-quantum receiver at key index 0 of each account that the
/// seed derives) therefore runs with it.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet database; `seeds` are the seeds that the wallet holds.
///
/// Outputs: the number of accounts of `seeds` that still lack post-quantum receivers.
/// `init_wallet_db` adds receivers for a seed only if the wallet itself derived an account from
/// that seed. It therefore skips an account that the user imported by its viewing key, unless the
/// wallet derived another account from the same seed. An error if a migration fails, if a
/// migration requires a seed and `seeds` is empty, or if the wallet has accounts that it derived
/// and no seed of `seeds` derives one of them.
///
/// Side effects: migrates the database, and adds the receivers.
fn upgrade<C, P, CL, R>(db: &mut WalletDb<C, P, CL, R>, seeds: &[Seed]) -> anyhow::Result<usize>
where
    C: BorrowMut<rusqlite::Connection>,
    P: Parameters + zip315::Parameters + 'static,
    CL: Clock + Clone + 'static,
    R: Rng + Clone + 'static,
{
    if seeds.is_empty() {
        return match init_wallet_db(db, None) {
            Err(MigratorError::Migration {
                error: WalletMigrationError::SeedRequired,
                ..
            }) => Err(anyhow!(
                "A migration requires the wallet seed; pass the identity file with -i"
            )),
            result => Ok(result.map(|()| 0)?),
        };
    }

    // `init_wallet_db` accepts one seed per call. It migrates the database before it reports
    // through `MigratorError::Adapter` that the wallet derived no account from the seed.
    let mut unused = vec![];
    for seed in seeds {
        match init_wallet_db(db, Some(seed.clone().into_bytes())) {
            Ok(()) => {}
            Err(MigratorError::Adapter(WalletMigrationError::SeedNotRelevant)) => unused.push(seed),
            Err(error) => return Err(error.into()),
        }
    }
    if let Some(seed) = unused.first()
        && unused.len() == seeds.len()
        && !matches!(
            db.seed_relevance_to_derived_accounts(seed.bytes())?,
            SeedRelevance::NoDerivedAccounts
        )
    {
        return Err(WalletMigrationError::SeedNotRelevant.into());
    }

    let mut without_receivers = 0;
    for id in db.get_account_ids()? {
        let Some(account) = db.get_account(id)? else {
            continue;
        };
        let has_unused_seed = seed_derivation(&account).is_some_and(|derivation| {
            unused
                .iter()
                .any(|seed| seed.fingerprint() == derivation.seed_fingerprint())
        });
        // An account of a single Sapling key has no post-quantum receivers.
        if has_unused_seed
            && imported_sapling_viewing_key(&account).is_none()
            && db.get_pq_spending_key_origins(id)?.is_empty()
        {
            without_receivers += 1;
        }
    }
    Ok(without_receivers)
}

#[cfg(test)]
mod tests {
    use super::*;

    use zcash_client_backend::data_api::{Account as _, AccountBirthday, WalletWrite as _};
    use zcash_primitives::block::BlockHash;

    use crate::{
        data::Network,
        testing::{DiskWallet, seed},
    };

    /// Adds account 0 of a seed, which the database derives from the seed.
    fn derive_account(wallet: &DiskWallet, seed: &Seed) {
        let birthday = AccountBirthday::from_sapling_activation(&Network::Test, BlockHash([0; 32]));
        wallet
            .db()
            .create_account("derived", seed.bytes(), &birthday, None)
            .unwrap();
    }

    #[test]
    fn an_upgrade_adds_receivers_to_the_accounts_of_every_held_seed() {
        let wallet = DiskWallet::new(Network::Test, None);
        let seeds = [seed(1), seed(2)];
        // The import of a viewing key stores no post-quantum receiver.
        let accounts = seeds.each_ref().map(|seed| {
            derive_account(&wallet, seed);
            wallet.import_account_of(seed, 1).id()
        });
        let receivers = || {
            accounts.map(|id| {
                let origins = wallet.db().get_pq_spending_key_origins(id).unwrap();
                origins.len()
            })
        };
        assert_eq!(receivers(), [0, 0]);

        // No account is derived from the first seed.
        let held = [seed(3), seeds[0].clone(), seeds[1].clone()];
        assert_eq!(upgrade(&mut wallet.db(), &held).unwrap(), 0);
        assert_eq!(receivers(), [1, 1]);
    }

    #[test]
    fn an_upgrade_counts_the_accounts_that_get_no_receivers() {
        let wallet = DiskWallet::new(Network::Test, None);
        derive_account(&wallet, &seed(1));
        // The wallet derived no account from the second seed.
        let imported = wallet.import_account_of(&seed(2), 0).id();
        assert_eq!(upgrade(&mut wallet.db(), &[seed(1), seed(2)]).unwrap(), 1);
        let origins = wallet.db().get_pq_spending_key_origins(imported).unwrap();
        assert!(origins.is_empty());
    }

    #[test]
    fn an_upgrade_with_only_seeds_of_other_wallets_is_an_error() {
        let wallet = DiskWallet::new(Network::Test, None);
        derive_account(&wallet, &seed(1));
        assert!(matches!(
            upgrade(&mut wallet.db(), &[seed(2), seed(3)])
                .unwrap_err()
                .downcast(),
            Ok(WalletMigrationError::SeedNotRelevant)
        ));
    }

    #[test]
    fn a_wallet_with_only_imported_accounts_can_be_upgraded_with_its_seed() {
        let wallet = DiskWallet::new(Network::Test, None);
        wallet.import_account_of(&seed(1), 0);
        assert_eq!(upgrade(&mut wallet.db(), &[seed(1)]).unwrap(), 1);
        assert_eq!(upgrade(&mut wallet.db(), &[]).unwrap(), 0);
    }
}
