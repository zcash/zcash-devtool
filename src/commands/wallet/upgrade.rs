use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_sqlite::{
    FsBlockDb, WalletDb,
    chain::init::init_blockmeta_db,
    util::SystemClock,
    wallet::init::{WalletMigrationError, init_wallet_db},
};

use crate::{
    config::{get_wallet_network, get_wallet_seed},
    data::get_db_paths,
    error,
};

// Options accepted for the `upgrade` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the mnemonic phrase with
    #[arg(short, long)]
    identity: Option<String>,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;

        let (fsblockdb_root, db_data) = get_db_paths(wallet_dir.as_ref());
        let mut db_cache = FsBlockDb::for_path(fsblockdb_root).map_err(error::Error::from)?;
        let mut db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;

        init_blockmeta_db(&mut db_cache)?;

        // With an identity, the migrations receive the seed from the start, so that a
        // migration that uses the seed when it is present (for example, to store the
        // post-quantum receiver at key index 0 of each account that the seed derives) runs
        // with it. Without an identity, the seed is supplied only if a migration requires it.
        match self.identity {
            Some(identity) => {
                let identities = age::IdentityFile::from_file(identity)?.into_identities()?;
                init_wallet_db(
                    &mut db_data,
                    get_wallet_seed(wallet_dir, identities.iter().map(|i| i.as_ref() as _))?,
                )?;
            }
            None => match init_wallet_db(&mut db_data, None) {
                Ok(()) => {}
                Err(schemerz::MigratorError::Migration {
                    error: WalletMigrationError::SeedRequired,
                    ..
                }) => {
                    return Err(anyhow!(
                        "A migration requires the wallet seed; pass the identity file with -i"
                    ));
                }
                Err(e) => return Err(e.into()),
            },
        }

        println!("Wallet successfully upgraded!");
        Ok(())
    }
}
