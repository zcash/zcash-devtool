use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;
use zcash_client_backend::data_api::{Account as _, WalletWrite};
use zcash_client_sqlite::util::SystemClock;

use crate::{commands::select_only_account, config::WalletConfig, wallet_db::open_wallet_db};

// Options accepted for the `delete-account` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to delete; required when the wallet has more than one
    /// account
    account_id: Option<Uuid>,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_only_account(&db_data, self.account_id)?;

        db_data.delete_account(account.id())?;

        let holds_key = account
            .ufvk()
            .and_then(|ufvk| ufvk.sapling())
            .is_some_and(|viewing_key| config.sapling_viewing_keys().contains(viewing_key));
        if holds_key {
            println!(
                "The wallet config keeps the encrypted Sapling spending key of the account. To \
                 restore the account, import the key again with `wallet import-sapling-extsk`. If \
                 you have no other copy of the key, save the `ciphertext` of its `[[sapling_extsk]]` \
                 entry in `keys.toml` to a file, and decrypt it with `age -d -i <identity_file>`."
            );
        }

        Ok(())
    }
}
