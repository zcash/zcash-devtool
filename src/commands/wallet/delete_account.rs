use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;
use zcash_client_backend::data_api::{Account as _, WalletWrite};
use zcash_client_sqlite::{WalletDb, util::SystemClock};

use crate::{commands::select_only_account, config::get_wallet_network, data::get_db_paths};

// Options accepted for the `delete-account` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to delete; required when the wallet has more than one
    /// account
    account_id: Option<Uuid>,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;

        let (_, db_data) = get_db_paths(wallet_dir.as_ref());
        let mut db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_only_account(&db_data, self.account_id)?;

        db_data.delete_account(account.id())?;

        Ok(())
    }
}
