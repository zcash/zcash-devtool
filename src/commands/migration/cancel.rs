use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;

use zcash_client_backend::data_api::Account as _;
use zcash_client_sqlite::{WalletDb, util::SystemClock};

use crate::{commands::select_account, config::get_wallet_network, data::get_db_paths};

use super::store::{migration_store, open_connection};

/// Options accepted for the `migration cancel` command.
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account whose migration to cancel
    account_id: Option<Uuid>,
}

impl Command {
    /// Cancels the account's pool migration at the user's request.
    ///
    /// - Preconditions: None.
    /// - Inputs: the wallet directory, and the account (required if the wallet has more than
    ///   one account).
    /// - Outputs: an error if the wallet or the migration store cannot be opened, or if the
    ///   store refuses the cancellation.
    /// - Side effects: in one database transaction, `zcash_client_sqlite` releases the note
    ///   reservations of every transaction of the migration that was never broadcast, and
    ///   records the migration as cancelled. With no pending migration, it only releases the
    ///   reservations that the latest migration record still holds. The command prints how
    ///   many transactions were released, already mined, or already broadcast.
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let params = get_wallet_network(wallet_dir.as_ref())?;
        let (_, db_path) = get_db_paths(wallet_dir.as_ref());
        let mut conn = open_connection(&db_path)?;

        // `WalletDb` and the migration store both borrow the connection, so the account is
        // resolved in its own scope first.
        let account_id = {
            let wallet_db =
                WalletDb::from_connection(&mut conn, params, SystemClock, UnwrapErr(SysRng));
            select_account(&wallet_db, self.account_id)?.id()
        };

        let outcome = migration_store(params, &mut conn, account_id)?
            .cancel_migration()
            .map_err(|e| anyhow!("cancelling the migration failed: {e:?}"))?;

        println!(
            "Released the note reservations of {} transaction(s) that were never broadcast.",
            outcome.released().len()
        );
        println!(
            "{} transaction(s) of the migration were already mined.",
            outcome.mined().len()
        );
        if !outcome.in_flight().is_empty() {
            println!(
                "{} transaction(s) were already broadcast and may still be mined.",
                outcome.in_flight().len()
            );
        }
        Ok(())
    }
}
