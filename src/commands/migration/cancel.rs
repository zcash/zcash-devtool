use anyhow::anyhow;
use clap::Args;

use zcash_client_backend::data_api::Account as _;
use zcash_pool_migration::pools::crossing::{OrchardToIronwood, SaplingToIronwood};

use crate::{
    commands::select_account, config::get_wallet_network, wallet_db::open_wallet_connection,
};

use super::{
    account::wallet_db,
    crossing::{MigrationTarget, SourcePool, WalletCrossing},
    lock::MigrationLock,
};

/// Options accepted for the `migration cancel` command.
#[derive(Debug, Args)]
pub(crate) struct Command {
    #[command(flatten)]
    pub(super) target: MigrationTarget,
}

impl Command {
    /// Cancels the account's pool migration at the user's request.
    ///
    /// - Preconditions: None.
    /// - Inputs: the wallet directory, the source pool of the migration, and the account
    ///   (required if the wallet has more than one account).
    /// - Outputs: an error if the wallet or the migration store cannot be opened, if another
    ///   `migration` command is changing the wallet, or if the store refuses the cancellation.
    /// - Side effects: in one database transaction, `zcash_client_sqlite` releases the note
    ///   reservations of every transaction of the migration that was never broadcast, and
    ///   records the migration as cancelled. With no pending migration, it only releases the
    ///   reservations that the latest migration record still holds. The command prints how
    ///   many transactions were released, already mined, or already broadcast.
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        match self.target.pool {
            SourcePool::Orchard => self.run_for::<OrchardToIronwood>(wallet_dir),
            SourcePool::Sapling => self.run_for::<SaplingToIronwood>(wallet_dir),
        }
    }

    fn run_for<C: WalletCrossing>(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let params = get_wallet_network(wallet_dir.as_ref())?;
        let _lock = MigrationLock::acquire(wallet_dir.as_ref())?;
        let mut conn = open_wallet_connection(wallet_dir.as_ref())?;

        let account_id =
            select_account(&wallet_db(params, &mut conn), self.target.account_id)?.id();

        let outcome = C::cancel(&mut conn, account_id)
            .map_err(|e| anyhow!("cancelling the migration failed: {e:?}"))?;

        println!("Migration: {}", C::LABEL);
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
