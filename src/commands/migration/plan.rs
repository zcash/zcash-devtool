use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rusqlite::Connection;

use zcash_pool_migration::{
    engine::{MigrationBackend as _, MigrationPlan, plan_migration},
    pools::crossing::{OrchardToIronwood, SaplingToIronwood},
    wallet::WalletMigration,
};
use zcash_protocol::{
    consensus::Parameters,
    zip315::{self, TargetHeight},
};

use crate::{config::get_wallet_network, wallet_db::open_wallet_connection};

use super::{
    account::{Adapter, MigrationAccount, wallet_db},
    crossing::{MigrationTarget, SourcePool, WalletCrossing},
    store::InMemoryStore,
};

/// Options accepted for the `migration plan` command.
#[derive(Debug, Args)]
pub(crate) struct Command {
    #[command(flatten)]
    target: MigrationTarget,
}

/// Plans the migration of the notes that `adapter` reads.
///
/// - Preconditions: none.
/// - Inputs: `params` is the network of the wallet.
/// - Outputs: the plan, and the height of the next block, which is the target height at which
///   the engine must build the plan. An error if the wallet is not synced, if
///   [`WalletCrossing::REQUIRED_UPGRADE`] is not active at that height, or if the account has
///   nothing to migrate.
/// - Side effects: none.
pub(super) fn plan_for_next_block<C, P>(
    params: &P,
    adapter: &Adapter<'_, '_, C, P>,
) -> anyhow::Result<(MigrationPlan, TargetHeight)>
where
    C: WalletCrossing,
    P: Parameters + zip315::Parameters + 'static,
{
    let next_block = adapter.chain_tip_height().map_err(|e| anyhow!("{e}"))? + 1;
    if !params.is_nu_active(C::REQUIRED_UPGRADE, next_block) {
        let activation = params
            .activation_height(C::REQUIRED_UPGRADE)
            .map_or("no activation height on this network".to_owned(), |h| {
                format!("activation height {h}")
            });
        return Err(anyhow!(
            "a migration {} is not possible before {}, which has {activation}; the next block \
             has height {next_block}",
            C::LABEL,
            C::REQUIRED_UPGRADE,
        ));
    }
    let plan =
        plan_migration(params, adapter, &mut UnwrapErr(SysRng)).map_err(|e| anyhow!("{e}"))?;
    Ok((plan, TargetHeight::from(next_block)))
}

/// Plans a migration of the notes of `account`.
///
/// - Preconditions: none.
/// - Inputs: `params` is the network of the wallet, and `conn` is a connection to its database.
/// - Outputs: the plan. An error if the wallet is not synced, if
///   [`WalletCrossing::REQUIRED_UPGRADE`] is not active at the height of the next block, or if
///   the account has nothing to migrate.
/// - Side effects: none.
pub(super) fn plan<C, P>(
    params: P,
    conn: &mut Connection,
    account: &MigrationAccount,
) -> anyhow::Result<MigrationPlan>
where
    C: WalletCrossing,
    P: Parameters + zip315::Parameters + Copy + 'static,
{
    let wallet = wallet_db(params, conn);
    let store = InMemoryStore::<C>::from(None);
    let adapter: Adapter<'_, '_, C, P> =
        WalletMigration::new(&wallet, account.id, account.ufvk.clone(), store);
    plan_for_next_block(&params, &adapter).map(|(plan, _)| plan)
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        match self.target.pool {
            SourcePool::Orchard => self.run_for::<OrchardToIronwood>(wallet_dir),
            SourcePool::Sapling => self.run_for::<SaplingToIronwood>(wallet_dir),
        }
    }

    fn run_for<C: WalletCrossing>(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let params = get_wallet_network(wallet_dir.as_ref())?;
        let mut conn = open_wallet_connection(wallet_dir.as_ref())?;
        let account = MigrationAccount::select(params, &mut conn, self.target.account_id)?;
        let plan = plan::<C, _>(params, &mut conn, &account)?;

        println!("Migration: {}", C::LABEL);
        println!("Note split:");
        println!("  Crossing values: {:?}", plan.crossing_values());
        println!("Funding notes ({}):", plan.funding_notes().len());
        for (i, value) in plan.funding_notes().iter().enumerate() {
            println!("  [{i}] {} zatoshi", value.into_u64());
        }
        println!(
            "Preparation: {} layer(s), {} transaction(s)",
            plan.preparation().layer_count(),
            plan.preparation().transaction_count()
        );
        println!("Transfer schedule ({} entries):", plan.schedule().len());
        for (i, s) in plan.schedule().iter().enumerate() {
            println!(
                "  [{i}] broadcast at {}, expiry {}",
                u32::from(s.scheduled_height()),
                s.expiry_height()
            );
        }

        Ok(())
    }
}
