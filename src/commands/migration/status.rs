use clap::Args;

use zcash_client_backend::data_api::Account as _;
use zcash_pool_migration::engine::{MigrationTxKind, MigrationTxState};
use zcash_pool_migration::pools::crossing::{OrchardToIronwood, SaplingToIronwood};
use zcash_pool_migration::state::{Blocker, NextAction};

use crate::{
    commands::select_account, config::get_wallet_network, wallet_db::open_wallet_connection,
};

use super::{
    account::{ChainView, wallet_db},
    crossing::{MigrationTarget, SourcePool, WalletCrossing, command_line},
};

/// Options accepted for the `migration status` command.
#[derive(Debug, Args)]
pub(crate) struct Command {
    #[command(flatten)]
    pub(super) target: MigrationTarget,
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

        // The two heights must come from the wallet, not from anything derived from the
        // migration's own schedule: dueness is judged against them, so a synthetic stand-in (the
        // schedule's own maximum, say) would make transactions look ready regardless of the real
        // chain. Matches `migration advance`.
        let (account_id, targets) = {
            let wallet = wallet_db(params, &mut conn);
            let account = select_account(&wallet, self.target.account_id)?;
            (account.id(), ChainView::read(&wallet)?.targets())
        };

        let Some(state) = C::load(&conn, account_id)? else {
            println!(
                "No {} migration in progress. Use `--pool` to select another source pool.",
                C::LABEL
            );
            return Ok(());
        };

        println!("Migration: {}", C::LABEL);
        println!("Status: {}", state.status().as_ref());
        println!(
            "Judged at scanned target {}, estimated target {}",
            u32::from(targets.scanned()),
            u32::from(targets.effective())
        );

        let statuses = state.transaction_statuses(targets);
        println!("Transactions ({}):", statuses.len());
        for tx in &statuses {
            let kind = match tx.kind() {
                MigrationTxKind::Preparation { layer, index } => {
                    format!("preparation layer={layer} index={index}")
                }
                MigrationTxKind::Transfer { crossing } => format!("transfer crossing={crossing}"),
            };
            let state_str = match tx.state() {
                MigrationTxState::Planned => "planned".to_string(),
                MigrationTxState::AwaitingSignature => "awaiting_signature".to_string(),
                MigrationTxState::Signed => "signed".to_string(),
                MigrationTxState::Proved => "proved".to_string(),
                MigrationTxState::Broadcast { txid } => {
                    format!("broadcast (txid {})", hex::encode(*txid.as_ref()))
                }
                MigrationTxState::Mined { txid, height } => {
                    format!("mined at {height} (txid {})", hex::encode(*txid.as_ref()))
                }
            };
            let blocker = match tx.blocked_on() {
                Some(Blocker::Dependencies) => " [blocked: dependencies]".to_string(),
                Some(Blocker::Schedule) => " [blocked: schedule]".to_string(),
                Some(Blocker::AnchorBoundary) => {
                    " [blocked: anchor boundary not yet settled]".to_string()
                }
                Some(Blocker::Signature) => " [blocked: awaiting external signature]".to_string(),
                Some(Blocker::ExpiryImminent) => {
                    " [blocked: expiry probably passed, withheld pending scan]".to_string()
                }
                Some(Blocker::Expired) => " [blocked: expired, needs rebuild]".to_string(),
                Some(Blocker::AwaitingReevaluation) => {
                    " [blocked: a node rejected its broadcast; sync and re-drive]".to_string()
                }
                Some(Blocker::Unsatisfiable) => {
                    // `UnsatisfiableKind` is `#[non_exhaustive]`; its stable wire name is what
                    // there is to render, and a future release may add one this build cannot
                    // name.
                    let kind = tx
                        .unsatisfiable_kind()
                        .map(|k| k.as_ref().to_owned())
                        .unwrap_or_else(|| "unknown".to_owned());
                    format!(" [blocked: can never mine ({kind})]")
                }
                None => match tx.action() {
                    Some(NextAction::Build) if tx.ready() => " [ready: build]".to_string(),
                    Some(NextAction::Prove) if tx.ready() => " [ready: prove]".to_string(),
                    Some(NextAction::Broadcast) if tx.ready() => " [ready: broadcast]".to_string(),
                    _ => String::new(),
                },
            };
            println!(
                "  [{}] {kind}: {state_str}, scheduled >= {}, expires after {}{blocker}",
                u32::from(tx.id()),
                u32::from(tx.scheduled_height()),
                tx.expiry_height(),
            );
        }

        // A read-only summary. The authoritative decision of what to do next is made by
        // `advance_migration` (which `migration advance` drives): it puts each candidate to the
        // wallet's satisfiability oracle and records what it finds, so it writes and this does
        // not. What is reported here is the state machine's own view, unverified.
        if state.is_terminal() {
            println!("Next: nothing -- the migration has reached a terminal status.");
        } else if state.replan_required() {
            println!(
                "Next: re-plan -- too much of the planned value can never mine (`{}` will say so).",
                command_line::<C>("advance")
            );
        } else if let Some(tx) = statuses.iter().find(|tx| tx.ready()) {
            let action = match tx.action() {
                Some(NextAction::Build) => "build",
                Some(NextAction::Prove) => "prove",
                Some(NextAction::Broadcast) => "broadcast",
                None => "act on",
            };
            println!(
                "Next: {action} transaction {} (`{}`)",
                u32::from(tx.id()),
                command_line::<C>("advance")
            );
        } else {
            println!("Next: waiting on dependencies, an anchor boundary, or a scheduled height");
        }

        let expired = state.expired_transactions(targets);
        if !expired.is_empty() {
            println!(
                "Expired without mining ({}): {}",
                expired.len(),
                expired
                    .iter()
                    .map(|id| u32::from(*id).to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        Ok(())
    }
}
