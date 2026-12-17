use clap::Subcommand;

pub(crate) mod advance;
pub(crate) mod cancel;
pub(crate) mod commit;
pub(crate) mod plan;
pub(crate) mod status;
mod store;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Preview a migration: the note-split denominations, funding notes, and transfer schedule.
    /// Read-only, no wallet changes.
    Plan(plan::Command),

    /// Commit a migration's preparation: build and pre-sign the first layer of preparation
    /// transactions, and persist the migration.
    Commit(commit::Command),

    /// Show the in-progress migration's status and what to do next.
    Status(status::Command),

    /// Advance an in-progress migration: prove the next transaction whose deferred anchor is
    /// ready. Stops (without erroring) at the first transaction that's ready to broadcast or
    /// needs rebuilding after expiry, since those steps aren't implemented yet.
    Advance(advance::Command),

    /// Cancel the in-progress migration: release the note reservations of its transactions
    /// that were never broadcast, and record it as cancelled. Transactions that were already
    /// broadcast may still be mined.
    Cancel(cancel::Command),
}
