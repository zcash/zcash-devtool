use clap::Subcommand;

mod account;
pub(crate) mod advance;
pub(crate) mod cancel;
pub(crate) mod commit;
mod crossing;
mod lock;
pub(crate) mod plan;
pub(crate) mod status;
mod store;
#[cfg(test)]
mod tests;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Preview a migration: the note-split denominations, funding notes, and transfer schedule.
    /// Read-only, no wallet changes.
    Plan(plan::Command),

    /// Commit a migration: build its transactions, sign each one that spends notes already in the
    /// wallet, and store the migration.
    Commit(commit::Command),

    /// Show the in-progress migration's status and what to do next.
    Status(status::Command),

    /// Perform the next step of an in-progress migration: build and sign transactions, prove
    /// them, or broadcast ONE transaction whose scheduled height has arrived.
    ///
    /// Run this command after each `wallet sync` until it reports that the migration is complete.
    /// Each run performs one step, and broadcasts at most one transaction, not before the height
    /// that `migration plan` or `migration commit` drew for it.
    Advance(advance::Command),

    /// Cancel the in-progress migration: release the note reservations of its transactions
    /// that were never broadcast, and record it as cancelled. Transactions that were already
    /// broadcast may still be mined.
    Cancel(cancel::Command),
}
