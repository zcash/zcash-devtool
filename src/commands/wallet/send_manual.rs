//! `wallet send-manual`: builds a transaction from the inputs and outputs that the operator
//! names, bypassing the wallet backend's input selection, change strategy and proposal checks.

use clap::Args;

pub(crate) mod error;
pub(crate) mod keys;
pub(crate) mod recipient;
pub(crate) mod resolve;
pub(crate) mod settle;
pub(crate) mod spelling;

// Options accepted for the `wallet send-manual` command
#[derive(Debug, Args)]
pub(crate) struct Command {}

impl Command {
    pub(crate) async fn run(self, _wallet_dir: Option<String>) -> anyhow::Result<()> {
        Ok(())
    }
}
