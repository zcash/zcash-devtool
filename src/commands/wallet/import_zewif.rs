use clap::Args;
use std::path::PathBuf;

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_sqlite::util::SystemClock;

use crate::{
    config::{AddedKeys, WalletConfig},
    remote::ConnectionArgs,
    wallet_db::open_wallet_db,
};

use super::zewif::{
    DocumentEnrichments, KeyOptions, ZewifCommandError, check_document, fetch_enrichments,
    import_prepared, prepare_document, read_zewif_file, refuse_known_accounts,
};

// Options accepted for the `import-zewif` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// Path to the ZeWIF interchange file to import
    path: PathBuf,

    #[command(flatten)]
    keys: KeyOptions,

    /// Do not contact a lightwalletd server; import strictly from the
    /// document. Accounts without recorded tree states will be scanned from
    /// their birthday height (or Sapling activation) instead.
    #[arg(long)]
    offline: bool,

    #[command(flatten)]
    connection: ConnectionArgs,
}

/// An import failed after it began to change the wallet.
#[derive(Debug, thiserror::Error)]
pub(crate) enum IncompleteImport {
    /// The wallet config has the keys of the document, and the database has none of its accounts.
    #[error(
        "the wallet now holds the keys of the ZeWIF file, but has none of its accounts. When the \
         cause is gone, run the same command again"
    )]
    KeysOnly(#[source] ZewifCommandError),
    /// The database has the accounts, and does not watch their standalone transparent addresses.
    #[error(
        "the wallet now has the accounts of the ZeWIF file, but does not watch their standalone \
         transparent addresses. Delete the new accounts with `wallet delete-account`, then run \
         the same command again"
    )]
    AccountsOnly(#[source] ZewifCommandError),
}

/// Adds to an error what the failed import changed in the wallet.
///
/// Preconditions: [`import_prepared`] returned `error`.
///
/// Inputs: `error` is the error; `added` are the numbers of keys that the import added to the
/// wallet config.
///
/// Outputs: [`IncompleteImport`] if the import changed the wallet, and otherwise `error`.
///
/// Side effects: None.
fn incomplete_import(error: ZewifCommandError, added: &AddedKeys) -> anyhow::Error {
    match error {
        ZewifCommandError::RegisterKeys(_) | ZewifCommandError::UnexpectedReport => {
            IncompleteImport::AccountsOnly(error).into()
        }
        _ if *added != AddedKeys::default() => IncompleteImport::KeysOnly(error).into(),
        _ => error.into(),
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = WalletConfig::read(wallet_dir.as_ref())?.network();
        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
        let document = read_zewif_file(&self.path)?;
        check_document(&params, &document)?;
        self.keys.require_identity_file()?;
        let plan = self.keys.plan(&params, &document)?;
        refuse_known_accounts(&db_data, &document, &plan)?;

        let enrichments = if self.offline {
            DocumentEnrichments::default()
        } else {
            let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;
            fetch_enrichments(&mut client, &params, &document).await?
        };
        let prepared = prepare_document(&document, &plan, &enrichments);

        let added = self.keys.store(wallet_dir.as_ref(), &plan)?;
        import_prepared(&mut db_data, &prepared, &plan)
            .map_err(|error| incomplete_import(error, &added))?
            .print(&added);

        Ok(())
    }
}
