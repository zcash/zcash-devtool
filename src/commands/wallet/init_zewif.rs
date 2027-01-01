use anyhow::anyhow;
use clap::Args;
use std::{
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
};

use crate::{
    config::{KEYS_FILE, WalletConfig},
    data::{self, Network, get_db_paths},
    remote::ConnectionArgs,
};

use super::zewif::{
    DocumentEnrichments, check_document, document_network, fetch_enrichments, import_prepared,
    min_birthday_height, prepare_document, read_zewif_file,
};

// Options accepted for the `init-zewif` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// Path to the ZeWIF interchange file to import
    path: PathBuf,

    /// Import the wallet in view-only mode: no spending key material is
    /// retained, and every account is imported from its viewing key. This
    /// flag is currently required; spending imports are not yet supported.
    #[arg(long, required = true)]
    view_only: bool,

    /// Do not contact a lightwalletd server; import strictly from the
    /// document. Accounts without recorded tree states will be scanned from
    /// their birthday height (or Sapling activation) instead.
    #[arg(long)]
    offline: bool,

    /// Required for a regtest document: a TOML file giving the validator's
    /// activation height per network upgrade (keys: overwinter, sapling,
    /// blossom, heartwood, canopy, nu5, nu6, nu6_1, nu6_2, nu6_3, nu7, nu8;
    /// each a height or "never"; a missing key means the upgrade is inactive
    /// but warns on load). The heights are persisted verbatim in the wallet
    /// config so later commands agree, and are verified against any schedule
    /// the document records. Rejected for main/test documents.
    #[cfg(feature = "regtest_support")]
    #[arg(long)]
    activation_heights: Option<PathBuf>,

    #[command(flatten)]
    connection: ConnectionArgs,
}

/// The reasons why a new wallet cannot be put into its directory.
#[derive(Debug, thiserror::Error)]
enum CreateWalletError {
    /// The directory contains a file or a directory that the new wallet would replace.
    #[error(
        "{} exists already. Choose another wallet directory, or remove the old wallet first",
        .0.display()
    )]
    Exists(PathBuf),
    /// The directory cannot be read, or a file cannot be moved into it.
    #[error("cannot create the wallet in {}", directory.display())]
    Io {
        directory: PathBuf,
        source: io::Error,
    },
}

/// Returns an error if a directory has an entry with the given name.
///
/// - Preconditions: none.
/// - Inputs: the directory, and the name of the entry.
/// - Outputs: [`CreateWalletError::Exists`] if the entry exists. A symbolic link is an entry
///   even if its target does not exist. [`CreateWalletError::Io`] if the directory cannot be
///   read.
/// - Side effects: none.
fn check_absent(directory: &Path, name: &OsStr) -> Result<(), CreateWalletError> {
    let path = directory.join(name);
    match fs::symlink_metadata(&path) {
        Ok(_) => Err(CreateWalletError::Exists(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CreateWalletError::Io {
            directory: directory.to_owned(),
            source,
        }),
    }
}

/// Moves the files of a complete wallet into its directory.
///
/// - Preconditions: the two directories are in the same file system. No process has a file in
///   `from` open.
/// - Inputs: `from` is the directory that contains the files of the wallet. `to` is the
///   directory of the wallet.
/// - Outputs: [`CreateWalletError::Exists`] if `to` has an entry with the name of an entry of
///   `from`. [`CreateWalletError::Io`] if an entry cannot be moved.
/// - Side effects: moves each entry of `from`, and the wallet configuration last. Other
///   commands therefore do not find an incomplete wallet. After an error, moves the entries
///   back.
fn move_wallet(from: &Path, to: &Path) -> Result<(), CreateWalletError> {
    let io_error = |source| CreateWalletError::Io {
        directory: to.to_owned(),
        source,
    };
    let mut names = fs::read_dir(from)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(io_error)?;
    names.sort_by_key(|name| name == KEYS_FILE);

    for name in &names {
        check_absent(to, name)?;
    }
    for (moved, name) in names.iter().enumerate() {
        if let Err(source) = fs::rename(from.join(name), to.join(name)) {
            for name in &names[..moved] {
                // The first error is the one to report.
                let _ = fs::rename(to.join(name), from.join(name));
            }
            return Err(io_error(source));
        }
    }
    Ok(())
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        // `--view-only` is required while spending imports are unsupported,
        // so this always holds; the flag reserves the CLI shape.
        assert!(self.view_only);

        let (wallet_path, _) = get_db_paths(wallet_dir.as_ref());
        check_absent(&wallet_path, KEYS_FILE.as_ref())?;

        let document = read_zewif_file(&self.path)?;
        let network = document_network(&document)?;

        #[cfg(feature = "regtest_support")]
        let params = match network {
            ::zewif::Network::Mainnet | ::zewif::Network::Testnet => {
                if self.activation_heights.is_some() {
                    return Err(anyhow!(
                        "--activation-heights is only valid for regtest documents"
                    ));
                }
                if matches!(network, ::zewif::Network::Mainnet) {
                    Network::Main
                } else {
                    Network::Test
                }
            }
            ::zewif::Network::Regtest(_) => {
                let path = self.activation_heights.as_ref().ok_or_else(|| {
                    anyhow!("a regtest ZeWIF document requires --activation-heights <file>")
                })?;
                Network::Regtest(data::load_activation_heights(path)?)
            }
        };
        #[cfg(not(feature = "regtest_support"))]
        let params = match network {
            ::zewif::Network::Mainnet => Network::Main,
            ::zewif::Network::Testnet => Network::Test,
            ::zewif::Network::Regtest(_) => {
                return Err(anyhow!(
                    "regtest documents require the `regtest_support` feature"
                ));
            }
        };

        check_document(&params, &document)?;

        let enrichments = if self.offline {
            DocumentEnrichments::default()
        } else {
            let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;
            fetch_enrichments(&mut client, &params, &document).await?
        };
        let prepared = prepare_document(&document, &enrichments);

        // Create the wallet in a temporary directory, which is deleted if the import fails. The
        // same command can then run again with the same wallet directory.
        fs::create_dir_all(&wallet_path)?;
        let staging = tempfile::Builder::new()
            .prefix(".init-zewif-")
            .tempdir_in(&wallet_path)?;
        let staging_dir = staging
            .path()
            .to_str()
            .ok_or_else(|| anyhow!("the path of the wallet directory is not valid UTF-8"))?
            .to_owned();

        let birthday = min_birthday_height(&params, &prepared);
        WalletConfig::init_without_mnemonic(Some(&staging_dir), birthday, params)?;
        let mut db_data = data::init_dbs(params, Some(&staging_dir))?;
        let outcome = import_prepared(&mut db_data, &prepared)?;
        // Close the database before its file moves.
        drop(db_data);
        move_wallet(staging.path(), &wallet_path)?;
        outcome.print();

        Ok(())
    }
}
