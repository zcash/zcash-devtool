//! Exports the contents of a zcashd `wallet.dat` file as a ZeWIF document.
//!
//! The document holds the spending keys of the wallet in encrypted form. Its viewing keys,
//! addresses and transactions are not encrypted.
//!
//! The command reads the file of a zcashd wallet, not a wallet directory of this tool. The
//! `wallet init-zewif` and `wallet import-zewif` commands read the document that it writes.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use secrecy::Zeroize;
use zcash_client_backend::proto::service;
use zcash_protocol::consensus::{Parameters, UPGRADES_IN_ORDER};
use zewif::{AccountPurpose, AccountViewingKey, Secrets, Zewif};
use zewif_zcashd::{
    BDBDump, EncryptedKeyPolicy, ParseOptions, RegtestActivations, SecretVec, ZcashdDump,
    ZcashdParser, ZcashdWallet, migrate_to_zewif,
};

use crate::{
    commands::wallet::zewif::network_name,
    data::Network,
    helpers::{identity::recipients_for_identity_file, private_file::create_private_file},
    remote::ConnectionArgs,
};

/// The names of the `wallet.dat` records that hold encrypted key material.
const ENCRYPTED_KEY_RECORDS: [&str; 5] =
    ["ckey", "csapzkey", "czkey", "chdseed", "cmnemonicphrase"];

// Options accepted for the `zcashd-to-zewif` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// Path to the zcashd `wallet.dat` file to read. Stop zcashd first, or give a copy
    /// of the file
    wallet_dat: PathBuf,

    /// Path of the ZeWIF file to create. The command refuses to overwrite a file
    output: PathBuf,

    /// age identity file to encrypt the spending keys to (generated if it doesn't exist).
    /// Nothing else in the ZeWIF file is encrypted
    #[arg(short, long)]
    identity: String,

    /// Leave out the encrypted spending keys of an encrypted wallet, instead of asking for
    /// its passphrase. The export still contains the keys that the wallet file holds without
    /// encryption. zcashd can leave the seed of an encrypted wallet in that form
    #[arg(long)]
    skip_encrypted: bool,

    /// The block height to record as the height of the chain tip at the time of the export.
    /// With this option, the command does not contact a server. Without it, the command asks
    /// the server for the height
    #[arg(long)]
    export_height: Option<u32>,

    /// The network of a wallet that does not record its own network, as is the case for
    /// wallets that only old versions of zcashd have opened
    #[arg(short, long)]
    #[arg(value_parser = Network::parse)]
    network: Option<Network>,

    /// For a regtest wallet: a TOML file giving the validator's activation height per
    /// network upgrade, in the format that `wallet init` accepts. The ZeWIF file records
    /// these heights. Rejected for main and test wallets
    #[cfg(feature = "regtest_support")]
    #[arg(long)]
    activation_heights: Option<PathBuf>,

    #[command(flatten)]
    connection: ConnectionArgs,
}

/// The reasons why a zcashd wallet cannot be exported.
#[derive(Debug, thiserror::Error)]
enum ExportError {
    /// The wallet file cannot be read as a zcashd wallet.
    #[error("cannot read the zcashd wallet {}", path.display())]
    ReadWallet {
        path: PathBuf,
        source: Box<zewif_zcashd::Error>,
    },
    /// The passphrase of an encrypted wallet cannot be read from the operator.
    #[error("cannot read the wallet passphrase")]
    ReadPassphrase(#[source] io::Error),
    /// The network given on the command line is not the one that the wallet records.
    #[error("the wallet is a {recorded} wallet, but --network is {requested}")]
    NetworkMismatch {
        recorded: &'static str,
        requested: &'static str,
    },
    /// `--activation-heights` was given for a Mainnet or Testnet wallet.
    #[cfg(feature = "regtest_support")]
    #[error("--activation-heights is only valid for a regtest wallet")]
    ActivationHeightsNotRegtest,
    /// The wallet is a regtest wallet, and this build cannot connect to a regtest server.
    #[cfg(not(feature = "regtest_support"))]
    #[error(
        "connecting to a regtest server requires the `regtest_support` feature; \
         give --export-height to export this wallet without a server"
    )]
    RegtestUnsupported,
    /// The server reported a chain tip height that is not a block height.
    #[error("the server reported an invalid chain tip height, {0}")]
    InvalidTipHeight(u64),
    /// The parsed wallet has no representation as a ZeWIF document.
    #[error("cannot convert the wallet to a ZeWIF document")]
    Convert(#[source] Box<zewif_zcashd::Error>),
    /// The document cannot be serialized.
    #[error("cannot serialize the ZeWIF document")]
    Serialize(#[source] zewif::Error),
    /// The spending keys cannot be encrypted.
    #[error("cannot encrypt the spending keys")]
    Encrypt(#[source] zewif::Error),
    /// The output file exists already, or cannot be created or written.
    #[error("cannot create the ZeWIF file {}", path.display())]
    WriteOutput { path: PathBuf, source: io::Error },
}

/// The contents of a `wallet.dat` file.
struct WalletContents {
    wallet: ZcashdWallet,
    /// The number of records of each name that the parser did not interpret.
    uninterpreted: BTreeMap<String, usize>,
    /// The number of records without a readable name.
    unnamed: usize,
    /// The number of encrypted key records left out of `wallet`.
    skipped_encrypted: usize,
}

/// Reads a zcashd `wallet.dat` file.
///
/// - Preconditions: no other process writes to the file.
/// - Inputs: `fallback_network` is the network of a wallet that does not record one. If
///   `skip_encrypted` is set, encrypted key material is left out; otherwise `passphrase`
///   supplies the wallet passphrase, and is called only if the wallet is encrypted.
/// - Outputs: the contents of the wallet, or an error if the file is not a readable zcashd
///   wallet or if the passphrase is wrong.
/// - Side effects: runs the `db_dump` utility, and those of `passphrase`. It does not modify
///   the file.
fn read_wallet(
    path: &Path,
    fallback_network: Option<zewif::Network>,
    skip_encrypted: bool,
    passphrase: impl FnOnce() -> io::Result<SecretVec<u8>>,
) -> Result<WalletContents, ExportError> {
    let read_error = |source| ExportError::ReadWallet {
        path: path.to_owned(),
        source: Box::new(source),
    };
    let options = |policy| {
        let options = ParseOptions::new().encrypted_key_policy(policy);
        match &fallback_network {
            Some(network) => options.fallback_network(network.clone()),
            None => options,
        }
    };

    let database = BDBDump::from_file(path).map_err(|e| read_error(e.into()))?;
    let dump = ZcashdDump::from_bdb_dump(&database, false).map_err(|e| read_error(e.into()))?;

    let policy = if skip_encrypted {
        EncryptedKeyPolicy::Skip
    } else {
        EncryptedKeyPolicy::Reject
    };
    let (wallet, unparsed) = match ZcashdParser::parse_dump_with_options(&dump, options(policy)) {
        Err(zewif_zcashd::Error::EncryptedWalletRequiresPassphrase) => {
            let passphrase = passphrase().map_err(ExportError::ReadPassphrase)?;
            ZcashdParser::parse_dump_with_options(
                &dump,
                options(EncryptedKeyPolicy::Decrypt(passphrase)),
            )
        }
        result => result,
    }
    .map_err(read_error)?;

    Ok(WalletContents {
        wallet,
        uninterpreted: unparsed
            .into_iter()
            .fold(BTreeMap::new(), |mut counts, key| {
                *counts.entry(key.keyname).or_default() += 1;
                counts
            }),
        unnamed: database.data_records.len() - dump.records().len(),
        skipped_encrypted: if skip_encrypted {
            dump.records()
                .keys()
                .filter(|key| ENCRYPTED_KEY_RECORDS.contains(&key.keyname.as_str()))
                .count()
        } else {
            0
        },
    })
}

/// Asks the operator for the wallet passphrase.
///
/// - Preconditions: none.
/// - Inputs: none.
/// - Outputs: the passphrase without its line ending, or an error if it cannot be read.
/// - Side effects: if standard input is a terminal, prints a prompt and reads the passphrase
///   from the terminal. Otherwise, reads the first line of standard input.
fn prompt_passphrase() -> io::Result<SecretVec<u8>> {
    if io::stdin().is_terminal() {
        rpassword::prompt_password("Enter the passphrase of the zcashd wallet: ")
            .map(|passphrase| SecretVec::new(passphrase.into_bytes()))
    } else {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        let passphrase = SecretVec::new(line.trim_end_matches(['\r', '\n']).as_bytes().to_vec());
        line.zeroize();
        Ok(passphrase)
    }
}

/// Converts a network of this tool to its ZeWIF form.
///
/// - Preconditions: none.
/// - Inputs: the network to convert.
/// - Outputs: the ZeWIF network. A regtest network has an empty activation schedule.
/// - Side effects: none.
fn to_zewif_network(network: &Network) -> zewif::Network {
    match network {
        Network::Main => zewif::Network::Mainnet,
        Network::Test => zewif::Network::Testnet,
        #[cfg(feature = "regtest_support")]
        Network::Regtest(_) => zewif::Network::Regtest(zewif::RegtestParams::default()),
    }
}

/// Converts the network that a zcashd wallet records to a network of this tool.
///
/// - Preconditions: none.
/// - Inputs: the network to convert. Its activation schedule is not used.
/// - Outputs: the network of this tool. A regtest network has the default activation heights,
///   or is an error in a build without the `regtest_support` feature.
/// - Side effects: none.
fn from_zewif_network(network: &zewif::Network) -> Result<Network, ExportError> {
    match network {
        zewif::Network::Mainnet => Ok(Network::Main),
        zewif::Network::Testnet => Ok(Network::Test),
        #[cfg(feature = "regtest_support")]
        zewif::Network::Regtest(_) => Ok(Network::default_regtest()),
        #[cfg(not(feature = "regtest_support"))]
        zewif::Network::Regtest(_) => Err(ExportError::RegtestUnsupported),
    }
}

/// Returns the ZeWIF activation schedule of a network.
///
/// - Preconditions: none.
/// - Inputs: the network of which to describe the network upgrades.
/// - Outputs: the activation height of each network upgrade that activates on the network.
/// - Side effects: none.
fn activation_schedule(network: &Network) -> RegtestActivations {
    RegtestActivations::Schedule(zewif::RegtestParams::new(
        UPGRADES_IN_ORDER
            .iter()
            .filter_map(|upgrade| {
                network
                    .activation_height(*upgrade)
                    .map(|height| (u32::from(upgrade.branch_id()), u32::from(height)))
            })
            .collect(),
    ))
}

/// Encrypts the secret store of a ZeWIF document with age.
///
/// - Preconditions: none.
/// - Inputs: `document` is the document to change. `recipients` are the age recipients that
///   can decrypt the secret store.
/// - Outputs: an error if age cannot encrypt to the recipients.
/// - Side effects: replaces the secret store in `document` with its ciphertext. Does not
///   change a document that has no secret store, or that has an encrypted one.
fn encrypt_secrets<'a>(
    document: &mut Zewif,
    recipients: impl Iterator<Item = &'a dyn age::Recipient>,
) -> Result<(), ExportError> {
    if let Some(Secrets::Plain(store)) = document.secrets() {
        let encrypted = store.encrypt(recipients).map_err(ExportError::Encrypt)?;
        document.set_secrets(Secrets::Encrypted(encrypted));
    }
    Ok(())
}

/// A report of what a `wallet.dat` file contained and what its ZeWIF document contains.
///
/// The report contains the names of accounts and the numbers of keys. It contains no key
/// material.
struct Summary<'a> {
    contents: &'a WalletContents,
    document: &'a Zewif,
}

impl fmt::Display for Summary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let WalletContents {
            wallet,
            uninterpreted,
            unnamed,
            skipped_encrypted,
        } = self.contents;

        writeln!(f, "Read from the zcashd wallet:")?;
        writeln!(f, "  Network: {}", network_name(wallet.network()))?;
        writeln!(f, "  zcashd version: {}", wallet.client_version())?;
        writeln!(f, "  Transactions: {}", wallet.transactions().len())?;
        writeln!(
            f,
            "  Transparent keys: {}",
            wallet.keys().keypairs().count()
        )?;
        writeln!(
            f,
            "  Sapling addresses: {}",
            wallet.sapling_z_addresses().len()
        )?;
        writeln!(
            f,
            "  Unified accounts: {}",
            wallet.unified_accounts().account_metadata.len()
        )?;

        writeln!(f, "Exported to the ZeWIF document:")?;
        writeln!(
            f,
            "  Export height: {}",
            u32::from(self.document.export_height())
        )?;
        for zewif_wallet in self.document.wallets() {
            writeln!(f, "  Accounts: {}", zewif_wallet.accounts().len())?;
            for account in zewif_wallet.accounts() {
                write_account(f, account)?;
            }
            writeln!(
                f,
                "  Address book entries: {}",
                zewif_wallet.address_book().len()
            )?;
        }
        writeln!(
            f,
            "  Transactions: {} ({} with a mined height)",
            self.document.transactions().len(),
            self.document
                .transactions()
                .values()
                .filter(|tx| tx.mined_height().is_some())
                .count()
        )?;
        match self.document.secrets() {
            None => writeln!(f, "  Spending keys: none")?,
            Some(Secrets::Encrypted(_)) => writeln!(f, "  Spending keys: encrypted")?,
            Some(Secrets::Plain(store)) => writeln!(
                f,
                "  Spending keys: {} seed(s), {} transparent, {} Sapling, {} Sprout, {} unified",
                store.seeds().len(),
                store.transparent_keys().len(),
                store.sapling_keys().len(),
                store.sprout_keys().len(),
                store.unified_keys().len()
            )?,
        }

        if *skipped_encrypted > 0 {
            writeln!(
                f,
                "WARNING: {skipped_encrypted} encrypted key record(s) were left out"
            )?;
        }
        if !uninterpreted.is_empty() {
            let records = uninterpreted
                .iter()
                .map(|(name, count)| format!("{name} ({count})"))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(f, "WARNING: these records were not exported: {records}")?;
        }
        if *unnamed > 0 {
            writeln!(
                f,
                "WARNING: {unnamed} record(s) with an unreadable name were not exported"
            )?;
        }
        Ok(())
    }
}

/// Writes the line of a [`Summary`] that describes one account.
///
/// - Preconditions: none.
/// - Inputs: `f` is the formatter to write to. `account` is the account to describe.
/// - Outputs: an error if `f` cannot be written to.
/// - Side effects: writes one line to `f`.
fn write_account(f: &mut fmt::Formatter<'_>, account: &zewif::Account) -> fmt::Result {
    let viewing_key = match account.viewing_key() {
        AccountViewingKey::Ufvk(_) => "unified viewing key",
        AccountViewingKey::SaplingExtFvk(_) => "Sapling viewing key",
        AccountViewingKey::SproutViewingKey(_) => "Sprout viewing key",
        AccountViewingKey::TransparentAddressSet => "transparent addresses without a viewing key",
    };
    let purpose = match account.purpose() {
        Some(AccountPurpose::Spending) => "spending",
        Some(AccountPurpose::ViewOnly) => "view-only",
        None => "unknown purpose",
    };
    write!(f, "    - '{}'", account.name())?;
    if let Some(provenance) = account.provenance() {
        write!(f, " [{provenance}]")?;
    }
    writeln!(
        f,
        ": {viewing_key}, {purpose}, {} address(es), {} transaction(s) with received outputs",
        account.addresses().len(),
        account.relevant_transactions().len()
    )
}

impl Command {
    /// Returns the regtest network that the `--activation-heights` file describes.
    ///
    /// - Preconditions: none.
    /// - Inputs: `recorded` is the network that the zcashd wallet records.
    /// - Outputs: the network, or `None` if the option is absent. Returns an error if the file
    ///   is not valid, or if `recorded` is not a regtest network.
    /// - Side effects: reads the file.
    #[cfg(feature = "regtest_support")]
    fn stated_regtest_network(
        &self,
        recorded: &zewif::Network,
    ) -> Result<Option<Network>, anyhow::Error> {
        match (&self.activation_heights, recorded) {
            (None, _) => Ok(None),
            (Some(path), zewif::Network::Regtest(_)) => Ok(Some(Network::Regtest(
                crate::data::load_activation_heights(path)?,
            ))),
            (Some(_), _) => Err(ExportError::ActivationHeightsNotRegtest.into()),
        }
    }

    /// Returns `None`, because this build has no `--activation-heights` option.
    ///
    /// - Preconditions, inputs and side effects: none.
    /// - Outputs: always `None`.
    #[cfg(not(feature = "regtest_support"))]
    fn stated_regtest_network(
        &self,
        _recorded: &zewif::Network,
    ) -> Result<Option<Network>, anyhow::Error> {
        Ok(None)
    }

    /// Asks the server for the height of the chain tip.
    ///
    /// - Preconditions: none.
    /// - Inputs: `network` is the network to which the server belongs.
    /// - Outputs: the height, or an error if the server cannot be reached or if the height is
    ///   not valid.
    /// - Side effects: connects to the server.
    async fn fetch_tip_height(&self, network: Network) -> Result<u32, anyhow::Error> {
        let height = self
            .connection
            .connect(network, None::<&Path>)
            .await?
            .get_latest_block(service::ChainSpec::default())
            .await?
            .into_inner()
            .height;
        Ok(u32::try_from(height).map_err(|_| ExportError::InvalidTipHeight(height))?)
    }

    /// Exports the wallet, and prints a summary of the exported contents.
    ///
    /// - Preconditions: none.
    /// - Inputs: the options of the command.
    /// - Outputs: an error if the wallet cannot be read or converted, or if the output file
    ///   exists or cannot be written.
    /// - Side effects: creates the output file, and the age identity file if it does not exist
    ///   and the wallet has spending keys. Can ask the operator for a passphrase, and the
    ///   server for the height of the chain tip. Prints to standard output.
    pub(crate) async fn run(self) -> Result<(), anyhow::Error> {
        let requested_network = self.network.as_ref().map(to_zewif_network);
        let contents = read_wallet(
            &self.wallet_dat,
            requested_network.clone(),
            self.skip_encrypted,
            prompt_passphrase,
        )?;

        let recorded_network = contents.wallet.network();
        let recorded = network_name(recorded_network);
        if let Some(requested) = requested_network.as_ref().map(network_name)
            && requested != recorded
        {
            return Err(ExportError::NetworkMismatch {
                recorded,
                requested,
            }
            .into());
        }

        let regtest_network = self.stated_regtest_network(recorded_network)?;
        let export_height = match (self.export_height, regtest_network) {
            (Some(height), _) => height,
            (None, Some(network)) => self.fetch_tip_height(network).await?,
            (None, None) => {
                self.fetch_tip_height(from_zewif_network(recorded_network)?)
                    .await?
            }
        };

        let mut document = migrate_to_zewif(
            &contents.wallet,
            zewif::BlockHeight::from_u32(export_height),
            regtest_network.as_ref().map(activation_schedule),
        )
        .map_err(|e| ExportError::Convert(Box::new(e.into())))?;
        let summary = Summary {
            contents: &contents,
            document: &document,
        }
        .to_string();

        let has_secrets = document.secrets().is_some();
        if has_secrets {
            let recipients =
                recipients_for_identity_file(self.identity.clone(), "the spending keys")?;
            encrypt_secrets(
                &mut document,
                recipients
                    .iter()
                    .map(|recipient| recipient.as_ref() as &dyn age::Recipient),
            )?;
        }
        let bytes = document.to_bytes().map_err(ExportError::Serialize)?;
        create_private_file(&self.output)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .map_err(|source| ExportError::WriteOutput {
                path: self.output.clone(),
                source,
            })?;

        print!("{summary}");
        println!("Wrote {} bytes to {}", bytes.len(), self.output.display());
        if has_secrets {
            println!(
                "The spending keys in this file are encrypted to the age identity file {}.",
                self.identity
            );
        }
        println!(
            "The viewing keys, addresses and transactions in this file are NOT encrypted. \
             Anyone who can read it can see the history of the wallet."
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use tempfile::TempDir;

    use super::*;
    use crate::{MyOptions, commands::wallet::zewif::read_zewif_file};

    /// The passphrase of the encrypted fixture. The plaintext fixture is a copy of the same
    /// zcashd wallet from before its encryption.
    const PASSPHRASE: &str = "test-passphrase-42";

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/zcashd")
            .join(name)
    }

    fn plaintext_wallet() -> PathBuf {
        fixture("plaintext-regtest-wallet.dat")
    }

    fn encrypted_wallet() -> PathBuf {
        fixture("encrypted-regtest-wallet.dat")
    }

    fn no_passphrase() -> io::Result<SecretVec<u8>> {
        panic!("the command must not ask for a passphrase")
    }

    fn passphrase(value: &str) -> impl FnOnce() -> io::Result<SecretVec<u8>> {
        let passphrase = SecretVec::new(value.as_bytes().to_vec());
        move || Ok(passphrase)
    }

    fn convert(contents: &WalletContents) -> Zewif {
        migrate_to_zewif(&contents.wallet, zewif::BlockHeight::from_u32(500), None).unwrap()
    }

    fn summary(contents: &WalletContents) -> String {
        Summary {
            contents,
            document: &convert(contents),
        }
        .to_string()
    }

    /// Runs `zcashd-to-zewif` on the plaintext fixture with the given extra arguments.
    async fn run_export(directory: &TempDir, extra: &[&str]) -> Result<(), anyhow::Error> {
        let path = |name| directory.path().join(name).to_str().unwrap().to_owned();
        let wallet = plaintext_wallet();
        let (output, identity) = (path("wallet.zewif"), path("identity.txt"));
        let arguments = [
            "zcash-devtool",
            "zcashd-to-zewif",
            wallet.to_str().unwrap(),
            &output,
            "--identity",
            &identity,
            "--export-height",
            "500",
        ];
        let options = MyOptions::try_parse_from(arguments.iter().chain(extra))?;
        match options.command {
            Some(crate::Command::ZcashdToZewif(command)) => command.run().await,
            other => panic!("unexpected command {other:?}"),
        }
    }

    #[test]
    fn decryption_yields_the_document_of_the_unencrypted_wallet() {
        let plaintext = read_wallet(&plaintext_wallet(), None, false, no_passphrase).unwrap();
        let encrypted =
            read_wallet(&encrypted_wallet(), None, false, passphrase(PASSPHRASE)).unwrap();
        assert!(convert(&plaintext).secrets().is_some());
        assert_eq!(convert(&encrypted), convert(&plaintext));
        assert_eq!(encrypted.skipped_encrypted, 0);
    }

    #[test]
    fn a_wrong_passphrase_is_an_error() {
        assert!(matches!(
            read_wallet(&encrypted_wallet(), None, false, passphrase("wrong")),
            Err(ExportError::ReadWallet { source, .. })
                if matches!(*source, zewif_zcashd::Error::WrongWalletPassphrase)
        ));
    }

    #[test]
    fn skipping_encrypted_keys_keeps_only_the_plaintext_seed() {
        let contents = read_wallet(&encrypted_wallet(), None, true, no_passphrase).unwrap();
        assert!(contents.skipped_encrypted > 0);
        let summary = summary(&contents);
        // zcashd did not erase the plaintext `mnemonicphrase` record of this wallet when it
        // encrypted the wallet.
        assert!(
            summary.contains(
                "Spending keys: 1 seed(s), 0 transparent, 0 Sapling, 0 Sprout, 0 unified"
            ),
            "{summary}"
        );
        assert!(
            summary.contains(&format!(
                "WARNING: {} encrypted key record(s) were left out",
                contents.skipped_encrypted
            )),
            "{summary}"
        );
    }

    #[test]
    fn the_summary_counts_the_exported_items_and_shows_no_secrets() {
        let contents = read_wallet(&plaintext_wallet(), None, false, no_passphrase).unwrap();
        let document = convert(&contents);
        let summary = summary(&contents);

        assert!(summary.contains("Network: regtest"), "{summary}");
        assert!(summary.contains("Export height: 500"), "{summary}");
        let accounts = document.wallets()[0].accounts();
        assert!(!accounts.is_empty());
        assert!(
            summary.contains(&format!("Accounts: {}", accounts.len())),
            "{summary}"
        );
        for account in accounts {
            assert!(summary.contains(account.name()), "{summary}");
        }

        let phrase = contents.wallet.bip39_mnemonic().unwrap().mnemonic();
        assert!(!summary.contains(phrase.as_str()));
    }

    #[test]
    fn a_missing_wallet_file_is_an_error() {
        assert!(matches!(
            read_wallet(&fixture("missing.dat"), None, false, no_passphrase),
            Err(ExportError::ReadWallet { .. })
        ));
    }

    /// Decrypts the secret store of a document with the identities in a file.
    fn decrypt_secrets(document: &Zewif, identity: &Path) -> zewif::SecretStore {
        let identities = age::IdentityFile::from_file(identity.to_str().unwrap().to_owned())
            .unwrap()
            .into_identities()
            .unwrap();
        let Some(Secrets::Encrypted(store)) = document.secrets() else {
            panic!("the document has no encrypted secret store");
        };
        store
            .decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))
            .unwrap()
    }

    #[tokio::test]
    async fn the_exported_file_holds_the_wallet_with_encrypted_secrets() {
        let directory = tempfile::tempdir().unwrap();
        run_export(&directory, &[]).await.unwrap();

        let output = directory.path().join("wallet.zewif");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&output).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Decryption of the secret store gives back the document that the wallet converts to.
        let mut document = read_zewif_file(&output).unwrap();
        let store = decrypt_secrets(&document, &directory.path().join("identity.txt"));
        document.set_secrets(Secrets::Plain(store));
        let contents = read_wallet(&plaintext_wallet(), None, false, no_passphrase).unwrap();
        assert_eq!(document, convert(&contents));

        // The file does not hold the mnemonic phrase in the clear.
        let bytes = std::fs::read(&output).unwrap();
        let phrase = contents.wallet.bip39_mnemonic().unwrap().mnemonic();
        assert!(
            !bytes
                .windows(phrase.len())
                .any(|window| window == phrase.as_bytes())
        );

        // A second export must not replace the file.
        let error = run_export(&directory, &[]).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(ExportError::WriteOutput { source, .. })
                if source.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
    }

    #[tokio::test]
    async fn a_network_other_than_the_recorded_one_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let error = run_export(&directory, &["--network", "main"])
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(ExportError::NetworkMismatch {
                recorded: "regtest",
                requested: "main",
            })
        ));
        assert!(!directory.path().join("wallet.zewif").exists());
    }

    /// Exports a zcashd wallet, and makes a wallet of this tool from the file. Returns the
    /// directory of the new wallet.
    #[cfg(feature = "regtest_support")]
    async fn export_and_import(directory: &tempfile::TempDir, key_options: &[&str]) -> String {
        let path = |name| directory.path().join(name).to_str().unwrap().to_owned();
        let heights = path("heights.toml");
        std::fs::write(
            &heights,
            "overwinter = 1\nsapling = 1\nblossom = 1\nheartwood = 1\ncanopy = 1\nnu5 = 1\n\
             nu6 = \"never\"\nnu6_1 = \"never\"\nnu6_2 = \"never\"\nnu6_3 = \"never\"\n\
             nu7 = \"never\"\nnu8 = \"never\"\n",
        )
        .unwrap();
        run_export(directory, &["--activation-heights", &heights])
            .await
            .unwrap();

        let wallet_dir = path("wallet");
        let file = path("wallet.zewif");
        let arguments = [
            "zcash-devtool",
            "wallet",
            "--wallet-dir",
            &wallet_dir,
            "init-zewif",
            &file,
            "--activation-heights",
            &heights,
            "--offline",
        ];
        match MyOptions::try_parse_from(arguments.iter().chain(key_options))
            .unwrap()
            .command
        {
            Some(crate::Command::Wallet(crate::commands::Wallet {
                wallet_dir,
                command: crate::commands::wallet::Command::InitZewif(command),
            })) => command.run(wallet_dir).await.unwrap(),
            other => panic!("unexpected command {other:?}"),
        }
        wallet_dir
    }

    /// The view-only import does not need the identity to which the spending keys are encrypted.
    #[cfg(feature = "regtest_support")]
    #[tokio::test]
    async fn init_zewif_imports_the_exported_file() {
        use zcash_client_backend::data_api::WalletRead;

        let directory = tempfile::tempdir().unwrap();
        let wallet_dir = export_and_import(&directory, &["--view-only"]).await;
        let wallet =
            crate::wallet_db::open_wallet_db(Some(&wallet_dir), Network::default_regtest(), (), ())
                .unwrap();
        assert!(!wallet.get_account_ids().unwrap().is_empty());
    }

    #[cfg(feature = "regtest_support")]
    #[tokio::test]
    async fn init_zewif_with_keys_can_spend_from_the_accounts_of_the_zcashd_wallet() {
        use crate::{config::WalletConfig, spend_authority::KeyStore};
        use zcash_client_backend::data_api::{Account as _, WalletRead};

        let directory = tempfile::tempdir().unwrap();
        let identity = directory.path().join("identity.txt");
        let identity = identity.to_str().unwrap().to_owned();
        let wallet_dir = export_and_import(&directory, &["--identity", &identity]).await;
        let network = Network::default_regtest();
        let wallet = crate::wallet_db::open_wallet_db(Some(&wallet_dir), network, (), ()).unwrap();
        let accounts: Vec<_> = wallet
            .get_account_ids()
            .unwrap()
            .into_iter()
            .map(|id| wallet.get_account(id).unwrap().unwrap())
            .collect();
        let identities = age::IdentityFile::from_file(identity)
            .unwrap()
            .into_identities()
            .unwrap();
        let config = WalletConfig::read(Some(&wallet_dir)).unwrap();
        let store = KeyStore::for_accounts(&config, &identities, &accounts).unwrap();
        let spendable: Vec<_> = accounts
            .iter()
            .filter(|account| store.authority(&network, *account).is_ok())
            .map(|account| account.name().unwrap())
            .collect();

        let document = read_zewif_file(&directory.path().join("wallet.zewif")).unwrap();
        let spending: Vec<_> = document.wallets()[0]
            .accounts()
            .iter()
            .filter(|account| account.purpose() == Some(AccountPurpose::Spending))
            .map(|account| account.name())
            .collect();
        assert_eq!(spending, ["zcashd legacy sapling 0", "Legacy"]);
        assert_eq!(spendable, spending);
    }
}
