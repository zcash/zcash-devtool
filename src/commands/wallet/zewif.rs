//! The steps that the `init-zewif` and `import-zewif` commands have in common.
//!
//! An import can be repeated. It adds the accounts, the keys and the watched addresses that the
//! wallet lacks, and keeps the rest of the wallet as it is.
//!
//! An import with `--view-only` leaves the secret store of the document unread, and every account
//! becomes view-only. An import with `--identity` first stores keys in the wallet config, and then
//! adds the accounts. The wallet database therefore marks an account as spending only if the
//! config holds its key.

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod key_tests;
mod secrets;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;

use age::Identity;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tonic::transport::Channel;

use transparent::address::TransparentAddress;
use zcash_client_backend::{
    data_api::{Account as _, AccountPurpose, WalletRead, WalletWrite, chain::ChainState},
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    wallet::TransparentAddressSource,
};
use zcash_client_sqlite::{
    AccountUuid, WalletDb,
    error::SqliteClientError,
    util::SystemClock,
    wallet::Account,
    zewif::{SecretSink, ZewifImportError, ZewifImportReport},
};
use zcash_keys::address::TransparentReceiver;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters},
    zip315,
};

use crate::{
    config::{AddedKeys, WalletConfig},
    helpers::identity::{file_identities, recipients_for_identity_file},
};
use secrets::{
    ImportMethod, ImportPlan, OmittedKeys, Position, accounts, decrypt_secrets, plan_import,
    standalone_pubkeys,
};

/// The options that select the keys to import.
#[derive(Debug, clap::Args)]
#[group(required = true, multiple = false)]
pub(crate) struct KeyOptions {
    /// Import no spending keys. Every account becomes view-only, and the keys in the ZeWIF file
    /// are neither decrypted nor stored
    #[arg(long)]
    view_only: bool,

    /// Import the seeds, the Sapling spending keys and the spending keys of standalone transparent
    /// addresses of the ZeWIF file. This age identity file decrypts the keys in the ZeWIF file, and
    /// the wallet encrypts them to it
    #[arg(short, long)]
    identity: Option<String>,
}

impl KeyOptions {
    /// Returns an error if the user gave the path of an identity file that does not exist.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: [`MissingIdentityFile`] if the file does not exist. An error if its directory
    /// cannot be read.
    ///
    /// Side effects: None.
    pub(crate) fn require_identity_file(&self) -> anyhow::Result<()> {
        match &self.identity {
            Some(identity) if !std::fs::exists(identity)? => {
                Err(MissingIdentityFile(identity.clone()).into())
            }
            _ => Ok(()),
        }
    }

    /// Chooses what the import takes from a document.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `params` is the network of the wallet; `document` is the document.
    ///
    /// Outputs: the plan. [`secrets::SecretsError`] if the document lacks keys although the user asked for
    /// them, if the identity file does not decrypt them, or if [`plan_import`] refuses them.
    /// [`MissingIdentityFile`] if the keys are encrypted and the identity file does not exist. An
    /// error if the identity file cannot be read.
    ///
    /// Side effects: None.
    pub(crate) fn plan<P: Parameters>(
        &self,
        params: &P,
        document: &::zewif::Zewif,
    ) -> anyhow::Result<ImportPlan> {
        let Some(identity) = &self.identity else {
            return Ok(plan_import(params, document, None)?);
        };
        let identities = if std::fs::exists(identity)? {
            identities_of(identity)?
        } else if matches!(document.secrets(), Some(::zewif::Secrets::Encrypted(_))) {
            return Err(MissingIdentityFile(identity.clone()).into());
        } else {
            vec![]
        };
        let store = decrypt_secrets(document, &identities)?;
        Ok(plan_import(params, document, Some(&store))?)
    }

    /// Stores the keys of a plan in the config of a wallet.
    ///
    /// Preconditions: the wallet has a config. [`KeyOptions::plan`] returned `plan`.
    ///
    /// Inputs: `wallet_dir` is the wallet directory, or `None` for the default directory; `plan`
    /// is the plan.
    ///
    /// Outputs: the numbers of keys that the wallet did not hold before. An error if the identity
    /// file does not decrypt the keys that the wallet holds, or if a file cannot be read or
    /// written.
    ///
    /// Side effects: creates the identity file if it does not exist. Replaces the wallet config
    /// if the wallet lacks a key of the plan. Does nothing for an import without keys.
    pub(crate) fn store(
        &self,
        wallet_dir: Option<&String>,
        plan: &ImportPlan,
    ) -> anyhow::Result<AddedKeys> {
        let Some(identity) = &self.identity else {
            return Ok(AddedKeys::default());
        };
        // Creates the identity file if it does not exist.
        recipients_for_identity_file(identity.clone(), "the keys of the wallet")?;
        let file = file_identities(identity)?;
        let recipients = WalletConfig::read(wallet_dir)?.recipients_for_new_keys(&file);
        WalletConfig::store_keys(
            wallet_dir,
            &identities_of(identity)?,
            &recipients,
            &plan.keys,
        )
    }
}

/// Reads an age identity file.
fn identities_of(path: &str) -> anyhow::Result<Vec<Box<dyn Identity + Send + Sync>>> {
    Ok(age::IdentityFile::from_file(path.to_owned())?.into_identities()?)
}

/// The user gave the path of an identity file that does not exist.
#[derive(Debug, thiserror::Error)]
#[error("the identity file {0} does not exist")]
pub(crate) struct MissingIdentityFile(String);

/// The importer returned a key that the import did not store in the wallet config.
#[derive(Debug, thiserror::Error)]
#[error("the importer returned a key that the wallet config does not hold")]
pub(crate) struct KeyNotStored;

/// Receives the keys that the importer finds in a prepared document, which the wallet config
/// already holds.
struct StoredKeys<'a>(&'a ImportPlan);

impl SecretSink for StoredKeys<'_> {
    type Error = KeyNotStored;

    fn store_seed(&mut self, entry: &::zewif::SeedEntry) -> Result<(), KeyNotStored> {
        self.0
            .secrets
            .as_ref()
            .is_some_and(|store| store.seeds().contains(entry))
            .then_some(())
            .ok_or(KeyNotStored)
    }

    fn store_transparent_key(
        &mut self,
        _: &::zewif::TransparentKeyEntry,
    ) -> Result<(), KeyNotStored> {
        Err(KeyNotStored)
    }

    fn store_sapling_key(&mut self, _: &::zewif::SaplingKeyEntry) -> Result<(), KeyNotStored> {
        Err(KeyNotStored)
    }

    fn store_sprout_key(&mut self, _: &::zewif::SproutKeyEntry) -> Result<(), KeyNotStored> {
        Err(KeyNotStored)
    }

    fn store_unified_key(&mut self, _: &::zewif::UnifiedKeyEntry) -> Result<(), KeyNotStored> {
        Err(KeyNotStored)
    }
}

/// An account of a document, and the account of the wallet that has its viewing key or a part of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct KnownAccount {
    /// The name in the document.
    document: String,
    /// The name in the wallet.
    wallet: String,
    id: AccountUuid,
}

impl KnownAccount {
    fn new(document: &::zewif::Account, wallet: &Account) -> Self {
        Self {
            document: document.name().to_owned(),
            wallet: wallet.name().unwrap_or_default().to_owned(),
            id: wallet.id(),
        }
    }
}

impl fmt::Display for KnownAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            document,
            wallet,
            id,
        } = self;
        let id = id.expose_uuid();
        write!(
            f,
            "'{document}' in the file, '{wallet}' ({id}) in the wallet"
        )
    }
}

/// Errors produced by the ZeWIF import commands.
#[derive(Debug)]
pub(crate) enum ZewifCommandError {
    /// The interchange file could not be read.
    FileRead(std::io::Error),
    /// The file is not a parseable ZeWIF container.
    Parse(::zewif::Error),
    /// The document contains no wallets, so it identifies no network and
    /// nothing can be imported.
    NoWallets,
    /// The document contains no accounts.
    NoAccounts,
    /// The document contains a wallet for another network than that of the devtool wallet.
    NetworkMismatch {
        /// The network that the document records.
        document: &'static str,
        /// The network of the devtool wallet.
        wallet: &'static str,
    },
    /// The network the wallet parameters describe has no Sapling activation
    /// height, so no birthday can be constructed for it.
    SaplingActivationUnknown,
    /// A lightwalletd RPC failed.
    Rpc(tonic::Status),
    /// The server returned a tree state that could not be interpreted.
    InvalidTreeState(std::io::Error),
    /// The importer rejected the document.
    Import(ZewifImportError<KeyNotStored>),
    /// The wallet database cannot be read.
    ReadWallet(SqliteClientError),
    /// The wallet has accounts with a part of the viewing keys of these accounts of the document,
    /// and lacks the other part.
    PartlyKnownAccounts(Vec<KnownAccount>),
    /// The accounts were imported, but the wallet database did not accept their standalone
    /// transparent keys.
    RegisterKeys(SqliteClientError),
    /// The importer did not add the account with this name to the wallet, and did not report it as
    /// skipped.
    MissingAccount(String),
    /// The importer imported none of the document's accounts.
    NothingImported { document_account_count: usize },
}

impl fmt::Display for ZewifCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZewifCommandError::FileRead(e) => write!(f, "Failed to read the ZeWIF file: {e}"),
            ZewifCommandError::Parse(e) => write!(f, "Failed to parse the ZeWIF file: {e}"),
            ZewifCommandError::NoWallets => {
                write!(f, "The ZeWIF document contains no wallets")
            }
            ZewifCommandError::NoAccounts => {
                write!(f, "The ZeWIF document contains no accounts")
            }
            ZewifCommandError::NetworkMismatch { document, wallet } => write!(
                f,
                "The ZeWIF document contains a {document} wallet, but this is a {wallet} wallet"
            ),
            ZewifCommandError::SaplingActivationUnknown => {
                write!(f, "Sapling activation height is not set for this network")
            }
            ZewifCommandError::Rpc(e) => write!(f, "RPC failed: {e}"),
            ZewifCommandError::InvalidTreeState(e) => {
                write!(f, "Invalid tree state received from server: {e}")
            }
            ZewifCommandError::Import(e) => write!(f, "ZeWIF import failed: {e}"),
            ZewifCommandError::ReadWallet(e) => write!(f, "Cannot read the wallet: {e}"),
            ZewifCommandError::PartlyKnownAccounts(known) => {
                write!(
                    f,
                    "The wallet already has a part, but not all, of the viewing keys of these \
                     accounts of the ZeWIF file:"
                )?;
                known
                    .iter()
                    .try_for_each(|known| write!(f, "\n  - {known}"))
            }
            ZewifCommandError::RegisterKeys(e) => write!(
                f,
                "The accounts were imported, but their standalone transparent keys were not \
                 registered: {e}"
            ),
            ZewifCommandError::MissingAccount(name) => write!(
                f,
                "The accounts were imported, but their standalone transparent keys were not \
                 registered: the wallet lacks the account '{name}'"
            ),
            ZewifCommandError::NothingImported {
                document_account_count,
            } => write!(
                f,
                "None of the document's {document_account_count} account(s) could be imported; \
                 see the preceding warnings for the reasons"
            ),
        }
    }
}

impl std::error::Error for ZewifCommandError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ZewifCommandError::FileRead(e) => Some(e),
            ZewifCommandError::Parse(e) => Some(e),
            ZewifCommandError::Rpc(e) => Some(e),
            ZewifCommandError::InvalidTreeState(e) => Some(e),
            ZewifCommandError::Import(e) => Some(e),
            ZewifCommandError::ReadWallet(e) => Some(e),
            ZewifCommandError::RegisterKeys(e) => Some(e),
            ZewifCommandError::NoWallets
            | ZewifCommandError::NoAccounts
            | ZewifCommandError::NetworkMismatch { .. }
            | ZewifCommandError::SaplingActivationUnknown
            | ZewifCommandError::PartlyKnownAccounts(_)
            | ZewifCommandError::MissingAccount(_)
            | ZewifCommandError::NothingImported { .. } => None,
        }
    }
}

/// Reads and parses a ZeWIF interchange file.
pub(crate) fn read_zewif_file(path: &Path) -> Result<::zewif::Zewif, ZewifCommandError> {
    let bytes = std::fs::read(path).map_err(ZewifCommandError::FileRead)?;
    ::zewif::Zewif::from_bytes(&bytes).map_err(ZewifCommandError::Parse)
}

/// Returns the network the document's wallets were recorded for.
///
/// The container carries the network per wallet; the first wallet's network
/// identifies the document (the importer separately verifies that *every*
/// wallet matches the wallet database's parameters).
pub(crate) fn document_network(
    document: &::zewif::Zewif,
) -> Result<&::zewif::Network, ZewifCommandError> {
    document
        .wallets()
        .first()
        .map(|wallet| wallet.network())
        .ok_or(ZewifCommandError::NoWallets)
}

/// Returns the name of a network, as the `--network` options accept it.
///
/// - Preconditions: none.
/// - Inputs: the network that a ZeWIF document or a zcashd wallet records.
/// - Outputs: the name.
/// - Side effects: none.
pub(crate) fn network_name(network: &::zewif::Network) -> &'static str {
    match network {
        ::zewif::Network::Mainnet => "main",
        ::zewif::Network::Testnet => "test",
        ::zewif::Network::Regtest(_) => "regtest",
    }
}

/// Checks that a document contains accounts, and that all of its wallets are for the network
/// of the devtool wallet.
///
/// Call this function before [`fetch_enrichments`], which sends the transaction IDs of the
/// document to a server of that network.
///
/// - Preconditions: none.
/// - Inputs: `params` is the network of the devtool wallet. `document` is the document to
///   check.
/// - Outputs: [`ZewifCommandError::NoAccounts`] if the document contains no accounts, and
///   [`ZewifCommandError::NetworkMismatch`] if a wallet is for another network. The function
///   does not compare the activation heights of regtest networks. The importer does so.
/// - Side effects: none.
pub(crate) fn check_document<P: Parameters>(
    params: &P,
    document: &::zewif::Zewif,
) -> Result<(), ZewifCommandError> {
    if document
        .wallets()
        .iter()
        .all(|wallet| wallet.accounts().is_empty())
    {
        return Err(ZewifCommandError::NoAccounts);
    }
    let expected = match params.network_type() {
        NetworkType::Main => "main",
        NetworkType::Test => "test",
        NetworkType::Regtest => "regtest",
    };
    document
        .wallets()
        .iter()
        .map(|wallet| network_name(wallet.network()))
        .find(|name| *name != expected)
        .map_or(Ok(()), |name| {
            Err(ZewifCommandError::NetworkMismatch {
                document: name,
                wallet: expected,
            })
        })
}

/// Returns an error if a wallet has an account with only a part of the viewing key of an account of
/// a document.
///
/// Call this function before the keys of the document are stored. The importer would add the other
/// part to the account of the wallet, but would not scan earlier blocks again. The wallet would
/// then not show the funds that only the added part can find.
///
/// Preconditions: [`KeyOptions::plan`] returned `plan` for `document`.
///
/// Inputs: `db` is the wallet database; `document` is the document; `plan` is the plan.
///
/// Outputs: [`ZewifCommandError::PartlyKnownAccounts`] with each such account.
/// [`ZewifCommandError::ReadWallet`] if the database cannot be read.
///
/// Side effects: None.
pub(crate) fn refuse_partly_known_accounts<DbT>(
    db: &DbT,
    document: &::zewif::Zewif,
    plan: &ImportPlan,
) -> Result<(), ZewifCommandError>
where
    DbT: WalletRead<AccountId = AccountUuid, Account = Account, Error = SqliteClientError>,
{
    let partly_known = accounts(document)
        .filter_map(|(position, account)| Some((account, plan.methods.get(&position)?.ufvk()?)))
        .filter_map(|(account, ufvk)| {
            db.get_account_for_ufvk(&ufvk)
                .map(|known| {
                    known
                        .filter(|known| !known.ufvk().is_some_and(|held| held.subsumes_ufvk(&ufvk)))
                        .map(|known| KnownAccount::new(account, &known))
                })
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(ZewifCommandError::ReadWallet)?;
    if partly_known.is_empty() {
        Ok(())
    } else {
        Err(ZewifCommandError::PartlyKnownAccounts(partly_known))
    }
}

/// The chain state to attach to an account whose document birthday lacked
/// one, keyed in [`BirthdayEnrichments`] by (wallet index, account index).
pub(crate) struct AccountEnrichment {
    /// The tree state as of the block prior to the account's birthday height.
    pub(crate) chain_state: ::zewif::ChainState,
    /// The chain tip at import time, below which no new outputs are expected.
    pub(crate) recover_until: BlockHeight,
}

/// Per-account birthday chain states fetched from the server, keyed by
/// (wallet index, account index) within the source document.
pub(crate) type BirthdayEnrichments = HashMap<(usize, usize), AccountEnrichment>;

/// Server-derived data with which to enrich a document before import.
#[derive(Default)]
pub(crate) struct DocumentEnrichments {
    /// Birthday chain states for accounts that lack them.
    pub(crate) birthdays: BirthdayEnrichments,
    /// Mined heights resolved for transactions that record none, keyed by
    /// txid.
    pub(crate) tx_mined_heights: HashMap<::zewif::TxId, BlockHeight>,
}

/// Makes the document that the importer gets.
///
/// The importer ignores the purpose of an account that it derives from a seed. For any other
/// account, the wallet records the purpose that this function sets.
///
/// Preconditions: [`KeyOptions::plan`] returned `plan` for `document`.
///
/// Inputs: `document` is the document; `plan` is the plan; `enrichments` is what the server added.
///
/// Outputs: the document, with these changes:
///
/// - The secret store has only the seeds of the plan. An import without keys has none.
/// - An account with only a Sapling viewing key is `Spending` if the wallet can spend from it after
///   the import. Every other account is `ViewOnly`.
/// - An account does not record a derivation that the importer would follow to another account.
/// - Accounts and transactions have the birthdays and the mined heights of `enrichments`.
///
/// Side effects: None.
pub(crate) fn prepare_document(
    document: &::zewif::Zewif,
    plan: &ImportPlan,
    enrichments: &DocumentEnrichments,
) -> ::zewif::Zewif {
    let mut out = ::zewif::Zewif::new(
        document.export_height(),
        document.export_height_block_hash(),
    );

    for (w, wallet) in document.wallets().iter().enumerate() {
        let mut out_wallet = ::zewif::ZewifWallet::new(wallet.network().clone());
        for (a, account) in wallet.accounts().iter().enumerate() {
            let mut account = account.clone();
            account.set_purpose(::zewif::AccountPurpose::ViewOnly);
            if let Some(ImportMethod::SaplingOnly {
                omit_derivation, ..
            }) = plan.methods.get(&(w, a))
            {
                if plan.spendable.contains(&(w, a)) {
                    account.set_purpose(::zewif::AccountPurpose::Spending);
                }
                if *omit_derivation {
                    account.set_key_source(::zewif::KeySource::Imported);
                }
            }
            if let Some(enrichment) = enrichments.birthdays.get(&(w, a)) {
                account.set_birthday_chain_state(enrichment.chain_state.clone());
                account.set_recover_until_height(::zewif::BlockHeight::from(u32::from(
                    enrichment.recover_until,
                )));
            }
            out_wallet.add_account(account);
        }
        for entry in wallet.address_book() {
            out_wallet.add_address_book_entry(entry.clone());
        }
        *out_wallet.extensions_mut() = wallet.extensions().clone();
        out.add_wallet(out_wallet);
    }

    let transactions = document
        .transactions()
        .iter()
        .map(|(txid, tx)| {
            let mut tx = tx.clone();
            if tx.mined_height().is_none()
                && let Some(height) = enrichments.tx_mined_heights.get(txid)
            {
                tx.set_mined_height(::zewif::BlockHeight::from(u32::from(*height)));
            }
            (*txid, tx)
        })
        .collect();
    out.set_transactions(transactions);

    if let Some(export_id) = document.export_id() {
        out.set_export_id(*export_id);
    }
    if let Some(schema) = document.embedded_schema() {
        out.set_embedded_schema(schema);
    }
    *out.extensions_mut() = document.extensions().clone();
    if let Some(seeds) = &plan.secrets {
        out.set_secrets(::zewif::Secrets::Plain(seeds.clone()));
    }
    out
}

/// Estimates a birthday height for the accounts of a document that record none.
///
/// The estimate is 1000 blocks below the lowest height that is known for a transaction of the
/// document. The height of a transaction is its mined height if that is known, and otherwise
/// its expiry height. zcashd by default sets the expiry height 40 blocks above the height at
/// which it creates a transaction. An expiry height of zero means that the transaction does
/// not expire, and says nothing about its height.
///
/// - Preconditions: none.
/// - Inputs: `tx_mined_heights` are mined heights that the document does not record, by
///   transaction ID. `sapling_activation` is the activation height of Sapling.
/// - Outputs: the estimate, or `sapling_activation` if the estimate is lower or if no height
///   is known.
/// - Side effects: none.
pub(crate) fn estimate_birthday_height(
    document: &::zewif::Zewif,
    tx_mined_heights: &HashMap<::zewif::TxId, BlockHeight>,
    sapling_activation: BlockHeight,
) -> BlockHeight {
    document
        .transactions()
        .iter()
        .filter_map(|(txid, tx)| {
            tx.mined_height()
                .map(u32::from)
                .or_else(|| tx_mined_heights.get(txid).copied().map(u32::from))
                .or_else(|| tx.expiry_height().map(u32::from).filter(|&h| h > 0))
        })
        .min()
        .map(|h| BlockHeight::from_u32(h.saturating_sub(1000)))
        .map_or(sapling_activation, |h| h.max(sapling_activation))
}

/// Computes the earliest account birthday height in the (prepared) document,
/// for use as the wallet config's birthday.
///
/// A recorded chain state describes the block *prior* to the birthday, so its
/// height plus one is the birthday. Accounts without any birthday information
/// contribute Sapling activation (matching the importer's fallback). An
/// account-less document falls back to its export height.
pub(crate) fn min_birthday_height<P: Parameters>(
    params: &P,
    document: &::zewif::Zewif,
) -> BlockHeight {
    let sapling_activation = params
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap_or_else(|| BlockHeight::from_u32(0));
    document
        .wallets()
        .iter()
        .flat_map(|wallet| wallet.accounts())
        .map(|account| {
            account
                .birthday_chain_state()
                .map(|cs| BlockHeight::from_u32(u32::from(cs.height()) + 1))
                .or_else(|| {
                    account
                        .birthday_height()
                        .map(|h| BlockHeight::from_u32(u32::from(h)))
                })
                .unwrap_or(sapling_activation)
        })
        .min()
        .unwrap_or_else(|| BlockHeight::from_u32(u32::from(document.export_height())))
        .max(sapling_activation)
}

/// Converts an `incrementalmerkletree` frontier into its ZeWIF representation.
fn to_zewif_frontier<H, const DEPTH: u8>(
    frontier: &incrementalmerkletree::frontier::Frontier<H, DEPTH>,
    node_bytes: impl Fn(&H) -> [u8; 32],
) -> ::zewif::Frontier {
    match frontier.value() {
        None => ::zewif::Frontier::Empty,
        Some(frontier) => ::zewif::Frontier::NonEmpty(::zewif::FrontierData::from_parts(
            u64::from(frontier.position()),
            ::zewif::MerkleNode::new(node_bytes(frontier.leaf())),
            frontier
                .ommers()
                .iter()
                .map(|ommer| ::zewif::MerkleNode::new(node_bytes(ommer)))
                .collect(),
        )),
    }
}

/// Converts a `ChainState` into its ZeWIF representation, preserving the note
/// commitment tree frontiers of every shielded pool.
fn to_zewif_chain_state(chain_state: &ChainState) -> ::zewif::ChainState {
    let mut out = ::zewif::ChainState::new(::zewif::BlockHeight::from(u32::from(
        chain_state.block_height(),
    )));
    out.set_block_hash(::zewif::BlockHash::from_bytes(chain_state.block_hash().0));
    out.set_sapling_tree(to_zewif_frontier(
        chain_state.final_sapling_tree(),
        |node| node.to_bytes(),
    ));
    out.set_orchard_tree(to_zewif_frontier(
        chain_state.final_orchard_tree(),
        |node| node.to_bytes(),
    ));
    out.set_ironwood_tree(to_zewif_frontier(
        chain_state.final_ironwood_tree(),
        |node| node.to_bytes(),
    ));
    out
}

/// Fetches, from the connected lightwalletd server, the mined heights of
/// transactions that record none and birthday chain states for accounts that
/// lack them.
///
/// zcashd records a mined height only for transactions that touched the
/// Orchard commitment tree, so most of a document's transactions arrive
/// without one; each such transaction is resolved by txid. A transaction the
/// server does not know (never mined, or mined on a non-main-chain block)
/// stays unresolved; so does one the server fails to serve, counted and
/// reported as a warning rather than failing the import.
///
/// For accounts, the birthday is the account's recorded birthday height where
/// present, and otherwise an estimate from the mined heights that the document
/// or the server gives for the transactions (see [`estimate_birthday_height`]). The tree state is fetched
/// as of the block prior to the birthday. An account whose birthday does not
/// exceed Sapling activation is left for the importer's own fallback (the
/// server cannot serve tree states below Sapling activation). The
/// recover-until height is the current chain tip.
///
/// NOTE: THIS APPROACH LEAKS THE WALLET'S TRANSACTION IDS AND ACCOUNT
/// BIRTHDAYS TO THE SERVER!
pub(crate) async fn fetch_enrichments<P: Parameters>(
    client: &mut CompactTxStreamerClient<Channel>,
    params: &P,
    document: &::zewif::Zewif,
) -> Result<DocumentEnrichments, ZewifCommandError> {
    let sapling_activation = params
        .activation_height(NetworkUpgrade::Sapling)
        .ok_or(ZewifCommandError::SaplingActivationUnknown)?;
    let chain_tip: u32 = client
        .get_latest_block(service::ChainSpec::default())
        .await
        .map_err(ZewifCommandError::Rpc)?
        .into_inner()
        .height
        .try_into()
        .expect("block heights must fit into u32");

    let mut tx_mined_heights = HashMap::new();
    let mut tx_lookup_failures = 0usize;
    for (txid, tx) in document.transactions() {
        if tx.mined_height().is_some() {
            continue;
        }
        let filter = service::TxFilter {
            hash: txid.as_bytes().to_vec(),
            ..Default::default()
        };
        match client.get_transaction(filter).await {
            Ok(response) => {
                let raw = response.into_inner();
                // A zero or negative height means the transaction is known
                // but not mined in the main chain.
                if let Ok(height) = u32::try_from(raw.height)
                    && height > 0
                {
                    tx_mined_heights.insert(*txid, BlockHeight::from_u32(height));
                }
            }
            Err(status) if status.code() == tonic::Code::NotFound => {}
            // Servers are inconsistent in how they report unknown
            // transactions; treat any other failure as unresolved rather
            // than failing the whole import.
            Err(_) => tx_lookup_failures += 1,
        }
    }
    if tx_lookup_failures > 0 {
        println!(
            "WARNING: the server failed to answer {tx_lookup_failures} transaction lookup(s); \
             the affected transactions are treated as unmined",
        );
    }

    let mut enrichments = BirthdayEnrichments::new();
    for (w, wallet) in document.wallets().iter().enumerate() {
        for (a, account) in wallet.accounts().iter().enumerate() {
            if account.birthday_chain_state().is_some() {
                continue;
            }
            let birthday_height = account
                .birthday_height()
                .map(|h| BlockHeight::from_u32(u32::from(h)))
                .unwrap_or_else(|| {
                    estimate_birthday_height(document, &tx_mined_heights, sapling_activation)
                })
                .max(sapling_activation);
            if birthday_height <= sapling_activation {
                continue;
            }
            let request = service::BlockId {
                height: u64::from(u32::from(birthday_height) - 1),
                ..Default::default()
            };
            let treestate = client
                .get_tree_state(request)
                .await
                .map_err(ZewifCommandError::Rpc)?
                .into_inner();
            let chain_state = treestate
                .to_chain_state()
                .map_err(ZewifCommandError::InvalidTreeState)?;
            enrichments.insert(
                (w, a),
                AccountEnrichment {
                    chain_state: to_zewif_chain_state(&chain_state),
                    recover_until: BlockHeight::from_u32(chain_tip),
                },
            );
        }
    }
    Ok(DocumentEnrichments {
        birthdays: enrichments,
        tx_mined_heights,
    })
}

/// Prints a human-readable summary of an import report on stdout, including a
/// `WARNING:` line for each item the importer could not represent.
fn print_report(report: &ZewifImportReport) {
    println!("Imported {} account(s):", report.imported_accounts.len());
    for account in &report.imported_accounts {
        println!(
            "  - '{}' as {:?} (birthday basis: {:?})",
            account.name, account.account_uuid, account.birthday_basis,
        );
    }
    for skipped in &report.skipped_accounts {
        println!(
            "WARNING: account '{}' was not imported: {:?}",
            skipped.name, skipped.reason,
        );
    }
    if report.redeem_scripts_registered > 0 {
        println!(
            "Registered {} P2SH redeem scripts",
            report.redeem_scripts_registered,
        );
    }
    if report.redeem_scripts_not_representable > 0 {
        println!(
            "WARNING: skipped {} watch-only redeem scripts that the wallet cannot represent",
            report.redeem_scripts_not_representable,
        );
    }
    println!(
        "Marked {} transparent address(es) with document-recorded exposures as exposed",
        report.addresses_marked_exposed,
    );
    if report.transactions_stored > 0 || report.transactions_without_wallet_relevance > 0 {
        println!(
            "Stored {} wallet transaction(s) ({} were not relevant to any imported account)",
            report.transactions_stored, report.transactions_without_wallet_relevance,
        );
    }
    if report.transactions_without_raw_data > 0 {
        println!(
            "WARNING: {} transaction(s) carried no raw data and were not stored",
            report.transactions_without_raw_data,
        );
    }
    if report.address_book_entries_not_imported > 0 {
        println!(
            "WARNING: the document's address book ({} entries) was not imported; \
             devtool does not store address book entries.",
            report.address_book_entries_not_imported,
        );
    }
}

/// An account of a document with its position, and the same account in the wallet.
type PairedAccount<'a> = (Position, &'a ::zewif::Account, Account);

/// Finds the accounts of a document in the wallet after an import.
///
/// The names of accounts cannot identify them, because a ZeWIF document can contain accounts
/// with empty and with equal names. The function therefore uses their viewing keys.
///
/// - Preconditions: the importer imported `document`, which [`prepare_document`] made according to
///   `plan`.
/// - Inputs: the wallet database, the document, and the plan.
/// - Outputs: the accounts that the importer did not skip, in the order of the document. Returns
///   [`ZewifCommandError::MissingAccount`] if the wallet lacks one of them, and
///   [`ZewifCommandError::RegisterKeys`] if the database cannot be read.
/// - Side effects: none.
fn imported_accounts<'a, DbT>(
    db: &DbT,
    document: &'a ::zewif::Zewif,
    plan: &ImportPlan,
) -> Result<Vec<PairedAccount<'a>>, ZewifCommandError>
where
    DbT: WalletRead<AccountId = AccountUuid, Account = Account, Error = SqliteClientError>,
{
    accounts(document)
        .filter_map(|(position, account)| {
            Some((position, account, plan.methods.get(&position)?.ufvk()?))
        })
        .map(|(position, account, ufvk)| {
            db.get_account_for_ufvk(&ufvk)
                .map_err(ZewifCommandError::RegisterKeys)?
                .map(|imported| (position, account, imported))
                .ok_or_else(|| ZewifCommandError::MissingAccount(account.name().to_owned()))
        })
        .collect()
}

/// What [`register_watch_pubkeys`] did with the standalone transparent keys of a document.
#[derive(Debug, Default)]
struct WatchRegistration {
    /// The number of addresses that the wallet did not watch before, and now watches.
    registered: usize,
    /// The number of addresses that another account of the wallet already had. They stay with
    /// that account.
    of_other_accounts: usize,
    /// The number of public keys that are not in compressed form. The wallet derives addresses
    /// only from compressed keys, so to register such a key would watch an address that zcashd
    /// never used.
    uncompressed: usize,
}

/// Registers the standalone transparent public keys of the accounts of a document, so that the
/// wallet watches their addresses.
///
/// The wallet looks for the outputs of an address only if the address has a row in the wallet
/// database. Such a row exists for each address that the wallet derives from the viewing keys
/// of an account. For any other address, the wallet creates the row from the public key.
///
/// The function does not register an address that the document marks as derived, or that the
/// viewing keys of the account derive. To mark such an address as exposed could hide funded
/// addresses from a recovery from the seed, if the address is beyond the gap limit.
///
/// - Preconditions: `wdb` is the handle of an open transaction, so that the caller can discard
///   the changes after an error.
/// - Inputs: `accounts` are the accounts of the document with the same accounts in the wallet.
///   `exposure_height` is the height from which the registered addresses count as exposed.
/// - Outputs: the numbers of registered and of omitted addresses, or the error of the wallet
///   database.
/// - Side effects: creates the address rows, and marks the addresses as exposed.
fn register_watch_pubkeys<DbT>(
    wdb: &mut DbT,
    accounts: &[PairedAccount<'_>],
    exposure_height: BlockHeight,
) -> Result<WatchRegistration, SqliteClientError>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
{
    let mut owners = HashMap::<TransparentReceiver, AccountUuid>::new();
    for account_uuid in wdb.get_account_ids()? {
        owners.extend(
            wdb.get_transparent_receivers(account_uuid, true, true)?
                .into_keys()
                .map(|address| (address, account_uuid)),
        );
    }

    let mut result = WatchRegistration::default();
    for (_, account, imported) in accounts {
        let account_uuid = imported.id();
        // The addresses whose public keys the wallet already has.
        let held = wdb
            .get_transparent_receivers(account_uuid, true, true)?
            .into_iter()
            .filter(|(_, metadata)| {
                matches!(
                    metadata.source(),
                    TransparentAddressSource::Derived { .. }
                        | TransparentAddressSource::StandalonePubkey(_)
                )
            })
            .map(|(address, _)| address)
            .collect::<HashSet<_>>();

        let mut pubkeys = Vec::new();
        let mut to_expose = Vec::new();
        for pubkey in standalone_pubkeys(account) {
            let Some(pubkey) = pubkey else {
                result.uncompressed += 1;
                continue;
            };
            let address = TransparentReceiver::from(TransparentAddress::from_pubkey(&pubkey));
            if held.contains(&address) {
                continue;
            }
            if *owners.entry(address).or_insert(account_uuid) != account_uuid {
                result.of_other_accounts += 1;
                continue;
            }
            pubkeys.push(pubkey);
            to_expose.push((address, exposure_height));
        }
        if !pubkeys.is_empty() {
            wdb.import_standalone_transparent_pubkeys(account_uuid, &pubkeys)?;
            wdb.mark_transparent_addresses_exposed(&to_expose)?;
            result.registered += pubkeys.len();
        }
    }
    Ok(result)
}

/// Prints what [`register_watch_pubkeys`] did, with a `WARNING:` line for each kind of omitted
/// address.
///
/// - Preconditions: none.
/// - Inputs: the numbers to print.
/// - Outputs: none.
/// - Side effects: prints to standard output.
fn print_watch_registration(registration: &WatchRegistration) {
    let WatchRegistration {
        registered,
        of_other_accounts,
        uncompressed,
    } = registration;
    if *registered > 0 {
        println!("Registered {registered} transparent address(es) for watching");
    }
    if *of_other_accounts > 0 {
        println!(
            "WARNING: {of_other_accounts} transparent address(es) already belong to another \
             account of this wallet, and stay with that account",
        );
    }
    if *uncompressed > 0 {
        println!(
            "WARNING: skipped {uncompressed} transparent public key(s) not in compressed form; \
             the wallet derives addresses only from compressed keys",
        );
    }
}

/// What an import did with the spending keys of a document.
#[derive(Debug, Default)]
struct KeyReport {
    /// The names and the identifiers of the accounts from which the wallet can spend.
    spendable: Vec<(String, AccountUuid)>,
    /// The names of the accounts that the document marks as spending, and from which the wallet
    /// cannot spend.
    unspendable: Vec<String>,
    omitted: OmittedKeys,
}

/// Describes what an import did with the spending keys of a document.
///
/// Preconditions: None.
///
/// Inputs: `report` is the report; `added` are the numbers of keys that the wallet did not hold
/// before.
///
/// Outputs: lines for the user, with a `WARNING:` line for each kind of key that the import left
/// out, and for each account of [`KeyReport::unspendable`].
///
/// Side effects: None.
fn key_report_lines(report: &KeyReport, added: &AddedKeys) -> Vec<String> {
    let OmittedKeys {
        transparent,
        sapling,
        sprout,
        unified,
    } = report.omitted;
    let stored = format!(
        "Stored {} new seed(s), {} new Sapling spending key(s) and {} new standalone transparent \
         spending key(s)",
        added.seeds, added.sapling, added.transparent
    );
    let spendable = report.spendable.iter().map(|(name, id)| {
        let id = id.expose_uuid();
        format!("  - '{name}' ({id})")
    });
    let unspendable = report.unspendable.iter().map(|name| {
        format!(
            "WARNING: the ZeWIF file marks account '{name}' as spending, but this wallet cannot \
             spend from it"
        )
    });
    let omitted = [
        (
            transparent,
            "standalone transparent spending key(s). Such a key belongs to no imported account, \
             has an uncompressed public key, or is not valid",
        ),
        (
            sapling,
            "Sapling spending key(s) that belong to no imported account",
        ),
        (sprout, "Sprout spending key(s)"),
        (unified, "unified spending key(s)"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, kind)| format!("WARNING: this wallet did not store {count} {kind}"));
    let keep = report.omitted.any().then(|| {
        "Keep the ZeWIF file and its identity file: they may be the only copy of these keys."
            .to_owned()
    });

    std::iter::once(stored)
        .chain([format!(
            "This wallet can spend from {} imported account(s):",
            report.spendable.len()
        )])
        .chain(spendable)
        .chain(unspendable)
        .chain(omitted)
        .chain(keep)
        .collect()
}

/// What [`import_prepared`] added to the wallet, and what it left out.
pub(crate) struct ImportOutcome {
    report: ZewifImportReport,
    /// The accounts that the wallet already had.
    known: Vec<KnownAccount>,
    registration: WatchRegistration,
    /// `None` for an import without keys.
    keys: Option<KeyReport>,
}

impl ImportOutcome {
    /// Prints the outcome for the operator, with a `WARNING:` line for each item that the
    /// import left out.
    ///
    /// Call this method when the wallet is complete. `println!` panics if standard output is
    /// closed, which would interrupt the work that remains.
    ///
    /// - Preconditions: none.
    /// - Inputs: the numbers of keys that the import added to the wallet config.
    /// - Outputs: none.
    /// - Side effects: prints to standard output.
    pub(crate) fn print(&self, added: &AddedKeys) {
        print_report(&self.report);
        if !self.known.is_empty() {
            println!(
                "The wallet already had {} account(s) of the ZeWIF file:",
                self.known.len()
            );
            self.known.iter().for_each(|known| println!("  - {known}"));
        }
        print_watch_registration(&self.registration);
        if let Some(keys) = &self.keys {
            key_report_lines(keys, added)
                .iter()
                .for_each(|line| println!("{line}"));
        }
    }
}

/// Imports a prepared ZeWIF document into the wallet database.
///
/// - Preconditions: [`prepare_document`] made `document` according to `plan`. The wallet config
///   holds the keys of `plan`. [`refuse_partly_known_accounts`] returned no error.
/// - Inputs: the wallet database, the document, and the plan.
/// - Outputs: what the import added and what it left out. An account that the importer skips
///   is not an error. Errors: [`ZewifCommandError::NoAccounts`] if the document contains no
///   accounts; [`ZewifCommandError::NothingImported`] if the importer skipped all of them, and
///   the wallet had none of them before;
///   [`ZewifCommandError::Import`] if the importer rejects the document;
///   [`ZewifCommandError::MissingAccount`] and [`ZewifCommandError::RegisterKeys`] if the
///   accounts were imported, but not their standalone transparent keys.
/// - Side effects: writes to the wallet database in two transactions, the first for the
///   accounts and the second for their standalone transparent keys. Prints the report of the
///   importer only if it imported no account.
pub(crate) fn import_prepared<P: Parameters + zip315::Parameters>(
    db_data: &mut WalletDb<rusqlite::Connection, P, SystemClock, UnwrapErr<SysRng>>,
    document: &::zewif::Zewif,
    plan: &ImportPlan,
) -> Result<ImportOutcome, ZewifCommandError> {
    let document_account_count: usize = document
        .wallets()
        .iter()
        .map(|wallet| wallet.accounts().len())
        .sum();
    if document_account_count == 0 {
        return Err(ZewifCommandError::NoAccounts);
    }

    let exposure_height = min_birthday_height(db_data.params(), document);
    let report =
        zcash_client_sqlite::zewif::import_wallet(db_data, document, &mut StoredKeys(plan))
            .map_err(ZewifCommandError::Import)?;
    if report.imported_accounts.is_empty() && report.known_accounts.is_empty() {
        print_report(&report);
        return Err(ZewifCommandError::NothingImported {
            document_account_count,
        });
    }

    // `import_wallet` commits a transaction of its own, so the registration needs a second one.
    let imported = imported_accounts(db_data, document, plan)?;
    let registration = db_data
        .transactionally(|wdb| register_watch_pubkeys(wdb, &imported, exposure_height))
        .map_err(ZewifCommandError::RegisterKeys)?;
    let spending: BTreeMap<_, _> = imported
        .iter()
        .filter(|(_, _, imported)| matches!(imported.purpose(), AccountPurpose::Spending { .. }))
        .map(|(position, account, imported)| {
            (*position, (account.name().to_owned(), imported.id()))
        })
        .collect();
    let keys = plan.secrets.is_some().then(|| KeyReport {
        unspendable: plan
            .unspendable
            .iter()
            .filter(|(position, _)| !spending.contains_key(position))
            .map(|(_, name)| name.clone())
            .collect(),
        spendable: spending.into_values().collect(),
        omitted: plan.omitted,
    });
    let known = imported
        .iter()
        .filter(|(_, _, imported)| {
            let mut known = report.known_accounts.iter();
            known.any(|known| known.account_uuid == imported.id())
        })
        .map(|(_, account, imported)| KnownAccount::new(account, imported))
        .collect();
    Ok(ImportOutcome {
        report,
        known,
        registration,
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use bip0039::{English, Mnemonic};
    use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};

    use crate::data::Network;

    /// The UFVK of the first account of a fixed seed, for the test network.
    fn test_ufvk() -> UnifiedFullViewingKey {
        test_ufvk_at(0)
    }

    /// The UFVK of the account with the given ZIP 32 index of a fixed seed, for the test
    /// network.
    fn test_ufvk_at(account_index: u32) -> UnifiedFullViewingKey {
        let mnemonic = <Mnemonic<English>>::from_entropy([0xAB; 32]).unwrap();
        let seed = mnemonic.to_seed("");
        let account_index = zip32::AccountId::try_from(account_index).unwrap();
        UnifiedSpendingKey::from_seed(&Network::Test, &seed, account_index)
            .unwrap()
            .to_unified_full_viewing_key()
    }

    /// An account backed by [`test_ufvk`], with a birthday height set.
    fn ufvk_account(name: &str) -> ::zewif::Account {
        ufvk_account_at(name, 0)
    }

    /// An account backed by [`test_ufvk_at`], with a birthday height set.
    fn ufvk_account_at(name: &str, account_index: u32) -> ::zewif::Account {
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(
                test_ufvk_at(account_index).encode(&Network::Test).unwrap(),
            ),
        ));
        account.set_name(name);
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000u32));
        account
    }

    /// Prepares a document for an import without keys.
    fn prepare_view_only(
        document: &::zewif::Zewif,
        enrichments: &DocumentEnrichments,
    ) -> ::zewif::Zewif {
        let plan = plan_import(&Network::Test, document, None).unwrap();
        prepare_document(document, &plan, enrichments)
    }

    /// Imports a prepared document without keys.
    fn import_view_only(
        db: &mut WalletDb<rusqlite::Connection, Network, SystemClock, UnwrapErr<SysRng>>,
        document: &::zewif::Zewif,
    ) -> Result<ImportOutcome, ZewifCommandError> {
        let plan = plan_import(&Network::Test, document, None).unwrap();
        import_prepared(db, document, &plan)
    }

    /// A testnet document holding the given accounts in a single wallet.
    pub(super) fn document(accounts: Vec<::zewif::Account>) -> ::zewif::Zewif {
        let mut doc = ::zewif::Zewif::new(
            ::zewif::BlockHeight::from(3_000_000u32),
            ::zewif::BlockHash::from_bytes([0xEE; 32]),
        );
        let mut wallet = ::zewif::ZewifWallet::new(::zewif::Network::Testnet);
        for account in accounts {
            wallet.add_account(account);
        }
        doc.add_wallet(wallet);
        doc
    }

    /// A plaintext secret store holding one mnemonic seed.
    fn plain_secrets() -> ::zewif::Secrets {
        let mut store = ::zewif::SecretStore::new();
        store.add_seed(::zewif::SeedEntry::new(
            ::zewif::SeedFingerprint::new("test-fingerprint".to_string()),
            ::zewif::SeedMaterial::Bip39Mnemonic(::zewif::Bip39Mnemonic::new(
                <Mnemonic<English>>::from_entropy([0xAB; 32])
                    .unwrap()
                    .phrase(),
                None,
            )),
        ));
        ::zewif::Secrets::Plain(store)
    }

    #[test]
    fn prepare_strips_plain_secrets() {
        let mut doc = document(vec![ufvk_account("plain")]);
        doc.set_secrets(plain_secrets());

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        assert!(prepared.secrets().is_none());
        // Everything else is carried through.
        assert_eq!(prepared.wallets().len(), 1);
        assert_eq!(prepared.wallets()[0].accounts().len(), 1);
        assert_eq!(prepared.export_height(), doc.export_height());
    }

    #[test]
    fn prepare_strips_encrypted_secrets_without_decryption() {
        let mut doc = document(vec![ufvk_account("encrypted")]);
        doc.set_secrets(::zewif::Secrets::Encrypted(::zewif::EncryptedStore::new(
            ::zewif::Data::from_vec(vec![0u8; 16]),
        )));

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        assert!(prepared.secrets().is_none());
    }

    #[test]
    fn prepare_normalizes_purpose_to_view_only() {
        let mut account = ufvk_account("spending");
        account.set_purpose(::zewif::AccountPurpose::Spending);
        let doc = document(vec![account]);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        assert_eq!(
            prepared.wallets()[0].accounts()[0].purpose(),
            Some(::zewif::AccountPurpose::ViewOnly),
        );
    }

    #[test]
    fn prepare_applies_birthday_enrichment() {
        let doc = document(vec![ufvk_account("enriched")]);

        let mut chain_state = ::zewif::ChainState::new(::zewif::BlockHeight::from(2_599_999u32));
        chain_state.set_block_hash(::zewif::BlockHash::from_bytes([0xBB; 32]));
        chain_state.set_sapling_tree(::zewif::Frontier::Empty);
        chain_state.set_orchard_tree(::zewif::Frontier::Empty);
        let enrichments = DocumentEnrichments {
            birthdays: HashMap::from([(
                (0, 0),
                AccountEnrichment {
                    chain_state,
                    recover_until: BlockHeight::from_u32(3_000_000),
                },
            )]),
            tx_mined_heights: HashMap::new(),
        };

        let prepared = prepare_view_only(&doc, &enrichments);
        let account = &prepared.wallets()[0].accounts()[0];
        assert_eq!(
            account
                .birthday_chain_state()
                .map(|cs| u32::from(cs.height())),
            Some(2_599_999),
        );
        assert_eq!(
            account.recover_until_height().map(u32::from),
            Some(3_000_000)
        );
    }

    #[test]
    fn prepare_backfills_resolved_mined_heights() {
        let mut doc = document(vec![ufvk_account("backfill")]);
        let mut tx = ::zewif::Transaction::new(::zewif::TxId::from_bytes([7; 32]));
        tx.set_expiry_height(::zewif::BlockHeight::from(0u32));
        let txid = tx.txid();
        doc.add_transaction(txid, tx);

        let enrichments = DocumentEnrichments {
            birthdays: HashMap::new(),
            tx_mined_heights: HashMap::from([(txid, BlockHeight::from_u32(1_500_000))]),
        };
        let prepared = prepare_view_only(&doc, &enrichments);
        assert_eq!(
            prepared
                .get_transaction(txid)
                .and_then(|tx| tx.mined_height())
                .map(u32::from),
            Some(1_500_000),
        );
    }

    /// An unmined transaction that pays the default transparent address of
    /// [`test_ufvk`] and never expires.
    pub(super) fn unmined_transaction_without_expiry() -> ::zewif::Transaction {
        use transparent::{
            address::Script,
            bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
        };
        use zcash_client_backend::keys::transparent::IncomingViewingKey;
        use zcash_primitives::transaction::{TransactionData, TxVersion};
        use zcash_protocol::{consensus::BranchId, value::Zatoshis};

        let (address, _) = test_ufvk()
            .p2pkh()
            .unwrap()
            .derive_external_ivk()
            .unwrap()
            .default_address();
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(OutPoint::fake(), Script::default(), 0)],
            vec![TxOut::new(
                Zatoshis::const_from_u64(100_000),
                address.script().into(),
            )],
            Authorized,
        );
        let tx = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(0),
            Some(bundle),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();
        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();

        let mut out = ::zewif::Transaction::new(::zewif::TxId::from_bytes(*tx.txid().as_ref()));
        out.set_tx_data(::zewif::TransactionData::Raw(::zewif::RawTxData::new(
            ::zewif::Data::from_vec(bytes),
        )));
        out
    }

    #[test]
    fn a_transaction_without_mined_or_expiry_height_is_imported() {
        let (dir, mut db) = test_wallet_db("no-heights");
        let mut doc = document(vec![ufvk_account("no-heights")]);
        let tx = unmined_transaction_without_expiry();
        doc.add_transaction(tx.txid(), tx);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        let report = import_view_only(&mut db, &prepared).unwrap().report;
        assert_eq!(report.transactions_stored, 1);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn birthday_estimate_uses_min_tx_height_with_margin() {
        let mut doc = document(vec![ufvk_account("est")]);
        let mut mined = ::zewif::Transaction::new(::zewif::TxId::from_bytes([1; 32]));
        mined.set_mined_height(::zewif::BlockHeight::from(2_500_000u32));
        doc.add_transaction(mined.txid(), mined);
        let mut unmined = ::zewif::Transaction::new(::zewif::TxId::from_bytes([2; 32]));
        unmined.set_expiry_height(::zewif::BlockHeight::from(2_450_000u32));
        doc.add_transaction(unmined.txid(), unmined);

        let sapling = BlockHeight::from_u32(280_000);
        assert_eq!(
            estimate_birthday_height(&doc, &HashMap::new(), sapling),
            BlockHeight::from_u32(2_449_000), // min(2_500_000, 2_450_000) - 1000
        );
    }

    #[test]
    fn birthday_estimate_uses_mined_heights_that_the_document_does_not_record() {
        // The document gives no height for the early transaction. The later transaction is
        // more than 1000 blocks above it.
        let mut doc = document(vec![ufvk_account("fetched")]);
        let early = ::zewif::Transaction::new(::zewif::TxId::from_bytes([1; 32]));
        let early_txid = early.txid();
        doc.add_transaction(early_txid, early);
        let mut late = ::zewif::Transaction::new(::zewif::TxId::from_bytes([2; 32]));
        late.set_mined_height(::zewif::BlockHeight::from(2_500_000u32));
        doc.add_transaction(late.txid(), late);

        let fetched = HashMap::from([(early_txid, BlockHeight::from_u32(2_400_000))]);
        assert_eq!(
            estimate_birthday_height(&doc, &fetched, BlockHeight::from_u32(280_000)),
            BlockHeight::from_u32(2_399_000),
        );
    }

    #[test]
    fn birthday_estimate_ignores_zero_expiry_and_clamps_to_sapling() {
        let mut doc = document(vec![ufvk_account("est2")]);
        let mut zero_expiry = ::zewif::Transaction::new(::zewif::TxId::from_bytes([3; 32]));
        zero_expiry.set_expiry_height(::zewif::BlockHeight::from(0u32));
        doc.add_transaction(zero_expiry.txid(), zero_expiry);

        let sapling = BlockHeight::from_u32(280_000);
        // A zero expiry height carries no information; with no usable
        // transaction heights the estimate falls back to Sapling activation.
        assert_eq!(
            estimate_birthday_height(&doc, &HashMap::new(), sapling),
            sapling
        );

        let mut early = ::zewif::Transaction::new(::zewif::TxId::from_bytes([4; 32]));
        early.set_mined_height(::zewif::BlockHeight::from(280_500u32));
        let mut doc = document(vec![ufvk_account("est3")]);
        doc.add_transaction(early.txid(), early);
        // 280_500 - 1000 clamps up to Sapling activation.
        assert_eq!(
            estimate_birthday_height(&doc, &HashMap::new(), sapling),
            sapling
        );
    }

    #[test]
    fn min_birthday_height_prefers_chain_state_then_height() {
        let mut with_cs = ufvk_account("cs");
        let mut chain_state = ::zewif::ChainState::new(::zewif::BlockHeight::from(2_499_999u32));
        chain_state.set_block_hash(::zewif::BlockHash::from_bytes([0xCC; 32]));
        with_cs.set_birthday_chain_state(chain_state);
        // ufvk_account sets birthday_height 2_600_000 on both accounts; the
        // chain state (birthday 2_500_000) takes precedence on the first.
        let doc = document(vec![with_cs, ufvk_account("height")]);

        assert_eq!(
            min_birthday_height(&Network::Test, &doc),
            BlockHeight::from_u32(2_500_000),
        );
    }

    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use zcash_client_backend::data_api::{AccountPurpose, AccountSource};
    use zcash_client_sqlite::{WalletDb, util::SystemClock, wallet::init::init_wallet_db};

    /// An initialized wallet database over a fresh temporary directory. The
    /// directory (returned for cleanup) holds the SQLite file.
    fn test_wallet_db(
        name: &str,
    ) -> (
        std::path::PathBuf,
        WalletDb<rusqlite::Connection, Network, SystemClock, UnwrapErr<SysRng>>,
    ) {
        let dir =
            std::env::temp_dir().join(format!("devtool-zewif-db-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = WalletDb::for_path(
            dir.join("data.sqlite"),
            Network::Test,
            SystemClock,
            UnwrapErr(SysRng),
        )
        .unwrap();
        init_wallet_db(&mut db, None).unwrap();
        (dir, db)
    }

    #[test]
    fn view_only_account_imports() {
        let (dir, mut db) = test_wallet_db("view-only");
        let doc = document(vec![ufvk_account("primary")]);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        let report = import_view_only(&mut db, &prepared).unwrap().report;
        assert_eq!(report.imported_accounts.len(), 1);

        let account_uuid = report.imported_accounts[0].account_uuid;
        let imported = db.get_account(account_uuid).unwrap().unwrap();
        assert!(matches!(
            imported.source(),
            AccountSource::Imported {
                purpose: AccountPurpose::ViewOnly,
                ..
            }
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn spending_purpose_document_imports_view_only() {
        // The capability invariant: a document that carries secrets and marks
        // its account for spending must still come out view-only.
        let (dir, mut db) = test_wallet_db("spending-doc");
        let mut account = ufvk_account("spending");
        account.set_purpose(::zewif::AccountPurpose::Spending);
        let mut doc = document(vec![account]);
        doc.set_secrets(plain_secrets());

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        let report = import_view_only(&mut db, &prepared).unwrap().report;
        assert_eq!(report.imported_accounts.len(), 1);

        let account_uuid = report.imported_accounts[0].account_uuid;
        let imported = db.get_account(account_uuid).unwrap().unwrap();
        assert!(matches!(
            imported.source(),
            AccountSource::Imported {
                purpose: AccountPurpose::ViewOnly,
                ..
            }
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn document_without_accounts_is_rejected() {
        let (dir, mut db) = test_wallet_db("no-accounts");
        let doc = document(vec![]);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        assert!(matches!(
            import_view_only(&mut db, &prepared),
            Err(ZewifCommandError::NoAccounts),
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_imported_is_an_error() {
        let (dir, mut db) = test_wallet_db("nothing-imported");
        // A transparent-address-set account has no viewing key and no seed in
        // a view-only import, so the importer skips it.
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::TransparentAddressSet);
        account.set_name("taddrs-only");
        let doc = document(vec![account]);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        assert!(matches!(
            import_view_only(&mut db, &prepared),
            Err(ZewifCommandError::NothingImported {
                document_account_count: 1,
            }),
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A transparent address paired with the public key that derives it.
    fn standalone_taddr() -> (TransparentAddress, ::zewif::transparent::Address) {
        standalone_taddr_of(0x11)
    }

    /// The P2PKH address of the spending key whose bytes all have the given value, and its
    /// ZeWIF form with the public key.
    fn standalone_taddr_of(key_byte: u8) -> (TransparentAddress, ::zewif::transparent::Address) {
        use zcash_keys::encoding::AddressCodec as _;
        let sk = secp256k1::SecretKey::from_secret_bytes([key_byte; 32]).unwrap();
        let pk = sk.public_key();
        let taddr = TransparentAddress::from_pubkey(&pk);
        let mut zaddr = ::zewif::transparent::Address::new(taddr.encode(&Network::Test));
        zaddr.set_pubkey(
            ::zewif::transparent::TransparentPubKey::from_bytes(pk.serialize().to_vec()).unwrap(),
        );
        (taddr, zaddr)
    }

    #[test]
    fn standalone_transparent_pubkeys_are_registered_for_watching() {
        let (dir, mut db) = test_wallet_db("watch-pubkeys");
        let (taddr, zaddr) = standalone_taddr();
        let mut account = ufvk_account("watcher");
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(zaddr),
        ));
        let doc = document(vec![account]);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        let report = import_view_only(&mut db, &prepared).unwrap().report;
        let account_uuid = report.imported_accounts[0].account_uuid;

        // The address is watched as a standalone receiver, not one of the
        // account's own derived receivers.
        let receivers = db
            .get_transparent_receivers(account_uuid, true, true)
            .unwrap();
        assert!(receivers.contains_key(&taddr.into()));
        let derived = db
            .get_transparent_receivers(account_uuid, true, false)
            .unwrap();
        assert!(!derived.contains_key(&taddr.into()));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Adds to an account the address of [`standalone_taddr_of`], and returns that address.
    pub(super) fn add_standalone_taddr(
        account: &mut ::zewif::Account,
        key_byte: u8,
    ) -> TransparentReceiver {
        let (taddr, zaddr) = standalone_taddr_of(key_byte);
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(zaddr),
        ));
        taddr.into()
    }

    #[test]
    fn accounts_with_the_same_name_keep_their_own_watch_keys() {
        let (dir, mut db) = test_wallet_db("same-name");
        // ZeWIF permits empty and duplicate account names.
        let mut skipped = ::zewif::Account::new(::zewif::AccountViewingKey::TransparentAddressSet);
        let (mut first, mut second) = (ufvk_account_at("", 0), ufvk_account_at("", 1));
        let addresses = [&mut skipped, &mut first, &mut second]
            .into_iter()
            .zip([0x11, 0x22, 0x33])
            .map(|(account, key_byte)| add_standalone_taddr(account, key_byte))
            .collect::<Vec<_>>();
        let doc = document(vec![skipped, first, second]);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        let report = import_view_only(&mut db, &prepared).unwrap().report;
        let watched = report
            .imported_accounts
            .iter()
            .map(|account| {
                let receivers = db
                    .get_transparent_receivers(account.account_uuid, true, true)
                    .unwrap();
                addresses
                    .iter()
                    .map(|address| receivers.contains_key(address))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(watched, [[false, true, false], [false, false, true]]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_that_another_account_watches_does_not_interrupt_the_import() {
        let (dir, mut db) = test_wallet_db("watch-conflict");
        let mut import = |account| {
            let doc = document(vec![account]);
            let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
            import_view_only(&mut db, &prepared)
                .map(|outcome| outcome.report.imported_accounts[0].account_uuid)
        };

        let mut existing = ufvk_account_at("existing", 0);
        let shared = add_standalone_taddr(&mut existing, 0x11);
        let existing = import(existing).unwrap();

        let mut new = ufvk_account_at("new", 1);
        add_standalone_taddr(&mut new, 0x11);
        let own = add_standalone_taddr(&mut new, 0x22);
        let new = import(new).unwrap();

        let watches = |account, address| {
            db.get_transparent_receivers(account, true, true)
                .unwrap()
                .contains_key(address)
        };
        assert!(watches(existing, &shared));
        assert!(!watches(new, &shared));
        assert!(watches(new, &own));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Writes a document to a file and runs `wallet <command> <file> --view-only` with it.
    async fn run_command(
        directory: &Path,
        command: &str,
        document: &::zewif::Zewif,
        options: &[&str],
    ) -> Result<(), anyhow::Error> {
        let options = [&["--view-only"], options].concat();
        run_command_with(directory, command, document, &options).await
    }

    /// Writes a document to a file and runs `wallet <command> <file>` with it. The wallet
    /// directory is `directory/wallet`.
    pub(super) async fn run_command_with(
        directory: &Path,
        command: &str,
        document: &::zewif::Zewif,
        options: &[&str],
    ) -> Result<(), anyhow::Error> {
        use crate::commands::{Wallet, wallet::Command};
        use clap::Parser;

        let file = directory.join("document.zewif");
        std::fs::write(&file, document.to_bytes().unwrap()).unwrap();
        let wallet_dir = directory.join("wallet");
        let arguments = [
            "zcash-devtool",
            "wallet",
            "--wallet-dir",
            wallet_dir.to_str().unwrap(),
            command,
            file.to_str().unwrap(),
        ];
        match crate::MyOptions::try_parse_from(arguments.iter().chain(options))?.command {
            Some(crate::Command::Wallet(Wallet {
                wallet_dir,
                command: Command::InitZewif(command),
            })) => command.run(wallet_dir).await,
            Some(crate::Command::Wallet(Wallet {
                wallet_dir,
                command: Command::ImportZewif(command),
            })) => command.run(wallet_dir).await,
            other => panic!("unexpected command {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_document_for_another_network_is_an_error_before_any_connection() {
        let directory = tempfile::tempdir().unwrap();
        run_command(
            directory.path(),
            "init-zewif",
            &document(vec![ufvk_account("existing")]),
            &["--offline"],
        )
        .await
        .unwrap();

        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let address = server.local_addr().unwrap().to_string();

        // The first wallet is for the network of the destination, and the second is not.
        let mut doc = document(vec![ufvk_account_at("new", 1)]);
        doc.add_wallet(::zewif::ZewifWallet::new(::zewif::Network::Mainnet));
        let tx = unmined_transaction_without_expiry();
        doc.add_transaction(tx.txid(), tx);

        for (command, path) in [
            ("import-zewif", directory.path().to_owned()),
            ("init-zewif", directory.path().join("other")),
        ] {
            std::fs::create_dir_all(&path).unwrap();
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                run_command(&path, command, &doc, &["--server", &address]),
            )
            .await;
            assert_eq!(
                server.accept().map(|_| ()).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "{command} connected to the server"
            );
            assert!(result.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn init_zewif_succeeds_after_a_failed_import_into_the_same_directory() {
        let directory = tempfile::tempdir().unwrap();
        let wallet_dir = directory.path().join("wallet");
        std::fs::create_dir_all(&wallet_dir).unwrap();
        std::fs::write(wallet_dir.join("notes.txt"), "not part of the wallet").unwrap();

        // The importer skips the only account of this document.
        let skipped = ::zewif::Account::new(::zewif::AccountViewingKey::TransparentAddressSet);
        for failing in [document(vec![]), document(vec![skipped])] {
            run_command(directory.path(), "init-zewif", &failing, &["--offline"])
                .await
                .unwrap_err();
            let left = std::fs::read_dir(&wallet_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();
            assert_eq!(left, ["notes.txt"]);
        }

        let good = document(vec![ufvk_account("good")]);
        run_command(directory.path(), "init-zewif", &good, &["--offline"])
            .await
            .unwrap();
        let wallet =
            crate::wallet_db::open_wallet_db(Some(&wallet_dir), Network::Test, (), ()).unwrap();
        assert_eq!(wallet.get_account_ids().unwrap().len(), 1);

        // The directory now holds a wallet, which a second run must not replace.
        let config = std::fs::read(wallet_dir.join("keys.toml")).unwrap();
        let other = document(vec![ufvk_account_at("other", 1)]);
        run_command(directory.path(), "init-zewif", &other, &["--offline"])
            .await
            .unwrap_err();
        assert_eq!(std::fs::read(wallet_dir.join("keys.toml")).unwrap(), config);
        assert_eq!(wallet.get_account_ids().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn init_zewif_does_not_replace_a_dangling_symbolic_link() {
        for name in ["keys.toml", "data.sqlite"] {
            let directory = tempfile::tempdir().unwrap();
            let wallet_dir = directory.path().join("wallet");
            std::fs::create_dir_all(&wallet_dir).unwrap();
            let link = wallet_dir.join(name);
            std::os::unix::fs::symlink("missing", &link).unwrap();

            let doc = document(vec![ufvk_account("new")]);
            run_command(directory.path(), "init-zewif", &doc, &["--offline"])
                .await
                .unwrap_err();
            assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("missing"));
        }
    }

    #[test]
    fn derived_transparent_addresses_are_not_reregistered() {
        let (dir, mut db) = test_wallet_db("watch-derived");
        let (taddr, mut zaddr) = standalone_taddr();
        // The document marks the address as HD-derived; the account's viewing
        // keys cover it, so it must not be registered as standalone.
        zaddr.set_spend_authority(::zewif::transparent::TransparentSpendAuthority::Derived(
            ::zewif::DerivationInfo::new(
                ::zewif::NonHardenedChildIndex::from(0u32),
                ::zewif::NonHardenedChildIndex::from(5u32),
            ),
        ));
        let mut account = ufvk_account("derived");
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(zaddr),
        ));
        let doc = document(vec![account]);

        let prepared = prepare_view_only(&doc, &DocumentEnrichments::default());
        let report = import_view_only(&mut db, &prepared).unwrap().report;
        let account_uuid = report.imported_accounts[0].account_uuid;

        let receivers = db
            .get_transparent_receivers(account_uuid, true, true)
            .unwrap();
        assert!(!receivers.contains_key(&taddr.into()));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn offline_file_to_wallet_end_to_end() {
        let (dir, mut db) = test_wallet_db("end-to-end");
        let mut doc = document(vec![ufvk_account("e2e")]);
        doc.set_secrets(plain_secrets());
        let path = dir.join("wallet.zewif");
        std::fs::write(&path, doc.to_bytes().unwrap()).unwrap();

        let document = read_zewif_file(&path).unwrap();
        let prepared = prepare_view_only(&document, &DocumentEnrichments::default());
        let report = import_view_only(&mut db, &prepared).unwrap().report;
        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(
            db.get_wallet_birthday().unwrap(),
            Some(BlockHeight::from_u32(2_600_000)),
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn frontier_conversion() {
        use incrementalmerkletree::Hashable as _;
        use incrementalmerkletree::frontier::Frontier;

        let empty: Frontier<::sapling::Node, 32> = Frontier::empty();
        assert!(matches!(
            to_zewif_frontier(&empty, |n| n.to_bytes()),
            ::zewif::Frontier::Empty,
        ));

        let leaf = ::sapling::Node::empty_root(incrementalmerkletree::Level::from(0));
        let frontier =
            Frontier::<::sapling::Node, 32>::from_parts(0u64.into(), leaf, vec![]).unwrap();
        match to_zewif_frontier(&frontier, |n| n.to_bytes()) {
            ::zewif::Frontier::NonEmpty(data) => {
                assert_eq!(data.position(), 0);
                assert_eq!(data.leaf().as_bytes(), &leaf.to_bytes());
                assert!(data.ommers().is_empty());
            }
            ::zewif::Frontier::Empty => panic!("expected a non-empty frontier"),
        }
    }

    #[test]
    fn read_zewif_file_round_trips() {
        let doc = document(vec![ufvk_account("round-trip")]);
        let dir =
            std::env::temp_dir().join(format!("devtool-zewif-read-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wallet.zewif");
        std::fs::write(&path, doc.to_bytes().unwrap()).unwrap();

        let parsed = read_zewif_file(&path).unwrap();
        assert_eq!(parsed, doc);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_zewif_file_rejects_garbage() {
        let dir =
            std::env::temp_dir().join(format!("devtool-zewif-garbage-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("garbage.zewif");
        std::fs::write(&path, b"not a zewif file").unwrap();

        assert!(matches!(
            read_zewif_file(&path),
            Err(ZewifCommandError::Parse(_))
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
