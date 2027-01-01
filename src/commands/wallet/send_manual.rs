//! `wallet send-manual`: builds a transaction from the inputs and outputs that the operator
//! names. The command does not use the input selection, change strategy or proposal checks of
//! the wallet backend.

use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
};

use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;
use zcash_client_sqlite::util::SystemClock;
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::consensus::NetworkType;

use crate::{
    config::WalletConfig,
    remote::ConnectionArgs,
    spend_authority::{KeyStore, seed_derivation},
    wallet_db::open_wallet_db,
};

pub(crate) mod deliver;
pub(crate) mod error;
pub(crate) mod keys;
pub(crate) mod recipient;
pub(crate) mod resolve;
pub(crate) mod settle;
pub(crate) mod shape;
pub(crate) mod spelling;

use sapling::zip32::DiversifiableFullViewingKey;
use transparent::address::TransparentAddress;
use zcash_client_backend::data_api::{
    Account as _, InputSource, WalletCommitmentTrees, WalletRead,
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError, wallet::commitment_tree};
use zcash_primitives::transaction::{Transaction, TxVersion, fees::zip317};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
};

use self::{
    error::SendManualError,
    settle::{Settlement, Totals, settle_fee, sum},
    shape::TxShape,
    spelling::{InputRef, OutputPool, OutputSpec},
};

// Options accepted for the `wallet send-manual` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The age identity file of the wallet. The command uses it to decrypt the keys
    /// that sign the transaction. Not needed with --dry-run.
    #[arg(short, long, required_unless_present = "dry_run")]
    identity: Option<String>,

    /// A note or coin to spend, as <pool>:<txid>:<index>. The pool is sapling, orchard,
    /// ironwood or transparent. For a note, the index counts the outputs or actions in the
    /// pool's bundle. For a coin, the index counts the transparent outputs of the transaction,
    /// legacy outputs before PQ outputs. Repeat the flag for each input. `wallet list-unspent`
    /// prints the unspent notes and coins of an account in this form.
    #[arg(long = "input", required = true)]
    inputs: Vec<InputRef>,

    /// An output to create, as [<pool>@]<address>:<zatoshis>[:<memo>]. The pool is sapling,
    /// orchard, ironwood, transparent or pq. With a pool, the command pays that receiver of the
    /// address. With the pool ironwood, the command pays the Orchard receiver in the Ironwood
    /// pool. Without a pool, the command pays the first receiver of the address in the order
    /// Orchard (in the Ironwood pool once NU6.3 is active), Sapling, PQ, legacy transparent.
    /// The command pays a TEX address as a P2PKH output. The memo is the rest of the argument
    /// after the zatoshi value. The command refuses a memo on a transparent or PQ output.
    /// Repeat the flag for each output.
    #[arg(long = "output")]
    outputs: Vec<OutputSpec>,

    /// The pool of the change output: sapling, orchard, ironwood, transparent or pq. Without
    /// --change-address, the default is the shielded pool of the input notes, and the command
    /// refuses inputs that include notes of more than one shielded pool or no note at all.
    /// With --change-address, the command pays the receiver of that address in this pool.
    /// With --change-address and without --change-pool, the command pays the first receiver of
    /// that address in the order Orchard (in the Ironwood pool once NU6.3 is active), Sapling,
    /// PQ, legacy transparent.
    #[arg(long)]
    change_pool: Option<OutputPool>,

    /// The account to pay the change to. Without this flag, the change account is the account
    /// that owns every input, and the command refuses inputs of more than one account. The
    /// command refuses this flag together with --change-address.
    #[arg(long, conflicts_with = "change_address")]
    change_account: Option<Uuid>,

    /// An address to pay the change to, in place of a receiver of the change account.
    #[arg(long)]
    change_address: Option<String>,

    /// The fee in zatoshis. Without this flag, the command pays the ZIP 317 fee.
    #[arg(long, value_parser = spelling::parse_zatoshis)]
    fee: Option<Zatoshis>,

    /// The anchor height of every shielded pool that has spends. Without this flag, the
    /// command chooses for each pool the highest height, at or below the chain tip and below
    /// the target height, at which the wallet can compute an anchor and a witness for each
    /// input in the pool.
    #[arg(long)]
    anchor_height: Option<u32>,

    /// The target height: the height at which the transaction is expected to be mined. The
    /// command builds the transaction under the consensus rules at this height. The default is
    /// the wallet's chain tip plus one.
    #[arg(long)]
    target_height: Option<u32>,

    /// The expiry height of the transaction. The default is the target height plus the default
    /// expiry delta of the network upgrade that is active at the target height.
    #[arg(long)]
    expiry_height: Option<u32>,

    /// The transaction version: 4, 5, 6 or 7. Without this flag, the command uses version 7
    /// when the transaction has a PQ input, a PQ output or a nonzero ZIP 233 amount. In every
    /// other case, the command uses the default version for the target height.
    #[arg(long, value_parser = crate::commands::wallet::send::parse_tx_version)]
    tx_version: Option<TxVersion>,

    /// The ZIP 233 amount of the transaction in zatoshis: the value to remove from
    /// circulation. The default is 0.
    #[arg(long, value_parser = spelling::parse_zatoshis)]
    zip233_amount: Option<Zatoshis>,

    /// Print the target height, inputs, outputs, change, fee, ZIP 233 amount and anchor
    /// heights, then stop before signing.
    #[arg(long, conflicts_with = "out")]
    dry_run: bool,

    /// Write the signed transaction to a new file at this path. The command then neither sends
    /// the transaction to the light wallet server nor records it in the wallet. The command
    /// refuses a path where a file exists.
    #[arg(long)]
    out: Option<PathBuf>,

    /// Allow the command to run on a Mainnet wallet.
    #[arg(long)]
    mainnet: bool,

    #[command(flatten)]
    connection: ConnectionArgs,
}

impl Command {
    /// Returns the request that the command-line flags describe.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: the parsed flags.
    ///
    /// Outputs: the request.
    ///
    /// Side effects: None.
    fn request(&self) -> Request {
        Request {
            inputs: self.inputs.clone(),
            outputs: self.outputs.clone(),
            change_pool: self.change_pool,
            change_account: self.change_account.map(AccountUuid::from_uuid),
            change_address: self.change_address.clone(),
            fee: self.fee,
            anchor_height: self.anchor_height.map(BlockHeight::from_u32),
            target_height: self.target_height.map(BlockHeight::from_u32),
            expiry_height: self.expiry_height.map(BlockHeight::from_u32),
            tx_version: self.tx_version,
            zip233: self.zip233_amount.unwrap_or(Zatoshis::ZERO),
        }
    }

    /// Builds the transaction that the flags describe, and then does one of three things:
    /// prints the plan, writes the signed transaction to a file, or sends the signed
    /// transaction to the light wallet server and records the transaction in the wallet.
    ///
    /// Preconditions: the wallet at `wallet_dir` exists and has been synced.
    ///
    /// Inputs: `wallet_dir` is the wallet directory; the flags describe the transaction.
    ///
    /// Outputs: None. Errors: [`SendManualError::MainnetRefused`] for a Mainnet wallet without
    /// `--mainnet`; the errors of [`prepare`]; [`SendManualError::IdentityRequired`] when
    /// `--identity` is absent; an error when the identity file cannot be read or does not
    /// decrypt the keys that sign the transaction; the errors of [`Prepared::sign`], [`deliver::write_transaction`],
    /// [`deliver::broadcast`] and [`deliver::record`].
    ///
    /// Side effects: reads the wallet; prints a warning to standard error when the change
    /// output is at or below the ZIP 317 marginal fee; with `--dry-run`, prints the plan and
    /// stops. Otherwise either creates the `--out` file, or prints the txid to standard error,
    /// sends the transaction to the light wallet server and records the transaction in the
    /// wallet. Then prints the txid to standard output.
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();
        if params.network_type() == NetworkType::Main && !self.mainnet {
            return Err(SendManualError::MainnetRefused.into());
        }
        let request = self.request();
        let mut db = open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
        let prepared = prepare(&mut db, &params, &config.sapling_viewing_keys(), &request)?;
        if let Some(dust) = prepared.uneconomic_change() {
            eprintln!(
                "warning: the change output of {} zatoshis is at or below the ZIP 317 marginal \
                 fee of {} zatoshis; the wallet's input selection and `wallet list-unspent` skip \
                 such an output",
                dust.change.into_u64(),
                dust.marginal_fee.into_u64(),
            );
        }
        if self.dry_run {
            deliver::print_plan(&prepared);
            return Ok(());
        }

        let identity = self
            .identity
            .as_ref()
            .ok_or(SendManualError::IdentityRequired)?;
        let identities = age::IdentityFile::from_file(identity.clone())?.into_identities()?;
        let accounts = prepared
            .signing_accounts()
            .into_iter()
            .filter_map(|account| db.get_account(account).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        let transparent =
            config.decrypt_transparent_keys(&identities, &prepared.legacy_addresses())?;
        let keys = KeyStore::for_accounts(&config, &identities, &accounts)?
            .with_transparent_keys(transparent);
        let prover = LocalTxProver::bundled();
        let tx = prepared.sign(&db, &keys, &prover, &prover)?;

        match &self.out {
            Some(path) => deliver::write_transaction(&tx, path)?,
            None => {
                // The operator keeps the txid when the connection fails after the server has
                // relayed the transaction.
                eprintln!(
                    "Sending transaction {} to the light wallet server",
                    tx.txid()
                );
                let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;
                deliver::broadcast(&mut client, &tx).await?;
                deliver::record(&params, &mut db, &tx)?;
            }
        }
        println!("{}", tx.txid());
        Ok(())
    }
}

/// What the operator asks `wallet send-manual` to build.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub(crate) inputs: Vec<InputRef>,
    pub(crate) outputs: Vec<OutputSpec>,
    pub(crate) change_pool: Option<OutputPool>,
    pub(crate) change_account: Option<AccountUuid>,
    pub(crate) change_address: Option<String>,
    pub(crate) fee: Option<Zatoshis>,
    pub(crate) anchor_height: Option<BlockHeight>,
    pub(crate) target_height: Option<BlockHeight>,
    pub(crate) expiry_height: Option<BlockHeight>,
    pub(crate) tx_version: Option<TxVersion>,
    pub(crate) zip233: Zatoshis,
}

/// A transaction with every input, output, anchor, fee and change chosen, ready to sign.
pub(crate) struct Prepared<P> {
    pub(crate) shape: TxShape<P>,
    pub(crate) settlement: Settlement,
}

/// Reads the requested inputs from the wallet, and chooses the recipients, anchors, fee and
/// change of the transaction.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `params` is its network; `sapling_viewing_keys` are the Sapling
/// viewing keys of the spending keys that the user imported; `request` is the operator's
/// request.
///
/// Outputs: the prepared transaction. For each pool, the default anchor height is at or below
/// both the chain tip and the target height minus one. Errors:
/// - [`SendManualError::ScanRequired`] when the wallet has no chain tip;
/// - the errors of [`resolve::resolve_inputs`], [`keys::spend_data`],
///   [`recipient::plan_output`], [`recipient::change_recipient`],
///   [`shape::witness_inputs`] and [`settle::settle_fee`];
/// - [`SendManualError::NoChangeReceiver`] when a change account that owns no input has no
///   unified full viewing key;
/// - [`SendManualError::ChangeAccountWithoutKey`] when the transaction has Orchard change
///   after NU6.3 and the change account is not derived from a seed. The builder pairs such
///   change with a spend, which needs the change account's spend authorizing key;
/// - the errors of [`TxShape::populate`] for the settled transaction.
///
/// Side effects: None. The wallet is read and not written.
pub(crate) fn prepare<P, DbT>(
    db: &mut DbT,
    params: &P,
    sapling_viewing_keys: &[DiversifiableFullViewingKey],
    request: &Request,
) -> Result<Prepared<P>, SendManualError>
where
    P: Parameters + Clone,
    DbT: InputSource<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletCommitmentTrees<Error = commitment_tree::Error>,
{
    let chain_tip = db.chain_height()?.ok_or(SendManualError::ScanRequired)?;
    let target_height = request.target_height.unwrap_or(chain_tip + 1);
    let inputs = resolve::resolve_inputs(db, &request.inputs, target_height.into())?;
    let mut spend_data = keys::spend_data(db, &inputs, sapling_viewing_keys)?;
    let outputs = request
        .outputs
        .iter()
        .map(|spec| recipient::plan_output(params, target_height, spec))
        .collect::<Result<Vec<_>, _>>()?;
    let change_recipient = recipient::change_recipient(
        params,
        target_height,
        db,
        &inputs,
        request.change_pool,
        request.change_account,
        request.change_address.as_deref(),
    )?;
    let change_account = match request.change_address {
        Some(_) => None,
        None => Some(
            request
                .change_account
                .map_or_else(|| recipient::default_change_account(&inputs), Ok)?,
        ),
    };
    // The change account may own no input. The builder still needs the account's UFVK for
    // Orchard change and for the outgoing viewing key of the outputs.
    if let Some(account) = change_account
        && !spend_data.ufvks.contains_key(&account)
    {
        let ufvk = db
            .get_account(account)?
            .and_then(|a| a.ufvk().cloned())
            .ok_or(SendManualError::NoChangeReceiver {
                account: account.expose_uuid(),
                pool: change_recipient.pool(),
            })?;
        spend_data.ufvks.insert(account, ufvk);
    }
    let totals = Totals {
        inputs: sum(inputs.iter().map(|i| i.value))?,
        outputs: sum(outputs.iter().map(|o| o.spec.value))?,
        zip233: request.zip233,
    };
    // An anchor must be in a block below the target block.
    let anchor_search_top = chain_tip.min(target_height - 1);
    let (anchors, inputs) =
        shape::witness_inputs(db, inputs, anchor_search_top, request.anchor_height)?;
    let shape = TxShape {
        params: params.clone(),
        target_height,
        expiry_height: request.expiry_height,
        version: request.tx_version,
        anchors,
        inputs,
        spend_data,
        outputs,
        change_recipient,
        change_account,
        zip233: request.zip233,
    };
    let settlement = settle_fee(
        &totals,
        request.fee,
        || shape.zip317_fee(true),
        || shape.zip317_fee(false),
    )?;
    if let Some(account) = shape.orchard_change_account()
        && settlement.change.is_some()
        && db
            .get_account(account)?
            .is_none_or(|a| seed_derivation(&a).is_none())
    {
        return Err(SendManualError::ChangeAccountWithoutKey {
            account: account.expose_uuid(),
        });
    }
    // Populate the builder once now, so that a refusal of the builder appears before signing
    // and in a dry run.
    shape.populate(settlement.change)?;
    Ok(Prepared { shape, settlement })
}

/// A change output whose value is at or below the ZIP 317 marginal fee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UneconomicChange {
    pub(crate) change: Zatoshis,
    pub(crate) marginal_fee: Zatoshis,
}

impl<P: Parameters + Clone> Prepared<P> {
    /// Checks whether the change output is worth no more than the ZIP 317 marginal fee.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the change value and the ZIP 317 marginal fee at the target height, when the
    /// transaction has a change output whose value is at or below that fee; `None` otherwise.
    ///
    /// Side effects: None.
    pub(crate) fn uneconomic_change(&self) -> Option<UneconomicChange> {
        let marginal_fee = zip317::marginal_fee(&self.shape.params, self.shape.target_height);
        self.settlement
            .change
            .filter(|change| *change <= marginal_fee)
            .map(|change| UneconomicChange {
                change,
                marginal_fee,
            })
    }

    /// Returns each account whose spending key signs the transaction, once.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the accounts that own an input, and the account of the Orchard change if the
    /// builder pairs that change with a spend.
    ///
    /// Side effects: None.
    pub(crate) fn signing_accounts(&self) -> Vec<AccountUuid> {
        self.shape
            .inputs
            .iter()
            .map(|(input, _)| input.account)
            .chain(self.change_signer())
            .map(|account| (account.expose_uuid(), account))
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect()
    }

    /// Returns the addresses of the legacy transparent inputs.
    fn legacy_addresses(&self) -> HashSet<TransparentAddress> {
        self.shape
            .inputs
            .iter()
            .filter_map(|(input, _)| match &input.spend {
                resolve::InputSpend::Legacy { address, .. } => Some(*address),
                _ => None,
            })
            .collect()
    }

    /// The account of the Orchard change, if the builder pairs that change with a spend.
    fn change_signer(&self) -> Option<AccountUuid> {
        self.settlement
            .change
            .and(self.shape.orchard_change_account())
    }

    /// Signs the transaction with the wallet's keys.
    ///
    /// Preconditions: `db` is the wallet that [`prepare`] read.
    ///
    /// Inputs: `db` is the wallet; `keys` holds the wallet's decrypted keys; `spend_prover` and
    /// `output_prover` create the Sapling proofs.
    ///
    /// Outputs: the signed transaction. Errors: those of [`keys::signing_keys`] and
    /// [`TxShape::sign`].
    ///
    /// Side effects: None.
    pub(crate) fn sign<DbT, SP, OP>(
        &self,
        db: &DbT,
        keys: &KeyStore,
        spend_prover: &SP,
        output_prover: &OP,
    ) -> Result<Transaction, SendManualError>
    where
        DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
        SP: sapling::prover::SpendProver,
        OP: sapling::prover::OutputProver,
    {
        let inputs: Vec<_> = self.shape.inputs.iter().map(|(i, _)| i.clone()).collect();
        let keys = keys::signing_keys(
            db,
            &self.shape.params,
            keys,
            &inputs,
            &self.shape.spend_data,
            self.change_signer(),
        )?;
        self.shape
            .sign(&self.settlement, &keys, spend_prover, output_prover)
    }
}

#[cfg(test)]
mod tests;
