#![allow(deprecated)]
use std::str::FromStr;

use age::Identity;
use anyhow::anyhow;
use clap::Args;
use nonempty::NonEmpty;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;

use tonic::transport::Channel;
use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{
        Account, WalletRead,
        wallet::{ConfirmationsPolicy, SpendingKeys, create_proposed_transactions},
    },
    fees::StandardFeeRule,
    proposal::Proposal,
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    wallet::OvkPolicy,
};
use zcash_client_sqlite::{ReceivedNoteId, WalletDb, util::SystemClock};
use zcash_primitives::transaction::TxVersion;
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    TxId,
    memo::{Memo, MemoBytes},
    value::Zatoshis,
};
use zip321::{Payment, TransactionRequest};

use crate::{
    commands::{
        select_account,
        wallet::propose::{FundingPolicy, SpendPolicyArgs, propose_payment, split_policy},
    },
    config::WalletConfig,
    data::Network,
    error,
    remote::ConnectionArgs,
    spend_authority::{KeyStore, standalone_keys},
    ui::proposal::print_proposal,
    wallet_db::open_wallet_db,
};

// Options accepted for the `send` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to send funds from
    account_id: Option<Uuid>,

    /// age identity file to decrypt the wallet's keys with
    #[arg(short, long)]
    identity: String,

    /// The recipient's Unified, Sapling or transparent address
    #[arg(long)]
    address: String,

    /// The amount in zatoshis
    #[arg(long)]
    value: u64,

    /// A memo to be sent to the recipient.
    #[arg(long)]
    memo: Option<String>,

    #[command(flatten)]
    connection: ConnectionArgs,

    /// Note management: the number of notes to maintain in the wallet
    #[arg(long)]
    #[arg(default_value_t = 4)]
    target_note_count: usize,

    /// Note management: the minimum allowed value for split change amounts
    #[arg(long)]
    #[arg(default_value_t = 10000000)]
    min_split_output_value: u64,

    /// The transaction version to use (4, 5, 6 or 7). Defaults to the version selected
    /// by the wallet based on the consensus rules at the current chain height.
    #[arg(long)]
    #[arg(value_parser = crate::commands::wallet::send::parse_tx_version)]
    tx_version: Option<TxVersion>,

    /// Minimum confirmations required for notes to be spendable,
    /// applied to trusted and untrusted notes alike. Defaults to the
    /// standard policy (3 trusted / 10 untrusted). Lowering this aids
    /// regtest automation on shallow chains but weakens transaction
    /// distinguishability protections; prefer the default on public
    /// networks.
    #[arg(long)]
    min_confirmations: Option<std::num::NonZeroU32>,

    #[command(flatten)]
    spend_policy: SpendPolicyArgs,
}

pub(crate) trait PaymentContext {
    fn spending_account(&self) -> Option<Uuid>;
    fn age_identities(&self) -> anyhow::Result<Vec<Box<dyn Identity + Send + Sync>>>;
    fn connection_args(&self) -> &ConnectionArgs;
    fn target_note_count(&self) -> usize;
    fn min_split_output_value(&self) -> u64;
    fn require_confirmation(&self) -> bool;
    fn tx_version(&self) -> Option<TxVersion>;
    fn confirmations_policy(&self) -> ConfirmationsPolicy {
        ConfirmationsPolicy::default()
    }
    /// The notes and coins that may fund the payment, and where its change goes. By default,
    /// every shielded pool, accumulating the oldest notes, with shielded change.
    fn funding_policy(&self) -> anyhow::Result<FundingPolicy> {
        Ok(FundingPolicy::default())
    }
}

impl PaymentContext for Command {
    fn spending_account(&self) -> Option<Uuid> {
        self.account_id
    }

    fn age_identities(&self) -> anyhow::Result<Vec<Box<dyn Identity + Send + Sync>>> {
        let identities = age::IdentityFile::from_file(self.identity.clone())?.into_identities()?;
        Ok(identities)
    }

    fn connection_args(&self) -> &ConnectionArgs {
        &self.connection
    }

    fn target_note_count(&self) -> usize {
        self.target_note_count
    }

    fn min_split_output_value(&self) -> u64 {
        self.min_split_output_value
    }

    fn require_confirmation(&self) -> bool {
        false
    }

    fn tx_version(&self) -> Option<TxVersion> {
        self.tx_version
    }

    fn confirmations_policy(&self) -> ConfirmationsPolicy {
        self.min_confirmations.map_or_else(
            ConfirmationsPolicy::default,
            // Allowing zero-conf shielding matches `ConfirmationsPolicy::MIN`.
            |n| ConfirmationsPolicy::new_symmetrical(n, true),
        )
    }

    fn funding_policy(&self) -> anyhow::Result<FundingPolicy> {
        self.spend_policy.funding_policy()
    }
}

pub(crate) fn parse_tx_version(s: &str) -> anyhow::Result<TxVersion> {
    let v: u32 = s
        .parse()
        .map_err(|_| anyhow!("`{s}` is not a valid Zcash transaction version"))?;
    match v {
        4 => Ok(TxVersion::V4),
        5 => Ok(TxVersion::V5),
        6 => Ok(TxVersion::V6),
        7 => Ok(TxVersion::V7),
        other => Err(anyhow!(
            "Unsupported transaction version {}; expected 4, 5, 6 or 7",
            other
        )),
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let payment = Payment::new(
            ZcashAddress::from_str(&self.address).map_err(|_| error::Error::InvalidRecipient)?,
            Some(Zatoshis::from_u64(self.value).map_err(|_| error::Error::InvalidAmount)?),
            self.memo
                .as_ref()
                .map(|m| Memo::from_str(m))
                .transpose()
                .map_err(|_| error::Error::InvalidMemo)?
                .map(MemoBytes::from),
            None,
            None,
            vec![],
        )
        .map_err(|e| e.with_index(0))?;
        let request = TransactionRequest::new(vec![payment]).map_err(error::Error::from)?;

        pay(wallet_dir, self, request).await
    }
}

pub(crate) async fn pay<C: PaymentContext>(
    wallet_dir: Option<String>,
    context: C,
    request: TransactionRequest,
) -> Result<(), anyhow::Error> {
    let config = WalletConfig::read(wallet_dir.as_ref())?;
    let params = config.network();

    let mut db_data = open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
    let account = select_account(&db_data, context.spending_account())?;
    let identities = context.age_identities()?;
    let authority =
        KeyStore::for_accounts(&config, &identities, [&account])?.authority(&params, &account)?;

    let mut client = context
        .connection_args()
        .connect(params, wallet_dir.as_ref())
        .await?;

    // Create the transaction.
    println!("Creating transaction...");
    let proposal = propose_payment(
        &mut db_data,
        account.id(),
        request,
        split_policy(
            context.target_note_count(),
            context.min_split_output_value(),
        )?,
        context.confirmations_policy(),
        &context.funding_policy()?,
        context.tx_version(),
    )?;

    print_proposal("Proposed transfer", &proposal, &params);
    let confirmed = !context.require_confirmation() || {
        print!("Continue? [y/n]: ");
        let stdin = std::io::stdin();
        let mut buffer = String::new();
        stdin.read_line(&mut buffer)?;
        buffer.trim() == "y"
    };

    if confirmed {
        let standalone = standalone_keys(&config, &identities, &proposal)?;
        let spending_keys = authority.into_spending_keys(&db_data, account.id(), standalone)?;
        send_proposal(&mut client, &mut db_data, &spending_keys, &proposal).await?;
    } else {
        println!("Proposal rejected, aborting.");
    }

    Ok(())
}

/// Creates the transactions of a proposal, and broadcasts them.
///
/// - Preconditions: `proposal` spends from the account whose keys are `spending_keys`.
/// - Inputs: `client` is a connection to a lightwalletd server. `db_data` is the wallet
///   database. `spending_keys` are the keys to sign with. `proposal` is the proposal to carry out.
/// - Outputs: `Ok(())` once the server has accepted every transaction. An error if the wallet
///   cannot create the transactions, or the error of [`send_transactions`].
/// - Side effects: stores the transactions in the wallet before the broadcast. Prints the txid
///   of each transaction that the server accepts.
pub(crate) async fn send_proposal(
    client: &mut CompactTxStreamerClient<Channel>,
    db_data: &mut WalletDb<rusqlite::Connection, Network, SystemClock, UnwrapErr<SysRng>>,
    spending_keys: &SpendingKeys,
    proposal: &Proposal<StandardFeeRule, ReceivedNoteId>,
) -> anyhow::Result<()> {
    let params = *db_data.params();
    let prover = LocalTxProver::bundled();
    let txids = create_proposed_transactions(
        db_data,
        &params,
        &SystemClock,
        &mut UnwrapErr(SysRng),
        &prover,
        &prover,
        spending_keys,
        OvkPolicy::Sender,
        proposal,
        // Use the builder-derived expiry (no override).
        None,
    )
    .map_err(error::Error::from)?;

    send_transactions(client, db_data, &txids).await
}

/// Broadcasts the transactions of a proposal, in the order in which the wallet created them.
///
/// - Inputs: `client` is a connection to a lightwalletd server. `wallet` holds the transactions.
///   `txids` lists the transactions, each after every transaction that it spends from.
/// - Outputs: `Ok(())` once the server has accepted every transaction. An error for the first
///   transaction that the wallet does not hold or that the server refuses; the transactions
///   after it are not sent.
/// - Side effects: prints the txid of each transaction that the server accepts.
pub(crate) async fn send_transactions<W>(
    client: &mut CompactTxStreamerClient<Channel>,
    wallet: &W,
    txids: &NonEmpty<TxId>,
) -> anyhow::Result<()>
where
    W: WalletRead,
    W::Error: std::error::Error + Send + Sync + 'static,
{
    println!("Sending {} transaction(s)...", txids.len());
    for txid in txids.iter() {
        let tx = wallet
            .get_transaction(*txid)?
            .ok_or(anyhow!("Transaction not found for id {txid}"))?;
        let mut raw_tx = service::RawTransaction::default();
        tx.write(&mut raw_tx.data)?;
        let response = client.send_transaction(raw_tx).await?.into_inner();
        if response.error_code != 0 {
            return Err(error::Error::SendFailed {
                code: response.error_code,
                reason: response.error_message,
            }
            .into());
        }
        println!("{}", tx.txid());
    }
    Ok(())
}

/// Adds to `keys` a post-quantum signer for every post-quantum key that the wallet records for
/// the account, so that a payment can spend the account's post-quantum coins.
///
/// - Preconditions: None.
/// - Inputs: `keys` are the spending keys of the account. `wallet` is the wallet database.
///   `account` is the account. `seed` is the wallet seed.
/// - Outputs: `keys` with a signer that holds the seed and has each key that
///   `WalletRead::get_pq_spending_key_origins` returns registered with its origin. An error if
///   `seed` is not a ZIP 32 seed, or if the wallet cannot return the origins.
/// - Side effects: None.
pub(crate) fn with_pq_signer<W: WalletRead>(
    keys: SpendingKeys,
    wallet: &W,
    account: W::AccountId,
    seed: &secrecy::SecretVec<u8>,
) -> anyhow::Result<SpendingKeys>
where
    W::Error: std::fmt::Debug,
{
    use secrecy::ExposeSecret as _;
    use zcash_keys::keys::zip273::SeedSigner;

    let mut signer = SeedSigner::new(secrecy::SecretVec::new(seed.expose_secret().clone()))
        .map_err(|e| anyhow!("Invalid seed for post-quantum keys: {e:?}"))?;
    for (public_key, origin) in wallet
        .get_pq_spending_key_origins(account)
        .map_err(|e| anyhow!("Cannot read the post-quantum key origins: {e:?}"))?
    {
        signer.register(origin, public_key);
    }
    Ok(keys.with_pq_signer(signer))
}
