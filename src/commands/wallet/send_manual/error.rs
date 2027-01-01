//! The errors of `wallet send-manual`.

use std::convert::Infallible;

use shardtree::error::ShardTreeError;
use uuid::Uuid;
use zcash_client_sqlite::{error::SqliteClientError, wallet::commitment_tree};
use zcash_keys::keys::DerivationError;
use zcash_primitives::transaction::{TxId, builder, fees::zip317};
use zcash_protocol::{ShieldedPool, consensus::BlockHeight};

use super::spelling::{InputRef, OutputPool, OutputSpec};
use crate::pq_keys::PqSignerError;

/// A reason why `wallet send-manual` refuses or fails to build, sign, send or record a
/// transaction.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SendManualError {
    #[error("the wallet has no record of receiving input {0}")]
    UnknownInput(InputRef),
    #[error(
        "the wallet records input {0} but cannot spend it at the target height. Possible causes: \
         the output is spent, the note is unmined, the transaction that created the output has \
         expired, the coin is an immature coinbase output or a PQ coin before NU8, or no wallet \
         account owns the output"
    )]
    InputNotSpendable(InputRef),
    #[error("input {0} appears more than once in the --input list")]
    DuplicateInput(InputRef),
    #[error(
        "input {input} belongs to account {account}, for which the wallet holds no spending key \
         that can spend the input"
    )]
    AccountWithoutKey { input: InputRef, account: Uuid },
    #[error("input {input} belongs to account {account}, whose seed this wallet does not hold")]
    SeedNotHeld { input: InputRef, account: Uuid },
    #[error("cannot derive the {pool} key of account {account}")]
    KeyDerivation { account: Uuid, pool: OutputPool },
    #[error("cannot derive the unified spending key of account {account}")]
    SpendingKeyDerivation {
        account: Uuid,
        #[source]
        cause: DerivationError,
    },
    #[error(
        "the seed and the account index that the wallet records for account {account} do not \
         derive the viewing key of the account"
    )]
    ViewingKeyMismatch { account: Uuid },
    #[error("the seed of account {account} cannot derive post-quantum keys")]
    InvalidSeed { account: Uuid },
    #[error(
        "after NU6.3, Orchard change needs a spend signed with the key of change account \
         {account}, but the wallet holds no Orchard spending key for that account; pass \
         --change-pool or --change-address to pay the change elsewhere"
    )]
    ChangeAccountWithoutKey { account: Uuid },
    #[error(
        "after NU6.3, Orchard change needs a spend signed with the key of change account \
         {account}, but this wallet does not hold the seed of the account; pass --change-pool or \
         --change-address to pay the change elsewhere"
    )]
    ChangeAccountSeedNotHeld { account: Uuid },
    #[error(
        "input {0} is a coin at an address that send-manual cannot sign for. send-manual \
         spends only P2PKH coins at addresses whose public keys the wallet has, and PQ coins at \
         PQ receivers"
    )]
    UnsupportedTransparentInput(InputRef),
    #[error(
        "input {0} is a coin at a standalone transparent address, whose spending key this wallet \
         does not hold"
    )]
    TransparentKeyNotHeld(InputRef),
    #[error("input {0} is a coin at a PQ receiver whose public key the wallet has not registered")]
    PqKeyNotRegistered(InputRef),
    #[error(
        "the inputs belong to more than one account; pass --change-account or --change-address"
    )]
    AmbiguousChangeAccount,
    #[error(
        "the inputs include notes of more than one shielded pool, or no note; pass --change-pool \
         or --change-address"
    )]
    AmbiguousChangePool,
    #[error("account {account} has no {pool} receiver for change")]
    NoChangeReceiver { account: Uuid, pool: OutputPool },
    #[error(
        "the inputs total {inputs} zatoshis, less than the sum of the outputs ({outputs}), \
         the fee ({fee}) and the ZIP 233 amount ({zip233})"
    )]
    Shortfall {
        inputs: u64,
        outputs: u64,
        fee: u64,
        zip233: u64,
    },
    #[error(
        "{remainder} zatoshis remain after the outputs and the ZIP 233 amount. The ZIP 317 fee \
         is {fee_without_change} zatoshis without a change output and {fee_with_change} \
         zatoshis with one, so a change output would have no value. Pass --fee {remainder} to \
         pay the whole remainder as fee, or change the outputs"
    )]
    ChangeTooSmall {
        remainder: u64,
        fee_with_change: u64,
        fee_without_change: u64,
    },
    #[error("a note value, or a sum of input or output values, exceeds the maximum supply")]
    ValueOverflow,
    #[error(
        "the wallet cannot compute a {pool:?} anchor and the witnesses of the {pool:?} inputs at \
         any height that the command tried; the lowest height tried is {height}"
    )]
    AnchorNotComputable {
        pool: ShieldedPool,
        height: BlockHeight,
    },
    #[error("anchor height {anchor} is below the mined height of input {input}")]
    AnchorBelowInput {
        input: InputRef,
        anchor: BlockHeight,
    },
    #[error("cannot decode address {0}")]
    InvalidAddress(String),
    #[error("address {0} is for another network")]
    WrongNetwork(String),
    #[error("address {address} has no {pool} receiver")]
    NoReceiverInPool { address: String, pool: OutputPool },
    #[error("address {0} has no receiver that send-manual can pay")]
    NoUsableReceiver(String),
    #[error("output {0} has a memo, but a transparent or PQ output has no memo field")]
    MemoToTransparent(OutputSpec),
    #[error("output {0} has a memo longer than 512 bytes")]
    InvalidMemo(OutputSpec),
    #[error("this is a Mainnet wallet; pass --mainnet to proceed")]
    MainnetRefused,
    #[error("the wallet has no chain tip; run `wallet sync` first")]
    ScanRequired,
    #[error("--identity is required to sign the transaction")]
    IdentityRequired,
    #[error("wallet database error")]
    Wallet(#[source] Box<SqliteClientError>),
    #[error("note commitment tree error")]
    Tree(#[source] Box<ShardTreeError<commitment_tree::Error>>),
    #[error("the transaction builder refused an input or output: {0:?}")]
    Populate(builder::Error<Infallible>),
    #[error("the transaction builder refused a transparent input or output: {0:?}")]
    TransparentInput(transparent::builder::Error),
    #[error("the transaction builder could not compute the fee: {0:?}")]
    Fee(builder::FeeError<zip317::FeeError>),
    #[error("the transaction builder could not build or sign: {0:?}")]
    Sign(builder::Error<Infallible, PqSignerError>),
    #[error("cannot send the transaction to the light wallet server")]
    BroadcastFailed(#[source] Box<tonic::Status>),
    #[error("the light wallet server refused the transaction ({code}): {message}")]
    BroadcastRejected { code: i32, message: String },
    #[error(
        "the server accepted transaction {txid}, but the wallet did not record it. The next \
         `wallet sync` records the transaction once it is mined. Until then, the wallet may \
         still select the transaction's inputs"
    )]
    StoreAfterBroadcast {
        txid: TxId,
        #[source]
        cause: Box<SqliteClientError>,
    },
    #[error("cannot write the transaction")]
    Io(#[from] std::io::Error),
}

// The wallet errors are boxed so that `SendManualError` stays small.
impl From<SqliteClientError> for SendManualError {
    fn from(e: SqliteClientError) -> Self {
        Self::Wallet(Box::new(e))
    }
}

impl From<ShardTreeError<commitment_tree::Error>> for SendManualError {
    fn from(e: ShardTreeError<commitment_tree::Error>) -> Self {
        Self::Tree(Box::new(e))
    }
}
