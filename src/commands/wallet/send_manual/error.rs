//! The errors of `wallet send-manual`.

use std::convert::Infallible;

use shardtree::error::ShardTreeError;
use uuid::Uuid;
use zcash_client_sqlite::{error::SqliteClientError, wallet::commitment_tree};
use zcash_keys::keys::{DerivationError, transparent::pq::SeedPqSigner};
use zcash_primitives::transaction::{TxId, builder, fees::zip317};
use zcash_protocol::{ShieldedPool, consensus::BlockHeight};

use super::spelling::{InputRef, OutputPool, OutputSpec};

/// The error of the post-quantum signer that `wallet send-manual` uses.
pub(crate) type PqSignerError = <SeedPqSigner as transparent::builder::PqSigner>::Error;

/// A reason why `wallet send-manual` refuses or fails to build, sign, send or record a
/// transaction.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SendManualError {
    #[error("the wallet has no record of receiving input {0}")]
    UnknownInput(InputRef),
    #[error(
        "the wallet records input {0} but cannot spend it: the output is spent, is unmined, is an \
         immature coinbase output, belongs to no wallet account, or its transaction has expired"
    )]
    InputNotSpendable(InputRef),
    #[error("input {0} appears more than once")]
    DuplicateInput(InputRef),
    #[error(
        "input {input} belongs to account {account}, which has no full viewing key or key derivation"
    )]
    AccountWithoutSeed { input: InputRef, account: Uuid },
    #[error("input {input} belongs to account {account}, whose seed is not the wallet's mnemonic")]
    SeedMismatch { input: InputRef, account: Uuid },
    #[error("cannot derive the {pool} key of account {account}")]
    KeyDerivation { account: Uuid, pool: OutputPool },
    #[error("cannot derive the unified spending key of account {account}")]
    SpendingKeyDerivation {
        account: Uuid,
        #[source]
        cause: DerivationError,
    },
    #[error("the wallet's seed is not a ZIP 32 seed of 32 to 252 bytes")]
    InvalidSeed,
    #[error(
        "the Orchard change pairs with a spend that change account {account} must sign, but the \
         account has no key derivation"
    )]
    ChangeAccountWithoutSeed { account: Uuid },
    #[error(
        "the Orchard change pairs with a spend that change account {account} must sign, but the \
         account's seed is not the wallet's mnemonic"
    )]
    ChangeAccountSeedMismatch { account: Uuid },
    #[error(
        "input {0} pays an address that send-manual cannot sign for; only P2PKH and PQ coins are supported"
    )]
    UnsupportedTransparentInput(InputRef),
    #[error("input {0} pays a PQ receiver without a registered public key")]
    PqKeyNotRegistered(InputRef),
    #[error(
        "the inputs belong to more than one account; pass --change-account or --change-address"
    )]
    AmbiguousChangeAccount,
    #[error(
        "the inputs do not come from exactly one shielded pool; pass --change-pool or --change-address"
    )]
    AmbiguousChangePool,
    #[error("account {account} has no {pool} receiver for change")]
    NoChangeReceiver { account: Uuid, pool: OutputPool },
    #[error(
        "the inputs total {inputs} zatoshis, which is less than the outputs ({outputs}), \
         the fee ({fee}) and the ZIP 233 amount ({zip233})"
    )]
    Shortfall {
        inputs: u64,
        outputs: u64,
        fee: u64,
        zip233: u64,
    },
    #[error(
        "{remainder} zatoshis remain after the outputs and the ZIP 233 amount: enough for the \
         ZIP 317 fee without a change output ({fee_without_change}), but no change remains \
         after the fee with one ({fee_with_change}); pass --fee {remainder} to pay the whole \
         remainder as fee, or change the outputs"
    )]
    ChangeTooSmall {
        remainder: u64,
        fee_with_change: u64,
        fee_without_change: u64,
    },
    #[error("value overflow while adding up inputs or outputs")]
    ValueOverflow,
    #[error("the wallet cannot compute a {pool:?} anchor at or above height {height}")]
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
    #[error("output {0} has a memo but pays a transparent or PQ receiver")]
    MemoToTransparent(OutputSpec),
    #[error("output {0} has a memo longer than 512 bytes")]
    InvalidMemo(OutputSpec),
    #[error("this is a Mainnet wallet; pass --mainnet to proceed")]
    MainnetRefused,
    #[error("the wallet has no chain tip; run `wallet sync` first")]
    ScanRequired,
    #[error("--identity is required to sign the transaction")]
    IdentityRequired,
    #[error("the wallet has no mnemonic to sign with")]
    WalletWithoutSeed,
    #[error("wallet database error")]
    Wallet(#[source] Box<SqliteClientError>),
    #[error("note commitment tree error")]
    Tree(#[source] Box<ShardTreeError<commitment_tree::Error>>),
    #[error("the transaction builder refused an input or output: {0:?}")]
    Populate(builder::Error<Infallible>),
    #[error("the transaction builder could not add a transparent input: {0:?}")]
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
