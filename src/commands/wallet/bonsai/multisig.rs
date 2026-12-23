//! Post-quantum threshold wallets, as the draft Revision 1 of ZIP 48 specifies them: set up
//! a k-of-n wallet of Bonsai keys and give out its addresses.
//!
//! This module sets up the wallet and shows its addresses. The [`spend`] module pays to
//! the wallet and spends from it. The [`account`] module gives each accepted policy an
//! account in the wallet database, so that `wallet sync` and `wallet balance` show the
//! coins of the threshold wallet.
//!
//! Terms:
//! - A *threshold wallet* is the k-of-n wallet that the cosigners share. The commands and
//!   the database tables call it "multisig".
//! - A *cosigner* is one of the n parties. The *coordinator* is the cosigner who collects
//!   the key batches and makes the policy.
//! - A *multisig account* is the account number in the key path below. It is not the
//!   account of the devtool wallet that `--account` selects.
//! - A *hardware signer* is a separate device that holds the seed of a cosigner, for
//!   example a Keystone. The wallet of that cosigner holds no seed. See [`hardware`].
//!
//! Each cosigner uses a separate multisig account for each threshold wallet that it joins.
//! Its key at key index `i` of that account is at `m_pq / 48' / coin_type' / account' /
//! 133273' / 0' / (i', [01, 00])`, where 01 is the Bonsai scheme and 00 is the regular key
//! mode. The address at index `i` of the threshold wallet requires k signatures from the
//! cosigners' keys at `i`.
//!
//! The wallet database records each multisig account, so no multisig account serves two
//! threshold wallets. This holds only while the wallet database is kept: a wallet that is
//! restored from the seed alone loses the record. `wallet reset` refuses to delete the
//! database while it holds such a record, unless the user confirms the loss. The cosigners
//! exchange the messages of [`messages`] as files or as text.
//!
//! The coordinator makes the policy, so it could replace keys or change the threshold.
//! These checks protect a cosigner:
//! - `check` derives this wallet's keys from its seed and compares them with the policy,
//!   as ZIP 48 requires. A replaced own key is refused. `check` records nothing. With
//!   `--hardware`, the wallet holds no seed: `check` compares the policy with the keys
//!   that the hardware signer derived and that `hardware-key-batch` recorded.
//! - `key-batch` prints the digest of the batch ([`messages::BatchDigest`]), and `check`
//!   prints the digest of each cosigner's batch as the policy holds it. Each cosigner
//!   reads its digest out to the others over a channel that authenticates it. `accept`
//!   refuses a policy unless the user confirms the digest of every other cosigner by
//!   name. ZIP 48 requires a wallet to establish the authenticity of each other
//!   cosigner's batch, and lets it do so with its user's confirmation.
//! - `check` prints the threshold, the cosigners and the policy ID. `accept` requires the
//!   threshold that the cosigners agreed on (`--threshold K-of-N`) and refuses a policy
//!   with another threshold or another number of cosigners, as ZIP 48 requires before any
//!   address is shown.
//! - `accept` records a policy only with the policy ID that the cosigners compared over a
//!   second channel. A policy that differs between two cosigners has two IDs. `accept`
//!   makes the key check of `check` again before it records the policy.
//!
//! No cosigner sends a signed confirmation to the others: ZIP 48 has no such message, and
//! a confirmation that is signed by a key of the policy proves nothing against the party
//! that made the policy.

mod account;
mod hardware;
mod keys;
mod messages;
mod spend;
mod store;

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::Context;
use clap::{Args, Subcommand, ValueEnum};
use secrecy::ExposeSecret;
use time::OffsetDateTime;
use transparent::bundle::pq::bonsai::PublicKey;
use uuid::Uuid;
use zcash_keys::keys::transparent::pq::PqKeyIndex;
use zcash_protocol::consensus::{NetworkConstants, NetworkType, Parameters};
use zip32::fingerprint::SeedFingerprint;

use self::keys::{CosignerKeys, KeyError, address, address_commitment};
use self::messages::{
    Cosigner, CosignerId, KeyBatch, MAX_BATCH_KEYS, MessageError, MessageType, Name,
    PQ_SCRIPT_TYPE, Policy, armor,
};
use self::store::{Recorded, SqliteThresholdStore, StoreError, ThresholdStore};
use super::{SeedAccount, WalletSeed, load_seed_account, load_wallet_seed};
use crate::data::get_db_paths;

pub(crate) use self::account::ensure_policy_accounts;

/// Fixtures of this module for the tests of other commands.
#[cfg(test)]
pub(crate) mod testing {
    pub(crate) use super::account::{
        Registration, register,
        tests::{birthday_height, wallet_with_one_account},
    };
    pub(crate) use super::messages::tests::vector_policy;
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Issue a new multisig account for a threshold wallet, and write its key batch for
    /// the coordinator (the cosigner who collects the key batches).
    KeyBatch(KeyBatchCommand),
    /// Issue a new multisig account for a threshold wallet, and write the PCZT that asks
    /// a hardware signer for the keys of the account. Use this command in place of
    /// `key-batch` when the seed is in a hardware signer.
    HardwareKeyRequest(HardwareKeyRequest),
    /// Read the keys that the hardware signer returned for `hardware-key-request`, record
    /// them, and write the key batch for the coordinator.
    HardwareKeyBatch(HardwareKeyBatch),
    /// Make the policy of a threshold wallet from the key batches of its cosigners
    /// (coordinator).
    Create(Create),
    /// Check this wallet's keys in a policy, and print the policy, the batch digest of each
    /// cosigner and the policy ID. This records nothing. Confirm the digest of every other
    /// cosigner and compare the ID with them, then run `accept`.
    Check(Check),
    /// Record a policy in this wallet, after you confirmed the batch digest of every other
    /// cosigner and the cosigners compared the policy ID. Run `check` first to get them.
    /// The command contacts no server. The next `wallet sync` makes the wallet account of
    /// the threshold wallet and finds its coins, and `wallet balance` then shows them.
    Accept(Accept),
    /// Record the address index and print the address of an accepted policy. Run `accept`
    /// first.
    Address(AddressCommand),
    /// List the policies that this wallet accepted.
    List,
    /// Make a PCZT that spends the coins of one address of a threshold wallet and pays to a
    /// legacy transparent address or a Unified Address. A payment to the Orchard receiver of
    /// a Unified Address enters the Ironwood pool. With `--value`, the PCZT pays that value
    /// and returns the change to the same address of the threshold wallet. Without it, the
    /// PCZT pays all coins minus the fee. The cosigners then sign it. To pay to a threshold
    /// wallet, use `wallet send` with its address.
    Propose(spend::Propose),
    /// Add this cosigner's signature to a PCZT that spends coins of a threshold wallet.
    /// This wallet signs only coins of the given policy. The command shows the payments
    /// and the fee, and asks before it signs; `--yes` skips the question.
    Sign(spend::Sign),
    /// Make the transaction from the signed copies of a PCZT, when enough cosigners
    /// signed. With `--broadcast`, also submit it.
    Finalize(spend::Finalize),
}

/// The form of a message written to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    /// Base64 between BEGIN and END lines, for a text message. Send a key batch only over
    /// a channel that authenticates the sender.
    Text,
    /// The bytes of the message.
    Binary,
}

/// Where a command writes a message.
#[derive(Debug, Args)]
struct Output {
    /// The new file to write. The command fails if the file exists. Without this option,
    /// the message is printed as text.
    #[arg(long)]
    out: Option<PathBuf>,
    /// The form of the message in the file. Ignored without `--out`.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// The wallet account whose seed derives the cosigner keys, and the age identity that
/// decrypts the seed.
#[derive(Debug, Args)]
struct SeedArgs {
    /// The UUID of the wallet account, required if the wallet has more than one account.
    #[arg(long)]
    account: Option<Uuid>,
    /// The age identity file used with this wallet.
    #[arg(short, long)]
    identity: String,
}

#[derive(Debug, Args)]
pub(crate) struct KeyBatchCommand {
    #[command(flatten)]
    seed: SeedArgs,
    /// The name of this cosigner, as the other cosigners will see it (at most 32 bytes).
    #[arg(long)]
    name: String,
    /// The number of keys (at most 100). The threshold wallet can give out as many
    /// addresses as the cosigner with the fewest keys has keys. This version cannot add
    /// keys later.
    #[arg(long, default_value_t = 1)]
    count: usize,
    #[command(flatten)]
    output: Output,
}

#[derive(Debug, Args)]
pub(crate) struct HardwareKeyRequest {
    /// The UUID of the wallet account, required if the wallet has more than one account.
    /// The account records the seed fingerprint of the hardware signer.
    #[arg(long)]
    account: Option<Uuid>,
    /// The name of this cosigner, as the other cosigners will see it (at most 32 bytes).
    /// Required without `--policy`.
    #[arg(long, required_unless_present = "policy")]
    name: Option<String>,
    /// The number of keys (at most 100). The threshold wallet can give out as many
    /// addresses as the cosigner with the fewest keys has keys. This version cannot add
    /// keys later.
    #[arg(long, default_value_t = 1)]
    count: usize,
    /// The policy file of a threshold wallet that this cosigner is part of. Use this
    /// option when the wallet does not hold the keys of the hardware signer any more, for
    /// example after the wallet database was lost. The command then issues no new multisig
    /// account: it asks the hardware signer for the keys of the multisig account that the
    /// policy holds for this cosigner. `check --hardware` and `accept --hardware` then
    /// compare the keys that the hardware signer returns with the policy.
    #[arg(long, conflicts_with_all = ["name", "count"])]
    policy: Option<PathBuf>,
    /// The new file to write: the PCZT that asks the hardware signer for its keys. Show
    /// it to the hardware signer with `pczt to-qr`.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct HardwareKeyBatch {
    /// The UUID of the wallet account, required if the wallet has more than one account.
    #[arg(long)]
    account: Option<Uuid>,
    /// The PCZT file that the hardware signer returned for `hardware-key-request`. Bring
    /// it straight from the hardware signer to this wallet, for example with
    /// `pczt from-qr`: nothing in the file proves which party wrote the keys.
    answer: PathBuf,
    #[command(flatten)]
    output: Output,
}

/// The wallet account of a cosigner, and the source of the keys of the cosigner.
#[derive(Debug, Args)]
struct OwnKeyArgs {
    /// The UUID of the wallet account, required if the wallet has more than one account.
    #[arg(long)]
    account: Option<Uuid>,
    /// The age identity file used with this wallet. The wallet derives the keys of the
    /// cosigner from its seed.
    #[arg(short, long, required_unless_present = "hardware")]
    identity: Option<String>,
    /// The seed is in a hardware signer. The wallet uses the keys that the hardware
    /// signer derived and that `hardware-key-batch` recorded.
    #[arg(long, conflicts_with = "identity")]
    hardware: bool,
}

/// The wallet of a cosigner, with the source of the keys of the cosigner.
enum OwnWallet {
    /// The wallet holds the seed, and derives the keys.
    Seed(WalletSeed),
    /// A hardware signer holds the seed. The wallet recorded the keys that it returned.
    Hardware(SeedAccount),
}

impl OwnWallet {
    fn network(&self) -> NetworkType {
        match self {
            Self::Seed(wallet) => wallet.network.network_type(),
            Self::Hardware(account) => account.network.network_type(),
        }
    }

    fn fingerprint(&self) -> &SeedFingerprint {
        match self {
            Self::Seed(wallet) => &wallet.fingerprint,
            Self::Hardware(account) => &account.fingerprint,
        }
    }
}

impl OwnKeyArgs {
    fn load(&self, wallet_dir: Option<&String>) -> anyhow::Result<OwnWallet> {
        Ok(match &self.identity {
            Some(identity) => {
                OwnWallet::Seed(load_wallet_seed(self.account, identity, wallet_dir, false)?)
            }
            // clap requires `--hardware` when `--identity` is absent.
            None => OwnWallet::Hardware(load_seed_account(self.account, wallet_dir, false)?),
        })
    }
}

#[derive(Debug, Args)]
pub(crate) struct Create {
    /// The name of the threshold wallet (at most 32 bytes).
    #[arg(long)]
    name: String,
    /// The number of signatures that a payment from the wallet needs.
    #[arg(long)]
    required: u8,
    /// The key batch files of all cosigners, the coordinator's own batch included. The
    /// order of the files sets the order of the cosigners. It changes the policy ID, not
    /// the addresses.
    #[arg(required = true, num_args = 2..)]
    batches: Vec<PathBuf>,
    #[command(flatten)]
    output: Output,
}

#[derive(Debug, Args)]
pub(crate) struct Check {
    #[command(flatten)]
    keys: OwnKeyArgs,
    /// The policy file from the coordinator.
    policy: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct Accept {
    #[command(flatten)]
    keys: OwnKeyArgs,
    /// The policy file from the coordinator.
    policy: PathBuf,
    /// The policy ID that `check` printed, after you compared it with every other
    /// cosigner over a second channel.
    #[arg(long)]
    policy_id: String,
    /// The threshold that the cosigners agreed on: K signatures of N cosigners, for
    /// example `2-of-3`. `accept` refuses a policy with another threshold or another
    /// number of cosigners. ZIP 48 requires this check before any address is shown.
    #[arg(long, value_name = "K-of-N")]
    threshold: Threshold,
    /// The name of another cosigner whose batch digest you confirmed. Give this option
    /// once for each other cosigner of the policy. Confirm a cosigner only after that
    /// cosigner read out the digest that its `key-batch` printed, over a channel that
    /// authenticates that cosigner (for example in person, or on a call where you know the
    /// voice), and you found it equal to the digest that `check` printed for that
    /// cosigner. ZIP 48 requires this check of each other cosigner's key batch.
    #[arg(long = "confirmed", value_name = "NAME")]
    confirmed: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct AddressCommand {
    /// The policy file of the threshold wallet.
    policy: PathBuf,
    /// The index of the address.
    #[arg(long, default_value_t = 0)]
    index: u32,
    /// Confirm that you stored a backup copy of the policy file. The seed alone cannot
    /// recover an address. ZIP 48 forbids showing an address before this confirmation.
    #[arg(long)]
    policy_backed_up: bool,
}

/// A threshold as the cosigners agree on it: `required` signatures of `cosigners`
/// cosigners. Its text form is `K-of-N`, for example `2-of-3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Threshold {
    required: usize,
    cosigners: usize,
}

impl Threshold {
    /// The threshold of `policy`.
    fn of(policy: &Policy) -> Self {
        Self {
            required: usize::from(policy.required()),
            cosigners: policy.cosigners().len(),
        }
    }
}

impl fmt::Display for Threshold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-of-{}", self.required, self.cosigners)
    }
}

/// A threshold that is not written as `K-of-N` with two decimal numbers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a threshold is written K-of-N, for example 2-of-3")]
pub(crate) struct ThresholdSyntaxError;

impl FromStr for Threshold {
    type Err = ThresholdSyntaxError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let number = |digits: &str| {
            // `usize::from_str` also takes a leading `+`.
            digits
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| digits.parse().ok())
                .flatten()
                .ok_or(ThresholdSyntaxError)
        };
        let (required, cosigners) = text.split_once("-of-").ok_or(ThresholdSyntaxError)?;
        Ok(Self {
            required: number(required)?,
            cosigners: number(cosigners)?,
        })
    }
}

/// A failure of a multisig command.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum MultisigError {
    /// The command needs a Testnet or regtest wallet.
    #[error(
        "post-quantum multisig needs a Testnet or regtest wallet while ZIP 48 Revision 1 is provisional"
    )]
    MainnetWallet,
    /// The message is for another network than the wallet.
    #[error("the message is for another network than the wallet")]
    WalletNetworkMismatch,
    /// The policy has no cosigner with the wallet's seed.
    #[error("the policy has no cosigner with this wallet's seed")]
    NotACosigner,
    /// The policy has more than one cosigner with the wallet's seed.
    #[error(
        "the policy has {0} cosigners with this wallet's seed, but a seed can be only one cosigner of a policy; ask the coordinator for a new policy"
    )]
    SeveralOwnCosigners(usize),
    /// The seed does not give the key that the policy holds for the wallet at this index.
    #[error(
        "the policy holds another key than this seed's key at index {0}; do not accept this policy, and ask the coordinator to make it again from your key batch"
    )]
    KeyMismatch(u32),
    /// The policy holds more own keys than the wallet issued for the account.
    #[error("the policy holds {in_policy} keys of this account, but the wallet issued {issued}")]
    MoreKeysThanIssued { issued: u32, in_policy: usize },
    /// `hardware-key-request` got neither the name of a new cosigner nor a policy.
    #[error("give --name for a new multisig account, or --policy for the account of a policy")]
    NoCosignerName,
    /// The wallet recorded no key of a hardware signer for the multisig account.
    #[error(
        "this wallet recorded no key of a hardware signer for multisig account {0}; run `hardware-key-request --policy <POLICY>` to ask the hardware signer for the keys of this account, then `hardware-key-batch`, or give --identity if this wallet holds the seed"
    )]
    NoHardwareKeys(u32),
    /// The given policy ID is not 64 hexadecimal characters.
    #[error("--policy-id must be 64 hexadecimal characters")]
    MalformedPolicyId,
    /// The given policy ID is not the ID of the policy file.
    #[error(
        "--policy-id is not the ID of this policy file; do not accept it, and ask the coordinator which policy is correct"
    )]
    PolicyIdMismatch,
    /// The policy has another threshold or another number of cosigners than the
    /// cosigners agreed on.
    #[error(
        "the threshold of the policy is {policy}, but the cosigners agreed on {agreed}; do not accept it, and tell the other cosigners"
    )]
    ThresholdMismatch {
        /// The threshold that `--threshold` gives.
        agreed: Threshold,
        /// The threshold of the policy.
        policy: Threshold,
    },
    /// A `--confirmed` name is the name of no cosigner of the policy.
    #[error("no cosigner of this policy has the name {0} that --confirmed gives")]
    UnknownCosigner(String),
    /// A `--confirmed` name is the name of this wallet's own cosigner, whose keys `accept`
    /// checks by derivation.
    #[error(
        "{0}, given with --confirmed, is the name of this wallet's own cosigner; give only the names of the other cosigners"
    )]
    OwnCosignerConfirmed(String),
    /// The user did not confirm the batch digest of these other cosigners.
    #[error(
        "the batch digest of {} is not confirmed; hear each of them read out its digest over a channel that authenticates them, compare it with the digest that `check` printed, then give --confirmed for each",
        .0.join(", ")
    )]
    UnconfirmedCosigners(Vec<String>),
    /// This wallet has not accepted the policy.
    #[error(
        "this wallet has not accepted the policy; run `check`, compare the policy ID with the other cosigners, then run `accept`"
    )]
    NotAccepted,
    /// The policy defines no address at this index.
    #[error("the policy defines no address at index {0}; use a lower index")]
    NoAddressAtIndex(u32),
    /// The user has not confirmed a backup of the policy.
    #[error(
        "store a backup copy of the policy file, then run the command again with --policy-backed-up"
    )]
    BackupNotConfirmed,
    /// The seed cannot give a cosigner key.
    #[error(transparent)]
    Key(#[from] KeyError),
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        match self {
            Self::KeyBatch(command) => command.run(wallet_dir.as_ref()),
            Self::HardwareKeyRequest(command) => command.run(wallet_dir.as_ref()),
            Self::HardwareKeyBatch(command) => command.run(wallet_dir.as_ref()),
            Self::Create(command) => command.run(),
            Self::Check(command) => command.run(wallet_dir.as_ref()),
            Self::Accept(command) => command.run(wallet_dir.as_ref()),
            Self::Address(command) => command.run(wallet_dir.as_ref()),
            Self::List => list(wallet_dir.as_ref()),
            Self::Propose(command) => command.run(wallet_dir.as_ref()).await,
            Self::Sign(command) => command.run(wallet_dir.as_ref()),
            Self::Finalize(command) => command.run(wallet_dir.as_ref()).await,
        }
    }
}

impl SeedArgs {
    fn load(&self, wallet_dir: Option<&String>) -> anyhow::Result<WalletSeed> {
        load_wallet_seed(self.account, &self.identity, wallet_dir, false)
    }
}

fn test_network(network: NetworkType) -> Result<NetworkType, MultisigError> {
    match network {
        NetworkType::Main => Err(MultisigError::MainnetWallet),
        other => Ok(other),
    }
}

/// Returns the number of multisig accounts that the wallet database of `wallet_dir`
/// records. `wallet reset` deletes that database, so it reads this number first.
pub(crate) fn recorded_account_count(wallet_dir: Option<&String>) -> anyhow::Result<u64> {
    let (_, path) = get_db_paths(wallet_dir);
    let connection = rusqlite::Connection::open(path)?;
    Ok(store::recorded_account_count(&connection)?)
}

/// Runs `body` on the store of the wallet, inside one database transaction.
fn with_store<T>(
    wallet_dir: Option<&String>,
    body: impl FnOnce(&SqliteThresholdStore<'_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let (_, path) = get_db_paths(wallet_dir);
    let mut connection = rusqlite::Connection::open(path)?;
    let transaction = connection.transaction()?;
    let value = {
        let store = SqliteThresholdStore::open(&transaction)?;
        body(&store)?
    };
    transaction.commit()?;
    Ok(value)
}

fn read_message(path: &Path, message_type: MessageType) -> anyhow::Result<Vec<u8>> {
    let contents = fs::read(path).with_context(|| format!("Reading {}", path.display()))?;
    armor::read(message_type, &contents).with_context(|| format!("Reading {}", path.display()))
}

fn write_message(output: &Output, message_type: MessageType, bytes: &[u8]) -> anyhow::Result<()> {
    let text = armor::encode(message_type, bytes);
    match &output.out {
        None => print!("{text}"),
        Some(path) => {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .with_context(|| format!("Creating {}", path.display()))?;
            match output.format {
                Format::Text => file.write_all(text.as_bytes())?,
                Format::Binary => file.write_all(bytes)?,
            }
            file.sync_all()?;
            eprintln!("Wrote {}", path.display());
        }
    }
    Ok(())
}

fn path_of(network: NetworkType, cosigner: &CosignerId) -> String {
    format!(
        "m_pq/48'/{}'/{}'/{PQ_SCRIPT_TYPE}'/0'/(index', [01,00])",
        network.coin_type(),
        u32::from(cosigner.account()),
    )
}

/// Prints the policy, without any address: an address is shown only by `address`. Each
/// cosigner is printed with the digest of its key batch.
fn print_policy(policy: &Policy) {
    println!("Threshold wallet: {}", policy.name());
    println!(
        "Signatures required: {} of {}",
        policy.required(),
        policy.cosigners().len()
    );
    for cosigner in policy.cosigners() {
        println!(
            "  - {} (seed {}…, account {}, {} keys), batch digest {}",
            cosigner.name(),
            hex::encode(&cosigner.id().seed_fingerprint().to_bytes()[..4]),
            u32::from(cosigner.id().account()),
            cosigner.keys().len(),
            policy.batch_digest(cosigner),
        );
    }
    println!(
        "Addresses defined: indices 0 to {}",
        policy.address_count().saturating_sub(1)
    );
    println!("Policy ID: {}", policy.id());
}

impl KeyBatchCommand {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = self.seed.load(wallet_dir)?;
        let name = Name::new(self.name)?;
        if !(1..=MAX_BATCH_KEYS).contains(&self.count) {
            return Err(
                MessageError::BatchSize(u64::try_from(self.count).unwrap_or(u64::MAX)).into(),
            );
        }
        let now = OffsetDateTime::now_utc();
        let batch = with_store(wallet_dir, |store| {
            let account = store.next_account(&wallet.fingerprint)?;
            let cosigner = CosignerId::new(wallet.fingerprint, account);
            let mut keys = Vec::with_capacity(self.count);
            for index in 0..self.count {
                // `count` is at most `MAX_BATCH_KEYS`, so every index is a valid key index.
                let index = u32::try_from(index)
                    .ok()
                    .and_then(PqKeyIndex::from_u32)
                    .ok_or(MessageError::IndexOutOfRange)?;
                keys.push(
                    CosignerKeys::new(
                        wallet.seed.expose_secret(),
                        wallet.network.network_type(),
                        account,
                    )
                    .and_then(|cosigner| cosigner.public_key(index))
                    .map_err(MultisigError::from)?,
                );
            }
            let batch = KeyBatch::new(
                wallet.network.network_type(),
                name.clone(),
                cosigner,
                PqKeyIndex::ZERO,
                keys,
            )?;
            // The count fits: it is at most `MAX_BATCH_KEYS`.
            let count = u32::try_from(self.count).map_err(|_| MessageError::BatchSize(0))?;
            store.record_account(&cosigner, &name, count, now)?;
            Ok(batch)
        })?;
        eprintln!(
            "Issued multisig account {} with {} keys at {}.",
            u32::from(batch.cosigner().account()),
            batch.keys().len(),
            path_of(wallet.network.network_type(), batch.cosigner()),
        );
        write_message(&self.output, MessageType::KeyBatch, &batch.encode())?;
        eprintln!("Batch digest: {}", batch.digest());
        eprintln!(
            "Send the key batch to the coordinator over a channel that authenticates you. Read this digest out to each other cosigner over such a channel, so that each of them can confirm your batch in `accept`."
        );
        Ok(())
    }
}

/// Issues a new multisig account of the seed `fingerprint`, for a cosigner with a
/// hardware signer.
///
/// - Inputs: `name` is the name of the cosigner. `count` is the number of keys.
/// - Outputs: the cosigner of the new multisig account, and `count` as the store keeps
///   it. [`MessageError::BatchSize`] if `count` is not between 1 and
///   [`MAX_BATCH_KEYS`].
/// - Side effects: records the multisig account in `store`.
fn issue_hardware_account(
    store: &impl ThresholdStore<Error = StoreError>,
    fingerprint: SeedFingerprint,
    name: &Name,
    count: usize,
    now: OffsetDateTime,
) -> anyhow::Result<(CosignerId, u32)> {
    // A count in this range fits `u32`.
    let issued = u32::try_from(count)
        .ok()
        .filter(|_| (1..=MAX_BATCH_KEYS).contains(&count))
        .ok_or(MessageError::BatchSize(
            u64::try_from(count).unwrap_or(u64::MAX),
        ))?;
    let cosigner = CosignerId::new(fingerprint, store.next_account(&fingerprint)?);
    store.record_account(&cosigner, name, issued, now)?;
    Ok((cosigner, issued))
}

/// Finds the multisig account that `policy` holds for the seed `fingerprint`, for a
/// wallet that does not hold the keys of its hardware signer any more.
///
/// The wallet cannot check the keys of `policy` here, because it holds none. It asks the
/// hardware signer for the keys of the account, and `check` and `accept` compare them
/// with `policy` afterwards.
///
/// - Outputs: the cosigner of `policy` with the seed fingerprint `fingerprint`, and the
///   number of keys to ask the hardware signer for. That number is the number that the
///   wallet issued for the account if `store` records the account, and else the number
///   of keys that `policy` holds for the cosigner. The errors are those of
///   [`own_cosigner`], and [`MultisigError::MoreKeysThanIssued`] if `store` records the
///   account with fewer keys than `policy` holds.
/// - Side effects: records the multisig account in `store` if `store` does not record
///   it, so that no new threshold wallet gets this account.
fn hardware_account_of_policy(
    store: &impl ThresholdStore<Error = StoreError>,
    fingerprint: &SeedFingerprint,
    policy: &Policy,
    now: OffsetDateTime,
) -> anyhow::Result<(CosignerId, u32)> {
    let own = own_cosigner(policy, fingerprint)?;
    let count = match store.issued_key_count(own.id())? {
        Some(issued) if usize::try_from(issued).is_ok_and(|issued| issued < own.keys().len()) => {
            return Err(MultisigError::MoreKeysThanIssued {
                issued,
                in_policy: own.keys().len(),
            }
            .into());
        }
        Some(issued) => issued,
        None => {
            let count = u32::try_from(own.keys().len()).map_err(|_| StoreError::CorruptInteger)?;
            store.record_account(own.id(), own.name(), count, now)?;
            count
        }
    };
    Ok((*own.id(), count))
}

impl HardwareKeyRequest {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = load_seed_account(self.account, wallet_dir, false)?;
        let network = wallet.network.network_type();
        let now = OffsetDateTime::now_utc();
        let (cosigner, count) = match (&self.policy, self.name) {
            (Some(path), _) => {
                let policy = Policy::decode(&read_message(path, MessageType::Policy)?)?;
                if policy.network() != network {
                    return Err(MultisigError::WalletNetworkMismatch.into());
                }
                let (cosigner, count) = with_store(wallet_dir, |store| {
                    hardware_account_of_policy(store, &wallet.fingerprint, &policy, now)
                })?;
                eprintln!(
                    "Asking for the {} keys of multisig account {} at {}, which the policy holds for this cosigner. No new multisig account is issued.",
                    count,
                    u32::from(cosigner.account()),
                    path_of(network, &cosigner),
                );
                (cosigner, count)
            }
            (None, Some(name)) => {
                let name = Name::new(name)?;
                let (cosigner, count) = with_store(wallet_dir, |store| {
                    issue_hardware_account(store, wallet.fingerprint, &name, self.count, now)
                })?;
                eprintln!(
                    "Issued multisig account {} with {} keys at {}.",
                    u32::from(cosigner.account()),
                    count,
                    path_of(network, &cosigner),
                );
                (cosigner, count)
            }
            // clap requires `--name` when `--policy` is absent.
            (None, None) => return Err(MultisigError::NoCosignerName.into()),
        };
        let request = hardware::key_request(network, wallet.network.coin_type(), &cosigner, count)?;
        spend::write_pczt(request, &self.out)?;
        eprintln!(
            "Show the request to the hardware signer with `pczt to-qr {}`. Read its answer with `pczt from-qr --output <ANSWER>`. Then run `hardware-key-batch <ANSWER>`.",
            self.out.display()
        );
        Ok(())
    }
}

impl HardwareKeyBatch {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = load_seed_account(self.account, wallet_dir, false)?;
        let network = wallet.network.network_type();
        let answer = spend::read_pczt(&self.answer)?;
        let now = OffsetDateTime::now_utc();
        let (batch, recorded) = with_store(wallet_dir, |store| {
            let accounts = store.issued_accounts(&wallet.fingerprint)?;
            let (account, keys) = hardware::answered_keys(&answer, network, &accounts)?;
            let recorded = store.record_hardware_keys(account.cosigner(), &keys, now)?;
            let batch = KeyBatch::new(
                network,
                account.name().clone(),
                *account.cosigner(),
                PqKeyIndex::ZERO,
                keys,
            )?;
            Ok((batch, recorded))
        })?;
        eprintln!(
            "{} {} keys of the hardware signer for multisig account {}.",
            match recorded {
                Recorded::New => "Recorded",
                Recorded::AlreadyKnown => "This wallet had already recorded the",
            },
            batch.keys().len(),
            u32::from(batch.cosigner().account()),
        );
        write_message(&self.output, MessageType::KeyBatch, &batch.encode())?;
        eprintln!("Batch digest: {}", batch.digest());
        eprintln!(
            "Send the key batch to the coordinator over a channel that authenticates you. Read this digest out to each other cosigner over such a channel, so that each of them can confirm your batch in `accept`."
        );
        Ok(())
    }
}

/// Checks the keys that `policy` holds for the own cosigner against `expected`: the keys
/// of the cosigner from its seed, with the key at key index `i` at position `i`.
///
/// ZIP 48 requires the check at every index that defines an address; devtool checks every
/// own key of the policy.
///
/// - Outputs: nothing. The errors are [`MultisigError::MoreKeysThanIssued`] if the policy
///   holds more own keys than `expected`, and [`MultisigError::KeyMismatch`] with the
///   first key index where the policy holds another key.
fn compare_own_keys(own: &Cosigner, expected: &[PublicKey]) -> Result<(), MultisigError> {
    if own.keys().len() > expected.len() {
        return Err(MultisigError::MoreKeysThanIssued {
            issued: u32::try_from(expected.len()).unwrap_or(u32::MAX),
            in_policy: own.keys().len(),
        });
    }
    match (0u32..)
        .zip(own.keys().iter().zip(expected))
        .find(|(_, (in_policy, expected))| in_policy != expected)
    {
        Some((index, _)) => Err(MultisigError::KeyMismatch(index)),
        None => Ok(()),
    }
}

impl Create {
    fn run(self) -> anyhow::Result<()> {
        let mut batches = Vec::with_capacity(self.batches.len());
        for path in &self.batches {
            batches.push(
                KeyBatch::decode(&read_message(path, MessageType::KeyBatch)?)
                    .with_context(|| format!("Reading {}", path.display()))?,
            );
        }
        let policy = Policy::from_batches(Name::new(self.name)?, self.required, batches)?;
        test_network(policy.network())?;
        print_policy(&policy);
        eprintln!(
            "Send the policy to every cosigner. Each cosigner runs `check`, confirms the batch digest of each other cosigner and compares the policy ID with the others, then runs `accept --policy-id <ID> --threshold K-of-N --confirmed <name>...`."
        );
        write_message(&self.output, MessageType::Policy, &policy.encode())
    }
}

/// The own cosigner of a policy: the only cosigner with the wallet's seed fingerprint.
fn own_cosigner<'a>(
    policy: &'a Policy,
    fingerprint: &SeedFingerprint,
) -> Result<&'a Cosigner, MultisigError> {
    let own: Vec<&Cosigner> = policy
        .cosigners()
        .iter()
        .filter(|cosigner| cosigner.id().seed_fingerprint() == fingerprint)
        .collect();
    match own.as_slice() {
        [] => Err(MultisigError::NotACosigner),
        [cosigner] => Ok(cosigner),
        several => Err(MultisigError::SeveralOwnCosigners(several.len())),
    }
}

/// Checks the keys of the wallet `wallet` in `policy`, as ZIP 48 requires before a wallet
/// accepts a policy. `check` and `accept` both make this check.
///
/// - Inputs: `wallet` gives the keys of the cosigner. A wallet with a seed derives them. A
///   wallet of a hardware signer reads the keys that `hardware-key-batch` recorded in the
///   wallet database in `wallet_dir`.
/// - Outputs: the cosigner of `policy` that has the seed fingerprint of `wallet`. An error
///   if the policy is for another network than the wallet, if no cosigner or more than
///   one cosigner has that seed fingerprint, if the wallet of a hardware signer recorded
///   no key or fewer keys than the policy holds, or if a key of the policy for that
///   cosigner is not the key of the wallet at that index.
/// - Side effects: none.
fn check_own_keys<'a>(
    wallet: &OwnWallet,
    wallet_dir: Option<&String>,
    policy: &'a Policy,
) -> anyhow::Result<&'a Cosigner> {
    if policy.network() != wallet.network() {
        return Err(MultisigError::WalletNetworkMismatch.into());
    }
    let own = own_cosigner(policy, wallet.fingerprint())?;
    let expected = match wallet {
        OwnWallet::Seed(wallet) => {
            let keys = CosignerKeys::new(
                wallet.seed.expose_secret(),
                wallet.network.network_type(),
                own.id().account(),
            )
            .map_err(MultisigError::from)?;
            // ZIP 48 requires the check at every index that defines an address; devtool
            // checks every own key of the policy.
            let mut derived = Vec::with_capacity(own.keys().len());
            for index in 0..own.keys().len() {
                let index = u32::try_from(index)
                    .ok()
                    .and_then(PqKeyIndex::from_u32)
                    .ok_or(MessageError::IndexOutOfRange)?;
                derived.push(keys.public_key(index).map_err(MultisigError::from)?);
            }
            derived
        }
        OwnWallet::Hardware(_) => {
            let recorded = with_store(wallet_dir, |store| Ok(store.hardware_keys(own.id())?))?;
            if recorded.is_empty() {
                return Err(MultisigError::NoHardwareKeys(u32::from(own.id().account())).into());
            }
            recorded
        }
    };
    compare_own_keys(own, &expected)?;
    Ok(own)
}

impl Check {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = self.keys.load(wallet_dir)?;
        let policy = Policy::decode(&read_message(&self.policy, MessageType::Policy)?)?;
        check_own_keys(&wallet, wallet_dir, &policy)?;
        print_policy(&policy);
        eprintln!(
            "This wallet's keys in the policy are correct. Nothing is recorded. Hear each other cosigner read out its batch digest over a channel that authenticates it, and compare it with the digest above. Compare the policy ID with every other cosigner over a second channel. Then run `accept --policy-id <ID> --threshold K-of-N`, with the threshold that the cosigners agreed on and `--confirmed <name>` for each other cosigner."
        );
        Ok(())
    }
}

/// Checks that `confirmed` holds the name of every cosigner of `policy` other than `own`,
/// and no other name. A name may occur more than once.
///
/// - Inputs: `own` is the cosigner of `policy` that the wallet is. `confirmed` holds the
///   names that the user gave with `--confirmed`.
/// - Outputs: an error for the first name of `confirmed` that is the name of `own` or of
///   no cosigner, or else for the other cosigners whose names `confirmed` lacks.
/// - Side effects: none.
fn check_confirmations(
    policy: &Policy,
    own: &Cosigner,
    confirmed: &[String],
) -> Result<(), MultisigError> {
    for name in confirmed {
        if name == own.name().as_str() {
            return Err(MultisigError::OwnCosignerConfirmed(name.clone()));
        }
        if !policy
            .cosigners()
            .iter()
            .any(|cosigner| cosigner.name().as_str() == name)
        {
            return Err(MultisigError::UnknownCosigner(name.clone()));
        }
    }
    let unconfirmed: Vec<String> = policy
        .cosigners()
        .iter()
        .filter(|cosigner| cosigner.id() != own.id())
        .map(|cosigner| cosigner.name().as_str().to_owned())
        .filter(|name| !confirmed.contains(name))
        .collect();
    if unconfirmed.is_empty() {
        Ok(())
    } else {
        Err(MultisigError::UnconfirmedCosigners(unconfirmed))
    }
}

/// What the user of a cosigner states to `accept` about the agreement of the cosigners.
struct Agreement<'a> {
    /// The policy ID that the cosigners compared, in hexadecimal.
    policy_id: &'a str,
    /// The threshold that the cosigners agreed on.
    threshold: Threshold,
    /// The names of the other cosigners whose batch digests the user confirmed.
    confirmed: &'a [String],
}

/// Makes every check that `accept` makes before it records `policy`.
///
/// - Inputs: `wallet` gives the keys of this cosigner, as [`check_own_keys`] reads them
///   from the seed or from the wallet database in `wallet_dir`. `agreement` is what the
///   user states about the agreement of the cosigners.
/// - Outputs: the cosigner of `policy` that the wallet is. An error if a check of
///   [`check_own_keys`] fails, if the threshold of `policy` is not the agreed threshold,
///   if the policy ID is not the ID of `policy`, or if [`check_confirmations`] refuses the
///   confirmed names.
/// - Side effects: none.
fn verify_acceptance<'a>(
    wallet: &OwnWallet,
    wallet_dir: Option<&String>,
    policy: &'a Policy,
    agreement: &Agreement<'_>,
) -> anyhow::Result<&'a Cosigner> {
    let own = check_own_keys(wallet, wallet_dir, policy)?;
    if Threshold::of(policy) != agreement.threshold {
        return Err(MultisigError::ThresholdMismatch {
            agreed: agreement.threshold,
            policy: Threshold::of(policy),
        }
        .into());
    }
    let compared: [u8; 32] = hex::decode(agreement.policy_id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(MultisigError::MalformedPolicyId)?;
    if messages::PolicyId::from_bytes(compared) != policy.id() {
        return Err(MultisigError::PolicyIdMismatch.into());
    }
    check_confirmations(policy, own, agreement.confirmed)?;
    Ok(own)
}

impl Accept {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = self.keys.load(wallet_dir)?;
        let policy = Policy::decode(&read_message(&self.policy, MessageType::Policy)?)?;
        let agreement = Agreement {
            policy_id: &self.policy_id,
            threshold: self.threshold,
            confirmed: &self.confirmed,
        };
        let own = verify_acceptance(&wallet, wallet_dir, &policy, &agreement)?;
        let now = OffsetDateTime::now_utc();
        let recorded = with_store(wallet_dir, |store| {
            match store.issued_key_count(own.id())? {
                Some(issued)
                    if usize::try_from(issued).is_ok_and(|issued| issued < own.keys().len()) =>
                {
                    return Err(MultisigError::MoreKeysThanIssued {
                        issued,
                        in_policy: own.keys().len(),
                    }
                    .into());
                }
                Some(_) => {}
                // No record of the account, for example after a restore from the seed:
                // record it now, so that no new wallet gets this account.
                None => {
                    let count =
                        u32::try_from(own.keys().len()).map_err(|_| StoreError::CorruptInteger)?;
                    store.record_account(own.id(), own.name(), count, now)?;
                }
            }
            Ok(store.record_policy(own.id(), &policy, now)?)
        })?;
        print_policy(&policy);
        println!(
            "Own keys: {} at multisig account {}",
            own.name(),
            u32::from(own.id().account())
        );
        if recorded == Recorded::AlreadyKnown {
            eprintln!("This wallet had already accepted this policy.");
        }
        eprintln!(
            "This wallet accepted the policy, with the batch digests that you confirmed. Keep a backup of the policy with your seed backup: the seed alone does not recover any address."
        );
        eprintln!(
            "The next `wallet sync` makes the wallet account of this threshold wallet. `wallet balance` then shows its coins."
        );
        Ok(())
    }
}

impl AddressCommand {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let policy = Policy::decode(&read_message(&self.policy, MessageType::Policy)?)?;
        let index = PqKeyIndex::from_u32(self.index)
            .filter(|index| {
                usize::try_from(index.to_u32()).is_ok_and(|i| i < policy.address_count())
            })
            .ok_or(MultisigError::NoAddressAtIndex(self.index))?;
        if !self.policy_backed_up {
            return Err(MultisigError::BackupNotConfirmed.into());
        }
        let id = policy.id();
        let now = OffsetDateTime::now_utc();
        with_store(wallet_dir, |store| {
            if !store
                .policies()?
                .iter()
                .any(|stored| stored.policy().id() == id)
            {
                return Err(MultisigError::NotAccepted.into());
            }
            // ZIP 48 requires the record of an issued index before the address is shown.
            store.record_address(&id, index, now)?;
            Ok(())
        })?;
        let commitment = address_commitment(&policy, index)
            .ok_or(MultisigError::NoAddressAtIndex(self.index))?;
        eprintln!(
            "Policy {}, {} of {} cosigners. Address index {}, script commitment {}.",
            id,
            policy.required(),
            policy.cosigners().len(),
            self.index,
            hex::encode(commitment.as_bytes()),
        );
        println!(
            "{}",
            address(&policy, index).ok_or(MultisigError::NoAddressAtIndex(self.index))?
        );
        Ok(())
    }
}

fn list(wallet_dir: Option<&String>) -> anyhow::Result<()> {
    let policies = with_store(wallet_dir, |store| {
        let mut listed = Vec::new();
        for stored in store.policies()? {
            let issued = store.issued_addresses(&stored.policy().id())?;
            listed.push((stored, issued));
        }
        Ok(listed)
    })?;
    if policies.is_empty() {
        println!("This devtool wallet has accepted no policy of a threshold wallet.");
    }
    for (stored, issued) in policies {
        print_policy(stored.policy());
        println!(
            "Own multisig account: {}",
            u32::from(stored.own().account())
        );
        let shown: Vec<String> = issued
            .iter()
            .map(|index| index.to_u32().to_string())
            .collect();
        println!(
            "Addresses shown: {}",
            if shown.is_empty() {
                "none".into()
            } else {
                shown.join(", ")
            }
        );
        println!();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use secrecy::SecretVec;
    use zip32::AccountId;

    use self::messages::tests::{VECTOR, vector_policy};
    use super::*;
    use crate::data::Network;

    /// The wallet of the cosigner at `position` in [`VECTOR`].
    fn vector_wallet(position: usize) -> OwnWallet {
        let seed = [VECTOR[position].0; 32];
        OwnWallet::Seed(WalletSeed {
            network: Network::Test,
            account: AccountId::ZERO,
            fingerprint: SeedFingerprint::from_seed(&seed).unwrap(),
            seed: SecretVec::new(seed.to_vec()),
        })
    }

    /// The names of `names`, as `--confirmed` gives them.
    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// The error of `result`, as a [`MultisigError`].
    fn multisig_error<T: std::fmt::Debug>(result: anyhow::Result<T>) -> MultisigError {
        result
            .unwrap_err()
            .downcast::<MultisigError>()
            .expect("a MultisigError")
    }

    /// Runs the checks of `accept` for Bob in the policy of the test vector.
    fn accept_as_bob(threshold: &str, confirmed: &[&str]) -> anyhow::Result<String> {
        let policy = vector_policy();
        let id = policy.id().to_string();
        let confirmed = names(confirmed);
        let agreement = Agreement {
            policy_id: &id,
            threshold: threshold.parse().unwrap(),
            confirmed: &confirmed,
        };
        verify_acceptance(&vector_wallet(1), None, &policy, &agreement)
            .map(|own| own.name().as_str().to_owned())
    }

    #[test]
    fn accept_requires_a_confirmation_of_every_other_cosigner() {
        // Bob confirms Alice and Carol.
        assert_eq!(accept_as_bob("2-of-3", &["Alice", "Carol"]).unwrap(), "Bob");
        // A repeated name is accepted.
        assert!(accept_as_bob("2-of-3", &["Carol", "Alice", "Carol"]).is_ok());

        // Carol is not confirmed, or nobody is.
        assert_eq!(
            multisig_error(accept_as_bob("2-of-3", &["Alice"])),
            MultisigError::UnconfirmedCosigners(names(&["Carol"]))
        );
        assert_eq!(
            multisig_error(accept_as_bob("2-of-3", &[])),
            MultisigError::UnconfirmedCosigners(names(&["Alice", "Carol"]))
        );
        // A name of no cosigner, also next to the right names.
        assert_eq!(
            multisig_error(accept_as_bob("2-of-3", &["Alice", "Carol", "Mallory"])),
            MultisigError::UnknownCosigner("Mallory".into())
        );
        // Names are compared exactly.
        assert_eq!(
            multisig_error(accept_as_bob("2-of-3", &["alice", "Carol"])),
            MultisigError::UnknownCosigner("alice".into())
        );
        // Bob's own name.
        assert_eq!(
            multisig_error(accept_as_bob("2-of-3", &["Alice", "Bob", "Carol"])),
            MultisigError::OwnCosignerConfirmed("Bob".into())
        );
    }

    #[test]
    fn accept_requires_the_agreed_threshold() {
        let policy = Threshold {
            required: 2,
            cosigners: 3,
        };
        for agreed in ["1-of-3", "3-of-3", "2-of-2", "2-of-4"] {
            assert_eq!(
                multisig_error(accept_as_bob(agreed, &["Alice", "Carol"])),
                MultisigError::ThresholdMismatch {
                    agreed: agreed.parse().unwrap(),
                    policy,
                }
            );
        }
    }

    #[test]
    fn thresholds_are_written_k_of_n() {
        assert_eq!(
            "17-of-20".parse(),
            Ok(Threshold {
                required: 17,
                cosigners: 20
            })
        );
        assert_eq!("2-of-3".parse::<Threshold>().unwrap().to_string(), "2-of-3");
        for malformed in [
            "",
            "2",
            "2of3",
            "2-of-",
            "-of-3",
            "two-of-3",
            "2-of-3-of-4",
            "+2-of-3",
            "2 -of-3",
            "2/3",
        ] {
            assert_eq!(malformed.parse::<Threshold>(), Err(ThresholdSyntaxError));
        }
    }

    #[test]
    fn accept_takes_the_threshold_and_repeated_confirmations() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct Cli {
            #[command(flatten)]
            accept: Accept,
        }
        let parsed = Cli::try_parse_from([
            "accept",
            "-i",
            "identity.txt",
            "treasury.policy",
            "--policy-id",
            "00",
            "--threshold",
            "2-of-3",
            "--confirmed",
            "Bob",
            "--confirmed",
            "Carol",
        ])
        .unwrap();
        assert_eq!(parsed.accept.threshold.to_string(), "2-of-3");
        assert_eq!(parsed.accept.confirmed, names(&["Bob", "Carol"]));
        // The threshold is required.
        assert!(
            Cli::try_parse_from(["accept", "-i", "identity.txt", "p", "--policy-id", "00"])
                .is_err()
        );
    }

    #[test]
    fn a_key_request_for_a_policy_asks_for_the_account_of_the_policy() {
        let policy = vector_policy();
        let bob = &policy.cosigners()[1];
        let fingerprint = *bob.id().seed_fingerprint();
        let now = OffsetDateTime::UNIX_EPOCH;

        // A wallet that lost its records: the account of the policy is recorded with the
        // number of keys of the policy, so no new threshold wallet gets this account.
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        assert_eq!(store.issued_key_count(bob.id()).unwrap(), None);
        assert_eq!(
            hardware_account_of_policy(&store, &fingerprint, &policy, now).unwrap(),
            (*bob.id(), 2)
        );
        assert_eq!(store.issued_key_count(bob.id()).unwrap(), Some(2));
        assert_eq!(
            store.next_account(&fingerprint).unwrap(),
            AccountId::try_from(1).unwrap()
        );
        // A second request for the same policy records nothing more.
        assert_eq!(
            hardware_account_of_policy(&store, &fingerprint, &policy, now).unwrap(),
            (*bob.id(), 2)
        );
        assert_eq!(store.issued_accounts(&fingerprint).unwrap().len(), 1);

        // A wallet that issued the account with more keys asks for all the issued keys,
        // because `hardware-key-batch` records the keys of a whole account.
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        store.record_account(bob.id(), bob.name(), 3, now).unwrap();
        assert_eq!(
            hardware_account_of_policy(&store, &fingerprint, &policy, now).unwrap(),
            (*bob.id(), 3)
        );

        // A wallet that issued the account with fewer keys than the policy holds.
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        store.record_account(bob.id(), bob.name(), 1, now).unwrap();
        assert_eq!(
            multisig_error(hardware_account_of_policy(
                &store,
                &fingerprint,
                &policy,
                now
            )),
            MultisigError::MoreKeysThanIssued {
                issued: 1,
                in_policy: 2
            }
        );

        // The seed of the wallet is no cosigner of the policy.
        let stranger = SeedFingerprint::from_seed(&[9; 32]).unwrap();
        assert_eq!(
            multisig_error(hardware_account_of_policy(&store, &stranger, &policy, now)),
            MultisigError::NotACosigner
        );
    }

    #[test]
    fn a_new_hardware_account_is_the_next_account_of_the_seed() {
        let fingerprint = SeedFingerprint::from_seed(&[1; 32]).unwrap();
        let name = Name::new("Alice".to_owned()).unwrap();
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        for account in 0..2 {
            let (cosigner, count) =
                issue_hardware_account(&store, fingerprint, &name, 2, now).unwrap();
            assert_eq!(u32::from(cosigner.account()), account);
            assert_eq!(count, 2);
            assert_eq!(store.issued_key_count(&cosigner).unwrap(), Some(2));
        }
        for count in [0, MAX_BATCH_KEYS + 1] {
            assert!(issue_hardware_account(&store, fingerprint, &name, count, now).is_err());
        }
        assert_eq!(store.issued_accounts(&fingerprint).unwrap().len(), 2);
    }

    #[test]
    fn a_key_request_takes_a_name_or_a_policy() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct Cli {
            #[command(flatten)]
            request: HardwareKeyRequest,
        }
        let new = Cli::try_parse_from(["request", "--name", "Alice", "--count", "2", "--out", "r"])
            .unwrap();
        assert_eq!(new.request.name.as_deref(), Some("Alice"));
        assert_eq!(new.request.count, 2);
        assert_eq!(new.request.policy, None);
        let again = Cli::try_parse_from(["request", "--policy", "p", "--out", "r"]).unwrap();
        assert_eq!(again.request.name, None);
        assert_eq!(again.request.policy, Some(PathBuf::from("p")));
        // Neither a name nor a policy.
        assert!(Cli::try_parse_from(["request", "--out", "r"]).is_err());
        // The policy gives the name and the number of keys.
        assert!(
            Cli::try_parse_from(["request", "--policy", "p", "--name", "Alice", "--out", "r"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["request", "--policy", "p", "--count", "2", "--out", "r"])
                .is_err()
        );
    }

    #[test]
    fn the_own_keys_of_a_policy_are_checked_against_the_expected_keys() {
        let policy = vector_policy();
        let own = &policy.cosigners()[0];
        let keys = own.keys().to_vec();
        assert_eq!(keys.len(), 2);
        assert_eq!(compare_own_keys(own, &keys), Ok(()));
        // The wallet knows more keys than the policy holds.
        let more = [keys[0], keys[1], keys[0]];
        assert_eq!(compare_own_keys(own, &more), Ok(()));
        // The policy holds another key at key index 1.
        assert_eq!(
            compare_own_keys(own, &[keys[0], keys[0]]),
            Err(MultisigError::KeyMismatch(1))
        );
        // The policy holds more own keys than the wallet knows.
        assert_eq!(
            compare_own_keys(own, &keys[..1]),
            Err(MultisigError::MoreKeysThanIssued {
                issued: 1,
                in_policy: 2
            })
        );
    }

    #[test]
    fn the_own_cosigner_is_found_by_seed_fingerprint() {
        let policy = vector_policy();
        let bob = SeedFingerprint::from_seed(&[2; 32]).unwrap();
        assert_eq!(own_cosigner(&policy, &bob).unwrap().name().as_str(), "Bob");
        let stranger = SeedFingerprint::from_seed(&[9; 32]).unwrap();
        assert_eq!(
            own_cosigner(&policy, &stranger).err(),
            Some(MultisigError::NotACosigner)
        );
    }
}
