//! Post-quantum threshold wallets, as the draft Revision 1 of ZIP 48 specifies them: set up
//! a k-of-n wallet of Bonsai keys and give out its addresses.
//!
//! This module sets up the wallet and shows its addresses. The [`spend`] module pays to
//! the wallet and spends from it.
//!
//! Terms:
//! - A *threshold wallet* is the k-of-n wallet that the cosigners share. The commands and
//!   the database tables call it "multisig".
//! - A *cosigner* is one of the n parties. The *coordinator* is the cosigner who collects
//!   the key batches and makes the policy.
//! - A *multisig account* is the account number in the key path below. It is not the
//!   account of the devtool wallet that `--account` selects.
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
//! Two checks protect a cosigner from a dishonest coordinator. First, `accept` records a
//! policy only with the policy ID that the cosigners compared over a second channel.
//! Second, each confirmation is signed with the cosigner's key at key index 0, so nobody
//! else can confirm for a cosigner.

mod keys;
mod messages;
mod spend;
mod store;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::{Args, Subcommand, ValueEnum};
use secrecy::ExposeSecret;
use time::OffsetDateTime;
use uuid::Uuid;
use zcash_keys::keys::transparent::pq::PqKeyIndex;
use zcash_protocol::consensus::{NetworkConstants, NetworkType, Parameters};
use zip32::fingerprint::SeedFingerprint;

use self::keys::{CosignerKeys, KeyError, address, address_commitment};
use self::messages::{
    Cosigner, CosignerId, KeyBatch, MAX_BATCH_KEYS, MessageError, MessageType, Name,
    PQ_SCRIPT_TYPE, Policy, PolicyConfirm, armor,
};
use self::store::{Recorded, SqliteThresholdStore, StoreError, ThresholdStore};
use super::{WalletSeed, load_wallet_seed};
use crate::data::get_db_paths;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Issue a new multisig account for a threshold wallet, and write its key batch for
    /// the coordinator (the cosigner who collects the key batches).
    KeyBatch(KeyBatchCommand),
    /// Make the policy of a threshold wallet from the key batches of its cosigners
    /// (coordinator).
    Create(Create),
    /// Check this wallet's keys in a policy and print the policy ID. With `--policy-id`,
    /// also record the policy and write a signed confirmation for the other cosigners.
    Accept(Accept),
    /// Check the confirmations of every cosigner, record the address index, and print the
    /// address. Run `accept` first.
    Address(AddressCommand),
    /// List the policies that this wallet accepted.
    List,
    /// Pay a legacy P2PKH coin of this wallet to an address of a threshold wallet.
    Fund(spend::Fund),
    /// Make a PCZT that spends one coin of a threshold wallet to a legacy transparent
    /// address. The cosigners then sign it.
    Propose(spend::Propose),
    /// Add this cosigner's signature to a PCZT that spends coins of a threshold wallet.
    /// This wallet signs only coins of the given policy.
    Sign(spend::Sign),
    /// Make the transaction from a PCZT that holds the signatures of enough cosigners.
    /// Merge the signed copies with `pczt combine` first.
    Finalize(spend::Finalize),
}

/// The form of a message written to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    /// Base64 between BEGIN and END lines, for a chat or an email.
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
pub(crate) struct Accept {
    #[command(flatten)]
    seed: SeedArgs,
    /// The policy file from the coordinator.
    policy: PathBuf,
    /// The policy ID that you compared with every other cosigner over a second channel.
    /// Without this option, the command only checks the policy and prints its ID. With it,
    /// the command records the policy and writes the signed confirmation.
    #[arg(long)]
    policy_id: Option<String>,
    #[command(flatten)]
    output: Output,
}

#[derive(Debug, Args)]
pub(crate) struct AddressCommand {
    /// The policy file of the threshold wallet.
    policy: PathBuf,
    /// The confirmation files of all cosigners.
    #[arg(required = true, num_args = 1..)]
    confirmations: Vec<PathBuf>,
    /// The index of the address.
    #[arg(long, default_value_t = 0)]
    index: u32,
    /// Confirm that you stored a backup copy of the policy file. The seed alone cannot
    /// recover an address. ZIP 48 forbids showing an address before this confirmation.
    #[arg(long)]
    policy_backed_up: bool,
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
    /// A confirmation is for another policy or another network.
    #[error("a confirmation is for another policy or another network")]
    ConfirmationForOtherPolicy,
    /// The signature of a confirmation is not by the cosigner's key at index 0.
    #[error(
        "the confirmation of {0} has no valid signature by that cosigner's key; do not use this policy"
    )]
    ConfirmationNotSigned(String),
    /// The given policy ID is not 64 hexadecimal characters.
    #[error("--policy-id must be 64 hexadecimal characters")]
    MalformedPolicyId,
    /// The given policy ID is not the ID of the policy file.
    #[error(
        "--policy-id is not the ID of this policy file; do not accept it, and ask the coordinator which policy is correct"
    )]
    PolicyIdMismatch,
    /// A confirmation is from a seed and account that are not a cosigner of the policy.
    #[error("a confirmation is not from a cosigner of the policy")]
    ConfirmationFromNonCosigner,
    /// Some cosigners did not confirm.
    #[error("no confirmation from: {0}; give the confirmation file of each cosigner")]
    MissingConfirmations(String),
    /// This wallet has not accepted the policy.
    #[error("this wallet has not accepted the policy; run `accept` first")]
    NotAccepted,
    /// The policy defines no address at this index.
    #[error("the policy defines no address at index {0}; use a lower index")]
    NoAddressAtIndex(u32),
    /// This wallet has not shown the address at this index with `address`.
    #[error(
        "this wallet has not shown the address at index {0}; show it with `address` first, which checks the confirmations and the backup"
    )]
    AddressNotShown(u32),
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
            Self::Create(command) => command.run(),
            Self::Accept(command) => command.run(wallet_dir.as_ref()),
            Self::Address(command) => command.run(wallet_dir.as_ref()),
            Self::List => list(wallet_dir.as_ref()),
            Self::Fund(command) => command.run(wallet_dir.as_ref()),
            Self::Propose(command) => command.run(wallet_dir.as_ref()),
            Self::Sign(command) => command.run(wallet_dir.as_ref()),
            Self::Finalize(command) => command.run(),
        }
    }
}

impl SeedArgs {
    fn load(&self, wallet_dir: Option<&String>) -> anyhow::Result<WalletSeed> {
        load_wallet_seed(self.account, &self.identity, wallet_dir)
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

/// Prints the policy, without any address: an address is shown only by `address`.
fn print_policy(policy: &Policy) {
    println!("Threshold wallet: {}", policy.name());
    println!(
        "Signatures required: {} of {}",
        policy.required(),
        policy.cosigners().len()
    );
    for cosigner in policy.cosigners() {
        println!(
            "  - {} (seed {}…, account {}, {} keys)",
            cosigner.name(),
            hex::encode(&cosigner.id().seed_fingerprint().to_bytes()[..4]),
            u32::from(cosigner.id().account()),
            cosigner.keys().len()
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
        write_message(&self.output, MessageType::KeyBatch, &batch.encode())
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
            "Send the policy to every cosigner. Each cosigner runs `accept`, compares the policy ID with the others over a second channel, then runs `accept --policy-id <ID>`."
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

impl Accept {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = self.seed.load(wallet_dir)?;
        let policy = Policy::decode(&read_message(&self.policy, MessageType::Policy)?)?;
        if policy.network() != wallet.network.network_type() {
            return Err(MultisigError::WalletNetworkMismatch.into());
        }
        let own = own_cosigner(&policy, &wallet.fingerprint)?;
        // ZIP 48 requires the check at every index that defines an address; devtool checks
        // every own key of the policy.
        for (index, key) in (0..).zip(own.keys()) {
            let index = PqKeyIndex::from_u32(index).ok_or(MessageError::IndexOutOfRange)?;
            let derived = CosignerKeys::new(
                wallet.seed.expose_secret(),
                wallet.network.network_type(),
                own.id().account(),
            )
            .and_then(|cosigner| cosigner.public_key(index))
            .map_err(MultisigError::from)?;
            if derived != *key {
                return Err(MultisigError::KeyMismatch(index.to_u32()).into());
            }
        }
        let Some(compared) = &self.policy_id else {
            print_policy(&policy);
            eprintln!(
                "This wallet's keys in the policy are correct. Nothing is recorded yet. Compare the policy ID with every other cosigner over a second channel, then run `accept` again with --policy-id <ID>."
            );
            return Ok(());
        };
        let compared: [u8; 32] = hex::decode(compared)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(MultisigError::MalformedPolicyId)?;
        if messages::PolicyId::from_bytes(compared) != policy.id() {
            return Err(MultisigError::PolicyIdMismatch.into());
        }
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
            "Send the confirmation to every other cosigner. Keep a backup of the policy with your seed backup: the seed alone does not recover any address."
        );
        let mut keys = CosignerKeys::new(
            wallet.seed.expose_secret(),
            wallet.network.network_type(),
            own.id().account(),
        )
        .map_err(MultisigError::from)?;
        let confirm = PolicyConfirm::sign(policy.network(), policy.id(), *own.id(), &mut keys)
            .map_err(MultisigError::from)?;
        write_message(&self.output, MessageType::PolicyConfirm, &confirm.encode())
    }
}

/// Checks that every cosigner of `policy` confirmed it, and nobody else.
fn check_confirmations(
    policy: &Policy,
    confirmations: &[PolicyConfirm],
) -> Result<(), MultisigError> {
    let id = policy.id();
    let mut confirmed = BTreeSet::new();
    for confirmation in confirmations {
        if confirmation.network() != policy.network() || *confirmation.policy_id() != id {
            return Err(MultisigError::ConfirmationForOtherPolicy);
        }
        let cosigner = policy
            .cosigner(confirmation.cosigner())
            .ok_or(MultisigError::ConfirmationFromNonCosigner)?;
        // A policy gives every cosigner at least one key, so the first key exists.
        if !cosigner
            .keys()
            .first()
            .is_some_and(|key| confirmation.is_signed_by(key))
        {
            return Err(MultisigError::ConfirmationNotSigned(
                cosigner.name().as_str().into(),
            ));
        }
        confirmed.insert((
            confirmation.cosigner().seed_fingerprint().to_bytes(),
            u32::from(confirmation.cosigner().account()),
        ));
    }
    let missing: Vec<&str> = policy
        .cosigners()
        .iter()
        .filter(|cosigner| {
            !confirmed.contains(&(
                cosigner.id().seed_fingerprint().to_bytes(),
                u32::from(cosigner.id().account()),
            ))
        })
        .map(|cosigner| cosigner.name().as_str())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(MultisigError::MissingConfirmations(missing.join(", ")))
    }
}

impl AddressCommand {
    fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let policy = Policy::decode(&read_message(&self.policy, MessageType::Policy)?)?;
        let mut confirmations = Vec::with_capacity(self.confirmations.len());
        for path in &self.confirmations {
            confirmations.push(
                PolicyConfirm::decode(&read_message(path, MessageType::PolicyConfirm)?)
                    .with_context(|| format!("Reading {}", path.display()))?,
            );
        }
        check_confirmations(&policy, &confirmations)?;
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
            "All {} cosigners confirmed policy {}. Address index {}, script commitment {}.",
            policy.cosigners().len(),
            id,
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
    use self::messages::tests::{signing_key, vector_policy};
    use super::*;

    #[test]
    fn address_needs_a_confirmation_from_every_cosigner() {
        let policy = vector_policy();
        // The vector cosigners: seed byte and multisig account.
        let seeds = [(1, 0), (2, 0), (3, 1)];
        let all: Vec<_> = policy
            .cosigners()
            .iter()
            .zip(seeds)
            .map(|(cosigner, (seed, account))| {
                PolicyConfirm::sign(
                    policy.network(),
                    policy.id(),
                    *cosigner.id(),
                    &mut signing_key(seed, account),
                )
                .unwrap()
            })
            .collect();
        // A confirmation of Alice that Bob's key signed is refused.
        let forged = PolicyConfirm::sign(
            policy.network(),
            policy.id(),
            *policy.cosigners()[0].id(),
            &mut signing_key(2, 0),
        )
        .unwrap();
        assert_eq!(
            check_confirmations(&policy, &[forged]),
            Err(MultisigError::ConfirmationNotSigned("Alice".into()))
        );
        assert_eq!(check_confirmations(&policy, &all), Ok(()));
        assert_eq!(
            check_confirmations(&policy, &all[1..]),
            Err(MultisigError::MissingConfirmations("Alice".into()))
        );
        let stranger = CosignerId::new(
            SeedFingerprint::from_seed(&[9; 32]).unwrap(),
            zip32::AccountId::ZERO,
        );
        assert_eq!(
            check_confirmations(
                &policy,
                &[PolicyConfirm::sign(
                    policy.network(),
                    policy.id(),
                    stranger,
                    &mut signing_key(9, 0)
                )
                .unwrap()]
            ),
            Err(MultisigError::ConfirmationFromNonCosigner)
        );
        let other = PolicyConfirm::sign(
            policy.network(),
            messages::PolicyId::from_bytes([0; 32]),
            *policy.cosigners()[0].id(),
            &mut signing_key(1, 0),
        )
        .unwrap();
        assert_eq!(
            check_confirmations(&policy, &[other]),
            Err(MultisigError::ConfirmationForOtherPolicy)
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
