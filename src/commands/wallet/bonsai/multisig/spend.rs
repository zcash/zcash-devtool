//! Payments to and from a post-quantum threshold wallet.
//!
//! - `fund` pays a legacy P2PKH coin of this wallet to an address of the threshold wallet.
//! - `propose` makes a PCZT that spends one coin of the threshold wallet. It needs no key.
//!   It gives the input a key origin for the key of each cosigner.
//! - `sign` adds the signature of this cosigner to a copy of the PCZT. It finds its key of
//!   each input by the key origin that names this wallet's seed.
//! - `finalize` merges the signed copies and makes the transaction when enough cosigners
//!   have signed.
//!
//! `fund` and `finalize` write the transaction to a file. With `--broadcast` they also
//! submit it to a lightwallet server; without it, `bonsai broadcast` submits the file.
//! librustzcash builds, signs, combines and finalizes the PCZT; this module selects the
//! coin and the keys.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Args;
use pczt::{
    Pczt,
    roles::{
        combiner::Combiner, creator::Creator, io_finalizer::IoFinalizer, signer::Signer,
        spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor, updater::Updater,
        verifier::Verifier,
    },
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::ExposeSecret;
use transparent::{
    address::TransparentAddress,
    builder::{PqInputInfo, TransparentSigningSet},
    bundle::{
        OutPoint,
        pq::{
            self,
            bonsai::{PUBLIC_KEY_BYTES, PublicKey},
        },
    },
    pczt::PqKeyOrigin as PcztKeyOrigin,
};
use zcash_keys::{
    encoding::AddressCodec,
    keys::transparent::{
        AccountPrivKey, NonHardenedChildIndex,
        pq::{PqKeyIndex, SeedPqSigner},
    },
};
use zcash_primitives::transaction::{builder::PcztResult, fees::zip317};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkConstants, NetworkUpgrade, Parameters},
    value::Zatoshis,
};
use zcash_script::script;
use zip32::fingerprint::SeedFingerprint;

use super::{
    CosignerKeys, MessageType, MultisigError, Policy, SeedArgs, address, address_commitment,
    keys::{address_body, pczt_key_origin, pq_address},
    messages::Cosigner,
    own_cosigner, read_message,
    store::ThresholdStore,
    with_store,
};
use crate::{
    commands::wallet::bonsai::{
        BroadcastArgs, Transfer, export_transaction, read_transaction, transparent_builder,
    },
    config::WalletConfig,
};

/// A failure of a payment command of a threshold wallet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum SpendError {
    /// The selected output is not a legacy transparent output.
    #[error("the selected output is not a legacy transparent output")]
    NotLegacyOutput,
    /// The selected output is not a post-quantum output.
    #[error("the selected output is not a post-quantum transparent output")]
    NotPqOutput,
    /// The selected coin does not belong to the address at the given index of the policy.
    #[error("the selected coin is not a coin of the address at index {0} of this policy")]
    CoinNotOfAddress(u32),
    /// The recipient is not a legacy transparent address of the wallet's network.
    #[error("the recipient is not a legacy transparent address of this network")]
    InvalidRecipient,
    /// NU8 is not active at the target height.
    #[error("NU8 is not active at the target height")]
    Nu8NotActive,
    /// The coin cannot pay the fee and leave a positive payment.
    #[error("the coin cannot pay the fee and leave a positive payment")]
    CoinTooSmall,
    /// The file is not a PCZT.
    #[error("the file is not a PCZT: {0}")]
    MalformedPczt(String),
    /// The PCZT has no post-quantum input.
    #[error("the PCZT has no post-quantum input")]
    NoPqInput,
    /// The PCZT has a Sapling, Orchard or Ironwood part. `sign` cannot show it, so it
    /// does not sign.
    #[error("the PCZT has a shielded part, which this command cannot show; it does not sign")]
    ShieldedPart,
    /// The sum of the values of the inputs or the outputs is too large.
    #[error("the sum of the values in the PCZT is too large")]
    ValueOverflow,
    /// The outputs of the PCZT spend more than its inputs.
    #[error("the outputs of the PCZT spend more than its inputs")]
    OutputsExceedInputs,
    /// An input of the PCZT does not spend a coin of this policy.
    #[error(
        "input {0} of the PCZT does not spend a coin of this policy; this wallet does not sign it"
    )]
    InputNotOfPolicy(usize),
    /// An input of the PCZT has no key origin for a key of this cosigner. ZIP 48 lets a
    /// cosigner sign an input only if the PCZT names its seed for a key of the input.
    #[error(
        "input {0} of the PCZT has no key origin for this wallet's key of this policy; this wallet does not sign it"
    )]
    NoOwnKeyOrigin(usize),
    /// An input of the PCZT has key origins for more than one key of this cosigner. An
    /// address of a policy holds one key of each cosigner.
    #[error(
        "input {0} of the PCZT has key origins for more than one key of this wallet; this wallet does not sign it"
    )]
    SeveralOwnKeyOrigins(usize),
    /// A key origin of an input names a key index of this cosigner, and the key that the
    /// PCZT holds the origin for is not the key of this cosigner at that index of the
    /// policy.
    #[error(
        "the key origin of input {input} names key index {index} of this wallet, but it is not on the key that the policy holds there; this wallet does not sign it"
    )]
    OriginKeyNotInPolicy {
        /// The position of the input among the post-quantum inputs.
        input: usize,
        /// The key index that the origin names.
        index: u32,
    },
    /// librustzcash refused a step of the PCZT flow.
    #[error("{step}: {reason}")]
    Pczt {
        /// The step that failed.
        step: &'static str,
        /// The reason that librustzcash gave.
        reason: String,
    },
}

/// Makes a [`SpendError::Pczt`] for `step` from an error of librustzcash.
fn pczt_error<E: std::fmt::Debug>(step: &'static str) -> impl FnOnce(E) -> SpendError {
    move |error| SpendError::Pczt {
        step,
        reason: format!("{error:?}"),
    }
}

/// The policy in `path`, after a check that this wallet accepted it.
fn accepted_policy(path: &Path, wallet_dir: Option<&String>) -> anyhow::Result<Policy> {
    let policy = Policy::decode(&read_message(path, MessageType::Policy)?)?;
    let id = policy.id();
    with_store(wallet_dir, |store| {
        if store
            .policies()?
            .iter()
            .any(|stored| stored.policy().id() == id)
        {
            Ok(())
        } else {
            Err(MultisigError::NotAccepted.into())
        }
    })?;
    Ok(policy)
}

/// The key index `index` of `policy`, if the policy defines an address there.
fn address_index(policy: &Policy, index: u32) -> Result<PqKeyIndex, MultisigError> {
    PqKeyIndex::from_u32(index)
        .filter(|index| usize::try_from(index.to_u32()).is_ok_and(|i| i < policy.address_count()))
        .ok_or(MultisigError::NoAddressAtIndex(index))
}

/// The key index `index` of `policy`, after a check that this wallet showed the address
/// there with `address`.
///
/// ZIP 48 lets a wallet show an address only after the wallet accepted the policy, the
/// user confirmed a backup of the policy, and the wallet recorded the index. `address`
/// makes these checks and records the index, so a recorded index passed them.
fn shown_address_index(
    policy: &Policy,
    index: u32,
    wallet_dir: Option<&String>,
) -> anyhow::Result<PqKeyIndex> {
    let key_index = address_index(policy, index)?;
    let issued = with_store(
        wallet_dir,
        |store| Ok(store.issued_addresses(&policy.id())?),
    )?;
    Ok(check_shown(&issued, key_index)?)
}

/// Returns `index` if it is in `issued`.
fn check_shown(issued: &[PqKeyIndex], index: PqKeyIndex) -> Result<PqKeyIndex, MultisigError> {
    if issued.contains(&index) {
        Ok(index)
    } else {
        Err(MultisigError::AddressNotShown(index.to_u32()))
    }
}

/// An output of a PCZT, as `sign` shows it to the cosigner.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShownOutput {
    /// A payment of `value` zatoshis to `recipient`: an address, or the hex of a script that
    /// is not a standard address.
    Payment { recipient: String, value: u64 },
    /// Change: `value` zatoshis back to the address at `index` of the policy.
    Change { index: u32, value: u64 },
}

impl std::fmt::Display for ShownOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Payment { recipient, value } => write!(f, "pays {value} zatoshis to {recipient}"),
            Self::Change { index, value } => write!(
                f,
                "returns {value} zatoshis to the address at index {index} of this threshold wallet (change)"
            ),
        }
    }
}

/// The sum of `values`, or [`SpendError::ValueOverflow`] if it is too large.
fn sum_values(mut values: impl Iterator<Item = u64>) -> Result<u64, SpendError> {
    values.try_fold(0u64, |sum, value| {
        sum.checked_add(value).ok_or(SpendError::ValueOverflow)
    })
}

/// The key-origin map of a coin of the address at `index` of `policy`: for the key of
/// each cosigner at `index`, the key origin that names the seed of that cosigner. Returns
/// `None` if the policy does not define that address.
///
/// ZIP 48 tells the participant that constructs a PCZT to set an entry for every key of
/// the threshold body of an input.
fn input_key_origins(
    policy: &Policy,
    index: PqKeyIndex,
) -> Option<Vec<([u8; PUBLIC_KEY_BYTES], PcztKeyOrigin)>> {
    let position = usize::try_from(index.to_u32()).ok()?;
    policy
        .cosigners()
        .iter()
        .map(|cosigner| {
            cosigner.keys().get(position).map(|key| {
                (
                    *key.as_bytes(),
                    pczt_key_origin(policy.network(), cosigner.id(), index),
                )
            })
        })
        .collect()
}

/// Finds the key with which this cosigner signs one post-quantum input, and the key index
/// of the address of the coin.
///
/// ZIP 48 lets a signer sign a post-quantum input only if the key-origin map of the input
/// has an entry with the signer's seed fingerprint, and the coin commits to the threshold
/// body of the policy at the key index of that entry. This function checks both. It does
/// not derive the key: [`CosignerKeys::register_origins`] does.
///
/// - `keys` and `fingerprint` are the keys and the seed fingerprint of this wallet.
/// - `own` is the cosigner of `policy` that this wallet is.
/// - `position`, `commitment` and `key_origins` are the position of the input among the
///   post-quantum inputs, the commitment of its coin and its key-origin map.
///
/// # Errors
///
/// - [`SpendError::NoOwnKeyOrigin`] if no entry names a key of this cosigner.
/// - [`SpendError::SeveralOwnKeyOrigins`] if more than one entry does.
/// - [`SpendError::InputNotOfPolicy`] if the coin is not the address of the policy at the
///   key index of the entry.
/// - [`SpendError::OriginKeyNotInPolicy`] if the entry is for another key than the key of
///   this cosigner at that key index of the policy.
fn own_key_of_input(
    keys: &CosignerKeys,
    fingerprint: &SeedFingerprint,
    policy: &Policy,
    own: &Cosigner,
    position: usize,
    commitment: &pq::Commitment,
    key_origins: &BTreeMap<[u8; PUBLIC_KEY_BYTES], PcztKeyOrigin>,
) -> Result<(PqKeyIndex, PublicKey), SpendError> {
    let mut own_entries = key_origins.iter().filter_map(|(key, origin)| {
        keys.own_index(origin, fingerprint)
            .map(|index| (index, PublicKey::from_array(*key)))
    });
    let (index, key) = match (own_entries.next(), own_entries.next()) {
        (Some(entry), None) => entry,
        (None, _) => return Err(SpendError::NoOwnKeyOrigin(position)),
        (Some(_), Some(_)) => return Err(SpendError::SeveralOwnKeyOrigins(position)),
    };
    if address_commitment(policy, index).as_ref() != Some(commitment) {
        return Err(SpendError::InputNotOfPolicy(position));
    }
    // `accept` checked that the policy holds this wallet's keys.
    let policy_key = usize::try_from(index.to_u32())
        .ok()
        .and_then(|position| own.keys().get(position));
    if policy_key != Some(&key) {
        return Err(SpendError::OriginKeyNotInPolicy {
            input: position,
            index: index.to_u32(),
        });
    }
    Ok((index, key))
}

/// A coin of the policy that a PCZT spends: the key index of its address, and the format,
/// the scheme and the commitment of the coin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpentCoin {
    index: PqKeyIndex,
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
}

/// Returns the key index of the address that a post-quantum output returns change to, or
/// `None` if the output is a payment.
///
/// ZIP 48 lets a signer show an output as change only if the format, the scheme and the
/// commitment of the output equal those of a coin of the policy that the transaction
/// spends. An output to another address of the policy is a payment: a proposer can make a
/// policy of its own keys at an index that the cosigners never used. `spent` holds the
/// coins of the policy that the transaction spends.
fn change_index(
    format: u8,
    scheme: u8,
    commitment: &[u8; 32],
    spent: &[SpentCoin],
) -> Option<PqKeyIndex> {
    spent
        .iter()
        .find(|coin| {
            coin.format == format && coin.scheme == scheme && coin.commitment == *commitment
        })
        .map(|coin| coin.index)
}

/// The outputs of `pczt` and its fee in zatoshis, as `sign` shows them.
///
/// ZIP 48 tells a signer to show every output that is not change as a payment.
/// [`change_index`] says which post-quantum outputs are change. `spent` holds the coins of
/// the policy that the PCZT spends.
///
/// # Errors
///
/// - [`SpendError::ShieldedPart`] if the PCZT has a Sapling, Orchard or Ironwood part.
/// - [`SpendError::ValueOverflow`] if a sum of values is too large.
/// - [`SpendError::OutputsExceedInputs`] if the outputs spend more than the inputs.
fn shown_outputs<P: Parameters>(
    pczt: &Pczt,
    spent: &[SpentCoin],
    network: &P,
) -> Result<(Vec<ShownOutput>, u64), SpendError> {
    if !pczt.sapling().spends().is_empty()
        || !pczt.sapling().outputs().is_empty()
        || !pczt.orchard().actions().is_empty()
        || !pczt.ironwood().actions().is_empty()
    {
        return Err(SpendError::ShieldedPart);
    }
    let bundle = pczt.transparent();
    let inputs = sum_values(
        bundle
            .inputs()
            .iter()
            .map(|input| *input.value())
            .chain(bundle.pq_inputs().iter().map(|input| *input.value())),
    )?;
    let outputs = sum_values(
        bundle
            .outputs()
            .iter()
            .map(|output| *output.value())
            .chain(bundle.pq_outputs().iter().map(|output| *output.value())),
    )?;
    let fee = inputs
        .checked_sub(outputs)
        .ok_or(SpendError::OutputsExceedInputs)?;

    let mut shown = Vec::new();
    for output in bundle.outputs() {
        let recipient = script::PubKey::parse(&script::Code(output.script_pubkey().clone()))
            .ok()
            .and_then(|script| TransparentAddress::from_script_pubkey(&script))
            .map_or_else(
                || format!("the script {}", hex::encode(output.script_pubkey())),
                |address| address.encode(network),
            );
        shown.push(ShownOutput::Payment {
            recipient,
            value: *output.value(),
        });
    }
    for output in bundle.pq_outputs() {
        let change = change_index(
            *output.format(),
            *output.scheme(),
            output.commitment(),
            spent,
        );
        shown.push(match change {
            Some(index) => ShownOutput::Change {
                index: index.to_u32(),
                value: *output.value(),
            },
            None => ShownOutput::Payment {
                recipient: pq_address(output.commitment(), network.network_type()),
                value: *output.value(),
            },
        });
    }
    Ok((shown, fee))
}

/// Reads a PCZT file.
fn read_pczt(path: &Path) -> anyhow::Result<Pczt> {
    let bytes = fs::read(path).with_context(|| format!("Reading {}", path.display()))?;
    Ok(Pczt::parse(&bytes).map_err(|error| SpendError::MalformedPczt(format!("{error:?}")))?)
}

/// Writes a PCZT to a new file. The command fails if the file exists.
fn write_pczt(pczt: Pczt, path: &Path) -> anyhow::Result<()> {
    let bytes = pczt.serialize().map_err(pczt_error("encoding the PCZT"))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Creating {}", path.display()))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    eprintln!("Wrote {}", path.display());
    Ok(())
}

#[derive(Debug, Args)]
pub(crate) struct Fund {
    /// The policy file of the threshold wallet.
    policy: PathBuf,
    /// The index of the address that receives the payment. This wallet must have shown the
    /// address with `address` first.
    #[arg(long, default_value_t = 0)]
    index: u32,
    #[command(flatten)]
    transfer: Transfer,
    /// The external BIP 44 address index of the selected P2PKH output.
    #[arg(long, default_value_t = 0)]
    transparent_index: u32,
    #[command(flatten)]
    broadcast: BroadcastArgs,
}

impl Fund {
    pub(super) async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let (network, account, seed) = self.transfer.key.load(wallet_dir)?;
        let policy = accepted_policy(&self.policy, wallet_dir)?;
        let index = shown_address_index(&policy, self.index, wallet_dir)?;
        let commitment = address_commitment(&policy, index)
            .ok_or(MultisigError::NoAddressAtIndex(self.index))?;
        let transparent_index = NonHardenedChildIndex::from_index(self.transparent_index)
            .context("Transparent address index must be smaller than 2^31")?;
        let account_key = AccountPrivKey::from_seed(&network, seed.expose_secret(), account)?;
        let mut signing_set = TransparentSigningSet::new();
        let pubkey =
            signing_set.add_key(account_key.derive_external_secret_key(transparent_index)?);
        let previous = read_transaction(&self.transfer.previous_transaction)?;
        let output_index =
            usize::try_from(self.transfer.output_index).map_err(|_| SpendError::NotLegacyOutput)?;
        let coin = previous
            .transparent_bundle()
            .and_then(|bundle| bundle.vout().get(output_index))
            .ok_or(SpendError::NotLegacyOutput)?;
        let outpoint = OutPoint::new(*previous.txid().as_ref(), self.transfer.output_index);
        // The transaction has no post-quantum input, so this signer signs nothing.
        let signer = SeedPqSigner::new(seed)?;
        self.transfer.build(
            network,
            coin.value(),
            &signing_set,
            &signer,
            |builder, value| {
                builder.add_transparent_p2pkh_input(pubkey, outpoint.clone(), coin.clone())?;
                builder.add_transparent_pq_output(pq::Output::new(
                    value,
                    pq::Scheme::BONSAI,
                    commitment,
                ));
                Ok(())
            },
        )?;
        println!(
            "Paid to the address at index {} of the threshold wallet {}: {}",
            self.index,
            policy.name(),
            address(&policy, index).ok_or(MultisigError::NoAddressAtIndex(self.index))?
        );
        self.broadcast
            .submit(&read_transaction(&self.transfer.output)?, wallet_dir)
            .await
    }
}

#[derive(Debug, Args)]
pub(crate) struct Propose {
    /// The policy file of the threshold wallet.
    policy: PathBuf,
    /// The index of the address that holds the coin.
    #[arg(long, default_value_t = 0)]
    index: u32,
    /// The binary-encoded transaction that contains the coin.
    #[arg(long)]
    previous_transaction: PathBuf,
    /// The transaction-wide index of the coin. Legacy outputs come before Bonsai outputs.
    #[arg(long)]
    output_index: u32,
    /// The legacy transparent address that receives the coin, minus the fee.
    #[arg(long)]
    address: String,
    /// The next block height on the chain where the transaction will be submitted.
    #[arg(long)]
    target_height: u32,
    /// The new PCZT file to write, for the cosigners to sign.
    #[arg(long)]
    out: PathBuf,
}

impl Propose {
    pub(super) fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let network = WalletConfig::read(wallet_dir)?.network();
        let policy = accepted_policy(&self.policy, wallet_dir)?;
        let index = address_index(&policy, self.index)?;
        let body =
            address_body(&policy, index).ok_or(MultisigError::NoAddressAtIndex(self.index))?;
        let destination = TransparentAddress::decode(&network, &self.address)
            .map_err(|_| SpendError::InvalidRecipient)?;
        let target = BlockHeight::from_u32(self.target_height);
        if !network.is_nu_active(NetworkUpgrade::Nu8, target) {
            return Err(SpendError::Nu8NotActive.into());
        }
        let previous = read_transaction(&self.previous_transaction)?;
        let coin = previous
            .transparent_bundle()
            .and_then(|bundle| {
                bundle
                    .pq_outputs()
                    .iter()
                    .enumerate()
                    .find(|(position, _)| {
                        bundle.pq_output_index(*position) == Some(self.output_index)
                    })
                    .map(|(_, coin)| coin)
            })
            .ok_or(SpendError::NotPqOutput)?;
        let outpoint = OutPoint::new(*previous.txid().as_ref(), self.output_index);
        // The record refuses a coin that does not commit to the body of this address.
        let input = PqInputInfo::from_parts(outpoint, coin.clone(), body.to_body())
            .map_err(|_| SpendError::CoinNotOfAddress(self.index))?;
        let rule = zip317::FeeRule::standard();
        let prepare = |value| -> anyhow::Result<_> {
            let mut builder = transparent_builder(network, target)?;
            builder.add_transparent_pq_input(input.clone());
            builder.add_transparent_output(&destination, value)?;
            Ok(builder)
        };
        let fee = prepare(Zatoshis::ZERO)?
            .get_fee(&rule)
            .map_err(pczt_error("calculating the fee"))?;
        let value = (coin.value() - fee)
            .filter(|amount| *amount > Zatoshis::ZERO)
            .ok_or(SpendError::CoinTooSmall)?;
        let PcztResult { pczt_parts, .. } = prepare(value)?
            .build_for_pczt(UnwrapErr(SysRng), &rule)
            .map_err(pczt_error("building the PCZT"))?;
        let created =
            Creator::build_from_parts(pczt_parts).map_err(pczt_error("creating the PCZT"))?;
        // ZIP 48 lets a cosigner sign an input only if the key-origin map of the input
        // names its seed. The map gets the origin of the key of each cosigner.
        let origins =
            input_key_origins(&policy, index).ok_or(MultisigError::NoAddressAtIndex(self.index))?;
        let coin_type = network.coin_type();
        let with_origins = Updater::new(created)
            .map_err(pczt_error("checking the new PCZT"))?
            .update_transparent_with(|mut updater| {
                // The PCZT has one post-quantum input: the coin.
                updater.update_pq_input_with(0, |mut input| {
                    origins
                        .into_iter()
                        .try_for_each(|(key, origin)| input.set_key_origin(key, origin, coin_type))
                })
            })
            .map_err(pczt_error("adding the key origins"))?
            .finish();
        let pczt = IoFinalizer::new(with_origins)
            .finalize_io(UnwrapErr(SysRng))
            .map_err(pczt_error("finalizing the inputs and outputs"))?;
        println!(
            "Spends the coin at index {} of the threshold wallet {}.\nPays {} zatoshis to {}\nFee: {} zatoshis\nSignatures required: {} of {}",
            self.index,
            policy.name(),
            value.into_u64(),
            self.address,
            fee.into_u64(),
            policy.required(),
            policy.cosigners().len(),
        );
        write_pczt(pczt, &self.out)
    }
}

#[derive(Debug, Args)]
pub(crate) struct Sign {
    #[command(flatten)]
    seed: SeedArgs,
    /// The policy file of the threshold wallet.
    policy: PathBuf,
    /// The PCZT file to sign.
    pczt: PathBuf,
    /// The new file to write: the PCZT with this cosigner's signatures.
    #[arg(long)]
    out: PathBuf,
}

impl Sign {
    pub(super) fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = self.seed.load(wallet_dir)?;
        let policy = accepted_policy(&self.policy, wallet_dir)?;
        let own = own_cosigner(&policy, &wallet.fingerprint)?;
        let pczt = read_pczt(&self.pczt)?;

        // Read the commitment and the key-origin map of each post-quantum input. The
        // Verifier role parses the transparent part, so it refuses a post-quantum coin
        // with a format or a scheme that librustzcash does not support.
        let mut inputs = Vec::new();
        Verifier::new(pczt.clone())
            .map_err(pczt_error("checking the PCZT"))?
            .with_transparent::<std::convert::Infallible, _>(|bundle| {
                inputs = bundle
                    .pq_inputs()
                    .iter()
                    .map(|input| (*input.commitment(), input.key_origins().clone()))
                    .collect();
                Ok(())
            })
            .map_err(pczt_error("reading the inputs of the PCZT"))?;
        if inputs.is_empty() {
            return Err(SpendError::NoPqInput.into());
        }

        // This wallet signs only coins of this policy. ZIP 48 gives the conditions for
        // each input:
        // - the key-origin map of the input has an entry for a key of this cosigner;
        // - the coin commits to the threshold body of the policy at the key index of
        //   that entry;
        // - this wallet's seed derives the key of that entry.
        let mut keys = CosignerKeys::new(
            wallet.seed.expose_secret(),
            wallet.network.network_type(),
            own.id().account(),
        )
        .map_err(MultisigError::from)?;
        let mut selections = Vec::with_capacity(inputs.len());
        let mut spent = Vec::with_capacity(inputs.len());
        for (position, ((commitment, key_origins), coin)) in inputs
            .iter()
            .zip(pczt.transparent().pq_inputs())
            .enumerate()
        {
            let (index, key) = own_key_of_input(
                &keys,
                &wallet.fingerprint,
                &policy,
                own,
                position,
                commitment,
                key_origins,
            )?;
            // librustzcash derives the key at the origin and compares it with `key`.
            keys.register_origins(key_origins)
                .map_err(MultisigError::from)?;
            selections.push((position, key));
            spent.push(SpentCoin {
                index,
                format: *coin.format(),
                scheme: *coin.scheme(),
                commitment: *coin.commitment(),
            });
        }

        // ZIP 48: show every output that is not change, so that the cosigner can check the
        // payment itself. The proposer is the party that this check protects against.
        let (outputs, fee) = shown_outputs(&pczt, &spent, &wallet.network)?;
        println!("This transaction:");
        for output in &outputs {
            println!("- {output}");
        }
        println!("- pays a fee of {fee} zatoshis");
        println!(
            "Check each payment. If one is wrong, delete the signed file and do not give it to the other cosigners."
        );

        let mut signer = Signer::new(pczt).map_err(pczt_error("checking the PCZT"))?;
        signer
            .sign_pq_keys(&selections, keys.pczt_signer())
            .map_err(pczt_error("signing"))?;
        println!(
            "{} signed {} input(s) of the threshold wallet {}.",
            own.name(),
            selections.len(),
            policy.name()
        );
        write_pczt(signer.finish(), &self.out)
    }
}

#[derive(Debug, Args)]
pub(crate) struct Finalize {
    /// The signed copies of one PCZT, one file from each cosigner that signed. The command
    /// merges them. One file that already holds enough signatures is also accepted.
    #[arg(required = true)]
    pczts: Vec<PathBuf>,
    /// The new file to write: the signed binary transaction.
    #[arg(long)]
    output: PathBuf,
    #[command(flatten)]
    broadcast: BroadcastArgs,
}

impl Finalize {
    pub(super) async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let mut copies = Vec::with_capacity(self.pczts.len());
        for path in &self.pczts {
            copies.push(read_pczt(path)?);
        }
        let pczt = Combiner::new(copies).combine().map_err(pczt_error(
            "merging the signed copies (are they copies of one PCZT?)",
        ))?;
        let finalized = SpendFinalizer::new(pczt)
            .finalize_spends()
            .map_err(pczt_error(
                "finalizing the spends (are enough signatures present?)",
            ))?;
        let tx = TransactionExtractor::new(finalized)
            .extract(UnwrapErr(SysRng))
            .map_err(pczt_error("extracting the transaction"))?;
        export_transaction(&tx, &self.output)?;
        println!("Transaction ID: {}", tx.txid());
        self.broadcast.submit(&tx, wallet_dir).await
    }
}

#[cfg(test)]
mod tests {
    use zcash_keys::keys::transparent::pq::PqKeyIndex;

    use std::collections::BTreeMap;

    use zcash_protocol::consensus::NetworkType;
    use zip32::{AccountId, fingerprint::SeedFingerprint};

    use super::{
        MultisigError, PUBLIC_KEY_BYTES, PcztKeyOrigin, SpendError, SpentCoin, change_index,
        check_shown, input_key_origins, own_key_of_input,
    };
    use crate::commands::wallet::bonsai::multisig::{
        CosignerKeys, address_commitment,
        messages::tests::{VECTOR, key, vector_policy},
        own_cosigner,
    };

    /// The key-origin map of one post-quantum input.
    type Origins = BTreeMap<[u8; PUBLIC_KEY_BYTES], PcztKeyOrigin>;

    /// `propose` names the key of every cosigner, and each cosigner then finds its own key
    /// of the input. A cosigner refuses an input that does not name its key, that names
    /// it twice, that is not the coin of the named address, or that names it for another
    /// key.
    #[test]
    fn a_cosigner_signs_an_input_only_by_its_own_key_origin() {
        let policy = vector_policy();
        let index = |i| PqKeyIndex::from_u32(i).unwrap();
        let commitment = |i| address_commitment(&policy, index(i)).unwrap();
        let origins = |i| input_key_origins(&policy, index(i)).unwrap();

        // The map of a coin at index 0 has one entry for the key of each cosigner there.
        let proposed = origins(0);
        assert_eq!(
            proposed.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
            VECTOR.map(|(_, _, keys, _)| *key(keys[0]).as_bytes())
        );
        let proposed = Origins::from_iter(proposed);
        assert_eq!(input_key_origins(&policy, index(2)), None);

        // Each cosigner finds its own key at index 0.
        for (seed, account, keys, _) in VECTOR {
            let fingerprint = SeedFingerprint::from_seed(&[seed; 32]).unwrap();
            let cosigner_keys = CosignerKeys::new(
                &[seed; 32],
                NetworkType::Test,
                AccountId::try_from(account).unwrap(),
            )
            .unwrap();
            let own = own_cosigner(&policy, &fingerprint).unwrap();
            // Checks an input that spends a coin of the address at index `coin`.
            let check = |coin: u32, map: &Origins| {
                own_key_of_input(
                    &cosigner_keys,
                    &fingerprint,
                    &policy,
                    own,
                    0,
                    &commitment(coin),
                    map,
                )
            };
            assert_eq!(check(0, &proposed), Ok((index(0), key(keys[0]))));

            // The coin is the address at index 1, and the origin names index 0.
            assert_eq!(check(1, &proposed), Err(SpendError::InputNotOfPolicy(0)));

            // The map has no entry for this cosigner.
            let mut without_own = proposed.clone();
            without_own.remove(key(keys[0]).as_bytes());
            assert_eq!(check(0, &without_own), Err(SpendError::NoOwnKeyOrigin(0)));
            assert_eq!(
                check(0, &Origins::new()),
                Err(SpendError::NoOwnKeyOrigin(0))
            );

            // The map names two keys of this cosigner.
            let mut with_two = proposed.clone();
            with_two.extend(
                origins(1)
                    .into_iter()
                    .filter(|(k, _)| k == key(keys[1]).as_bytes()),
            );
            assert_eq!(
                check(0, &with_two),
                Err(SpendError::SeveralOwnKeyOrigins(0))
            );

            // The origin of this cosigner is on the key of another cosigner.
            let own_origin = proposed[key(keys[0]).as_bytes()].clone();
            let (other_key, _) = proposed
                .iter()
                .find(|(k, _)| *k != key(keys[0]).as_bytes())
                .unwrap();
            let mut on_other_key = without_own.clone();
            on_other_key.insert(*other_key, own_origin);
            assert_eq!(
                check(0, &on_other_key),
                Err(SpendError::OriginKeyNotInPolicy { input: 0, index: 0 })
            );
        }
    }

    /// The format and the scheme of a Bonsai post-quantum coin.
    const FORMAT: u8 = 0;
    const SCHEME: u8 = 1;

    #[test]
    fn only_an_output_to_a_spent_coin_of_the_policy_is_change() {
        let policy = vector_policy();
        let index = |i| PqKeyIndex::from_u32(i).unwrap();
        let commitment = |i| *address_commitment(&policy, index(i)).unwrap().as_bytes();
        // The transaction spends a coin of the address at index 0.
        let spent = [SpentCoin {
            index: index(0),
            format: FORMAT,
            scheme: SCHEME,
            commitment: commitment(0),
        }];

        // An output to the address of the spent coin is change.
        assert_eq!(
            change_index(FORMAT, SCHEME, &commitment(0), &spent),
            Some(index(0))
        );
        // An output to another address of the policy is a payment. The transaction
        // spends no coin of that address.
        assert_eq!(change_index(FORMAT, SCHEME, &commitment(1), &spent), None);
        // An output with the commitment of the spent coin and another format or scheme
        // is a payment.
        assert_eq!(
            change_index(FORMAT + 1, SCHEME, &commitment(0), &spent),
            None
        );
        assert_eq!(
            change_index(FORMAT, SCHEME + 1, &commitment(0), &spent),
            None
        );
        // A transaction that spends no coin of the policy has no change.
        assert_eq!(change_index(FORMAT, SCHEME, &commitment(0), &[]), None);
    }

    #[test]
    fn fund_refuses_an_address_that_was_not_shown() {
        let index = |i| PqKeyIndex::from_u32(i).unwrap();
        assert_eq!(check_shown(&[index(0)], index(0)), Ok(index(0)));
        assert_eq!(
            check_shown(&[index(0)], index(1)),
            Err(MultisigError::AddressNotShown(1))
        );
        assert_eq!(
            check_shown(&[], index(0)),
            Err(MultisigError::AddressNotShown(0))
        );
    }
}
