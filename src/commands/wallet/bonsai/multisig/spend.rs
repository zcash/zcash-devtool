//! Payments to and from a post-quantum threshold wallet.
//!
//! - `fund` pays a legacy P2PKH coin of this wallet to an address of the threshold wallet.
//! - `propose` makes a PCZT that spends one coin of the threshold wallet. It needs no key.
//! - `sign` adds the signature of this cosigner to a copy of the PCZT.
//! - `finalize` makes the transaction when enough cosigners have signed.
//!
//! The cosigners merge their signed copies with `pczt combine`, between `sign` and
//! `finalize`. librustzcash builds, signs, combines and finalizes the PCZT; this module
//! selects the coin and the keys.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Args;
use pczt::{
    Pczt,
    roles::{
        creator::Creator, io_finalizer::IoFinalizer, signer::Signer,
        spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor, verifier::Verifier,
    },
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::ExposeSecret;
use transparent::{
    address::TransparentAddress,
    builder::{PqInputInfo, TransparentSigningSet},
    bundle::{OutPoint, pq},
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
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    value::Zatoshis,
};
use zcash_script::script;

use super::{
    CosignerKeys, MessageType, MultisigError, Policy, SeedArgs, address, address_commitment,
    keys::{address_body, pq_address},
    messages::MessageError,
    own_cosigner, read_message,
    store::ThresholdStore,
    with_store,
};
use crate::{
    commands::wallet::bonsai::{
        Transfer, export_transaction, read_transaction, transparent_builder,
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
/// ZIP 48 lets a wallet show an address only after every cosigner confirmed the policy, the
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

/// The outputs of `pczt` and its fee in zatoshis, as `sign` shows them.
///
/// ZIP 48 tells a signer to show every output that is not change as a payment. A
/// post-quantum output to an address of `policy` is change; every other output is a payment.
///
/// # Errors
///
/// - [`SpendError::ShieldedPart`] if the PCZT has a Sapling, Orchard or Ironwood part.
/// - [`SpendError::ValueOverflow`] if a sum of values is too large.
/// - [`SpendError::OutputsExceedInputs`] if the outputs spend more than the inputs.
fn shown_outputs<P: Parameters>(
    pczt: &Pczt,
    policy: &Policy,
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
        let change = (0..policy.address_count())
            .filter_map(|index| u32::try_from(index).ok().and_then(PqKeyIndex::from_u32))
            .find(|index| {
                address_commitment(policy, *index)
                    .is_some_and(|c| c.as_bytes() == output.commitment())
            });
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
}

impl Fund {
    pub(super) fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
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
        Ok(())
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
        let input = PqInputInfo::from_parts(outpoint, coin.clone(), script::Code(body.to_body()))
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
        let pczt = IoFinalizer::new(created)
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

        // Read the commitment of each post-quantum input.
        let mut commitments = Vec::new();
        Verifier::new(pczt.clone())
            .map_err(pczt_error("checking the PCZT"))?
            .with_transparent::<std::convert::Infallible, _>(|bundle| {
                commitments = bundle
                    .pq_inputs()
                    .iter()
                    .map(|input| *input.commitment())
                    .collect();
                Ok(())
            })
            .map_err(pczt_error("reading the inputs of the PCZT"))?;
        if commitments.is_empty() {
            return Err(SpendError::NoPqInput.into());
        }

        // This wallet signs only coins of this policy: each input must commit to the
        // threshold body of one address of the policy. The key that signs an input is
        // this cosigner's key at the index of that address.
        let mut keys = CosignerKeys::new(
            wallet.seed.expose_secret(),
            wallet.network.network_type(),
            own.id().account(),
        )
        .map_err(MultisigError::from)?;
        let mut selections = Vec::with_capacity(commitments.len());
        for (position, commitment) in commitments.iter().enumerate() {
            let index = (0..policy.address_count())
                .filter_map(|index| u32::try_from(index).ok().and_then(PqKeyIndex::from_u32))
                .find(|index| address_commitment(&policy, *index).as_ref() == Some(commitment))
                .ok_or(SpendError::InputNotOfPolicy(position))?;
            let key = keys.register(index).map_err(MultisigError::from)?;
            // `accept` checked that the policy holds this wallet's keys.
            if own
                .keys()
                .get(usize::try_from(index.to_u32()).map_err(|_| MessageError::IndexOutOfRange)?)
                != Some(&key)
            {
                return Err(MultisigError::KeyMismatch(index.to_u32()).into());
            }
            selections.push((position, key));
        }

        // ZIP 48: show every output that is not change, so that the cosigner can check the
        // payment itself. The proposer is the party that this check protects against.
        let (outputs, fee) = shown_outputs(&pczt, &policy, &wallet.network)?;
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
    /// The PCZT file that holds the signatures of enough cosigners. Merge the signed
    /// copies with `pczt combine` first.
    pczt: PathBuf,
    /// The new file to write: the signed binary transaction, for `bonsai broadcast`.
    #[arg(long)]
    output: PathBuf,
}

impl Finalize {
    pub(super) fn run(self) -> anyhow::Result<()> {
        let pczt = read_pczt(&self.pczt)?;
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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use zcash_keys::keys::transparent::pq::PqKeyIndex;

    use super::{MultisigError, check_shown};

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
