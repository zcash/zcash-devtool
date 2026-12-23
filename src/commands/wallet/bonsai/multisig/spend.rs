//! Payments to and from a post-quantum threshold wallet.
//!
//! - `propose` makes a PCZT that spends the coins of one address of the threshold wallet.
//!   It needs no key. It asks a lightwallet server for the unspent coins of the address,
//!   and gives each input a key origin for the key of each cosigner. With `--value`, it
//!   pays that value and returns the change to the same address of the threshold wallet.
//!   It pays a legacy transparent address, or a Unified Address. A payment to the Orchard
//!   receiver of a Unified Address enters the Ironwood pool, and `propose` creates the
//!   proof of the Ironwood part.
//! - `sign` adds the signature of this cosigner to a copy of the PCZT. It finds its key of
//!   each input by the key origin that names this wallet's seed. It shows the payments
//!   and the fee, and it signs and writes the signed copy only after the user confirms.
//!   Before it shows an Ironwood payment, it checks the value and the recipient of the
//!   payment against the commitments of the Ironwood action.
//! - `finalize` merges the signed copies and makes the transaction when enough cosigners
//!   have signed. It writes the transaction to a file. With `--broadcast` it also submits
//!   it to a lightwallet server; without it, `bonsai broadcast` submits the file.
//!
//! No command of this module pays to the threshold wallet, other than the change of
//! `propose`: `wallet send` pays to its address, like to any address. This module cannot spend with `wallet send`, because the wallet crates of
//! librustzcash do not yet track the coins of a threshold wallet (zcash/librustzcash#3662).
//! librustzcash builds, signs, combines and finalizes the PCZT; this module selects the
//! coins and the keys.

use std::collections::BTreeMap;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Args;
use pczt::{
    Pczt,
    roles::{
        combiner::Combiner, creator::Creator, io_finalizer::IoFinalizer, prover::Prover,
        signer::Signer, spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor,
        updater::Updater, verifier::Verifier,
    },
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::ExposeSecret;
use transparent::{
    address::TransparentAddress,
    builder::PqInputInfo,
    bundle::{
        OutPoint,
        pq::{
            self,
            bonsai::{PUBLIC_KEY_BYTES, PublicKey},
        },
    },
    pczt::PqKeyOrigin as PcztKeyOrigin,
};
use zcash_address::ZcashAddress;
use zcash_client_backend::proto::service;
use zcash_keys::{
    address::{Address, UnifiedAddress},
    encoding::AddressCodec,
    keys::transparent::pq::PqKeyIndex,
};
use zcash_primitives::transaction::{Transaction, builder::PcztResult, fees::zip317};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkConstants, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_script::script;
use zip32::fingerprint::SeedFingerprint;

use super::{
    CosignerKeys, MessageType, MultisigError, Policy, SeedArgs, WalletSeed, address,
    address_commitment,
    keys::{address_body, pczt_key_origin, pq_address},
    messages::Cosigner,
    own_cosigner, read_message,
    store::ThresholdStore,
    with_store,
};
use crate::{
    commands::{
        pczt::prove::orchard_proving_key,
        wallet::bonsai::{
            BroadcastArgs, SpendDestination, bonsai_builder, check_dust_outputs,
            export_transaction, spend_destination,
        },
    },
    config::WalletConfig,
    data::Network,
    remote::ConnectionArgs,
};

/// A failure of a payment command of a threshold wallet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum SpendError {
    /// The server reports no unspent coin at the address at the given index of the policy.
    #[error("the server reports no unspent coin at the address at index {0} of this policy")]
    NoCoinAtAddress(u32),
    /// The server is on another network than the wallet.
    #[error("the server reports a different network than the network of this wallet")]
    ServerNetworkMismatch,
    /// The server reported a chain height or a coin that cannot exist: a transaction ID
    /// that is not 32 bytes, or a height, an output index or a value out of range.
    #[error("the server reported a chain height or a coin that is not valid")]
    MalformedServerCoin,
    /// A coin does not belong to the address at the given index of the policy.
    #[error("a coin is not a coin of the address at index {0} of this policy")]
    CoinNotOfAddress(u32),
    /// NU8 is not active at the target height.
    #[error("NU8 is not active at the target height")]
    Nu8NotActive,
    /// The coins cannot pay the fee and leave a positive payment.
    #[error("the coins cannot pay the fee and leave a positive payment")]
    CoinTooSmall,
    /// The value to pay is zero, or more than the maximum amount of money.
    #[error("the value to pay must be a positive number of zatoshis, at most 21 million ZEC")]
    InvalidPaymentValue,
    /// The coins of the address cannot pay the requested value and the fee.
    #[error(
        "the coins hold {available} zatoshis, which cannot pay {payment} zatoshis and a fee of {fee} zatoshis"
    )]
    InsufficientFunds {
        /// The value of all unspent coins of the address, in zatoshis.
        available: u64,
        /// The value that the user asked to pay, in zatoshis.
        payment: u64,
        /// The fee of the transaction with a change output, in zatoshis.
        fee: u64,
    },
    /// The file is not a PCZT.
    #[error("the file is not a PCZT: {0}")]
    MalformedPczt(String),
    /// The PCZT has no post-quantum input.
    #[error("the PCZT has no post-quantum input")]
    NoPqInput,
    /// The PCZT has a Sapling or Orchard part. `sign` cannot show it, so it does not sign.
    #[error(
        "the PCZT has a Sapling or Orchard part, which this command cannot show; it does not sign"
    )]
    ShieldedPart,
    /// An action of the Ironwood part spends a note of non-zero value, or does not state
    /// the value of its spent note. `sign` shows only payments into Ironwood, so it does
    /// not sign.
    #[error(
        "Ironwood action {0} spends a note of non-zero or unstated value; this wallet does not sign it"
    )]
    IronwoodSpend(usize),
    /// The value or the recipient that an Ironwood action states does not match the
    /// commitments of the action, or the PCZT omits them.
    #[error(
        "the value or the recipient of Ironwood action {action} does not match its commitments ({reason}); this wallet does not sign it"
    )]
    IronwoodUnverified {
        /// The position of the action in the Ironwood part.
        action: usize,
        /// The check that failed, as the orchard crate reports it.
        reason: String,
    },
    /// The user-facing address of an Ironwood output is not a Unified Address whose
    /// Orchard receiver is the recipient of the output.
    #[error(
        "the address that the PCZT shows for Ironwood action {0} is not the recipient of the output; this wallet does not sign it"
    )]
    IronwoodAddressMismatch(usize),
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
    /// The standard input is not a terminal and `--yes` is absent, so `sign` cannot ask
    /// for a confirmation.
    #[error(
        "the standard input is not a terminal, so this command cannot ask whether to sign; check the payments above, then run it again with --yes"
    )]
    NotATerminal,
    /// The answer to the confirmation question could not be read.
    #[error("reading the answer failed: {0}")]
    AnswerUnreadable(String),
    /// The user did not answer yes to the confirmation question.
    #[error("you did not confirm the payments; nothing was signed and no file was written")]
    NotConfirmed,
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
/// `None` if `sign` shows the output as a payment.
///
/// - Inputs: the format, the scheme and the commitment of the output. `spent` holds the
///   coins of the policy that the transaction spends.
/// - Outputs: the key index of the spent coin whose format, scheme and commitment equal
///   those of the output, or `None` if no spent coin matches.
///
/// This rule is devtool's own conservative choice, stricter than ZIP 48. ZIP 48 also lets
/// a signer present an output to any other address of the policy as change, when an input
/// spends a coin of the policy. Devtool shows such an output as a payment, with its
/// address and amount.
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

/// The Ironwood payments of `pczt`, after a check of each one against the commitments of
/// its action.
///
/// - Preconditions: none.
/// - Inputs: `pczt` is the PCZT to sign, on `network`.
/// - Outputs: the payments with a non-zero value. An Ironwood output of zero value moves
///   no money, so the list omits it. [`SpendError::IronwoodSpend`] if an action spends a
///   note of non-zero or unstated value. [`SpendError::IronwoodUnverified`] if the value
///   commitment of an action does not match the stated values, or if the note commitment
///   of its output does not match the stated recipient and value.
///   [`SpendError::IronwoodAddressMismatch`] if the user-facing address of an output is
///   not a Unified Address whose Orchard receiver is the recipient. [`SpendError::Pczt`]
///   if librustzcash cannot read the Ironwood part.
/// - Side effects: none.
///
/// Without a user-facing address, the payment shows a Unified Address with the Orchard
/// receiver of the output alone.
fn ironwood_payments<P: Parameters>(
    pczt: &Pczt,
    network: &P,
) -> Result<Vec<ShownOutput>, SpendError> {
    if pczt.ironwood().actions().is_empty() {
        return Ok(Vec::new());
    }
    let mut payments = Ok(Vec::new());
    Verifier::new(pczt.clone())
        .map_err(pczt_error("checking the PCZT"))?
        .with_ironwood::<std::convert::Infallible, _>(|bundle| {
            payments = bundle
                .actions()
                .iter()
                .enumerate()
                .map(|(position, action)| ironwood_payment(position, action, network))
                .filter_map(Result::transpose)
                .collect();
            Ok(())
        })
        .map_err(pczt_error("reading the Ironwood part"))?;
    payments
}

/// The payment of one Ironwood action, after the checks that [`ironwood_payments`] lists.
///
/// - Preconditions: none.
/// - Inputs: `position` is the position of `action` in the Ironwood part.
/// - Outputs: `None` if the output has zero value, or the payment. The errors of
///   [`ironwood_payments`] for this action.
/// - Side effects: none.
fn ironwood_payment<P: Parameters>(
    position: usize,
    action: &orchard::pczt::Action,
    network: &P,
) -> Result<Option<ShownOutput>, SpendError> {
    if action.spend().value().map(|v| v.inner()) != Some(0) {
        return Err(SpendError::IronwoodSpend(position));
    }
    let unverified = |error: orchard::pczt::VerifyError| SpendError::IronwoodUnverified {
        action: position,
        reason: format!("{error:?}"),
    };
    action.verify_cv_net().map_err(unverified)?;
    action
        .output()
        .verify_note_commitment(action.spend())
        .map_err(unverified)?;
    // Both checks passed, so the PCZT states the recipient and the value.
    let (Some(recipient), Some(value)) = (action.output().recipient(), action.output().value())
    else {
        return Err(unverified(orchard::pczt::VerifyError::MissingValue));
    };
    if value.inner() == 0 {
        return Ok(None);
    }
    let shown = match action.output().user_address() {
        Some(encoded) => {
            let names_recipient = ZcashAddress::try_from_encoded(encoded)
                .ok()
                .and_then(|address| {
                    address
                        .convert_if_network::<Address>(network.network_type())
                        .ok()
                })
                .is_some_and(|address| match address {
                    Address::Unified(ua) => ua.orchard() == Some(recipient),
                    _ => false,
                });
            if !names_recipient {
                return Err(SpendError::IronwoodAddressMismatch(position));
            }
            encoded.clone()
        }
        None => UnifiedAddress::from_receivers(Some(*recipient), None, None, None, None)
            .map(|ua| ua.encode(network))
            .ok_or(SpendError::IronwoodAddressMismatch(position))?,
    };
    Ok(Some(ShownOutput::Payment {
        recipient: format!("{shown} (Ironwood)"),
        value: value.inner(),
    }))
}

/// The outputs of `pczt` and its fee in zatoshis, as `sign` shows them.
///
/// ZIP 48 tells a signer to show every output that is not change as a payment.
/// [`change_index`] says which post-quantum outputs are change. `spent` holds the coins of
/// the policy that the PCZT spends. [`ironwood_payments`] checks and lists the Ironwood
/// payments.
///
/// # Errors
///
/// - [`SpendError::ShieldedPart`] if the PCZT has a Sapling or Orchard part.
/// - The errors of [`ironwood_payments`].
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
    {
        return Err(SpendError::ShieldedPart);
    }
    let ironwood = ironwood_payments(pczt, network)?;
    let bundle = pczt.transparent();
    let inputs = sum_values(
        bundle
            .inputs()
            .iter()
            .map(|input| *input.value())
            .chain(bundle.pq_inputs().iter().map(|input| *input.value())),
    )?;
    // Every Ironwood spend has zero value, so the Ironwood payments are the value that
    // enters the Ironwood pool.
    let outputs = sum_values(
        bundle
            .outputs()
            .iter()
            .map(|output| *output.value())
            .chain(bundle.pq_outputs().iter().map(|output| *output.value()))
            .chain(ironwood.iter().map(|payment| match payment {
                ShownOutput::Payment { value, .. } | ShownOutput::Change { value, .. } => *value,
            })),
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
    shown.extend(ironwood);
    Ok((shown, fee))
}

/// Reads a PCZT file.
pub(super) fn read_pczt(path: &Path) -> anyhow::Result<Pczt> {
    let bytes = fs::read(path).with_context(|| format!("Reading {}", path.display()))?;
    Ok(Pczt::parse(&bytes).map_err(|error| SpendError::MalformedPczt(format!("{error:?}")))?)
}

/// Writes a PCZT to a new file. The command fails if the file exists.
pub(super) fn write_pczt(pczt: Pczt, path: &Path) -> anyhow::Result<()> {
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
pub(crate) struct Propose {
    /// The policy file of the threshold wallet.
    policy: PathBuf,
    /// The index of the address that holds the coins.
    #[arg(long, default_value_t = 0)]
    index: u32,
    /// The address that receives the payment: a legacy transparent address, or a Unified
    /// Address. A payment to a Unified Address goes to its Orchard receiver, and enters the
    /// Ironwood pool. Without an Orchard receiver, it goes to the legacy transparent receiver.
    #[arg(long)]
    address: String,
    /// Allow a payment to the legacy transparent receiver of a Unified Address that has a
    /// Sapling receiver and no Orchard receiver. A Bonsai input cannot pay a Sapling
    /// receiver.
    #[arg(long)]
    allow_transparent_fallback: bool,
    /// The value in zatoshis to pay to the address. The change goes back to the address
    /// of the threshold wallet at `--index`. Without this option, the address receives
    /// the value of all coins, minus the fee.
    #[arg(long, value_parser = parse_payment_value)]
    value: Option<Zatoshis>,
    /// The new PCZT file to write, for the cosigners to sign.
    #[arg(long)]
    out: PathBuf,
    /// The server that reports the unspent coins of the address and the chain height.
    #[command(flatten)]
    connection: ConnectionArgs,
}

/// Reads the `--value` option of `propose`.
///
/// - Inputs: `text` is a decimal number of zatoshis.
/// - Outputs: the value. [`SpendError::InvalidPaymentValue`] if `text` is not a number,
///   if the number is zero, or if it is more than the maximum amount of money.
/// - Side effects: none.
fn parse_payment_value(text: &str) -> Result<Zatoshis, SpendError> {
    text.parse::<u64>()
        .ok()
        .and_then(|value| Zatoshis::from_u64(value).ok())
        .filter(|value| *value > Zatoshis::ZERO)
        .ok_or(SpendError::InvalidPaymentValue)
}

/// The recipient of a payment that `propose` makes.
struct Recipient {
    /// The output that receives the payment.
    destination: SpendDestination,
    /// The expiry height of the Unified Address, if the address has one.
    expiry: Option<BlockHeight>,
    /// The address as the user gave it. `sign` shows it for an Ironwood payment.
    encoded: String,
}

/// The value that `propose` pays to the recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaymentAmount {
    /// The value of all coins, minus the fee. The transaction has no change.
    AllCoins,
    /// This value. The rest of the coins, minus the fee, returns to the spent address as
    /// change.
    Exactly(Zatoshis),
}

/// One unspent coin of an address of a threshold wallet, as a lightwallet server reports
/// it.
///
/// - Outputs: the outpoint and the value of the coin. [`SpendError::MalformedServerCoin`]
///   if the transaction ID is not 32 bytes, or if the output index or the value is
///   negative or too large.
fn server_coin(reply: &service::GetAddressUtxosReply) -> Result<(OutPoint, Zatoshis), SpendError> {
    let txid: [u8; 32] = reply.txid[..]
        .try_into()
        .map_err(|_| SpendError::MalformedServerCoin)?;
    let index = u32::try_from(reply.index).map_err(|_| SpendError::MalformedServerCoin)?;
    let value = Zatoshis::from_nonnegative_i64(reply.value_zat)
        .map_err(|_| SpendError::MalformedServerCoin)?;
    Ok((OutPoint::new(txid, index), value))
}

/// A PCZT that `propose` makes, with the amounts that it prints.
struct Proposal {
    /// The PCZT, with the key origins of every cosigner on every input.
    pczt: Pczt,
    /// The value of all coins that the PCZT spends.
    total: Zatoshis,
    /// The value that the PCZT pays to the recipient.
    payment: Zatoshis,
    /// The fee of the transaction.
    fee: Zatoshis,
}

impl Proposal {
    /// The value that the PCZT returns to the spent address as change. Zero means that
    /// the PCZT has no change output.
    fn change(&self) -> Zatoshis {
        (self.total - self.payment)
            .and_then(|rest| rest - self.fee)
            .unwrap_or(Zatoshis::ZERO)
    }
}

/// Builds the PCZT that spends `coins` and pays `recipient`, with the fee of ZIP 317.
///
/// - Preconditions: none.
/// - Inputs: `coins` holds the outpoint and the value of each coin to spend. Each coin
///   is a coin of the address at `index` of `policy`. `target` is the height of the block
///   that the transaction is for, on `network`. `amount` is the value to pay to
///   `recipient`. With [`PaymentAmount::Exactly`], the PCZT returns the rest of the
///   coins, minus the fee, to the address at `index` of `policy`. It has no change output
///   if the rest is zero. For an Ironwood recipient, the PCZT holds the proof of the
///   Ironwood part, and the output holds the address that the user gave.
/// - Outputs: the PCZT, with a key origin for the key of each cosigner on every input,
///   and its amounts. [`SpendError::ValueOverflow`] if the sum of the coins is too large.
///   [`SpendError::CoinTooSmall`] if the coins cannot pay the fee and a positive payment
///   for [`PaymentAmount::AllCoins`]. [`SpendError::InsufficientFunds`] if the coins
///   cannot pay the value and the fee for [`PaymentAmount::Exactly`]. An error if the
///   payment or the change is below the dust minimum that Zebra relays.
///   [`SpendError::Pczt`] if librustzcash refuses a step.
/// - Side effects: none. For an Ironwood recipient, building the proving key and the proof
///   takes several seconds.
fn build_proposal(
    network: Network,
    target: BlockHeight,
    policy: &Policy,
    index: PqKeyIndex,
    coins: &[(OutPoint, Zatoshis)],
    recipient: &Recipient,
    amount: PaymentAmount,
) -> anyhow::Result<Proposal> {
    let body =
        address_body(policy, index).ok_or(MultisigError::NoAddressAtIndex(index.to_u32()))?;
    let commitment = body.commitment();
    let mut inputs = Vec::with_capacity(coins.len());
    let mut total = Zatoshis::ZERO;
    for (outpoint, value) in coins {
        total = (total + *value).ok_or(SpendError::ValueOverflow)?;
        let coin = pq::Output::new(*value, pq::Scheme::BONSAI, commitment);
        // The record refuses a coin that does not commit to the body of this address.
        inputs.push(
            PqInputInfo::from_parts(outpoint.clone(), coin, body.to_body())
                .map_err(|_| SpendError::CoinNotOfAddress(index.to_u32()))?,
        );
    }

    let rule = zip317::FeeRule::standard();
    let ironwood = matches!(recipient.destination, SpendDestination::Ironwood(_));
    let prepare = |payment, change: Option<Zatoshis>| -> anyhow::Result<_> {
        let mut builder = bonsai_builder(network, target, recipient.expiry, ironwood)?;
        for input in &inputs {
            builder.add_transparent_pq_input(input.clone());
        }
        match &recipient.destination {
            SpendDestination::Transparent(address) => {
                builder.add_transparent_output(address, payment)?;
            }
            SpendDestination::Ironwood(address) => {
                builder.add_ironwood_output::<zip317::FeeError>(
                    None,
                    *address,
                    payment,
                    MemoBytes::empty(),
                )?;
            }
        }
        if let Some(change) = change {
            builder.add_transparent_pq_output(pq::Output::new(
                change,
                pq::Scheme::BONSAI,
                commitment,
            ));
        }
        Ok(builder)
    };
    let fee_of = |change| -> anyhow::Result<Zatoshis> {
        Ok(prepare(Zatoshis::ZERO, change)?
            .get_fee(&rule)
            .map_err(pczt_error("calculating the fee"))?)
    };
    let (payment, change, fee) = match amount {
        PaymentAmount::AllCoins => {
            let fee = fee_of(None)?;
            let payment = (total - fee)
                .filter(|payment| *payment > Zatoshis::ZERO)
                .ok_or(SpendError::CoinTooSmall)?;
            (payment, None, fee)
        }
        PaymentAmount::Exactly(payment) => {
            // The fee with a change output is at least the fee without one. If the
            // change is zero, the PCZT omits the change output and pays this fee.
            let fee = fee_of(Some(Zatoshis::ZERO))?;
            let change = (total - payment).and_then(|rest| rest - fee).ok_or(
                SpendError::InsufficientFunds {
                    available: total.into_u64(),
                    payment: payment.into_u64(),
                    fee: fee.into_u64(),
                },
            )?;
            (payment, Some(change).filter(|c| *c > Zatoshis::ZERO), fee)
        }
    };
    let builder = prepare(payment, change)?;
    check_dust_outputs(&builder)?;
    let PcztResult { pczt_parts, .. } = builder
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .map_err(pczt_error("building the PCZT"))?;
    let created = Creator::build_from_parts(pczt_parts).map_err(pczt_error("creating the PCZT"))?;
    // ZIP 48 lets a cosigner sign an input only if the key-origin map of the input
    // names its seed. The map of each input gets the origin of the key of each
    // cosigner. Every input spends a coin of the same address, so the origins are the
    // same.
    let origins =
        input_key_origins(policy, index).ok_or(MultisigError::NoAddressAtIndex(index.to_u32()))?;
    let coin_type = network.coin_type();
    let with_origins = Updater::new(created)
        .map_err(pczt_error("checking the new PCZT"))?
        .update_transparent_with(|mut updater| {
            (0..inputs.len()).try_for_each(|position| {
                updater.update_pq_input_with(position, |mut input| {
                    origins
                        .iter()
                        .cloned()
                        .try_for_each(|(key, origin)| input.set_key_origin(key, origin, coin_type))
                })
            })
        })
        .map_err(pczt_error("adding the key origins"))?
        .finish();
    let updated = match &recipient.destination {
        SpendDestination::Transparent(_) => with_origins,
        SpendDestination::Ironwood(address) => {
            with_user_address(with_origins, address, payment, &recipient.encoded)?
        }
    };
    let finalized = IoFinalizer::new(updated)
        .finalize_io(UnwrapErr(SysRng))
        .map_err(pczt_error("finalizing the inputs and outputs"))?;
    let pczt = if ironwood {
        let branch_id = *finalized.global().consensus_branch_id();
        let proving_key = orchard_proving_key(branch_id)?;
        Prover::new(finalized)
            .map_err(pczt_error("checking the PCZT before proving"))?
            .create_ironwood_proof(UnwrapErr(SysRng), &proving_key)
            .map_err(pczt_error("creating the Ironwood proof"))?
            .finish()
    } else {
        finalized
    };
    Ok(Proposal {
        pczt,
        total,
        payment,
        fee,
    })
}

/// Records `encoded` as the user-facing address of the Ironwood output that pays `value`
/// to `address`.
///
/// - Preconditions: none.
/// - Inputs: `pczt` holds an Ironwood output of `value` to `address`. `encoded` is the
///   address as the user gave it.
/// - Outputs: the PCZT with the user-facing address on that output.
///   [`SpendError::Pczt`] if the PCZT has no such output, or if librustzcash refuses the
///   update.
/// - Side effects: none.
fn with_user_address(
    pczt: Pczt,
    address: &orchard::Address,
    value: Zatoshis,
    encoded: &str,
) -> Result<Pczt, SpendError> {
    let mut position = None;
    let pczt = Verifier::new(pczt)
        .map_err(pczt_error("checking the new PCZT"))?
        .with_ironwood::<std::convert::Infallible, _>(|bundle| {
            position = bundle.actions().iter().position(|action| {
                action.output().recipient().as_ref() == Some(address)
                    && action.output().value().map(|v| v.inner()) == Some(value.into_u64())
            });
            Ok(())
        })
        .map_err(pczt_error("reading the Ironwood part"))?
        .finish();
    let position = position.ok_or(SpendError::Pczt {
        step: "finding the Ironwood payment",
        reason: "no Ironwood output pays the recipient".to_owned(),
    })?;
    Ok(Updater::new(pczt)
        .map_err(pczt_error("checking the new PCZT"))?
        .update_ironwood_with(|mut updater| {
            updater.update_action_with(position, |mut action| {
                action.set_output_user_address(encoded.to_owned());
                Ok(())
            })
        })
        .map_err(pczt_error("adding the address of the Ironwood payment"))?
        .finish())
}

impl Propose {
    /// Makes the PCZT that spends every unspent coin of one address of the threshold
    /// wallet, and pays to a legacy address.
    ///
    /// - Inputs: the accepted policy, the address index, the value to pay, and the server
    ///   that reports the coins of the address and the chain height. The command needs no
    ///   key. Without a value, the PCZT pays all coins minus the fee. With a value, the
    ///   PCZT returns the rest, minus the fee, to the same address as change.
    /// - Outputs: the PCZT file, with a key origin for the key of each cosigner on every
    ///   input.
    /// - Trust in the server: the server gives the outpoint and the value of each coin.
    ///   The wallet computes the commitment of each coin from the policy. A signature
    ///   commits to the value of the coin that it spends, so a value that the server
    ///   states wrongly gives a transaction that the network refuses.
    pub(super) async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let network = WalletConfig::read(wallet_dir)?.network();
        let policy = accepted_policy(&self.policy, wallet_dir)?;
        let index = address_index(&policy, self.index)?;
        let group_address =
            address(&policy, index).ok_or(MultisigError::NoAddressAtIndex(self.index))?;

        let mut client = self.connection.connect(network, wallet_dir).await?;
        let info = client
            .get_lightd_info(service::Empty {})
            .await?
            .into_inner();
        if info.chain_name != network.name() {
            return Err(SpendError::ServerNetworkMismatch.into());
        }
        // The transaction is for the block after the tip of the server.
        let target = u32::try_from(info.block_height)
            .ok()
            .and_then(|height| height.checked_add(1))
            .map(BlockHeight::from_u32)
            .ok_or(SpendError::MalformedServerCoin)?;
        if !network.is_nu_active(NetworkUpgrade::Nu8, target) {
            return Err(SpendError::Nu8NotActive.into());
        }
        let (destination, expiry) = spend_destination(
            network,
            &self.address,
            target,
            self.allow_transparent_fallback,
        )?;
        let recipient = Recipient {
            destination,
            expiry,
            encoded: self.address.clone(),
        };
        let reported = client
            .get_address_utxos(service::GetAddressUtxosArg {
                addresses: vec![group_address],
                start_height: 0,
                max_entries: 0,
            })
            .await?
            .into_inner()
            .address_utxos;
        if reported.is_empty() {
            return Err(SpendError::NoCoinAtAddress(self.index).into());
        }
        let coins = reported
            .iter()
            .map(server_coin)
            .collect::<Result<Vec<_>, _>>()?;
        let amount = self
            .value
            .map_or(PaymentAmount::AllCoins, PaymentAmount::Exactly);
        let proposal = build_proposal(network, target, &policy, index, &coins, &recipient, amount)?;
        println!(
            "Spends {} coin(s) with {} zatoshis at index {} of the threshold wallet {}.\nPays {} zatoshis to {}",
            coins.len(),
            proposal.total.into_u64(),
            self.index,
            policy.name(),
            proposal.payment.into_u64(),
            self.address,
        );
        let change = proposal.change();
        if change > Zatoshis::ZERO {
            println!(
                "Returns {} zatoshis to the address at index {} (change)",
                change.into_u64(),
                self.index,
            );
        }
        println!(
            "Fee: {} zatoshis\nSignatures required: {} of {}",
            proposal.fee.into_u64(),
            policy.required(),
            policy.cosigners().len(),
        );
        write_pczt(proposal.pczt, &self.out)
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
    /// Sign without asking. Without this option, the command asks whether to sign after
    /// it shows the payments and the fee, and it refuses to sign when the standard input
    /// is not a terminal.
    #[arg(long)]
    yes: bool,
}

/// How `sign` obtains the user's confirmation of the payments that it showed.
pub(crate) trait Confirmation {
    /// Returns whether the user confirms `question`. Any answer other than yes is a no.
    fn confirm(&mut self, question: &str) -> Result<bool, SpendError>;
}

/// The confirmation that `--yes` gives in advance.
struct ConfirmedInAdvance;

impl Confirmation for ConfirmedInAdvance {
    fn confirm(&mut self, _question: &str) -> Result<bool, SpendError> {
        Ok(true)
    }
}

/// Asks the user on the terminal, with [`ask`] on the standard input and output.
struct TerminalConfirmation;

impl Confirmation for TerminalConfirmation {
    fn confirm(&mut self, question: &str) -> Result<bool, SpendError> {
        let stdin = std::io::stdin();
        ask(
            stdin.is_terminal(),
            &mut stdin.lock(),
            &mut std::io::stdout(),
            question,
        )
    }
}

/// Asks `question` on `output` and reads one line of answer from `input`. `y` and `yes`,
/// in any case, confirm; every other answer, an empty line and the end of the input do
/// not.
///
/// - Inputs: `input_is_terminal` tells whether a person types `input`.
/// - Outputs: whether the user confirmed. [`SpendError::NotATerminal`] if
///   `input_is_terminal` is false, so that a script without `--yes` stops instead of
///   waiting for an answer. [`SpendError::AnswerUnreadable`] if writing the question or
///   reading the answer fails.
/// - Side effects: writes the question to `output` and reads a line from `input`, only if
///   `input_is_terminal` is true.
fn ask(
    input_is_terminal: bool,
    input: &mut impl std::io::BufRead,
    output: &mut impl Write,
    question: &str,
) -> Result<bool, SpendError> {
    if !input_is_terminal {
        return Err(SpendError::NotATerminal);
    }
    let unreadable = |error: std::io::Error| SpendError::AnswerUnreadable(error.to_string());
    write!(output, "{question} [y/N] ").map_err(unreadable)?;
    output.flush().map_err(unreadable)?;
    let mut answer = String::new();
    input.read_line(&mut answer).map_err(unreadable)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

impl Sign {
    pub(super) fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let wallet = self.seed.load(wallet_dir)?;
        let policy = accepted_policy(&self.policy, wallet_dir)?;
        let pczt = read_pczt(&self.pczt)?;
        if self.yes {
            sign_to_file(&wallet, &policy, pczt, &mut ConfirmedInAdvance, &self.out)
        } else {
            sign_to_file(&wallet, &policy, pczt, &mut TerminalConfirmation, &self.out)
        }
    }
}

/// Signs `pczt` with the keys of this cosigner, after the user confirms the payments, and
/// writes the signed copy to `out`.
///
/// - Inputs: `wallet` holds the seed of this cosigner, and `policy` is a policy that the
///   wallet accepted. `confirmation` obtains the user's answer.
/// - Outputs: an error if an input or an output of the PCZT fails a check of ZIP 48, if
///   the user does not confirm ([`SpendError::NotConfirmed`]), if `confirmation` cannot
///   ask, or if `out` exists.
/// - Side effects: prints the outputs and the fee, asks through `confirmation`, and
///   creates `out` only after the user confirmed.
fn sign_to_file(
    wallet: &WalletSeed,
    policy: &Policy,
    pczt: Pczt,
    confirmation: &mut impl Confirmation,
    out: &Path,
) -> anyhow::Result<()> {
    let own = own_cosigner(policy, &wallet.fingerprint)?;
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
            policy,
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
    if !confirmation.confirm("Sign this transaction?")? {
        return Err(SpendError::NotConfirmed.into());
    }

    let mut signer = Signer::new(pczt, wallet.network.network_type())
        .map_err(pczt_error("checking the PCZT"))?;
    signer
        .sign_pq_keys(&selections, keys.pczt_signer())
        .map_err(pczt_error("signing"))?;
    println!(
        "{} signed {} input(s) of the threshold wallet {}.",
        own.name(),
        selections.len(),
        policy.name()
    );
    write_pczt(signer.finish(), out)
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

/// Merges the signed copies of one PCZT and makes the transaction.
///
/// - Outputs: the transaction. [`SpendError::Pczt`] if the copies are not copies of one
///   PCZT, if an input has fewer signatures than its threshold, or if librustzcash refuses
///   another step.
/// - Side effects: none.
fn finalize_copies(copies: Vec<Pczt>) -> Result<Transaction, SpendError> {
    let pczt = Combiner::new(copies).combine().map_err(pczt_error(
        "merging the signed copies (are they copies of one PCZT?)",
    ))?;
    let finalized = SpendFinalizer::new(pczt)
        .finalize_spends()
        .map_err(pczt_error(
            "finalizing the spends (are enough signatures present?)",
        ))?;
    TransactionExtractor::new(finalized)
        .extract(UnwrapErr(SysRng))
        .map_err(pczt_error("extracting the transaction"))
}

impl Finalize {
    pub(super) async fn run(self, wallet_dir: Option<&String>) -> anyhow::Result<()> {
        let mut copies = Vec::with_capacity(self.pczts.len());
        for path in &self.pczts {
            copies.push(read_pczt(path)?);
        }
        let tx = finalize_copies(copies)?;
        export_transaction(&tx, &self.output)?;
        println!("Transaction ID: {}", tx.txid());
        self.broadcast.submit(&tx, wallet_dir).await
    }
}

#[cfg(test)]
mod tests {
    use zcash_keys::keys::transparent::pq::PqKeyIndex;

    use std::collections::BTreeMap;

    use pczt::Pczt;
    use secrecy::SecretVec;
    use transparent::address::TransparentAddress;
    use zcash_keys::encoding::AddressCodec;
    use zcash_protocol::consensus::{NetworkType, NetworkUpgrade, Parameters};
    use zip32::{AccountId, fingerprint::SeedFingerprint};

    use super::{
        Confirmation, ConfirmedInAdvance, OutPoint, PUBLIC_KEY_BYTES, PaymentAmount, PcztKeyOrigin,
        Recipient, ShownOutput, SpendDestination, SpendError, SpentCoin, UnifiedAddress, Updater,
        Zatoshis, ask, build_proposal, change_index, finalize_copies, input_key_origins,
        own_key_of_input, parse_payment_value, read_pczt, server_coin, service, shown_outputs,
        sign_to_file,
    };
    use crate::commands::wallet::bonsai::multisig::{
        CosignerKeys, Policy, WalletSeed, address_commitment,
        messages::{
            CosignerId, KeyBatch, Name,
            tests::{VECTOR, key, vector_policy},
        },
        own_cosigner,
    };
    use crate::data::Network;

    /// The Testnet wallet whose seed is 32 copies of `seed_byte`.
    fn wallet(seed_byte: u8) -> WalletSeed {
        let seed = [seed_byte; 32];
        WalletSeed {
            network: Network::Test,
            account: AccountId::ZERO,
            fingerprint: SeedFingerprint::from_seed(&seed).unwrap(),
            seed: SecretVec::new(seed.to_vec()),
        }
    }

    /// The legacy address that the test proposals pay to.
    const RECIPIENT: TransparentAddress = TransparentAddress::PublicKeyHash([7; 20]);

    /// [`RECIPIENT`] as the recipient of a proposal.
    fn transparent_recipient() -> Recipient {
        Recipient {
            destination: SpendDestination::Transparent(RECIPIENT),
            expiry: None,
            encoded: RECIPIENT.encode(&Network::Test),
        }
    }

    /// An Orchard address, and a Unified Address on Testnet that holds it.
    fn orchard_recipient(seed_byte: u8) -> (orchard::Address, String) {
        let key = orchard::keys::SpendingKey::from_bytes([seed_byte; 32]).unwrap();
        let address = orchard::keys::FullViewingKey::from(&key)
            .address_at(0u32, orchard::keys::Scope::External);
        let encoded = UnifiedAddress::from_receivers(Some(address), None, None, None, None)
            .unwrap()
            .encode(&Network::Test);
        (address, encoded)
    }

    /// The coins that a PCZT spends, as `sign` records them: each one at index 0 of the
    /// policy.
    fn spent_at_index_0(pczt: &Pczt) -> Vec<SpentCoin> {
        pczt.transparent()
            .pq_inputs()
            .iter()
            .map(|input| SpentCoin {
                index: PqKeyIndex::ZERO,
                format: *input.format(),
                scheme: *input.scheme(),
                commitment: *input.commitment(),
            })
            .collect()
    }

    /// A PCZT that spends one coin of 1 ZEC at the address at index 0 of `policy` to
    /// [`RECIPIENT`], on Testnet at the activation height of NU8.
    fn proposal(policy: &Policy) -> Pczt {
        let target = Network::Test
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap();
        let coin = (
            OutPoint::new([5; 32], 1),
            Zatoshis::const_from_u64(100_000_000),
        );
        build_proposal(
            Network::Test,
            target,
            policy,
            PqKeyIndex::ZERO,
            &[coin],
            &transparent_recipient(),
            PaymentAmount::AllCoins,
        )
        .unwrap()
        .pczt
    }

    /// A confirmation that gives a fixed answer, and records the questions.
    struct Answer {
        answer: Result<bool, SpendError>,
        asked: usize,
    }

    impl Answer {
        fn new(answer: Result<bool, SpendError>) -> Self {
            Self { answer, asked: 0 }
        }
    }

    impl Confirmation for Answer {
        fn confirm(&mut self, _question: &str) -> Result<bool, SpendError> {
            self.asked += 1;
            self.answer.clone()
        }
    }

    /// The error of `result`, as a [`SpendError`].
    fn spend_error(result: anyhow::Result<()>) -> SpendError {
        result
            .unwrap_err()
            .downcast::<SpendError>()
            .expect("a SpendError")
    }

    #[test]
    fn sign_writes_a_file_only_after_a_confirmation() {
        let policy = vector_policy();
        let pczt = proposal(&policy);
        let alice = wallet(VECTOR[0].0);
        let directory = tempfile::tempdir().unwrap();
        let out = directory.path().join("signed.pczt");

        // The user answers no, or the standard input is not a terminal.
        for refusal in [Ok(false), Err(SpendError::NotATerminal)] {
            let expected = match &refusal {
                Ok(_) => SpendError::NotConfirmed,
                Err(error) => error.clone(),
            };
            let mut answer = Answer::new(refusal);
            assert_eq!(
                spend_error(sign_to_file(
                    &alice,
                    &policy,
                    pczt.clone(),
                    &mut answer,
                    &out
                )),
                expected
            );
            assert_eq!(answer.asked, 1);
            assert!(!out.exists());
        }

        let mut answer = Answer::new(Ok(true));
        sign_to_file(&alice, &policy, pczt, &mut answer, &out).unwrap();
        assert_eq!(answer.asked, 1);
        assert!(out.exists());
    }

    /// A Testnet policy of `required` of `count` cosigners. Cosigner `i` has the seed of 32
    /// bytes `i + 1` and one key, at index 0 of multisig account 0.
    fn derived_policy(required: u8, count: u8) -> Policy {
        let batches = (1..=count)
            .map(|seed_byte| {
                let seed = [seed_byte; 32];
                let key = CosignerKeys::new(&seed, NetworkType::Test, AccountId::ZERO)
                    .unwrap()
                    .public_key(PqKeyIndex::ZERO)
                    .unwrap();
                KeyBatch::new(
                    NetworkType::Test,
                    Name::new(format!("C{seed_byte}")).unwrap(),
                    CosignerId::new(SeedFingerprint::from_seed(&seed).unwrap(), AccountId::ZERO),
                    PqKeyIndex::ZERO,
                    vec![key],
                )
                .unwrap()
            })
            .collect();
        Policy::from_batches(Name::new("Treasury".into()).unwrap(), required, batches).unwrap()
    }

    /// Runs a `required`-of-`count` spend from `propose`, through `sign` by every
    /// cosigner, to `finalize`. Checks that `required - 1` signatures make no transaction,
    /// and that `required` or `count` signatures make a transaction. librustzcash verifies
    /// the input of that transaction with the script rules of ZIP 273 when it extracts it.
    fn check_k_of_n_spend(required: u8, count: u8) {
        let policy = derived_policy(required, count);
        let pczt = proposal(&policy);
        let directory = tempfile::tempdir().unwrap();
        let signed: Vec<Pczt> = (1..=count)
            .map(|seed_byte| {
                let out = directory.path().join(format!("{seed_byte}.pczt"));
                sign_to_file(
                    &wallet(seed_byte),
                    &policy,
                    pczt.clone(),
                    &mut ConfirmedInAdvance,
                    &out,
                )
                .unwrap();
                read_pczt(&out).unwrap()
            })
            .collect();
        let k = usize::from(required);

        // k - 1 signatures, with the unsigned PCZT so that there is at least one copy.
        let too_few: Vec<Pczt> = std::iter::once(pczt.clone())
            .chain(signed[..k - 1].iter().cloned())
            .collect();
        assert!(
            matches!(
                finalize_copies(too_few),
                Err(SpendError::Pczt { step, .. }) if step.starts_with("finalizing the spends")
            ),
            "{required}-of-{count}"
        );

        // k signatures, and all n.
        for copies in [&signed[..k], &signed[..]] {
            let tx = finalize_copies(copies.to_vec())
                .unwrap_or_else(|error| panic!("{required}-of-{count}: {error}"));
            let bundle = tx.transparent_bundle().unwrap();
            assert_eq!(bundle.pq_inputs().len(), 1);
            assert_eq!(bundle.vout().len(), 1);
            assert_eq!(bundle.vout()[0].recipient_address(), Some(RECIPIENT));
        }
    }

    #[test]
    fn a_2_of_3_spend_to_ironwood_signs_and_finalizes() {
        let policy = derived_policy(2, 3);
        let target = Network::Test
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap();
        let coin = (
            OutPoint::new([5; 32], 1),
            Zatoshis::const_from_u64(100_000_000),
        );
        let (orchard_address, encoded) = orchard_recipient(7);
        let pczt = build_proposal(
            Network::Test,
            target,
            &policy,
            PqKeyIndex::ZERO,
            &[coin],
            &Recipient {
                destination: SpendDestination::Ironwood(orchard_address),
                expiry: None,
                encoded,
            },
            PaymentAmount::AllCoins,
        )
        .unwrap()
        .pczt;
        let directory = tempfile::tempdir().unwrap();
        let signed: Vec<Pczt> = (1..=2)
            .map(|seed_byte| {
                let out = directory.path().join(format!("{seed_byte}.pczt"));
                sign_to_file(
                    &wallet(seed_byte),
                    &policy,
                    pczt.clone(),
                    &mut ConfirmedInAdvance,
                    &out,
                )
                .unwrap();
                read_pczt(&out).unwrap()
            })
            .collect();
        let tx = finalize_copies(signed).unwrap();
        assert!(tx.transparent_bundle().unwrap().vout().is_empty());
        assert!(tx.ironwood_bundle().is_some());
    }

    #[test]
    fn a_1_of_2_spend_needs_1_signature() {
        check_k_of_n_spend(1, 2);
    }

    #[test]
    fn a_3_of_3_spend_needs_3_signatures() {
        check_k_of_n_spend(3, 3);
    }

    /// The largest policy, with a threshold that is pushed with two bytes. The test signs
    /// 20 times; in a debug build it takes about a minute and a half.
    #[test]
    fn a_17_of_20_spend_needs_17_signatures() {
        check_k_of_n_spend(17, 20);
    }

    #[test]
    fn the_terminal_question_defaults_to_no() {
        let answer_to = |typed: &str| {
            let mut shown = Vec::new();
            let answer = ask(true, &mut typed.as_bytes(), &mut shown, "Sign?");
            assert_eq!(String::from_utf8(shown).unwrap(), "Sign? [y/N] ");
            answer
        };
        for yes in ["y\n", "Y\n", "yes\n", " YES \n"] {
            assert_eq!(answer_to(yes), Ok(true), "{yes:?}");
        }
        for no in ["\n", "", "n\n", "no\n", "ye\n", "y es\n", "sure\n"] {
            assert_eq!(answer_to(no), Ok(false), "{no:?}");
        }
        // Without a terminal, nothing is asked and nothing is read.
        let mut shown = Vec::new();
        let mut typed: &[u8] = b"y\n";
        assert_eq!(
            ask(false, &mut typed, &mut shown, "Sign?"),
            Err(SpendError::NotATerminal)
        );
        assert!(shown.is_empty());
        assert_eq!(typed, b"y\n");
    }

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
    fn a_coin_from_the_server_is_read_or_refused() {
        let reply = |txid: Vec<u8>, index: i32, value_zat: i64| service::GetAddressUtxosReply {
            address: String::new(),
            txid,
            index,
            script: vec![],
            value_zat,
            height: 7,
            ..Default::default()
        };
        let (outpoint, value) = server_coin(&reply(vec![9; 32], 3, 50_000)).unwrap();
        assert_eq!(outpoint, OutPoint::new([9; 32], 3));
        assert_eq!(value, Zatoshis::const_from_u64(50_000));
        // A transaction ID that is not 32 bytes, a negative index and a negative value.
        for malformed in [
            reply(vec![9; 31], 0, 1),
            reply(vec![9; 32], -1, 1),
            reply(vec![9; 32], 0, -1),
        ] {
            assert_eq!(
                server_coin(&malformed),
                Err(SpendError::MalformedServerCoin)
            );
        }
    }

    #[test]
    fn a_proposal_with_a_value_returns_the_rest_to_the_spent_address_as_change() {
        let policy = vector_policy();
        let target = Network::Test
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap();
        let coin = (
            OutPoint::new([5; 32], 1),
            Zatoshis::const_from_u64(100_000_000),
        );
        let payment = Zatoshis::const_from_u64(30_000_000);
        let proposal = build_proposal(
            Network::Test,
            target,
            &policy,
            PqKeyIndex::ZERO,
            &[coin],
            &transparent_recipient(),
            PaymentAmount::Exactly(payment),
        )
        .unwrap();
        assert_eq!(proposal.payment, payment);
        let change = proposal.change();
        assert_eq!(
            change.into_u64(),
            100_000_000 - 30_000_000 - proposal.fee.into_u64()
        );

        // `sign` shows the payment, and shows the output to the spent address as change.
        let spent = spent_at_index_0(&proposal.pczt);
        let (outputs, fee) = shown_outputs(&proposal.pczt, &spent, &Network::Test).unwrap();
        assert_eq!(fee, proposal.fee.into_u64());
        assert_eq!(outputs.len(), 2);
        assert!(outputs.contains(&ShownOutput::Payment {
            recipient: RECIPIENT.encode(&Network::Test),
            value: payment.into_u64(),
        }));
        assert!(outputs.contains(&ShownOutput::Change {
            index: 0,
            value: change.into_u64(),
        }));
    }

    #[test]
    fn a_proposal_for_more_than_the_coins_minus_the_fee_is_refused() {
        let policy = vector_policy();
        let target = Network::Test
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap();
        let coin = (
            OutPoint::new([5; 32], 1),
            Zatoshis::const_from_u64(100_000_000),
        );
        let error = build_proposal(
            Network::Test,
            target,
            &policy,
            PqKeyIndex::ZERO,
            &[coin],
            &transparent_recipient(),
            PaymentAmount::Exactly(Zatoshis::const_from_u64(100_000_000)),
        )
        .err()
        .expect("an error")
        .downcast::<SpendError>()
        .expect("a SpendError");
        assert!(matches!(
            error,
            SpendError::InsufficientFunds {
                available: 100_000_000,
                payment: 100_000_000,
                ..
            }
        ));
    }

    #[test]
    fn a_proposal_with_a_dust_payment_or_dust_change_is_refused() {
        let policy = vector_policy();
        let target = Network::Test
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap();
        let total = 100_000_000;
        let coin = (OutPoint::new([5; 32], 1), Zatoshis::const_from_u64(total));
        let propose = |payment| {
            build_proposal(
                Network::Test,
                target,
                &policy,
                PqKeyIndex::ZERO,
                std::slice::from_ref(&coin),
                &transparent_recipient(),
                PaymentAmount::Exactly(Zatoshis::const_from_u64(payment)),
            )
        };
        // A payment of 53 zatoshis to a P2PKH address is below its minimum of 54.
        let error = propose(53).err().expect("an error").to_string();
        assert!(error.contains("is dust"), "{error}");
        // A change of 1 zatoshi is below the minimum of a post-quantum output.
        let fee = propose(30_000_000).unwrap().fee.into_u64();
        let error = propose(total - fee - 1)
            .err()
            .expect("an error")
            .to_string();
        assert!(error.contains("is dust"), "{error}");
    }

    #[test]
    fn a_payment_value_is_a_positive_number_of_zatoshis() {
        assert_eq!(
            parse_payment_value("30000000"),
            Ok(Zatoshis::const_from_u64(30_000_000))
        );
        for invalid in ["0", "-1", "1.5", "", "2100000000000001"] {
            assert_eq!(
                parse_payment_value(invalid),
                Err(SpendError::InvalidPaymentValue)
            );
        }
    }

    #[test]
    fn a_proposal_to_a_unified_address_pays_its_orchard_receiver_in_ironwood() {
        let policy = vector_policy();
        let target = Network::Test
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap();
        let coin = (
            OutPoint::new([5; 32], 1),
            Zatoshis::const_from_u64(100_000_000),
        );
        let (orchard_address, encoded) = orchard_recipient(7);
        let payment = Zatoshis::const_from_u64(30_000_000);
        let proposal = build_proposal(
            Network::Test,
            target,
            &policy,
            PqKeyIndex::ZERO,
            &[coin],
            &Recipient {
                destination: SpendDestination::Ironwood(orchard_address),
                expiry: None,
                encoded: encoded.clone(),
            },
            PaymentAmount::Exactly(payment),
        )
        .unwrap();
        assert!(proposal.pczt.transparent().outputs().is_empty());
        assert!(!proposal.pczt.ironwood().actions().is_empty());
        assert!(proposal.pczt.ironwood().zkproof().is_some());

        // `sign` shows the Ironwood payment with the address that the user gave, the
        // change, and a fee that counts the value that enters Ironwood.
        let spent = spent_at_index_0(&proposal.pczt);
        let (outputs, fee) = shown_outputs(&proposal.pczt, &spent, &Network::Test).unwrap();
        assert_eq!(fee, proposal.fee.into_u64());
        assert_eq!(outputs.len(), 2);
        assert!(outputs.contains(&ShownOutput::Payment {
            recipient: format!("{encoded} (Ironwood)"),
            value: payment.into_u64(),
        }));
        assert!(outputs.contains(&ShownOutput::Change {
            index: 0,
            value: proposal.change().into_u64(),
        }));

        // `sign` refuses a PCZT that shows another address for the payment.
        let (_, other) = orchard_recipient(8);
        let position = proposal
            .pczt
            .ironwood()
            .actions()
            .iter()
            .position(|action| action.output().user_address().is_some())
            .unwrap();
        let relabelled = Updater::new(proposal.pczt)
            .unwrap()
            .update_ironwood_with(|mut updater| {
                updater.update_action_with(position, |mut action| {
                    action.set_output_user_address(other);
                    Ok(())
                })
            })
            .unwrap()
            .finish();
        assert_eq!(
            shown_outputs(&relabelled, &spent, &Network::Test),
            Err(SpendError::IronwoodAddressMismatch(position))
        );
    }
}
