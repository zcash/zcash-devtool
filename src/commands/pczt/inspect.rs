use std::{collections::BTreeMap, path::PathBuf};

use anyhow::anyhow;
use clap::Args;
use pczt::{
    Pczt,
    roles::{signer::Signer, verifier::Verifier},
};
use secrecy::ExposeSecret;
use tokio::{
    fs::File,
    io::{AsyncReadExt, stdin},
};

use ::transparent::sighash::SighashType;
use transparent::address::TransparentAddress;
use zcash_keys::encoding::AddressCodec;
use zcash_primitives::transaction::{
    sighash::{PrecomputedSighashData, SignableInput},
    txid::{TxIdDigester, to_txid},
};
use zcash_protocol::{
    consensus::{NetworkConstants, Parameters},
    constants::V7_TX_VERSION,
};
use zcash_script::solver;
use zip32::fingerprint::SeedFingerprint;

use crate::config::WalletConfig;

// Options accepted for the `pczt inspect` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the mnemonic phrase with (if a wallet is provided)
    #[arg(short, long)]
    identity: Option<String>,

    /// Path to a file from which to read the PCZT. If not provided, reads from stdin.
    input: Option<PathBuf>,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        // Allow the user to optionally provide the wallet dir, to inspect the PCZT in the
        // context of a wallet.
        let mut config = match (WalletConfig::read(wallet_dir.as_ref()), wallet_dir) {
            (Err(_), None) => Ok(None),
            (res, _) => res.map(Some),
        }?;

        let mut buf = vec![];
        if let Some(input_path) = &self.input {
            File::open(input_path).await?.read_to_end(&mut buf).await?;
        } else {
            stdin().read_to_end(&mut buf).await?;
        }

        let pczt = Pczt::parse(&buf).map_err(|e| anyhow!("Failed to read PCZT: {:?}", e))?;

        let seed_fp = config
            .as_mut()
            .zip(self.identity)
            .map(|(config, identity)| {
                // Decrypt the mnemonic to access the seed.
                let identities = age::IdentityFile::from_file(identity)?.into_identities()?;

                let seed = config
                    .decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
                    .ok_or(anyhow!(
                        "Identity provided for a wallet that doesn't have a seed"
                    ))?;

                SeedFingerprint::from_seed(seed.expose_secret())
                    .ok_or_else(|| anyhow!("Invalid seed length"))
                    .map(|seed_fp| {
                        (
                            seed_fp,
                            zip32::ChildIndex::hardened(
                                config.network().network_type().coin_type(),
                            ),
                        )
                    })
            })
            .transpose()?;

        let mut transparent_inputs = vec![];
        let mut transparent_outputs = vec![];
        let mut sapling_spends = vec![];
        let mut sapling_outputs = vec![];
        let mut orchard_actions = vec![];
        let mut ironwood_actions = vec![];

        let pczt = Verifier::new(pczt)
            .with_transparent(|bundle| {
                transparent_inputs = bundle
                    .inputs()
                    .iter()
                    .map(|input| {
                        (
                            *input.sighash_type(),
                            input.redeem_script().clone(),
                            input.script_pubkey().clone(),
                            *input.value(),
                            input
                                .bip32_derivation()
                                .iter()
                                .map(|(pubkey, derivation)| {
                                    (
                                        *pubkey,
                                        (
                                            *derivation.seed_fingerprint(),
                                            derivation.derivation_path().clone(),
                                        ),
                                    )
                                })
                                .collect::<BTreeMap<_, _>>(),
                            input.partial_signatures().clone(),
                        )
                    })
                    .collect();
                transparent_outputs = bundle
                    .outputs()
                    .iter()
                    .map(|output| (output.user_address().clone(), *output.value()))
                    .collect();
                Ok::<_, pczt::roles::verifier::TransparentError<()>>(())
            })
            .expect("no error")
            .with_sapling(|bundle| {
                sapling_spends = bundle.spends().iter().map(|spend| *spend.value()).collect();
                sapling_outputs = bundle
                    .outputs()
                    .iter()
                    .map(|output| {
                        (
                            output.user_address().clone(),
                            *output.value(),
                            output
                                .zip32_derivation()
                                .as_ref()
                                .zip(seed_fp.as_ref())
                                .and_then(|(derivation, (seed_fp, coin_type))| {
                                    derivation.extract_account_index(seed_fp, *coin_type)
                                }),
                        )
                    })
                    .collect();
                Ok::<_, pczt::roles::verifier::SaplingError<()>>(())
            })
            .expect("no error")
            .with_orchard(|bundle| {
                orchard_actions = bundle
                    .actions()
                    .iter()
                    .map(|action| {
                        (
                            *action.spend().value(),
                            action.output().user_address().clone(),
                            *action.output().value(),
                            action
                                .output()
                                .zip32_derivation()
                                .as_ref()
                                .zip(seed_fp.as_ref())
                                .and_then(|(derivation, (seed_fp, coin_type))| {
                                    derivation.extract_account_index(seed_fp, *coin_type)
                                }),
                        )
                    })
                    .collect();
                Ok::<_, pczt::roles::verifier::OrchardError<()>>(())
            })
            .expect("no error")
            .with_ironwood(|bundle| {
                ironwood_actions = bundle
                    .actions()
                    .iter()
                    .map(|action| {
                        (
                            *action.spend().value(),
                            action.output().user_address().clone(),
                            *action.output().value(),
                            action
                                .output()
                                .zip32_derivation()
                                .as_ref()
                                .zip(seed_fp.as_ref())
                                .and_then(|(derivation, (seed_fp, coin_type))| {
                                    derivation.extract_account_index(seed_fp, *coin_type)
                                }),
                        )
                    })
                    .collect();
                Ok::<_, pczt::roles::verifier::OrchardError<()>>(())
            })
            .expect("no error")
            .finish();

        if !pczt.transparent().inputs().is_empty() {
            println!("{} transparent inputs", pczt.transparent().inputs().len());
            for (
                index,
                (
                    hash_type,
                    redeem_script,
                    script_pubkey,
                    value,
                    bip32_derivation,
                    partial_signatures,
                ),
            ) in transparent_inputs.iter().enumerate()
            {
                println!(
                    "- {index}: {} zatoshis{}, {}",
                    value.into_u64(),
                    match (
                        &config,
                        script_pubkey
                            .refine()
                            .ok()
                            .as_ref()
                            .and_then(solver::standard)
                    ) {
                        (Some(config), Some(solver::ScriptKind::PubKeyHash { hash })) => format!(
                            " from {}",
                            TransparentAddress::PublicKeyHash(hash).encode(&config.network())
                        ),
                        (Some(config), Some(solver::ScriptKind::ScriptHash { hash })) => format!(
                            " from {}",
                            TransparentAddress::ScriptHash(hash).encode(&config.network())
                        ),
                        _ => "".into(),
                    },
                    if hash_type == &SighashType::ALL {
                        "SIGHASH_ALL"
                    } else if hash_type == &SighashType::ALL_ANYONECANPAY {
                        "SIGHASH_ALL_ANYONECANPAY"
                    } else if hash_type == &SighashType::NONE {
                        "SIGHASH_NONE"
                    } else if hash_type == &SighashType::NONE_ANYONECANPAY {
                        "SIGHASH_NONE_ANYONECANPAY"
                    } else if hash_type == &SighashType::SINGLE {
                        "SIGHASH_SINGLE"
                    } else if hash_type == &SighashType::SINGLE_ANYONECANPAY {
                        "SIGHASH_SINGLE_ANYONECANPAY"
                    } else {
                        unreachable!()
                    },
                );
                println!("  Signatures present: {}", partial_signatures.len());
                match redeem_script
                    .as_ref()
                    .unwrap_or(script_pubkey)
                    .refine()
                    .ok()
                    .as_ref()
                    .and_then(solver::standard)
                {
                    Some(script) => match script {
                        solver::ScriptKind::PubKeyHash { .. } => {
                            println!("  Pay-to-PubKey-Hash (P2PKH)");
                        }
                        solver::ScriptKind::ScriptHash { .. } => {
                            // This case should never occur; `redeem_script` is only
                            // omitted from P2PKH inputs of PCZTs, and P2SH-in-P2SH does
                            // not make sense.
                            println!("  Pay-to-Script-Hash (weird P2SH-in-P2SH)");
                        }
                        solver::ScriptKind::MultiSig { required, pubkeys } => {
                            println!("  {required}-of-{} Pay-to-MultiSig (P2MS)", pubkeys.len());
                            for pubkey in pubkeys {
                                println!("  - {}", hex::encode(&pubkey));
                                if let Ok(pubkey) = <[u8; 33]>::try_from(pubkey.as_slice()) {
                                    if let Some((_, derivation_path)) =
                                        bip32_derivation.get(&pubkey)
                                    {
                                        print!("    m");
                                        for i in derivation_path {
                                            print!(
                                                "/{}{}",
                                                i.index(),
                                                if i.is_hardened() { "'" } else { "" },
                                            );
                                        }
                                        println!();
                                    }
                                    if let Some(sig) = partial_signatures.get(&pubkey) {
                                        println!("    Signature: {}", hex::encode(sig));
                                    }
                                }
                            }
                        }
                        solver::ScriptKind::NullData { .. } => println!("  Null data (OP_RETURN)"),
                        solver::ScriptKind::PubKey { .. } => println!("  Pay-to-PubKey (P2PK)"),
                    },
                    None => println!("  Non-standard script"),
                }
            }
        }

        if !pczt.transparent().outputs().is_empty() {
            println!("{} transparent outputs", pczt.transparent().outputs().len());
            for (index, (user_address, value)) in transparent_outputs.iter().enumerate() {
                println!(
                    "- {index}: {} zatoshis{}",
                    value.into_u64(),
                    match user_address {
                        Some(addr) => format!(" to {addr}"),
                        None => "".into(),
                    }
                );
            }
        }

        if !pczt.sapling().spends().is_empty() {
            println!("{} Sapling spends", pczt.sapling().spends().len());
            for (index, value) in sapling_spends.iter().enumerate() {
                if let Some(value) = value {
                    if value.inner() == 0 {
                        println!("- {index}: Zero value (likely a dummy)");
                    } else {
                        println!("- {index}: {} zatoshis", value.inner());
                    }
                }
            }
        }

        if !pczt.sapling().outputs().is_empty() {
            println!("{} Sapling outputs", pczt.sapling().outputs().len());
            for (index, (user_address, value, account_index)) in sapling_outputs.iter().enumerate()
            {
                if let Some(value) = value {
                    if value.inner() == 0 {
                        println!("- {index}: Zero value (likely a dummy)");
                    } else {
                        println!(
                            "- {index}: {} zatoshis{}{}",
                            value.inner(),
                            match user_address {
                                Some(addr) => format!(" to {addr}"),
                                None => "".into(),
                            },
                            match account_index {
                                Some(idx) =>
                                    format!(" (change to ZIP 32 account index {})", u32::from(*idx)),
                                None => "".into(),
                            }
                        );
                    }
                } else if let Some(addr) = user_address {
                    println!("- {index}: {addr}");
                } else if let Some(idx) = account_index {
                    println!(
                        "- {index}: change to ZIP 32 account index {}",
                        u32::from(*idx)
                    );
                }
            }
        }

        // Orchard and Ironwood bundles share the same action shape, so they render
        // identically; only the pool label differs.
        print_orchard_style_actions("Orchard", &orchard_actions);
        print_orchard_style_actions("Ironwood", &ironwood_actions);

        let v7_signer = (*pczt.global().tx_version() == V7_TX_VERSION
            && !transparent_inputs.is_empty())
        .then(|| Signer::new(pczt.clone()));
        let signing_context = pczt.transparent_signing_context();
        match pczt.into_effects() {
            Err(e) => println!(
                "Not enough information to build the transaction's effects: {:?}",
                e
            ),
            Ok(tx_data) => {
                println!();

                let txid_parts = tx_data.digest(TxIdDigester, &())?;

                match to_txid(
                    tx_data.version(),
                    tx_data.consensus_branch_id(),
                    &txid_parts,
                ) {
                    Some(txid) => println!("TxID: {txid}"),
                    None => println!("TxID: not available for this transaction version"),
                }
                println!("Version: {:?}", tx_data.version());

                // V7 uses a separate digest for each input.
                if let Some(signer) = v7_signer {
                    match signer {
                        Ok(signer) => {
                            println!("Sighashes for each transparent input:");
                            for index in 0..transparent_inputs.len() {
                                match signer.transparent_sighash(index) {
                                    Ok(sighash) => println!("- {index}: {}", hex::encode(sighash)),
                                    Err(error) => println!("- {index}: unavailable ({error:?})"),
                                }
                            }
                        }
                        Err(error) => {
                            println!("Could not compute v7 transparent sighashes: {error:?}")
                        }
                    }
                } else if let Ok(context) = signing_context
                    && let Ok(sighash_data) =
                        PrecomputedSighashData::new_zip244_with_context(tx_data, &(), &context)
                {
                    let tx_data = sighash_data.tx();
                    if tx_data.sapling_bundle().is_some()
                        || tx_data.orchard_bundle().is_some()
                        || tx_data.ironwood_bundle().is_some()
                    {
                        let shielded_sighash =
                            sighash_data.signature_hash(&SignableInput::Shielded)?;
                        println!(
                            "Sighash for shielded components: {}",
                            hex::encode(shielded_sighash.as_ref())
                        );
                    }

                    if let Some(transparent_bundle) = tx_data.transparent_bundle() {
                        println!("Sighashes for each transparent input:");
                        for (index, (hash_type, redeem_script, script_pubkey, value, _, _)) in
                            transparent_inputs.into_iter().enumerate()
                        {
                            let sighash =
                                sighash_data.signature_hash(&SignableInput::Transparent(
                                    transparent::sighash::SignableInput::from_parts(
                                        transparent_bundle,
                                        hash_type,
                                        index,
                                        &redeem_script.as_ref().unwrap_or(&script_pubkey).into(), // for p2pkh, always the same as script_pubkey
                                        &script_pubkey.into(),
                                        value,
                                    )
                                    .expect("input index is within bundle bounds"),
                                ))?;

                            println!("- {index}: {}", hex::encode(sighash.as_ref()));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

/// A summary of one Orchard-shaped action: `(spend value, output user address, output
/// value, output change account index)`. Shared by the Orchard and Ironwood bundles,
/// which have identical action structure.
type OrchardActionSummary = (
    Option<orchard::value::NoteValue>,
    Option<String>,
    Option<orchard::value::NoteValue>,
    Option<zip32::AccountId>,
);

/// Prints the actions of an Orchard or Ironwood bundle under the given pool `label`.
/// Does nothing when the bundle has no actions.
fn print_orchard_style_actions(label: &str, actions: &[OrchardActionSummary]) {
    if actions.is_empty() {
        return;
    }

    println!("{} {label} actions:", actions.len());
    for (index, (spend_value, output_user_address, output_value, output_account_index)) in
        actions.iter().enumerate()
    {
        println!("- {index}:");
        if let Some(value) = spend_value {
            if value.inner() == 0 {
                println!("  - Spend: Zero value (likely a dummy)");
            } else {
                println!("  - Spend: {} zatoshis", value.inner());
            }
        }
        if let Some(value) = output_value {
            if value.inner() == 0 {
                println!("  - Output: Zero value (likely a dummy)");
            } else {
                println!(
                    "  - Output: {} zatoshis{}{}",
                    value.inner(),
                    match output_user_address {
                        Some(addr) => format!(" to {addr}"),
                        None => "".into(),
                    },
                    match output_account_index {
                        Some(idx) =>
                            format!(" (change to ZIP 32 account index {})", u32::from(*idx)),
                        None => "".into(),
                    }
                );
            }
        } else if let Some(addr) = output_user_address {
            println!("  - Output: {addr}");
        } else if let Some(idx) = output_account_index {
            println!(
                "- {index}: change to ZIP 32 account index {}",
                u32::from(*idx)
            );
        }
    }
}
