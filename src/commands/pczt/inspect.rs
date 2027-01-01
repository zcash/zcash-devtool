use std::{collections::BTreeMap, fmt, path::PathBuf};

use anyhow::anyhow;
use clap::Args;
use pczt::{
    Pczt,
    roles::{signer::Signer, verifier::Verifier},
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, stdin},
};

use ::transparent::sighash::{SighashPolicy, SighashType};
use transparent::{address::TransparentAddress, pczt::Bip32Derivation};
use zcash_keys::{
    encoding::AddressCodec,
    keys::transparent::{extract_bip_44_fields, extract_zip_48_fields},
};
use zcash_primitives::transaction::{
    TxVersion,
    txid::{TxIdDigester, to_txid},
};
use zcash_protocol::consensus::{NetworkConstants, NetworkType, Parameters};
use zcash_script::solver;
use zip32::fingerprint::SeedFingerprint;

use crate::{config::WalletConfig, data::Network};

// Options accepted for the `pczt inspect` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the seeds of the wallet with (if a wallet is provided)
    #[arg(short, long)]
    identity: Option<String>,

    /// Path to a file from which to read the PCZT. If not provided, reads from stdin.
    input: Option<PathBuf>,

    /// The network of the PCZT: "main", "test" or "regtest" (requires the `regtest_support`
    /// feature). If unset, the command uses the network of the wallet. Without a network,
    /// the command does not compute the signature hashes.
    #[arg(short, long)]
    #[arg(value_parser = Network::parse)]
    network: Option<Network>,
}

/// The fingerprints of the seeds that the wallet holds.
struct HeldSeeds {
    fingerprints: Vec<SeedFingerprint>,
    network: NetworkType,
}

/// An account of a seed that the wallet holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnAccount {
    index: zip32::AccountId,
    /// The fingerprint of the seed, if the wallet holds several seeds.
    seed: Option<SeedFingerprint>,
}

impl fmt::Display for OwnAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZIP 32 account index {}", u32::from(self.index))?;
        match &self.seed {
            Some(fingerprint) => write!(f, " of seed {fingerprint}"),
            None => Ok(()),
        }
    }
}

impl HeldSeeds {
    /// Returns the account whose index `extract` reads for one of the seeds, if any. `extract`
    /// takes the fingerprint of a seed.
    fn account(
        &self,
        extract: impl Fn(&SeedFingerprint) -> Option<zip32::AccountId>,
    ) -> Option<OwnAccount> {
        self.fingerprints.iter().find_map(|fingerprint| {
            extract(fingerprint).map(|index| OwnAccount {
                index,
                seed: (self.fingerprints.len() > 1).then_some(*fingerprint),
            })
        })
    }

    /// Returns the account that a Sapling derivation names, if the wallet holds its seed.
    fn sapling_account(&self, derivation: &sapling::pczt::Zip32Derivation) -> Option<OwnAccount> {
        let coin_type = zip32::ChildIndex::hardened(self.network.coin_type());
        self.account(|fingerprint| derivation.extract_account_index(fingerprint, coin_type))
    }

    /// Returns the account that an Orchard or Ironwood derivation names, if the wallet holds its
    /// seed.
    fn orchard_account(&self, derivation: &orchard::pczt::Zip32Derivation) -> Option<OwnAccount> {
        let coin_type = zip32::ChildIndex::hardened(self.network.coin_type());
        self.account(|fingerprint| derivation.extract_account_index(fingerprint, coin_type))
    }

    /// Returns the account that the BIP 44 or ZIP 48 derivation of a transparent key names, if the
    /// wallet holds its seed.
    fn transparent_account(&self, derivation: &Bip32Derivation) -> Option<OwnAccount> {
        let coin_type =
            bip32::ChildNumber(self.network.coin_type() | bip32::ChildNumber::HARDENED_FLAG);
        self.account(|fingerprint| {
            extract_bip_44_fields(derivation, fingerprint, coin_type)
                .map(|(account, _, _)| account)
                .or_else(|| {
                    extract_zip_48_fields(derivation, fingerprint, coin_type)
                        .map(|(account, _, _)| account)
                })
        })
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        // Allow the user to optionally provide the wallet dir, to inspect the PCZT in the
        // context of a wallet.
        let config = match (WalletConfig::read(wallet_dir.as_ref()), wallet_dir) {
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

        let held = config
            .as_ref()
            .zip(self.identity)
            .map(|(config, identity)| {
                let identities = age::IdentityFile::from_file(identity)?.into_identities()?;
                let seeds = config.decrypt_seeds(&identities)?;
                if seeds.is_empty() {
                    return Err(anyhow!(
                        "Identity provided for a wallet that doesn't have a seed"
                    ));
                }
                Ok(HeldSeeds {
                    fingerprints: seeds.iter().map(|(_, seed)| *seed.fingerprint()).collect(),
                    network: config.network().network_type(),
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
            .map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?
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
                            held.as_ref()
                                .into_iter()
                                .flat_map(|held| {
                                    input.bip32_derivation().values().filter_map(|derivation| {
                                        held.transparent_account(derivation)
                                    })
                                })
                                .collect::<Vec<_>>(),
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
                sapling_spends = bundle
                    .spends()
                    .iter()
                    .map(|spend| {
                        (
                            *spend.value(),
                            spend
                                .zip32_derivation()
                                .as_ref()
                                .zip(held.as_ref())
                                .and_then(|(derivation, held)| held.sapling_account(derivation)),
                        )
                    })
                    .collect();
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
                                .zip(held.as_ref())
                                .and_then(|(derivation, held)| held.sapling_account(derivation)),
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
                            action
                                .spend()
                                .zip32_derivation()
                                .as_ref()
                                .zip(held.as_ref())
                                .and_then(|(derivation, held)| held.orchard_account(derivation)),
                            action.output().user_address().clone(),
                            *action.output().value(),
                            action
                                .output()
                                .zip32_derivation()
                                .as_ref()
                                .zip(held.as_ref())
                                .and_then(|(derivation, held)| held.orchard_account(derivation)),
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
                            action
                                .spend()
                                .zip32_derivation()
                                .as_ref()
                                .zip(held.as_ref())
                                .and_then(|(derivation, held)| held.orchard_account(derivation)),
                            action.output().user_address().clone(),
                            *action.output().value(),
                            action
                                .output()
                                .zip32_derivation()
                                .as_ref()
                                .zip(held.as_ref())
                                .and_then(|(derivation, held)| held.orchard_account(derivation)),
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
                    accounts,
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
                for account in accounts {
                    println!("  Key of {account}");
                }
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
            for (index, (value, account)) in sapling_spends.iter().enumerate() {
                if let Some(text) = spend_text(value.map(|value| value.inner()), account) {
                    println!("- {index}: {text}");
                }
            }
        }

        if !pczt.sapling().outputs().is_empty() {
            println!("{} Sapling outputs", pczt.sapling().outputs().len());
            for (index, (user_address, value, account)) in sapling_outputs.iter().enumerate() {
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
                            match account {
                                Some(account) => format!(" (change to {account})"),
                                None => "".into(),
                            }
                        );
                    }
                } else if let Some(addr) = user_address {
                    println!("- {index}: {addr}");
                } else if let Some(account) = account {
                    println!("- {index}: change to {account}");
                }
            }
        }

        // Orchard and Ironwood bundles share the same action shape, so they render
        // identically; only the pool label differs.
        print_orchard_style_actions("Orchard", &orchard_actions);
        print_orchard_style_actions("Ironwood", &ironwood_actions);

        let network = self
            .network
            .as_ref()
            .map(Parameters::network_type)
            .or_else(|| {
                config
                    .as_ref()
                    .map(|config| config.network().network_type())
            });
        print_transaction_digests(pczt, transparent_inputs.len(), network)
    }
}

fn print_transaction_digests(
    pczt: Pczt,
    transparent_input_count: usize,
    network: Option<NetworkType>,
) -> anyhow::Result<()> {
    let tx_data = match pczt.clone().into_effects() {
        Ok(tx_data) => tx_data,
        Err(error) => {
            println!("Not enough information to build the transaction's effects: {error:?}");
            return Ok(());
        }
    };
    let version = tx_data.version();
    let digests = tx_data.digest(TxIdDigester, &())?;
    println!();
    match to_txid(version, tx_data.consensus_branch_id(), &digests) {
        Some(txid) => println!("TxID: {txid}"),
        None => println!("TxID: not available for this transaction version"),
    }
    println!("Version: {version:?}");

    let has_shared_shielded_sighash = matches!(version, TxVersion::V5 | TxVersion::V6)
        && (tx_data.sapling_bundle().is_some()
            || tx_data.orchard_bundle().is_some()
            || tx_data.ironwood_bundle().is_some());
    if !has_shared_shielded_sighash && transparent_input_count == 0 {
        return Ok(());
    }
    let Some(network) = network else {
        println!("Could not compute signature hashes: pass --network, or inspect with a wallet");
        return Ok(());
    };
    let signer = match Signer::new(pczt, network) {
        // Inspection can display all supported legacy hash types. The signer still
        // enforces SIGHASH_ALL for v7, and signature import keeps its stricter policy.
        Ok(signer) => signer.with_transparent_sighash_policy(SighashPolicy::ANY),
        Err(error) => {
            println!("Could not compute signature hashes: {error:?}");
            return Ok(());
        }
    };
    if has_shared_shielded_sighash {
        let sighash = signer
            .shielded_sighash()
            .map_err(|error| anyhow!("{error:?}"))?;
        println!("Sighash for shielded components: {}", hex::encode(sighash));
    }
    if transparent_input_count != 0 {
        println!("Sighashes for each transparent input:");
        for index in 0..transparent_input_count {
            match signer.transparent_sighash(index) {
                Ok(sighash) => println!("- {index}: {}", hex::encode(sighash)),
                Err(error) => println!("- {index}: unavailable ({error:?})"),
            }
        }
    }
    Ok(())
}

/// Returns the text that describes a shielded spend by its value in zatoshis and its account.
/// Returns `None` if both are unknown.
fn spend_text(value: Option<u64>, account: &Option<OwnAccount>) -> Option<String> {
    match (value, account) {
        (Some(0), _) => Some("Zero value (likely a dummy)".to_owned()),
        (Some(value), Some(account)) => Some(format!("{value} zatoshis from {account}")),
        (Some(value), None) => Some(format!("{value} zatoshis")),
        (None, Some(account)) => Some(format!("from {account}")),
        (None, None) => None,
    }
}

/// A summary of one Orchard-shaped action: `(spend value, spend account, output user address,
/// output value, output change account)`. Shared by the Orchard and Ironwood bundles,
/// which have identical action structure.
type OrchardActionSummary = (
    Option<orchard::value::NoteValue>,
    Option<OwnAccount>,
    Option<String>,
    Option<orchard::value::NoteValue>,
    Option<OwnAccount>,
);

/// Prints the actions of an Orchard or Ironwood bundle under the given pool `label`.
/// Does nothing when the bundle has no actions.
fn print_orchard_style_actions(label: &str, actions: &[OrchardActionSummary]) {
    if actions.is_empty() {
        return;
    }

    println!("{} {label} actions:", actions.len());
    for (index, (spend_value, spend_account, output_user_address, output_value, output_account)) in
        actions.iter().enumerate()
    {
        println!("- {index}:");
        if let Some(text) = spend_text(spend_value.map(|value| value.inner()), spend_account) {
            println!("  - Spend: {text}");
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
                    match output_account {
                        Some(account) => format!(" (change to {account})"),
                        None => "".into(),
                    }
                );
            }
        } else if let Some(addr) = output_user_address {
            println!("  - Output: {addr}");
        } else if let Some(account) = output_account {
            println!("  - Output: change to {account}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::testing::seed;

    const HARDENED: u32 = 1 << 31;

    /// The text for each derivation of account 0 of `of`, in a wallet that holds `held`.
    fn texts(held: &[u8], of: u8) -> Vec<Option<String>> {
        let network = NetworkType::Test;
        let held = HeldSeeds {
            fingerprints: held.iter().map(|byte| *seed(*byte).fingerprint()).collect(),
            network,
        };
        let fingerprint = seed(of).fingerprint().to_bytes();
        let coin_type = network.coin_type() | HARDENED;
        let shielded = vec![32 | HARDENED, coin_type, HARDENED];
        let transparent = [
            vec![44 | HARDENED, coin_type, HARDENED, 0, 0],
            vec![48 | HARDENED, coin_type, HARDENED, 133_000 | HARDENED, 0, 0],
        ]
        .map(|path| held.transparent_account(&Bip32Derivation::parse(fingerprint, path).unwrap()));
        let sapling = sapling::pczt::Zip32Derivation::parse(fingerprint, shielded.clone()).unwrap();
        let orchard = orchard::pczt::Zip32Derivation::parse(fingerprint, shielded).unwrap();
        transparent
            .into_iter()
            .chain([
                held.sapling_account(&sapling),
                held.orchard_account(&orchard),
            ])
            .map(|account| account.map(|account| account.to_string()))
            .collect()
    }

    #[test]
    fn accounts_with_the_same_index_are_told_apart_by_their_seeds() {
        let text = |byte| {
            let fingerprint = *seed(byte).fingerprint();
            Some(format!("ZIP 32 account index 0 of seed {fingerprint}"))
        };
        assert_ne!(text(1), text(2));
        assert_eq!(texts(&[1, 2], 1), vec![text(1); 4]);
        assert_eq!(texts(&[1, 2], 2), vec![text(2); 4]);
        assert_eq!(texts(&[1, 2], 3), vec![None; 4]);
    }

    #[test]
    fn the_account_of_a_single_seed_is_named_by_its_index() {
        let text = Some("ZIP 32 account index 0".to_owned());
        assert_eq!(texts(&[1], 1), vec![text; 4]);
    }

    #[test]
    fn the_account_of_a_spend_is_named_without_its_value() {
        let account = Some(OwnAccount {
            index: zip32::AccountId::ZERO,
            seed: None,
        });
        assert_eq!(
            spend_text(None, &account).as_deref(),
            Some("from ZIP 32 account index 0")
        );
        assert_eq!(
            spend_text(Some(5), &account).as_deref(),
            Some("5 zatoshis from ZIP 32 account index 0")
        );
        assert_eq!(spend_text(Some(5), &None).as_deref(), Some("5 zatoshis"));
        assert_eq!(spend_text(None, &None), None);
    }
}
