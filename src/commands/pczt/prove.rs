use std::path::PathBuf;

use anyhow::anyhow;
use clap::Args;
use pczt::{
    Pczt,
    roles::{prover::Prover, updater::Updater},
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::ProofGenerationKey;
use secrecy::ExposeSecret;
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt, stdin, stdout},
};
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    PoolType,
    consensus::{NetworkConstants, Parameters},
};

use crate::{config::WalletConfig, data::Network, error::Error, parse_hex, seed::Seed};

/// Builds the proving key of the Orchard circuit for a PCZT. On every branch where the
/// Ironwood pool exists, the Orchard and Ironwood bundles use one circuit, so the key also
/// proves an Ironwood bundle.
///
/// - Preconditions: none.
/// - Inputs: `raw_branch_id` is the consensus branch ID of the PCZT.
/// - Outputs: the proving key for the circuit version of that branch. An error if the
///   branch ID is unknown, or if the branch does not support Orchard.
/// - Side effects: none. Building the key takes several seconds.
pub(crate) fn orchard_proving_key(
    raw_branch_id: u32,
) -> anyhow::Result<orchard::circuit::ProvingKey> {
    let branch_id = zcash_protocol::consensus::BranchId::try_from(raw_branch_id)
        .map_err(|_| anyhow!("PCZT has an unknown consensus branch ID"))?;
    let version = zcash_primitives::transaction::components::orchard::bundle_version_for_branch(
        branch_id,
        orchard::ValuePool::Orchard,
    )
    .ok_or_else(|| anyhow!("PCZT's consensus branch {branch_id:?} does not support Orchard"))?;
    Ok(orchard::circuit::ProvingKey::build(
        version.circuit_version(),
    ))
}

// Options accepted for the `pczt prove` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// Hex encoding of the Sapling proof generation key
    #[arg(long)]
    #[arg(value_parser = parse_hex)]
    sapling_proof_generation_key: Option<std::vec::Vec<u8>>,

    /// age identity file to decrypt the seeds of the wallet with for deriving the Sapling proof generation key
    #[arg(short, long)]
    identity: Option<String>,

    /// Path to a file from which to read the PCZT. If not provided, reads from stdin.
    input: Option<PathBuf>,

    /// Path to a file to which to write the PCZT. If not provided, writes to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let mut buf = vec![];
        if let Some(input_path) = &self.input {
            File::open(input_path).await?.read_to_end(&mut buf).await?;
        } else {
            stdin().read_to_end(&mut buf).await?;
        }

        let pczt = Pczt::parse(&buf).map_err(|e| anyhow!("Failed to read PCZT: {:?}", e))?;

        // If we have Sapling spends, we need Sapling proof generation keys.
        let pczt = if !pczt.sapling().spends().is_empty() {
            enum PgkSource {
                Provided(ProofGenerationKey),
                Wallet { network: Network, seeds: Vec<Seed> },
            }

            let pkg_source = match (self.sapling_proof_generation_key, self.identity) {
                (Some(proof_generation_key), _) => {
                    if proof_generation_key.len() == 64 {
                        let ak = sapling::keys::SpendValidatingKey::temporary_zcash_from_bytes(
                            &proof_generation_key[..32],
                        )
                        .ok_or_else(|| anyhow!("Invalid Sapling proof generation key"))?;
                        let nsk = jubjub::Scalar::from_bytes(
                            &proof_generation_key[32..].try_into().unwrap(),
                        )
                        .into_option()
                        .ok_or_else(|| anyhow!("Invalid Sapling proof generation key"))?;
                        sapling::keys::ProofGenerationKey::from_parts(ak, nsk)
                            .map(PgkSource::Provided)
                            .ok_or_else(|| anyhow!("Invalid Sapling proof generation key"))
                    } else {
                        Err(anyhow!("Invalid Sapling proof generation key"))
                    }
                }
                (None, Some(identity)) => {
                    // Try to load it from the wallet config.
                    let config = WalletConfig::read(wallet_dir.as_ref())?;
                    let identities = age::IdentityFile::from_file(identity)?.into_identities()?;
                    let seeds = config
                        .decrypt_seeds(&identities)?
                        .into_iter()
                        .map(|(_, seed)| seed)
                        .collect::<Vec<_>>();
                    if seeds.is_empty() {
                        Err(anyhow!("Seed must be present to enable signing"))
                    } else {
                        Ok(PgkSource::Wallet {
                            network: config.network(),
                            seeds,
                        })
                    }
                }
                (None, None) => Err(anyhow!(
                    "Cannot create Sapling proofs without a proof generation key"
                )),
            }?;

            // The updater accepts only its own errors, so keep an error of ours here.
            let mut missing_key = None;

            // Add Sapling proof generation key.
            let pczt = Updater::new(pczt)
                .map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?
                .update_sapling_with(|mut updater| {
                    let non_dummy_spends = updater
                        .bundle()
                        .spends()
                        .iter()
                        .enumerate()
                        // Dummy spends will already have a proof generation key.
                        .filter(|(_, spend)| spend.proof_generation_key().is_none())
                        .map(|(index, spend)| {
                            (
                                index,
                                spend
                                    .zip32_derivation()
                                    .as_ref()
                                    .map(|d| (*d.seed_fingerprint(), d.derivation_path().clone())),
                                *spend.recipient(),
                            )
                        })
                        .collect::<Vec<_>>();

                    for (index, derivation, recipient) in non_dummy_spends {
                        let key = match &pkg_source {
                            PgkSource::Provided(key) => Ok(key.clone()),
                            PgkSource::Wallet { network, seeds } => {
                                proof_generation_key(network, seeds, derivation, recipient)
                            }
                        };
                        match key {
                            Ok(key) => updater.update_spend_with(index, |mut spend_updater| {
                                spend_updater.set_proof_generation_key(key)
                            })?,
                            Err(error) => {
                                missing_key = Some(error.context(format!("Sapling spend {index}")));
                                break;
                            }
                        }
                    }

                    Ok(())
                })
                .map_err(|e| anyhow!("Failed to add Sapling proof generation key: {:?}", e))?
                .finish();
            match missing_key {
                Some(error) => return Err(error),
                None => pczt,
            }
        } else {
            pczt
        };

        let prover = LocalTxProver::bundled();

        let raw_branch_id = *pczt.global().consensus_branch_id();
        let mut prover_role = Prover::new(pczt).map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?;

        // The proving key is expensive to build, so only do so when a bundle
        // actually needs a proof, and build it for the circuit version that
        // the PCZT's consensus branch requires (pre- vs post-NU6.3 circuits
        // differ) by deriving it from the PCZT's own branch ID. Orchard and
        // Ironwood share one circuit on every branch where Ironwood exists
        // (post-NU6.3), so a single key serves both bundles.
        let needs_orchard = prover_role.requires_orchard_proof();
        let needs_ironwood = prover_role.requires_ironwood_proof();
        if needs_orchard || needs_ironwood {
            let pk = orchard_proving_key(raw_branch_id)?;
            if needs_orchard {
                prover_role = prover_role
                    .create_orchard_proof(UnwrapErr(SysRng), &pk)
                    .map_err(|e| anyhow!("Failed to create Orchard proof: {:?}", e))?;
            }
            if needs_ironwood {
                prover_role = prover_role
                    .create_ironwood_proof(UnwrapErr(SysRng), &pk)
                    .map_err(|e| anyhow!("Failed to create Ironwood proof: {:?}", e))?;
            }
        }

        let pczt = prover_role
            .create_sapling_proofs(UnwrapErr(SysRng), &prover, &prover)
            .map_err(|e| anyhow!("Failed to create Sapling proofs: {:?}", e))?
            .finish();

        let pczt_bytes = pczt
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize PCZT: {:?}", e))?;
        if let Some(output_path) = &self.output {
            let mut file = File::create(output_path).await?;
            file.write_all(&pczt_bytes).await?;
            file.flush().await?;
        } else {
            let mut stdout = stdout();
            stdout.write_all(&pczt_bytes).await?;
            stdout.flush().await?;
        }

        Ok(())
    }
}

/// Derives the proof generation key for a Sapling note that a PCZT spends.
///
/// Preconditions: None.
///
/// Inputs: `network` is the network of the wallet; `seeds` are the seeds that the wallet holds;
/// `derivation` is the seed fingerprint and the ZIP 32 path that the PCZT holds for the spend;
/// `recipient` is the payment address of the note, if the PCZT holds it.
///
/// Outputs: the proof generation key of the external scope, or of the internal scope if only the
/// viewing key of that scope owns `recipient`. An error if the PCZT holds no derivation, if the
/// derivation is not that of an account of a held seed, or if the account does not own `recipient`.
///
/// Side effects: None.
fn proof_generation_key(
    network: &Network,
    seeds: &[Seed],
    derivation: Option<([u8; 32], Vec<zip32::ChildIndex>)>,
    recipient: Option<sapling::PaymentAddress>,
) -> anyhow::Result<ProofGenerationKey> {
    let (fingerprint, path) = derivation
        .ok_or_else(|| anyhow!("Missing ZIP 32 derivation path for PCZT Sapling spend"))?;
    let seed = seeds
        .iter()
        .find(|seed| seed.fingerprint().to_bytes() == fingerprint)
        .ok_or_else(|| anyhow!("The wallet does not hold the seed of this PCZT Sapling spend"))?;
    let coin_type = zip32::ChildIndex::hardened(network.network_type().coin_type());
    let account = match path[..] {
        [purpose, coin, account]
            if purpose == zip32::ChildIndex::hardened(32) && coin == coin_type =>
        {
            let index = account.index().checked_sub(1 << 31);
            index.and_then(|index| zip32::AccountId::try_from(index).ok())
        }
        _ => None,
    }
    .ok_or_else(|| anyhow!("Invalid ZIP 32 derivation path for PCZT Sapling spend"))?;

    let usk = UnifiedSpendingKey::from_seed(network, seed.bytes().expose_secret(), account)?;
    let extsk = usk
        .sapling()
        .ok_or(Error::MissingSpendingKey(PoolType::SAPLING))?;
    let owns = |key: &ProofGenerationKey| {
        recipient.is_none_or(|recipient| {
            key.to_viewing_key()
                .to_payment_address(*recipient.diversifier())
                == Some(recipient)
        })
    };
    let external = extsk.expsk().proof_generation_key();
    if owns(&external) {
        return Ok(external);
    }
    let internal = extsk
        .derive_internal()
        .ok_or(anyhow!("Cannot derive the internal Sapling spending key"))?
        .expsk()
        .proof_generation_key();
    if owns(&internal) {
        Ok(internal)
    } else {
        Err(anyhow!(
            "Neither the external nor the internal Sapling key of the account owns the spent note"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::testing::{seed, usk};

    const NETWORK: Network = Network::Test;

    fn path(account: u32) -> Vec<zip32::ChildIndex> {
        [32, NETWORK.network_type().coin_type(), account]
            .map(zip32::ChildIndex::hardened)
            .to_vec()
    }

    #[test]
    fn a_spend_is_proven_with_the_key_of_the_seed_that_it_names() {
        let seeds = [seed(1), seed(2)];
        for seed in &seeds {
            let extsk = usk(NETWORK, seed, 5).sapling().unwrap().clone();
            let internal = extsk.derive_internal().unwrap();
            for key in [extsk, internal] {
                let recipient = key.default_address().1;
                let proof_key = proof_generation_key(
                    &NETWORK,
                    &seeds,
                    Some((seed.fingerprint().to_bytes(), path(5))),
                    Some(recipient),
                )
                .unwrap();
                assert_eq!(
                    proof_key
                        .to_viewing_key()
                        .to_payment_address(*recipient.diversifier()),
                    Some(recipient)
                );
            }
        }
    }

    #[test]
    fn a_spend_without_a_key_in_the_wallet_is_an_error() {
        let seeds = [seed(1)];
        let recipient = usk(NETWORK, &seed(2), 0)
            .sapling()
            .unwrap()
            .default_address()
            .1;
        let (held, other) = (
            seed(1).fingerprint().to_bytes(),
            seed(2).fingerprint().to_bytes(),
        );
        for derivation in [
            None,
            Some((other, path(0))),
            Some((held, path(0))),
            Some((held, path(0)[..2].to_vec())),
        ] {
            assert!(proof_generation_key(&NETWORK, &seeds, derivation, Some(recipient)).is_err());
        }
    }
}
