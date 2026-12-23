use std::path::PathBuf;

use anyhow::anyhow;
use clap::Args;
use pczt::{
    Pczt,
    roles::{prover::Prover, updater::Updater},
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::ProofGenerationKey;
use secrecy::{ExposeSecret, SecretVec};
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
use zip32::fingerprint::SeedFingerprint;

use crate::{config::WalletConfig, error::Error, parse_hex};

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

    /// age identity file to decrypt the mnemonic phrase with for deriving the Sapling proof generation key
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
                Wallet {
                    config: WalletConfig,
                    seed: SecretVec<u8>,
                },
            }

            impl PgkSource {
                /// Returns the proof generation key for a spent note: the one of the
                /// external scope, or of the internal scope if only that key's viewing key
                /// owns `recipient`, the payment address of the note.
                fn proof_generation_key(
                    &self,
                    derivation: Option<([u8; 32], Vec<zip32::ChildIndex>)>,
                    recipient: Option<sapling::PaymentAddress>,
                ) -> anyhow::Result<ProofGenerationKey> {
                    match self {
                        PgkSource::Provided(proof_generation_key) => {
                            Ok(proof_generation_key.clone())
                        }
                        PgkSource::Wallet { config, seed } => {
                            if let Some((seed_fingerprint, derivation_path)) = derivation {
                                let params = config.network();

                                let seed_fp = SeedFingerprint::from_seed(seed.expose_secret())
                                    .ok_or_else(|| anyhow!("Invalid seed length"))?;

                                if seed_fingerprint == seed_fp.to_bytes()
                                    && derivation_path.len() == 3
                                    && derivation_path[0] == zip32::ChildIndex::hardened(32)
                                    && derivation_path[1]
                                        == zip32::ChildIndex::hardened(
                                            params.network_type().coin_type(),
                                        )
                                {
                                    let account_index = zip32::AccountId::try_from(
                                        derivation_path[2].index() - (1 << 31),
                                    )
                                    .expect("valid");

                                    let usk = UnifiedSpendingKey::from_seed(
                                        &params,
                                        seed.expose_secret(),
                                        account_index,
                                    )?;

                                    let extsk = usk
                                        .sapling()
                                        .ok_or(Error::MissingSpendingKey(PoolType::SAPLING))?;
                                    let external = extsk.expsk().proof_generation_key();
                                    let owns = |pgk: &ProofGenerationKey| {
                                        recipient.is_none_or(|recipient| {
                                            pgk.to_viewing_key()
                                                .to_payment_address(*recipient.diversifier())
                                                == Some(recipient)
                                        })
                                    };
                                    if owns(&external) {
                                        return Ok(external);
                                    }
                                    let internal = extsk
                                        .derive_internal()
                                        .ok_or(anyhow!(
                                            "Cannot derive the internal Sapling spending key"
                                        ))?
                                        .expsk()
                                        .proof_generation_key();
                                    if owns(&internal) {
                                        Ok(internal)
                                    } else {
                                        Err(anyhow!(
                                            "Neither the external nor the internal Sapling key of the account owns the spent note"
                                        ))
                                    }
                                } else {
                                    Err(anyhow!(
                                        "Invalid ZIP 32 derivation path for PCZT Sapling spend"
                                    ))
                                }
                            } else {
                                Err(anyhow!(
                                    "Missing ZIP 32 derivation path for PCZT Sapling spend"
                                ))
                            }
                        }
                    }
                }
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
                    let mut config = WalletConfig::read(wallet_dir.as_ref())?;

                    // Decrypt the mnemonic to access the seed.
                    let identities = age::IdentityFile::from_file(identity)?.into_identities()?;

                    // Cache the seed fingerprint for matching.
                    let seed = config
                        .decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
                        .ok_or(anyhow!("Seed must be present to enable signing"))?;

                    Ok(PgkSource::Wallet { config, seed })
                }
                (None, None) => Err(anyhow!(
                    "Cannot create Sapling proofs without a proof generation key"
                )),
            }?;

            // Add Sapling proof generation key.
            Updater::new(pczt)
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

                    // Assume all non-dummy spent notes are from the same account.
                    for (index, derivation, recipient) in non_dummy_spends {
                        updater.update_spend_with(index, |mut spend_updater| {
                            spend_updater.set_proof_generation_key(
                                pkg_source
                                    .proof_generation_key(derivation, recipient)
                                    .unwrap(),
                            )
                        })?;
                    }

                    Ok(())
                })
                .map_err(|e| anyhow!("Failed to add Sapling proof generation key: {:?}", e))?
                .finish()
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
