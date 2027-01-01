use std::{collections::BTreeMap, convert::Infallible, path::PathBuf};

use anyhow::anyhow;
use clap::Args;
use pczt::{
    Pczt,
    roles::{signer::Signer, verifier::Verifier},
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::ExposeSecret;
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt, stdin, stdout},
};
use transparent::bundle::pq::bonsai::PublicKey;

use zcash_keys::keys::UnifiedSpendingKey;
use zcash_keys::keys::{
    transparent::{
        NonHardenedChildIndex, TransparentKeyScope, extract_bip_44_fields, extract_zip_48_fields,
        zip48,
    },
    zip273::KeyOrigin,
};
use zcash_protocol::{
    PoolType,
    consensus::{NetworkConstants, Parameters},
};
use zip32::fingerprint::SeedFingerprint;

use crate::{config::WalletConfig, data::Network, error::Error, pq_keys::PqKeys, seed::Seed};

// Options accepted for the `pczt sign` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the seeds of the wallet with
    #[arg(short, long)]
    identity: String,

    /// Path to a file from which to read the PCZT. If not provided, reads from stdin.
    input: Option<PathBuf>,

    /// Path to a file to which to write the PCZT. If not provided, writes to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let mut buf = vec![];
        if let Some(input_path) = &self.input {
            File::open(input_path).await?.read_to_end(&mut buf).await?;
        } else {
            stdin().read_to_end(&mut buf).await?;
        }

        let pczt = Pczt::parse(&buf).map_err(|e| anyhow!("Failed to read PCZT: {:?}", e))?;

        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;
        let seeds = config
            .decrypt_seeds(&identities)?
            .into_iter()
            .map(|(_, seed)| seed)
            .collect::<Vec<_>>();
        if seeds.is_empty() {
            return Err(anyhow!("Seed must be present to enable signing"));
        }

        let pczt = sign(pczt, &params, &seeds)?;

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

/// Signs each Orchard, Sapling and transparent input of a PCZT whose derivation names one of the
/// given seeds. The function does not sign Ironwood spends.
///
/// Preconditions: None. The caller checks that the transaction is one that the user accepts.
///
/// Inputs: `pczt` is the PCZT; `params` is its network; `seeds` are the seeds that the wallet
/// holds.
///
/// Outputs: the PCZT with the signatures. The inputs of other signers stay as they are. An error
/// if the PCZT is not valid, or if the key that a seed derives does not match the input that names
/// it.
///
/// Side effects: None.
fn sign(pczt: Pczt, params: &Network, seeds: &[Seed]) -> anyhow::Result<Pczt> {
    /// Finds the seed for which `extract` reads a derivation, with the result of `extract`.
    fn owner<T>(
        seeds: &[Seed],
        extract: impl Fn(&SeedFingerprint) -> Option<T>,
    ) -> Option<(usize, T)> {
        seeds
            .iter()
            .enumerate()
            .find_map(|(seed, held)| extract(held.fingerprint()).map(|found| (seed, found)))
    }

    // Find all the spends of our seeds. A key is the position of a seed in `seeds`, and an
    // account index of that seed.
    enum KeyRef {
        Orchard {
            index: usize,
        },
        Sapling {
            index: usize,
        },
        Transparent {
            index: usize,
            scope: TransparentKeyScope,
            address_index: NonHardenedChildIndex,
        },
        TransparentMultisig {
            index: usize,
            scope: zip32::Scope,
            address_index: NonHardenedChildIndex,
        },
    }
    let mut keys = BTreeMap::<(usize, zip32::AccountId), Vec<KeyRef>>::new();
    let pczt = Verifier::new(pczt)
        .map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?
        .with_orchard::<Infallible, _>(|bundle| {
            for (index, action) in bundle.actions().iter().enumerate() {
                if let Some(account) =
                    action
                        .spend()
                        .zip32_derivation()
                        .as_ref()
                        .and_then(|derivation| {
                            owner(seeds, |seed_fp| {
                                derivation.extract_account_index(
                                    seed_fp,
                                    zip32::ChildIndex::hardened(params.network_type().coin_type()),
                                )
                            })
                        })
                {
                    keys.entry(account)
                        .or_default()
                        .push(KeyRef::Orchard { index });
                }
            }
            Ok(())
        })
        .map_err(|e| anyhow!("Invalid PCZT: {:?}", e))?
        .with_sapling::<Infallible, _>(|bundle| {
            for (index, spend) in bundle.spends().iter().enumerate() {
                if let Some(account) = spend.zip32_derivation().as_ref().and_then(|derivation| {
                    owner(seeds, |seed_fp| {
                        derivation.extract_account_index(
                            seed_fp,
                            zip32::ChildIndex::hardened(params.network_type().coin_type()),
                        )
                    })
                }) {
                    keys.entry(account)
                        .or_default()
                        .push(KeyRef::Sapling { index });
                }
            }
            Ok(())
        })
        .map_err(|e| anyhow!("Invalid PCZT: {:?}", e))?
        .with_transparent::<Infallible, _>(|bundle| {
            let expected_coin_type = bip32::ChildNumber(
                params.network_type().coin_type() | bip32::ChildNumber::HARDENED_FLAG,
            );
            for (index, input) in bundle.inputs().iter().enumerate() {
                for derivation in input.bip32_derivation().values() {
                    if let Some((seed, (account_index, scope, address_index))) =
                        owner(seeds, |seed_fp| {
                            extract_bip_44_fields(derivation, seed_fp, expected_coin_type)
                        })
                    {
                        keys.entry((seed, account_index))
                            .or_default()
                            .push(KeyRef::Transparent {
                                index,
                                scope,
                                address_index,
                            });
                    } else if let Some((seed, (account_index, scope, address_index))) =
                        owner(seeds, |seed_fp| {
                            extract_zip_48_fields(derivation, seed_fp, expected_coin_type)
                        })
                    {
                        keys.entry((seed, account_index)).or_default().push(
                            KeyRef::TransparentMultisig {
                                index,
                                scope,
                                address_index,
                            },
                        );
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| anyhow!("Invalid PCZT: {:?}", e))?
        .finish();

    // The key-origin map of each post-quantum input.
    let mut pq_origins = Vec::new();
    let pczt = Verifier::new(pczt)
        .map_err(|e| anyhow!("Invalid PCZT: {e:?}"))?
        .with_transparent::<Infallible, _>(|bundle| {
            pq_origins = bundle
                .pq_inputs()
                .iter()
                .map(|input| input.key_origins().clone())
                .collect();
            Ok(())
        })
        .map_err(|e| anyhow!("Invalid PCZT: {:?}", e))?
        .finish();

    let mut signer = Signer::new(pczt, params.network_type())
        .map_err(|e| anyhow!("Failed to initialize Signer: {:?}", e))?;
    for ((seed, account_index), spends) in keys {
        let seed = seeds[seed].bytes().expose_secret();
        let usk = UnifiedSpendingKey::from_seed(params, seed, account_index)?;
        let msk = zip48::AccountPrivKey::from_seed(params, seed, account_index)
            .map_err(|e| anyhow!("Failed to derive ZIP 48 account private key: {e:?}"))?;
        for keyref in spends {
            match keyref {
                KeyRef::Orchard { index } => {
                    signer
                        .sign_orchard(
                            UnwrapErr(SysRng),
                            index,
                            &orchard::keys::SpendAuthorizingKey::from(
                                usk.orchard()
                                    .ok_or(Error::MissingSpendingKey(PoolType::ORCHARD))?,
                            ),
                        )
                        .map_err(|e| anyhow!("Failed to sign Orchard spend {index}: {:?}", e))?;
                }
                KeyRef::Sapling { index } => {
                    // A Sapling note received at the internal (change) scope needs the
                    // spend authorizing key of the internal key, and the ZIP 32 derivation
                    // in the PCZT does not name the scope. The signer refuses a key that
                    // does not match the note, so try the external key, then the internal
                    // key.
                    let extsk = usk
                        .sapling()
                        .ok_or(Error::MissingSpendingKey(PoolType::SAPLING))?;
                    let external = extsk.expsk().ask().clone();
                    let internal = extsk
                        .derive_internal()
                        .ok_or(anyhow!("Cannot derive the internal Sapling spending key"))?
                        .expsk()
                        .ask()
                        .clone();
                    signer
                        .sign_sapling(UnwrapErr(SysRng), index, &external)
                        .or_else(|_| signer.sign_sapling(UnwrapErr(SysRng), index, &internal))
                        .map_err(|e| anyhow!("Failed to sign Sapling spend {index}: {:?}", e))?;
                }
                KeyRef::Transparent {
                    index,
                    scope,
                    address_index,
                } => signer
                    .sign_transparent(
                        index,
                        &usk.transparent()
                            .ok_or(Error::MissingSpendingKey(PoolType::LEGACY_TRANSPARENT))?
                            .derive_secret_key(scope, address_index)
                            .map_err(|e| {
                                anyhow!(
                                    "Failed to derive transparent key at .../{:?}/{:?}: {:?}",
                                    scope,
                                    address_index,
                                    e,
                                )
                            })?,
                    )
                    .map_err(|e| anyhow!("Failed to sign transparent input {index}: {:?}", e))?,
                KeyRef::TransparentMultisig {
                    index,
                    scope,
                    address_index,
                } => signer
                    .sign_transparent(index, &msk.derive_signing_key(scope, address_index))
                    .map_err(|e| anyhow!("Failed to sign transparent input {index}: {:?}", e))?,
            }
        }
    }

    // Sign each post-quantum input with each key whose origin names one of our seeds. One call
    // signs for every seed, so that an error leaves no seed with a wasted signature.
    let mut pq_keys = PqKeys::default();
    let mut selections = vec![];
    for (index, origins) in pq_origins.iter().enumerate() {
        for (public_key, origin) in origins {
            let found = owner(seeds, |seed_fp| {
                KeyOrigin::from_pczt_origin(origin, seed_fp, params.network_type())
            });
            if let Some((seed, origin)) = found {
                let public_key = PublicKey::from_array(*public_key);
                pq_keys
                    .register(&seeds[seed], vec![(public_key, origin)])
                    .map_err(|e| anyhow!("Post-quantum input {index}: {e:?}"))?;
                selections.push((index, public_key));
            }
        }
    }
    if !selections.is_empty() {
        signer
            .sign_pq_keys(&selections, &pq_keys)
            .map_err(|e| anyhow!("Failed to sign post-quantum inputs: {e:?}"))?;
    }

    Ok(signer.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    use pczt::roles::{creator::Creator, io_finalizer::IoFinalizer, updater::Updater};
    use transparent::{
        address::TransparentAddress,
        builder::PqInputInfo,
        bundle::{
            OutPoint, TxOut,
            pq::{self, Scheme, bonsai::KeyMode},
        },
        pczt::{Bip32Derivation, PqKeyOrigin},
    };
    use zcash_keys::keys::zip273::{PqKeyIndex, SeedSigner, public_key_receiver};
    use zcash_primitives::transaction::{
        TxVersion,
        builder::{BuildConfig, Builder, BundlePadding},
        fees::zip317,
    };
    use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};
    use zcash_script::script;
    use zip32::{AccountId, Scope};

    use crate::testing::{seed, usk};

    const NETWORK: Network = Network::Test;
    const ACCOUNT: u32 = 3;

    /// A PCZT with one P2PKH input and one post-quantum input of account [`ACCOUNT`] of each seed.
    fn pczt_of(seeds: &[Seed]) -> Pczt {
        let value = Zatoshis::from_u64(1_000_000).unwrap();
        let account = AccountId::try_from(ACCOUNT).unwrap();
        let mut legacy = vec![];
        let mut post_quantum = vec![];
        let (mut legacy_inputs, mut pq_inputs) = (vec![], vec![]);
        for (position, seed) in (1u8..).zip(seeds) {
            let public_key = usk(NETWORK, seed, ACCOUNT)
                .transparent()
                .unwrap()
                .to_account_pubkey()
                .derive_address_pubkey(TransparentKeyScope::EXTERNAL, NonHardenedChildIndex::ZERO)
                .unwrap();
            let address = TransparentAddress::from_pubkey(&public_key);
            legacy_inputs.push((
                public_key,
                OutPoint::new([position; 32], 0),
                TxOut::new(value, address.script().into()),
            ));
            legacy.push(public_key);

            let origin = KeyOrigin::zip333(
                NETWORK.network_type(),
                account,
                Scope::External,
                PqKeyIndex::from_u32(0).unwrap(),
                Scheme::BONSAI,
                KeyMode::Regular,
            );
            let signer = SeedSigner::new(seed.clone().into_bytes()).unwrap();
            let public_key = signer.public_key(&origin).unwrap();
            let receiver = public_key_receiver(&public_key);
            pq_inputs.push(
                PqInputInfo::from_parts(
                    OutPoint::new([position; 32], 1),
                    pq::Output::new(
                        value,
                        Scheme::from_byte(receiver.scheme().to_u8()),
                        pq::Commitment::from_bytes(*receiver.commitment()),
                    ),
                    script::Code(public_key.single_key_body().to_vec()),
                )
                .unwrap(),
            );
            post_quantum.push((public_key, origin));
        }
        let recipient = TransparentAddress::from_pubkey(&legacy[0]);
        let builder_paying = |output: Zatoshis| {
            let mut builder = Builder::new(
                NETWORK,
                BlockHeight::from_u32(4_726_000),
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: None,
                    ironwood_anchor: None,
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            builder
                .propose_version::<zip317::FeeError>(TxVersion::V7)
                .unwrap();
            for (public_key, outpoint, coin) in &legacy_inputs {
                builder
                    .add_transparent_p2pkh_input(*public_key, outpoint.clone(), coin.clone())
                    .unwrap();
            }
            for input in &pq_inputs {
                builder.add_transparent_pq_input(input.clone());
            }
            builder.add_transparent_output(&recipient, output).unwrap();
            builder
        };
        let fee_rule = zip317::FeeRule::standard();
        let fee = builder_paying(value).get_fee(&fee_rule).unwrap();
        let total = (value * (legacy_inputs.len() + pq_inputs.len()) as u64).unwrap();
        let parts = builder_paying((total - fee).unwrap())
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
            .unwrap()
            .pczt_parts;
        let coin_type = NETWORK.network_type().coin_type();
        let hardened = bip32::ChildNumber::HARDENED_FLAG;
        let pczt = Updater::new(Creator::build_from_parts(parts).unwrap())
            .unwrap()
            .update_transparent_with(|mut updater| {
                for (index, seed) in seeds.iter().enumerate() {
                    updater.update_input_with(index, |mut input| {
                        input.set_bip32_derivation(
                            legacy[index].serialize(),
                            Bip32Derivation::parse(
                                seed.fingerprint().to_bytes(),
                                vec![
                                    44 | hardened,
                                    coin_type | hardened,
                                    ACCOUNT | hardened,
                                    0,
                                    0,
                                ],
                            )
                            .unwrap(),
                        );
                        Ok(())
                    })?;
                    updater.update_pq_input_with(index, |mut input| {
                        let (public_key, origin) = &post_quantum[index];
                        input.set_key_origin(
                            *public_key.as_bytes(),
                            PqKeyOrigin::parse(
                                seed.fingerprint().to_bytes(),
                                u32::from(origin.tree().zip_number()),
                                origin.registered_path(),
                                origin.scheme().to_byte(),
                                origin.mode().to_byte(),
                            ),
                            coin_type,
                        )
                    })?;
                }
                Ok(())
            })
            .unwrap()
            .finish();
        IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .unwrap()
    }

    /// Returns how many signatures each P2PKH input and each post-quantum input has.
    fn signatures(pczt: Pczt) -> (Vec<usize>, Vec<usize>) {
        let mut counts = (vec![], vec![]);
        Verifier::new(pczt)
            .unwrap()
            .with_transparent::<Infallible, _>(|bundle| {
                let legacy = bundle.inputs().iter();
                let post_quantum = bundle.pq_inputs().iter();
                counts = (
                    legacy.map(|i| i.partial_signatures().len()).collect(),
                    post_quantum.map(|i| i.partial_signatures().len()).collect(),
                );
                Ok(())
            })
            .unwrap();
        counts
    }

    #[test]
    fn a_pczt_is_signed_with_every_held_seed() {
        let seeds = [seed(1), seed(2), seed(3)];
        let pczt = pczt_of(&seeds);
        let signed = sign(pczt.clone(), &NETWORK, &seeds).unwrap();
        assert_eq!(signatures(signed), (vec![1; 3], vec![1; 3]));

        // The wallet does not hold the second seed.
        let held = [seeds[2].clone(), seed(4), seeds[0].clone()];
        let signed = sign(pczt.clone(), &NETWORK, &held).unwrap();
        assert_eq!(signatures(signed), (vec![1, 0, 1], vec![1, 0, 1]));

        let signed = sign(pczt, &NETWORK, &[seed(4)]).unwrap();
        assert_eq!(signatures(signed), (vec![0; 3], vec![0; 3]));
    }
}
