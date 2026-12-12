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

use zcash_keys::keys::UnifiedSpendingKey;
use zcash_keys::keys::transparent::{
    NonHardenedChildIndex, TransparentKeyScope, extract_bip_44_fields, extract_zip_48_fields, zip48,
};
use zcash_protocol::{
    PoolType,
    consensus::{NetworkConstants, Parameters},
};
use zip32::fingerprint::SeedFingerprint;

use crate::{config::WalletConfig, error::Error};

// Options accepted for the `pczt sign` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the mnemonic phrase with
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
        let mut config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let mut buf = vec![];
        if let Some(input_path) = &self.input {
            File::open(input_path).await?.read_to_end(&mut buf).await?;
        } else {
            stdin().read_to_end(&mut buf).await?;
        }

        let pczt = Pczt::parse(&buf).map_err(|e| anyhow!("Failed to read PCZT: {:?}", e))?;

        // Decrypt the mnemonic to access the seed.
        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;

        let seed = config
            .decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
            .ok_or(anyhow!("Seed must be present to enable signing"))?;
        let seed_fp = SeedFingerprint::from_seed(seed.expose_secret())
            .ok_or_else(|| anyhow!("Invalid seed length"))?;

        // Find all the spends matching our seed.
        enum KeyRef {
            Orchard {
                index: usize,
            },
            Ironwood {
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
        let mut keys = BTreeMap::<zip32::AccountId, Vec<KeyRef>>::new();
        let pczt = Verifier::new(pczt)
            .with_orchard::<Infallible, _>(|bundle| {
                for (index, action) in bundle.actions().iter().enumerate() {
                    if let Some(account_index) = action
                        .spend()
                        .zip32_derivation()
                        .as_ref()
                        .and_then(|derivation| {
                            derivation.extract_account_index(
                                &seed_fp,
                                zip32::ChildIndex::hardened(params.network_type().coin_type()),
                            )
                        })
                    {
                        keys.entry(account_index)
                            .or_default()
                            .push(KeyRef::Orchard { index });
                    }
                }
                Ok(())
            })
            .map_err(|e| anyhow!("Invalid PCZT: {:?}", e))?
            .with_ironwood::<Infallible, _>(|bundle| {
                for (index, action) in bundle.actions().iter().enumerate() {
                    if let Some(account_index) = action
                        .spend()
                        .zip32_derivation()
                        .as_ref()
                        .and_then(|derivation| {
                            derivation.extract_account_index(
                                &seed_fp,
                                zip32::ChildIndex::hardened(params.network_type().coin_type()),
                            )
                        })
                    {
                        keys.entry(account_index)
                            .or_default()
                            .push(KeyRef::Ironwood { index });
                    }
                }
                Ok(())
            })
            .map_err(|e| anyhow!("Invalid PCZT: {:?}", e))?
            .with_sapling::<Infallible, _>(|bundle| {
                for (index, spend) in bundle.spends().iter().enumerate() {
                    if let Some(account_index) =
                        spend.zip32_derivation().as_ref().and_then(|derivation| {
                            derivation.extract_account_index(
                                &seed_fp,
                                zip32::ChildIndex::hardened(params.network_type().coin_type()),
                            )
                        })
                    {
                        keys.entry(account_index)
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
                        if let Some((account_index, scope, address_index)) =
                            extract_bip_44_fields(derivation, &seed_fp, expected_coin_type)
                        {
                            keys.entry(account_index)
                                .or_default()
                                .push(KeyRef::Transparent {
                                    index,
                                    scope,
                                    address_index,
                                });
                        } else if let Some((account_index, scope, address_index)) =
                            extract_zip_48_fields(derivation, &seed_fp, expected_coin_type)
                        {
                            keys.entry(account_index).or_default().push(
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

        let mut signer =
            Signer::new(pczt).map_err(|e| anyhow!("Failed to initialize Signer: {:?}", e))?;
        for (account_index, spends) in keys {
            let usk = UnifiedSpendingKey::from_seed(&params, seed.expose_secret(), account_index)?;
            let msk =
                zip48::AccountPrivKey::from_seed(&params, seed.expose_secret(), account_index)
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
                            .map_err(|e| {
                                anyhow!("Failed to sign Orchard spend {index}: {:?}", e)
                            })?;
                    }
                    KeyRef::Ironwood { index } => {
                        signer
                            .sign_ironwood(
                                index,
                                &orchard::keys::SpendAuthorizingKey::from(usk.orchard()),
                            )
                            .map_err(|e| {
                                anyhow!("Failed to sign Ironwood spend {index}: {:?}", e)
                            })?;
                    }
                    KeyRef::Sapling { index } => {
                        signer
                            .sign_sapling(
                                UnwrapErr(SysRng),
                                index,
                                usk.sapling()
                                    .ok_or(Error::MissingSpendingKey(PoolType::SAPLING))?
                                    .expsk()
                                    .ask(),
                            )
                            .map_err(|e| {
                                anyhow!("Failed to sign Sapling spend {index}: {:?}", e)
                            })?;
                    }
                    KeyRef::Transparent {
                        index,
                        scope,
                        address_index,
                    } => signer
                        .sign_transparent(
                            index,
                            &usk.transparent()
                                .ok_or(Error::MissingSpendingKey(PoolType::Transparent))?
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
                        .map_err(|e| {
                            anyhow!("Failed to sign transparent input {index}: {:?}", e)
                        })?,
                    KeyRef::TransparentMultisig {
                        index,
                        scope,
                        address_index,
                    } => signer
                        .sign_transparent(index, &msk.derive_signing_key(scope, address_index))
                        .map_err(|e| {
                            anyhow!("Failed to sign transparent input {index}: {:?}", e)
                        })?,
                }
            }
        }

        let pczt = signer.finish();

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
