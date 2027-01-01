use age::{Identity, Recipient};
use anyhow::anyhow;
use bip0039::Mnemonic;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use sapling::zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey};
use secp256k1::{PublicKey, SecretKey};
use secrecy::{ExposeSecret, SecretString, SecretVec};
use serde::{Deserialize, Serialize};
use transparent::address::TransparentAddress;

use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey, transparent::Key};
use zcash_protocol::consensus::{self, BlockHeight, Parameters};
use zip32::fingerprint::SeedFingerprint;

#[cfg(feature = "regtest_support")]
use crate::data::ActivationHeights;
use crate::{
    data::{DEFAULT_WALLET_DIR, Network},
    error,
    helpers::identity::FileIdentity,
    sapling_key::{decode_sapling_key, encode_sapling_key},
    seed::{PhraseLanguage, Seed, SeedMaterial},
};

pub(crate) const KEYS_FILE: &str = "keys.toml";

pub(crate) struct WalletConfig {
    network: Network,
    seed_ciphertext: Option<String>,
    birthday: BlockHeight,
    seeds: Vec<StoredSeed>,
    sapling_keys: Vec<StoredSaplingKey>,
    transparent_keys: Vec<StoredTransparentKey>,
}

/// An imported seed.
struct StoredSeed {
    fingerprint: SeedFingerprint,
    kind: SeedKind,
    ciphertext: String,
}

/// The form in which a wallet stores a seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedKind {
    Bip39(PhraseLanguage),
    Raw,
}

/// Keys to add to the config of a wallet.
#[derive(Default)]
pub(crate) struct NewKeys {
    pub(crate) seeds: Vec<SeedMaterial>,
    pub(crate) sapling: Vec<ExtendedSpendingKey>,
    /// Keys of P2PKH addresses that no seed derives. The address of a key is that of its
    /// compressed public key.
    pub(crate) transparent: Vec<SecretKey>,
}

/// The numbers of keys that [`WalletConfig::store_keys`] added to a config.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AddedKeys {
    pub(crate) seeds: usize,
    pub(crate) sapling: usize,
    pub(crate) transparent: usize,
}

/// An imported Sapling extended spending key.
struct StoredSaplingKey {
    viewing_key: DiversifiableFullViewingKey,
    ciphertext: String,
}

/// An imported spending key of one P2PKH address.
struct StoredTransparentKey {
    pubkey: PublicKey,
    ciphertext: String,
}

/// The identities do not decrypt every key that the wallet holds.
#[derive(Debug, thiserror::Error)]
#[error("cannot decrypt the keys that the wallet already holds with this identity file")]
pub(crate) struct HeldKeysError;

/// The config file decrypts to a Sapling spending key that its entry does not describe.
#[derive(Debug, thiserror::Error)]
#[error("the wallet config holds a spending key that does not match its viewing key")]
struct SaplingKeyMismatch;

/// The config file decrypts to a transparent spending key that its entry does not describe.
#[derive(Debug, thiserror::Error)]
enum StoredTransparentKeyError {
    /// The plaintext is not a spending key of the network in Wallet Import Format.
    #[error("the wallet config holds an invalid transparent spending key")]
    Encoding,
    /// The spending key has another public key.
    #[error(
        "the wallet config holds a transparent spending key that does not match its public key"
    )]
    Mismatch,
}

/// The config file decrypts to a seed that its entry does not describe.
#[derive(Debug, thiserror::Error)]
enum StoredSeedError {
    /// The seed has another fingerprint.
    #[error("the wallet config holds a seed that does not match its fingerprint")]
    Mismatch,
    /// The plaintext of a raw seed is not hexadecimal.
    #[error("the wallet config holds a raw seed that is not hexadecimal")]
    NotHexadecimal,
}

/// A reason why the config file cannot be interpreted.
#[derive(Debug, thiserror::Error)]
enum ConfigFileError {
    /// The file is not valid TOML, or has a field that this build does not know.
    #[error(
        "cannot read the wallet config {}. If another build of this tool wrote the file, use that \
         build",
        path.display()
    )]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
}

/// The wallet has no default seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the wallet holds no mnemonic phrase; this command does not use a seed that the wallet holds \
     without a phrase"
)]
pub(crate) struct NoDefaultSeed;

impl WalletConfig {
    pub(crate) fn init_with_mnemonic<'a, P: AsRef<Path>>(
        wallet_dir: Option<P>,
        recipients: impl Iterator<Item = &'a dyn age::Recipient>,
        mnemonic: &Mnemonic,
        birthday: BlockHeight,
        network: Network,
    ) -> Result<(), anyhow::Error> {
        init_wallet_config(
            wallet_dir,
            Some(encrypt_mnemonic(recipients, mnemonic)?),
            birthday,
            network,
        )
    }

    pub(crate) fn init_without_mnemonic<P: AsRef<Path>>(
        wallet_dir: Option<P>,
        birthday: BlockHeight,
        network: Network,
    ) -> Result<(), anyhow::Error> {
        init_wallet_config(wallet_dir, None, birthday, network)
    }

    /// Decrypts the default seed, which a command uses if the command does not work on an existing
    /// account.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the age identities to decrypt with.
    ///
    /// Outputs: the seed of the wallet's own mnemonic phrase, or else the first imported seed
    /// that has a mnemonic phrase. `None` if the wallet holds neither. An error if the seed
    /// cannot be decrypted, or if it does not match its entry.
    ///
    /// Side effects: None.
    pub(crate) fn decrypt_default_seed(
        &self,
        identities: &[Box<dyn Identity + Send + Sync>],
    ) -> Result<Option<Seed>, anyhow::Error> {
        let mut identities = identities.iter().map(|i| i.as_ref() as _);
        match &self.seed_ciphertext {
            Some(ciphertext) => {
                let bytes = decrypt_seed(identities, ciphertext)?;
                Ok(Some(Seed::from_bytes(bytes)?))
            }
            None => self
                .seeds
                .iter()
                .find(|stored| matches!(stored.kind, SeedKind::Bip39(_)))
                .map(|stored| Ok(stored.decrypt(&mut identities)?.1))
                .transpose(),
        }
    }

    /// Decrypts the seed with a fingerprint, and no other imported seed.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the age identities to decrypt with; `fingerprint` is the
    /// fingerprint of the seed.
    ///
    /// Outputs: the seed, or `None` if the wallet does not hold it. An error if the seed cannot
    /// be decrypted, or if it does not match its entry. If no imported seed has `fingerprint`,
    /// also an error if the wallet's own mnemonic phrase cannot be decrypted, because the config
    /// does not record the fingerprint of that phrase.
    ///
    /// Side effects: None.
    pub(crate) fn decrypt_seed_with_fingerprint(
        &self,
        identities: &[Box<dyn Identity + Send + Sync>],
        fingerprint: &SeedFingerprint,
    ) -> Result<Option<Seed>, anyhow::Error> {
        let mut identities = identities.iter().map(|i| i.as_ref() as _);
        match self
            .seeds
            .iter()
            .find(|stored| &stored.fingerprint == fingerprint)
        {
            Some(stored) => Ok(Some(stored.decrypt(&mut identities)?.1)),
            None => Ok(self
                .seed_ciphertext
                .as_ref()
                .map(|ciphertext| decrypt_seed(identities, ciphertext))
                .transpose()?
                .map(Seed::from_bytes)
                .transpose()?
                .filter(|seed| seed.fingerprint() == fingerprint)),
        }
    }

    /// Decrypts every seed of the wallet.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the age identities to decrypt with.
    ///
    /// Outputs: each seed with its material. The wallet's own mnemonic phrase comes first, and
    /// then the imported seeds in the order of import. An error if a seed cannot be decrypted, or
    /// if it does not match its entry.
    ///
    /// Side effects: None.
    pub(crate) fn decrypt_seeds(
        &self,
        identities: &[Box<dyn Identity + Send + Sync>],
    ) -> Result<Vec<(SeedMaterial, Seed)>, anyhow::Error> {
        let identities = || identities.iter().map(|i| i.as_ref() as _);
        let own = self.seed_ciphertext.as_ref().map(|ciphertext| {
            let material = SeedKind::Bip39(PhraseLanguage::English)
                .material(decrypt_armored(identities(), ciphertext)?)?;
            let seed = material.seed()?;
            Ok((material, seed))
        });
        own.into_iter()
            .chain(
                self.seeds
                    .iter()
                    .map(|stored| stored.decrypt(&mut identities())),
            )
            .collect()
    }

    /// Decrypts the default seed, for a command that cannot work without it.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the age identities to decrypt with.
    ///
    /// Outputs: the seed of the wallet's own mnemonic phrase, or else the first imported seed
    /// that has a mnemonic phrase. [`NoDefaultSeed`] if the wallet holds neither. An error if the
    /// seed cannot be decrypted, or if it does not match its entry.
    ///
    /// Side effects: None.
    pub(crate) fn require_default_seed(
        &self,
        identities: &[Box<dyn Identity + Send + Sync>],
    ) -> Result<Seed, anyhow::Error> {
        Ok(self
            .decrypt_default_seed(identities)?
            .ok_or(NoDefaultSeed)?)
    }

    /// Returns whether a wallet directory, or the default directory, holds a wallet config.
    pub(crate) fn exists<P: AsRef<Path>>(wallet_dir: Option<P>) -> std::io::Result<bool> {
        keys_file_path(wallet_dir).try_exists()
    }

    /// Returns the Sapling viewing key of each imported spending key, in the order of import.
    pub(crate) fn sapling_viewing_keys(&self) -> Vec<DiversifiableFullViewingKey> {
        self.sapling_keys
            .iter()
            .map(|stored| stored.viewing_key.clone())
            .collect()
    }

    /// Decrypts the imported Sapling spending key of a viewing key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the age identities to decrypt with; `viewing_key` is the
    /// Sapling viewing key of an account.
    ///
    /// Outputs: the spending key, or `None` if the wallet holds no spending key for
    /// `viewing_key`. An error if no identity decrypts the key, or if the decrypted key is
    /// not the spending key of `viewing_key`.
    ///
    /// Side effects: None.
    pub(crate) fn decrypt_sapling_key<'a>(
        &self,
        identities: impl Iterator<Item = &'a dyn age::Identity>,
        viewing_key: &DiversifiableFullViewingKey,
    ) -> Result<Option<ExtendedSpendingKey>, anyhow::Error> {
        self.sapling_keys
            .iter()
            .find(|stored| &stored.viewing_key == viewing_key)
            .map(|stored| {
                let plaintext = decrypt_armored(identities, &stored.ciphertext)?;
                let (_, key) = decode_sapling_key(std::str::from_utf8(plaintext.expose_secret())?)?;
                if &key.to_diversifiable_full_viewing_key() == viewing_key {
                    Ok(key)
                } else {
                    Err(SaplingKeyMismatch.into())
                }
            })
            .transpose()
    }

    /// Returns the addresses of the imported transparent spending keys.
    pub(crate) fn transparent_key_addresses(&self) -> HashSet<TransparentAddress> {
        self.transparent_keys
            .iter()
            .map(StoredTransparentKey::address)
            .collect()
    }

    /// Decrypts the imported transparent spending keys of some addresses, and no other key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the age identities to decrypt with; `addresses` are the
    /// addresses.
    ///
    /// Outputs: the spending key of each address for which the wallet holds an imported key. An
    /// error if no identity decrypts such a key, or if the decrypted key is not the key of its
    /// address.
    ///
    /// Side effects: None.
    pub(crate) fn decrypt_transparent_keys(
        &self,
        identities: &[Box<dyn Identity + Send + Sync>],
        addresses: &HashSet<TransparentAddress>,
    ) -> Result<HashMap<TransparentAddress, SecretKey>, anyhow::Error> {
        self.transparent_keys
            .iter()
            .map(|stored| (stored.address(), stored))
            .filter(|(address, _)| addresses.contains(address))
            .map(|(address, stored)| Ok((address, stored.decrypt(&self.network, identities)?)))
            .collect()
    }

    /// Adds a Sapling spending key to the config of an existing wallet.
    ///
    /// Preconditions: No other process writes the config of the wallet at the same time.
    ///
    /// Inputs: `wallet_dir` is the wallet directory, or `None` for the default directory;
    /// `recipients` are the age recipients to encrypt the key to; `key` is the key.
    ///
    /// Outputs: None. An error if the config cannot be read, encrypted or replaced.
    ///
    /// Side effects: replaces the config file in one step, so that a failure leaves the
    /// earlier file. If the config holds `key` already, the new ciphertext replaces its entry.
    pub(crate) fn store_sapling_key<'a, P: AsRef<Path>>(
        wallet_dir: Option<P>,
        recipients: impl Iterator<Item = &'a dyn age::Recipient>,
        key: &ExtendedSpendingKey,
    ) -> Result<(), anyhow::Error> {
        let path = keys_file_path(wallet_dir);
        let file = ConfigEncoding::read(&path)?;
        let config = Self::from_encoding(&file)?;
        let viewing_key = key.to_diversifiable_full_viewing_key();

        let entry = SaplingKeyEncoding::encrypt(recipients, &config.network, key)?;
        let sapling_extsk = file
            .sapling_extsk
            .into_iter()
            .zip(&config.sapling_keys)
            .filter(|(_, stored)| stored.viewing_key != viewing_key)
            .map(|(encoding, _)| encoding)
            .chain([entry])
            .collect();
        ConfigEncoding {
            sapling_extsk,
            ..file
        }
        .replace(&path)
    }

    /// Chooses the age recipients for a key that the wallet adds to its config.
    ///
    /// age cannot encrypt to an X25519 and a post-quantum recipient together, but a user can have
    /// both kinds of identity in one file.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the identities of the file that the user gives.
    ///
    /// Outputs: the recipients of the identities that decrypt the first key of the wallet, so that
    /// the user does not need another identity for the new key. If no identity decrypts that key, or
    /// if the wallet holds no key, the recipients of the first identity, and all others to which age
    /// can encrypt together with them.
    ///
    /// Side effects: None.
    pub(crate) fn recipients_for_new_keys<'a>(
        &self,
        identities: &'a [FileIdentity],
    ) -> Vec<&'a dyn Recipient> {
        let recipients_of = |entry: &'a FileIdentity| {
            entry
                .recipients
                .iter()
                .map(|recipient| recipient.as_ref() as &dyn Recipient)
        };
        let first_key = self
            .seed_ciphertext
            .iter()
            .chain(self.seeds.iter().map(|seed| &seed.ciphertext))
            .chain(self.sapling_keys.iter().map(|key| &key.ciphertext))
            .chain(self.transparent_keys.iter().map(|key| &key.ciphertext))
            .next();
        let holders: Vec<_> = identities
            .iter()
            .filter(|entry| {
                let identities = || entry.identities.iter().map(|i| i.as_ref() as _);
                first_key.is_some_and(|key| decrypt_armored(identities(), key).is_ok())
            })
            .flat_map(recipients_of)
            .collect();
        if !holders.is_empty() {
            return holders;
        }
        let first: Vec<_> = identities.iter().take(1).flat_map(recipients_of).collect();
        let others = identities
            .iter()
            .skip(1)
            .map(recipients_of)
            .filter(|other| {
                let together = first.iter().copied().chain(other.clone());
                age::Encryptor::with_recipients(together).is_ok()
            });
        first.iter().copied().chain(others.flatten()).collect()
    }

    /// Adds the seeds and the spending keys that the wallet does not hold yet to the config of an
    /// existing wallet.
    ///
    /// Preconditions: No other process writes the config of the wallet at the same time.
    ///
    /// Inputs: `wallet_dir` is the wallet directory, or `None` for the default directory;
    /// `identities` are the age identities that decrypt the keys of the wallet; `recipients` are
    /// the age recipients to encrypt the new keys to; `keys` are the keys to add.
    ///
    /// Outputs: the numbers of keys that the function added. [`HeldKeysError`] if `identities` do not
    /// decrypt a key that the wallet holds. An error if a seed of `keys` is not valid, or if the config
    /// cannot be read, encrypted or replaced.
    ///
    /// Side effects: replaces the config file in one step, so that a failure leaves the earlier
    /// file. Does not write if the wallet holds every key of `keys`.
    pub(crate) fn store_keys<P: AsRef<Path>>(
        wallet_dir: Option<P>,
        identities: &[Box<dyn Identity + Send + Sync>],
        recipients: &[&dyn Recipient],
        keys: &NewKeys,
    ) -> Result<AddedKeys, anyhow::Error> {
        let path = keys_file_path(wallet_dir);
        let file = ConfigEncoding::read(&path)?;
        let config = Self::from_encoding(&file)?;
        let recipients = || recipients.iter().copied();

        // `wallet reset` needs one identity file that decrypts every key of the wallet.
        let mut held_seeds = config
            .decrypt_seeds(identities)
            .map_err(|e| e.context(HeldKeysError))?
            .iter()
            .map(|(_, seed)| seed.fingerprint().to_bytes())
            .collect::<HashSet<_>>();
        let mut held_sapling = config.sapling_viewing_keys();
        for viewing_key in &held_sapling {
            config
                .decrypt_sapling_key(identities.iter().map(|i| i.as_ref() as _), viewing_key)
                .map_err(|e| e.context(HeldKeysError))?;
        }
        let mut held_transparent = config.transparent_key_addresses();
        config
            .decrypt_transparent_keys(identities, &held_transparent)
            .map_err(|e| e.context(HeldKeysError))?;

        let mut seeds = vec![];
        for material in &keys.seeds {
            let fingerprint = *material.seed()?.fingerprint();
            if held_seeds.insert(fingerprint.to_bytes()) {
                seeds.push(SeedEncoding::encrypt(recipients(), material, &fingerprint)?);
            }
        }
        let mut sapling = vec![];
        for key in &keys.sapling {
            let viewing_key = key.to_diversifiable_full_viewing_key();
            if !held_sapling.contains(&viewing_key) {
                sapling.push(SaplingKeyEncoding::encrypt(
                    recipients(),
                    &config.network,
                    key,
                )?);
                held_sapling.push(viewing_key);
            }
        }
        let mut transparent = vec![];
        for key in &keys.transparent {
            if held_transparent.insert(TransparentAddress::from_pubkey(&key.public_key())) {
                transparent.push(TransparentKeyEncoding::encrypt(
                    recipients(),
                    &config.network,
                    key,
                )?);
            }
        }

        let added = AddedKeys {
            seeds: seeds.len(),
            sapling: sapling.len(),
            transparent: transparent.len(),
        };
        if added != AddedKeys::default() {
            ConfigEncoding {
                seed: file.seed.into_iter().chain(seeds).collect(),
                sapling_extsk: file.sapling_extsk.into_iter().chain(sapling).collect(),
                transparent_key: file
                    .transparent_key
                    .into_iter()
                    .chain(transparent)
                    .collect(),
                ..file
            }
            .replace(&path)?;
        }
        Ok(added)
    }

    pub(crate) fn network(&self) -> Network {
        self.network
    }

    pub(crate) fn birthday(&self) -> BlockHeight {
        self.birthday
    }
}

fn init_wallet_config<P: AsRef<Path>>(
    wallet_dir: Option<P>,
    mnemonic: Option<String>,
    birthday: BlockHeight,
    network: Network,
) -> Result<(), anyhow::Error> {
    // Create the wallet directory.
    let wallet_dir = wallet_dir
        .as_ref()
        .map(|p| p.as_ref())
        .unwrap_or(DEFAULT_WALLET_DIR.as_ref());
    fs::create_dir_all(wallet_dir)?;

    // Write the mnemonic phrase to disk along with its birthday.
    let mut keys_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(keys_file_path(Some(wallet_dir)))?;

    let config = ConfigEncoding {
        mnemonic,
        network: Some(network.name().to_string()),
        birthday: Some(u32::from(birthday)),
        // Persisted verbatim from what the operator's file stated, so an
        // explicit "never" and an absent key survive distinctly.
        #[cfg(feature = "regtest_support")]
        activation_heights: match network {
            Network::Regtest(heights) => Some(heights.stated()),
            _ => None,
        },
        seed: vec![],
        sapling_extsk: vec![],
        transparent_key: vec![],
    };

    keys_file.write_all(config.to_toml()?.as_bytes())?;

    Ok(())
}

impl WalletConfig {
    pub(crate) fn read<P: AsRef<Path>>(wallet_dir: Option<P>) -> Result<Self, anyhow::Error> {
        Self::from_encoding(&ConfigEncoding::read(&keys_file_path(wallet_dir))?)
    }

    /// Interprets the contents of a config file.
    fn from_encoding(config: &ConfigEncoding) -> Result<Self, anyhow::Error> {
        let network = config.network.as_deref().map_or_else(
            || Ok(Network::Test),
            |network_name| {
                Network::parse(network_name.trim()).map_err(|_| error::Error::InvalidKeysFile)
            },
        )?;

        // For regtest, replace the parsed default heights with the ones
        // persisted at `init` so this command agrees with the wallet's chain.
        #[cfg(feature = "regtest_support")]
        let network = match network {
            Network::Regtest(_) => {
                let heights = config
                    .activation_heights
                    .ok_or(error::Error::InvalidKeysFile)?;
                heights.warn_on_implicitly_inactive("wallet config [activation_heights]");
                Network::Regtest(heights.checked()?)
            }
            other => other,
        };

        let birthday = config.birthday.map(BlockHeight::from).unwrap_or_else(|| {
            network
                .activation_height(consensus::NetworkUpgrade::Sapling)
                .expect("Sapling activation height is known.")
        });

        let sapling_keys = config
            .sapling_extsk
            .iter()
            .map(|stored| {
                let ufvk = UnifiedFullViewingKey::decode(&network, &stored.ufvk)
                    .map_err(|_| error::Error::InvalidKeysFile)?;
                Ok(StoredSaplingKey {
                    viewing_key: ufvk
                        .sapling()
                        .cloned()
                        .ok_or(error::Error::InvalidKeysFile)?,
                    ciphertext: stored.ciphertext.clone(),
                })
            })
            .collect::<Result<_, error::Error>>()?;

        let seeds = config
            .seed
            .iter()
            .map(StoredSeed::from_encoding)
            .collect::<Result<_, _>>()?;

        let transparent_keys = config
            .transparent_key
            .iter()
            .map(StoredTransparentKey::from_encoding)
            .collect::<Result<_, _>>()?;

        Ok(Self {
            network,
            seed_ciphertext: config.mnemonic.clone(),
            birthday,
            seeds,
            sapling_keys,
            transparent_keys,
        })
    }
}

/// The contents of the config file.
///
/// An unknown field is an error. To add a key, this tool rewrites the whole file, and would
/// otherwise delete a key that a later build stored in a field of its own.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ConfigEncoding {
    mnemonic: Option<String>,
    network: Option<String>,
    birthday: Option<u32>,
    /// Regtest activation heights, present only for `network = "regtest"`.
    #[cfg(feature = "regtest_support")]
    activation_heights: Option<ActivationHeights>,
    /// The imported seeds. The field `mnemonic` holds the wallet's own seed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    seed: Vec<SeedEncoding>,
    /// The imported Sapling spending keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sapling_extsk: Vec<SaplingKeyEncoding>,
    /// The imported spending keys of P2PKH addresses that no seed derives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    transparent_key: Vec<TransparentKeyEncoding>,
}

impl ConfigEncoding {
    fn read(path: &Path) -> Result<Self, anyhow::Error> {
        let mut text = String::new();
        BufReader::new(File::open(path)?).read_to_string(&mut text)?;
        Ok(
            toml::from_str(&text).map_err(|source| ConfigFileError::Parse {
                path: path.to_owned(),
                source,
            })?,
        )
    }

    fn to_toml(&self) -> Result<String, anyhow::Error> {
        toml::to_string(self).map_err(|_| anyhow!("error writing wallet config"))
    }

    /// Replaces the existing config file at `path`, or the file that it links to, in one step.
    fn replace(&self, path: &Path) -> Result<(), anyhow::Error> {
        let path = fs::canonicalize(path)?;
        let dir = path
            .parent()
            .ok_or_else(|| anyhow!("the wallet config has no parent directory"))?;
        let mut replacement = tempfile::NamedTempFile::new_in(dir)?;
        replacement.write_all(self.to_toml()?.as_bytes())?;
        replacement.as_file().sync_all()?;
        replacement.persist(&path)?;
        Ok(())
    }
}

/// Returns the path of the config file in a wallet directory, or in the default directory.
fn keys_file_path<P: AsRef<Path>>(wallet_dir: Option<P>) -> PathBuf {
    wallet_dir
        .as_ref()
        .map_or(DEFAULT_WALLET_DIR.as_ref(), |dir| dir.as_ref())
        .join(KEYS_FILE)
}

/// An imported Sapling extended spending key, as the config file holds it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SaplingKeyEncoding {
    /// The unified full viewing key whose only item is the Sapling viewing key of the key.
    ufvk: String,
    /// The armored age file whose plaintext is the Bech32 encoding of the key.
    ciphertext: String,
}

impl SaplingKeyEncoding {
    /// Encrypts a Sapling spending key of `network`.
    fn encrypt<'a>(
        recipients: impl Iterator<Item = &'a dyn age::Recipient>,
        network: &Network,
        key: &ExtendedSpendingKey,
    ) -> Result<Self, anyhow::Error> {
        let encoded = encode_sapling_key(network.network_type(), key);
        Ok(Self {
            ufvk: UnifiedSpendingKey::from_parts(None, Some(key.clone()), None)
                .map_err(error::Error::from)?
                .to_unified_full_viewing_key()
                .encode(network)?,
            ciphertext: encrypt_armored(recipients, encoded.expose_secret().as_bytes())?,
        })
    }
}

/// An imported transparent spending key, as the config file holds it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TransparentKeyEncoding {
    /// The compressed public key of the key, in hexadecimal.
    pubkey: String,
    /// The armored age file whose plaintext is the key in Wallet Import Format.
    ciphertext: String,
}

impl TransparentKeyEncoding {
    /// Encrypts a transparent spending key of `network`.
    fn encrypt<'a>(
        recipients: impl Iterator<Item = &'a dyn age::Recipient>,
        network: &Network,
        key: &SecretKey,
    ) -> Result<Self, anyhow::Error> {
        let encoded = Key::new(*key, true).encode_base58(network.network_type());
        Ok(Self {
            pubkey: hex::encode(key.public_key().serialize()),
            ciphertext: encrypt_armored(recipients, encoded.expose_secret().as_bytes())?,
        })
    }
}

impl StoredTransparentKey {
    /// Interprets an entry of the config file.
    fn from_encoding(encoding: &TransparentKeyEncoding) -> Result<Self, error::Error> {
        let pubkey = hex::decode(&encoding.pubkey)
            .ok()
            .and_then(|bytes| PublicKey::from_slice(&bytes).ok())
            .ok_or(error::Error::InvalidKeysFile)?;
        Ok(Self {
            pubkey,
            ciphertext: encoding.ciphertext.clone(),
        })
    }

    /// Returns the P2PKH address of the compressed public key.
    fn address(&self) -> TransparentAddress {
        TransparentAddress::from_pubkey(&self.pubkey)
    }

    /// Decrypts the key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `network` is the network of the wallet; `identities` are the age identities to
    /// decrypt with.
    ///
    /// Outputs: the key. An error if no identity decrypts the key, if the plaintext is not a key
    /// of `network`, or if the key has another public key.
    ///
    /// Side effects: None.
    fn decrypt(
        &self,
        network: &Network,
        identities: &[Box<dyn Identity + Send + Sync>],
    ) -> Result<SecretKey, anyhow::Error> {
        let identities = identities.iter().map(|i| i.as_ref() as _);
        let plaintext = decrypt_armored(identities, &self.ciphertext)?;
        let text = SecretString::new(std::str::from_utf8(plaintext.expose_secret())?.to_owned());
        let key = Key::decode_base58(network.network_type(), &text)
            .map_err(|_| StoredTransparentKeyError::Encoding)?;
        if key.pubkey() == self.pubkey {
            Ok(*key.secret())
        } else {
            Err(StoredTransparentKeyError::Mismatch.into())
        }
    }
}

/// An imported seed, as the config file holds it.
#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum SeedEncoding {
    Bip39 {
        /// The Bech32m encoding of the ZIP 32 fingerprint of the seed.
        fingerprint: String,
        language: PhraseLanguage,
        /// The armored age file whose plaintext is the mnemonic phrase.
        ciphertext: String,
    },
    Raw {
        /// The Bech32m encoding of the ZIP 32 fingerprint of the seed.
        fingerprint: String,
        /// The armored age file whose plaintext is the seed in hexadecimal.
        ciphertext: String,
    },
}

impl SeedEncoding {
    /// Encrypts a seed. `fingerprint` is the fingerprint of the seed of `material`.
    fn encrypt<'a>(
        recipients: impl Iterator<Item = &'a dyn age::Recipient>,
        material: &SeedMaterial,
        fingerprint: &SeedFingerprint,
    ) -> Result<Self, anyhow::Error> {
        let fingerprint = fingerprint.to_string();
        Ok(match material {
            SeedMaterial::Bip39 { phrase, language } => SeedEncoding::Bip39 {
                fingerprint,
                language: *language,
                ciphertext: encrypt_armored(recipients, phrase.expose_secret().as_bytes())?,
            },
            SeedMaterial::Raw(bytes) => {
                let hexadecimal = SecretString::new(hex::encode(bytes.expose_secret()));
                SeedEncoding::Raw {
                    fingerprint,
                    ciphertext: encrypt_armored(
                        recipients,
                        hexadecimal.expose_secret().as_bytes(),
                    )?,
                }
            }
        })
    }
}

impl SeedKind {
    /// Interprets the plaintext of a stored seed of this kind.
    fn material(self, plaintext: SecretVec<u8>) -> Result<SeedMaterial, anyhow::Error> {
        let text = std::str::from_utf8(plaintext.expose_secret())?;
        Ok(match self {
            SeedKind::Bip39(language) => SeedMaterial::Bip39 {
                phrase: SecretString::new(text.to_owned()),
                language,
            },
            SeedKind::Raw => SeedMaterial::Raw(SecretVec::new(
                hex::decode(text).map_err(|_| StoredSeedError::NotHexadecimal)?,
            )),
        })
    }
}

impl StoredSeed {
    /// Interprets an entry of the config file.
    fn from_encoding(encoding: &SeedEncoding) -> Result<Self, error::Error> {
        let (fingerprint, kind, ciphertext) = match encoding {
            SeedEncoding::Bip39 {
                fingerprint,
                language,
                ciphertext,
            } => (fingerprint, SeedKind::Bip39(*language), ciphertext),
            SeedEncoding::Raw {
                fingerprint,
                ciphertext,
            } => (fingerprint, SeedKind::Raw, ciphertext),
        };
        Ok(Self {
            fingerprint: fingerprint
                .parse()
                .map_err(|_| error::Error::InvalidKeysFile)?,
            kind,
            ciphertext: ciphertext.clone(),
        })
    }

    /// Decrypts the seed.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `identities` are the age identities to decrypt with.
    ///
    /// Outputs: the seed with its material. An error if no identity decrypts the seed, if the
    /// plaintext is not a seed of this kind, or if the seed has another fingerprint.
    ///
    /// Side effects: None.
    fn decrypt(
        &self,
        identities: &mut dyn Iterator<Item = &dyn age::Identity>,
    ) -> Result<(SeedMaterial, Seed), anyhow::Error> {
        let material = self
            .kind
            .material(decrypt_armored(identities, &self.ciphertext)?)?;
        let seed = material.seed()?;
        if seed.fingerprint() == &self.fingerprint {
            Ok((material, seed))
        } else {
            Err(StoredSeedError::Mismatch.into())
        }
    }
}

fn encrypt_mnemonic<'a>(
    recipients: impl Iterator<Item = &'a dyn age::Recipient>,
    mnemonic: &Mnemonic,
) -> Result<String, anyhow::Error> {
    encrypt_armored(recipients, mnemonic.phrase().as_bytes())
}

/// Encrypts `plaintext` as an armored age file.
fn encrypt_armored<'a>(
    recipients: impl Iterator<Item = &'a dyn age::Recipient>,
    plaintext: &[u8],
) -> Result<String, anyhow::Error> {
    let encryptor = age::Encryptor::with_recipients(recipients)?;
    let mut ciphertext = vec![];
    let mut writer = encryptor.wrap_output(age::armor::ArmoredWriter::wrap_output(
        &mut ciphertext,
        age::armor::Format::AsciiArmor,
    )?)?;
    writer.write_all(plaintext)?;
    writer.finish().and_then(|armor| armor.finish())?;
    Ok(String::from_utf8(ciphertext).expect("armor is valid UTF-8"))
}

/// Decrypts an armored age file.
fn decrypt_armored<'a>(
    identities: impl Iterator<Item = &'a dyn age::Identity>,
    ciphertext: &str,
) -> Result<SecretVec<u8>, anyhow::Error> {
    let decryptor = age::Decryptor::new(age::armor::ArmoredReader::new(ciphertext.as_bytes()))?;
    let mut buf = vec![];
    // We intentionally do not use `?` on the result of the following expression because doing so
    // in the case of a partial failure could result in part of the secret data being read into
    // `buf`, which would not then be properly zeroized. Instead, we take ownership of the buffer
    // in construction of a `SecretVec` to ensure that the memory is zeroed out when we raise
    // the error on the following line.
    let ret = decryptor.decrypt(identities)?.read_to_end(&mut buf);
    let res = SecretVec::new(buf);
    ret?;
    Ok(res)
}

fn decrypt_seed<'a>(
    identities: impl Iterator<Item = &'a dyn age::Identity>,
    ciphertext: &str,
) -> Result<SecretVec<u8>, anyhow::Error> {
    Ok(SeedKind::Bip39(PhraseLanguage::English)
        .material(decrypt_armored(identities, ciphertext)?)?
        .seed()?
        .into_bytes())
}

pub(crate) fn get_wallet_network<P: AsRef<Path>>(
    wallet_dir: Option<P>,
) -> Result<Network, anyhow::Error> {
    Ok(WalletConfig::read(wallet_dir)?.network)
}

#[cfg(all(test, feature = "regtest_support"))]
mod tests {
    use super::*;
    use zcash_protocol::consensus::NetworkUpgrade;

    /// A regtest wallet config persisted by `init` must carry the activation
    /// heights into `keys.toml` and reconstruct them on read, so commands
    /// after `init` build transactions against the same chain.
    #[test]
    fn regtest_activation_heights_persist_and_reload() {
        let dir =
            std::env::temp_dir().join(format!("zcash-devtool-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let dir = dir.to_str().unwrap().to_string();

        let heights: ActivationHeights = toml::from_str(
            "overwinter = 1\nsapling = 1\nblossom = 1\nheartwood = 1\ncanopy = 1\n\
             nu5 = 2\nnu6 = 2\nnu6_1 = 5\nnu6_2 = \"never\"\n",
        )
        .unwrap();
        let network = Network::Regtest(heights.checked().unwrap());

        WalletConfig::init_without_mnemonic(Some(&dir), BlockHeight::from_u32(0), network).unwrap();

        // The persisted file records the heights as a table, verbatim: the
        // explicit "never" survives and the absent nu6_3 stays absent.
        let keys_toml = fs::read_to_string(Path::new(&dir).join(KEYS_FILE)).unwrap();
        assert!(keys_toml.contains("[activation_heights]"), "{keys_toml}");
        assert!(keys_toml.contains("nu6_2 = \"never\""), "{keys_toml}");
        assert!(!keys_toml.contains("nu6_3"), "{keys_toml}");

        let reloaded = WalletConfig::read(Some(&dir)).unwrap();
        match reloaded.network {
            net @ Network::Regtest(heights) => {
                assert_eq!(
                    net.activation_height(NetworkUpgrade::Nu5),
                    Some(BlockHeight::from_u32(2))
                );
                assert_eq!(
                    net.activation_height(NetworkUpgrade::Nu6_1),
                    Some(BlockHeight::from_u32(5))
                );
                assert_eq!(net.activation_height(NetworkUpgrade::Nu6_2), None);
                assert_eq!(net.activation_height(NetworkUpgrade::Nu6_3), None);
                assert_eq!(
                    heights.stated().nu6_2,
                    Some(crate::data::HeightSetting::Never)
                );
                assert_eq!(heights.stated().nu6_3, None);
            }
            other => panic!("expected regtest, got {other:?}"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression: a `keys.toml` persisted by a pre-NU6.3 binary (integer
    /// heights, no `nu6_3` key) must keep loading, with the same consensus
    /// view it had under that binary; the absent `nu6_3` reads as inactive.
    #[test]
    fn legacy_keys_toml_without_nu6_3_loads() {
        let dir = std::env::temp_dir().join(format!(
            "zcash-devtool-cfg-legacy-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Verbatim shape of a wallet config written before NU6.3 support.
        fs::write(
            dir.join(KEYS_FILE),
            "network = \"regtest\"\n\
             birthday = 0\n\
             \n\
             [activation_heights]\n\
             overwinter = 1\n\
             sapling = 1\n\
             blossom = 1\n\
             heartwood = 1\n\
             canopy = 1\n\
             nu5 = 2\n\
             nu6 = 2\n\
             nu6_1 = 2\n\
             nu6_2 = 2\n",
        )
        .unwrap();

        let config = WalletConfig::read(Some(&dir)).unwrap();
        let net = config.network();
        assert_eq!(
            net.activation_height(NetworkUpgrade::Nu6_2),
            Some(BlockHeight::from_u32(2))
        );
        assert_eq!(net.activation_height(NetworkUpgrade::Nu6_3), None);
        assert_eq!(config.birthday(), BlockHeight::from_u32(0));

        fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression: a regtest wallet config with no `[activation_heights]`
    /// table at all is still rejected outright, as before the upgrade.
    #[test]
    fn regtest_keys_toml_missing_heights_table_still_errors() {
        let dir = std::env::temp_dir().join(format!(
            "zcash-devtool-cfg-noheights-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join(KEYS_FILE), "network = \"regtest\"\nbirthday = 0\n").unwrap();
        assert!(WalletConfig::read(Some(&dir)).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression: non-regtest wallet configs never carried activation
    /// heights and must keep loading without them, defaulting the birthday
    /// to the network's Sapling activation height when unset.
    #[test]
    fn test_network_keys_toml_loads_without_heights() {
        let dir = std::env::temp_dir().join(format!(
            "zcash-devtool-cfg-testnet-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join(KEYS_FILE), "network = \"test\"\n").unwrap();
        let config = WalletConfig::read(Some(&dir)).unwrap();
        assert_eq!(
            Some(config.birthday()),
            config
                .network()
                .activation_height(consensus::NetworkUpgrade::Sapling)
        );

        fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod sapling_key_tests {
    use super::*;
    use crate::sapling_key::decode_sapling_key;
    use bip0039::English;
    use zcash_protocol::consensus::NetworkType;

    const PHRASE: &str = "wine gesture someone salmon deposit fit depart marble seed chat sick \
                          wood illegal trim coast scheme sword enter shiver disagree marble \
                          short blind carry";

    fn key(seed: u8) -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[seed; 32]).unwrap()
    }

    fn viewing_key(seed: u8) -> DiversifiableFullViewingKey {
        key(seed).to_diversifiable_full_viewing_key()
    }

    /// A wallet directory of `network` with the mnemonic [`PHRASE`], and its identity.
    fn wallet(network: Network) -> (tempfile::TempDir, age::pq::Identity) {
        let dir = tempfile::tempdir().unwrap();
        let id = age::pq::Identity::generate();
        WalletConfig::init_with_mnemonic(
            Some(dir.path()),
            std::iter::once(&id.to_public() as _),
            &<Mnemonic<English>>::from_phrase(PHRASE).unwrap(),
            BlockHeight::from_u32(500_000),
            network,
        )
        .unwrap();
        (dir, id)
    }

    fn store(dir: &Path, id: &age::pq::Identity, seed: u8) {
        WalletConfig::store_sapling_key(
            Some(dir),
            std::iter::once(&id.to_public() as _),
            &key(seed),
        )
        .unwrap();
    }

    fn decrypt(
        dir: &Path,
        id: &age::pq::Identity,
        seed: u8,
    ) -> Result<Option<ExtendedSpendingKey>, anyhow::Error> {
        WalletConfig::read(Some(dir))
            .unwrap()
            .decrypt_sapling_key(std::iter::once(id as _), &viewing_key(seed))
    }

    #[test]
    fn a_stored_key_decrypts_to_the_same_key() {
        let (dir, id) = wallet(Network::Main);
        store(dir.path(), &id, 1);
        store(dir.path(), &id, 2);
        assert_eq!(decrypt(dir.path(), &id, 1).unwrap(), Some(key(1)));
        assert_eq!(decrypt(dir.path(), &id, 2).unwrap(), Some(key(2)));
        assert_eq!(decrypt(dir.path(), &id, 3).unwrap(), None);
        assert_eq!(
            WalletConfig::read(Some(dir.path()))
                .unwrap()
                .sapling_viewing_keys(),
            vec![viewing_key(1), viewing_key(2)]
        );
    }

    #[test]
    fn storing_a_key_again_replaces_its_entry() {
        let (dir, id) = wallet(Network::Main);
        store(dir.path(), &id, 1);
        let other = age::pq::Identity::generate();
        store(dir.path(), &other, 1);
        assert_eq!(
            WalletConfig::read(Some(dir.path()))
                .unwrap()
                .sapling_viewing_keys(),
            vec![viewing_key(1)]
        );
        assert_eq!(decrypt(dir.path(), &other, 1).unwrap(), Some(key(1)));
    }

    #[test]
    fn another_identity_does_not_decrypt_a_key() {
        let (dir, id) = wallet(Network::Main);
        store(dir.path(), &id, 1);
        assert!(decrypt(dir.path(), &age::pq::Identity::generate(), 1).is_err());
    }

    /// Writes `text` into the config file after the first occurrence of `after`.
    fn insert(dir: &Path, after: &str, text: &str) {
        let path = dir.join(KEYS_FILE);
        let (before, rest) = {
            let file = fs::read_to_string(&path).unwrap();
            let at = file.find(after).unwrap() + after.len();
            (file[..at].to_owned(), file[at..].to_owned())
        };
        fs::write(&path, format!("{before}{text}{rest}")).unwrap();
    }

    #[test]
    fn a_config_with_an_unknown_field_is_refused_and_kept() {
        for (after, text) in [
            ("network = \"main\"\n", "later = 1\n"),
            ("[[sapling_extsk]]\n", "later = 1\n"),
            ("", "[[later]]\nciphertext = \"x\"\n\n"),
        ] {
            let (dir, id) = wallet(Network::Main);
            store(dir.path(), &id, 1);
            if after.is_empty() {
                // A table must follow the fields of the top level.
                let path = dir.path().join(KEYS_FILE);
                let file = fs::read_to_string(&path).unwrap();
                fs::write(&path, format!("{file}\n{text}")).unwrap();
            } else {
                insert(dir.path(), after, text);
            }
            let before = fs::read(dir.path().join(KEYS_FILE)).unwrap();

            let error = WalletConfig::read(Some(dir.path())).err().unwrap();
            assert!(
                matches!(
                    error.downcast_ref::<ConfigFileError>(),
                    Some(ConfigFileError::Parse { .. })
                ),
                "{error:?}"
            );
            assert!(
                WalletConfig::store_sapling_key(
                    Some(dir.path()),
                    std::iter::once(&id.to_public() as _),
                    &key(2),
                )
                .is_err()
            );
            assert_eq!(fs::read(dir.path().join(KEYS_FILE)).unwrap(), before);
        }
    }

    #[test]
    fn an_entry_whose_key_is_not_the_key_of_its_viewing_key_is_refused() {
        let (dir, id) = wallet(Network::Main);
        store(dir.path(), &id, 1);
        store(dir.path(), &id, 2);
        // Exchange the ciphertexts of the two entries.
        let path = dir.path().join(KEYS_FILE);
        let mut file: ConfigEncoding = toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let first = file.sapling_extsk[0].ciphertext.clone();
        file.sapling_extsk[0].ciphertext = file.sapling_extsk[1].ciphertext.clone();
        file.sapling_extsk[1].ciphertext = first;
        fs::write(&path, toml::to_string(&file).unwrap()).unwrap();
        assert!(decrypt(dir.path(), &id, 1).is_err());
    }

    #[test]
    fn storing_a_key_keeps_the_rest_of_the_config() {
        let (dir, id) = wallet(Network::Main);
        let before = WalletConfig::read(Some(dir.path())).unwrap();
        store(dir.path(), &id, 1);
        let after = WalletConfig::read(Some(dir.path())).unwrap();
        assert_eq!(after.network().name(), "main");
        assert_eq!(after.birthday(), before.birthday());
        assert_eq!(after.seed_ciphertext, before.seed_ciphertext);
    }

    #[cfg(feature = "regtest_support")]
    #[test]
    fn storing_a_key_keeps_the_regtest_heights() {
        let heights: ActivationHeights = toml::from_str(
            "overwinter = 1\nsapling = 1\nblossom = 1\nheartwood = 1\ncanopy = 1\n\
             nu5 = 2\nnu6 = \"never\"\n",
        )
        .unwrap();
        let (dir, id) = wallet(Network::Regtest(heights.checked().unwrap()));
        store(dir.path(), &id, 1);
        match WalletConfig::read(Some(dir.path())).unwrap().network() {
            Network::Regtest(kept) => assert_eq!(kept.stated(), heights),
            other => panic!("expected regtest, got {other:?}"),
        }
        assert_eq!(decrypt(dir.path(), &id, 1).unwrap(), Some(key(1)));
    }

    #[test]
    fn the_file_holds_the_key_only_as_an_age_file_of_its_bech32_encoding() {
        let (dir, id) = wallet(Network::Test);
        store(dir.path(), &id, 1);
        let text = fs::read_to_string(dir.path().join(KEYS_FILE)).unwrap();
        assert!(!text.contains("secret-extended-key"), "{text}");
        let file: ConfigEncoding = toml::from_str(&text).unwrap();
        let plaintext =
            decrypt_armored(std::iter::once(&id as _), &file.sapling_extsk[0].ciphertext).unwrap();
        assert_eq!(
            decode_sapling_key(std::str::from_utf8(plaintext.expose_secret()).unwrap()),
            Ok((NetworkType::Test, key(1)))
        );
    }

    #[cfg(unix)]
    #[test]
    fn storing_a_key_keeps_a_symbolic_link() {
        let (dir, id) = wallet(Network::Main);
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("real-keys.toml");
        let link = dir.path().join(KEYS_FILE);
        fs::rename(&link, &target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        store(dir.path(), &id, 1);
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(decrypt(dir.path(), &id, 1).unwrap(), Some(key(1)));
    }
}

/// Seed encryption is the one place where a dependency upgrade can silently
/// lock users out of an existing wallet, so these tests pin the on-disk
/// format rather than just exercising the current API against itself.
#[cfg(test)]
mod age_compat_tests {
    use super::*;
    use bip0039::English;

    /// Test-only key. It protects nothing but the fixture below.
    const TEST_IDENTITY: &str =
        "AGE-SECRET-KEY-1T2376TDD3NNRFPKVU9VAK8E8HP6P5HW6KL0WTYZAFKAFMQX8SKMSHNQELQ";

    /// The same throwaway mnemonic already published in `.github/workflows/speed.yml`.
    const TEST_PHRASE: &str = "wine gesture someone salmon deposit fit depart marble seed chat \
                               sick wood illegal trim coast scheme sword enter shiver disagree \
                               marble short blind carry";

    /// Produced by `encrypt_mnemonic` while this crate was still on age 0.11,
    /// standing in for a `keys.toml` written by an older build of the tool.
    const AGE_0_11_CIPHERTEXT: &str = "\
-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSArei9Ua29rWlg3aFdqSTcx
YzBKbExoWFUxYUhwaFl5Y0xSVzJlaTV2U3hRCjBWMkhRdDVhWjJsM0Q3dVhCZnNE
ZU9VcVV6bW9TTE1DdVNVbEluMi9uL2sKLT4gMlNFc30tZ3JlYXNlIEVgClVKYUhy
Rm9nRjltclg1Vks3SlVyUG5Vc2RWdGNaYmxOS0RtVjlZam0KLS0tIFkrR0dBbjdW
STErSXlNZWhFcnNMaGYxZjN6bTJQd0xROUJKMlZSOWhkYTgK6aEEcSwPN4JRdAhP
2m8mgN+4f/4hIRMsBuiMm1GYQyYJzLQ4z2pK+QMzJVsUYcG7QOGRaDeOr0F9n45k
j3GXXXAowjUwmgG6J34Z2PR904VFX35hdgxoaZZiijrJzvZ2N+6NI9r6FdNq5HWs
YbqDyi3goiJhF8/i5yYqiwrQXvZ/TzK026b7iVHT45qGGzDwYIjy3JDIz8NRXZmB
jRW+ziYGUZgR+/lTdkPqVkIYF3HD73VeQcAN6Q==
-----END AGE ENCRYPTED FILE-----
";

    fn phrase() -> String {
        TEST_PHRASE.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// BIP-39 seed for `TEST_PHRASE` with an empty passphrase, computed
    /// independently of this crate's dependencies as
    /// `PBKDF2-HMAC-SHA512(phrase, "mnemonic", 2048, 64)`. Hard-coded rather
    /// than derived through `bip0039` so that a change in how that crate
    /// derives seeds is caught here instead of cancelling itself out.
    const EXPECTED_SEED_HEX: &str = "9070562a53e5306c09ff0b3f30924658001139798a7a07c42b43c07751fdb43a\
                                     6ac32f5a11f7015025b4558a115ecbee7a6aa62824f698f844d49e97550d20db";

    fn identity() -> age::x25519::Identity {
        TEST_IDENTITY.parse().expect("test identity parses")
    }

    /// A wallet whose seed was encrypted by an age 0.11 build must still open.
    #[test]
    fn ciphertext_written_by_age_0_11_still_decrypts() {
        let id = identity();
        let recovered = decrypt_armored(
            std::iter::once(&id as &dyn age::Identity),
            AGE_0_11_CIPHERTEXT,
        )
        .expect("age 0.11 ciphertext decrypts under the current age release");

        assert_eq!(
            std::str::from_utf8(recovered.expose_secret()).unwrap(),
            phrase(),
        );
    }

    /// ...and must derive the same seed, not merely the same mnemonic bytes.
    #[test]
    fn seed_from_age_0_11_ciphertext_is_unchanged() {
        let id = identity();
        let seed = decrypt_seed(
            std::iter::once(&id as &dyn age::Identity),
            AGE_0_11_CIPHERTEXT,
        )
        .expect("seed derives from the age 0.11 ciphertext");

        assert_eq!(
            hex::encode(seed.expose_secret()),
            EXPECTED_SEED_HEX.split_whitespace().collect::<String>(),
        );
    }

    /// Guard the other direction: what we write today must read back.
    #[test]
    fn encrypt_decrypt_round_trips() {
        let id = identity();
        let recipient = id.to_public();
        let mnemonic = <Mnemonic<English>>::from_phrase(phrase()).unwrap();

        let ciphertext = encrypt_mnemonic(
            std::iter::once(&recipient as &dyn age::Recipient),
            &mnemonic,
        )
        .expect("encryption succeeds");

        let recovered = decrypt_armored(std::iter::once(&id as &dyn age::Identity), &ciphertext)
            .expect("round trip decrypts");

        assert_eq!(
            std::str::from_utf8(recovered.expose_secret()).unwrap(),
            phrase(),
        );
    }
}

#[cfg(test)]
mod seed_tests {
    use super::*;
    use bip0039::{Count, English, Japanese};

    /// A wallet directory, and the identity that decrypts the keys of the wallet.
    struct Wallet {
        dir: tempfile::TempDir,
        id: age::pq::Identity,
    }

    fn identities(id: &age::pq::Identity) -> [Box<dyn Identity + Send + Sync>; 1] {
        [Box::new(id.clone())]
    }

    impl Wallet {
        fn new(own: Option<&Mnemonic<English>>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let id = age::pq::Identity::generate();
            let birthday = BlockHeight::from_u32(500_000);
            match own {
                Some(mnemonic) => WalletConfig::init_with_mnemonic(
                    Some(dir.path()),
                    std::iter::once(&id.to_public() as _),
                    mnemonic,
                    birthday,
                    Network::Main,
                ),
                None => {
                    WalletConfig::init_without_mnemonic(Some(dir.path()), birthday, Network::Main)
                }
            }
            .unwrap();
            Self { dir, id }
        }

        fn store_as(
            &self,
            id: &age::pq::Identity,
            keys: &NewKeys,
        ) -> Result<AddedKeys, anyhow::Error> {
            WalletConfig::store_keys(
                Some(self.dir.path()),
                &identities(id),
                &[&id.to_public()],
                keys,
            )
        }

        fn store(&self, keys: &NewKeys) -> AddedKeys {
            self.store_as(&self.id, keys).unwrap()
        }

        fn config(&self) -> WalletConfig {
            WalletConfig::read(Some(self.dir.path())).unwrap()
        }

        fn file(&self) -> String {
            fs::read_to_string(self.dir.path().join(KEYS_FILE)).unwrap()
        }

        fn default_seed(&self) -> Option<SeedFingerprint> {
            self.config()
                .decrypt_default_seed(&identities(&self.id))
                .unwrap()
                .map(|seed| *seed.fingerprint())
        }

        fn holds(&self, fingerprint: &SeedFingerprint) -> bool {
            self.config()
                .decrypt_seed_with_fingerprint(&identities(&self.id), fingerprint)
                .unwrap()
                .is_some_and(|seed| seed.fingerprint() == fingerprint)
        }
    }

    fn raw(byte: u8) -> SeedMaterial {
        SeedMaterial::Raw(SecretVec::new(vec![byte; 32]))
    }

    fn bip39(mnemonic: &Mnemonic<English>) -> SeedMaterial {
        SeedMaterial::Bip39 {
            phrase: SecretString::new(mnemonic.phrase().to_owned()),
            language: PhraseLanguage::English,
        }
    }

    fn japanese() -> SeedMaterial {
        SeedMaterial::Bip39 {
            phrase: SecretString::new(
                <Mnemonic<Japanese>>::from_entropy([3; 32])
                    .unwrap()
                    .phrase()
                    .to_owned(),
            ),
            language: PhraseLanguage::Japanese,
        }
    }

    fn fingerprint(material: &SeedMaterial) -> SeedFingerprint {
        *material.seed().unwrap().fingerprint()
    }

    fn sapling(seed: u8) -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[seed; 32]).unwrap()
    }

    fn transparent(byte: u8) -> SecretKey {
        SecretKey::from_secret_bytes([byte; 32]).unwrap()
    }

    fn seeds(seeds: Vec<SeedMaterial>) -> NewKeys {
        NewKeys {
            seeds,
            sapling: vec![],
            transparent: vec![],
        }
    }

    #[test]
    fn stored_seeds_are_found_by_fingerprint() {
        let own = <Mnemonic<English>>::generate(Count::Words24);
        let wallet = Wallet::new(Some(&own));
        let added = wallet.store(&NewKeys {
            seeds: vec![raw(1), japanese()],
            sapling: vec![sapling(1)],
            transparent: vec![transparent(1), transparent(2)],
        });
        assert_eq!(
            added,
            AddedKeys {
                seeds: 2,
                sapling: 1,
                transparent: 2,
            }
        );

        let all = [bip39(&own), raw(1), japanese()].map(|material| fingerprint(&material));
        for fingerprint in &all {
            assert!(wallet.holds(fingerprint));
        }
        assert!(!wallet.holds(&fingerprint(&raw(2))));
        let decrypted = wallet
            .config()
            .decrypt_seeds(&identities(&wallet.id))
            .unwrap();
        assert!(
            decrypted
                .iter()
                .map(|(_, seed)| seed.fingerprint())
                .eq(all.iter())
        );
        assert_eq!(
            wallet.config().sapling_viewing_keys(),
            vec![sapling(1).to_diversifiable_full_viewing_key()]
        );
    }

    #[test]
    fn stored_transparent_keys_are_found_by_address() {
        let wallet = Wallet::new(None);
        wallet.store(&NewKeys {
            transparent: vec![transparent(1), transparent(2)],
            ..NewKeys::default()
        });
        let config = wallet.config();
        let address = |byte| TransparentAddress::from_pubkey(&transparent(byte).public_key());
        assert_eq!(
            config.transparent_key_addresses(),
            HashSet::from([address(1), address(2)])
        );
        assert_eq!(
            config
                .decrypt_transparent_keys(
                    &identities(&wallet.id),
                    &HashSet::from([address(2), address(3)]),
                )
                .unwrap(),
            HashMap::from([(address(2), transparent(2))])
        );
    }

    #[test]
    fn a_transparent_key_under_another_public_key_is_refused() {
        let wallet = Wallet::new(None);
        wallet.store(&NewKeys {
            transparent: vec![transparent(1)],
            ..NewKeys::default()
        });
        let pubkey = |byte| hex::encode(transparent(byte).public_key().serialize());
        let file = wallet.file().replace(&pubkey(1), &pubkey(2));
        fs::write(wallet.dir.path().join(KEYS_FILE), file).unwrap();
        let config = wallet.config();
        let error = config
            .decrypt_transparent_keys(&identities(&wallet.id), &config.transparent_key_addresses())
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(StoredTransparentKeyError::Mismatch)
        ));
    }

    #[test]
    fn the_default_seed_is_the_own_mnemonic_or_the_first_imported_one() {
        let own = <Mnemonic<English>>::generate(Count::Words24);
        let wallet = Wallet::new(Some(&own));
        wallet.store(&seeds(vec![japanese()]));
        assert_eq!(wallet.default_seed(), Some(fingerprint(&bip39(&own))));

        let wallet = Wallet::new(None);
        assert_eq!(wallet.default_seed(), None);
        wallet.store(&seeds(vec![raw(1)]));
        assert_eq!(wallet.default_seed(), None);
        wallet.store(&seeds(vec![japanese(), bip39(&own)]));
        assert_eq!(wallet.default_seed(), Some(fingerprint(&japanese())));
    }

    #[test]
    fn a_key_that_the_wallet_holds_is_not_stored_again() {
        let own = <Mnemonic<English>>::generate(Count::Words24);
        let wallet = Wallet::new(Some(&own));
        let keys = NewKeys {
            seeds: vec![bip39(&own), raw(1), raw(1)],
            sapling: vec![sapling(1), sapling(1)],
            transparent: vec![transparent(1), transparent(1)],
        };
        assert_eq!(
            wallet.store(&keys),
            AddedKeys {
                seeds: 1,
                sapling: 1,
                transparent: 1,
            }
        );
        let file = wallet.file();
        assert_eq!(wallet.store(&keys), AddedKeys::default());
        assert_eq!(wallet.file(), file);
    }

    #[test]
    fn keys_are_not_stored_for_an_identity_that_does_not_decrypt_the_held_ones() {
        let other = age::pq::Identity::generate();
        let held = [
            NewKeys::default(),
            seeds(vec![raw(1)]),
            NewKeys {
                seeds: vec![],
                sapling: vec![sapling(1)],
                transparent: vec![],
            },
            NewKeys {
                seeds: vec![],
                sapling: vec![],
                transparent: vec![transparent(1)],
            },
        ];
        for (own, held) in [
            (
                Some(<Mnemonic<English>>::generate(Count::Words24)),
                &held[0],
            ),
            (None, &held[1]),
            (None, &held[2]),
            (None, &held[3]),
        ] {
            let wallet = Wallet::new(own.as_ref());
            wallet.store(held);
            let file = wallet.file();
            assert!(wallet.store_as(&other, &seeds(vec![raw(2)])).is_err());
            assert_eq!(wallet.file(), file);
        }
    }

    #[test]
    fn an_invalid_seed_stores_no_key() {
        let wallet = Wallet::new(None);
        let file = wallet.file();
        let short = SeedMaterial::Raw(SecretVec::new(vec![1; 31]));
        assert!(
            wallet
                .store_as(&wallet.id, &seeds(vec![raw(1), short]))
                .is_err()
        );
        assert_eq!(wallet.file(), file);
    }

    #[test]
    fn the_file_holds_a_seed_only_as_an_age_file() {
        let wallet = Wallet::new(None);
        let own = <Mnemonic<English>>::generate(Count::Words24);
        wallet.store(&seeds(vec![bip39(&own), raw(0xAB)]));
        let text = wallet.file();
        assert!(!text.contains(own.phrase()) && !text.contains("abababab"));

        let file: ConfigEncoding = toml::from_str(&text).unwrap();
        let [
            SeedEncoding::Bip39 {
                fingerprint: first,
                language: PhraseLanguage::English,
                ciphertext: phrase,
            },
            SeedEncoding::Raw {
                fingerprint: second,
                ciphertext: hexadecimal,
            },
        ] = &file.seed[..]
        else {
            panic!("unexpected entries: {text}");
        };
        assert_eq!(first, &fingerprint(&bip39(&own)).to_string());
        assert_eq!(second, &fingerprint(&raw(0xAB)).to_string());
        let plaintext = |ciphertext| {
            let plaintext = decrypt_armored(std::iter::once(&wallet.id as _), ciphertext).unwrap();
            String::from_utf8(plaintext.expose_secret().clone()).unwrap()
        };
        assert_eq!(plaintext(phrase), own.phrase());
        assert_eq!(plaintext(hexadecimal), "ab".repeat(32));
    }

    #[test]
    fn the_entry_of_a_seed_names_its_kind_and_its_language() {
        let wallet = Wallet::new(None);
        wallet.store(&seeds(vec![japanese(), raw(1)]));
        let file: toml::Table = toml::from_str(&wallet.file()).unwrap();
        let entry = |index: usize, field: &str| {
            file["seed"][index]
                .get(field)
                .map(|value| value.as_str().unwrap().to_owned())
        };
        assert_eq!(entry(0, "kind").as_deref(), Some("bip39"));
        assert_eq!(entry(0, "language").as_deref(), Some("japanese"));
        assert_eq!(entry(1, "kind").as_deref(), Some("raw"));
        assert_eq!(entry(1, "language"), None);
    }

    #[test]
    fn a_seed_entry_with_an_unknown_field_is_refused() {
        for material in [japanese(), raw(1)] {
            let wallet = Wallet::new(None);
            wallet.store(&seeds(vec![material]));
            let file = wallet.file();
            fs::write(
                wallet.dir.path().join(KEYS_FILE),
                file.replace("[[seed]]\n", "[[seed]]\nlater = 1\n"),
            )
            .unwrap();
            assert!(WalletConfig::read(Some(wallet.dir.path())).is_err());
        }
    }

    #[test]
    fn a_seed_that_does_not_match_its_entry_is_refused() {
        let wallet = Wallet::new(None);
        wallet.store(&seeds(vec![raw(1)]));
        let (right, wrong) = (fingerprint(&raw(1)), fingerprint(&raw(2)));
        let file = wallet.file();
        fs::write(
            wallet.dir.path().join(KEYS_FILE),
            file.replace(&right.to_string(), &wrong.to_string()),
        )
        .unwrap();
        assert!(
            wallet
                .config()
                .decrypt_seed_with_fingerprint(&identities(&wallet.id), &wrong)
                .is_err()
        );
        assert!(
            wallet
                .config()
                .decrypt_seeds(&identities(&wallet.id))
                .is_err()
        );
    }
}
