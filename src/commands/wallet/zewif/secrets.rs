//! The keys that an import takes from the secret store of a ZeWIF document.

use std::collections::{BTreeMap, BTreeSet};

use age::Identity;
use sapling::zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey};
use secp256k1::PublicKey;
use secrecy::{ExposeSecret as _, SecretString, SecretVec};
use transparent::address::TransparentAddress;
use zcash_keys::{
    constants::{hrp_sapling_extended_full_viewing_key, hrp_sapling_extended_spending_key},
    encoding::{AddressCodec as _, decode_extended_full_viewing_key, decode_extended_spending_key},
    keys::{
        DerivationError, UnifiedFullViewingKey, UnifiedSpendingKey,
        transparent::{Key, NonHardenedChildIndex, TransparentKeyScope},
        zcashd::LegacyAddressIndex,
    },
};
use zcash_protocol::consensus::{NetworkConstants as _, Parameters};
use zip32::{AccountId, ChildIndex, fingerprint::SeedFingerprint};

use crate::{
    config::NewKeys,
    seed::{PhraseLanguage, Seed, SeedError, SeedMaterial},
    spend_authority::is_sapling_only,
};

/// A reason why the keys of a document cannot be imported. The messages never repeat a part of a
/// key.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SecretsError {
    /// The document has no secret store.
    #[error("the ZeWIF file contains no keys; import it with --view-only")]
    NoSecrets,
    /// The secret store is encrypted, and the identities do not decrypt it.
    #[error("cannot decrypt the keys of the ZeWIF file with this identity file")]
    Decrypt(#[source] ::zewif::Error),
    /// A seed is recorded under a text that is not a seed fingerprint.
    #[error("the ZeWIF file records a seed with an invalid fingerprint")]
    FingerprintEncoding,
    /// A seed is not valid.
    #[error("the ZeWIF file contains an invalid seed with the fingerprint {fingerprint}")]
    Seed {
        fingerprint: SeedFingerprint,
        source: SeedError,
    },
    /// A seed has another fingerprint than the recorded one.
    #[error(
        "the ZeWIF file records a seed with the fingerprint {recorded}, but the fingerprint of \
         the seed is {computed}"
    )]
    FingerprintMismatch {
        recorded: SeedFingerprint,
        computed: SeedFingerprint,
    },
    /// The language of a mnemonic phrase is not one of BIP 39.
    #[error(
        "the ZeWIF file records a language that is not a BIP 39 language for the mnemonic phrase \
         of the seed with the fingerprint {fingerprint}"
    )]
    UnknownLanguage { fingerprint: SeedFingerprint },
    /// A Sapling spending key or its viewing key is not a key of the network.
    #[error("the ZeWIF file contains a Sapling key that is not a key of the wallet's network")]
    SaplingKeyEncoding,
    /// A Sapling spending key has another viewing key than the recorded one.
    #[error("the ZeWIF file contains a Sapling spending key that does not match its viewing key")]
    SaplingKeyMismatch,
    /// The viewing key of an account is not a key of the network.
    #[error(
        "the ZeWIF file contains an account whose viewing key is not a key of the wallet's network"
    )]
    ViewingKeyEncoding,
    /// An account records an account index or an address index that ZIP 32 does not permit.
    #[error("the ZeWIF file contains an account with an invalid ZIP 32 derivation")]
    DerivationPath,
    /// The keys of an account cannot be derived from its seed.
    #[error("cannot derive the keys of an account of the ZeWIF file from its seed: {0:?}")]
    Derivation(DerivationError),
}

/// How the importer of the wallet library adds an account of a document to the wallet.
pub(crate) enum ImportMethod {
    /// The importer derives the account from a seed of the document.
    Derived(Box<UnifiedSpendingKey>),
    /// The importer adds an account that has only a Sapling viewing key.
    SaplingOnly {
        viewing_key: Box<DiversifiableFullViewingKey>,
        /// The prepared document must not record the derivation of the account. Otherwise, the
        /// importer would derive another account from the seed.
        omit_derivation: bool,
    },
    /// The importer adds the account from its unified full viewing key.
    ViewingKey(Box<UnifiedFullViewingKey>),
    /// The importer leaves out the account.
    Skipped,
}

/// The numbers of spending keys of a document that an import leaves out, and that the devtool
/// cannot derive from the keys that it stores.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OmittedKeys {
    pub(crate) transparent: usize,
    pub(crate) sapling: usize,
    pub(crate) sprout: usize,
    pub(crate) unified: usize,
}

impl OmittedKeys {
    /// Whether the import leaves out a key.
    pub(crate) fn any(&self) -> bool {
        self != &Self::default()
    }
}

/// What an import takes from a document.
pub(crate) struct ImportPlan {
    /// The seeds of the document.
    pub(crate) seeds: Vec<Seed>,
    /// The keys to store in the wallet config.
    pub(crate) keys: NewKeys,
    /// The method for each account, by the index of its wallet in the document and its index in
    /// that wallet.
    pub(crate) methods: BTreeMap<(usize, usize), ImportMethod>,
    pub(crate) omitted: OmittedKeys,
}

impl ImportPlan {
    /// Whether the import stores the Sapling spending key of a viewing key.
    pub(crate) fn holds_sapling_key(&self, viewing_key: &DiversifiableFullViewingKey) -> bool {
        self.keys
            .sapling
            .iter()
            .any(|key| &key.to_diversifiable_full_viewing_key() == viewing_key)
    }
}

/// Decrypts the secret store of a document.
///
/// Preconditions: None.
///
/// Inputs: `document` is the document; `identities` are the age identities to decrypt with.
///
/// Outputs: the secret store. [`SecretsError::NoSecrets`] if the document has none.
/// [`SecretsError::Decrypt`] if no identity decrypts it, or if its content is not valid.
///
/// Side effects: None.
pub(crate) fn decrypt_secrets(
    document: &::zewif::Zewif,
    identities: &[Box<dyn Identity + Send + Sync>],
) -> Result<::zewif::SecretStore, SecretsError> {
    document
        .secrets()
        .ok_or(SecretsError::NoSecrets)?
        .decrypt(identities.iter().map(|i| i.as_ref() as _))
        .map_err(SecretsError::Decrypt)
}

/// Converts a seed of a document, and compares it with its recorded fingerprint.
fn seed_of(entry: &::zewif::SeedEntry) -> Result<(SeedMaterial, Seed), SecretsError> {
    use ::zewif::MnemonicLanguage as Language;

    let recorded = fingerprint_of(entry.fingerprint()).ok_or(SecretsError::FingerprintEncoding)?;
    let material = match entry.material() {
        ::zewif::SeedMaterial::Bip39Mnemonic(mnemonic) => SeedMaterial::Bip39 {
            phrase: SecretString::new(mnemonic.mnemonic().clone()),
            language: match mnemonic.language() {
                None | Some(Language::English) => PhraseLanguage::English,
                Some(Language::SimplifiedChinese) => PhraseLanguage::SimplifiedChinese,
                Some(Language::TraditionalChinese) => PhraseLanguage::TraditionalChinese,
                Some(Language::Czech) => PhraseLanguage::Czech,
                Some(Language::French) => PhraseLanguage::French,
                Some(Language::Italian) => PhraseLanguage::Italian,
                Some(Language::Japanese) => PhraseLanguage::Japanese,
                Some(Language::Korean) => PhraseLanguage::Korean,
                Some(Language::Portuguese) => PhraseLanguage::Portuguese,
                Some(Language::Spanish) => PhraseLanguage::Spanish,
                Some(Language::Other(_)) => {
                    return Err(SecretsError::UnknownLanguage {
                        fingerprint: recorded,
                    });
                }
            },
        },
        ::zewif::SeedMaterial::LegacySeed(seed) => {
            SeedMaterial::Raw(SecretVec::new(seed.as_bytes().to_vec()))
        }
    };
    let seed = material.seed().map_err(|source| SecretsError::Seed {
        fingerprint: recorded,
        source,
    })?;
    if seed.fingerprint() == &recorded {
        Ok((material, seed))
    } else {
        Err(SecretsError::FingerprintMismatch {
            recorded,
            computed: *seed.fingerprint(),
        })
    }
}

/// Decodes a seed fingerprint of a document. Returns `None` if the text is not the encoding of a
/// fingerprint, in lowercase or in uppercase.
fn fingerprint_of(recorded: &::zewif::SeedFingerprint) -> Option<SeedFingerprint> {
    // The parser accepts an encoding whose padding is not zero, which the importer refuses.
    recorded
        .encoding()
        .parse::<SeedFingerprint>()
        .ok()
        .filter(|parsed| parsed.to_string() == recorded.encoding().to_ascii_lowercase())
}

/// Checks the derivation that an account records, if any.
///
/// Preconditions: None.
///
/// Inputs: `account` is an account that the importer adds to the wallet.
///
/// Outputs: [`SecretsError::FingerprintEncoding`] or [`SecretsError::DerivationPath`] if the
/// derivation is not valid. The importer refuses a document with such an account.
///
/// Side effects: None.
fn check_derivation(account: &::zewif::Account) -> Result<(), SecretsError> {
    let Some(::zewif::KeySource::Derived(source)) = account.key_source() else {
        return Ok(());
    };
    fingerprint_of(source.seed_fingerprint()).ok_or(SecretsError::FingerprintEncoding)?;
    AccountId::try_from(source.account_index()).map_err(|_| SecretsError::DerivationPath)?;
    source
        .legacy_address_index()
        .map(LegacyAddressIndex::try_from)
        .transpose()
        .map(|_| ())
        .map_err(|_| SecretsError::DerivationPath)
}

/// Decodes a Sapling spending key of a document, and compares it with its recorded viewing key.
fn sapling_key_of<P: Parameters>(
    params: &P,
    entry: &::zewif::SaplingKeyEntry,
) -> Result<ExtendedSpendingKey, SecretsError> {
    let key = decode_extended_spending_key(
        hrp_sapling_extended_spending_key(params.network_type()),
        entry.spending_key().encoding(),
    )
    .map_err(|_| SecretsError::SaplingKeyEncoding)?;
    let viewing_key =
        sapling_viewing_key_of(params, entry.fvk()).ok_or(SecretsError::SaplingKeyEncoding)?;
    if key.to_diversifiable_full_viewing_key() == viewing_key {
        Ok(key)
    } else {
        Err(SecretsError::SaplingKeyMismatch)
    }
}

/// Decodes a Sapling viewing key of a document. Returns `None` if it is not a key of the network.
fn sapling_viewing_key_of<P: Parameters>(
    params: &P,
    viewing_key: &::zewif::sapling::SaplingExtendedFullViewingKey,
) -> Option<DiversifiableFullViewingKey> {
    decode_extended_full_viewing_key(
        hrp_sapling_extended_full_viewing_key(params.network_type()),
        viewing_key.encoding(),
    )
    .ok()
    .map(|key| key.to_diversifiable_full_viewing_key())
}

/// Returns the derivation of an account with its seed, if the document has that seed.
fn held_derivation<'a>(
    account: &'a ::zewif::Account,
    seeds: &'a [Seed],
) -> Option<(&'a Seed, &'a ::zewif::DerivedKeySource)> {
    let Some(::zewif::KeySource::Derived(source)) = account.key_source() else {
        return None;
    };
    let fingerprint = fingerprint_of(source.seed_fingerprint())?;
    seeds
        .iter()
        .find(|seed| seed.fingerprint() == &fingerprint)
        .map(|seed| (seed, source))
}

/// Finds how the importer adds an account.
///
/// Preconditions: the importer gets `seeds` and no other keys.
///
/// Inputs: `params` is the network of the wallet; `account` is the account; `seeds` are the seeds.
///
/// Outputs: the method. An error if the viewing key or the derivation of the account is not valid.
///
/// Side effects: None.
fn import_method<P: Parameters>(
    params: &P,
    account: &::zewif::Account,
    seeds: &[Seed],
) -> Result<ImportMethod, SecretsError> {
    let held = held_derivation(account, seeds);
    let derived = || {
        held.map(|(seed, source)| {
            let index = AccountId::try_from(source.account_index())
                .map_err(|_| SecretsError::DerivationPath)?;
            UnifiedSpendingKey::from_seed(params, seed.bytes().expose_secret(), index)
                .map(|usk| ImportMethod::Derived(Box::new(usk)))
                .map_err(SecretsError::Derivation)
        })
        .transpose()
    };
    match account.viewing_key() {
        ::zewif::AccountViewingKey::Ufvk(ufvk) => {
            check_derivation(account)?;
            let ufvk = UnifiedFullViewingKey::decode(params, ufvk.encoding())
                .map_err(|_| SecretsError::ViewingKeyEncoding)?;
            let has_legacy_index =
                held.is_some_and(|(_, source)| source.legacy_address_index().is_some());
            match ufvk.sapling().filter(|_| is_sapling_only(&ufvk)) {
                Some(viewing_key) if held.is_none() || has_legacy_index => {
                    Ok(ImportMethod::SaplingOnly {
                        viewing_key: Box::new(viewing_key.clone()),
                        omit_derivation: has_legacy_index,
                    })
                }
                _ => Ok(derived()?.unwrap_or(ImportMethod::ViewingKey(Box::new(ufvk)))),
            }
        }
        ::zewif::AccountViewingKey::SaplingExtFvk(viewing_key) => {
            check_derivation(account)?;
            sapling_viewing_key_of(params, viewing_key)
                .map(|viewing_key| ImportMethod::SaplingOnly {
                    viewing_key: Box::new(viewing_key),
                    omit_derivation: false,
                })
                .ok_or(SecretsError::ViewingKeyEncoding)
        }
        ::zewif::AccountViewingKey::TransparentAddressSet => {
            Ok(derived()?.unwrap_or(ImportMethod::Skipped))
        }
        ::zewif::AccountViewingKey::SproutViewingKey(_) => Ok(ImportMethod::Skipped),
    }
}

/// Derives the Sapling spending key of an account at the path that the document records.
///
/// The path is `m/32'/coin_type'/account'`. If the account records a legacy address index, the path
/// has that index as a further hardened element.
///
/// Preconditions: None.
///
/// Inputs: `params` is the network of the wallet; `seed` is the seed; `source` is the derivation.
///
/// Outputs: the key. [`SecretsError::DerivationPath`] if the derivation is not valid.
///
/// Side effects: None.
fn derive_sapling_key<P: Parameters>(
    params: &P,
    seed: &Seed,
    source: &::zewif::DerivedKeySource,
) -> Result<ExtendedSpendingKey, SecretsError> {
    const HARDENED: u32 = 1 << 31;
    let path = [
        32,
        params.network_type().coin_type(),
        source.account_index(),
    ]
    .into_iter()
    .chain(source.legacy_address_index())
    .map(|index| {
        (index < HARDENED)
            .then(|| ChildIndex::hardened(index))
            .ok_or(SecretsError::DerivationPath)
    })
    .collect::<Result<Vec<_>, _>>()?;
    ExtendedSpendingKey::master(seed.bytes().expose_secret())
        .and_then(|master| ExtendedSpendingKey::from_path(&master, &path))
        .ok_or(SecretsError::DerivationPath)
}

/// Returns the public keys of the transparent addresses of an account that `usk` derives at the
/// path that the document records for the address.
fn derived_pubkeys<P: Parameters>(
    params: &P,
    account: &::zewif::Account,
    usk: &UnifiedSpendingKey,
) -> Vec<PublicKey> {
    let account_key = usk.transparent().map(|key| key.to_account_pubkey());
    let derive = |address: &::zewif::Address| {
        let ::zewif::ProtocolAddress::Transparent(address) = address.address() else {
            return None;
        };
        let Some(::zewif::transparent::TransparentSpendAuthority::Derived(info)) =
            address.spend_authority()
        else {
            return None;
        };
        let scope = TransparentKeyScope::custom(u32::from(info.change()))?;
        let index = NonHardenedChildIndex::from_index(u32::from(info.address_index()))?;
        let pubkey = account_key
            .as_ref()?
            .derive_address_pubkey(scope, index)
            .ok()?;
        (TransparentAddress::from_pubkey(&pubkey).encode(params) == address.address())
            .then_some(pubkey)
    };
    account.addresses().iter().filter_map(derive).collect()
}

/// Decodes the public key of a transparent spending key of a document. Returns `None` if the
/// spending key is not valid, or if it is for an address with an uncompressed public key.
fn transparent_pubkey_of<P: Parameters>(
    params: &P,
    entry: &::zewif::TransparentKeyEntry,
) -> Option<PublicKey> {
    let encoded = SecretString::new(entry.spending_key().encoding().to_owned());
    Key::decode_base58(params.network_type(), &encoded)
        .ok()
        .filter(|key| key.compressed())
        .map(|key| key.pubkey())
}

/// Chooses what an import takes from a document.
///
/// Preconditions: None.
///
/// Inputs: `params` is the network of the wallet; `document` is the document; `secrets` is its
/// decrypted secret store, or `None` for an import without keys.
///
/// Outputs: the plan. It stores every seed, and the Sapling spending key of each account that has
/// only a Sapling viewing key and that the importer does not derive. The function derives such a key
/// if the store lacks it and has the seed of the account. An error if a key of the store is not
/// valid, or if it does not match what the document records for it.
///
/// Side effects: None.
pub(crate) fn plan_import<P: Parameters>(
    params: &P,
    document: &::zewif::Zewif,
    secrets: Option<&::zewif::SecretStore>,
) -> Result<ImportPlan, SecretsError> {
    let (materials, seeds): (Vec<_>, Vec<_>) = secrets
        .map_or(&[][..], |store| store.seeds())
        .iter()
        .map(seed_of)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .unzip();
    let recorded = secrets
        .map_or(&[][..], |store| store.sapling_keys())
        .iter()
        .map(|entry| sapling_key_of(params, entry))
        .collect::<Result<Vec<_>, _>>()?;

    let mut methods = BTreeMap::new();
    let mut sapling = Vec::<ExtendedSpendingKey>::new();
    // The viewing keys of the Sapling keys that the devtool has or can derive.
    let mut available = Vec::<DiversifiableFullViewingKey>::new();
    let mut available_pubkeys = BTreeSet::new();
    for (w, wallet) in document.wallets().iter().enumerate() {
        for (a, account) in wallet.accounts().iter().enumerate() {
            let method = import_method(params, account, &seeds)?;
            let key = match &method {
                ImportMethod::Derived(usk) => {
                    available_pubkeys.extend(derived_pubkeys(params, account, usk));
                    usk.sapling().cloned()
                }
                ImportMethod::SaplingOnly { viewing_key, .. } => {
                    let matches = |key: &ExtendedSpendingKey| {
                        &key.to_diversifiable_full_viewing_key() == viewing_key.as_ref()
                    };
                    let key = match recorded.iter().find(|key| matches(key)) {
                        Some(key) => Some(key.clone()),
                        None => held_derivation(account, &seeds)
                            .map(|(seed, source)| derive_sapling_key(params, seed, source))
                            .transpose()?
                            .filter(matches),
                    };
                    sapling.extend(key.clone().filter(|_| !sapling.iter().any(matches)));
                    key
                }
                ImportMethod::ViewingKey(_) | ImportMethod::Skipped => None,
            };
            available.extend(key.into_iter().flat_map(|key| {
                [Some(key.clone()), key.derive_internal()]
                    .into_iter()
                    .flatten()
                    .map(|key| key.to_diversifiable_full_viewing_key())
            }));
            methods.insert((w, a), method);
        }
    }

    let omitted = secrets.map_or(OmittedKeys::default(), |store| OmittedKeys {
        transparent: store
            .transparent_keys()
            .iter()
            .filter(|entry| {
                transparent_pubkey_of(params, entry)
                    .is_none_or(|pubkey| !available_pubkeys.contains(&pubkey))
            })
            .count(),
        sapling: recorded
            .iter()
            .filter(|key| !available.contains(&key.to_diversifiable_full_viewing_key()))
            .count(),
        sprout: store.sprout_keys().len(),
        unified: store.unified_keys().len(),
    });
    Ok(ImportPlan {
        seeds,
        keys: NewKeys {
            seeds: materials,
            sapling,
        },
        methods,
        omitted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::pq;
    use zcash_keys::encoding::{encode_extended_full_viewing_key, encode_extended_spending_key};

    use crate::{
        commands::wallet::zewif::tests::document,
        data::Network,
        testing::{seed, usk},
    };

    const NETWORK: Network = Network::Test;
    /// The first words of the phrases in the tests.
    const ENGLISH: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                           abandon abandon abandon about";

    fn fingerprint(seed: &Seed) -> ::zewif::SeedFingerprint {
        ::zewif::SeedFingerprint::new(seed.fingerprint().to_string())
    }

    /// Encodes a fingerprint with a padding that is not zero.
    fn nonzero_padding(fingerprint: &::zewif::SeedFingerprint) -> String {
        use bech32::{Bech32m, ByteIterExt as _, Fe32, Fe32IterExt as _, primitives::decode};

        let canonical = decode::CheckedHrpstring::new::<Bech32m>(fingerprint.encoding()).unwrap();
        let mut symbols: Vec<Fe32> = canonical.byte_iter().bytes_to_fes().collect();
        // The last symbol holds one bit of the fingerprint and four bits of padding.
        let last = symbols.pop().unwrap();
        symbols.push(Fe32::try_from(last.to_u8() | 1).unwrap());
        let hrp = canonical.hrp();
        symbols
            .into_iter()
            .with_checksum::<Bech32m>(&hrp)
            .chars()
            .collect()
    }

    fn raw_seed(byte: u8) -> ::zewif::SeedEntry {
        let bytes = ::zewif::LegacySeed::from_slice(seed(byte).bytes().expose_secret()).unwrap();
        ::zewif::SeedEntry::new(
            fingerprint(&seed(byte)),
            ::zewif::SeedMaterial::LegacySeed(bytes),
        )
    }

    fn phrase(text: &str, language: Option<::zewif::MnemonicLanguage>) -> ::zewif::SeedMaterial {
        ::zewif::SeedMaterial::Bip39Mnemonic(::zewif::Bip39Mnemonic::new(text, language))
    }

    fn phrase_seed(text: &str, language: PhraseLanguage) -> Seed {
        let phrase = SecretString::new(text.to_owned());
        SeedMaterial::Bip39 { phrase, language }.seed().unwrap()
    }

    fn sapling_key(byte: u8) -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[byte; 32]).unwrap()
    }

    fn encoded_fvk(key: &ExtendedSpendingKey) -> ::zewif::sapling::SaplingExtendedFullViewingKey {
        #[allow(deprecated)]
        let key = key.to_extended_full_viewing_key();
        let hrp = hrp_sapling_extended_full_viewing_key(NETWORK.network_type());
        ::zewif::sapling::SaplingExtendedFullViewingKey::new(encode_extended_full_viewing_key(
            hrp, &key,
        ))
    }

    fn encoded_key(key: &ExtendedSpendingKey) -> ::zewif::sapling::SaplingExtendedSpendingKey {
        let hrp = hrp_sapling_extended_spending_key(NETWORK.network_type());
        ::zewif::sapling::SaplingExtendedSpendingKey::new(encode_extended_spending_key(hrp, key))
    }

    fn sapling_entry(key: &ExtendedSpendingKey) -> ::zewif::SaplingKeyEntry {
        ::zewif::SaplingKeyEntry::new(encoded_fvk(key), encoded_key(key))
    }

    fn source(byte: u8, index: u32, legacy_index: Option<u32>) -> ::zewif::KeySource {
        ::zewif::KeySource::Derived(::zewif::DerivedKeySource::new(
            fingerprint(&seed(byte)),
            index,
            legacy_index,
        ))
    }

    fn account(
        viewing_key: ::zewif::AccountViewingKey,
        source: Option<::zewif::KeySource>,
    ) -> ::zewif::Account {
        let mut account = ::zewif::Account::new(viewing_key);
        source
            .into_iter()
            .for_each(|source| account.set_key_source(source));
        account
    }

    fn sapling_account(
        key: &ExtendedSpendingKey,
        source: Option<::zewif::KeySource>,
    ) -> ::zewif::Account {
        account(
            ::zewif::AccountViewingKey::SaplingExtFvk(encoded_fvk(key)),
            source,
        )
    }

    fn ufvk_of(usk: &UnifiedSpendingKey) -> ::zewif::AccountViewingKey {
        let ufvk = usk.to_unified_full_viewing_key().encode(&NETWORK).unwrap();
        ::zewif::AccountViewingKey::Ufvk(::zewif::UnifiedFullViewingKey::new(ufvk))
    }

    fn sapling_ufvk(key: &ExtendedSpendingKey) -> ::zewif::AccountViewingKey {
        ufvk_of(&UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).unwrap())
    }

    /// The key at a zcashd legacy address index of a seed.
    fn legacy_key(byte: u8, address_index: u32) -> ExtendedSpendingKey {
        let path = [32, 1, 0x7FFF_FFFF, address_index].map(ChildIndex::hardened);
        let master = ExtendedSpendingKey::master(seed(byte).bytes().expose_secret()).unwrap();
        ExtendedSpendingKey::from_path(&master, &path).unwrap()
    }

    fn store(
        seeds: Vec<::zewif::SeedEntry>,
        sapling: &[&ExtendedSpendingKey],
    ) -> ::zewif::SecretStore {
        let mut store = ::zewif::SecretStore::new();
        seeds.into_iter().for_each(|entry| store.add_seed(entry));
        sapling
            .iter()
            .for_each(|key| store.add_sapling_key(sapling_entry(key)));
        store
    }

    fn plan(
        accounts: Vec<::zewif::Account>,
        store: &::zewif::SecretStore,
    ) -> Result<ImportPlan, SecretsError> {
        plan_import(&NETWORK, &document(accounts), Some(store))
    }

    fn error(store: &::zewif::SecretStore) -> SecretsError {
        plan(vec![], store).err().unwrap()
    }

    /// The viewing keys of the Sapling keys that a plan stores.
    fn stored(plan: &ImportPlan) -> Vec<DiversifiableFullViewingKey> {
        let keys = plan.keys.sapling.iter();
        keys.map(|key| key.to_diversifiable_full_viewing_key())
            .collect()
    }

    fn viewing_keys(keys: &[&ExtendedSpendingKey]) -> Vec<DiversifiableFullViewingKey> {
        keys.iter()
            .map(|key| key.to_diversifiable_full_viewing_key())
            .collect()
    }

    #[test]
    fn an_import_stores_every_seed() {
        let spanish = phrase_seed(
            "ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco abierto",
            PhraseLanguage::Spanish,
        );
        let english = phrase_seed(ENGLISH, PhraseLanguage::English);
        let entries = vec![
            raw_seed(1),
            ::zewif::SeedEntry::new(fingerprint(&english), phrase(ENGLISH, None)),
            ::zewif::SeedEntry::new(
                fingerprint(&spanish),
                phrase(
                    "ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco abierto",
                    Some(::zewif::MnemonicLanguage::Spanish),
                ),
            ),
        ];
        let plan = plan(vec![], &store(entries, &[])).unwrap();
        let expected = [&seed(1), &english, &spanish].map(|seed| *seed.fingerprint());
        let used: Vec<_> = plan.seeds.iter().map(|seed| *seed.fingerprint()).collect();
        let stored: Vec<_> = plan
            .keys
            .seeds
            .iter()
            .map(|material| *material.seed().unwrap().fingerprint())
            .collect();
        assert_eq!(used, expected);
        assert_eq!(stored, expected);
        assert!(!plan.omitted.any());
    }

    #[test]
    fn a_seed_that_does_not_match_its_record_is_refused() {
        let material = |byte| raw_seed(byte).material().clone();
        let entry = |fingerprint, material| {
            store(vec![::zewif::SeedEntry::new(fingerprint, material)], &[])
        };
        let recorded = fingerprint(&seed(1));
        assert!(matches!(
            error(&entry(recorded.clone(), material(2))),
            SecretsError::FingerprintMismatch { recorded, computed }
                if &recorded == seed(1).fingerprint() && &computed == seed(2).fingerprint()
        ));
        for invalid in ["seed".to_owned(), nonzero_padding(&recorded)] {
            assert!(matches!(
                error(&entry(::zewif::SeedFingerprint::new(invalid), material(1))),
                SecretsError::FingerprintEncoding
            ));
        }
        let unknown = ::zewif::MnemonicLanguage::Other("tlh".to_owned());
        assert!(matches!(
            error(&entry(recorded, phrase(ENGLISH, Some(unknown)))),
            SecretsError::UnknownLanguage { .. }
        ));
    }

    #[test]
    fn the_error_for_an_invalid_phrase_does_not_repeat_its_words() {
        let material = phrase(&ENGLISH.replace("about", "zcashd"), None);
        let entry = ::zewif::SeedEntry::new(fingerprint(&seed(1)), material);
        let error = error(&store(vec![entry], &[]));
        assert!(matches!(error, SecretsError::Seed { .. }));
        let debug = format!("{error:?}");
        let text = format!("{debug} {:?}", anyhow::Error::from(error));
        assert!(
            !text.contains("zcashd") && !text.contains("abandon"),
            "{text}"
        );
    }

    #[test]
    fn a_sapling_key_that_does_not_match_its_record_is_refused() {
        let with_entry = |fvk, key| {
            let mut store = ::zewif::SecretStore::new();
            store.add_sapling_key(::zewif::SaplingKeyEntry::new(fvk, key));
            store
        };
        let (one, two) = (sapling_key(1), sapling_key(2));
        assert!(matches!(
            error(&with_entry(encoded_fvk(&one), encoded_key(&two))),
            SecretsError::SaplingKeyMismatch
        ));
        let hrp = hrp_sapling_extended_spending_key(Network::Main.network_type());
        let mainnet = encode_extended_spending_key(hrp, &one);
        assert!(matches!(
            error(&with_entry(
                encoded_fvk(&one),
                ::zewif::sapling::SaplingExtendedSpendingKey::new(mainnet)
            )),
            SecretsError::SaplingKeyEncoding
        ));
    }

    #[test]
    fn an_import_stores_the_sapling_keys_of_its_accounts_and_counts_the_others() {
        let keys = [1, 2, 3].map(sapling_key);
        let accounts = vec![
            sapling_account(&keys[0], None),
            account(sapling_ufvk(&keys[1]), None),
        ];
        let plan = plan(accounts, &store(vec![], &[&keys[2], &keys[1], &keys[0]])).unwrap();
        assert!(stored(&plan) == viewing_keys(&[&keys[0], &keys[1]]));
        assert!(plan.holds_sapling_key(&keys[0].to_diversifiable_full_viewing_key()));
        assert!(!plan.holds_sapling_key(&keys[2].to_diversifiable_full_viewing_key()));
        let omitted = OmittedKeys {
            sapling: 1,
            ..Default::default()
        };
        assert_eq!(plan.omitted, omitted);
    }

    #[test]
    fn a_missing_sapling_key_is_derived_from_the_seed_of_its_account() {
        let (third, fifth) = (legacy_key(1, 3), legacy_key(1, 5));
        let whole_account = usk(NETWORK, &seed(1), 4).sapling().unwrap().clone();
        let accounts = vec![
            sapling_account(&third, Some(source(1, 0x7FFF_FFFF, Some(3)))),
            account(sapling_ufvk(&fifth), Some(source(1, 0x7FFF_FFFF, Some(5)))),
            sapling_account(&whole_account, Some(source(1, 4, None))),
            // The recorded derivation is not the one of the key.
            sapling_account(&legacy_key(1, 6), Some(source(1, 0x7FFF_FFFF, Some(7)))),
            // The document does not have the seed.
            sapling_account(&legacy_key(2, 1), Some(source(2, 0x7FFF_FFFF, Some(1)))),
        ];
        let plan = plan(accounts, &store(vec![raw_seed(1)], &[])).unwrap();
        assert!(stored(&plan) == viewing_keys(&[&third, &fifth, &whole_account]));
        // The importer ignores the address index of an account with a unified viewing key.
        let omits_derivation: Vec<_> = plan
            .methods
            .values()
            .map(|method| {
                let ImportMethod::SaplingOnly {
                    omit_derivation, ..
                } = method
                else {
                    panic!("every account has only a Sapling viewing key");
                };
                *omit_derivation
            })
            .collect();
        assert_eq!(omits_derivation, [false, true, false, false, false]);
    }

    #[test]
    fn a_derivation_that_zip_32_does_not_permit_is_refused() {
        let refused = |source| {
            let accounts = vec![sapling_account(&sapling_key(1), Some(source))];
            plan(accounts, &store(vec![raw_seed(1)], &[])).err()
        };
        assert!(matches!(
            refused(source(1, 1 << 31, None)),
            Some(SecretsError::DerivationPath)
        ));
        assert!(matches!(
            refused(source(1, 0x7FFF_FFFF, Some(1 << 31))),
            Some(SecretsError::DerivationPath)
        ));
        let padded = ::zewif::SeedFingerprint::new(nonzero_padding(&fingerprint(&seed(1))));
        let padded = ::zewif::DerivedKeySource::new(padded, 0, None);
        assert!(matches!(
            refused(::zewif::KeySource::Derived(padded)),
            Some(SecretsError::FingerprintEncoding)
        ));
    }

    #[test]
    fn the_importer_derives_an_account_only_from_a_seed_of_the_document() {
        let keys = usk(NETWORK, &seed(1), 2);
        let sapling = keys.sapling().unwrap();
        let addresses = ::zewif::AccountViewingKey::TransparentAddressSet;
        let accounts = || {
            vec![
                account(ufvk_of(&keys), Some(source(1, 2, None))),
                account(sapling_ufvk(sapling), Some(source(1, 2, None))),
                account(addresses.clone(), Some(source(1, 2, None))),
            ]
        };
        let methods = |plan: ImportPlan| plan.methods.into_values().collect::<Vec<_>>();

        let with_seed = plan(accounts(), &store(vec![raw_seed(1)], &[])).unwrap();
        assert!(with_seed.keys.sapling.is_empty());
        for method in methods(with_seed) {
            let ImportMethod::Derived(derived) = method else {
                panic!("the document has the seed");
            };
            assert!(derived.sapling().unwrap().to_bytes() == sapling.to_bytes());
        }

        let other_seed = plan(accounts(), &store(vec![raw_seed(2)], &[])).unwrap();
        let without_keys = plan_import(&NETWORK, &document(accounts()), None).unwrap();
        for plan in [other_seed, without_keys] {
            assert!(plan.keys.sapling.is_empty());
            let methods = methods(plan);
            let [
                ImportMethod::ViewingKey(ufvk),
                ImportMethod::SaplingOnly {
                    viewing_key,
                    omit_derivation: false,
                },
                ImportMethod::Skipped,
            ] = &methods[..]
            else {
                panic!("the importer does not have the seed of the accounts");
            };
            let expected = keys.to_unified_full_viewing_key();
            assert_eq!(ufvk.encode(&NETWORK), expected.encode(&NETWORK));
            assert!(**viewing_key == sapling.to_diversifiable_full_viewing_key());
        }
    }

    #[test]
    fn the_sapling_keys_of_a_derived_account_are_not_counted_as_omitted() {
        let keys = usk(NETWORK, &seed(1), 2);
        let external = keys.sapling().unwrap();
        let internal = external.derive_internal().unwrap();
        let store = store(vec![raw_seed(1)], &[external, &internal]);
        let accounts = vec![account(ufvk_of(&keys), Some(source(1, 2, None)))];
        let with_account = plan(accounts, &store).unwrap();
        assert!(with_account.keys.sapling.is_empty());
        assert!(!with_account.omitted.any());
        assert_eq!(plan(vec![], &store).unwrap().omitted.sapling, 2);
    }

    #[test]
    fn keys_without_an_import_path_are_counted() {
        let keys = usk(NETWORK, &seed(1), 0x7FFF_FFFF);
        let derived = keys
            .transparent()
            .unwrap()
            .derive_secret_key(
                TransparentKeyScope::INTERNAL,
                NonHardenedChildIndex::from_index(7).unwrap(),
            )
            .unwrap();
        let pubkey = derived.public_key();
        let address = |index| {
            let encoded = TransparentAddress::from_pubkey(&pubkey).encode(&NETWORK);
            let mut address = ::zewif::transparent::Address::new(encoded);
            let info = ::zewif::DerivationInfo::new(1u32.into(), index);
            address.set_spend_authority(::zewif::transparent::TransparentSpendAuthority::Derived(
                info,
            ));
            ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(address))
        };
        let standalone = secp256k1::SecretKey::from_secret_bytes([9; 32]).unwrap();
        let mut store = store(vec![raw_seed(1)], &[]);
        // The third entry records the public key of another spending key.
        for (pubkey, secret) in [
            (pubkey, derived),
            (standalone.public_key(), standalone),
            (pubkey, standalone),
        ] {
            let encoded = Key::new(secret, true).encode_base58(NETWORK.network_type());
            store.add_transparent_key(::zewif::TransparentKeyEntry::new(
                ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize()).unwrap(),
                ::zewif::transparent::TransparentSpendingKey::new(encoded.expose_secret()),
            ));
        }
        store.add_sprout_key(::zewif::SproutKeyEntry::new(
            "zc",
            ::zewif::sprout::SproutSpendingKey::new("SK"),
        ));
        let ::zewif::AccountViewingKey::Ufvk(ufvk) = ufvk_of(&keys) else {
            unreachable!("`ufvk_of` returns a unified viewing key");
        };
        store.add_unified_key(::zewif::UnifiedKeyEntry::new(
            ufvk,
            ::zewif::UnifiedSpendingKey::new("usk1"),
        ));

        for (index, transparent) in [(7u32, 2), (8, 3)] {
            let mut account = account(
                ::zewif::AccountViewingKey::TransparentAddressSet,
                Some(source(1, 0x7FFF_FFFF, None)),
            );
            account.add_address(address(index.into()));
            let omitted = OmittedKeys {
                transparent,
                sapling: 0,
                sprout: 1,
                unified: 1,
            };
            assert_eq!(plan(vec![account], &store).unwrap().omitted, omitted);
        }
    }

    #[test]
    fn a_secret_store_opens_with_its_identity_only() {
        let (identity, other) = (pq::Identity::generate(), pq::Identity::generate());
        let recipient = identity.to_public();
        let keys = store(vec![raw_seed(1)], &[&sapling_key(1)]);
        let encrypted = keys
            .encrypt(std::iter::once(&recipient as &dyn age::Recipient))
            .unwrap();
        let identity: [Box<dyn Identity + Send + Sync>; 1] = [Box::new(identity)];
        let other: [Box<dyn Identity + Send + Sync>; 1] = [Box::new(other)];

        let mut document = document(vec![]);
        assert!(matches!(
            decrypt_secrets(&document, &identity),
            Err(SecretsError::NoSecrets)
        ));
        document.set_secrets(::zewif::Secrets::Encrypted(encrypted));
        assert!(decrypt_secrets(&document, &identity).unwrap() == keys);
        assert!(matches!(
            decrypt_secrets(&document, &other),
            Err(SecretsError::Decrypt(_))
        ));
        document.set_secrets(::zewif::Secrets::Plain(keys.clone()));
        assert!(decrypt_secrets(&document, &other).unwrap() == keys);
    }
}
