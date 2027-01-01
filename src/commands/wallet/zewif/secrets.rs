//! The keys that an import takes from the secret store of a ZeWIF document.

use std::collections::{BTreeMap, BTreeSet};

use age::Identity;
use sapling::zip32::{DiversifiableFullViewingKey, ExtendedFullViewingKey, ExtendedSpendingKey};
use secp256k1::{PublicKey, SecretKey};
use secrecy::{ExposeSecret as _, SecretString, SecretVec};
use transparent::address::TransparentAddress;
use zcash_keys::{
    address::TransparentReceiver,
    constants::{hrp_sapling_extended_full_viewing_key, hrp_sapling_extended_spending_key},
    encoding::{AddressCodec as _, decode_extended_full_viewing_key, decode_extended_spending_key},
    keys::{
        DerivationError, UnifiedFullViewingKey, UnifiedSpendingKey,
        transparent::{IncomingViewingKey as _, Key, NonHardenedChildIndex, TransparentKeyScope},
        zcashd::LegacyAddressIndex,
    },
};
use zcash_protocol::consensus::{NetworkConstants as _, Parameters};
use zip32::{AccountId, ChildIndex, DiversifierIndex, fingerprint::SeedFingerprint};

use crate::{
    config::NewKeys,
    seed::{PhraseLanguage, Seed, SeedError, SeedMaterial},
    spend_authority::{derives, is_sapling_only},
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
    /// A seed of the document does not derive the viewing key of an account that records this seed.
    #[error(
        "the seed that the ZeWIF file records for account '{account}' does not derive the viewing \
         key of the account"
    )]
    DerivedKeyMismatch { account: String },
    /// Two accounts have a part of their viewing keys in common.
    #[error(
        "accounts '{first}' and '{second}' of the ZeWIF file have a part of their viewing keys in \
         common"
    )]
    OverlappingAccounts { first: String, second: String },
    /// The keys of an account cannot be derived from its seed.
    #[error("cannot derive the keys of an account of the ZeWIF file from its seed: {0:?}")]
    Derivation(DerivationError),
}

/// A part of a viewing key by which the wallet database finds the account of the key.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum KeyItem {
    Orchard(Vec<u8>),
    Sapling(Vec<u8>),
    P2pkh(Vec<u8>),
    P2sh(Vec<u8>),
    /// The first post-quantum address.
    PostQuantum(TransparentReceiver),
}

/// Returns the parts of a viewing key by which the wallet database finds its account.
///
/// Preconditions: None.
///
/// Inputs: `ufvk` is the viewing key.
///
/// Outputs: the parts, which are those of its incoming viewing key.
/// [`SecretsError::ViewingKeyEncoding`] if the wallet library does not support the viewing key.
///
/// Side effects: None.
fn key_items(ufvk: &UnifiedFullViewingKey) -> Result<Vec<KeyItem>, SecretsError> {
    let uivk = ufvk
        .to_unified_incoming_viewing_key()
        .map_err(|_| SecretsError::ViewingKeyEncoding)?;
    let orchard = uivk.orchard().as_ref().map(|key| key.to_bytes().to_vec());
    let sapling = uivk.sapling().as_ref().map(|key| key.to_bytes().to_vec());
    let receiver = uivk.zip273_receiver_at(DiversifierIndex::new());
    Ok([
        orchard.map(KeyItem::Orchard),
        sapling.map(KeyItem::Sapling),
        uivk.p2pkh().map(|key| KeyItem::P2pkh(key.serialize())),
        uivk.p2sh().map(|key| KeyItem::P2sh(key.to_bytes())),
        receiver.map(|receiver| KeyItem::PostQuantum(receiver.into())),
    ]
    .into_iter()
    .flatten()
    .collect())
}

/// Returns an error if two accounts that the importer adds have a part of their viewing keys in
/// common.
///
/// The importer would refuse the second account, or add its keys to the first account.
///
/// Preconditions: None.
///
/// Inputs: `document` is the document; `methods` are the methods for its accounts.
///
/// Outputs: [`SecretsError::OverlappingAccounts`] with the first two such accounts.
///
/// Side effects: None.
fn refuse_overlapping_accounts(
    document: &::zewif::Zewif,
    methods: &BTreeMap<Position, ImportMethod>,
) -> Result<(), SecretsError> {
    accounts(document)
        .filter_map(|(position, account)| Some((account.name(), methods.get(&position)?.ufvk()?)))
        .try_fold(
            BTreeMap::<KeyItem, &str>::new(),
            |mut owners, (name, ufvk)| {
                let items = key_items(&ufvk)?;
                if let Some(first) = items.iter().find_map(|item| owners.get(item)) {
                    return Err(SecretsError::OverlappingAccounts {
                        first: (*first).to_owned(),
                        second: name.to_owned(),
                    });
                }
                owners.extend(items.into_iter().map(|item| (item, name)));
                Ok(owners)
            },
        )
        .map(|_| ())
}

/// How the importer of the wallet library adds an account of a document to the wallet.
pub(crate) enum ImportMethod {
    /// The importer derives the account from a seed of the document.
    Derived(Box<UnifiedSpendingKey>),
    /// The importer adds an account that has only a Sapling viewing key.
    SaplingOnly {
        viewing_key: Box<DiversifiableFullViewingKey>,
        /// The same key, as the importer stores it.
        ufvk: Box<UnifiedFullViewingKey>,
        /// The prepared document must not record the derivation of the account. Otherwise, the
        /// importer would derive another account from the seed.
        omit_derivation: bool,
    },
    /// The importer adds the account from its unified full viewing key.
    ViewingKey(Box<UnifiedFullViewingKey>),
    /// The importer leaves out the account.
    Skipped,
}

impl ImportMethod {
    /// Returns the viewing key of the account in the wallet, or `None` if the importer leaves out
    /// the account.
    pub(crate) fn ufvk(&self) -> Option<UnifiedFullViewingKey> {
        match self {
            ImportMethod::Derived(usk) => Some(usk.to_unified_full_viewing_key()),
            ImportMethod::SaplingOnly { ufvk, .. } | ImportMethod::ViewingKey(ufvk) => {
                Some(ufvk.as_ref().clone())
            }
            ImportMethod::Skipped => None,
        }
    }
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

/// The position of an account in a document: the index of its wallet in the document, and its index
/// in that wallet.
pub(crate) type Position = (usize, usize);

/// Returns the accounts of a document with their positions, in the order of the document.
pub(crate) fn accounts(
    document: &::zewif::Zewif,
) -> impl Iterator<Item = (Position, &::zewif::Account)> {
    document
        .wallets()
        .iter()
        .enumerate()
        .flat_map(|(w, wallet)| {
            let accounts = wallet.accounts().iter().enumerate();
            accounts.map(move |(a, account)| ((w, a), account))
        })
}

/// What an import takes from a document.
pub(crate) struct ImportPlan {
    /// The seeds of the document, for the importer. `None` for an import without keys.
    pub(crate) secrets: Option<::zewif::SecretStore>,
    /// The keys to store in the wallet config.
    pub(crate) keys: NewKeys,
    /// The method for each account of the document.
    pub(crate) methods: BTreeMap<Position, ImportMethod>,
    /// The accounts from which the wallet can spend after the import.
    pub(crate) spendable: BTreeSet<Position>,
    /// The names of the accounts that the document marks as spending, and whose keys it lacks.
    pub(crate) unspendable: BTreeMap<Position, String>,
    pub(crate) omitted: OmittedKeys,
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
        sapling_extfvk_of(params, entry.fvk()).ok_or(SecretsError::SaplingKeyEncoding)?;
    if key.to_diversifiable_full_viewing_key() == viewing_key.to_diversifiable_full_viewing_key() {
        Ok(key)
    } else {
        Err(SecretsError::SaplingKeyMismatch)
    }
}

/// Decodes a Sapling viewing key of a document. Returns `None` if it is not a key of the network.
fn sapling_extfvk_of<P: Parameters>(
    params: &P,
    viewing_key: &::zewif::sapling::SaplingExtendedFullViewingKey,
) -> Option<ExtendedFullViewingKey> {
    decode_extended_full_viewing_key(
        hrp_sapling_extended_full_viewing_key(params.network_type()),
        viewing_key.encoding(),
    )
    .ok()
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
                        ufvk: Box::new(ufvk.clone()),
                        omit_derivation: has_legacy_index,
                    })
                }
                _ => match derived()? {
                    Some(ImportMethod::Derived(usk)) if !derives(&usk, &ufvk) => {
                        Err(SecretsError::DerivedKeyMismatch {
                            account: account.name().to_owned(),
                        })
                    }
                    Some(method) => Ok(method),
                    None => Ok(ImportMethod::ViewingKey(Box::new(ufvk))),
                },
            }
        }
        ::zewif::AccountViewingKey::SaplingExtFvk(viewing_key) => {
            check_derivation(account)?;
            let viewing_key =
                sapling_extfvk_of(params, viewing_key).ok_or(SecretsError::ViewingKeyEncoding)?;
            Ok(ImportMethod::SaplingOnly {
                viewing_key: Box::new(viewing_key.to_diversifiable_full_viewing_key()),
                ufvk: Box::new(
                    UnifiedFullViewingKey::from_sapling_extended_full_viewing_key(viewing_key)
                        .map_err(SecretsError::Derivation)?,
                ),
                omit_derivation: false,
            })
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

/// Returns the public keys of the standalone transparent addresses of an account, which are those
/// that the document does not mark as derived.
///
/// Preconditions: None.
///
/// Inputs: `account` is the account.
///
/// Outputs: the public keys that the document records, in the order of the addresses. `None` for a
/// public key that is not valid, or that is not in compressed form. The wallet derives addresses
/// only from compressed public keys.
///
/// Side effects: None.
pub(crate) fn standalone_pubkeys(
    account: &::zewif::Account,
) -> impl Iterator<Item = Option<PublicKey>> {
    account
        .addresses()
        .iter()
        .filter_map(|address| match address.address() {
            ::zewif::ProtocolAddress::Transparent(address) => Some(address),
            _ => None,
        })
        .filter(|address| {
            !matches!(
                address.spend_authority(),
                Some(::zewif::transparent::TransparentSpendAuthority::Derived(_))
            )
        })
        .filter_map(|address| address.pubkey())
        .map(compressed_pubkey)
}

/// Decodes a public key of a document. Returns `None` if the public key is not valid, or if it is
/// not in compressed form.
fn compressed_pubkey(pubkey: &::zewif::transparent::TransparentPubKey) -> Option<PublicKey> {
    Some(pubkey.as_slice())
        .filter(|bytes| bytes.len() == 33)
        .and_then(|bytes| PublicKey::from_slice(bytes).ok())
}

/// Decodes a transparent spending key of a document. Returns `None` if the spending key is not
/// valid, if it does not match its recorded public key, or if it is for an address with an
/// uncompressed public key.
fn transparent_key_of<P: Parameters>(
    params: &P,
    entry: &::zewif::TransparentKeyEntry,
) -> Option<SecretKey> {
    let encoded = SecretString::new(entry.spending_key().encoding().to_owned());
    Key::decode_base58(params.network_type(), &encoded)
        .ok()
        .filter(|key| key.compressed() && compressed_pubkey(entry.pubkey()) == Some(key.pubkey()))
        .map(|key| *key.secret())
}

/// Chooses the transparent spending keys that an import stores.
///
/// Preconditions: None.
///
/// Inputs: `params` is the network of the wallet; `entries` are the transparent spending keys of
/// the document; `derived` are the public keys that the seeds derive; `watched` are the standalone
/// public keys of the accounts that the wallet has after the import.
///
/// Outputs: each key whose public key is in `watched` and not in `derived`, once. Also the number
/// of other keys that the seeds do not derive, which includes the keys that are not valid.
///
/// Side effects: None.
fn standalone_keys<P: Parameters>(
    params: &P,
    entries: &[::zewif::TransparentKeyEntry],
    derived: &BTreeSet<PublicKey>,
    watched: &BTreeSet<PublicKey>,
) -> (Vec<SecretKey>, usize) {
    let (stored, omitted): (Vec<_>, Vec<_>) = entries
        .iter()
        .map(|entry| transparent_key_of(params, entry).map(|key| (key.public_key(), key)))
        .filter(|key| {
            key.as_ref()
                .is_none_or(|(pubkey, _)| !derived.contains(pubkey))
        })
        .partition(|key| {
            key.as_ref()
                .is_some_and(|(pubkey, _)| watched.contains(pubkey))
        });
    let stored: BTreeMap<_, _> = stored.into_iter().flatten().collect();
    (stored.into_values().collect(), omitted.len())
}

/// Chooses what an import takes from a document.
///
/// Preconditions: None.
///
/// Inputs: `params` is the network of the wallet; `document` is the document; `secrets` is its
/// decrypted secret store, or `None` for an import without keys.
///
/// Outputs: the plan. It stores these keys:
///
/// - Every seed.
/// - The Sapling spending key of each account that has only a Sapling viewing key and that the
///   importer does not derive. The function derives such a key if the store lacks it and has the
///   seed of the account.
/// - The spending key of each standalone transparent address of an account that the importer does
///   not leave out.
///
/// An error if a key of the store is not
/// valid, or if it does not match what the document records for it. The plan counts such a
/// transparent key as omitted instead. An error if two accounts have a part of their viewing keys in
/// common.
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
    let mut spendable = BTreeSet::new();
    let mut sapling = Vec::<ExtendedSpendingKey>::new();
    // The viewing keys of the Sapling keys that the devtool has or can derive.
    let mut available = Vec::<DiversifiableFullViewingKey>::new();
    let mut available_pubkeys = BTreeSet::new();
    let mut watched_pubkeys = BTreeSet::new();
    for (position, account) in accounts(document) {
        let method = import_method(params, account, &seeds)?;
        let key = match &method {
            ImportMethod::Derived(usk) => {
                spendable.insert(position);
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
                if key.is_some() && account.purpose() != Some(::zewif::AccountPurpose::ViewOnly) {
                    spendable.insert(position);
                }
                sapling.extend(key.clone().filter(|_| !sapling.iter().any(matches)));
                key
            }
            ImportMethod::ViewingKey(_) | ImportMethod::Skipped => None,
        };
        if !matches!(method, ImportMethod::Skipped) {
            watched_pubkeys.extend(standalone_pubkeys(account).flatten());
        }
        available.extend(key.into_iter().flat_map(|key| {
            [Some(key.clone()), key.derive_internal()]
                .into_iter()
                .flatten()
                .map(|key| key.to_diversifiable_full_viewing_key())
        }));
        methods.insert(position, method);
    }
    refuse_overlapping_accounts(document, &methods)?;

    let (transparent, omitted_transparent) = standalone_keys(
        params,
        secrets.map_or(&[][..], |store| store.transparent_keys()),
        &available_pubkeys,
        &watched_pubkeys,
    );
    let omitted = secrets.map_or(OmittedKeys::default(), |store| OmittedKeys {
        transparent: omitted_transparent,
        sapling: recorded
            .iter()
            .filter(|key| !available.contains(&key.to_diversifiable_full_viewing_key()))
            .count(),
        sprout: store.sprout_keys().len(),
        unified: store.unified_keys().len(),
    });
    Ok(ImportPlan {
        secrets: secrets.map(|store| {
            let mut seeds = ::zewif::SecretStore::new();
            for entry in store.seeds() {
                seeds.add_seed(entry.clone());
            }
            seeds
        }),
        keys: NewKeys {
            seeds: materials,
            sapling,
            transparent,
        },
        methods,
        unspendable: accounts(document)
            .filter(|(position, account)| {
                account.purpose() == Some(::zewif::AccountPurpose::Spending)
                    && !spendable.contains(position)
            })
            .map(|(position, account)| (position, account.name().to_owned()))
            .collect(),
        spendable,
        omitted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::pq;
    use zcash_keys::encoding::encode_extended_spending_key;

    use crate::{
        commands::wallet::zewif::{
            fixtures::*,
            tests::{add_standalone_taddr, document},
        },
        data::Network,
        testing::{seed, usk},
    };

    /// The first words of the phrases in the tests.
    const ENGLISH: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                           abandon abandon abandon about";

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

    fn phrase(text: &str, language: Option<::zewif::MnemonicLanguage>) -> ::zewif::SeedMaterial {
        ::zewif::SeedMaterial::Bip39Mnemonic(::zewif::Bip39Mnemonic::new(text, language))
    }

    fn phrase_seed(text: &str, language: PhraseLanguage) -> Seed {
        let phrase = SecretString::new(text.to_owned());
        SeedMaterial::Bip39 { phrase, language }.seed().unwrap()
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
        let plan = plan(vec![], &store(entries.clone(), &[])).unwrap();
        let expected = [&seed(1), &english, &spanish].map(|seed| *seed.fingerprint());
        assert_eq!(plan.secrets.unwrap(), store(entries, &[]));
        let stored: Vec<_> = plan
            .keys
            .seeds
            .iter()
            .map(|material| *material.seed().unwrap().fingerprint())
            .collect();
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
        assert_eq!(plan.spendable, BTreeSet::from([(0, 0), (0, 1)]));
        let omitted = OmittedKeys {
            sapling: 1,
            ..Default::default()
        };
        assert_eq!(plan.omitted, omitted);
    }

    #[test]
    fn a_plan_lists_the_spending_accounts_from_which_the_wallet_cannot_spend() {
        use ::zewif::AccountPurpose::{Spending, ViewOnly};

        let (held, other) = (sapling_key(1), sapling_key(2));
        let (watched, viewed) = (sapling_key(3), sapling_key(4));
        let accounts = [
            (&held, "held", Spending),
            (&watched, "watched", ViewOnly),
            (&other, "other", Spending),
            (&viewed, "viewed", ViewOnly),
        ]
        .map(|(key, name, purpose)| {
            let mut account = sapling_account(key, None);
            account.set_name(name);
            account.set_purpose(purpose);
            account
        });
        let plan = plan(accounts.to_vec(), &store(vec![], &[&held, &watched])).unwrap();
        assert_eq!(plan.spendable, BTreeSet::from([(0, 0)]));
        assert_eq!(
            plan.unspendable,
            BTreeMap::from([((0, 2), "other".to_owned())])
        );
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
        let method = |viewing_key, secrets: Option<&::zewif::SecretStore>| {
            let document = document(vec![account(viewing_key, Some(source(1, 2, None)))]);
            let plan = plan_import(&NETWORK, &document, secrets).unwrap();
            assert!(plan.keys.sapling.is_empty());
            plan.methods.into_values().next().unwrap()
        };
        let addresses = ::zewif::AccountViewingKey::TransparentAddressSet;

        let held = store(vec![raw_seed(1)], &[]);
        for viewing_key in [ufvk_of(&keys), sapling_ufvk(sapling), addresses.clone()] {
            let ImportMethod::Derived(derived) = method(viewing_key, Some(&held)) else {
                panic!("the document has the seed");
            };
            assert!(derived.sapling().unwrap().to_bytes() == sapling.to_bytes());
        }

        let other = store(vec![raw_seed(2)], &[]);
        for secrets in [Some(&other), None] {
            let ImportMethod::ViewingKey(ufvk) = method(ufvk_of(&keys), secrets) else {
                panic!("the importer does not have the seed");
            };
            let expected = keys.to_unified_full_viewing_key();
            assert_eq!(ufvk.encode(&NETWORK), expected.encode(&NETWORK));
            let ImportMethod::SaplingOnly {
                viewing_key,
                omit_derivation: false,
                ..
            } = method(sapling_ufvk(sapling), secrets)
            else {
                panic!("the account has only a Sapling viewing key");
            };
            assert!(*viewing_key == sapling.to_diversifiable_full_viewing_key());
            let skipped = method(addresses.clone(), secrets);
            assert!(matches!(skipped, ImportMethod::Skipped));
        }
    }

    #[test]
    fn a_seed_that_does_not_derive_the_viewing_key_of_its_account_is_refused() {
        let other = ufvk_of(&usk(NETWORK, &seed(1), 3));
        let mut account = account(other, Some(source(1, 2, None)));
        account.set_name("savings");
        let error = plan(vec![account], &store(vec![raw_seed(1)], &[])).err();
        assert!(matches!(
            error,
            Some(SecretsError::DerivedKeyMismatch { account }) if account == "savings"
        ));
    }

    #[test]
    fn accounts_with_a_common_part_of_their_viewing_keys_are_refused() {
        let keys = usk(NETWORK, &seed(1), 2);
        let sapling = || {
            let mut account = sapling_account(keys.sapling().unwrap(), None);
            account.set_name("sapling");
            account
        };
        let derived = |viewing_key| {
            let mut account = account(viewing_key, Some(source(1, 2, None)));
            account.set_name("derived");
            account
        };
        let addresses = || derived(::zewif::AccountViewingKey::TransparentAddressSet);
        let held = store(vec![raw_seed(1)], &[]);
        for (accounts, expected) in [
            (
                vec![sapling(), derived(ufvk_of(&keys))],
                ("sapling", "derived"),
            ),
            (vec![addresses(), sapling()], ("derived", "sapling")),
        ] {
            let error = plan(accounts, &held).err();
            assert!(matches!(
                error,
                Some(SecretsError::OverlappingAccounts { first, second })
                    if (first.as_str(), second.as_str()) == expected
            ));
        }
        // Without the seed, the importer leaves out the second account.
        let accounts = document(vec![sapling(), addresses()]);
        assert!(plan_import(&NETWORK, &accounts, None).is_ok());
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
            store.add_transparent_key(transparent_entry(&pubkey, secret));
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
    fn an_import_stores_the_keys_of_the_standalone_addresses_of_its_accounts() {
        let [first, second, of_skipped, unknown] = [1, 2, 3, 4].map(standalone_key);
        let mut imported = account(ufvk_of(&usk(NETWORK, &seed(1), 0)), None);
        for byte in [1, 2, 5] {
            add_standalone_taddr(&mut imported, byte);
        }
        // The importer has no seed for this account, and leaves it out.
        let addresses = ::zewif::AccountViewingKey::TransparentAddressSet;
        let mut skipped = account(addresses, Some(source(2, 0, None)));
        add_standalone_taddr(&mut skipped, 3);

        let mut store = store(vec![], &[]);
        for (pubkey, key) in [
            (first, first),
            (second, second),
            (first, first),
            (of_skipped, of_skipped),
            (unknown, unknown),
            // This entry records the public key of another spending key.
            (standalone_key(5), unknown),
        ] {
            store.add_transparent_key(transparent_entry(&pubkey.public_key(), key));
        }
        let plan = plan(vec![imported, skipped], &store).unwrap();
        let keys =
            |keys: &[SecretKey]| keys.iter().map(|k| k.public_key()).collect::<BTreeSet<_>>();
        assert_eq!(plan.keys.transparent.len(), 2);
        assert_eq!(keys(&plan.keys.transparent), keys(&[first, second]));
        assert_eq!(plan.omitted.transparent, 3);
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
