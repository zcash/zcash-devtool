//! Parts of ZeWIF documents for tests. Every key is for the test network.

use sapling::zip32::ExtendedSpendingKey;
use secp256k1::{PublicKey, SecretKey};
use secrecy::ExposeSecret as _;
use zcash_keys::{
    constants::{hrp_sapling_extended_full_viewing_key, hrp_sapling_extended_spending_key},
    encoding::{encode_extended_full_viewing_key, encode_extended_spending_key},
    keys::{UnifiedSpendingKey, transparent::Key},
};
use zcash_protocol::consensus::Parameters as _;
use zip32::ChildIndex;

use crate::{data::Network, seed::Seed, testing::seed};

pub(super) const NETWORK: Network = Network::Test;

pub(super) fn fingerprint(seed: &Seed) -> ::zewif::SeedFingerprint {
    ::zewif::SeedFingerprint::new(seed.fingerprint().to_string())
}

pub(super) fn raw_seed(byte: u8) -> ::zewif::SeedEntry {
    let bytes = ::zewif::LegacySeed::from_slice(seed(byte).bytes().expose_secret()).unwrap();
    ::zewif::SeedEntry::new(
        fingerprint(&seed(byte)),
        ::zewif::SeedMaterial::LegacySeed(bytes),
    )
}

pub(super) fn sapling_key(byte: u8) -> ExtendedSpendingKey {
    ExtendedSpendingKey::master(&[byte; 32]).unwrap()
}

pub(super) fn encoded_fvk(
    key: &ExtendedSpendingKey,
) -> ::zewif::sapling::SaplingExtendedFullViewingKey {
    #[allow(deprecated)]
    let key = key.to_extended_full_viewing_key();
    let hrp = hrp_sapling_extended_full_viewing_key(NETWORK.network_type());
    ::zewif::sapling::SaplingExtendedFullViewingKey::new(encode_extended_full_viewing_key(
        hrp, &key,
    ))
}

pub(super) fn encoded_key(
    key: &ExtendedSpendingKey,
) -> ::zewif::sapling::SaplingExtendedSpendingKey {
    let hrp = hrp_sapling_extended_spending_key(NETWORK.network_type());
    ::zewif::sapling::SaplingExtendedSpendingKey::new(encode_extended_spending_key(hrp, key))
}

pub(super) fn sapling_entry(key: &ExtendedSpendingKey) -> ::zewif::SaplingKeyEntry {
    ::zewif::SaplingKeyEntry::new(encoded_fvk(key), encoded_key(key))
}

/// The spending key of the address of `add_standalone_taddr`, whose bytes are all `byte`.
pub(super) fn standalone_key(byte: u8) -> SecretKey {
    SecretKey::from_secret_bytes([byte; 32]).unwrap()
}

/// An entry of a secret store that records `pubkey` for the spending key `key`.
pub(super) fn transparent_entry(
    pubkey: &PublicKey,
    key: SecretKey,
) -> ::zewif::TransparentKeyEntry {
    let encoded = Key::new(key, true).encode_base58(NETWORK.network_type());
    ::zewif::TransparentKeyEntry::new(
        ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize()).unwrap(),
        ::zewif::transparent::TransparentSpendingKey::new(encoded.expose_secret()),
    )
}

pub(super) fn source(byte: u8, index: u32, legacy_index: Option<u32>) -> ::zewif::KeySource {
    ::zewif::KeySource::Derived(::zewif::DerivedKeySource::new(
        fingerprint(&seed(byte)),
        index,
        legacy_index,
    ))
}

pub(super) fn account(
    viewing_key: ::zewif::AccountViewingKey,
    source: Option<::zewif::KeySource>,
) -> ::zewif::Account {
    let mut account = ::zewif::Account::new(viewing_key);
    source
        .into_iter()
        .for_each(|source| account.set_key_source(source));
    account
}

pub(super) fn sapling_account(
    key: &ExtendedSpendingKey,
    source: Option<::zewif::KeySource>,
) -> ::zewif::Account {
    account(
        ::zewif::AccountViewingKey::SaplingExtFvk(encoded_fvk(key)),
        source,
    )
}

pub(super) fn ufvk_of(usk: &UnifiedSpendingKey) -> ::zewif::AccountViewingKey {
    let ufvk = usk.to_unified_full_viewing_key().encode(&NETWORK).unwrap();
    ::zewif::AccountViewingKey::Ufvk(::zewif::UnifiedFullViewingKey::new(ufvk))
}

pub(super) fn sapling_ufvk(key: &ExtendedSpendingKey) -> ::zewif::AccountViewingKey {
    ufvk_of(&UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).unwrap())
}

/// The key at a zcashd legacy address index of a seed.
pub(super) fn legacy_key(byte: u8, address_index: u32) -> ExtendedSpendingKey {
    let path = [32, 1, 0x7FFF_FFFF, address_index].map(ChildIndex::hardened);
    let master = ExtendedSpendingKey::master(seed(byte).bytes().expose_secret()).unwrap();
    ExtendedSpendingKey::from_path(&master, &path).unwrap()
}

pub(super) fn store(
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
