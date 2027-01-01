//! A wallet directory for tests of whole commands.

use std::path::Path;

use age::{Identity, Recipient, pq};
use bip0039::{English, Mnemonic};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::{ExposeSecret as _, SecretVec};
use zcash_client_backend::data_api::{
    Account as _, AccountBirthday, AccountPurpose, WalletRead as _, WalletWrite as _,
    Zip32Derivation,
};
use zcash_client_sqlite::{WalletDb, util::SystemClock, wallet::Account};
use zcash_keys::keys::{UnifiedSpendingKey, zcashd::LegacyAddressIndex};
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zip32::AccountId;

use crate::{
    config::{NewKeys, WalletConfig},
    data::{Network, init_dbs},
    seed::{Seed, SeedMaterial},
    wallet_db::open_wallet_db,
};

/// A wallet directory with an empty database, and the identity file that decrypts its keys.
pub(crate) struct DiskWallet {
    dir: tempfile::TempDir,
    identity: pq::Identity,
    network: Network,
}

type Db = WalletDb<rusqlite::Connection, Network, SystemClock, UnwrapErr<SysRng>>;

impl DiskWallet {
    /// A wallet on `network` whose config has `mnemonic`, if any, as the wallet's own phrase.
    pub(crate) fn new(network: Network, mnemonic: Option<&Mnemonic<English>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let identity = pq::Identity::generate();
        std::fs::write(
            dir.path().join("identity.txt"),
            age::secrecy::ExposeSecret::expose_secret(&identity.to_string()),
        )
        .unwrap();
        let birthday = BlockHeight::from_u32(1);
        match mnemonic {
            Some(mnemonic) => WalletConfig::init_with_mnemonic(
                Some(dir.path()),
                std::iter::once(&identity.to_public() as _),
                mnemonic,
                birthday,
                network,
            ),
            None => WalletConfig::init_without_mnemonic(Some(dir.path()), birthday, network),
        }
        .unwrap();
        let wallet = Self {
            dir,
            identity,
            network,
        };
        init_dbs(network, Some(&wallet.dir())).unwrap();
        wallet
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The wallet directory, as the `--wallet-dir` option gives it.
    pub(crate) fn dir(&self) -> String {
        self.path().to_str().unwrap().to_owned()
    }

    /// The path of the identity file, as the `--identity` option gives it.
    pub(crate) fn identity(&self) -> String {
        self.path()
            .join("identity.txt")
            .to_str()
            .unwrap()
            .to_owned()
    }

    pub(crate) fn config(&self) -> WalletConfig {
        WalletConfig::read(Some(self.path())).unwrap()
    }

    pub(crate) fn db(&self) -> Db {
        open_wallet_db(
            Some(&self.dir()),
            self.network,
            SystemClock,
            UnwrapErr(SysRng),
        )
        .unwrap()
    }

    /// Stores keys in the config.
    pub(crate) fn store(&self, keys: &NewKeys) {
        let identities: [Box<dyn Identity + Send + Sync>; 1] = [Box::new(self.identity.clone())];
        let recipients: [Box<dyn Recipient + Send>; 1] = [Box::new(self.identity.to_public())];
        WalletConfig::store_keys(Some(self.path()), &identities, &recipients, keys).unwrap();
    }

    /// Stores raw seeds in the config.
    pub(crate) fn store_seeds(&self, seeds: &[&Seed]) {
        self.store(&NewKeys {
            seeds: seeds
                .iter()
                .map(|seed| SeedMaterial::Raw((*seed).clone().into_bytes()))
                .collect(),
            sapling: vec![],
        });
    }

    /// Imports the viewing key of `usk` as an account.
    pub(crate) fn import(&self, usk: &UnifiedSpendingKey, purpose: AccountPurpose) -> Account {
        let birthday = AccountBirthday::from_sapling_activation(&self.network, BlockHash([0; 32]));
        let mut db = self.db();
        let id = db
            .import_account_ufvk(
                "imported",
                &usk.to_unified_full_viewing_key(),
                &birthday,
                purpose,
                None,
            )
            .unwrap()
            .id();
        db.get_account(id).unwrap().unwrap()
    }

    /// Imports the account of `seed` at an account index.
    pub(crate) fn import_account_of(&self, seed: &Seed, index: u32) -> Account {
        self.import(
            &usk(self.network, seed, index),
            derived_from(seed, index, None),
        )
    }
}

/// A seed of 32 bytes that are all `byte`.
pub(crate) fn seed(byte: u8) -> Seed {
    Seed::from_bytes(SecretVec::new(vec![byte; 32])).unwrap()
}

/// The unified spending key of an account of `seed`.
pub(crate) fn usk(network: impl Parameters, seed: &Seed, index: u32) -> UnifiedSpendingKey {
    UnifiedSpendingKey::from_seed(
        &network,
        seed.bytes().expose_secret(),
        AccountId::try_from(index).unwrap(),
    )
    .unwrap()
}

/// The purpose of an account that records a derivation from `seed`.
pub(crate) fn derived_from(
    seed: &Seed,
    index: u32,
    legacy_address_index: Option<u32>,
) -> AccountPurpose {
    AccountPurpose::Spending {
        derivation: Some(Zip32Derivation::new(
            *seed.fingerprint(),
            AccountId::try_from(index).unwrap(),
            legacy_address_index.map(|index| LegacyAddressIndex::try_from(index).unwrap()),
        )),
    }
}
