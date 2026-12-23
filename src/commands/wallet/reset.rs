use age::Identity;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::zip32::ExtendedSpendingKey;
use secrecy::{ExposeSecret as _, SecretVec};
use zcash_client_backend::{
    data_api::{Account, AccountBirthday, WalletRead, WalletWrite as _},
    proto::service,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::keys::{DerivationError, UnifiedSpendingKey};
use zcash_protocol::consensus::BlockHeight;
use zip32::{AccountId, fingerprint::SeedFingerprint};

use crate::{
    commands::wallet::{
        bonsai::multisig::recorded_account_count, import_sapling_extsk::create_key_account, init,
    },
    config::WalletConfig,
    data::{Network, get_db_paths, init_dbs, replace_wallet_state},
    remote::ConnectionArgs,
    spend_authority::imported_sapling_viewing_key,
    wallet_db::open_wallet_db,
};

// Options accepted for the `reset` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the wallet's keys with
    #[arg(short, long)]
    identity: String,

    /// Reset a wallet that holds records of post-quantum threshold wallets, and delete
    /// those records. After that, `bonsai multisig key-batch` issues multisig account 0
    /// again, so a new threshold wallet would share its keys with an earlier one.
    #[arg(long)]
    erase_multisig_records: bool,

    #[command(flatten)]
    connection: ConnectionArgs,
}

/// A reason why `reset` refuses to erase the wallet state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum ResetError {
    /// The wallet database holds records of post-quantum threshold wallets.
    #[error(
        "this wallet records {0} multisig account(s) of post-quantum threshold wallets, and a reset deletes these records and the accepted policies; keep a copy of each policy file, then run the command again with --erase-multisig-records"
    )]
    MultisigRecords(u64),
    /// The wallet config holds no key from which an account can be restored.
    #[error(
        "this wallet has no mnemonic and no account of an imported spending key, so a reset cannot restore any account"
    )]
    NoKeys,
    /// The wallet's seed has no first account.
    #[error("cannot derive the first account of the wallet's mnemonic: {0:?}")]
    Derivation(DerivationError),
    /// The path of the wallet directory is not UTF-8.
    #[error("the path of the wallet directory is not UTF-8")]
    WalletPath,
}

/// The accounts that `reset` restores, with their decrypted keys.
struct ResetPlan {
    /// The first account of the wallet's seed.
    seed: Option<SeedAccount>,
    /// The accounts of imported Sapling spending keys.
    keys: Vec<KeyAccount>,
}

/// The first account of the wallet's seed.
struct SeedAccount {
    seed: SecretVec<u8>,
    name: String,
    key_source: Option<String>,
    birthday: BlockHeight,
}

/// The account of an imported Sapling spending key.
struct KeyAccount {
    key: ExtendedSpendingKey,
    name: String,
    birthday: BlockHeight,
}

/// Decrypts the keys of a wallet, and finds the accounts that a reset restores from them.
///
/// Preconditions: `accounts` are the accounts of the wallet whose config is `config`.
///
/// Inputs: `config` is the config of the wallet; `identities` are the age identities to
/// decrypt with; `accounts` are the accounts of the wallet, each with its birthday.
///
/// Outputs: the accounts to restore. [`ResetError::NoKeys`] if there is none. An error if a
/// key cannot be decrypted.
///
/// Side effects: None.
fn plan_reset<A: Account>(
    config: &mut WalletConfig,
    identities: &[Box<dyn Identity + Send + Sync>],
    accounts: &[(A, BlockHeight)],
) -> anyhow::Result<ResetPlan> {
    let sapling_key = |account: &A| account.ufvk().and_then(|ufvk| ufvk.sapling()).cloned();
    let birthday = config.birthday();
    let seed = config
        .decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
        .map(|seed| {
            let usk = UnifiedSpendingKey::from_seed(
                &config.network(),
                seed.expose_secret(),
                AccountId::ZERO,
            )
            .map_err(ResetError::Derivation)?;
            Ok::<_, ResetError>((seed, usk.to_unified_full_viewing_key().sapling().cloned()))
        })
        .transpose()?;
    // The user can have deleted the seed's first account and imported its Sapling key. The
    // account of the seed then takes the place of the imported one.
    let is_seed_key = |account: &A| {
        seed.as_ref()
            .and_then(|(_, viewing_key)| viewing_key.as_ref())
            .is_some_and(|viewing_key| sapling_key(account).as_ref() == Some(viewing_key))
    };
    let keys = accounts
        .iter()
        .filter(|(account, _)| !is_seed_key(account))
        .filter_map(|(account, birthday)| {
            let viewing_key = imported_sapling_viewing_key(account)?;
            config
                .decrypt_sapling_key(identities.iter().map(|i| i.as_ref() as _), viewing_key)
                .map(|key| {
                    key.map(|key| KeyAccount {
                        key,
                        name: account.name().unwrap_or_default().to_owned(),
                        birthday: *birthday,
                    })
                })
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let imported = accounts.iter().find(|(account, _)| is_seed_key(account));
    let seed = seed.as_ref().map(|(seed, _)| {
        let fingerprint = SeedFingerprint::from_seed(seed.expose_secret());
        let account = accounts
            .iter()
            .find(|(account, _)| {
                account.source().key_derivation().is_some_and(|derivation| {
                    Some(derivation.seed_fingerprint()) == fingerprint.as_ref()
                })
            })
            .or(imported)
            .map(|(account, _)| account);
        SeedAccount {
            name: account
                .and_then(|account| account.name())
                .unwrap_or_default()
                .to_owned(),
            key_source: account
                .and_then(|account| account.source().key_source())
                .map(String::from),
            birthday: imported.map_or(birthday, |(_, imported)| birthday.min(*imported)),
            seed: SecretVec::new(seed.expose_secret().clone()),
        }
    });
    if seed.is_none() && keys.is_empty() {
        Err(ResetError::NoKeys.into())
    } else {
        Ok(ResetPlan { seed, keys })
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        // The reset deletes the wallet database, which holds the records of the multisig
        // accounts that this wallet issued. Without them, a new threshold wallet would get
        // an account that an earlier one uses. Refuse before anything is erased.
        let multisig_accounts = recorded_account_count(wallet_dir.as_ref())?;
        if multisig_accounts > 0 && !self.erase_multisig_records {
            return Err(ResetError::MultisigRecords(multisig_accounts).into());
        }

        // Decrypt every key, and fetch every birthday, before anything is erased. A failure up
        // to that point leaves the wallet as it was.
        let mut config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();
        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;
        let plan = {
            let db_data =
                open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
            let accounts = db_data
                .get_account_ids()?
                .into_iter()
                .filter_map(|id| {
                    db_data
                        .get_account(id)
                        .and_then(|account| {
                            let birthday = db_data.get_account_birthday(id)?;
                            Ok(account.map(|account| (account, birthday)))
                        })
                        .transpose()
                })
                .collect::<Result<Vec<_>, _>>()?;
            plan_reset(&mut config, &identities, &accounts)?
        };

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

        // Get the current chain height (for the wallet's recover-until height).
        let chain_tip: BlockHeight = client
            .get_latest_block(service::ChainSpec::default())
            .await?
            .into_inner()
            .height
            .try_into()
            .expect("block heights must fit into u32");

        let fetch_birthday = |height| {
            init::Command::get_wallet_birthday(client.clone(), &params, height, Some(chain_tip))
        };
        let seed_account = match plan.seed {
            Some(account) => {
                let birthday = account.birthday;
                Some((account, fetch_birthday(birthday).await?))
            }
            None => None,
        };
        let mut key_accounts = vec![];
        for account in plan.keys {
            let birthday = fetch_birthday(account.birthday).await?;
            key_accounts.push((account, birthday));
        }

        rebuild_wallet(params, wallet_dir.as_ref(), seed_account, key_accounts)
    }
}

/// Replaces the state of a wallet with a new wallet database that holds the given accounts.
///
/// Preconditions: No connection to the wallet databases is open.
///
/// Inputs: `params` is the network of the wallet; `wallet_dir` is the wallet directory, or
/// `None` for the default directory; `seed` is the account of the wallet's seed, if any, and
/// `keys` are the accounts of imported keys, each with its birthday.
///
/// Outputs: None. If an account cannot be created, an error, and the wallet is unchanged.
///
/// Side effects: replaces the wallet database, and erases the downloaded blocks. The wallet
/// config is unchanged.
fn rebuild_wallet(
    params: Network,
    wallet_dir: Option<&String>,
    seed: Option<(SeedAccount, AccountBirthday)>,
    keys: Vec<(KeyAccount, AccountBirthday)>,
) -> anyhow::Result<()> {
    // Build the new database beside the old one, on the same file system.
    let staging = tempfile::Builder::new()
        .prefix("reset-")
        .tempdir_in(get_db_paths(wallet_dir).0)?;
    let staging_path = staging
        .path()
        .to_str()
        .ok_or(ResetError::WalletPath)?
        .to_owned();
    let mut db_data = init_dbs(params, Some(&staging_path))?;
    if let Some((account, birthday)) = seed {
        db_data.create_account(
            &account.name,
            &account.seed,
            &birthday,
            account.key_source.as_deref(),
        )?;
    }
    for (account, birthday) in keys {
        create_key_account(&mut db_data, &account.name, &account.key, &birthday)?;
    }
    drop(db_data);
    Ok(replace_wallet_state(wallet_dir, staging.path())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::pq;
    use bip0039::{Count, English, Mnemonic};
    use zcash_client_backend::data_api::{
        AccountPurpose,
        chain::ChainState,
        testing::{TestBuilder, TestState},
    };
    use zcash_client_sqlite::testing::db::{TestDb, TestDbFactory};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::local_consensus::LocalNetwork;

    use crate::commands::wallet::bonsai::multisig::testing::{
        register, vector_policy, wallet_with_one_account,
    };

    type WalletAccount = zcash_client_sqlite::wallet::Account;

    const SEED_BIRTHDAY: u32 = 600_000;

    /// A wallet database without accounts, and a wallet config.
    struct Wallet {
        st: TestState<(), TestDb, LocalNetwork>,
        dir: tempfile::TempDir,
        identity: pq::Identity,
    }

    /// The accounts of a wallet database, each with its birthday.
    fn accounts<DbT>(db: &DbT) -> Vec<(WalletAccount, BlockHeight)>
    where
        DbT: WalletRead<Account = WalletAccount>,
    {
        db.get_account_ids()
            .unwrap()
            .into_iter()
            .map(|id| {
                (
                    db.get_account(id).unwrap().unwrap(),
                    db.get_account_birthday(id).unwrap(),
                )
            })
            .collect()
    }

    fn key(seed: u8) -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[seed; 32]).unwrap()
    }

    fn birthday(height: u32) -> AccountBirthday {
        AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(height - 1), BlockHash([0; 32])),
            None,
        )
    }

    impl Wallet {
        fn new(mnemonic: Option<&Mnemonic>) -> Self {
            let st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .build();
            let dir = tempfile::tempdir().unwrap();
            let identity = pq::Identity::generate();
            let height = BlockHeight::from_u32(SEED_BIRTHDAY);
            match mnemonic {
                Some(mnemonic) => WalletConfig::init_with_mnemonic(
                    Some(dir.path()),
                    std::iter::once(&identity.to_public() as _),
                    mnemonic,
                    height,
                    Network::Main,
                ),
                None => {
                    WalletConfig::init_without_mnemonic(Some(dir.path()), height, Network::Main)
                }
            }
            .unwrap();
            Self { st, dir, identity }
        }

        fn add_seed_account(&mut self, name: &str, seed: &SecretVec<u8>) {
            self.st
                .wallet_mut()
                .create_account(name, seed, &birthday(SEED_BIRTHDAY), Some("source"))
                .unwrap();
        }

        /// Adds a view-only account for the viewing key of `key`.
        fn add_view_account(&mut self, name: &str, key: &ExtendedSpendingKey, height: u32) {
            self.add_account(name, key, height, AccountPurpose::ViewOnly);
        }

        fn add_account(
            &mut self,
            name: &str,
            key: &ExtendedSpendingKey,
            height: u32,
            purpose: AccountPurpose,
        ) {
            let ufvk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None)
                .unwrap()
                .to_unified_full_viewing_key();
            self.st
                .wallet_mut()
                .import_account_ufvk(name, &ufvk, &birthday(height), purpose, None)
                .unwrap();
        }

        fn store_key(&self, key: &ExtendedSpendingKey) {
            WalletConfig::store_sapling_key(
                Some(self.dir.path()),
                std::iter::once(&self.identity.to_public() as _),
                key,
            )
            .unwrap();
        }

        fn add_key_account(&mut self, name: &str, key: &ExtendedSpendingKey, height: u32) {
            self.store_key(key);
            let purpose = AccountPurpose::Spending { derivation: None };
            self.add_account(name, key, height, purpose);
        }

        fn plan_with(&self, identity: &pq::Identity) -> anyhow::Result<ResetPlan> {
            plan_reset(
                &mut WalletConfig::read(Some(self.dir.path())).unwrap(),
                &[Box::new(identity.clone())],
                &accounts(self.st.wallet()),
            )
        }

        fn plan(&self) -> anyhow::Result<ResetPlan> {
            self.plan_with(&self.identity)
        }
    }

    fn mnemonic() -> (Mnemonic, SecretVec<u8>) {
        let mnemonic = <Mnemonic<English>>::generate(Count::Words24);
        let seed = SecretVec::new(mnemonic.to_seed("").to_vec());
        (mnemonic, seed)
    }

    fn described(keys: &[KeyAccount]) -> Vec<(&ExtendedSpendingKey, &str, u32)> {
        keys.iter()
            .map(|account| (&account.key, account.name.as_str(), account.birthday.into()))
            .collect()
    }

    #[test]
    fn a_wallet_with_a_seed_restores_its_first_account() {
        let (mnemonic, seed) = mnemonic();
        let mut w = Wallet::new(Some(&mnemonic));
        w.add_seed_account("main", &seed);
        let plan = w.plan().unwrap();
        let restored = plan.seed.unwrap();
        assert_eq!(restored.seed.expose_secret(), seed.expose_secret());
        assert_eq!(restored.name, "main");
        assert_eq!(restored.key_source.as_deref(), Some("source"));
        assert!(plan.keys.is_empty());
    }

    #[test]
    fn a_wallet_without_a_seed_restores_every_imported_key() {
        let mut w = Wallet::new(None);
        w.add_key_account("paper", &key(1), 500_000);
        w.add_key_account("zcashd", &key(2), 700_000);
        let plan = w.plan().unwrap();
        assert!(plan.seed.is_none());
        assert_eq!(
            described(&plan.keys),
            [(&key(1), "paper", 500_000), (&key(2), "zcashd", 700_000)]
        );
    }

    #[test]
    fn the_seed_account_keeps_its_name_when_an_imported_key_is_the_first_account() {
        let (mnemonic, seed) = mnemonic();
        let mut w = Wallet::new(Some(&mnemonic));
        w.add_key_account("paper", &key(1), 500_000);
        w.add_view_account("view", &key(3), 500_000);
        w.add_seed_account("main", &seed);
        let plan = w.plan().unwrap();
        assert_eq!(plan.seed.unwrap().name, "main");
        assert_eq!(described(&plan.keys), [(&key(1), "paper", 500_000)]);
    }

    #[test]
    fn the_seed_account_keeps_its_details_when_a_policy_account_is_the_first_account() {
        let (mnemonic, seed) = mnemonic();
        let w = Wallet::new(Some(&mnemonic));
        let (mut db, other_account, birthday) = wallet_with_one_account();
        register(&mut db, &vector_policy(), &birthday).unwrap();
        db.delete_account(other_account).unwrap();
        db.create_account("main", &seed, &birthday, Some("source"))
            .unwrap();

        let plan = plan_reset(
            &mut WalletConfig::read(Some(w.dir.path())).unwrap(),
            &[Box::new(w.identity.clone())],
            &accounts(&db),
        )
        .unwrap();
        let restored = plan.seed.unwrap();
        assert_eq!(restored.name, "main");
        assert_eq!(restored.key_source.as_deref(), Some("source"));
        assert!(plan.keys.is_empty());
    }

    #[test]
    fn a_wallet_without_keys_is_refused() {
        let mut w = Wallet::new(None);
        w.add_view_account("view", &key(3), 500_000);
        assert!(matches!(
            w.plan().err().unwrap().downcast::<ResetError>().unwrap(),
            ResetError::NoKeys
        ));
    }

    #[test]
    fn a_view_only_account_is_not_restored_as_the_account_of_a_stored_key() {
        let mut w = Wallet::new(None);
        w.add_key_account("paper", &key(1), 500_000);
        w.store_key(&key(3));
        w.add_view_account("view", &key(3), 500_000);
        let plan = w.plan().unwrap();
        assert_eq!(described(&plan.keys), [(&key(1), "paper", 500_000)]);
    }

    #[test]
    fn the_wrong_identity_is_refused() {
        let wrong = pq::Identity::generate();
        let mut without_seed = Wallet::new(None);
        without_seed.add_key_account("paper", &key(1), 500_000);
        assert!(without_seed.plan_with(&wrong).is_err());

        let (mnemonic, seed) = mnemonic();
        let mut with_seed = Wallet::new(Some(&mnemonic));
        with_seed.add_seed_account("main", &seed);
        assert!(with_seed.plan_with(&wrong).is_err());
    }

    #[test]
    fn the_imported_key_of_the_seed_account_is_restored_once() {
        let (mnemonic, seed) = mnemonic();
        let seed_key =
            UnifiedSpendingKey::from_seed(&Network::Main, seed.expose_secret(), AccountId::ZERO)
                .unwrap()
                .sapling()
                .unwrap()
                .clone();
        let mut w = Wallet::new(Some(&mnemonic));
        w.add_key_account("main", &seed_key, 500_000);
        w.add_key_account("paper", &key(1), 700_000);
        let plan = w.plan().unwrap();
        let restored = plan.seed.unwrap();
        assert_eq!(restored.name, "main");
        // The wallet scans from the earlier of the two birthdays.
        assert_eq!(restored.birthday, BlockHeight::from_u32(500_000));
        assert_eq!(described(&plan.keys), [(&key(1), "paper", 700_000)]);
    }

    /// A wallet directory with one account and one downloaded block.
    fn wallet_directory() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap().to_owned();
        let mut db = init_dbs(Network::Main, Some(&path)).unwrap();
        create_key_account(&mut db, "before", &key(9), &birthday(500_000)).unwrap();
        std::fs::write(dir.path().join("blocks").join("block"), "block").unwrap();
        (dir, path)
    }

    fn key_account(name: &str, seed: u8) -> (KeyAccount, AccountBirthday) {
        let account = KeyAccount {
            key: key(seed),
            name: name.to_owned(),
            birthday: BlockHeight::from_u32(500_000),
        };
        (account, birthday(500_000))
    }

    fn account_names(path: &String) -> Vec<String> {
        let db = open_wallet_db(Some(path), Network::Main, SystemClock, UnwrapErr(SysRng)).unwrap();
        db.get_account_ids()
            .unwrap()
            .into_iter()
            .map(|id| {
                db.get_account(id)
                    .unwrap()
                    .unwrap()
                    .name()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    fn files(dir: &tempfile::TempDir) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_rebuild_replaces_the_accounts_and_erases_the_blocks() {
        let (dir, path) = wallet_directory();
        let accounts = vec![key_account("one", 1), key_account("two", 2)];
        rebuild_wallet(Network::Main, Some(&path), None, accounts).unwrap();
        assert_eq!(account_names(&path), ["one", "two"]);
        assert_eq!(files(&dir), ["blockmeta.sqlite", "blocks", "data.sqlite"]);
        assert_eq!(
            std::fs::read_dir(dir.path().join("blocks"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn a_failed_rebuild_leaves_the_wallet_unchanged() {
        let (dir, path) = wallet_directory();
        let database = || std::fs::read(get_db_paths(Some(&path)).1).unwrap();
        let before = database();
        // The wallet refuses the second account, because the first one has the same key.
        let accounts = vec![key_account("one", 1), key_account("two", 1)];
        assert!(rebuild_wallet(Network::Main, Some(&path), None, accounts).is_err());
        assert!(database() == before);
        assert_eq!(account_names(&path), ["before"]);
        assert_eq!(files(&dir), ["blockmeta.sqlite", "blocks", "data.sqlite"]);
        assert!(dir.path().join("blocks").join("block").exists());
    }

    #[test]
    fn a_rebuild_that_cannot_replace_the_block_cache_keeps_the_wallet_database() {
        let (dir, path) = wallet_directory();
        let database = || std::fs::read(get_db_paths(Some(&path)).1).unwrap();
        let before = database();
        // A file cannot replace a directory.
        let metadata = dir.path().join("blockmeta.sqlite");
        std::fs::remove_file(&metadata).unwrap();
        std::fs::create_dir(&metadata).unwrap();
        let accounts = vec![key_account("one", 1)];
        assert!(rebuild_wallet(Network::Main, Some(&path), None, accounts).is_err());
        assert!(database() == before);
        assert_eq!(account_names(&path), ["before"]);
    }
}
