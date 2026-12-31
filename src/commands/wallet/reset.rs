use age::Identity;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::zip32::ExtendedSpendingKey;
use secrecy::{ExposeSecret as _, SecretVec};
use zcash_client_backend::{
    data_api::{Account, WalletRead, WalletWrite as _},
    proto::service,
};
use zcash_client_sqlite::util::SystemClock;
use zcash_protocol::consensus::BlockHeight;
use zip32::fingerprint::SeedFingerprint;

use crate::{
    commands::wallet::{
        bonsai::multisig::recorded_account_count, import_sapling_extsk::create_key_account, init,
    },
    config::WalletConfig,
    data::{erase_wallet_state, init_dbs},
    remote::ConnectionArgs,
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
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    let seed = config.decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?;
    let seed = seed.map(|seed| {
        let fingerprint = SeedFingerprint::from_seed(seed.expose_secret());
        let account = accounts.iter().map(|(account, _)| account).find(|account| {
            account.source().key_derivation().is_some_and(|derivation| {
                Some(derivation.seed_fingerprint()) == fingerprint.as_ref()
            })
        });
        SeedAccount {
            name: account
                .and_then(|account| account.name())
                .unwrap_or_default()
                .to_owned(),
            key_source: account
                .and_then(|account| account.source().key_source())
                .map(String::from),
            seed,
        }
    });
    let keys = accounts
        .iter()
        .filter(|(account, _)| account.source().key_derivation().is_none())
        .filter_map(|(account, birthday)| {
            let viewing_key = account.ufvk()?.sapling()?;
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
            Some(account) => Some((account, fetch_birthday(config.birthday()).await?)),
            None => None,
        };
        let mut key_accounts = vec![];
        for account in plan.keys {
            let birthday = fetch_birthday(account.birthday).await?;
            key_accounts.push((account, birthday));
        }

        // Erase the wallet state (excluding key material).
        erase_wallet_state(wallet_dir.as_ref()).await;

        // Re-initialize the wallet state.
        let mut db_data = init_dbs(params, wallet_dir.as_ref())?;
        if let Some((account, birthday)) = seed_account {
            db_data.create_account(
                &account.name,
                &account.seed,
                &birthday,
                account.key_source.as_deref(),
            )?;
        }
        for (account, birthday) in key_accounts {
            create_key_account(&mut db_data, &account.name, &account.key, &birthday)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::x25519;
    use bip0039::{Count, English, Mnemonic};
    use zcash_client_backend::data_api::{
        AccountBirthday, AccountPurpose,
        chain::ChainState,
        testing::{TestBuilder, TestState},
    };
    use zcash_client_sqlite::testing::db::{TestDb, TestDbFactory};
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::local_consensus::LocalNetwork;

    use crate::data::Network;

    type WalletAccount = zcash_client_sqlite::wallet::Account;

    const SEED_BIRTHDAY: u32 = 600_000;

    /// A wallet database without accounts, and a wallet config.
    struct Wallet {
        st: TestState<(), TestDb, LocalNetwork>,
        dir: tempfile::TempDir,
        identity: x25519::Identity,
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
            let identity = x25519::Identity::generate();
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

        /// Adds an account for the viewing key of `key`, without the spending key.
        fn add_view_account(&mut self, name: &str, key: &ExtendedSpendingKey, height: u32) {
            let ufvk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None)
                .unwrap()
                .to_unified_full_viewing_key();
            self.st
                .wallet_mut()
                .import_account_ufvk(
                    name,
                    &ufvk,
                    &birthday(height),
                    AccountPurpose::Spending { derivation: None },
                    None,
                )
                .unwrap();
        }

        fn add_key_account(&mut self, name: &str, key: &ExtendedSpendingKey, height: u32) {
            WalletConfig::store_sapling_key(
                Some(self.dir.path()),
                std::iter::once(&self.identity.to_public() as _),
                key,
            )
            .unwrap();
            self.add_view_account(name, key, height);
        }

        fn plan_with(&self, identity: &x25519::Identity) -> anyhow::Result<ResetPlan> {
            let db = self.st.wallet();
            let accounts: Vec<(WalletAccount, BlockHeight)> = db
                .get_account_ids()
                .unwrap()
                .into_iter()
                .map(|id| {
                    (
                        db.get_account(id).unwrap().unwrap(),
                        db.get_account_birthday(id).unwrap(),
                    )
                })
                .collect();
            plan_reset(
                &mut WalletConfig::read(Some(self.dir.path())).unwrap(),
                &[Box::new(identity.clone())],
                &accounts,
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
    fn a_wallet_without_keys_is_refused() {
        let mut w = Wallet::new(None);
        w.add_view_account("view", &key(3), 500_000);
        assert_eq!(
            w.plan().err().unwrap().downcast::<ResetError>().unwrap(),
            ResetError::NoKeys
        );
    }

    #[test]
    fn the_wrong_identity_is_refused() {
        let wrong = x25519::Identity::generate();
        let mut without_seed = Wallet::new(None);
        without_seed.add_key_account("paper", &key(1), 500_000);
        assert!(without_seed.plan_with(&wrong).is_err());

        let (mnemonic, seed) = mnemonic();
        let mut with_seed = Wallet::new(Some(&mnemonic));
        with_seed.add_seed_account("main", &seed);
        assert!(with_seed.plan_with(&wrong).is_err());
    }
}
