use std::{
    collections::{BTreeMap, btree_map::Entry},
    iter,
};

use age::Identity;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, AccountPurpose, AccountSource, WalletRead, WalletWrite,
    },
    proto::service,
    wallet::{Exposure, TransparentAddressMetadata, TransparentAddressSource},
};
use zcash_client_sqlite::{
    AccountUuid, error::SqliteClientError, util::SystemClock, wallet::Account,
};
use zcash_keys::{
    address::TransparentReceiver,
    keys::{UnifiedFullViewingKey, transparent::NonHardenedChildIndex},
};
use zcash_protocol::consensus::BlockHeight;
use zip32::AccountId;

use crate::{
    commands::{
        own_accounts,
        wallet::{bonsai::multisig::recorded_account_count, init},
    },
    config::WalletConfig,
    data::{Network, get_db_paths, init_dbs, replace_wallet_state},
    remote::ConnectionArgs,
    seed::Seed,
    spend_authority::{KeyStore, SpendAuthority, SpendAuthorityError},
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

    /// Reset a wallet that has accounts for which it holds no spending key, and delete those
    /// accounts. A reset cannot restore them.
    #[arg(long)]
    drop_view_only: bool,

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
        "this wallet has no mnemonic and no account with a spending key, so a reset cannot restore any account"
    )]
    NoKeys,
    /// The wallet has accounts for which it holds no spending key.
    #[error(
        "this wallet holds no spending key for these accounts, and a reset cannot restore them:{}\nTo delete them, run the command again with --drop-view-only",
        .0.iter().map(ToString::to_string).collect::<String>()
    )]
    ViewOnlyAccounts(Vec<ViewOnlyAccount>),
    /// The path of the wallet directory is not UTF-8.
    #[error("the path of the wallet directory is not UTF-8")]
    WalletPath,
}

/// An account for which the wallet holds no spending key.
#[derive(Debug, thiserror::Error)]
#[error("\n  - '{name}' ({}): {reason}", .id.expose_uuid())]
pub(crate) struct ViewOnlyAccount {
    id: AccountUuid,
    name: String,
    reason: SpendAuthorityError,
}

/// An account that `reset` restores.
struct RestoredAccount {
    name: String,
    key_source: Option<String>,
    birthday: BlockHeight,
    keys: AccountKeys,
    transparent: TransparentRecords,
}

/// The keys with which `reset` creates an account.
enum AccountKeys {
    /// The wallet derived the account from `seed`.
    Derived { seed: Seed, index: AccountId },
    /// The user imported the viewing key of the account.
    Imported {
        ufvk: Box<UnifiedFullViewingKey>,
        purpose: AccountPurpose,
    },
}

/// What the wallet database records about the transparent addresses of an account, and cannot
/// derive from the viewing key of the account.
#[derive(Default)]
struct TransparentRecords {
    /// The addresses that no viewing key derives.
    standalone: Vec<(TransparentReceiver, TransparentAddressSource)>,
    /// The addresses that the user showed to others or that a transaction used, each with the
    /// height at which this first happened.
    exposed: Vec<(TransparentReceiver, BlockHeight)>,
}

/// The numbers of exposed transparent addresses whose exposure a reset does not restore.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LostExposures {
    /// The new database lacks these addresses.
    absent: usize,
    /// The new database has these post-quantum addresses, and does not record their exposure.
    unmarked: usize,
}

/// Returns the ephemeral addresses of an account whose wallet does not know the height of the
/// chain.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet database; `account` is an account of the wallet.
///
/// Outputs: each address from index 0 up to the first index whose address the wallet does not
/// have. An error if the database cannot be read.
///
/// Side effects: None.
fn ephemeral_addresses<DbT>(
    db: &DbT,
    account: AccountUuid,
) -> Result<Vec<(TransparentReceiver, TransparentAddressMetadata)>, SqliteClientError>
where
    DbT: WalletRead<AccountId = AccountUuid, Account = Account, Error = SqliteClientError>,
{
    let account_key = db
        .get_account(account)?
        .and_then(|account| account.ufvk().and_then(|ufvk| ufvk.p2pkh().cloned()));
    let Some(account_key) = account_key else {
        return Ok(vec![]);
    };
    let key = account_key.derive_ephemeral_ivk()?;
    iter::successors(Some(NonHardenedChildIndex::ZERO), |index| index.next())
        .map(|index| {
            let address = TransparentReceiver::from(key.derive_ephemeral_address(index)?);
            Ok(db
                .get_transparent_address_metadata(account, &address)?
                .map(|metadata| (address, metadata)))
        })
        .map_while(Result::transpose)
        .collect()
}

/// Returns the transparent addresses of an account.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet database; `account` is an account of the wallet.
///
/// Outputs: the external, change, post-quantum and standalone addresses, and the ephemeral
/// addresses. An error if the database cannot be read.
///
/// Side effects: None.
fn transparent_addresses<DbT>(
    db: &DbT,
    account: AccountUuid,
) -> Result<Vec<(TransparentReceiver, TransparentAddressMetadata)>, SqliteClientError>
where
    DbT: WalletRead<AccountId = AccountUuid, Account = Account, Error = SqliteClientError>,
{
    // The database does not list ephemeral addresses until it knows the height of the chain.
    let ephemeral = match db.chain_height()? {
        Some(_) => db
            .get_ephemeral_transparent_receivers(account, u32::MAX, false)?
            .into_iter()
            .map(|(address, metadata)| (TransparentReceiver::from(address), metadata))
            .collect(),
        None => ephemeral_addresses(db, account)?,
    };
    Ok(db
        .get_transparent_receivers(account, true, true)?
        .into_iter()
        .chain(ephemeral)
        .collect())
}

impl TransparentRecords {
    /// Reads the records of an account from the wallet database.
    fn read<DbT>(db: &DbT, account: AccountUuid) -> Result<Self, SqliteClientError>
    where
        DbT: WalletRead<AccountId = AccountUuid, Account = Account, Error = SqliteClientError>,
    {
        let addresses = transparent_addresses(db, account)?;
        let exposed = addresses
            .iter()
            .filter_map(|(address, metadata)| match metadata.exposure() {
                Exposure::Exposed { at_height, .. } => Some((*address, at_height)),
                Exposure::Unknown | Exposure::CannotKnow => None,
            })
            .collect();
        let standalone = addresses
            .iter()
            .filter(|(_, metadata)| match metadata.source() {
                TransparentAddressSource::StandalonePubkey(_)
                | TransparentAddressSource::StandaloneScript(_)
                | TransparentAddressSource::StandaloneAddress => true,
                TransparentAddressSource::PqP2sh { .. }
                | TransparentAddressSource::Derived { .. }
                | TransparentAddressSource::Zip48 { .. } => false,
            })
            .map(|(address, metadata)| (*address, metadata.source().clone()))
            .collect();
        Ok(Self {
            standalone,
            exposed,
        })
    }
}

/// Decrypts the keys of a wallet, and finds the accounts that a reset restores from them.
///
/// The function passes over the accounts of threshold wallets. The records of the threshold
/// wallets, from which `wallet sync` creates these accounts, need the consent of the user to
/// [`ResetError::MultisigRecords`].
///
/// Preconditions: `db` is the database of the wallet whose config is `config`.
///
/// Inputs: `db` is the wallet database; `config` is the config of the wallet; `identities` are
/// the age identities to decrypt with; `drop_view_only` is true if the reset deletes the accounts
/// for which the wallet holds no spending key.
///
/// Outputs: the accounts to restore, in the order in which the wallet created them. If there is
/// none, and the wallet has a default seed, the first account of that seed.
/// [`ResetError::ViewOnlyAccounts`] if the wallet has an account without a spending key and
/// `drop_view_only` is false. [`ResetError::NoKeys`] if there is no account to restore. An error
/// if a key cannot be decrypted.
///
/// Side effects: None.
fn plan_reset<DbT>(
    db: &DbT,
    config: &WalletConfig,
    identities: &[Box<dyn Identity + Send + Sync>],
    drop_view_only: bool,
) -> anyhow::Result<Vec<RestoredAccount>>
where
    DbT: WalletRead<AccountId = AccountUuid, Account = Account, Error = SqliteClientError>,
{
    let accounts = own_accounts(db)?
        .into_iter()
        .filter_map(|id| db.get_account(id).transpose())
        .collect::<Result<Vec<_>, _>>()?;
    let store = KeyStore::for_accounts(config, identities, &accounts)?;

    let mut restored = vec![];
    let mut view_only = vec![];
    for account in &accounts {
        let name = account.name().unwrap_or_default().to_owned();
        let keys = match store.authority(&config.network(), account) {
            Ok(authority) => match (account.source(), authority, account.ufvk()) {
                (
                    AccountSource::Derived { derivation, .. },
                    SpendAuthority::Seed { seed, .. },
                    _,
                ) => Ok(AccountKeys::Derived {
                    seed,
                    index: derivation.account_index(),
                }),
                (AccountSource::Imported { purpose, .. }, _, Some(ufvk)) => {
                    Ok(AccountKeys::Imported {
                        ufvk: Box::new(ufvk.clone()),
                        purpose: purpose.clone(),
                    })
                }
                // The wallet has an authority only for an account with a full viewing key, and
                // only a seed for an account that it derived.
                _ => Err(SpendAuthorityError::ViewOnly),
            },
            Err(reason) => Err(reason),
        };
        match keys {
            Ok(keys) => restored.push(RestoredAccount {
                name,
                key_source: account.source().key_source().map(String::from),
                birthday: db.get_account_birthday(account.id())?,
                keys,
                transparent: TransparentRecords::read(db, account.id())?,
            }),
            Err(reason) => view_only.push(ViewOnlyAccount {
                id: account.id(),
                name,
                reason,
            }),
        }
    }
    if !view_only.is_empty() && !drop_view_only {
        return Err(ResetError::ViewOnlyAccounts(view_only).into());
    }
    if restored.is_empty() {
        let seed = config
            .decrypt_default_seed(identities)?
            .ok_or(ResetError::NoKeys)?;
        restored.push(RestoredAccount {
            name: String::new(),
            key_source: None,
            birthday: config.birthday(),
            keys: AccountKeys::Derived {
                seed,
                index: AccountId::ZERO,
            },
            transparent: TransparentRecords::default(),
        });
    }
    Ok(restored)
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
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();
        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;
        let accounts = plan_reset(
            &open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?,
            &config,
            &identities,
            self.drop_view_only,
        )?;

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

        // Get the current chain height (for the wallet's recover-until height).
        let chain_tip: BlockHeight = client
            .get_latest_block(service::ChainSpec::default())
            .await?
            .into_inner()
            .height
            .try_into()
            .expect("block heights must fit into u32");

        // The accounts of an imported wallet often have the same birthday.
        let mut birthdays = BTreeMap::new();
        let mut restored = vec![];
        for account in accounts {
            let birthday = match birthdays.entry(account.birthday) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(
                    init::Command::get_wallet_birthday(
                        client.clone(),
                        &params,
                        account.birthday,
                        Some(chain_tip),
                    )
                    .await?,
                ),
            };
            restored.push((account, birthday.clone()));
        }

        let lost = rebuild_wallet(params, wallet_dir.as_ref(), &restored)?;
        if lost.absent > 0 {
            println!(
                "WARNING: the wallet no longer has {} transparent address(es) that it \
                 exposed before the reset. `wallet sync` can find some of them again. To be sure \
                 of all addresses of a wallet that was imported from a ZeWIF file, create a new \
                 wallet from that file.",
                lost.absent
            );
        }
        if lost.unmarked > 0 {
            println!(
                "WARNING: the wallet no longer records that it exposed {} post-quantum \
                 transparent address(es) before the reset. It finds payments to them, but it can \
                 give out an address again that received no payment.",
                lost.unmarked
            );
        }
        Ok(())
    }
}

/// Replaces the state of a wallet with a new wallet database that holds the given accounts.
///
/// Preconditions: No connection to the wallet databases is open.
///
/// Inputs: `params` is the network of the wallet; `wallet_dir` is the wallet directory, or
/// `None` for the default directory; `accounts` are the accounts, each with its birthday.
///
/// Outputs: the numbers of exposed transparent addresses whose exposure the new database does not
/// record. If an account cannot be created, an error, and the wallet is unchanged.
///
/// Side effects: replaces the wallet database, and erases the downloaded blocks. The wallet
/// config is unchanged.
fn rebuild_wallet(
    params: Network,
    wallet_dir: Option<&String>,
    accounts: &[(RestoredAccount, AccountBirthday)],
) -> anyhow::Result<LostExposures> {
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
    let lost = restore_accounts(&mut db_data, accounts)?;
    drop(db_data);
    replace_wallet_state(wallet_dir, staging.path())?;
    Ok(lost)
}

/// Creates accounts in a new wallet database, with the transparent addresses that the earlier
/// database recorded.
///
/// Preconditions: `db` has no accounts.
///
/// Inputs: `db` is the wallet database; `accounts` are the accounts, each with its birthday.
///
/// Outputs: the numbers of exposed transparent addresses whose exposure `db` does not record. `db`
/// has only the derived addresses within the gap limit, and the function does not add others. The
/// function cannot mark a post-quantum address as exposed. An error if an account or an address
/// cannot be added.
///
/// Side effects: adds the accounts and their standalone transparent addresses to `db`, and marks
/// addresses as exposed.
fn restore_accounts<DbT>(
    db: &mut DbT,
    accounts: &[(RestoredAccount, AccountBirthday)],
) -> Result<LostExposures, SqliteClientError>
where
    DbT: WalletRead<AccountId = AccountUuid, Account = Account, Error = SqliteClientError>
        + WalletWrite,
{
    let mut ids = vec![];
    for (account, birthday) in accounts {
        let key_source = account.key_source.as_deref();
        let created = match &account.keys {
            AccountKeys::Derived { seed, index } => {
                db.import_account_hd(&account.name, seed.bytes(), *index, birthday, key_source)?
                    .0
            }
            AccountKeys::Imported { ufvk, purpose } => {
                db.import_account_ufvk(&account.name, ufvk, birthday, purpose.clone(), key_source)?
            }
        };
        ids.push(created.id());
    }

    let mut lost = LostExposures::default();
    for (id, (account, _)) in ids.iter().zip(accounts) {
        for (address, source) in &account.transparent.standalone {
            // An address has one account. It can also be an address of another account that the
            // wallet derives.
            let mut is_known = false;
            for owner in &ids {
                is_known |= db
                    .get_transparent_address_metadata(*owner, address)?
                    .is_some();
            }
            if is_known {
                continue;
            }
            match source {
                TransparentAddressSource::StandalonePubkey(key) => {
                    db.import_standalone_transparent_pubkey(*id, *key)?
                }
                TransparentAddressSource::StandaloneScript(script) => {
                    db.import_standalone_transparent_script(*id, script.clone())?
                }
                _ => {
                    if let Some(address) = address.legacy() {
                        db.import_standalone_transparent_address(*id, *address)?
                    }
                }
            }
        }

        let exposed = &account.transparent.exposed;
        let addresses: Vec<_> = exposed.iter().map(|(address, _)| *address).collect();
        let (present, absent): (Vec<_>, Vec<_>) = db
            .get_transparent_addresses_metadata(*id, &addresses)?
            .into_iter()
            .zip(exposed)
            .partition(|(metadata, _)| metadata.is_some());
        let (legacy, post_quantum): (Vec<_>, Vec<_>) = present
            .into_iter()
            .partition(|(_, (address, _))| address.legacy().is_some());
        lost.absent += absent.len();
        // A new account can have an exposed post-quantum address, in its default address.
        lost.unmarked += post_quantum
            .iter()
            .filter(|(metadata, _)| {
                !metadata
                    .as_ref()
                    .is_some_and(|m| matches!(m.exposure(), Exposure::Exposed { .. }))
            })
            .count();
        let legacy: Vec<_> = legacy.into_iter().map(|(_, exposure)| *exposure).collect();
        db.mark_transparent_addresses_exposed(&legacy)?;
    }
    Ok(lost)
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::pq;
    use bip0039::{Count, English, Mnemonic};
    use sapling::zip32::ExtendedSpendingKey;
    use secrecy::SecretVec;
    use transparent::address::TransparentAddress;
    use zcash_client_backend::data_api::chain::ChainState;
    use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        consensus::{NetworkUpgrade, Parameters as _},
        zip315::Epoch,
    };
    use zip32::DiversifierIndex;

    use crate::{
        commands::wallet::bonsai::multisig::testing::{register, vector_policy},
        config::NewKeys,
        testing::{DiskWallet, derived_from, seed, usk},
    };

    const NETWORK: Network = Network::Main;
    const IMPORTED_KEY: AccountPurpose = AccountPurpose::Spending { derivation: None };

    fn birthday(height: u32) -> AccountBirthday {
        AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(height - 1), BlockHash([0; 32])),
            None,
        )
    }

    fn sapling_usk(key: &ExtendedSpendingKey) -> UnifiedSpendingKey {
        UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).unwrap()
    }

    fn sapling_key(byte: u8) -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[byte; 32]).unwrap()
    }

    fn add_derived(wallet: &DiskWallet, name: &str, seed: &Seed, index: u32, height: u32) {
        let index = AccountId::try_from(index).unwrap();
        let source = Some("source");
        wallet
            .db()
            .import_account_hd(name, seed.bytes(), index, &birthday(height), source)
            .unwrap();
    }

    fn add_imported(
        wallet: &DiskWallet,
        name: &str,
        usk: &UnifiedSpendingKey,
        purpose: AccountPurpose,
        height: u32,
    ) -> AccountUuid {
        let ufvk = usk.to_unified_full_viewing_key();
        wallet
            .db()
            .import_account_ufvk(name, &ufvk, &birthday(height), purpose, None)
            .unwrap()
            .id()
    }

    fn store_sapling(wallet: &DiskWallet, keys: &[ExtendedSpendingKey]) {
        wallet.store(&NewKeys {
            seeds: vec![],
            sapling: keys.to_vec(),
            transparent: vec![],
        });
    }

    fn plan(wallet: &DiskWallet, drop_view_only: bool) -> anyhow::Result<Vec<RestoredAccount>> {
        let identities = age::IdentityFile::from_file(wallet.identity())?.into_identities()?;
        plan_reset(&wallet.db(), &wallet.config(), &identities, drop_view_only)
    }

    /// Resets a wallet, without a server.
    fn reset(wallet: &DiskWallet, drop_view_only: bool) -> anyhow::Result<LostExposures> {
        let accounts = plan(wallet, drop_view_only)?
            .into_iter()
            .map(|account| {
                let birthday = birthday(account.birthday.into());
                (account, birthday)
            })
            .collect::<Vec<_>>();
        rebuild_wallet(NETWORK, Some(&wallet.dir()), &accounts)
    }

    /// Everything that the wallet records about its accounts, apart from their identifiers.
    fn accounts(wallet: &DiskWallet) -> Vec<(String, String, String, BlockHeight)> {
        let db = wallet.db();
        db.get_account_ids()
            .unwrap()
            .into_iter()
            .map(|id| {
                let account = db.get_account(id).unwrap().unwrap();
                (
                    account.name().unwrap().to_owned(),
                    format!("{:?}", account.source()),
                    account.ufvk().unwrap().encode(&NETWORK).unwrap(),
                    db.get_account_birthday(id).unwrap(),
                )
            })
            .collect()
    }

    fn names(wallet: &DiskWallet) -> Vec<String> {
        let accounts = accounts(wallet).into_iter();
        accounts.map(|(name, _, _, _)| name).collect()
    }

    #[test]
    fn a_reset_restores_every_account_with_a_held_key() {
        let mnemonic = <Mnemonic<English>>::generate(Count::Words24);
        let own = Seed::from_bytes(SecretVec::new(mnemonic.to_seed("").to_vec())).unwrap();
        let wallet = DiskWallet::new(NETWORK, Some(&mnemonic));
        wallet.store_seeds(&[&seed(1)]);
        let legacy = sapling_key(7);
        store_sapling(&wallet, &[sapling_key(6), legacy.clone()]);

        add_derived(&wallet, "main", &own, 0, 600_000);
        add_derived(&wallet, "savings", &own, 4, 700_000);
        add_derived(&wallet, "zcashd", &seed(1), 2, 800_000);
        add_derived(&wallet, "legacy", &seed(1), 0x7FFF_FFFF, 500_000);
        let imported = usk(NETWORK, &seed(1), 9);
        let purpose = derived_from(&seed(1), 9, None);
        add_imported(&wallet, "viewing key", &imported, purpose, 810_000);
        let paper = sapling_usk(&sapling_key(6));
        add_imported(&wallet, "paper", &paper, IMPORTED_KEY, 510_000);
        let purpose = derived_from(&seed(1), 0x7FFF_FFFF, Some(3));
        add_imported(&wallet, "address", &sapling_usk(&legacy), purpose, 520_000);

        let before = accounts(&wallet);
        assert_eq!(before.len(), 7);
        assert_eq!(reset(&wallet, false).unwrap(), LostExposures::default());
        assert_eq!(accounts(&wallet), before);
    }

    #[test]
    fn a_wallet_with_a_phrase_and_no_account_gets_the_first_account() {
        let mnemonic = <Mnemonic<English>>::generate(Count::Words24);
        let wallet = DiskWallet::new(NETWORK, Some(&mnemonic));
        let plan = plan(&wallet, false).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].birthday, wallet.config().birthday());
        assert!(matches!(
            plan[0].keys,
            AccountKeys::Derived {
                index: AccountId::ZERO,
                ..
            }
        ));
    }

    #[test]
    fn a_wallet_without_keys_is_refused() {
        let wallet = DiskWallet::new(NETWORK, None);
        add_imported(
            &wallet,
            "view",
            &usk(NETWORK, &seed(1), 0),
            AccountPurpose::ViewOnly,
            500_000,
        );
        assert!(matches!(
            plan(&wallet, true).err().unwrap().downcast(),
            Ok(ResetError::NoKeys)
        ));
    }

    /// The wallet lists the account of a threshold wallet first.
    #[test]
    fn a_reset_passes_over_the_account_of_a_threshold_wallet() {
        let wallet = DiskWallet::new(Network::Test, None);
        wallet.store_seeds(&[&seed(1)]);
        let paper = add_imported(
            &wallet,
            "paper",
            &sapling_usk(&sapling_key(6)),
            IMPORTED_KEY,
            500_000,
        );
        register(&mut wallet.db(), &vector_policy(), &birthday(500_000)).unwrap();
        wallet.db().delete_account(paper).unwrap();
        add_derived(&wallet, "main", &seed(1), 0, 600_000);
        assert_eq!(wallet.db().get_account_ids().unwrap().len(), 2);

        let restored = plan(&wallet, false).unwrap();
        let [main] = &restored[..] else {
            panic!("{} accounts", restored.len());
        };
        assert_eq!(
            (main.name.as_str(), main.key_source.as_deref()),
            ("main", Some("source"))
        );
    }

    #[test]
    fn a_reset_deletes_accounts_without_a_key_only_with_the_option() {
        let wallet = DiskWallet::new(NETWORK, None);
        store_sapling(&wallet, &[sapling_key(6), sapling_key(7)]);
        let paper = sapling_usk(&sapling_key(6));
        add_imported(&wallet, "paper", &paper, IMPORTED_KEY, 500_000);
        // The wallet holds the key of this account, but the user imported it as view-only.
        let view = sapling_usk(&sapling_key(7));
        add_imported(&wallet, "view", &view, AccountPurpose::ViewOnly, 500_000);
        let purpose = derived_from(&seed(1), 0, None);
        let other = usk(NETWORK, &seed(1), 0);
        add_imported(&wallet, "other seed", &other, purpose, 500_000);

        let before = accounts(&wallet);
        let error = reset(&wallet, false).unwrap_err();
        let text = error.to_string();
        let Ok(ResetError::ViewOnlyAccounts(listed)) = error.downcast() else {
            panic!("{text}");
        };
        let listed: Vec<_> = listed.iter().map(|account| &account.name).collect();
        assert_eq!(listed, ["view", "other seed"]);
        assert!(text.contains("'view'") && text.contains("'other seed'"));
        assert_eq!(accounts(&wallet), before);

        reset(&wallet, true).unwrap();
        assert_eq!(names(&wallet), ["paper"]);
    }

    #[test]
    fn the_wrong_identity_is_refused() {
        let wallet = DiskWallet::new(NETWORK, None);
        wallet.store_seeds(&[&seed(1)]);
        add_derived(&wallet, "main", &seed(1), 0, 500_000);
        let wrong: Box<dyn Identity + Send + Sync> = Box::new(pq::Identity::generate());
        assert!(plan_reset(&wallet.db(), &wallet.config(), &[wrong], true).is_err());
    }

    fn addresses(
        wallet: &DiskWallet,
    ) -> BTreeMap<TransparentReceiver, (TransparentAddressSource, Option<BlockHeight>)> {
        let db = wallet.db();
        let id = db.get_account_ids().unwrap()[0];
        transparent_addresses(&db, id)
            .unwrap()
            .into_iter()
            .map(|(address, metadata)| {
                let height = match metadata.exposure() {
                    Exposure::Exposed { at_height, .. } => Some(at_height),
                    _ => None,
                };
                (address, (metadata.source().clone(), height))
            })
            .collect()
    }

    #[test]
    fn a_reset_keeps_standalone_and_exposed_transparent_addresses() {
        let wallet = DiskWallet::new(NETWORK, None);
        wallet.store_seeds(&[&seed(1)]);
        add_derived(&wallet, "main", &seed(1), 0, 500_000);
        let mut db = wallet.db();
        let id = db.get_account_ids().unwrap()[0];

        let secret = secp256k1::SecretKey::from_secret_bytes([9; 32]).unwrap();
        let key = secret.public_key();
        let standalone = TransparentReceiver::from(TransparentAddress::from_pubkey(&key));
        let watched = TransparentReceiver::from(TransparentAddress::PublicKeyHash([5; 20]));
        db.import_standalone_transparent_pubkey(id, key).unwrap();
        db.import_standalone_transparent_address(id, *watched.legacy().unwrap())
            .unwrap();
        let derived = db
            .get_transparent_receivers(id, false, false)
            .unwrap()
            .into_iter()
            .find(|(_, metadata)| metadata.address_index().is_some_and(|i| i.index() == 2))
            .unwrap()
            .0;
        let exposed = [(standalone, 510_000), (derived, 520_000)]
            .map(|(address, height)| (address, BlockHeight::from_u32(height)));
        db.mark_transparent_addresses_exposed(&exposed).unwrap();
        drop(db);

        let before = addresses(&wallet);
        assert!(before.contains_key(&watched));
        assert_eq!(before[&standalone].1, Some(exposed[0].1));
        assert_eq!(reset(&wallet, false).unwrap(), LostExposures::default());
        assert!(addresses(&wallet) == before);
    }

    #[test]
    fn a_reset_counts_the_exposed_addresses_that_it_cannot_restore() {
        let wallet = DiskWallet::new(NETWORK, None);
        wallet.store_seeds(&[&seed(1)]);
        add_derived(&wallet, "main", &seed(1), 0, 500_000);
        let within_gap_limit = addresses(&wallet);
        let mut db = wallet.db();
        let id = db.get_account_ids().unwrap()[0];
        // Not every index has a Sapling receiver.
        let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
        (50u32..)
            .find_map(|index| {
                db.get_address_for_index(id, DiversifierIndex::from(index), request)
                    .ok()
                    .flatten()
            })
            .unwrap();
        drop(db);
        let last = *addresses(&wallet)
            .keys()
            .find(|address| !within_gap_limit.contains_key(address))
            .unwrap();
        let lost = LostExposures {
            absent: 1,
            unmarked: 0,
        };
        assert_eq!(reset(&wallet, false).unwrap(), lost);
        assert!(!addresses(&wallet).contains_key(&last));
    }

    #[test]
    fn a_reset_counts_the_post_quantum_addresses_whose_exposure_it_loses() {
        let wallet = DiskWallet::new(NETWORK, None);
        wallet.store_seeds(&[&seed(1)]);
        add_derived(&wallet, "main", &seed(1), 0, 500_000);
        let mut db = wallet.db();
        let id = db.get_account_ids().unwrap()[0];
        db.update_chain_tip(BlockHeight::from_u32(600_000)).unwrap();
        let (issued, _) = db
            .get_next_available_address(id, UnifiedAddressRequest::ZIP273_ONLY)
            .unwrap()
            .unwrap();
        drop(db);
        let issued = TransparentReceiver::from(*issued.zip273().unwrap());
        assert!(addresses(&wallet)[&issued].1.is_some());

        let lost = LostExposures {
            absent: 0,
            unmarked: 1,
        };
        assert_eq!(reset(&wallet, false).unwrap(), lost);
        assert_eq!(addresses(&wallet)[&issued].1, None);
    }

    #[test]
    fn two_resets_without_a_sync_keep_the_exposure_of_ephemeral_addresses() {
        let wallet = DiskWallet::new(NETWORK, None);
        wallet.store_seeds(&[&seed(1)]);
        // A wallet with this birthday does not know the height of the chain before it syncs.
        let sapling = NETWORK.activation_height(NetworkUpgrade::Sapling).unwrap();
        add_derived(&wallet, "main", &seed(1), 0, sapling.into());
        let key = usk(NETWORK, &seed(1), 0)
            .transparent()
            .unwrap()
            .to_account_pubkey()
            .derive_ephemeral_ivk()
            .unwrap();
        let index = NonHardenedChildIndex::from_index(3).unwrap();
        let address = TransparentReceiver::from(key.derive_ephemeral_address(index).unwrap());
        let height = BlockHeight::from_u32(600_000);
        wallet
            .db()
            .mark_transparent_addresses_exposed(&[(address, height)])
            .unwrap();

        for _ in 0..2 {
            assert_eq!(wallet.db().chain_height().unwrap(), None);
            assert_eq!(reset(&wallet, false).unwrap(), LostExposures::default());
            assert_eq!(addresses(&wallet)[&address].1, Some(height));
        }
    }

    /// A wallet with one account and one downloaded block.
    fn wallet_with_block() -> DiskWallet {
        let wallet = DiskWallet::new(NETWORK, None);
        let before = sapling_usk(&sapling_key(9));
        add_imported(&wallet, "before", &before, IMPORTED_KEY, 500_000);
        std::fs::write(wallet.path().join("blocks").join("block"), "block").unwrap();
        wallet
    }

    fn account(name: &str, byte: u8) -> (RestoredAccount, AccountBirthday) {
        let account = RestoredAccount {
            name: name.to_owned(),
            key_source: None,
            birthday: BlockHeight::from_u32(500_000),
            keys: AccountKeys::Imported {
                ufvk: Box::new(sapling_usk(&sapling_key(byte)).to_unified_full_viewing_key()),
                purpose: IMPORTED_KEY,
            },
            transparent: TransparentRecords::default(),
        };
        (account, birthday(500_000))
    }

    fn files(wallet: &DiskWallet) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(wallet.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn database(wallet: &DiskWallet) -> Vec<u8> {
        std::fs::read(get_db_paths(Some(&wallet.dir())).1).unwrap()
    }

    #[test]
    fn a_rebuild_replaces_the_accounts_and_erases_the_blocks() {
        let wallet = wallet_with_block();
        let before = files(&wallet);
        rebuild_wallet(
            NETWORK,
            Some(&wallet.dir()),
            &[account("one", 1), account("two", 2)],
        )
        .unwrap();
        assert_eq!(names(&wallet), ["one", "two"]);
        assert_eq!(files(&wallet), before);
        let blocks = std::fs::read_dir(wallet.path().join("blocks")).unwrap();
        assert_eq!(blocks.count(), 0);
    }

    #[test]
    fn a_failed_rebuild_leaves_the_wallet_unchanged() {
        let wallet = wallet_with_block();
        let before = (files(&wallet), database(&wallet));
        // The wallet refuses the second account, because the first one has the same key.
        let accounts = [account("one", 1), account("two", 1)];
        assert!(rebuild_wallet(NETWORK, Some(&wallet.dir()), &accounts).is_err());
        assert!((files(&wallet), database(&wallet)) == before);
        assert!(wallet.path().join("blocks").join("block").exists());
    }

    #[test]
    fn a_rebuild_that_cannot_replace_the_block_cache_keeps_the_wallet_database() {
        let wallet = wallet_with_block();
        let before = database(&wallet);
        // A file cannot replace a directory.
        let metadata = wallet.path().join("blockmeta.sqlite");
        std::fs::remove_file(&metadata).unwrap();
        std::fs::create_dir(&metadata).unwrap();
        assert!(rebuild_wallet(NETWORK, Some(&wallet.dir()), &[account("one", 1)]).is_err());
        assert!(database(&wallet) == before);
    }
}
