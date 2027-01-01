use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::zip32::ExtendedSpendingKey;
use secrecy::ExposeSecret as _;
use uuid::Uuid;

use tonic::transport::Channel;
use zcash_client_backend::{
    data_api::{Account as _, AccountBirthday, AccountPurpose, WalletRead, WalletWrite},
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError, util::SystemClock};
use zcash_keys::{
    address::Address,
    keys::{DerivationError, UnifiedSpendingKey},
};
use zcash_protocol::consensus::{self, BlockHeight, NetworkType, NetworkUpgrade, Parameters};

use super::init;
#[cfg(feature = "pczt-qr")]
use crate::commands::pczt::qr::{ScanOptions, scan_text};
use crate::{
    ShutdownListener, config::WalletConfig, data::Network, remote::ConnectionArgs,
    sapling_key::decode_sapling_key, spend_authority::imported_sapling_viewing_key,
    wallet_db::open_wallet_db,
};

// Options accepted for the `import-sapling-extsk` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// A name for the account
    #[arg(long)]
    name: String,

    /// Existing age identity file to encrypt the key to
    #[arg(short, long)]
    identity: String,

    /// The height of the first block that can hold funds of the key (default is Sapling
    /// activation, which finds all funds but makes the first sync long)
    #[arg(long)]
    birthday: Option<u32>,

    #[command(flatten)]
    key_source: KeySource,

    #[command(flatten)]
    connection: ConnectionArgs,
}

// Where a command reads a Sapling spending key from. Without an option, the command prompts for
// the key, or reads it from stdin.
#[derive(Debug, Args)]
pub(crate) struct KeySource {
    /// Read the key from a QR code with a camera, instead of the prompt
    ///
    /// The QR code holds the text of the key and nothing else. The terminal shows the camera
    /// feed. The scan goes on until it finds a Sapling extended spending key.
    #[cfg(feature = "pczt-qr")]
    #[arg(long)]
    from_qr: bool,

    /// Select the camera whose name contains this text (case-insensitive)
    #[cfg(feature = "pczt-qr")]
    #[arg(long, requires = "from_qr")]
    camera: Option<String>,

    /// The duration in milliseconds to wait between scans for QR codes
    #[cfg(feature = "pczt-qr")]
    #[arg(long, requires = "from_qr", default_value_t = 500,
        value_parser = clap::value_parser!(u64).range(1..))]
    interval: u64,

    /// Don't show the camera feed in the terminal
    #[cfg(feature = "pczt-qr")]
    #[arg(long, requires = "from_qr")]
    no_preview: bool,
}

impl KeySource {
    /// Reads a Sapling extended spending key from the source that the user chose.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `shutdown` tells a camera scan to stop.
    ///
    /// Outputs: the network that the encoding of the key names, and the key. `None` if a
    /// shutdown was requested during a camera scan. A
    /// [`SaplingKeyError`](crate::sapling_key::SaplingKeyError) if the text from the prompt or
    /// stdin is not a key; an error if the source cannot be read.
    ///
    /// Side effects: uses the camera, or prompts for the key on a terminal, or reads one line
    /// from stdin.
    pub(crate) async fn read(
        self,
        #[cfg_attr(not(feature = "pczt-qr"), allow(unused_mut, unused_variables))]
        mut shutdown: ShutdownListener,
    ) -> anyhow::Result<Option<(NetworkType, ExtendedSpendingKey)>> {
        #[cfg(feature = "pczt-qr")]
        if self.from_qr {
            eprintln!("Show the QR code of the Sapling extended spending key to the camera.");
            return scan_text(
                &ScanOptions {
                    camera: self.camera,
                    interval: self.interval,
                    no_preview: self.no_preview,
                },
                decode_sapling_key,
                &mut shutdown,
            )
            .await;
        }

        let text = init::read_secret("Enter the Sapling extended spending key:")?;
        Ok(Some(decode_sapling_key(text.expose_secret())?))
    }
}

/// A reason why the wallet refuses to import a Sapling spending key.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ImportError {
    /// The key and the wallet are for different networks.
    #[error("the key is for the {} network, but the wallet is for the {} network",
        network_name(*key), network_name(*wallet))]
    WrongNetwork {
        key: NetworkType,
        wallet: NetworkType,
    },
    /// The wallet holds the spending key and its account.
    #[error("the wallet already holds this key, as account {0}")]
    AlreadyImported(Uuid),
    /// The account of the key is derived from a seed.
    #[error(
        "this is the Sapling key of account {0}, which is derived from a seed; if the seed is \
         the wallet's mnemonic, the wallet can already spend from the account; if not, delete \
         the account with `wallet delete-account {0}`, then import the key again"
    )]
    DerivedAccount(Uuid),
    /// The wallet views the funds of the key, and cannot make its account a spending account.
    #[error(
        "the wallet views the funds of this key as the view-only account {0}; delete that \
         account with `wallet delete-account {0}`, then import the key again"
    )]
    ViewOnlyAccount(Uuid),
    /// The birthday is not in the chain.
    #[error("the birthday {birthday} is above the chain tip, which is at height {tip}")]
    BirthdayAboveTip {
        birthday: BlockHeight,
        tip: BlockHeight,
    },
    /// The unified spending key of the Sapling key cannot be constructed.
    #[error("cannot use this Sapling key: {0:?}")]
    Derivation(DerivationError),
}

fn network_name(network: NetworkType) -> &'static str {
    match network {
        NetworkType::Main => "main",
        NetworkType::Test => "test",
        NetworkType::Regtest => "regtest",
    }
}

impl Command {
    pub(crate) async fn run(
        self,
        shutdown: ShutdownListener,
        wallet_dir: Option<String>,
    ) -> anyhow::Result<()> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();
        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
        let recipients = age::IdentityFile::from_file(self.identity)?.to_recipients()?;

        let Some((key_network, key)) = self.key_source.read(shutdown).await? else {
            return Ok(());
        };
        // Refuse the key before the command connects to a server.
        check_importable(&db_data, &params, &config, key_network, &key)?;

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;
        let birthday = key_birthday(&mut client, &params, self.birthday).await?;
        let account = import_key(
            &mut db_data,
            &params,
            wallet_dir.as_ref(),
            recipients.iter().map(|r| r.as_ref() as _),
            &self.name,
            (key_network, &key),
            &birthday,
        )?;
        print_account(&params, account, &key);
        Ok(())
    }
}

/// Prints an imported account, with the address at which most wallets receive funds of its key.
pub(crate) fn print_account(params: &Network, account: AccountUuid, key: &ExtendedSpendingKey) {
    println!("Account {}", account.expose_uuid());
    println!(
        "Default Sapling address: {}",
        Address::Sapling(Box::new(key.default_address().1)).encode(params)
    );
    println!("Run `wallet sync` to find the funds of the key.");
}

/// Returns the height from which the wallet scans for the funds of an imported key.
///
/// Preconditions: None.
///
/// Inputs: `requested` is the height that the user gives, if any; `activation` is the height
/// of Sapling activation; `tip` is the height of the chain tip.
///
/// Outputs: the requested height, but at least `activation`; `activation` without a request.
/// [`ImportError::BirthdayAboveTip`] if the result is above `tip`.
///
/// Side effects: None.
fn birthday_height(
    requested: Option<u32>,
    activation: BlockHeight,
    tip: BlockHeight,
) -> Result<BlockHeight, ImportError> {
    let birthday = requested.map_or(activation, |height| activation.max(height.into()));
    if birthday > tip {
        Err(ImportError::BirthdayAboveTip { birthday, tip })
    } else {
        Ok(birthday)
    }
}

/// Fetches the chain state at the birthday of an imported key.
///
/// Preconditions: None.
///
/// Inputs: `client` is a connection to a light wallet server; `params` is the network of the
/// wallet; `requested` is the birthday that the user gives, if any.
///
/// Outputs: the birthday, with the chain tip as the end of the recovery of the account.
/// Errors: those of [`birthday_height`]; a network or server error.
///
/// Side effects: the requests show the birthday to the server.
pub(crate) async fn key_birthday(
    client: &mut CompactTxStreamerClient<Channel>,
    params: &Network,
    requested: Option<u32>,
) -> anyhow::Result<AccountBirthday> {
    let tip: u32 = client
        .get_latest_block(service::ChainSpec::default())
        .await?
        .into_inner()
        .height
        .try_into()?;
    let activation = params
        .activation_height(NetworkUpgrade::Sapling)
        .ok_or_else(|| anyhow!("Sapling activation height is not set for this network"))?;
    let height = birthday_height(requested, activation, tip.into())?;
    init::Command::get_wallet_birthday(client.clone(), params, height, Some(tip.into())).await
}

/// Checks that the wallet can import a Sapling spending key as a new account.
///
/// Preconditions: `config` is the config of the wallet `db`.
///
/// Inputs: `db` is the wallet database; `params` is its network; `key_network` is the network
/// that the encoding of `key` names; `key` is the key.
///
/// Outputs: None. The [`ImportError`] that prevents the import, or a wallet error.
///
/// Side effects: None.
fn check_importable<P, DbT>(
    db: &DbT,
    params: &P,
    config: &WalletConfig,
    key_network: NetworkType,
    key: &ExtendedSpendingKey,
) -> anyhow::Result<()>
where
    P: consensus::Parameters,
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let wallet_network = params.network_type();
    if key_network != wallet_network {
        return Err(ImportError::WrongNetwork {
            key: key_network,
            wallet: wallet_network,
        }
        .into());
    }
    match db.get_account_for_ufvk(&sapling_usk(key)?.to_unified_full_viewing_key())? {
        None => Ok(()),
        Some(account) => {
            let id = account.id().expose_uuid();
            let is_stored = imported_sapling_viewing_key(&account)
                .is_some_and(|viewing_key| config.sapling_viewing_keys().contains(viewing_key));
            Err(if is_stored {
                ImportError::AlreadyImported(id)
            } else if account.source().key_derivation().is_some() {
                ImportError::DerivedAccount(id)
            } else {
                ImportError::ViewOnlyAccount(id)
            }
            .into())
        }
    }
}

/// Imports a Sapling spending key into an existing wallet, as a new account.
///
/// Preconditions: No other process writes the config of the wallet at the same time.
///
/// Inputs: `db` is the wallet database; `params` is its network; `wallet_dir` is the wallet
/// directory; `recipients` are the age recipients to encrypt the key to; `name` is the name of
/// the account; `key` is the key, with the network that its encoding names; `birthday` is the
/// birthday of the account.
///
/// Outputs: the account. The [`ImportError`] that prevents the import, in which case the
/// wallet is unchanged; or a config or wallet error.
///
/// Side effects: stores the encrypted key in the wallet config, and then creates the account.
/// If the wallet cannot create the account, the config keeps the key, and the same import can
/// run again.
pub(crate) fn import_key<'a, P, DbT>(
    db: &mut DbT,
    params: &P,
    wallet_dir: Option<&String>,
    recipients: impl Iterator<Item = &'a dyn age::Recipient>,
    name: &str,
    (key_network, key): (NetworkType, &ExtendedSpendingKey),
    birthday: &AccountBirthday,
) -> anyhow::Result<AccountUuid>
where
    P: consensus::Parameters,
    DbT: WalletWrite + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let config = WalletConfig::read(wallet_dir)?;
    check_importable(db, params, &config, key_network, key)?;
    WalletConfig::store_sapling_key(wallet_dir, recipients, key)?;
    create_key_account(db, name, key, birthday)
}

/// Creates the account of a Sapling spending key that the wallet config holds.
///
/// Preconditions: The config of the wallet `db` holds `key`.
///
/// Inputs: `db` is the wallet database; `name` is the name of the account; `key` is the key;
/// `birthday` is the birthday of the account.
///
/// Outputs: the account. An error if the wallet has an account with the viewing key of `key`,
/// or another wallet error.
///
/// Side effects: creates the account in the wallet database.
pub(crate) fn create_key_account<DbT>(
    db: &mut DbT,
    name: &str,
    key: &ExtendedSpendingKey,
    birthday: &AccountBirthday,
) -> anyhow::Result<AccountUuid>
where
    DbT: WalletWrite + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let account = db.import_account_ufvk(
        name,
        &sapling_usk(key)?.to_unified_full_viewing_key(),
        birthday,
        AccountPurpose::Spending { derivation: None },
        None,
    )?;
    Ok(account.id())
}

/// Returns the unified spending key that holds only `key`.
fn sapling_usk(key: &ExtendedSpendingKey) -> Result<UnifiedSpendingKey, ImportError> {
    UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).map_err(ImportError::Derivation)
}

// `LocalNetwork`, the network of the test wallet, is a regtest network.
#[cfg(all(test, feature = "regtest_support"))]
mod tests {
    use super::*;

    use age::{Identity, pq};
    use zcash_client_backend::data_api::{
        AccountSource,
        testing::{TestBuilder, TestState},
    };
    use zcash_client_sqlite::testing::db::{TestDb, TestDbFactory};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::local_consensus::LocalNetwork;

    use crate::spend_authority::{KeyStore, SpendAuthority};

    /// A wallet for the network type of `TestBuilder::DEFAULT_NETWORK`, with an account that
    /// is derived from its test seed, and a config without a mnemonic.
    struct Wallet {
        st: TestState<(), TestDb, LocalNetwork>,
        dir: tempfile::TempDir,
        identity: pq::Identity,
    }

    impl Wallet {
        fn new() -> Self {
            let st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build();
            let dir = tempfile::tempdir().unwrap();
            WalletConfig::init_without_mnemonic(
                Some(dir.path()),
                BlockHeight::from_u32(1),
                Network::default_regtest(),
            )
            .unwrap();
            Self {
                st,
                dir,
                identity: pq::Identity::generate(),
            }
        }

        fn config(&self) -> WalletConfig {
            WalletConfig::read(Some(self.dir.path())).unwrap()
        }

        fn file(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("keys.toml")).unwrap()
        }

        fn network_type(&self) -> NetworkType {
            self.st.network().network_type()
        }

        fn import(
            &mut self,
            network: NetworkType,
            key: &ExtendedSpendingKey,
        ) -> anyhow::Result<AccountUuid> {
            let params = *self.st.network();
            let birthday = self.st.test_account().unwrap().birthday().clone();
            import_key(
                self.st.wallet_mut().db_mut(),
                &params,
                Some(&self.dir.path().to_str().unwrap().to_owned()),
                std::iter::once(&self.identity.to_public() as _),
                "paper wallet",
                (network, key),
                &birthday,
            )
        }

        /// Imports `key`, and returns the refusal. Checks that the wallet is unchanged.
        fn refusal(&mut self, network: NetworkType, key: &ExtendedSpendingKey) -> ImportError {
            let accounts = |w: &Self| w.st.wallet().get_account_ids().unwrap().len();
            let before = (self.file(), accounts(self));
            let error = self.import(network, key).unwrap_err();
            assert_eq!((self.file(), accounts(self)), before);
            error.downcast().unwrap()
        }
    }

    fn key(seed: u8) -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[seed; 32]).unwrap()
    }

    #[test]
    fn an_imported_key_can_spend_from_its_new_account() {
        let mut w = Wallet::new();
        let id = w.import(w.network_type(), &key(1)).unwrap();
        let account = w.st.wallet().get_account(id).unwrap().unwrap();
        assert_eq!(account.name(), Some("paper wallet"));
        assert!(matches!(
            account.source(),
            AccountSource::Imported {
                purpose: AccountPurpose::Spending { derivation: None },
                ..
            }
        ));
        let identities: [Box<dyn Identity + Send + Sync>; 1] = [Box::new(w.identity.clone())];
        let authority = KeyStore::for_accounts(&mut w.config(), &identities, [&account])
            .unwrap()
            .authority(w.st.network(), &account)
            .unwrap();
        assert!(matches!(authority, SpendAuthority::SaplingKey { .. }));
        assert_eq!(authority.usk().sapling(), Some(&key(1)));
    }

    #[test]
    fn an_import_that_stored_its_key_but_made_no_account_can_run_again() {
        let mut w = Wallet::new();
        WalletConfig::store_sapling_key(
            Some(w.dir.path()),
            std::iter::once(&w.identity.to_public() as _),
            &key(1),
        )
        .unwrap();
        w.import(w.network_type(), &key(1)).unwrap();
        assert_eq!(w.config().sapling_viewing_keys().len(), 1);
    }

    #[test]
    fn a_key_that_the_wallet_holds_is_refused() {
        let mut w = Wallet::new();
        let id = w.import(w.network_type(), &key(1)).unwrap();
        assert!(matches!(
            w.refusal(w.network_type(), &key(1)),
            ImportError::AlreadyImported(account) if account == id.expose_uuid()
        ));
    }

    #[test]
    fn the_key_of_a_view_only_account_is_refused_until_the_account_is_deleted() {
        let mut w = Wallet::new();
        let ufvk = UnifiedSpendingKey::from_parts(None, Some(key(1)), None)
            .unwrap()
            .to_unified_full_viewing_key();
        let birthday = w.st.test_account().unwrap().birthday().clone();
        let id =
            w.st.wallet_mut()
                .import_account_ufvk("view", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
                .unwrap()
                .id();
        let error = w.refusal(w.network_type(), &key(1));
        assert!(matches!(
            error,
            ImportError::ViewOnlyAccount(account) if account == id.expose_uuid()
        ));
        assert!(
            error
                .to_string()
                .contains(&format!("delete-account {}", id.expose_uuid()))
        );
        // The config can hold the key of a deleted account.
        WalletConfig::store_sapling_key(
            Some(w.dir.path()),
            std::iter::once(&w.identity.to_public() as _),
            &key(1),
        )
        .unwrap();
        assert!(matches!(
            w.refusal(w.network_type(), &key(1)),
            ImportError::ViewOnlyAccount(account) if account == id.expose_uuid()
        ));
        w.st.wallet_mut().delete_account(id).unwrap();
        w.import(w.network_type(), &key(1)).unwrap();
    }

    #[test]
    fn the_sapling_key_of_a_derived_account_is_refused() {
        let mut w = Wallet::new();
        let derived =
            w.st.test_account()
                .unwrap()
                .usk()
                .sapling()
                .unwrap()
                .clone();
        let id = w.st.test_account().unwrap().id();
        assert!(matches!(
            w.refusal(w.network_type(), &derived),
            ImportError::DerivedAccount(account) if account == id.expose_uuid()
        ));
        let message = ImportError::DerivedAccount(id.expose_uuid()).to_string();
        assert!(message.contains("can already spend"), "{message}");
        assert!(message.contains("wallet delete-account"), "{message}");
    }

    #[test]
    fn a_key_of_another_network_is_refused() {
        let mut w = Wallet::new();
        assert!(matches!(
            w.refusal(NetworkType::Main, &key(1)),
            ImportError::WrongNetwork {
                key: NetworkType::Main,
                ..
            }
        ));
    }

    #[test]
    fn the_birthday_is_between_sapling_activation_and_the_tip() {
        let height = |requested| {
            birthday_height(
                requested,
                BlockHeight::from_u32(419_200),
                BlockHeight::from_u32(3_000_000),
            )
        };
        assert_eq!(height(None).unwrap(), BlockHeight::from_u32(419_200));
        assert_eq!(height(Some(0)).unwrap(), BlockHeight::from_u32(419_200));
        assert_eq!(
            height(Some(3_000_000)).unwrap(),
            BlockHeight::from_u32(3_000_000)
        );
        assert!(matches!(
            height(Some(3_000_001)),
            Err(ImportError::BirthdayAboveTip { .. })
        ));
    }
}
