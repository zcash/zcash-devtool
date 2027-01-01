use anyhow::Context as _;
use clap::Args;
use sapling::zip32::ExtendedSpendingKey;
use zcash_client_backend::data_api::AccountBirthday;
use zcash_client_sqlite::AccountUuid;
use zcash_protocol::consensus::NetworkType;

use super::{
    import_sapling_extsk::{KeySource, import_key, key_birthday, print_account},
    init_fvk::network_of_key,
};
use crate::{
    ShutdownListener,
    config::WalletConfig,
    data::{Network, get_db_paths, init_dbs},
    helpers::identity::recipients_for_identity_file,
    remote::ConnectionArgs,
};

// Options accepted for the `init-sapling-extsk` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// A name for the account
    #[arg(long)]
    name: String,

    /// age identity file to encrypt the key to (generated if it doesn't exist)
    #[arg(short, long)]
    identity: String,

    /// The height of the first block that can hold funds of the key (default is Sapling
    /// activation, which finds all funds but makes the first sync long)
    #[arg(long)]
    birthday: Option<u32>,

    /// For a regtest key: a TOML file that gives the validator's activation height of each
    /// network upgrade, as for `init -n regtest`. The wallet keeps these heights. Without this
    /// option, a regtest wallet uses the built-in default heights, where NU8 is not active.
    /// Refused for a Mainnet or Testnet key.
    #[cfg(feature = "regtest_support")]
    #[arg(long)]
    activation_heights: Option<std::path::PathBuf>,

    #[command(flatten)]
    key_source: KeySource,

    #[command(flatten)]
    connection: ConnectionArgs,
}

/// A reason why a wallet cannot be created from a Sapling spending key.
#[derive(Debug, thiserror::Error)]
enum InitError {
    /// The wallet directory holds a wallet.
    #[error(
        "a wallet exists in this directory; to add the key to it, use `wallet \
         import-sapling-extsk`"
    )]
    WalletExists,
    /// The identity file holds no identity.
    #[error("the identity file holds no age identity to encrypt the key to")]
    NoRecipients,
}

impl Command {
    pub(crate) async fn run(
        self,
        shutdown: ShutdownListener,
        wallet_dir: Option<String>,
    ) -> anyhow::Result<()> {
        // Refuse before the user enters the key.
        check_no_wallet(&wallet_dir)?;
        let Some((key_network, key)) = self.key_source.read(shutdown).await? else {
            return Ok(());
        };
        let params = network_of_key(
            key_network,
            #[cfg(feature = "regtest_support")]
            self.activation_heights.as_deref(),
        )?;

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;
        let birthday = key_birthday(&mut client, &params, self.birthday).await?;
        let recipients = recipients_for_identity_file(self.identity, "the spending key")?;

        let account = create_wallet(
            params,
            &wallet_dir,
            recipients.iter().map(|r| r.as_ref() as _),
            &self.name,
            (key_network, &key),
            &birthday,
        )?;
        print_account(&params, account, &key);
        Ok(())
    }
}

/// Creates a wallet without a mnemonic, with the account of a Sapling spending key.
///
/// Preconditions: None.
///
/// Inputs: `params` is the network of the wallet; `wallet_dir` is the wallet directory, or
/// `None` for the default directory; `recipients` are the age recipients to encrypt the key to;
/// `name` is the name of the account; `key` is the key, with the network that its encoding
/// names; `birthday` is the birthday of the account.
///
/// Outputs: the account. [`InitError::WalletExists`] or [`InitError::NoRecipients`], in which
/// case nothing is created; or a config or wallet error. If the
/// databases cannot be created, the same call can run again.
///
/// Side effects: creates the wallet directory, config and databases.
fn create_wallet<'a>(
    params: Network,
    wallet_dir: &Option<String>,
    recipients: impl Iterator<Item = &'a dyn age::Recipient>,
    name: &str,
    key: (NetworkType, &ExtendedSpendingKey),
    birthday: &AccountBirthday,
) -> anyhow::Result<AccountUuid> {
    check_no_wallet(wallet_dir)?;
    let mut recipients = recipients.peekable();
    if recipients.peek().is_none() {
        return Err(InitError::NoRecipients.into());
    }
    // A directory with a config is a wallet, which cannot be created again. Write the config
    // after the databases, so that the command can run again if it cannot create them.
    std::fs::create_dir_all(get_db_paths(wallet_dir.as_ref()).0)?;
    let mut db_data = init_dbs(params, wallet_dir.as_ref())?;
    WalletConfig::init_without_mnemonic(wallet_dir.as_ref(), birthday.height(), params)?;
    import_key(
        &mut db_data,
        &params,
        wallet_dir.as_ref(),
        recipients,
        name,
        key,
        birthday,
    )
    .context(
        "the wallet was created without the account of the key; to add the key, use `wallet \
         import-sapling-extsk`",
    )
}

/// Returns [`InitError::WalletExists`] if the wallet directory holds a wallet.
fn check_no_wallet(wallet_dir: &Option<String>) -> anyhow::Result<()> {
    if WalletConfig::exists(wallet_dir.as_ref())? {
        Err(InitError::WalletExists.into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use zcash_client_backend::data_api::chain::ChainState;
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::consensus::BlockHeight;

    fn create(
        wallet_dir: &Option<String>,
        recipients: &[age::pq::Recipient],
    ) -> anyhow::Result<AccountUuid> {
        let prior = ChainState::empty(BlockHeight::from_u32(499_999), BlockHash([0; 32]));
        create_wallet(
            Network::Main,
            wallet_dir,
            recipients.iter().map(|r| r as _),
            "paper",
            (
                NetworkType::Main,
                &ExtendedSpendingKey::master(&[1; 32]).unwrap(),
            ),
            &AccountBirthday::from_parts(prior, None),
        )
    }

    #[test]
    fn a_failed_init_creates_nothing_and_can_run_again() {
        let parent = tempfile::tempdir().unwrap();
        let wallet = parent.path().join("wallet");
        let wallet_dir = Some(wallet.to_str().unwrap().to_owned());

        let error = create(&wallet_dir, &[]).unwrap_err();
        assert!(matches!(error.downcast(), Ok(InitError::NoRecipients)));
        assert!(!wallet.exists());

        let recipient = age::pq::Identity::generate().to_public();
        create(&wallet_dir, std::slice::from_ref(&recipient)).unwrap();

        let config = || std::fs::read(wallet.join("keys.toml")).unwrap();
        let before = config();
        let error = create(&wallet_dir, &[recipient]).unwrap_err();
        assert!(
            error.to_string().contains("import-sapling-extsk"),
            "{error}"
        );
        assert!(matches!(error.downcast(), Ok(InitError::WalletExists)));
        assert!(config() == before);
    }

    #[test]
    fn an_init_that_cannot_create_the_databases_can_run_again() {
        let wallet = tempfile::tempdir().unwrap();
        let wallet_dir = Some(wallet.path().to_str().unwrap().to_owned());
        let recipient = [age::pq::Identity::generate().to_public()];
        let obstacle = wallet.path().join("blockmeta.sqlite");
        std::fs::create_dir(&obstacle).unwrap();
        assert!(create(&wallet_dir, &recipient).is_err());
        std::fs::remove_dir(&obstacle).unwrap();
        create(&wallet_dir, &recipient).unwrap();
    }
}
