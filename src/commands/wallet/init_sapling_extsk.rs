use clap::Args;
use secrecy::ExposeSecret as _;

use super::{
    import_sapling_extsk::{import_key, key_birthday, print_account},
    init,
    init_fvk::network_of_key,
};
use crate::{
    config::WalletConfig, data::init_dbs, helpers::identity::recipients_for_identity_file,
    remote::ConnectionArgs, sapling_key::decode_sapling_key,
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
    connection: ConnectionArgs,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let (key_network, key) = decode_sapling_key(
            init::read_secret("Enter the Sapling extended spending key:")?.expose_secret(),
        )?;
        let params = network_of_key(
            key_network,
            #[cfg(feature = "regtest_support")]
            self.activation_heights.as_deref(),
        )?;

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;
        let birthday = key_birthday(&mut client, &params, self.birthday).await?;
        let recipients = recipients_for_identity_file(self.identity, "the spending key")?;

        WalletConfig::init_without_mnemonic(wallet_dir.as_ref(), birthday.height(), params)?;
        let mut db_data = init_dbs(params, wallet_dir.as_ref())?;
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
