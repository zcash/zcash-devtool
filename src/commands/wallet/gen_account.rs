use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_backend::{
    data_api::{AccountBirthday, WalletRead, WalletWrite},
    proto::service,
};
use zcash_client_sqlite::{error::SqliteClientError, util::SystemClock};

use crate::{
    commands::wallet, config::WalletConfig, remote::ConnectionArgs, seed::Seed,
    wallet_db::open_wallet_db,
};

// Options accepted for the `generate-account` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the mnemonic phrase with
    #[arg(short, long)]
    identity: String,

    /// A name for the account
    #[arg(long)]
    name: String,

    #[command(flatten)]
    connection: ConnectionArgs,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;

        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;
        let seed = config.require_default_seed(&identities)?;

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

        // Get the current chain height (for the wallet's birthday and/or recover-until height).
        let chain_tip: u32 = client
            .get_latest_block(service::ChainSpec::default())
            .await?
            .into_inner()
            .height
            .try_into()
            .expect("block heights must fit into u32");

        let birthday = wallet::init::Command::get_wallet_birthday(
            client,
            &params,
            chain_tip.saturating_sub(100).into(),
            None,
        )
        .await?;

        create_account(&mut db_data, &self.name, &seed, &birthday)?;

        Ok(())
    }
}

/// A reason why `wallet generate-account` cannot add an account.
#[derive(Debug, thiserror::Error)]
enum GenAccountError {
    /// The wallet has an account at the highest ZIP 32 account index of the seed. zcashd keeps
    /// its older transparent addresses in such an account.
    #[error(
        "the wallet has an account at index 0x7FFFFFFF of this seed, as a wallet imported from \
         zcashd usually does; the wallet library cannot yet add an account to such a seed"
    )]
    HighestIndexInUse,
    #[error(transparent)]
    Wallet(SqliteClientError),
}

/// Adds the next account of a seed to the wallet.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `name` is the name of the account; `seed` is the seed; `birthday`
/// is the birthday of the account.
///
/// Outputs: None. [`GenAccountError::HighestIndexInUse`] if no account index follows the highest
/// one that the wallet has for the seed.
///
/// Side effects: adds the account to the wallet.
fn create_account<DbT>(
    db: &mut DbT,
    name: &str,
    seed: &Seed,
    birthday: &AccountBirthday,
) -> Result<(), GenAccountError>
where
    DbT: WalletWrite + WalletRead<Error = SqliteClientError>,
{
    db.create_account(name, seed.bytes(), birthday, None)
        .map(|_| ())
        .map_err(|error| match error {
            SqliteClientError::Zip32AccountIndexOutOfRange => GenAccountError::HighestIndexInUse,
            error => GenAccountError::Wallet(error),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    use zcash_primitives::block::BlockHash;

    use crate::{
        data::Network,
        testing::{DiskWallet, seed},
    };

    #[test]
    fn an_account_cannot_be_added_to_a_seed_with_an_account_at_the_highest_index() {
        let wallet = DiskWallet::new(Network::Test, None);
        let birthday = AccountBirthday::from_sapling_activation(&Network::Test, BlockHash([0; 32]));
        let mut db = wallet.db();
        wallet.import_account_of(&seed(1), 0x7FFF_FFFF);
        assert!(matches!(
            create_account(&mut db, "next", &seed(1), &birthday),
            Err(GenAccountError::HighestIndexInUse)
        ));

        wallet.import_account_of(&seed(2), 5);
        create_account(&mut db, "next", &seed(2), &birthday).unwrap();
        assert_eq!(db.get_account_ids().unwrap().len(), 3);
    }
}
