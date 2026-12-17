use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_backend::{
    data_api::{Account, WalletRead},
    proto::service,
};
use zcash_client_sqlite::{WalletDb, util::SystemClock};

use crate::{
    commands::wallet::bonsai::multisig::recorded_account_count,
    config::WalletConfig,
    data::{erase_wallet_state, get_db_paths},
    remote::ConnectionArgs,
};

// Options accepted for the `reset` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the mnemonic phrase with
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

        // Load the wallet network, seed, and birthday from disk.
        let mut config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        // Connect to the client (for re-initializing the wallet).
        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

        // Get the current chain height (for the wallet's recover-until height).
        let chain_tip = client
            .get_latest_block(service::ChainSpec::default())
            .await?
            .into_inner()
            .height
            .try_into()
            .expect("block heights must fit into u32");

        // Get the account name and key source to preserve them.
        let (account_name, key_source) = {
            let (_, db_data) = get_db_paths(wallet_dir.as_ref());
            let db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;

            let account_id = *db_data
                .get_account_ids()?
                .first()
                .ok_or(anyhow!("Wallet has no accounts"))?;

            let account = db_data.get_account(account_id)?.expect("exists");
            (
                account.name().map(String::from),
                account.source().key_source().map(String::from),
            )
        };

        let birthday = super::init::Command::get_wallet_birthday(
            client,
            &params,
            config.birthday(),
            Some(chain_tip),
        )
        .await?;

        // Erase the wallet state (excluding key material).
        erase_wallet_state(wallet_dir.as_ref()).await;

        // Decrypt the mnemonic to access the seed.
        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;

        let seed = config
            .decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
            .ok_or(anyhow!("Seed is required for database reset"))?;

        // Re-initialize the wallet state.
        super::init::Command::init_dbs(
            params,
            wallet_dir.as_ref(),
            account_name.as_deref().unwrap_or(""),
            &seed,
            birthday,
            key_source.as_deref(),
        )
    }
}
