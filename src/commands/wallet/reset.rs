use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_backend::{
    data_api::{Account, WalletRead},
    proto::service,
};
use zcash_client_sqlite::{WalletDb, util::SystemClock};

use crate::{
    commands::{own_accounts, wallet::bonsai::multisig::recorded_account_count},
    config::WalletConfig,
    data::{erase_wallet_state, get_db_paths},
    remote::ConnectionArgs,
};

/// Returns the name and the key source that `reset` gives the account it re-creates from
/// the seed: those of the first account of the wallet that is not the account of a
/// threshold wallet.
///
/// An account of a threshold wallet holds no key of this wallet, so its name and key source
/// do not describe the re-created account. If every account is the account of a threshold
/// wallet, the re-created account gets neither.
///
/// - Outputs: the name and the key source. The errors are those of the wallet database,
///   and a refusal if the wallet has no account.
/// - Side effects: reads the wallet database.
fn preserved_account_details<DbT>(
    db_data: &DbT,
) -> Result<(Option<String>, Option<String>), anyhow::Error>
where
    DbT: WalletRead<AccountId = zcash_client_sqlite::AccountUuid>,
    DbT::Error: std::error::Error + Sync + Send + 'static,
{
    if db_data.get_account_ids()?.is_empty() {
        return Err(anyhow!("Wallet has no accounts"));
    }
    match own_accounts(db_data)?.first() {
        Some(account_id) => {
            let account = db_data
                .get_account(*account_id)?
                .ok_or(anyhow!("Account missing: {:?}", account_id))?;
            Ok((
                account.name().map(String::from),
                account.source().key_source().map(String::from),
            ))
        }
        None => Ok((None, None)),
    }
}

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
            preserved_account_details(&db_data)?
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

#[cfg(test)]
mod tests {
    use secrecy::SecretVec;
    use zcash_client_backend::data_api::WalletWrite;

    use super::preserved_account_details;
    use crate::commands::wallet::bonsai::multisig::testing::{
        register, vector_policy, wallet_with_one_account,
    };

    #[test]
    fn a_reset_keeps_the_details_of_the_first_own_account() {
        let (mut wallet, own_account, birthday) = wallet_with_one_account();
        register(&mut wallet, &vector_policy(), &birthday).unwrap();

        // Every account is the account of a threshold wallet: nothing to keep.
        wallet.delete_account(own_account).unwrap();
        assert_eq!(preserved_account_details(&wallet).unwrap(), (None, None));

        // The own account comes after the policy account in the order of the wallet.
        wallet
            .create_account(
                "Mine",
                &SecretVec::new(vec![0u8; 32]),
                &birthday,
                Some("mine"),
            )
            .unwrap();
        assert_eq!(
            preserved_account_details(&wallet).unwrap(),
            (Some("Mine".to_owned()), Some("mine".to_owned()))
        );
    }
}
