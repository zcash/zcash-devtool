use anyhow::anyhow;
use clap::Args;
use uuid::Uuid;
use zcash_client_backend::data_api::WalletRead;
use zcash_client_sqlite::AccountUuid;

pub(crate) mod create_multisig_address;
pub(crate) mod inspect;
pub(crate) mod migration;
pub(crate) mod pczt;
pub(crate) mod wallet;
pub(crate) mod zip48;

#[cfg(feature = "pczt-qr")]
pub(crate) mod keystone;

#[derive(Debug, Args)]
pub(crate) struct Wallet {
    /// Path to the wallet directory
    #[arg(short, long)]
    pub(crate) wallet_dir: Option<String>,

    #[command(subcommand)]
    pub(crate) command: wallet::Command,
}

#[derive(Debug, Args)]
pub(crate) struct Zip48 {
    /// Path to the wallet directory
    #[arg(short, long)]
    pub(crate) wallet_dir: Option<String>,

    #[command(subcommand)]
    pub(crate) command: zip48::Command,
}

#[derive(Debug, Args)]
pub(crate) struct Pczt {
    /// Path to a wallet directory
    #[arg(short, long)]
    pub(crate) wallet_dir: Option<String>,

    #[command(subcommand)]
    pub(crate) command: pczt::Command,
}

#[derive(Debug, Args)]
pub(crate) struct Migration {
    /// Path to a wallet directory
    #[arg(short, long)]
    pub(crate) wallet_dir: Option<String>,

    #[command(subcommand)]
    pub(crate) command: migration::Command,
}

#[cfg(feature = "pczt-qr")]
#[derive(Debug, Args)]
pub(crate) struct Keystone {
    /// Path to a wallet directory
    #[arg(short, long)]
    pub(crate) wallet_dir: Option<String>,

    #[command(subcommand)]
    pub(crate) command: keystone::Command,
}

/// Returns the account with the UUID `account_uuid`, or the default account of the wallet
/// if `account_uuid` is `None`.
///
/// The default account is the only account of the wallet. If the wallet has more than one
/// account, it is the only account that is not the account of a threshold wallet. The
/// commands of the wallet add such an account for each policy that the wallet accepted
/// (see `wallet bonsai multisig accept`). That account holds no key of this wallet, so it
/// does not replace the account of the wallet as the default. A wallet with two other
/// accounts has no default account.
///
/// A command that deletes an account uses [`select_only_account`] instead.
pub(crate) fn select_account<DbT: WalletRead<AccountId = AccountUuid>>(
    db_data: &DbT,
    account_uuid: Option<Uuid>,
) -> Result<DbT::Account, anyhow::Error>
where
    DbT::Error: std::error::Error + Sync + Send + 'static,
{
    let account_id = match account_uuid {
        Some(uuid) => Ok(AccountUuid::from_uuid(uuid)),
        None => {
            let account_ids = db_data.get_account_ids()?;
            match &account_ids[..] {
                [] => Err(anyhow!("Wallet contains no accounts.")),
                [account_id] => Ok(*account_id),
                _ => match &own_accounts(db_data)?[..] {
                    [account_id] => Ok(*account_id),
                    _ => Err(anyhow!(
                        "More than one account is available; please specify the account UUID."
                    )),
                },
            }
        }
    }?;

    get_selected_account(db_data, account_id)
}

/// Returns the account with the UUID `account_uuid`, or the only account of the wallet if
/// `account_uuid` is `None`.
///
/// Unlike [`select_account`], this function never picks one account out of several: a
/// wallet with more than one account has no default account here, even if all but one of
/// them are accounts of threshold wallets. A command that deletes an account uses it, so
/// that the user names the account whenever there is a choice.
///
/// - Outputs: the account. The errors are those of the wallet database, and a refusal if
///   `account_uuid` is `None` and the wallet has no account or more than one.
/// - Side effects: reads the wallet database.
pub(crate) fn select_only_account<DbT: WalletRead<AccountId = AccountUuid>>(
    db_data: &DbT,
    account_uuid: Option<Uuid>,
) -> Result<DbT::Account, anyhow::Error>
where
    DbT::Error: std::error::Error + Sync + Send + 'static,
{
    let account_id = match account_uuid {
        Some(uuid) => AccountUuid::from_uuid(uuid),
        None => match &db_data.get_account_ids()?[..] {
            [] => return Err(anyhow!("Wallet contains no accounts.")),
            [account_id] => *account_id,
            _ => {
                return Err(anyhow!(
                    "More than one account is available; please specify the account UUID."
                ));
            }
        },
    };

    get_selected_account(db_data, account_id)
}

/// Returns the accounts of the wallet that are not accounts of threshold wallets, in the
/// order of [`WalletRead::get_account_ids`].
///
/// - Side effects: reads the wallet database.
pub(crate) fn own_accounts<DbT: WalletRead<AccountId = AccountUuid>>(
    db_data: &DbT,
) -> Result<Vec<AccountUuid>, DbT::Error> {
    let mut own = Vec::new();
    for account_id in db_data.get_account_ids()? {
        if db_data.get_account_pq_policy(account_id)?.is_none() {
            own.push(account_id);
        }
    }
    Ok(own)
}

fn get_selected_account<DbT: WalletRead<AccountId = AccountUuid>>(
    db_data: &DbT,
    account_id: AccountUuid,
) -> Result<DbT::Account, anyhow::Error>
where
    DbT::Error: std::error::Error + Sync + Send + 'static,
{
    db_data
        .get_account(account_id)?
        .ok_or(anyhow!("Account missing: {:?}", account_id))
}
