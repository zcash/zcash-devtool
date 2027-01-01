use anyhow::anyhow;
use clap::Args;
use uuid::Uuid;
use zcash_client_backend::data_api::WalletRead;
use zcash_client_sqlite::AccountUuid;
use zcash_keys::keys::UnifiedAddressRequest;
use zcash_protocol::zip315;

pub(crate) mod create_multisig_address;
pub(crate) mod inspect;
pub(crate) mod migration;
pub(crate) mod pczt;
pub(crate) mod wallet;
pub(crate) mod zcashd_to_zewif;
pub(crate) mod zip48;

#[cfg(feature = "qr-scan")]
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

#[cfg(feature = "qr-scan")]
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
/// The default account is the only account of the wallet that is not the account of a
/// threshold wallet. The commands of the wallet add such an account for each policy that
/// the wallet accepted (see `wallet bonsai multisig accept`). That account holds no key of
/// this wallet, and the value that it shows belongs to all the cosigners, so it is never the
/// default account, even if it is the only account of the wallet.
///
/// A command that deletes an account uses [`select_only_account`] instead.
///
/// - Outputs: the account. The errors are those of the wallet database, and a refusal if
///   `account_uuid` is `None` and the wallet has no default account.
/// - Side effects: reads the wallet database.
pub(crate) fn select_account<DbT: WalletRead<AccountId = AccountUuid>>(
    db_data: &DbT,
    account_uuid: Option<Uuid>,
) -> Result<DbT::Account, anyhow::Error>
where
    DbT::Error: std::error::Error + Sync + Send + 'static,
{
    let account_id = match account_uuid {
        Some(uuid) => AccountUuid::from_uuid(uuid),
        None => match &own_accounts(db_data)?[..] {
            [account_id] => *account_id,
            [] if db_data.get_account_ids()?.is_empty() => {
                return Err(anyhow!("Wallet contains no accounts."));
            }
            [] => {
                return Err(anyhow!(
                    "Every account of this wallet is the account of a threshold wallet; please specify the account UUID."
                ));
            }
            _ => {
                return Err(anyhow!(
                    "More than one account is available; please specify the account UUID."
                ));
            }
        },
    };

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
        if db_data.get_account_threshold_policy(account_id)?.is_none() {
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

/// Returns the request for an address with the receivers of an account's default address.
///
/// `zcash_client_sqlite` chooses these receivers when it creates an account, from the ZIP 315
/// epoch at the birthday of the account.
///
/// - Preconditions: none.
/// - Inputs: `db_data` is the wallet, `params` is the network of the wallet, and `account_id`
///   is the account.
/// - Outputs: the request. For a birthday before the first epoch that has Unified Addresses, the
///   request is for that epoch, [`zip315::Epoch::Zip252`]. An error if the wallet does not hold
///   the account, or if reading the wallet fails.
/// - Side effects: none.
pub(crate) fn default_address_request<DbT: WalletRead<AccountId = AccountUuid>>(
    db_data: &DbT,
    params: &impl zip315::Parameters,
    account_id: AccountUuid,
) -> Result<UnifiedAddressRequest, DbT::Error> {
    let birthday = db_data.get_account_birthday(account_id)?;
    Ok(UnifiedAddressRequest::AllAvailableKeys(
        params
            .epoch(birthday)
            .filter(zip315::Epoch::has_unified_addresses)
            .unwrap_or(zip315::Epoch::Zip252),
    ))
}

#[cfg(test)]
mod tests {
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use secrecy::SecretVec;
    use zcash_client_backend::data_api::{
        Account as _, AccountBirthday, WalletRead, WalletWrite, chain::ChainState,
    };
    use zcash_client_sqlite::{WalletDb, util::SystemClock, wallet::init::WalletMigrator};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::consensus::{NetworkUpgrade, Parameters, TEST_NETWORK};

    use super::default_address_request;

    #[test]
    fn default_address_request_matches_the_address_that_the_wallet_created() {
        let nu8 = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
        let sapling = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();

        for (birthday_height, has_sapling_receiver) in
            [(sapling, true), (nu8 - 1, true), (nu8, false)]
        {
            let mut wallet =
                WalletDb::for_path(":memory:", TEST_NETWORK, SystemClock, UnwrapErr(SysRng))
                    .unwrap();
            WalletMigrator::new().init_or_migrate(&mut wallet).unwrap();
            let birthday = AccountBirthday::from_parts(
                ChainState::empty(birthday_height - 1, BlockHash([0; 32])),
                None,
            );
            let (account_id, _) = wallet
                .create_account("", &SecretVec::new(vec![0u8; 32]), &birthday, None)
                .unwrap();

            let request = default_address_request(&wallet, &TEST_NETWORK, account_id).unwrap();
            let (address, _) = wallet
                .get_account(account_id)
                .unwrap()
                .unwrap()
                .uivk()
                .default_address(request)
                .unwrap();

            assert_eq!(address.sapling().is_some(), has_sapling_receiver);
            assert_eq!(
                wallet
                    .get_last_generated_address_matching(account_id, request)
                    .unwrap(),
                Some(address),
            );
        }
    }
}
