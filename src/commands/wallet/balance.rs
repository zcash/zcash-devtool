use std::collections::{HashMap, HashSet};

use anyhow::anyhow;
use clap::Args;
use iso_currency::Currency;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rust_decimal::{Decimal, prelude::FromPrimitive};
use tracing::{info, warn};
use transparent::address::TransparentAddress;
use uuid::Uuid;
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBalance, TransparentBalances, TransparentKeyOrigin, WalletRead,
        wallet::ConfirmationsPolicy,
    },
    tor,
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError};
use zcash_keys::keys::zip273::zip48::WalletPolicy;
use zcash_protocol::consensus::{NetworkType, Parameters};
use zcash_protocol::value::{BalanceError, COIN, Zatoshis};

use crate::{
    commands::{default_address_request, select_account},
    config::WalletConfig,
    parse_currency,
    remote::tor_client,
    ui::format_zec,
    wallet_db::open_wallet_db,
};

// Options accepted for the `balance` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account for which to get a balance. Without it, the command shows
    /// the account of this wallet, and the value of each threshold wallet whose policy
    /// this wallet accepted
    account_id: Option<Uuid>,

    /// Convert ZEC values into the given currency
    #[arg(long)]
    #[arg(value_parser = parse_currency)]
    convert: Option<Currency>,

    /// Minimum confirmations required for notes to count as spendable,
    /// applied to trusted and untrusted notes alike. Defaults to the
    /// standard policy (3 trusted / 10 untrusted).
    #[arg(long)]
    min_confirmations: Option<std::num::NonZeroU32>,

    /// Emit a single-line JSON object with raw zatoshi values instead of the
    /// human-readable summary. Ignores `--convert`.
    #[arg(long)]
    json: bool,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let db_data = open_wallet_db(wallet_dir.as_ref(), params, (), ())?;
        let account = select_account(&db_data, self.account_id)?;
        let threshold_wallets = threshold_wallets(&db_data, account.id(), self.account_id)?;

        let address = db_data.get_last_generated_address_matching(
            account.id(),
            default_address_request(&db_data, &params, account.id())?,
        )?;

        // In JSON mode we emit raw zatoshis, so skip the exchange-rate fetch
        // (which would otherwise spin up a Tor client) entirely.
        let printer = match self.convert {
            Some(currency) if !self.json => {
                let tor = tor_client(wallet_dir.as_ref()).await?;
                ValuePrinter::with_exchange_rate(&tor, currency).await?
            }
            _ => ValuePrinter::ZecOnly,
        };

        let confirmations_policy = self
            .min_confirmations
            .map_or_else(ConfirmationsPolicy::default, |n| {
                ConfirmationsPolicy::new_symmetrical(n, true)
            });

        let without_key = match db_data.chain_height()? {
            Some(tip) => {
                let target_height = (tip + 1).into();
                spendable_without_key(
                    &db_data.get_transparent_balances(
                        account.id(),
                        target_height,
                        confirmations_policy,
                    )?,
                    &config.transparent_key_addresses(),
                )?
            }
            None => Zatoshis::ZERO,
        };

        if self.json {
            let wallet_summary = db_data
                .get_wallet_summary(confirmations_policy)?
                .ok_or_else(|| anyhow!("Insufficient information to build a wallet summary."))?;
            let balance = wallet_summary
                .account_balances()
                .get(&account.id())
                .ok_or_else(|| {
                    anyhow!(
                        "Selected account {:?} not found in wallet summary",
                        account.id()
                    )
                })?;

            let json = serde_json::json!({
                "total": balance.total().into_u64(),
                "sapling_spendable": balance.sapling_balance().spendable_value().into_u64(),
                "orchard_spendable": balance.orchard_balance().spendable_value().into_u64(),
                "ironwood_spendable": balance.ironwood_balance().spendable_value().into_u64(),
                "transparent_spendable": balance.unshielded_balance().spendable_value().into_u64(),
                "transparent_without_key": without_key.into_u64(),
                "pq_spendable": balance.pq_balance().spendable_value().into_u64(),
                "threshold_wallets": threshold_wallets
                    .iter()
                    .map(|wallet| {
                        Ok(serde_json::json!({
                            "account": wallet.account.expose_uuid().to_string(),
                            "name": wallet.name,
                            "required": wallet.policy.required(),
                            "cosigners": wallet.policy.cosigners().len(),
                            "value": wallet.value(wallet_summary.account_balances())?.into_u64(),
                        }))
                    })
                    .collect::<Result<Vec<_>, ThresholdBalanceError>>()?,
                "chain_tip_height": u32::from(wallet_summary.chain_tip_height()),
            });
            println!("{}", serde_json::to_string(&json)?);
            return Ok(());
        }

        if let Some(wallet_summary) = db_data.get_wallet_summary(confirmations_policy)? {
            let balance = wallet_summary
                .account_balances()
                .get(&account.id())
                .ok_or_else(|| {
                    anyhow!(
                        "Selected account {:?} not found in wallet summary",
                        account.id()
                    )
                })?;

            println!("{:#?}", wallet_summary);
            println!("{:?}", address.map(|a| a.encode(&params)));
            println!("     Height: {}", wallet_summary.chain_tip_height());
            let scan_progress = wallet_summary.progress().scan();
            println!(
                "     Synced: {:0.3}%",
                (*scan_progress.numerator() as f64) * 100f64
                    / (*scan_progress.denominator() as f64)
            );
            if let Some(progress) = wallet_summary.progress().recovery() {
                println!(
                    "     Recovered: {:0.3}%",
                    (*progress.numerator() as f64) * 100f64 / (*progress.denominator() as f64)
                );
            }
            let net = params.network_type();
            println!("    Balance: {}", printer.format(balance.total(), net));
            println!(
                "     Sapling Spendable: {}",
                printer.format(balance.sapling_balance().spendable_value(), net),
            );
            println!(
                "     Orchard Spendable: {}",
                printer.format(balance.orchard_balance().spendable_value(), net),
            );
            println!(
                "    Ironwood Spendable: {}",
                printer.format(balance.ironwood_balance().spendable_value(), net),
            );
            println!(
                "  Unshielded Spendable: {}",
                printer.format(balance.unshielded_balance().spendable_value(), net),
            );
            if without_key > Zatoshis::ZERO {
                println!(
                    "     of which {} at standalone addresses whose keys this wallet does not hold",
                    printer.format(without_key, net),
                );
            }
            println!(
                "Post-quantum Spendable: {}",
                printer.format(balance.pq_balance().spendable_value(), net),
            );
            for wallet in &threshold_wallets {
                println!(
                    "Threshold wallet {} (account {}): {} (needs {} of {} signatures)",
                    wallet.name.as_deref().unwrap_or("without a name"),
                    wallet.account.expose_uuid(),
                    printer.format(wallet.value(wallet_summary.account_balances())?, net),
                    wallet.policy.required(),
                    wallet.policy.cosigners().len(),
                );
            }
        } else {
            println!("Insufficient information to build a wallet summary.");
        }

        Ok(())
    }
}

/// A failure to show the value of a threshold wallet.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
enum ThresholdBalanceError {
    /// The summary of the wallet has no balance for the account of a threshold wallet.
    #[error("the wallet summary has no balance for account {}", .0.expose_uuid())]
    NoBalance(AccountUuid),
}

/// Returns the spendable transparent funds of an account at the standalone addresses whose keys a
/// wallet does not hold. No seed derives the key of a standalone address.
///
/// Preconditions: None.
///
/// Inputs: `balances` are the transparent balances of the account; `held` are the standalone
/// addresses whose keys the wallet holds.
///
/// Outputs: the sum of the spendable funds. [`BalanceError::Overflow`] if the sum exceeds the
/// maximum supply.
///
/// Side effects: None.
fn spendable_without_key(
    balances: &TransparentBalances,
    held: &HashSet<TransparentAddress>,
) -> Result<Zatoshis, BalanceError> {
    balances
        .iter()
        .filter(|(receiver, (origin, _))| {
            matches!(origin, TransparentKeyOrigin::Imported)
                && receiver
                    .legacy()
                    .is_some_and(|address| !held.contains(address))
        })
        .map(|(_, (_, balance))| balance.spendable_value())
        .sum::<Option<Zatoshis>>()
        .ok_or(BalanceError::Overflow)
}

/// The account of a threshold wallet, as `balance` shows it.
///
/// The account stores the policy of the threshold wallet and watches its addresses. Its
/// value is the total balance of the account ([`AccountBalance::total`]), the value that
/// `wallet balance <UUID>` shows on its "Balance" line. The wallet database files each coin
/// of the account under one category of the balance, such as value pending spendability or
/// locked value. The total covers each category except uneconomic value: coins worth no
/// more than the ZIP 317 marginal fee.
struct ThresholdWallet {
    account: AccountUuid,
    name: Option<String>,
    policy: WalletPolicy,
}

impl ThresholdWallet {
    /// Returns the total value of the coins of the threshold wallet in `balances`, the
    /// balances of the accounts of a wallet summary.
    fn value(
        &self,
        balances: &HashMap<AccountUuid, AccountBalance>,
    ) -> Result<Zatoshis, ThresholdBalanceError> {
        balances
            .get(&self.account)
            .map(|balance| balance.total())
            .ok_or(ThresholdBalanceError::NoBalance(self.account))
    }
}

/// Returns the threshold wallets that `balance` shows.
///
/// - If the account `selected` is the account of a threshold wallet, the result is that
///   threshold wallet.
/// - If not, and the user named no account (`requested` is `None`), the result is every
///   threshold wallet of the wallet database.
/// - If not, the result is empty: the user asked for one other account.
fn threshold_wallets<W>(
    wallet: &W,
    selected: AccountUuid,
    requested: Option<Uuid>,
) -> Result<Vec<ThresholdWallet>, SqliteClientError>
where
    W: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let mut all = Vec::new();
    for account in wallet.get_account_ids()? {
        if let Some(policy) = wallet.get_account_threshold_policy(account)? {
            let name = wallet
                .get_account(account)?
                .and_then(|account| account.name().map(str::to_owned));
            all.push(ThresholdWallet {
                account,
                name,
                policy,
            });
        }
    }
    if all.iter().any(|wallet| wallet.account == selected) {
        all.retain(|wallet| wallet.account == selected);
    } else if requested.is_some() {
        all.clear();
    }
    Ok(all)
}

enum ValuePrinter {
    WithConversion { currency: Currency, rate: Decimal },
    ZecOnly,
}

impl ValuePrinter {
    async fn with_exchange_rate(tor: &tor::Client, currency: Currency) -> anyhow::Result<Self> {
        info!("Fetching {:?}/ZEC exchange rate", currency);
        let exchanges = tor::http::cryptex::Exchanges::unauthenticated_known_with_gemini_trusted();
        let usd_zec = tor
            .get_latest_zec_to_usd_rate(&mut UnwrapErr(SysRng), &exchanges)
            .await?;

        if currency == Currency::USD {
            let rate = usd_zec;
            info!("Current {:?}/ZEC exchange rate: {}", currency, rate);
            Ok(Self::WithConversion { currency, rate })
        } else {
            warn!("{:?}/ZEC exchange rate is unsupported", currency);
            Ok(Self::ZecOnly)
        }
    }

    fn format(&self, value: Zatoshis, network: NetworkType) -> String {
        match self {
            ValuePrinter::WithConversion { currency, rate } => {
                format!(
                    "{} ({}{:.2})",
                    format_zec(value, network),
                    currency.symbol(),
                    rate * Decimal::from_u64(value.into_u64()).unwrap()
                        / Decimal::from_u64(COIN).unwrap(),
                )
            }
            ValuePrinter::ZecOnly => format_zec(value, network),
        }
    }
}

#[cfg(test)]
mod tests {
    use transparent::{address::TransparentAddress, bundle::OutPoint};
    use zcash_client_backend::{
        data_api::{
            Balance, TransparentBalances, TransparentKeyOrigin, WalletWrite,
            locking::{LockOwner, OutputLockStore},
            wallet::ConfirmationsPolicy,
        },
        wallet::{OutputRef, WalletTransparentOutput},
    };
    use zcash_keys::keys::{
        transparent::TransparentKeyScope,
        zip273::{PqKeyIndex, receiver_output},
    };
    use zcash_primitives::transaction::TxId;
    use zcash_protocol::{PoolType, value::Zatoshis};

    use super::{ThresholdWallet, WalletPolicy, spendable_without_key};
    use crate::commands::wallet::bonsai::multisig::testing::{
        Registration, birthday_height, register, vector_policy, wallet_with_one_account,
    };

    #[test]
    fn only_funds_at_standalone_addresses_need_an_imported_key() {
        let address = |byte| TransparentAddress::PublicKeyHash([byte; 20]);
        let entry = |byte, origin, value| {
            let mut balance = Balance::ZERO;
            balance
                .add_spendable_value(Zatoshis::const_from_u64(value))
                .unwrap();
            (address(byte).into(), (origin, balance))
        };
        let derived = TransparentKeyOrigin::Derived {
            scope: TransparentKeyScope::EXTERNAL,
        };
        let balances = TransparentBalances::from([
            entry(1, derived, 1),
            entry(2, TransparentKeyOrigin::Imported, 20),
            entry(3, TransparentKeyOrigin::Imported, 300),
        ]);
        let without_key = |held: &[u8]| {
            let held = held.iter().map(|byte| address(*byte)).collect();
            spendable_without_key(&balances, &held).unwrap().into_u64()
        };
        assert_eq!(without_key(&[]), 320);
        assert_eq!(without_key(&[2]), 300);
        assert_eq!(without_key(&[2, 3]), 0);
    }

    #[test]
    fn a_threshold_wallet_shows_the_balance_of_its_account() {
        let (mut wallet, _, birthday) = wallet_with_one_account();
        let policy = vector_policy();
        let Registration::Imported(account) = register(&mut wallet, &policy, &birthday).unwrap()
        else {
            panic!("the first call adds the policy account");
        };
        let wallet_policy = WalletPolicy::try_from(&policy).unwrap();

        // Two coins at the address at key index 1 of the policy, mined at the chain tip.
        let receiver = wallet_policy
            .receiver(PqKeyIndex::from_u32(1).unwrap())
            .unwrap();
        for (txid, value) in [([1; 32], 60_000_000), ([2; 32], 30_000_000)] {
            let coin = WalletTransparentOutput::from_pq_coin(
                OutPoint::new(txid, 0),
                receiver_output(&receiver, Zatoshis::const_from_u64(value)),
                Some(birthday_height()),
                None,
                None,
                None,
            );
            wallet.put_received_transparent_utxo(&coin).unwrap();
        }
        // A pending proposal locks the second coin.
        wallet
            .lock_outputs(
                &[OutputRef::new(
                    TxId::from_bytes([2; 32]),
                    PoolType::ZIP273_TRANSPARENT,
                    0,
                )],
                LockOwner::new([9; 32]),
                birthday_height() + 100,
            )
            .unwrap();

        let summary = wallet
            .get_wallet_snapshot(ConfirmationsPolicy::MIN)
            .unwrap()
            .unwrap();
        let balance = &summary.account_balances()[&account];
        assert_eq!(
            balance.pq_balance().value_pending_spendability(),
            Zatoshis::const_from_u64(60_000_000)
        );
        assert_eq!(
            balance.pq_balance().locked_value(),
            Zatoshis::const_from_u64(30_000_000)
        );

        // The value is that of the "Balance" line of the account: both coins.
        let threshold_wallet = ThresholdWallet {
            account,
            name: None,
            policy: wallet_policy,
        };
        let value = threshold_wallet.value(summary.account_balances()).unwrap();
        assert_eq!(value, Zatoshis::const_from_u64(90_000_000));
        assert_eq!(value, balance.total());
    }
}
