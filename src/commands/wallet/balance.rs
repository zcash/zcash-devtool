use std::{
    collections::{HashMap, HashSet},
    iter,
};

use anyhow::{anyhow, bail};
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
use zcash_protocol::consensus::{BlockHeight, NetworkType, Parameters};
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
    /// The UUID of the account for which to show the balance in detail. Without it, the
    /// command shows only the total balance of each account of the wallet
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
        let account = self
            .account_id
            .map(|uuid| select_account(&db_data, Some(uuid)))
            .transpose()?;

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

        let Some(account) = account else {
            let wallet_summary = db_data
                .get_wallet_summary(confirmations_policy)?
                .ok_or_else(|| anyhow!("Insufficient information to build a wallet summary."))?;
            let totals = account_totals(&db_data, wallet_summary.account_balances())?;
            if totals.is_empty() {
                bail!("Wallet contains no accounts.");
            }
            if self.json {
                let json = totals_json(&totals, wallet_summary.chain_tip_height());
                println!("{}", serde_json::to_string(&json)?);
            } else {
                for account in &totals {
                    println!("{}", account.line(&printer, params.network_type()));
                }
            }
            return Ok(());
        };
        let policy = db_data.get_account_threshold_policy(account.id())?;
        let address = db_data.get_last_generated_address_matching(
            account.id(),
            default_address_request(&db_data, &params, account.id())?,
        )?;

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
                "threshold_wallets": policy
                    .iter()
                    .map(|policy| {
                        serde_json::json!({
                            "account": account.id().expose_uuid().to_string(),
                            "name": account.name(),
                            "required": policy.required(),
                            "cosigners": policy.cosigners().len(),
                            "value": balance.total().into_u64(),
                        })
                    })
                    .collect::<Vec<_>>(),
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
            if let Some(policy) = &policy {
                println!(
                    "Threshold wallet {} (account {}): {} (needs {} of {} signatures)",
                    account.name().unwrap_or("without a name"),
                    account.id().expose_uuid(),
                    printer.format(balance.total(), net),
                    policy.required(),
                    policy.cosigners().len(),
                );
            }
        } else {
            println!("Insufficient information to build a wallet summary.");
        }

        Ok(())
    }
}

/// A failure to get the total balances of the accounts of a wallet.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
enum AccountTotalsError {
    /// The summary of the wallet has no balance for an account of the wallet.
    #[error("the wallet summary has no balance for account {}", .0.expose_uuid())]
    NoBalance(AccountUuid),
    /// The wallet database cannot be read.
    #[error("cannot read the wallet database: {0}")]
    Wallet(#[from] SqliteClientError),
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

/// An account of the wallet, as `balance` shows it if the user names no account.
struct AccountTotal {
    account: AccountUuid,
    name: Option<String>,
    /// The policy of the account, if it is the account of a threshold wallet. This wallet alone
    /// cannot spend the funds of such an account.
    policy: Option<WalletPolicy>,
    /// The value that `wallet balance <UUID>` shows on its "Balance" line
    /// ([`AccountBalance::total`]). It covers each category of the balance except uneconomic
    /// value: coins worth no more than the ZIP 317 marginal fee.
    total: Zatoshis,
}

impl AccountTotal {
    /// Returns the line of the text output for this account.
    fn line(&self, printer: &ValuePrinter, network: NetworkType) -> String {
        let name = self.name.iter().filter(|name| !name.is_empty()).cloned();
        let policy = self.policy.iter().map(|policy| {
            format!(
                "(threshold wallet, needs {} of {} signatures)",
                policy.required(),
                policy.cosigners().len(),
            )
        });
        let value = format!(
            "{}: {}",
            self.account.expose_uuid(),
            printer.format(self.total, network)
        );
        iter::once(value)
            .chain(name)
            .chain(policy)
            .collect::<Vec<_>>()
            .join("  ")
    }
}

/// Returns the total balance of each account of a wallet.
///
/// Preconditions: None.
///
/// Inputs: `wallet` is the wallet database; `balances` are the balances of its accounts, from a
/// wallet summary.
///
/// Outputs: the accounts in the order of [`WalletRead::get_account_ids`].
/// [`AccountTotalsError::NoBalance`] if `balances` lacks an account of the wallet.
/// [`AccountTotalsError::Wallet`] if the database cannot be read.
///
/// Side effects: None.
fn account_totals<W>(
    wallet: &W,
    balances: &HashMap<AccountUuid, AccountBalance>,
) -> Result<Vec<AccountTotal>, AccountTotalsError>
where
    W: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    wallet
        .get_account_ids()?
        .into_iter()
        .map(|account| {
            Ok(AccountTotal {
                account,
                name: wallet
                    .get_account(account)?
                    .and_then(|account| account.name().map(str::to_owned)),
                policy: wallet.get_account_threshold_policy(account)?,
                total: balances
                    .get(&account)
                    .map(AccountBalance::total)
                    .ok_or(AccountTotalsError::NoBalance(account))?,
            })
        })
        .collect()
}

/// Returns the JSON output for the total balances of the accounts of a wallet.
///
/// Preconditions: None.
///
/// Inputs: `totals` are the accounts; `chain_tip_height` is the height of the chain tip that the
/// wallet knows.
///
/// Outputs: an object with the `chain_tip_height`, and with an entry in `accounts` for the UUID of
/// each account. `threshold_wallet` is `null` unless the account is that of a threshold wallet.
///
/// Side effects: None.
fn totals_json(totals: &[AccountTotal], chain_tip_height: BlockHeight) -> serde_json::Value {
    let accounts = totals
        .iter()
        .map(|account| {
            let entry = serde_json::json!({
                "name": account.name,
                "total": account.total.into_u64(),
                "threshold_wallet": account.policy.as_ref().map(|policy| {
                    serde_json::json!({
                        "required": policy.required(),
                        "cosigners": policy.cosigners().len(),
                    })
                }),
            });
            (account.account.expose_uuid().to_string(), entry)
        })
        .collect::<serde_json::Map<_, _>>();
    serde_json::json!({
        "accounts": accounts,
        "chain_tip_height": u32::from(chain_tip_height),
    })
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
    use zcash_protocol::{PoolType, consensus::NetworkType, value::Zatoshis};

    use super::{ValuePrinter, WalletPolicy, account_totals, spendable_without_key, totals_json};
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
    fn each_account_shows_its_total_balance() {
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
        let totals = account_totals(&wallet, summary.account_balances()).unwrap();
        let [own, threshold] = &totals[..] else {
            panic!("the wallet has two accounts");
        };
        assert_eq!((own.total, own.policy.is_none()), (Zatoshis::ZERO, true));
        assert_eq!(threshold.account, account);
        assert_eq!(threshold.total, Zatoshis::const_from_u64(90_000_000));
        assert_eq!(threshold.total, balance.total());

        let id = account.expose_uuid();
        let name = threshold.name.as_deref().unwrap();
        let (required, cosigners) = (wallet_policy.required(), wallet_policy.cosigners().len());
        assert_eq!(
            threshold.line(&ValuePrinter::ZecOnly, NetworkType::Test),
            format!(
                "{id}:   0.90000000 TAZ  {name}  (threshold wallet, needs {required} of {cosigners} signatures)"
            )
        );
        let json = totals_json(&totals, summary.chain_tip_height());
        assert_eq!(json["accounts"].as_object().unwrap().len(), 2);
        assert_eq!(
            json["accounts"][id.to_string()],
            serde_json::json!({
                "name": name,
                "total": 90_000_000,
                "threshold_wallet": { "required": required, "cosigners": cosigners },
            })
        );
        let own = &json["accounts"][own.account.expose_uuid().to_string()];
        assert!(own["threshold_wallet"].is_null());
    }
}
