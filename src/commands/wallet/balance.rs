use anyhow::anyhow;
use clap::Args;
use iso_currency::Currency;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rust_decimal::{Decimal, prelude::FromPrimitive};
use tracing::{info, warn};
use uuid::Uuid;
use zcash_client_backend::{
    data_api::{Account as _, WalletRead, wallet::ConfirmationsPolicy},
    tor,
};
use zcash_client_sqlite::WalletDb;
use zcash_protocol::consensus::{NetworkType, Parameters};
use zcash_protocol::value::{COIN, Zatoshis};

use crate::{
    commands::{default_address_request, select_account},
    config::get_wallet_network,
    data::get_db_paths,
    parse_currency,
    remote::tor_client,
    ui::format_zec,
};

// Options accepted for the `balance` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account for which to get a balance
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
        let params = get_wallet_network(wallet_dir.as_ref())?;

        let (_, db_data) = get_db_paths(wallet_dir.as_ref());
        let db_data = WalletDb::for_path(db_data, params, (), ())?;
        let account = select_account(&db_data, self.account_id)?;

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
                "pq_spendable": balance.pq_balance().spendable_value().into_u64(),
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
            #[cfg(feature = "transparent-inputs")]
            println!(
                "  Unshielded Spendable: {}",
                printer.format(balance.unshielded_balance().spendable_value(), net),
            );
            println!(
                "Post-quantum Spendable: {}",
                printer.format(balance.pq_balance().spendable_value(), net),
            );
        } else {
            println!("Insufficient information to build a wallet summary.");
        }

        Ok(())
    }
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
