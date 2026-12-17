use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tokio::{
    fs::File,
    io::{AsyncWriteExt, stdout},
};
use transparent::address::TransparentAddress;
use uuid::Uuid;
use zcash_client_backend::{
    data_api::{
        Account as _, CoinbaseFilter, WalletRead,
        wallet::{
            ConfirmationsPolicy, create_pczt_from_proposal, input_selection::GreedyInputSelector,
            propose_shielding,
        },
    },
    fees::{DustOutputPolicy, SplitPolicy, StandardFeeRule, standard::MultiOutputChangeStrategy},
    proposal::MaxTransactionSize,
    wallet::OvkPolicy,
};
use zcash_client_sqlite::{WalletDb, util::SystemClock};
use zcash_keys::encoding::AddressCodec;
use zcash_protocol::{ShieldedPool, value::Zatoshis};

use crate::{commands::select_account, config::WalletConfig, data::get_db_paths, error};

// Options accepted for the `pczt shield` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to shield funds in
    account_id: Option<Uuid>,

    /// The addresses for which to shield funds.
    #[arg(short, long, action = clap::ArgAction::Append)]
    address: Vec<String>,

    /// Note management: the number of notes to maintain in the wallet
    #[arg(long)]
    #[arg(default_value_t = 4)]
    target_note_count: usize,

    /// Note management: the minimum allowed value for split change amounts
    #[arg(long)]
    #[arg(default_value_t = 10000000)]
    min_split_output_value: u64,

    /// Path to a file to which to write the PCZT. If not provided, writes to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let (_, db_data) = get_db_paths(wallet_dir.as_ref());
        let mut db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_account(&db_data, self.account_id)?;

        let addresses = self
            .address
            .into_iter()
            .map(|address| TransparentAddress::decode(&params, &address))
            .collect::<Result<HashSet<_>, _>>()?;

        // Create the PCZT.
        let change_strategy = MultiOutputChangeStrategy::new(
            StandardFeeRule::Zip317,
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::default(),
            SplitPolicy::with_min_output_value(
                NonZeroUsize::new(self.target_note_count)
                    .ok_or(anyhow!("target note count must be nonzero"))?,
                Zatoshis::from_u64(self.min_split_output_value)?,
            ),
        );
        let input_selector = GreedyInputSelector::new();

        // For this dev tool, shield all funds immediately.
        let target_height = match db_data.chain_height()? {
            Some(chain_height) => (chain_height + 1).into(),
            // If we haven't scanned anything, there's nothing to do.
            None => return Ok(()),
        };
        let confirmations_policy = ConfirmationsPolicy::MIN;
        let transparent_balances =
            db_data.get_transparent_balances(account.id(), target_height, confirmations_policy)?;
        // This command shields P2PKH and P2SH coins only.
        let from_receivers = transparent_balances
            .into_keys()
            .filter(|receiver| {
                receiver
                    .legacy()
                    .is_some_and(|a| addresses.is_empty() || addresses.contains(a))
            })
            .collect::<Vec<_>>();

        let proposal = propose_shielding(
            &mut db_data,
            &params,
            &input_selector,
            &change_strategy,
            Zatoshis::ZERO,
            &from_receivers,
            account.id(),
            confirmations_policy,
            CoinbaseFilter::AllTransparentOutputs,
            MaxTransactionSize::ZIP_273_DEFAULT,
            None,
        )
        .map_err(error::Error::Shield)?;

        let pczt = create_pczt_from_proposal(
            &mut db_data,
            &params,
            &SystemClock,
            &mut UnwrapErr(SysRng),
            account.id(),
            OvkPolicy::Sender,
            &proposal,
            // Use the builder-derived expiry and a standard Orchard-pool bundle.
            None,
            zcash_primitives::transaction::builder::BundlePadding::DEFAULT,
        )
        .map_err(error::Error::Shield)?;

        let pczt_bytes = pczt
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize PCZT: {:?}", e))?;
        if let Some(output_path) = &self.output {
            let mut file = File::create(output_path).await?;
            file.write_all(&pczt_bytes).await?;
            file.flush().await?;
        } else {
            let mut stdout = stdout();
            stdout.write_all(&pczt_bytes).await?;
            stdout.flush().await?;
        }

        Ok(())
    }
}
