#![allow(deprecated)]
use std::{path::PathBuf, str::FromStr};

use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tokio::{
    fs::File,
    io::{AsyncWriteExt, stdout},
};
use uuid::Uuid;

use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{
        Account as _,
        wallet::{ConfirmationsPolicy, create_pczt_from_proposal},
    },
    wallet::OvkPolicy,
};
use zcash_client_sqlite::{WalletDb, util::SystemClock};
use zcash_protocol::{
    memo::{Memo, MemoBytes},
    value::Zatoshis,
};
use zip321::{Payment, TransactionRequest};

use crate::{commands::select_account, config::WalletConfig, data::get_db_paths, error};

// Options accepted for the `pczt create` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to send funds from
    account_id: Option<Uuid>,

    /// The recipient's Unified, Sapling or transparent address
    #[arg(long)]
    address: String,

    /// The amount in zatoshis
    #[arg(long)]
    value: u64,

    /// A memo to send to the recipient
    #[arg(long)]
    memo: Option<String>,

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

    #[command(flatten)]
    spend_policy: crate::commands::wallet::propose::SpendPolicyArgs,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let (_, db_data) = get_db_paths(wallet_dir.as_ref());
        let mut db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_account(&db_data, self.account_id)?;

        // Create the PCZT.

        let request = TransactionRequest::new(vec![
            Payment::new(
                ZcashAddress::from_str(&self.address)
                    .map_err(|_| error::Error::InvalidRecipient)?,
                Some(Zatoshis::from_u64(self.value).map_err(|_| error::Error::InvalidAmount)?),
                self.memo
                    .map(|memo| Memo::from_str(&memo))
                    .transpose()?
                    .map(MemoBytes::from),
                None,
                None,
                vec![],
            )
            .map_err(|e| e.with_index(0))?,
        ])
        .map_err(error::Error::from)?;

        let proposal = crate::commands::wallet::propose::propose_payment(
            &mut db_data,
            account.id(),
            request,
            crate::commands::wallet::propose::split_policy(
                self.target_note_count,
                self.min_split_output_value,
            )?,
            ConfirmationsPolicy::default(),
            &self.spend_policy.funding_policy()?,
            None,
        )?;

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
        .map_err(error::Error::from)?;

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
