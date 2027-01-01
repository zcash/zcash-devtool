use std::{num::NonZeroU32, str::FromStr};

use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;
use zcash_address::ZcashAddress;
use zcash_client_backend::data_api::{Account as _, MaxSpendMode, wallet::ConfirmationsPolicy};
use zcash_client_sqlite::util::SystemClock;
use zcash_protocol::memo::{Memo, MemoBytes};

use crate::{
    commands::{
        select_account,
        wallet::{propose::propose_send_max, send::send_proposal},
    },
    config::WalletConfig,
    error,
    remote::ConnectionArgs,
    spend_authority::{KeyStore, standalone_keys},
    ui::proposal::print_proposal,
    wallet_db::open_wallet_db,
};

// Options accepted for the `send-max` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account to send funds from
    account_id: Option<Uuid>,

    /// age identity file to decrypt the wallet's keys with
    #[arg(short, long)]
    identity: String,

    /// The recipient's Unified, Sapling or transparent address
    #[arg(long)]
    address: String,

    /// A memo to be sent to the recipient.
    #[arg(long)]
    memo: Option<String>,

    /// Send only the notes that the wallet can spend now, and leave the other notes in the
    /// account. Without this option, the command fails if the wallet cannot spend one of the
    /// account's notes yet.
    #[arg(long)]
    only_spendable: bool,

    /// Minimum confirmations required for notes to be spendable,
    /// applied to trusted and untrusted notes alike. Defaults to the
    /// standard policy (3 trusted / 10 untrusted). Lowering this aids
    /// regtest automation on shallow chains but weakens transaction
    /// distinguishability protections; prefer the default on public
    /// networks.
    #[arg(long)]
    min_confirmations: Option<NonZeroU32>,

    #[command(flatten)]
    connection: ConnectionArgs,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let recipient =
            ZcashAddress::from_str(&self.address).map_err(|_| error::Error::InvalidRecipient)?;
        let memo = self
            .memo
            .as_deref()
            .map(Memo::from_str)
            .transpose()
            .map_err(|_| error::Error::InvalidMemo)?
            .map(MemoBytes::from);
        let mode = if self.only_spendable {
            MaxSpendMode::MaxSpendable
        } else {
            MaxSpendMode::Everything
        };
        let confirmations_policy = self.min_confirmations.map_or_else(
            ConfirmationsPolicy::default,
            // Allowing zero-conf shielding matches `ConfirmationsPolicy::MIN`.
            |n| ConfirmationsPolicy::new_symmetrical(n, true),
        );

        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();
        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_account(&db_data, self.account_id)?;
        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;
        let authority = KeyStore::for_accounts(&config, &identities, [&account])?
            .authority(&params, &account)?;

        let mut client = self.connection.connect(params, wallet_dir.as_ref()).await?;

        println!("Creating transaction...");
        let proposal = propose_send_max(
            &mut db_data,
            account.id(),
            recipient,
            memo,
            mode,
            confirmations_policy,
        )?;
        print_proposal("Proposed transfer", &proposal, &params);

        let standalone = standalone_keys(&config, &identities, &proposal)?;
        let spending_keys = authority.into_spending_keys(&db_data, account.id(), standalone)?;
        send_proposal(&mut client, &mut db_data, &spending_keys, &proposal).await
    }
}
