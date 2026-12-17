use std::{num::NonZeroUsize, str::FromStr};

use anyhow::anyhow;
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;
use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{
        Account as _,
        wallet::{
            ConfirmationsPolicy,
            input_selection::{GreedyInputSelector, SpendPolicy},
            propose_transfer,
        },
    },
    fees::{DustOutputPolicy, SplitPolicy, StandardFeeRule, standard::MultiOutputChangeStrategy},
    proposal::{MaxTransactionSize, Proposal},
};
use zcash_client_sqlite::{
    AccountUuid, ReceivedNoteId, WalletDb,
    util::{Clock, SystemClock},
};
use zcash_primitives::transaction::TxVersion;
use zcash_protocol::{ShieldedPool, consensus::Parameters, value::Zatoshis};
use zip321::{Payment, TransactionRequest};

use crate::{
    commands::select_account, config::get_wallet_network, data::get_db_paths, error,
    ui::proposal::print_proposal,
};

// Options accepted for the `propose` command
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

    /// Note management: the number of notes to maintain in the wallet
    #[arg(long)]
    #[arg(default_value_t = 4)]
    target_note_count: usize,

    /// Note management: the minimum allowed value for split change amounts
    #[arg(long)]
    #[arg(default_value_t = 10000000)]
    min_split_output_value: u64,
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;

        let (_, db_data) = get_db_paths(wallet_dir.as_ref());
        let mut db_data = WalletDb::for_path(db_data, params, SystemClock, UnwrapErr(SysRng))?;
        let account = select_account(&db_data, self.account_id)?;

        let request = TransactionRequest::new(vec![Payment::without_memo(
            ZcashAddress::from_str(&self.address).map_err(|_| error::Error::InvalidRecipient)?,
            Zatoshis::from_u64(self.value).map_err(|_| error::Error::InvalidAmount)?,
        )])
        .map_err(error::Error::from)?;

        let proposal = propose_payment(
            &mut db_data,
            account.id(),
            request,
            self.target_note_count,
            self.min_split_output_value,
            ConfirmationsPolicy::default(),
            None,
        )?;

        // Display the proposal
        print_proposal("Proposal", &proposal, &params);

        Ok(())
    }
}

/// Share receiver selection and transaction version handling between `propose`, `send` and `pay`.
pub(super) fn propose_payment(
    db_data: &mut WalletDb<rusqlite::Connection, impl Parameters, impl Clock, impl rand::Rng>,
    account: AccountUuid,
    request: TransactionRequest,
    target_note_count: usize,
    min_split_output_value: u64,
    confirmations_policy: ConfirmationsPolicy,
    tx_version: Option<TxVersion>,
) -> anyhow::Result<Proposal<StandardFeeRule, ReceivedNoteId>> {
    let change_strategy = MultiOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Orchard,
        DustOutputPolicy::default(),
        SplitPolicy::with_min_output_value(
            NonZeroUsize::new(target_note_count)
                .ok_or(anyhow!("target note count must be nonzero"))?,
            Zatoshis::from_u64(min_split_output_value)?,
        ),
    );
    let input_selector = GreedyInputSelector::new();

    let params = db_data.params().clone();
    Ok(propose_transfer(
        db_data,
        &params,
        account,
        &input_selector,
        &change_strategy,
        request,
        confirmations_policy,
        // Preserve the pre-upgrade behavior: transfers never spend
        // transparent UTXOs; they must be shielded first.
        &SpendPolicy::default(),
        MaxTransactionSize::ZIP_273_DEFAULT,
        None,
        tx_version,
    )
    .map_err(error::Error::from)?)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;
    use transparent::bundle::pq;
    use zcash_address::unified::{PqP2shReceiver, PqScheme};
    use zcash_client_backend::{
        data_api::{
            WalletRead as _,
            testing::{TestBuilder, pool::dsl::TestDsl, sapling::SaplingPoolTester},
            wallet::input_selection::GreedyInputSelectorError,
        },
        proposal::ProposalError,
        wallet::OvkPolicy,
    };
    use zcash_client_sqlite::testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    };
    use zcash_keys::address::UnifiedAddress;
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::consensus::NetworkUpgrade;

    #[test]
    fn pq_only_payment_requires_nu8_and_selects_v7() {
        // Give the note ten confirmations just before the target height reaches NU8.
        let base = TestBuilder::DEFAULT_NETWORK;
        let nu5 = base.activation_height(NetworkUpgrade::Nu5).unwrap();
        let network = base
            .activating_through(NetworkUpgrade::Nu7, nu5)
            .and_then(|network| network.activating_through(NetworkUpgrade::Nu8, nu5 + 11))
            .unwrap();
        let mut state = TestDsl::from(
            TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_block_cache(BlockCache::new())
                .with_network(network)
                .with_account_from_sapling_activation(BlockHash([0; 32])),
        )
        .build::<SaplingPoolTester>();
        state.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60_000));
        state.add_empty_blocks(9);

        let account = state.get_account();
        let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x5a; 32]);
        let address =
            UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None).encode(&network);
        let request =
            TransactionRequest::from_uri(&format!("zcash:{address}?amount=0.0001")).unwrap();
        let propose = |db: &mut TestDb, version| {
            propose_payment(
                db.db_mut(),
                account.id(),
                request.clone(),
                4,
                10_000_000,
                ConfirmationsPolicy::default(),
                version,
            )
        };

        let error = propose(state.wallet_mut(), None).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<error::Error>(),
            Some(error::Error::Wallet(error::WalletErrorT::NoteSelection(
                GreedyInputSelectorError::UnsupportedAddress(_)
            )))
        ));

        state.add_empty_blocks(1);
        let error = propose(state.wallet_mut(), Some(TxVersion::V6)).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<error::Error>(),
            Some(error::Error::Wallet(error::WalletErrorT::Proposal(
                ProposalError::PqReceiverRequiresV7(TxVersion::V6)
            )))
        ));

        let proposal = propose(state.wallet_mut(), None).unwrap();
        assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));

        // The test wallet uses mock provers and records the transaction locally.
        let txids = state
            .create_proposed_transactions::<Infallible, _, Infallible, _>(
                account.usk(),
                OvkPolicy::Sender,
                &proposal,
            )
            .unwrap();
        let tx = state.wallet().get_transaction(txids[0]).unwrap().unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        let bundle = tx.transparent_bundle().unwrap();
        assert!(bundle.vout().is_empty());
        let expected = pq::Output::new(
            Zatoshis::const_from_u64(10_000),
            pq::Scheme::BONSAI,
            pq::Commitment::from_bytes(*receiver.commitment()),
        );
        assert_eq!(bundle.pq_outputs(), &[expected]);
    }
}
