use std::{num::NonZeroUsize, str::FromStr};

use anyhow::anyhow;
use clap::{Args, ValueEnum};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use uuid::Uuid;
use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{
        Account as _, MaxSpendMode, WalletRead as _,
        error::Error as WalletError,
        wallet::{
            ConfirmationsPolicy,
            input_selection::{
                GreedyInputSelector, GreedyInputSelectorError, LockedInputPolicy, NoteSelection,
                SpendPolicy, TransparentSpendPolicy,
            },
            propose_send_max_transfer, propose_transfer,
        },
    },
    fees::{
        DustOutputPolicy, SplitPolicy, StandardFeeRule, TransparentChangePolicy,
        standard::MultiOutputChangeStrategy,
    },
    proposal::{MaxTransactionSize, Proposal},
};
use zcash_client_sqlite::{
    AccountUuid, ReceivedNoteId, WalletDb,
    error::SqliteClientError,
    util::{Clock, SystemClock},
};
use zcash_primitives::transaction::TxVersion;
use zcash_protocol::{
    ShieldedPool, consensus::Parameters, memo::MemoBytes, value::Zatoshis, zip315,
};
use zip321::{Payment, TransactionRequest};

use crate::{
    commands::select_account,
    config::get_wallet_network,
    error,
    ui::{format_zec, proposal::print_proposal},
    wallet_db::open_wallet_db,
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

    #[command(flatten)]
    spend_policy: SpendPolicyArgs,
}

/// A shielded pool that a payment may spend notes from, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum FromPool {
    /// The Sapling pool.
    Sapling,
    /// The Orchard pool.
    Orchard,
    /// The Ironwood pool.
    Ironwood,
    /// No shielded pool. The payment spends only the transparent coins that
    /// `--spend-transparent` permits.
    None,
}

/// The transparent coins that a payment may spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum SpendTransparent {
    /// Legacy P2PKH and P2SH coins of any address of the account.
    Legacy,
    /// Post-quantum coins of any receiver of the account.
    Pq,
    /// Legacy and post-quantum coins of the account.
    Any,
}

/// How the wallet chooses among the eligible notes that fund a payment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum NoteSelectionArg {
    /// Spend the oldest eligible notes until their sum covers the payment.
    #[default]
    Accumulate,
    /// Spend the oldest single note that covers the payment. Accumulate if no such note exists.
    PreferSingle,
}

impl From<NoteSelectionArg> for NoteSelection {
    fn from(selection: NoteSelectionArg) -> Self {
        match selection {
            NoteSelectionArg::Accumulate => NoteSelection::Accumulate,
            NoteSelectionArg::PreferSingle => NoteSelection::PreferSingle,
        }
    }
}

/// Where a payment returns change that would otherwise go to a shielded pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum TransparentChange {
    /// Return change to a shielded pool.
    #[default]
    Shield,
    /// Return change to the transparent pool when the transaction has only transparent
    /// inputs and outputs.
    Allowed,
    /// Return change to the transparent pool when the transaction has no shielded inputs,
    /// even if it has shielded outputs.
    FromTransparentInputs,
}

impl From<TransparentChange> for TransparentChangePolicy {
    fn from(change: TransparentChange) -> Self {
        match change {
            TransparentChange::Shield => TransparentChangePolicy::ShieldChange,
            TransparentChange::Allowed => TransparentChangePolicy::TransparentChangeAllowed,
            TransparentChange::FromTransparentInputs => {
                TransparentChangePolicy::TransparentChangeFromTransparentInputs
            }
        }
    }
}

/// The notes and coins that may fund a payment, and where its change goes.
#[derive(Debug, Clone, Default)]
pub(crate) struct FundingPolicy {
    /// The pools, notes and transparent coins that may fund the payment.
    pub(crate) spend: SpendPolicy,
    /// Whether change may stay transparent. With transparent change from a transaction that
    /// spends a post-quantum coin, the change goes to the post-quantum receiver at key index 0.
    pub(crate) transparent_change: TransparentChangePolicy,
}

/// The options that choose which notes fund a payment.
#[derive(Debug, Clone, Args)]
pub(crate) struct SpendPolicyArgs {
    /// A shielded pool that the payment may spend notes from. Repeat the option to allow
    /// several pools. Without the option, the payment may spend from every shielded pool.
    #[arg(long = "from-pool", value_enum)]
    from_pools: Vec<FromPool>,

    /// How the wallet chooses among the eligible notes.
    #[arg(long, value_enum, default_value_t = NoteSelectionArg::Accumulate)]
    note_selection: NoteSelectionArg,

    /// The transparent coins that the payment may spend, after the permitted shielded
    /// pools. Without the option, the payment spends no transparent coin.
    #[arg(long, value_enum)]
    spend_transparent: Option<SpendTransparent>,

    /// Where the payment returns change that would otherwise go to a shielded pool.
    #[arg(long, value_enum, default_value_t = TransparentChange::Shield)]
    transparent_change: TransparentChange,
}

impl SpendPolicyArgs {
    /// Returns the funding policy of these options.
    ///
    /// - Preconditions: None.
    /// - Inputs: None.
    /// - Outputs: a spend policy that permits the pools of `--from-pool` (none for `none`), or
    ///   every shielded pool without the option; the note selection of `--note-selection`;
    ///   and the transparent coins of `--spend-transparent`, or none without the option. The
    ///   transparent change policy of `--transparent-change`. An error if `--from-pool none`
    ///   is combined with a pool.
    /// - Side effects: None.
    pub(crate) fn funding_policy(&self) -> anyhow::Result<FundingPolicy> {
        let pools: Vec<ShieldedPool> = self
            .from_pools
            .iter()
            .filter_map(|pool| match pool {
                FromPool::Sapling => Some(ShieldedPool::Sapling),
                FromPool::Orchard => Some(ShieldedPool::Orchard),
                FromPool::Ironwood => Some(ShieldedPool::Ironwood),
                FromPool::None => None,
            })
            .collect();
        let names_none = self.from_pools.contains(&FromPool::None);
        let policy = match (names_none, pools.is_empty()) {
            (true, false) => {
                return Err(anyhow!("--from-pool none cannot be combined with a pool"));
            }
            (true, true) => SpendPolicy::shielded_pools([]),
            (false, true) => SpendPolicy::default(),
            (false, false) => SpendPolicy::shielded_pools(pools),
        }
        .with_note_selection(self.note_selection.into());
        let spend = match self.spend_transparent {
            None => policy,
            Some(SpendTransparent::Legacy) => {
                policy.with_transparent(TransparentSpendPolicy::any_account_addr())
            }
            Some(SpendTransparent::Pq) => {
                policy.with_transparent(TransparentSpendPolicy::any_account_pq_receiver())
            }
            Some(SpendTransparent::Any) => {
                policy.with_transparent(TransparentSpendPolicy::any_account_receiver())
            }
        };
        Ok(FundingPolicy {
            spend,
            transparent_change: self.transparent_change.into(),
        })
    }
}

impl Command {
    pub(crate) async fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;

        let mut db_data =
            open_wallet_db(wallet_dir.as_ref(), params, SystemClock, UnwrapErr(SysRng))?;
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
            split_policy(self.target_note_count, self.min_split_output_value)?,
            ConfirmationsPolicy::default(),
            &self.spend_policy.funding_policy()?,
            None,
        )?;

        // Display the proposal
        print_proposal("Proposal", &proposal, &params);

        Ok(())
    }
}

/// Returns the change-splitting policy of the note-management options.
///
/// - Preconditions: None.
/// - Inputs: `target_note_count` is the number of notes to maintain in the wallet.
///   `min_split_output_value` is the minimum value of a split change output, in zatoshis.
/// - Outputs: the policy, or an error if `target_note_count` is zero or
///   `min_split_output_value` is above the maximum money supply.
/// - Side effects: None.
pub(crate) fn split_policy(
    target_note_count: usize,
    min_split_output_value: u64,
) -> anyhow::Result<SplitPolicy> {
    Ok(SplitPolicy::with_min_output_value(
        NonZeroUsize::new(target_note_count).ok_or(anyhow!("target note count must be nonzero"))?,
        Zatoshis::from_u64(min_split_output_value)?,
    ))
}

/// Proposes a payment with the change strategy and funding policy shared by `wallet propose`,
/// `wallet send`, `wallet pay` and `pczt create`.
pub(crate) fn propose_payment(
    db_data: &mut WalletDb<
        rusqlite::Connection,
        impl Parameters + zip315::Parameters,
        impl Clock,
        impl rand::Rng,
    >,
    account: AccountUuid,
    request: TransactionRequest,
    split_policy: SplitPolicy,
    confirmations_policy: ConfirmationsPolicy,
    funding: &FundingPolicy,
    tx_version: Option<TxVersion>,
) -> anyhow::Result<Proposal<StandardFeeRule, ReceivedNoteId>> {
    let change_strategy = MultiOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Orchard,
        DustOutputPolicy::default(),
        split_policy,
    )
    .with_transparent_change_policy(funding.transparent_change);
    let input_selector = GreedyInputSelector::new();

    let params = db_data.params().clone();
    propose_transfer(
        db_data,
        &params,
        account,
        &input_selector,
        &change_strategy,
        request,
        confirmations_policy,
        &funding.spend,
        MaxTransactionSize::ZIP_273_DEFAULT,
        None,
        tx_version,
    )
    .map_err(|e| proposal_error(e, error::Error::Wallet))
}

/// Proposes to send all the shielded funds of an account, less the fee, to one recipient.
///
/// - Preconditions: None.
/// - Inputs: `db_data` is the wallet database. `account` is the account to spend from.
///   `recipient` is the address to pay, and `memo` is the memo for it. `mode` applies
///   to a note that the wallet cannot spend yet: with [`MaxSpendMode::Everything`], the
///   function returns an error, and with [`MaxSpendMode::MaxSpendable`], it omits the note.
///   `confirmations_policy` is the number of confirmations that a note needs.
/// - Outputs: a proposal that spends the Sapling, Orchard and Ironwood notes of the account and
///   has no change. It omits each note worth no more than the ZIP 317 marginal fee, and each
///   locked note. An error if the wallet is not synced, if the notes do not cover the fee, or
///   if the recipient cannot receive the payment or the memo. If the account has no shielded
///   funds and has transparent funds, the error names `wallet shield`.
/// - Side effects: None.
pub(crate) fn propose_send_max(
    db_data: &mut WalletDb<
        rusqlite::Connection,
        impl Parameters + zip315::Parameters,
        impl Clock,
        impl rand::Rng,
    >,
    account: AccountUuid,
    recipient: ZcashAddress,
    memo: Option<MemoBytes>,
    mode: MaxSpendMode,
    confirmations_policy: ConfirmationsPolicy,
) -> anyhow::Result<Proposal<StandardFeeRule, ReceivedNoteId>> {
    let params = db_data.params().clone();
    propose_send_max_transfer(
        db_data,
        &params,
        account,
        &[
            ShieldedPool::Sapling,
            ShieldedPool::Orchard,
            ShieldedPool::Ironwood,
        ],
        &StandardFeeRule::Zip317,
        recipient,
        memo,
        mode,
        confirmations_policy,
        &LockedInputPolicy::Exclude,
        MaxTransactionSize::ZIP_273_DEFAULT,
        None,
    )
    .map_err(|e| {
        let not_yet_spendable =
            matches!(&e, WalletError::DataSource(SqliteClientError::IneligibleNotes));
        let no_shielded_funds = matches!(
            &e,
            WalletError::InsufficientFunds { available, .. } if *available == Zatoshis::ZERO
        );
        let e = proposal_error(e, error::Error::SendMax);
        // The first error is the one to report, so a failure to read the balance adds nothing.
        let transparent = no_shielded_funds
            .then(|| transparent_funds(db_data, account, confirmations_policy).ok())
            .flatten()
            .filter(|value| *value > Zatoshis::ZERO);
        if let Some(value) = transparent {
            e.context(format!(
                "This command spends shielded funds only. The account has no shielded funds, and {} in transparent funds. Run `wallet shield` first, and send the funds when that transaction has enough confirmations.",
                format_zec(value, params.network_type()),
            ))
        } else if not_yet_spendable {
            e.context(
                "The wallet cannot spend some notes of this account yet. Sync the wallet or wait for more confirmations, or pass --only-spendable to leave these notes in the account.",
            )
        } else {
            e
        }
    })
}

/// Returns the transparent funds of an account that a transaction can spend now.
///
/// - Preconditions: None.
/// - Inputs: `db_data` is the wallet database. `account` is the account. `confirmations_policy` is
///   the number of confirmations that a coin needs.
/// - Outputs: the funds, which include the funds of post-quantum receivers. Zero if the wallet is
///   not synced.
/// - Side effects: None.
fn transparent_funds(
    db_data: &WalletDb<
        rusqlite::Connection,
        impl Parameters + zip315::Parameters,
        impl Clock,
        impl rand::Rng,
    >,
    account: AccountUuid,
    confirmations_policy: ConfirmationsPolicy,
) -> Result<Zatoshis, SqliteClientError> {
    let Some(tip) = db_data.chain_height()? else {
        return Ok(Zatoshis::ZERO);
    };
    Ok(db_data
        .get_transparent_balances(account, (tip + 1).into(), confirmations_policy)?
        .into_values()
        .map(|(_, balance)| balance.spendable_value())
        .sum::<Option<Zatoshis>>()
        .unwrap_or(Zatoshis::ZERO))
}

/// Returns the error to report for a proposal that the wallet backend could not make.
///
/// - Preconditions: None.
/// - Inputs: `e` is the error of the wallet backend. `wrap` is the variant that holds it.
/// - Outputs: the wrapped error. If the recipient has only a post-quantum receiver, which the
///   backend cannot pay before NU8, the error also says so.
/// - Side effects: None.
fn proposal_error(
    e: error::WalletErrorT,
    wrap: fn(error::WalletErrorT) -> error::Error,
) -> anyhow::Error {
    let pq_only = matches!(
        &e,
        WalletError::NoteSelection(GreedyInputSelectorError::UnsupportedAddress(ua))
            if ua.has_zip273() && !ua.has_orchard() && !ua.has_sapling()
    );
    let e = anyhow::Error::from(wrap(e));
    if pq_only {
        e.context(
            "This address can only be paid by a version 7 transaction, which is not valid until NU8 activates.",
        )
    } else {
        e
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;
    use transparent::{address::TransparentAddress, bundle::pq};
    use zcash_address::unified::{Zip273Receiver, Zip273Scheme};
    use zcash_client_backend::{
        data_api::testing::{
            AddressType, TestBuilder, TestState, pool::dsl::TestDsl, sapling::SaplingPoolTester,
        },
        proposal::ProposalError,
        wallet::OvkPolicy,
    };
    use zcash_client_sqlite::testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    };
    use zcash_keys::address::{Address, UnifiedAddress};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{consensus::NetworkUpgrade, local_consensus::LocalNetwork};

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
        let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [0x5a; 32]);
        let address =
            UnifiedAddress::from_zip273_receiver(None, receiver, None, None).encode(&network);
        let request =
            TransactionRequest::from_uri(&format!("zcash:{address}?amount=0.0001")).unwrap();
        let propose = |db: &mut TestDb, version| {
            propose_payment(
                db.db_mut(),
                account.id(),
                request.clone(),
                split_policy(4, 10_000_000).unwrap(),
                ConfirmationsPolicy::default(),
                &FundingPolicy::default(),
                version,
            )
        };

        let error = propose(state.wallet_mut(), None).unwrap_err();
        assert!(error.to_string().contains("not valid until NU8 activates"));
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

    #[test]
    fn nu8_hint_is_only_for_an_address_without_a_shielded_receiver() {
        let network = TestBuilder::DEFAULT_NETWORK;
        let mut state = TestDsl::from(
            TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_block_cache(BlockCache::new())
                .with_network(network)
                .with_account_from_sapling_activation(BlockHash([0; 32])),
        )
        .build::<SaplingPoolTester>();
        state.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60_000));
        state.add_empty_blocks(10);

        let account = state.get_account();
        let orchard = account
            .usk()
            .to_unified_full_viewing_key()
            .orchard()
            .unwrap()
            .address_at(0u32, zip32::Scope::External);
        let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [0x5a; 32]);
        let address = UnifiedAddress::from_zip273_receiver(Some(orchard), receiver, None, None)
            .encode(&network);
        let request =
            TransactionRequest::from_uri(&format!("zcash:{address}?amount=0.0001")).unwrap();
        let mut propose = |version| {
            propose_payment(
                state.wallet_mut().db_mut(),
                account.id(),
                request.clone(),
                split_policy(4, 10_000_000).unwrap(),
                ConfirmationsPolicy::default(),
                &FundingPolicy::default(),
                version,
            )
        };

        // A version 4 transaction cannot pay the Orchard receiver, but a version 5
        // transaction can, before NU8.
        let error = propose(Some(TxVersion::V4)).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<error::Error>(),
            Some(error::Error::Wallet(error::WalletErrorT::NoteSelection(
                GreedyInputSelectorError::UnsupportedAddress(_)
            )))
        ));
        assert!(!error.to_string().contains("NU8"));
        assert!(propose(Some(TxVersion::V5)).is_ok());
    }

    /// Proposes to send all the funds of the account of `state` to a transparent address.
    fn send_max(
        state: &mut TestState<BlockCache, TestDb, LocalNetwork>,
        mode: MaxSpendMode,
    ) -> anyhow::Result<Proposal<StandardFeeRule, ReceivedNoteId>> {
        let account = state.test_account().unwrap().id();
        let recipient = Address::from(TransparentAddress::PublicKeyHash([7; 20]))
            .to_zcash_address(state.network());
        propose_send_max(
            state.wallet_mut().db_mut(),
            account,
            recipient,
            None,
            mode,
            ConfirmationsPolicy::default(),
        )
    }

    /// The amount that the only payment of a proposal pays, and the fee.
    fn payment_and_fee(
        proposal: &Proposal<StandardFeeRule, ReceivedNoteId>,
    ) -> (Zatoshis, Zatoshis) {
        assert_eq!(proposal.steps().len(), 1);
        let step = proposal.steps().first();
        assert!(step.balance().proposed_change().is_empty());
        let amount = step.transaction_request().payments()[&0].amount().unwrap();
        (amount, step.balance().fee_required())
    }

    #[test]
    fn send_max_pays_all_funds_less_the_fee() {
        let mut state = wallet_with_confirmed_notes(&[60_000, 50_000]);
        for mode in [MaxSpendMode::Everything, MaxSpendMode::MaxSpendable] {
            let (amount, fee) = payment_and_fee(&send_max(&mut state, mode).unwrap());
            assert!(fee > Zatoshis::ZERO);
            assert_eq!(amount + fee, Some(Zatoshis::const_from_u64(110_000)));
        }
    }

    #[test]
    fn send_max_leaves_an_unconfirmed_note_only_on_request() {
        let mut state = wallet_with_confirmed_notes(&[60_000]);
        add_note(&mut state, 50_000);

        let error = send_max(&mut state, MaxSpendMode::Everything).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<error::Error>(),
            Some(error::Error::SendMax(_))
        ));
        assert!(error.to_string().contains("--only-spendable"), "{error}");

        let proposal = send_max(&mut state, MaxSpendMode::MaxSpendable).unwrap();
        let (amount, fee) = payment_and_fee(&proposal);
        assert_eq!(amount + fee, Some(Zatoshis::const_from_u64(60_000)));
    }

    #[test]
    fn send_max_names_shield_for_an_account_with_transparent_funds_only() {
        let mut state = wallet_with_confirmed_notes(&[]);
        let error = send_max(&mut state, MaxSpendMode::Everything).unwrap_err();
        assert!(!error.to_string().contains("wallet shield"), "{error}");

        let account = state.test_account().unwrap().id();
        let receivers = state
            .wallet()
            .db()
            .get_transparent_receivers(account, false, false)
            .unwrap();
        let address = receivers.keys().find_map(|receiver| receiver.legacy());
        let (height, _, _) = state.generate_next_block_transparent(
            &[],
            &[(*address.unwrap(), Zatoshis::const_from_u64(70_000))],
        );
        state.scan_cached_blocks(height, 1);
        for _ in 0..10 {
            let (height, _) = state.generate_empty_block();
            state.scan_cached_blocks(height, 1);
        }
        let error = send_max(&mut state, MaxSpendMode::Everything).unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("wallet shield") && text.contains("0.0007"),
            "{text}"
        );
        assert!(matches!(
            error.downcast_ref::<error::Error>(),
            Some(error::Error::SendMax(WalletError::InsufficientFunds { .. }))
        ));
    }

    /// A wallet whose account holds one Sapling note of each value, with ten confirmations.
    fn wallet_with_confirmed_notes(values: &[u64]) -> TestState<BlockCache, TestDb, LocalNetwork> {
        let mut state = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        for value in values {
            add_note(&mut state, *value);
        }
        for _ in 0..10 {
            let (height, _) = state.generate_empty_block();
            state.scan_cached_blocks(height, 1);
        }
        state
    }

    /// Mines a block that pays a Sapling note to the account of `state`, and scans it.
    fn add_note(state: &mut TestState<BlockCache, TestDb, LocalNetwork>, value: u64) {
        let key = state.test_account_sapling().unwrap().clone();
        let (height, _, _) = state.generate_next_block(
            &key,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(value),
        );
        state.scan_cached_blocks(height, 1);
    }
}
