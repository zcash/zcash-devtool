//! Tests of the `wallet send-manual` core against the `zcash_client_backend` test wallet,
//! with mock provers.

use sapling::prover::mock::{MockOutputProver, MockSpendProver};
use secrecy::ExposeSecret as _;
use transparent::address::TransparentAddress;
use zcash_client_backend::data_api::{
    Account as _, InputSource, WalletRead,
    testing::{AddressType, TestBuilder, TestState},
    wallet::{decrypt_and_store_transaction, input_selection::LockFilter},
};
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_keys::address::Address;
use zcash_primitives::block::BlockHash;
use zcash_protocol::{ShieldedPool, local_consensus::LocalNetwork, value::Zatoshis};

use super::{
    Request,
    error::SendManualError,
    prepare,
    spelling::{InputPool, InputRef, OutputPool, OutputSpec},
};

type State = TestState<BlockCache, TestDb, LocalNetwork>;

fn z(v: u64) -> Zatoshis {
    Zatoshis::from_u64(v).unwrap()
}

/// A test wallet with one account and one scanned Orchard note of `value` zatoshis.
fn funded_orchard(value: u64) -> State {
    let mut st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let fvk = st.test_account_orchard().unwrap().clone();
    let (h, _, _) = st.generate_next_block(&fvk, AddressType::DefaultExternal, z(value));
    st.scan_cached_blocks(h, 1);
    st
}

fn orchard_inputs(st: &State) -> Vec<InputRef> {
    let db = st.wallet().db();
    let account = st.test_account().unwrap().id();
    let tip = db.chain_height().unwrap().unwrap();
    db.select_unspent_notes(
        account,
        &[ShieldedPool::Orchard],
        (tip + 1).into(),
        &[],
        LockFilter::Unfiltered,
    )
    .unwrap()
    .orchard()
    .iter()
    .map(|n| InputRef {
        pool: InputPool::Orchard,
        txid: *n.txid(),
        index: u32::from(n.output_index()),
    })
    .collect()
}

fn transparent_output(st: &State, value: u64) -> OutputSpec {
    OutputSpec {
        pool: None,
        address: Address::Transparent(TransparentAddress::PublicKeyHash([7; 20]))
            .encode(st.network()),
        value: z(value),
        memo: None,
    }
}

fn request(inputs: Vec<InputRef>, outputs: Vec<OutputSpec>) -> Request {
    Request {
        inputs,
        outputs,
        change_pool: None,
        change_account: None,
        change_address: None,
        fee: None,
        anchor_height: None,
        target_height: None,
        expiry_height: None,
        tx_version: None,
        zip233: Zatoshis::ZERO,
    }
}

#[test]
fn orchard_note_with_one_confirmation_pays_and_returns_change() {
    let mut st = funded_orchard(60_000);
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &req).unwrap();
    let fee = prepared.settlement.fee;
    assert_eq!(
        prepared.settlement.change,
        Some(z(60_000 - 10_000 - fee.into_u64()))
    );

    let seed = secrecy::SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
    let tx = prepared
        .sign(st.wallet().db(), &seed, &MockSpendProver, &MockOutputProver)
        .unwrap();
    let orchard_balance = i64::from(*tx.orchard_bundle().unwrap().value_balance());
    assert_eq!(
        orchard_balance,
        10_000 + i64::try_from(fee.into_u64()).unwrap()
    );
    assert_eq!(
        tx.transparent_bundle().unwrap().vout()[0].value(),
        z(10_000)
    );

    decrypt_and_store_transaction(&params, st.wallet_mut().db_mut(), &tx, None).unwrap();
    assert!(orchard_inputs(&st).iter().all(|i| *i != req.inputs[0]));
}

#[test]
fn explicit_zero_fee_puts_the_whole_remainder_in_change() {
    let mut st = funded_orchard(60_000);
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.fee = Some(Zatoshis::ZERO);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &req).unwrap();
    assert_eq!(prepared.settlement.change, Some(z(50_000)));
}

#[test]
fn dust_change_is_still_created() {
    let mut st = funded_orchard(60_000);
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 58_000)]);
    req.fee = Some(z(1_000));
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &req).unwrap();
    assert_eq!(prepared.settlement.change, Some(z(1_000)));
}

#[test]
fn outputs_above_the_inputs_are_a_shortfall() {
    let mut st = funded_orchard(60_000);
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 70_000)]);
    let params = *st.network();
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &req),
        Err(SendManualError::Shortfall { .. })
    ));
}

#[test]
fn a_repeated_input_is_refused() {
    let mut st = funded_orchard(60_000);
    let input = orchard_inputs(&st).remove(0);
    let req = request(
        vec![input.clone(), input],
        vec![transparent_output(&st, 1_000)],
    );
    let params = *st.network();
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &req),
        Err(SendManualError::DuplicateInput(_))
    ));
}

#[test]
fn an_input_of_an_unknown_transaction_is_refused() {
    let mut st = funded_orchard(60_000);
    let input = InputRef {
        pool: InputPool::Orchard,
        txid: zcash_primitives::transaction::TxId::from_bytes([9; 32]),
        index: 0,
    };
    let req = request(vec![input], vec![transparent_output(&st, 1_000)]);
    let params = *st.network();
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &req),
        Err(SendManualError::UnknownInput(_))
    ));
}

#[test]
fn inputs_of_two_accounts_need_a_change_account() {
    let mut st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let (second, second_usk) = st.create_account_from_test_seed("second");
    let first_fvk = st.test_account_orchard().unwrap().clone();
    let second_fvk = second_usk
        .to_unified_full_viewing_key()
        .orchard()
        .unwrap()
        .clone();
    let (h, _, _) = st.generate_next_block(&first_fvk, AddressType::DefaultExternal, z(60_000));
    st.generate_next_block(&second_fvk, AddressType::DefaultExternal, z(40_000));
    st.scan_cached_blocks(h, 2);

    let db = st.wallet().db();
    let tip = db.chain_height().unwrap().unwrap();
    let mut inputs = vec![];
    for account in [st.test_account().unwrap().id(), second] {
        for n in db
            .select_unspent_notes(
                account,
                &[ShieldedPool::Orchard],
                (tip + 1).into(),
                &[],
                LockFilter::Unfiltered,
            )
            .unwrap()
            .orchard()
        {
            inputs.push(InputRef {
                pool: InputPool::Orchard,
                txid: *n.txid(),
                index: u32::from(n.output_index()),
            });
        }
    }
    let params = *st.network();
    let mut req = request(inputs, vec![transparent_output(&st, 10_000)]);
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &req),
        Err(SendManualError::AmbiguousChangeAccount)
    ));

    req.change_account = Some(second);
    req.change_pool = Some(OutputPool::Orchard);
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &req).unwrap();
    let seed = secrecy::SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
    prepared
        .sign(st.wallet().db(), &seed, &MockSpendProver, &MockOutputProver)
        .unwrap();
}

#[test]
fn a_seed_that_is_not_the_wallets_is_refused() {
    let mut st = funded_orchard(60_000);
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &req).unwrap();
    let other_seed = secrecy::SecretVec::new(vec![42u8; 32]);
    assert!(matches!(
        prepared.sign(
            st.wallet().db(),
            &other_seed,
            &MockSpendProver,
            &MockOutputProver
        ),
        Err(SendManualError::SeedMismatch { .. })
    ));
}
