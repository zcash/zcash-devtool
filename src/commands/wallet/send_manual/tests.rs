//! Tests of the `wallet send-manual` core against the `zcash_client_backend` test wallet,
//! with mock provers.

use std::collections::{HashMap, HashSet};

use sapling::{
    prover::mock::{MockOutputProver, MockSpendProver},
    zip32::ExtendedSpendingKey,
};
use secrecy::{ExposeSecret as _, SecretVec};
use transparent::address::TransparentAddress;
use zcash_client_backend::{
    TransferType,
    data_api::{
        Account as _, AccountPurpose, InputSource, WalletRead, WalletWrite as _,
        testing::{AddressType, TestBuilder, TestState},
        wallet::{decrypt_and_store_transaction, input_selection::LockFilter},
    },
    decrypt_transaction,
};
use zcash_client_sqlite::{
    AccountUuid,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_keys::{
    address::{Address, TransparentReceiver},
    keys::{
        UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey,
        transparent::IncomingViewingKey as _,
    },
};
use zcash_primitives::{block::BlockHash, transaction::Transaction};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, NetworkUpgrade},
    local_consensus::LocalNetwork,
    value::Zatoshis,
    zip315::Epoch,
};

use super::{
    Request, deliver,
    error::SendManualError,
    prepare,
    recipient::{plan_output, recipient_for},
    resolve::resolve_inputs,
    spelling::{InputPool, InputRef, OutputPool, OutputSpec},
};

use crate::{seed::Seed, spend_authority::KeyStore};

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

/// Records `tx` in the wallet as `wallet send-manual` does after a broadcast, and checks that
/// the wallet then refuses each input of `req` as spent.
fn record_and_check_inputs_spent(st: &mut State, req: &Request, tx: &Transaction) {
    let params = *st.network();
    deliver::record(&params, st.wallet_mut().db_mut(), tx).unwrap();
    let db = st.wallet().db();
    let target_height = (db.chain_height().unwrap().unwrap() + 1).into();
    for input in &req.inputs {
        assert!(
            matches!(
                resolve_inputs(db, std::slice::from_ref(input), target_height),
                Err(SendManualError::InputNotSpendable(_))
            ),
            "input {input} is still spendable"
        );
    }
}

#[test]
fn outputs_above_the_inputs_are_a_shortfall() {
    let mut st = funded_orchard(60_000);
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 70_000)]);
    let params = *st.network();
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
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
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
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
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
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
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
        Err(SendManualError::AmbiguousChangeAccount)
    ));

    req.change_account = Some(second);
    req.change_pool = Some(OutputPool::Orchard);
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    // 2 Orchard spends and 1 change output: 2 actions; 1 P2PKH output: 1 action.
    // 3 actions * 5 000 = 15 000; change 100 000 - 10 000 - 15 000 = 75 000.
    assert_eq!(prepared.settlement.fee, z(15_000));
    let tx = sign(&st, &prepared);
    assert_eq!(tx.orchard_bundle().unwrap().actions().len(), 2);
    assert_eq!(orchard_value_balance(&tx), 25_000);
    assert_eq!(
        internal_orchard_outputs(&st, &tx, second),
        vec![(z(75_000), internal_orchard_address(&st, second))]
    );
    let first = st.test_account().unwrap().id();
    assert!(internal_orchard_outputs(&st, &tx, first).is_empty());
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn a_seed_that_is_not_the_wallets_is_refused() {
    let mut st = funded_orchard(60_000);
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    let other_seed = KeyStore::from_parts(vec![seed(vec![42; 32])], vec![]);
    assert!(matches!(
        prepared.sign(
            st.wallet().db(),
            &other_seed,
            &MockSpendProver,
            &MockOutputProver
        ),
        Err(SendManualError::SeedNotHeld { .. })
    ));
}

// ZIP 317 arithmetic in the tests below: the test network activates neither NU7 nor the ZIP 2009
// fee reduction, so the marginal fee is 5 000 zatoshis and the minimum is 2 logical actions.
// An Orchard bundle with any spend or output has at least 2 actions; a Sapling bundle with any
// spend or output has at least 2 outputs; one P2PKH output is 1 transparent action.

/// A test wallet on `network` with one account and no notes.
fn wallet_on(network: LocalNetwork) -> State {
    TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

/// The test network with NU6.3 active from the Sapling activation height.
fn nu6_3_network() -> LocalNetwork {
    TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, BlockHeight::from_u32(100_000))
        .unwrap()
}

/// The unspent notes of `account` in `pool`, as input references.
fn shielded_inputs(st: &State, account: AccountUuid, pool: ShieldedPool) -> Vec<InputRef> {
    let db = st.wallet().db();
    let tip = db.chain_height().unwrap().unwrap();
    let notes = db
        .select_unspent_notes(
            account,
            &[pool],
            (tip + 1).into(),
            &[],
            LockFilter::Unfiltered,
        )
        .unwrap();
    match pool {
        ShieldedPool::Sapling => notes
            .sapling()
            .iter()
            .map(|n| InputRef {
                pool: InputPool::Sapling,
                txid: *n.txid(),
                index: u32::from(n.output_index()),
            })
            .collect(),
        ShieldedPool::Orchard => notes
            .orchard()
            .iter()
            .map(|n| InputRef {
                pool: InputPool::Orchard,
                txid: *n.txid(),
                index: u32::from(n.output_index()),
            })
            .collect(),
        ShieldedPool::Ironwood => panic!("the tests spend no Ironwood notes"),
    }
}

fn ufvk_of(st: &State, account: AccountUuid) -> UnifiedFullViewingKey {
    st.wallet()
        .db()
        .get_account(account)
        .unwrap()
        .unwrap()
        .ufvk()
        .unwrap()
        .clone()
}

/// The Orchard outputs of `tx` that `account` decrypts with its internal viewing key, as
/// value and recipient.
fn internal_orchard_outputs(
    st: &State,
    tx: &Transaction,
    account: AccountUuid,
) -> Vec<(Zatoshis, orchard::Address)> {
    let tip = st.wallet().db().chain_height().unwrap();
    let ufvks = HashMap::from([(account, ufvk_of(st, account))]);
    decrypt_transaction(st.network(), None, tip, tx, &ufvks)
        .orchard_outputs()
        .iter()
        .filter(|o| o.transfer_type() == TransferType::AccountInternal)
        .map(|o| {
            let (note, pool) = o.note();
            assert_eq!(*pool, orchard::ValuePool::Orchard);
            (z(note.value().inner()), note.recipient())
        })
        .collect()
}

/// The internal Orchard address at index 0 of `account`.
fn internal_orchard_address(st: &State, account: AccountUuid) -> orchard::Address {
    ufvk_of(st, account)
        .orchard()
        .unwrap()
        .address_at(0u32, zip32::Scope::Internal)
}

/// The keys of a wallet with the test seed and the imported Sapling keys `sapling`.
fn keys(st: &State, sapling: Vec<ExtendedSpendingKey>) -> KeyStore {
    let seed = seed(st.test_seed().unwrap().expose_secret().clone());
    KeyStore::from_parts(vec![seed], sapling)
}

fn seed(bytes: Vec<u8>) -> Seed {
    Seed::from_bytes(SecretVec::new(bytes)).unwrap()
}

fn sign(st: &State, prepared: &super::Prepared<LocalNetwork>) -> Transaction {
    prepared
        .sign(
            st.wallet().db(),
            &keys(st, vec![]),
            &MockSpendProver,
            &MockOutputProver,
        )
        .unwrap()
}

fn orchard_value_balance(tx: &Transaction) -> i64 {
    i64::from(*tx.orchard_bundle().unwrap().value_balance())
}

#[test]
fn orchard_note_with_one_confirmation_pays_and_returns_change() {
    let mut st = funded_orchard(60_000);
    let account = st.test_account().unwrap().id();
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    // 1 Orchard spend and 1 change output: 2 actions; 1 P2PKH output: 1 action.
    // 3 actions * 5 000 = 15 000.
    assert_eq!(prepared.settlement.fee, z(15_000));
    let tx = sign(&st, &prepared);

    let change = internal_orchard_outputs(&st, &tx, account);
    assert_eq!(
        change,
        vec![(z(35_000), internal_orchard_address(&st, account))]
    );
    let paid = tx.transparent_bundle().unwrap().vout()[0].value();
    let fee = orchard_value_balance(&tx) - i64::try_from(paid.into_u64()).unwrap();
    assert_eq!(paid, z(10_000));
    assert_eq!(fee, 15_000);
    // Inputs == outputs + change + fee + ZIP 233 amount.
    let zip233 = req.zip233.into_u64();
    assert_eq!(
        60_000,
        paid.into_u64() + change[0].0.into_u64() + u64::try_from(fee).unwrap() + zip233
    );

    decrypt_and_store_transaction(&params, st.wallet_mut().db_mut(), &tx, None).unwrap();
    assert!(orchard_inputs(&st).iter().all(|i| *i != req.inputs[0]));
}

#[test]
fn sapling_notes_of_both_scopes_build_and_sign() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let account = st.test_account().unwrap().id();
    let dfvk = st.test_account_sapling().unwrap().clone();
    let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, z(60_000));
    st.generate_next_block(&dfvk, AddressType::Internal, z(40_000));
    st.scan_cached_blocks(h, 2);
    let inputs = shielded_inputs(&st, account, ShieldedPool::Sapling);
    assert_eq!(inputs.len(), 2);

    let req = request(inputs.clone(), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    // 2 Sapling spends and 2 Sapling outputs (change and padding): 2 actions; 1 P2PKH output:
    // 1 action. 3 actions * 5 000 = 15 000; change 100 000 - 10 000 - 15 000 = 75 000.
    assert_eq!(prepared.settlement.fee, z(15_000));
    assert_eq!(prepared.settlement.change, Some(z(75_000)));
    let tx = sign(&st, &prepared);
    let sapling = tx.sapling_bundle().unwrap();
    assert_eq!(sapling.shielded_spends().len(), 2);
    assert_eq!(i64::from(*sapling.value_balance()), 25_000);
    assert_eq!(
        tx.transparent_bundle().unwrap().vout()[0].value(),
        z(10_000)
    );

    decrypt_and_store_transaction(&params, st.wallet_mut().db_mut(), &tx, None).unwrap();
    assert!(shielded_inputs(&st, account, ShieldedPool::Sapling).is_empty());
}

#[test]
fn a_legacy_transparent_coin_builds_and_signs() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let account = st.test_account().unwrap().id();
    let taddr = *st
        .wallet()
        .get_last_generated_address_matching(
            account,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    let (h, _, txid) = st.generate_next_block_transparent(&[], &[(taddr, z(100_000))]);
    st.scan_cached_blocks(h, 1);
    let input = InputRef {
        pool: InputPool::Transparent,
        txid,
        index: 0,
    };

    let mut req = request(vec![input.clone()], vec![transparent_output(&st, 10_000)]);
    req.change_pool = Some(OutputPool::Orchard);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    // 1 P2PKH input (150 bytes) and 1 P2PKH output: 1 action; 1 Orchard change output: 2
    // actions. 3 actions * 5 000 = 15 000; change 100 000 - 10 000 - 15 000 = 75 000.
    assert_eq!(prepared.settlement.fee, z(15_000));
    let tx = sign(&st, &prepared);
    let transparent = tx.transparent_bundle().unwrap();
    assert_eq!(transparent.vin().len(), 1);
    assert_eq!(transparent.vout()[0].value(), z(10_000));
    assert_eq!(orchard_value_balance(&tx), -75_000);
    assert_eq!(
        internal_orchard_outputs(&st, &tx, account),
        vec![(z(75_000), internal_orchard_address(&st, account))]
    );

    decrypt_and_store_transaction(&params, st.wallet_mut().db_mut(), &tx, None).unwrap();
    let tip = st.wallet().db().chain_height().unwrap().unwrap();
    assert!(
        st.wallet()
            .db()
            .get_unspent_transparent_output(&input.outpoint(), (tip + 1).into())
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_coin_at_a_standalone_address_needs_the_key_of_the_address() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let account = st.test_account().unwrap().id();
    let secret = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
    let pubkey = secret.public_key();
    let address = TransparentAddress::from_pubkey(&pubkey);
    st.wallet_mut()
        .db_mut()
        .import_standalone_transparent_pubkey(account, pubkey)
        .unwrap();
    let (h, _, txid) = st.generate_next_block_transparent(&[], &[(address, z(100_000))]);
    st.scan_cached_blocks(h, 1);
    let input = InputRef {
        pool: InputPool::Transparent,
        txid,
        index: 0,
    };
    let mut req = request(vec![input.clone()], vec![transparent_output(&st, 10_000)]);
    req.change_pool = Some(OutputPool::Orchard);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    assert_eq!(prepared.legacy_addresses(), HashSet::from([address]));

    let sign = |keys: &KeyStore| {
        prepared.sign(st.wallet().db(), keys, &MockSpendProver, &MockOutputProver)
    };
    assert!(matches!(
        sign(&keys(&st, vec![])),
        Err(SendManualError::TransparentKeyNotHeld(missing)) if missing == input
    ));
    let with_key = keys(&st, vec![]).with_transparent_keys(HashMap::from([(address, secret)]));
    let tx = sign(&with_key).unwrap();
    assert_eq!(tx.transparent_bundle().unwrap().vin().len(), 1);
    assert_eq!(orchard_value_balance(&tx), -75_000);
}

#[test]
fn a_change_address_receives_the_change() {
    let mut st = funded_orchard(60_000);
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let change_address = TransparentAddress::PublicKeyHash([9; 20]);
    req.change_address = Some(Address::Transparent(change_address).encode(st.network()));
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    // 1 Orchard spend: 2 actions; 2 P2PKH outputs: 2 actions. 4 actions * 5 000 = 20 000;
    // change 60 000 - 10 000 - 20 000 = 30 000.
    assert_eq!(prepared.settlement.fee, z(20_000));
    let tx = sign(&st, &prepared);
    let vout = tx.transparent_bundle().unwrap().vout();
    assert_eq!(vout.len(), 2);
    assert_eq!(vout[1].value(), z(30_000));
    assert_eq!(vout[1].recipient_address(), Some(change_address));
    assert_eq!(orchard_value_balance(&tx), 60_000);
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn transparent_change_pays_the_internal_default_address() {
    let mut st = funded_orchard(60_000);
    let account = st.test_account().unwrap().id();
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.change_pool = Some(OutputPool::Transparent);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    // 1 Orchard spend: 2 actions; 2 P2PKH outputs: 2 actions. 4 actions * 5 000 = 20 000;
    // change 60 000 - 10 000 - 20 000 = 30 000.
    assert_eq!(prepared.settlement.fee, z(20_000));
    let tx = sign(&st, &prepared);
    let internal_default = ufvk_of(&st, account)
        .p2pkh()
        .unwrap()
        .derive_internal_ivk()
        .unwrap()
        .default_address()
        .0;
    let vout = tx.transparent_bundle().unwrap().vout();
    assert_eq!(vout.len(), 2);
    assert_eq!(vout[1].value(), z(30_000));
    assert_eq!(vout[1].recipient_address(), Some(internal_default));
    assert_eq!(orchard_value_balance(&tx), 60_000);
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn an_anchor_below_an_input_is_refused() {
    let mut st = funded_orchard(60_000);
    let mined = st.wallet().db().chain_height().unwrap().unwrap();
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.anchor_height = Some(mined - 1);
    let params = *st.network();
    let e = prepare(st.wallet_mut().db_mut(), &params, &[], &req);
    assert!(
        matches!(e, Err(SendManualError::AnchorBelowInput { anchor, .. }) if anchor == mined - 1)
    );
}

#[test]
fn the_default_anchor_is_below_the_target_height() {
    let mut st = funded_orchard(60_000);
    let mined = st.wallet().db().chain_height().unwrap().unwrap();
    for _ in 0..3 {
        let (h, _) = st.generate_empty_block();
        st.scan_cached_blocks(h, 1);
    }
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.target_height = Some(mined + 1);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    assert_eq!(prepared.shape.anchors.orchard.map(|(h, _)| h), Some(mined));
}

#[test]
fn zip317_change_too_small_for_its_own_fee_is_refused() {
    let mut st = funded_orchard(30_000);
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.change_pool = Some(OutputPool::Sapling);
    let params = *st.network();
    // Without change: 1 Orchard spend (2 actions) and 1 P2PKH output (1): 15 000. With Sapling
    // change: 2 more Sapling outputs (change and padding): 25 000. 20 000 remains.
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
        Err(SendManualError::ChangeTooSmall {
            remainder: 20_000,
            fee_with_change: 25_000,
            fee_without_change: 15_000,
        })
    ));
}

#[test]
fn zip317_remainder_equal_to_the_fee_without_change_builds_without_change() {
    let mut st = funded_orchard(25_000);
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.change_pool = Some(OutputPool::Sapling);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    // 1 Orchard spend (2 actions) and 1 P2PKH output (1): 15 000, the whole remainder.
    assert_eq!(prepared.settlement.fee, z(15_000));
    assert_eq!(prepared.settlement.change, None);
    let tx = sign(&st, &prepared);
    assert!(tx.sapling_bundle().is_none());
    assert_eq!(orchard_value_balance(&tx), 25_000);
    assert_eq!(tx.transparent_bundle().unwrap().vout().len(), 1);
}

#[test]
fn explicit_zero_fee_builds_and_signs() {
    let mut st = funded_orchard(60_000);
    let account = st.test_account().unwrap().id();
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.fee = Some(Zatoshis::ZERO);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    let tx = sign(&st, &prepared);
    assert_eq!(orchard_value_balance(&tx), 10_000);
    assert_eq!(
        internal_orchard_outputs(&st, &tx, account),
        vec![(z(50_000), internal_orchard_address(&st, account))]
    );
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn dust_change_builds_signs_and_is_reported() {
    let mut st = funded_orchard(60_000);
    let account = st.test_account().unwrap().id();
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 58_000)]);
    req.fee = Some(z(1_000));
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    assert_eq!(
        prepared.uneconomic_change(),
        Some(super::UneconomicChange {
            change: z(1_000),
            marginal_fee: z(5_000),
        })
    );
    let tx = sign(&st, &prepared);
    assert_eq!(orchard_value_balance(&tx), 59_000);
    assert_eq!(
        internal_orchard_outputs(&st, &tx, account),
        vec![(z(1_000), internal_orchard_address(&st, account))]
    );
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn a_spent_note_of_an_unenhanced_transaction_is_not_spendable() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let fvk = st.test_account_orchard().unwrap().clone();
    let (h, _, nf) = st.generate_next_block(&fvk, AddressType::DefaultExternal, z(60_000));
    st.scan_cached_blocks(h, 1);
    let input = orchard_inputs(&st).remove(0);
    let elsewhere = sapling::zip32::ExtendedSpendingKey::master(&[0xf5; 32])
        .unwrap()
        .to_diversifiable_full_viewing_key()
        .default_address()
        .1;
    let (h, _) = st.generate_next_block_spending(&fvk, (nf, z(60_000)), elsewhere, z(10_000));
    st.scan_cached_blocks(h, 1);
    // Scanning stores neither transaction's raw bytes.
    assert!(
        st.wallet()
            .db()
            .get_transaction(input.txid)
            .unwrap()
            .is_none()
    );

    let req = request(vec![input], vec![transparent_output(&st, 1_000)]);
    let params = *st.network();
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
        Err(SendManualError::InputNotSpendable(_))
    ));
}

#[test]
fn an_address_without_the_prefixed_receiver_is_refused() {
    let st = funded_orchard(60_000);
    let sapling_only = Address::Sapling(Box::new(
        sapling::zip32::ExtendedSpendingKey::master(&[0xf5; 32])
            .unwrap()
            .to_diversifiable_full_viewing_key()
            .default_address()
            .1,
    ))
    .encode(st.network());
    let tip = st.wallet().db().chain_height().unwrap().unwrap();
    assert!(matches!(
        recipient_for(
            st.network(),
            tip + 1,
            Some(OutputPool::Orchard),
            &sapling_only
        ),
        Err(SendManualError::NoReceiverInPool {
            pool: OutputPool::Orchard,
            ..
        })
    ));
}

#[test]
fn a_memo_to_a_transparent_receiver_is_refused() {
    let st = funded_orchard(60_000);
    let tip = st.wallet().db().chain_height().unwrap().unwrap();
    let mut spec = transparent_output(&st, 1_000);
    spec.memo = Some("hello".to_owned());
    assert!(matches!(
        plan_output(st.network(), tip + 1, &spec),
        Err(SendManualError::MemoToTransparent(_))
    ));
}

/// A wallet on the NU6.3 network with one account and one scanned Orchard note.
fn funded_orchard_after_nu6_3(value: u64) -> State {
    let mut st = wallet_on(nu6_3_network());
    fund_orchard(&mut st, value);
    st
}

#[test]
fn after_nu6_3_orchard_change_pairs_with_a_signed_spend() {
    let mut st = funded_orchard_after_nu6_3(60_000);
    let account = st.test_account().unwrap().id();
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    assert_eq!(prepared.shape.orchard_change_account(), Some(account));
    // The spend pairs with a fabricated output and the change with a fabricated spend: 2
    // actions; 1 P2PKH output: 1 action. 3 actions * 5 000 = 15 000.
    assert_eq!(prepared.settlement.fee, z(15_000));
    let tx = sign(&st, &prepared);
    assert_eq!(orchard_value_balance(&tx), 25_000);
    assert_eq!(
        internal_orchard_outputs(&st, &tx, account),
        vec![(z(35_000), internal_orchard_address(&st, account))]
    );
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

/// Funds the test account of `st` with one scanned Orchard note.
///
/// Call this function after the test adds its other accounts. An account added later has an
/// unscanned birthday range, and the wallet then spends no note.
fn fund_orchard(st: &mut State, value: u64) {
    let fvk = st.test_account_orchard().unwrap().clone();
    let (h, _, _) = st.generate_next_block(&fvk, AddressType::DefaultExternal, z(value));
    st.scan_cached_blocks(h, 1);
}

#[test]
fn after_nu6_3_a_change_account_without_inputs_signs_its_change() {
    let mut st = wallet_on(nu6_3_network());
    let (second, _) = st.create_account_from_test_seed("second");
    fund_orchard(&mut st, 60_000);
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.change_account = Some(second);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    let tx = sign(&st, &prepared);
    assert_eq!(orchard_value_balance(&tx), 25_000);
    assert_eq!(
        internal_orchard_outputs(&st, &tx, second),
        vec![(z(35_000), internal_orchard_address(&st, second))]
    );
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn after_nu6_3_a_change_account_without_a_seed_is_refused() {
    let mut st = wallet_on(nu6_3_network());
    let params = *st.network();
    let foreign = UnifiedSpendingKey::from_seed(&params, &[0x11; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    let birthday = st.test_account().unwrap().birthday().clone();
    let imported = st
        .wallet_mut()
        .import_account_ufvk(
            "view only",
            &foreign,
            &birthday,
            AccountPurpose::ViewOnly,
            None,
        )
        .unwrap()
        .id();
    fund_orchard(&mut st, 60_000);
    let mut req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    req.change_account = Some(imported);
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
        Err(SendManualError::ChangeAccountWithoutKey { account }) if account == imported.expose_uuid()
    ));
}

#[test]
fn an_input_of_an_account_without_a_seed_is_refused_before_signing() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let params = *st.network();
    let foreign = UnifiedSpendingKey::from_seed(&params, &[0x11; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    let birthday = st.test_account().unwrap().birthday().clone();
    let imported = st
        .wallet_mut()
        .import_account_ufvk(
            "view only",
            &foreign,
            &birthday,
            AccountPurpose::ViewOnly,
            None,
        )
        .unwrap()
        .id();
    let fvk = foreign.orchard().unwrap().clone();
    let (h, _, _) = st.generate_next_block(&fvk, AddressType::DefaultExternal, z(60_000));
    st.scan_cached_blocks(h, 1);
    let inputs = shielded_inputs(&st, imported, ShieldedPool::Orchard);
    assert_eq!(inputs.len(), 1);
    // `prepare` is the whole of a dry run, which needs no seed.
    let req = request(inputs, vec![transparent_output(&st, 10_000)]);
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &[], &req),
        Err(SendManualError::AccountWithoutKey { account, .. }) if account == imported.expose_uuid()
    ));
}

#[test]
fn a_view_only_account_is_refused_although_the_wallet_holds_its_key() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let params = *st.network();
    let key = ExtendedSpendingKey::master(&[9; 32]).unwrap();
    let usk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).unwrap();
    let view_only = import_as(&mut st, &usk, AccountPurpose::ViewOnly);
    fund_sapling(&mut st, &key, 100_000);
    let req = request(
        shielded_inputs(&st, view_only, ShieldedPool::Sapling),
        vec![transparent_output(&st, 10_000)],
    );
    let viewing_keys = [key.to_diversifiable_full_viewing_key()];
    assert!(matches!(
        prepare(st.wallet_mut().db_mut(), &params, &viewing_keys, &req),
        Err(SendManualError::AccountWithoutKey { account, .. }) if account == view_only.expose_uuid()
    ));
}

/// Imports the viewing key of `usk` as the account of an imported spending key.
fn import(st: &mut State, usk: &UnifiedSpendingKey) -> AccountUuid {
    import_as(st, usk, AccountPurpose::Spending { derivation: None })
}

/// Imports the viewing key of `usk` as an account named "imported".
fn import_as(st: &mut State, usk: &UnifiedSpendingKey, purpose: AccountPurpose) -> AccountUuid {
    let birthday = st.test_account().unwrap().birthday().clone();
    st.wallet_mut()
        .import_account_ufvk(
            "imported",
            &usk.to_unified_full_viewing_key(),
            &birthday,
            purpose,
            None,
        )
        .unwrap()
        .id()
}

/// Mines and scans a Sapling note of `value` zatoshis for `key`.
fn fund_sapling(st: &mut State, key: &ExtendedSpendingKey, value: u64) {
    let viewing_key = key.to_diversifiable_full_viewing_key();
    let (h, _, _) = st.generate_next_block(&viewing_key, AddressType::DefaultExternal, z(value));
    st.scan_cached_blocks(h, 1);
}

#[test]
fn a_wallet_without_a_seed_signs_with_an_imported_sapling_key() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let params = *st.network();
    let key = ExtendedSpendingKey::master(&[9; 32]).unwrap();
    let usk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).unwrap();
    let imported = import(&mut st, &usk);
    fund_sapling(&mut st, &key, 100_000);
    let req = request(
        shielded_inputs(&st, imported, ShieldedPool::Sapling),
        vec![transparent_output(&st, 10_000)],
    );
    let viewing_keys = [key.to_diversifiable_full_viewing_key()];
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &viewing_keys, &req).unwrap();
    assert_eq!(prepared.signing_accounts(), [imported]);
    let tx = prepared
        .sign(
            st.wallet().db(),
            &KeyStore::from_parts(vec![], vec![key]),
            &MockSpendProver,
            &MockOutputProver,
        )
        .unwrap();
    assert_eq!(tx.sapling_bundle().unwrap().shielded_spends().len(), 1);
    assert!(tx.orchard_bundle().is_none());
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn one_transaction_spends_with_the_seed_and_with_an_imported_key() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let params = *st.network();
    let derived = st.test_account().unwrap().id();
    let key = ExtendedSpendingKey::master(&[9; 32]).unwrap();
    let usk = UnifiedSpendingKey::from_parts(None, Some(key.clone()), None).unwrap();
    let imported = import(&mut st, &usk);
    fund_orchard(&mut st, 60_000);
    fund_sapling(&mut st, &key, 100_000);
    let inputs = [
        orchard_inputs(&st),
        shielded_inputs(&st, imported, ShieldedPool::Sapling),
    ]
    .concat();
    assert_eq!(inputs.len(), 2);
    let mut req = request(inputs, vec![transparent_output(&st, 10_000)]);
    req.change_account = Some(derived);
    req.change_pool = Some(OutputPool::Orchard);
    let viewing_keys = [key.to_diversifiable_full_viewing_key()];
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &viewing_keys, &req).unwrap();
    let mut signers = prepared.signing_accounts();
    let mut expected = vec![derived, imported];
    signers.sort_by_key(|account| account.expose_uuid());
    expected.sort_by_key(|account| account.expose_uuid());
    assert_eq!(signers, expected);
    let tx = prepared
        .sign(
            st.wallet().db(),
            &keys(&st, vec![key]),
            &MockSpendProver,
            &MockOutputProver,
        )
        .unwrap();
    assert_eq!(tx.sapling_bundle().unwrap().shielded_spends().len(), 1);
    assert!(orchard_value_balance(&tx) != 0);
    record_and_check_inputs_spent(&mut st, &req, &tx);
}

#[test]
fn an_imported_sapling_key_does_not_spend_an_orchard_note_of_its_account() {
    let mut st = wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK);
    let params = *st.network();
    let usk = UnifiedSpendingKey::from_seed(&params, &[0x11; 32], zip32::AccountId::ZERO).unwrap();
    let imported = import(&mut st, &usk);
    let ufvk = usk.to_unified_full_viewing_key();
    let (h, _, _) = st.generate_next_block(
        ufvk.orchard().unwrap(),
        AddressType::DefaultExternal,
        z(60_000),
    );
    st.scan_cached_blocks(h, 1);
    fund_sapling(&mut st, usk.sapling().unwrap(), 60_000);
    let viewing_keys = [ufvk.sapling().unwrap().clone()];
    let outputs = vec![transparent_output(&st, 10_000)];

    let orchard = shielded_inputs(&st, imported, ShieldedPool::Orchard);
    assert!(matches!(
        prepare(
            st.wallet_mut().db_mut(),
            &params,
            &viewing_keys,
            &request(orchard, outputs.clone())
        ),
        Err(SendManualError::AccountWithoutKey { account, .. }) if account == imported.expose_uuid()
    ));

    let sapling = shielded_inputs(&st, imported, ShieldedPool::Sapling);
    assert!(
        prepare(
            st.wallet_mut().db_mut(),
            &params,
            &viewing_keys,
            &request(sapling, outputs)
        )
        .is_ok()
    );
}

#[test]
fn a_seed_account_is_refused_when_the_wallet_has_no_seed() {
    let mut st = funded_orchard(60_000);
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    assert!(matches!(
        prepared.sign(
            st.wallet().db(),
            &KeyStore::from_parts(vec![], vec![]),
            &MockSpendProver,
            &MockOutputProver
        ),
        Err(SendManualError::SeedNotHeld { .. })
    ));
}

#[test]
fn a_transaction_file_is_never_overwritten() {
    let mut st = funded_orchard(60_000);
    let req = request(orchard_inputs(&st), vec![transparent_output(&st, 10_000)]);
    let params = *st.network();
    let prepared = prepare(st.wallet_mut().db_mut(), &params, &[], &req).unwrap();
    let tx = sign(&st, &prepared);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tx.bin");
    std::fs::write(&path, b"existing").unwrap();
    assert!(matches!(
        deliver::write_transaction(&tx, &path),
        Err(SendManualError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists
    ));
    assert_eq!(std::fs::read(&path).unwrap(), b"existing");

    let fresh = directory.path().join("fresh.bin");
    deliver::write_transaction(&tx, &fresh).unwrap();
    let mut expected = vec![];
    tx.write(&mut expected).unwrap();
    assert_eq!(std::fs::read(&fresh).unwrap(), expected);
}
