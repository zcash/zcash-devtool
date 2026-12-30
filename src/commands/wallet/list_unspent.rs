use clap::Args;
use uuid::Uuid;
use zcash_client_backend::{
    data_api::{
        Account as _, CoinbaseFilter, InputSource, WalletRead,
        wallet::{ConfirmationsPolicy, SpendPurpose, input_selection::LockFilter},
    },
    wallet::WalletTransparentCoin,
};
use zcash_client_sqlite::{AccountUuid, WalletDb, error::SqliteClientError};
use zcash_keys::address::TransparentReceiver;
use zcash_primitives::transaction::TxId;
use zcash_protocol::{ShieldedPool, consensus::Parameters, value::Zatoshis};

use crate::{
    commands::{
        select_account,
        wallet::send_manual::spelling::{InputPool, InputRef},
    },
    config::get_wallet_network,
    data::get_db_paths,
    error,
    ui::format_zec,
};

// Options accepted for the `list-unspent` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The UUID of the account for which to list unspent funds
    account_id: Option<Uuid>,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;

        let (_, db_data) = get_db_paths(wallet_dir);
        let db_data = WalletDb::for_path(db_data, params, (), ())?;
        let account = select_account(&db_data, self.account_id)?;

        let net = params.network_type();
        for (reference, value) in unspent_lines(&db_data, account.id())? {
            println!("{reference}  {}", format_zec(value, net));
        }
        Ok(())
    }
}

/// Lists the unspent notes and coins of an account, each as an input reference with its value.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `account` is the account whose funds to list.
///
/// Outputs: the Sapling, Orchard and Ironwood notes, then the legacy transparent coins, then
/// the PQ coins, each with the input reference that `wallet send-manual --input` accepts. The
/// legacy coins include those at ephemeral (ZIP 320) addresses. Each kind of transparent coin
/// is in order of the displayed transaction id, then of output index. The list includes locked
/// outputs, and shielded notes with any number of confirmations. The wallet returns none of the
/// following, so the list omits them:
/// - each note or coin worth no more than the ZIP 317 marginal fee at the target height;
/// - the transparent coins of unmined transactions;
/// - immature coinbase coins;
/// - PQ coins before NU8 is active at the target height.
///
/// Errors: [`error::WalletErrorT::ScanRequired`] when the wallet knows no chain tip; a wallet
/// error.
///
/// Side effects: None.
pub(crate) fn unspent_lines<DbT>(
    db: &DbT,
    account: AccountUuid,
) -> Result<Vec<(InputRef, Zatoshis)>, anyhow::Error>
where
    DbT: InputSource<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let chain_height = db
        .chain_height()?
        .ok_or(error::Error::Wallet(error::WalletErrorT::ScanRequired))?;
    let target_height = (chain_height + 1).into();

    let notes = db.select_unspent_notes(
        account,
        &[
            ShieldedPool::Sapling,
            ShieldedPool::Orchard,
            ShieldedPool::Ironwood,
        ],
        target_height,
        &[],
        LockFilter::Unfiltered,
    )?;
    let reference = |pool, txid: &TxId, index: u16| InputRef {
        pool,
        txid: *txid,
        index: u32::from(index),
    };
    let mut lines = vec![];
    for note in notes.sapling() {
        lines.push((
            reference(InputPool::Sapling, note.txid(), note.output_index()),
            note.note_value()?,
        ));
    }
    for note in notes.orchard() {
        lines.push((
            reference(InputPool::Orchard, note.txid(), note.output_index()),
            note.note_value()?,
        ));
    }
    for note in notes.ironwood() {
        lines.push((
            reference(InputPool::Ironwood, note.txid(), note.output_index()),
            note.note_value()?,
        ));
    }

    // The account's legacy and PQ receivers, then its ephemeral (ZIP 320) receivers.
    let receivers = db
        .get_transparent_receivers(account, true, true)?
        .into_keys()
        .chain(
            db.get_ephemeral_transparent_receivers(account, u32::MAX, false)?
                .into_keys()
                .map(TransparentReceiver::Legacy),
        )
        .collect::<Vec<_>>();
    let mut coins = db
        .get_spendable_transparent_outputs_for_addresses(
            &receivers,
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Payment,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Unfiltered,
        )?
        .into_iter()
        .map(|output| {
            let is_pq = matches!(output.coin(), WalletTransparentCoin::Pq(_));
            let outpoint = output.outpoint();
            let input = InputRef {
                pool: InputPool::Transparent,
                txid: TxId::from_bytes(*outpoint.hash()),
                index: outpoint.n(),
            };
            (is_pq, input, output.value())
        })
        .collect::<Vec<_>>();
    // The listing shows each txid byte-reversed, so the coins sort by the reversed bytes.
    coins.sort_by_key(|(is_pq, input, _)| {
        let mut displayed_txid = *input.txid.as_ref();
        displayed_txid.reverse();
        (*is_pq, displayed_txid, input.index)
    });
    lines.extend(coins.into_iter().map(|(_, input, value)| (input, value)));
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::wallet::send_manual::{resolve::resolve_inputs, spelling::InputRef};
    use std::collections::HashSet;
    use transparent::address::TransparentAddress;
    use zcash_client_backend::data_api::testing::{
        AddressType, FakeCompactOutput, IronwoodFvk, TestBuilder,
    };
    use zcash_client_sqlite::testing::{BlockCache, db::TestDbFactory};
    use zcash_keys::{address::TransparentReceiver, keys::UnifiedAddressRequest};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        consensus::{BlockHeight, NetworkUpgrade},
        value::Zatoshis,
        zip315::Epoch,
    };

    fn z(v: u64) -> Zatoshis {
        Zatoshis::const_from_u64(v)
    }

    #[test]
    fn each_unspent_line_resolves_as_an_input_reference() {
        // NU6.3 active from the Sapling activation height, so the wallet can receive Ironwood
        // notes.
        let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, BlockHeight::from_u32(100_000))
            .unwrap();
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().unwrap().id();
        let dfvk = st.test_account_sapling().unwrap().clone();
        let fvk = st.test_account_orchard().unwrap().clone();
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
        // Two outputs in each Orchard and Ironwood transaction, and a wallet coin at output 1 of
        // its transaction, so that the listing must name non-zero indices.
        let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, z(10_000));
        st.generate_next_block_multi(&[
            FakeCompactOutput::new(&fvk, AddressType::DefaultExternal, z(20_000)),
            FakeCompactOutput::new(&fvk, AddressType::DefaultExternal, z(21_000)),
        ]);
        let ironwood_fvk = IronwoodFvk(fvk.clone());
        st.generate_next_block_multi(&[
            FakeCompactOutput::new(&ironwood_fvk, AddressType::DefaultExternal, z(30_000)),
            FakeCompactOutput::new(&ironwood_fvk, AddressType::DefaultExternal, z(31_000)),
        ]);
        let foreign = TransparentAddress::PublicKeyHash([7; 20]);
        st.generate_next_block_transparent(&[], &[(foreign, z(1_000)), (taddr, z(40_000))]);
        st.scan_cached_blocks(h, 4);

        let db = st.wallet().db();
        let lines = unspent_lines(db, account).unwrap();
        let pools: Vec<InputPool> = lines.iter().map(|(reference, _)| reference.pool).collect();
        assert_eq!(
            pools,
            vec![
                InputPool::Sapling,
                InputPool::Orchard,
                InputPool::Orchard,
                InputPool::Ironwood,
                InputPool::Ironwood,
                InputPool::Transparent,
            ]
        );
        let listed: HashSet<(InputPool, u32, u64)> = lines
            .iter()
            .map(|(reference, value)| (reference.pool, reference.index, value.into_u64()))
            .collect();
        assert_eq!(
            listed,
            HashSet::from([
                (InputPool::Sapling, 0, 10_000),
                (InputPool::Orchard, 0, 20_000),
                (InputPool::Orchard, 1, 21_000),
                (InputPool::Ironwood, 0, 30_000),
                (InputPool::Ironwood, 1, 31_000),
                (InputPool::Transparent, 1, 40_000),
            ])
        );

        let target_height = (db.chain_height().unwrap().unwrap() + 1).into();
        for (reference, value) in lines {
            let parsed = reference.to_string().parse::<InputRef>().unwrap();
            assert_eq!(parsed, reference);
            let resolved = resolve_inputs(db, std::slice::from_ref(&parsed), target_height)
                .unwrap()
                .remove(0);
            assert_eq!(resolved.input, reference);
            assert_eq!(resolved.account, account);
            assert_eq!(resolved.value, value);
        }
    }
}
