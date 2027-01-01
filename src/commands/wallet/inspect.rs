use anyhow::anyhow;
use clap::Args;

use zcash_address::{
    ToAddress, ZcashAddress,
    unified::{self, Encoding},
};
use zcash_client_backend::{
    TransferType,
    data_api::{DecryptedTransaction, WalletRead},
    decrypt_transaction,
};
use zcash_client_sqlite::AccountUuid;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::{
    ShieldedPool,
    consensus::{NetworkType, Parameters},
    memo::MemoBytes,
};

use crate::{
    commands::inspect::{
        inspect_held_transaction,
        transaction::{render_memo, render_value},
    },
    config::get_wallet_network,
    wallet_db::open_wallet_db,
};

// Options accepted for the `inspect` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// The transaction to inspect, as the hexadecimal txid that block explorers,
    /// node RPCs, and this tool display.
    ///
    /// The transaction is read from the wallet database; no network requests are
    /// made, so the wallet must already hold it.
    #[arg(value_parser = TxId::from_hex)]
    txid: TxId,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = get_wallet_network(wallet_dir.as_ref())?;
        let db_data = open_wallet_db(wallet_dir.as_ref(), params, (), ())?;

        let txid = self.txid;
        let tx = db_data.get_transaction(txid)?.ok_or_else(|| {
            anyhow!(
                "The wallet does not contain the transaction {txid}. To fetch and store it, run \
                 `wallet enhance --txid {txid}`."
            )
        })?;
        let mined_height = db_data.get_tx_height(txid)?;

        // Trial-decrypt with every viewing key the wallet holds. This borrows the
        // transaction, which the structural report below consumes, so the report of
        // what the wallet can see is rendered first and printed afterwards.
        let ufvks = db_data.get_unified_full_viewing_keys()?;
        let wallet_view = {
            let decrypted =
                decrypt_transaction(&params, mined_height, db_data.chain_height()?, &tx, &ufvks);
            let outputs = wallet_outputs(params.network_type(), &decrypted);
            render_wallet_view(ufvks.is_empty(), &outputs)
        };

        inspect_held_transaction(tx, params, mined_height, |txid| {
            db_data.get_transaction(txid)
        })?;

        for line in wallet_view {
            eprintln!("{line}");
        }

        Ok(())
    }
}

/// A shielded output of the inspected transaction that the wallet's own viewing keys
/// can decrypt.
struct WalletOutput {
    pool: ShieldedPool,
    index: usize,
    account: AccountUuid,
    transfer_type: TransferType,
    recipient: ZcashAddress,
    value: u64,
    memo: MemoBytes,
}

impl WalletOutput {
    /// Describes the relationship between the output and the wallet.
    fn transfer_description(&self) -> &'static str {
        match self.transfer_type {
            TransferType::Incoming => "received by the wallet",
            TransferType::AccountInternal => "internal to the account",
            TransferType::WalletInternal => "internal to the wallet",
            TransferType::Outgoing => "sent by the wallet",
        }
    }
}

/// Renders a single-receiver unified address for the recipient of an Orchard-shaped
/// note. Ironwood notes are sent to Orchard receivers, so both pools render alike.
fn orchard_recipient(network: NetworkType, note: &orchard::Note) -> ZcashAddress {
    ZcashAddress::from_unified(
        network,
        unified::Address::try_from_items(
            unified::Revision::R0,
            vec![unified::Uitem::Data(unified::Receiver::Orchard(
                note.recipient().to_raw_address_bytes(),
            ))],
        )
        .expect("a single Orchard receiver is a valid unified address"),
    )
}

/// Collects the outputs the wallet can decrypt, in pool order.
fn wallet_outputs(
    network: NetworkType,
    decrypted: &DecryptedTransaction<'_, Transaction, AccountUuid>,
) -> Vec<WalletOutput> {
    let sapling = decrypted
        .sapling_outputs()
        .iter()
        .map(|output| WalletOutput {
            pool: output.value_pool(),
            index: output.index(),
            account: *output.account(),
            transfer_type: output.transfer_type(),
            recipient: ZcashAddress::from_sapling(network, output.note().recipient().to_bytes()),
            value: output.note_value().into_u64(),
            memo: output.memo().clone(),
        });

    let orchard_family = decrypted
        .orchard_outputs()
        .iter()
        .chain(decrypted.ironwood_outputs())
        .map(|output| {
            let (note, _) = output.note();
            WalletOutput {
                pool: output.value_pool(),
                index: output.index(),
                account: *output.account(),
                transfer_type: output.transfer_type(),
                recipient: orchard_recipient(network, note),
                value: note.value().inner(),
                memo: output.memo().clone(),
            }
        });

    sapling.chain(orchard_family).collect()
}

/// Renders what the wallet's own keys reveal about the transaction, in the style of
/// the structural report that precedes it.
fn render_wallet_view(no_viewing_keys: bool, outputs: &[WalletOutput]) -> Vec<String> {
    let mut lines = vec![match outputs.len() {
        0 if no_viewing_keys => {
            " - The wallet holds no full viewing keys, so it can decrypt nothing.".to_string()
        }
        0 => " - No shielded output is decryptable with the wallet's viewing keys".to_string(),
        n => format!(" - {n} shielded output(s) decryptable with the wallet's viewing keys"),
    }];

    for output in outputs {
        lines.push(format!(
            "   - {:?} output {} ({})",
            output.pool,
            output.index,
            output.transfer_description(),
        ));
        lines.push(format!("     - Account: {}", output.account.expose_uuid()));
        lines.push(format!("     - {}", output.recipient));
        lines.push(format!("     - {}", render_value(output.value)));
        lines.push(format!("     - {}", render_memo(output.memo.clone())));
    }

    lines
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn sample_output(memo: MemoBytes) -> WalletOutput {
        WalletOutput {
            pool: ShieldedPool::Orchard,
            index: 2,
            account: AccountUuid::from_uuid(Uuid::from_u128(1)),
            transfer_type: TransferType::Incoming,
            recipient: ZcashAddress::from_sapling(NetworkType::Test, [0; 43]),
            value: 1_0000_0000,
            memo,
        }
    }

    /// Each transfer type reads as its own phrase; a wrong arm here would tell the
    /// operator a payment was a receipt or the reverse.
    #[test]
    fn every_transfer_type_has_its_own_phrasing() {
        for (transfer_type, phrase) in [
            (TransferType::Incoming, "received by the wallet"),
            (TransferType::AccountInternal, "internal to the account"),
            (TransferType::WalletInternal, "internal to the wallet"),
            (TransferType::Outgoing, "sent by the wallet"),
        ] {
            let output = WalletOutput {
                transfer_type,
                ..sample_output(MemoBytes::empty())
            };
            assert_eq!(output.transfer_description(), phrase);
        }
    }

    /// An empty report must say why nothing was decrypted: a wallet with no full
    /// viewing keys cannot see a transaction it nonetheless stores.
    #[test]
    fn render_wallet_view_distinguishes_no_keys_from_no_matches() {
        assert_eq!(
            render_wallet_view(true, &[]),
            vec![" - The wallet holds no full viewing keys, so it can decrypt nothing."],
        );
        assert_eq!(
            render_wallet_view(false, &[]),
            vec![" - No shielded output is decryptable with the wallet's viewing keys"],
        );
    }

    #[test]
    fn render_wallet_view_reports_each_decrypted_output() {
        let memo = MemoBytes::from_bytes(b"thanks").expect("a short memo fits");
        let output = sample_output(memo);
        let recipient = output.recipient.to_string();

        assert_eq!(
            render_wallet_view(false, &[output]),
            vec![
                " - 1 shielded output(s) decryptable with the wallet's viewing keys".to_string(),
                "   - Orchard output 2 (received by the wallet)".to_string(),
                "     - Account: 00000000-0000-0000-0000-000000000001".to_string(),
                format!("     - {recipient}"),
                "     - 100000000 zatoshis (1 ZEC)".to_string(),
                "     - Text memo: 'thanks'".to_string(),
            ],
        );
    }

    /// A transaction the wallet sent carries no memo on its outgoing outputs.
    #[test]
    fn render_wallet_view_reports_an_absent_memo() {
        let output = sample_output(MemoBytes::empty());
        assert_eq!(
            render_wallet_view(false, &[output])
                .last()
                .map(String::as_str),
            Some("     - No memo"),
        );
    }
}
