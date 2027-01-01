//! Reads each input that the operator names from the wallet.

use std::collections::HashSet;

use incrementalmerkletree::Position;
use transparent::{
    address::TransparentAddress,
    bundle::{TxOut, pq},
};
use zcash_address::unified::Zip273Receiver;
use zcash_client_backend::{
    data_api::{
        Account as _, InputSource, WalletRead,
        wallet::{ConfirmationsPolicy, SpendPurpose, TargetHeight, input_selection::LockFilter},
    },
    wallet::{Note, WalletTransparentCoin},
};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError};
use zcash_keys::address::TransparentReceiver;
use zcash_protocol::{PoolType, ShieldedPool, consensus::BlockHeight, value::Zatoshis};

use super::{
    error::SendManualError,
    spelling::{InputPool, InputRef},
};

/// What the builder needs to spend one input, apart from keys and witnesses.
#[derive(Clone, Debug)]
pub(crate) enum InputSpend {
    Sapling {
        note: sapling::Note,
        scope: zip32::Scope,
        position: Position,
    },
    Orchard {
        note: orchard::Note,
        position: Position,
    },
    Ironwood {
        note: orchard::Note,
        position: Position,
    },
    Legacy {
        coin: TxOut<Zatoshis>,
        address: TransparentAddress,
    },
    Pq {
        coin: pq::Output<Zatoshis>,
        receiver: Zip273Receiver,
    },
}

/// An input that the wallet holds and can spend at the target height.
#[derive(Clone, Debug)]
pub(crate) struct ResolvedInput {
    pub(crate) input: InputRef,
    pub(crate) account: AccountUuid,
    pub(crate) value: Zatoshis,
    pub(crate) mined_height: Option<BlockHeight>,
    pub(crate) spend: InputSpend,
}

/// Reads each input from the wallet.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet. `inputs` are the operator's input references, in order.
/// `target_height` is the height of the block that the transaction targets.
///
/// Outputs: one resolved input for each reference, in the same order. The function applies no
/// confirmation policy and includes locked outputs. Errors:
/// [`SendManualError::DuplicateInput`] for a reference that appears more than once;
/// [`SendManualError::UnknownInput`] when the wallet has no record of receiving the input;
/// [`SendManualError::InputNotSpendable`] when the wallet records the input but cannot spend
/// it, or when no wallet account owns it; a wallet error, unchanged.
///
/// Side effects: None.
pub(crate) fn resolve_inputs<DbT>(
    db: &DbT,
    inputs: &[InputRef],
    target_height: TargetHeight,
) -> Result<Vec<ResolvedInput>, SendManualError>
where
    DbT: InputSource<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let mut seen = HashSet::new();
    inputs
        .iter()
        .map(|input| {
            if !seen.insert(input.clone()) {
                return Err(SendManualError::DuplicateInput(input.clone()));
            }
            match shielded_pool(input.pool) {
                Some(pool) => resolve_shielded(db, input, pool, target_height),
                None => resolve_transparent(db, input, target_height),
            }
        })
        .collect()
}

/// Returns the shielded pool of an input pool.
///
/// Preconditions: None.
///
/// Inputs: `pool` is the pool of an input reference.
///
/// Outputs: the shielded pool, or `None` for a transparent input.
///
/// Side effects: None.
fn shielded_pool(pool: InputPool) -> Option<ShieldedPool> {
    match pool {
        InputPool::Sapling => Some(ShieldedPool::Sapling),
        InputPool::Orchard => Some(ShieldedPool::Orchard),
        InputPool::Ironwood => Some(ShieldedPool::Ironwood),
        InputPool::Transparent => None,
    }
}

/// Explains why the wallet did not return an input as spendable.
///
/// Preconditions: the wallet returned no spendable output for `input` at `target_height`.
///
/// Inputs: `db` is the wallet; `input` is the operator's input reference; `target_height` is
/// the height of the block that the transaction targets.
///
/// Outputs: [`SendManualError::InputNotSpendable`] when the wallet records receiving the output
/// that `input` names, whether or not the wallet stores the raw transaction;
/// [`SendManualError::UnknownInput`] otherwise; a wallet error, unchanged.
///
/// Side effects: None.
fn missing_input<DbT>(db: &DbT, input: &InputRef, target_height: TargetHeight) -> SendManualError
where
    DbT: WalletRead<Error = SqliteClientError>,
{
    // An input reference names legacy and post-quantum coins alike as transparent.
    let in_input_pool = |pool| match (shielded_pool(input.pool), pool) {
        (Some(expected), PoolType::Shielded(actual)) => expected == actual,
        (None, PoolType::Transparent(_)) => true,
        (Some(_), PoolType::Transparent(_)) | (None, PoolType::Shielded(_)) => false,
    };
    // The confirmations policy and spend purpose affect only the confirmation counts, which
    // this check does not read.
    match db.get_received_outputs(
        input.txid,
        target_height,
        ConfirmationsPolicy::MIN,
        SpendPurpose::Payment,
    ) {
        Ok(outputs)
            if outputs.iter().any(|o| {
                in_input_pool(o.pool_type())
                    && u32::try_from(o.output_index()).is_ok_and(|i| i == input.index)
            }) =>
        {
            SendManualError::InputNotSpendable(input.clone())
        }
        Ok(_) => SendManualError::UnknownInput(input.clone()),
        Err(e) => SendManualError::from(e),
    }
}

/// Reads one shielded input from the wallet.
///
/// Preconditions: `pool` is the shielded pool of `input`.
///
/// Inputs: `db` is the wallet; `input` is the operator's input reference; `target_height` is
/// the height of the block that the transaction targets.
///
/// Outputs: the resolved input. Errors: those of [`missing_input`] when the wallet returns no
/// spendable note; [`SendManualError::InputNotSpendable`] when no account's full viewing key
/// owns the note; [`SendManualError::ValueOverflow`] for a note value above the maximum
/// supply; a wallet error, unchanged.
///
/// Side effects: None.
fn resolve_shielded<DbT>(
    db: &DbT,
    input: &InputRef,
    pool: ShieldedPool,
    target_height: TargetHeight,
) -> Result<ResolvedInput, SendManualError>
where
    DbT: InputSource<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let received = db
        .get_spendable_note(
            &input.txid,
            pool,
            input.index,
            target_height,
            LockFilter::Unfiltered,
        )?
        .ok_or_else(|| missing_input(db, input, target_height))?;
    let account = note_owner(db, received.note())?
        .ok_or_else(|| SendManualError::InputNotSpendable(input.clone()))?;
    let position = received.note_commitment_tree_position();
    let raw_value = match received.note() {
        Note::Sapling(note) => note.value().inner(),
        Note::Orchard { note, .. } => note.value().inner(),
    };
    let spend = match received.note() {
        Note::Sapling(note) => InputSpend::Sapling {
            note: note.clone(),
            scope: received.spending_key_scope(),
            position,
        },
        Note::Orchard {
            note,
            pool: orchard::ValuePool::Orchard,
        } => InputSpend::Orchard {
            note: *note,
            position,
        },
        Note::Orchard {
            note,
            pool: orchard::ValuePool::Ironwood,
        } => InputSpend::Ironwood {
            note: *note,
            position,
        },
    };
    Ok(ResolvedInput {
        input: input.clone(),
        account,
        value: Zatoshis::from_u64(raw_value).map_err(|_| SendManualError::ValueOverflow)?,
        mined_height: received.mined_height(),
        spend,
    })
}

/// Finds the account that owns a note.
///
/// Preconditions: None.
///
/// Inputs: `db` is the wallet; `note` is a received note.
///
/// Outputs: the first account whose full viewing key owns the recipient address of `note`, or
/// `None` when no account's key does. Errors: a wallet error, unchanged.
///
/// Side effects: None.
fn note_owner<DbT>(db: &DbT, note: &Note) -> Result<Option<AccountUuid>, SendManualError>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    for id in db.get_account_ids()? {
        let Some(ufvk) = db.get_account(id)?.and_then(|a| a.ufvk().cloned()) else {
            continue;
        };
        let owns = match note {
            Note::Sapling(note) => ufvk
                .sapling()
                .is_some_and(|dfvk| dfvk.decrypt_diversifier(&note.recipient()).is_some()),
            Note::Orchard { note, .. } => ufvk
                .orchard()
                .is_some_and(|fvk| fvk.scope_for_address(&note.recipient()).is_some()),
        };
        if owns {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Reads one transparent input from the wallet.
///
/// Preconditions: `input` names a transparent output.
///
/// Inputs: `db` is the wallet; `input` is the operator's input reference; `target_height` is
/// the height of the block that the transaction targets.
///
/// Outputs: the resolved input. Errors: those of [`missing_input`] when the wallet returns no
/// unspent output; [`SendManualError::InputNotSpendable`] when no account received the output;
/// [`SendManualError::UnsupportedTransparentInput`] for a PQ coin at a legacy receiver; a
/// wallet error, unchanged.
///
/// Side effects: None.
fn resolve_transparent<DbT>(
    db: &DbT,
    input: &InputRef,
    target_height: TargetHeight,
) -> Result<ResolvedInput, SendManualError>
where
    DbT: InputSource<AccountId = AccountUuid, Error = SqliteClientError>
        + WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let output = db
        .get_unspent_transparent_output(&input.outpoint(), target_height)?
        .ok_or_else(|| missing_input(db, input, target_height))?;
    let account = *output
        .recipient_account()
        .ok_or_else(|| SendManualError::InputNotSpendable(input.clone()))?;
    let spend = match (output.coin(), output.recipient()) {
        (WalletTransparentCoin::Legacy(coin), _) => InputSpend::Legacy {
            coin: coin.clone(),
            address: *output.recipient_address(),
        },
        (WalletTransparentCoin::Pq(coin), TransparentReceiver::Zip273(receiver)) => {
            InputSpend::Pq {
                coin: coin.clone(),
                receiver,
            }
        }
        (WalletTransparentCoin::Pq(_), TransparentReceiver::Legacy(_)) => {
            return Err(SendManualError::UnsupportedTransparentInput(input.clone()));
        }
    };
    Ok(ResolvedInput {
        input: input.clone(),
        account,
        value: output.value(),
        mined_height: output.mined_height(),
        spend,
    })
}
