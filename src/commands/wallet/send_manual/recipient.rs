//! The recipient of each output and of the change output.

use std::collections::BTreeSet;

use transparent::address::TransparentAddress;
use zcash_address::{ZcashAddress, unified::Zip273Receiver};
use zcash_client_backend::data_api::{Account as _, WalletRead};
use zcash_client_sqlite::{AccountUuid, error::SqliteClientError};
use zcash_keys::{
    address::{Address, TransparentReceiver},
    keys::{transparent::IncomingViewingKey as _, zip273::public_key_receiver},
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    memo::{Memo, MemoBytes},
};

use super::{
    error::SendManualError,
    resolve::ResolvedInput,
    spelling::{InputPool, OutputPool, OutputSpec},
};

/// A receiver that an output pays, and the bundle that contains the output.
#[derive(Clone, Debug)]
pub(crate) enum Recipient {
    Sapling(sapling::PaymentAddress),
    Orchard(orchard::Address),
    Ironwood(orchard::Address),
    Transparent(TransparentAddress),
    Pq(Zip273Receiver),
}

impl Recipient {
    /// Returns the pool that an output to this recipient pays into.
    pub(crate) fn pool(&self) -> OutputPool {
        match self {
            Self::Sapling(_) => OutputPool::Sapling,
            Self::Orchard(_) => OutputPool::Orchard,
            Self::Ironwood(_) => OutputPool::Ironwood,
            Self::Transparent(_) => OutputPool::Transparent,
            Self::Pq(_) => OutputPool::Pq,
        }
    }
}

/// One output, with its recipient chosen and its memo encoded.
#[derive(Clone, Debug)]
pub(crate) struct PlannedOutput {
    pub(crate) spec: OutputSpec,
    pub(crate) recipient: Recipient,
    pub(crate) memo: MemoBytes,
}

/// Chooses the receiver of `address` that an output pays.
///
/// Preconditions: None.
///
/// Inputs: `params` and `target_height` give the network and the target block. `pool` is the
/// operator's `<pool>@` prefix, or `None`. `address` is the encoded address.
///
/// Outputs: the recipient. Without `pool`, the recipient is the first receiver of a Unified
/// Address in this order: Orchard (in the Ironwood bundle when NU6.3 is active at
/// `target_height`, otherwise in the Orchard bundle), Sapling, PQ, legacy transparent. A TEX
/// address is paid as its P2PKH address. Errors: [`SendManualError::InvalidAddress`],
/// [`SendManualError::WrongNetwork`], [`SendManualError::NoReceiverInPool`] when the address
/// has no receiver for `pool`, and [`SendManualError::NoUsableReceiver`] when `pool` is `None`
/// and the Unified Address has none of those receivers.
///
/// Side effects: None.
pub(crate) fn recipient_for<P: Parameters>(
    params: &P,
    target_height: BlockHeight,
    pool: Option<OutputPool>,
    address: &str,
) -> Result<Recipient, SendManualError> {
    let decoded = ZcashAddress::try_from_encoded(address)
        .map_err(|_| SendManualError::InvalidAddress(address.to_owned()))?
        .convert_if_network::<Address>(params.network_type())
        .map_err(|_| SendManualError::WrongNetwork(address.to_owned()))?;
    let ironwood_active = params.is_nu_active(NetworkUpgrade::Nu6_3, target_height);
    let missing = |pool| SendManualError::NoReceiverInPool {
        address: address.to_owned(),
        pool,
    };
    match decoded {
        Address::Sapling(pa) => match pool {
            None | Some(OutputPool::Sapling) => Ok(Recipient::Sapling(*pa)),
            Some(other) => Err(missing(other)),
        },
        Address::Transparent(t) => match pool {
            None | Some(OutputPool::Transparent) => Ok(Recipient::Transparent(t)),
            Some(other) => Err(missing(other)),
        },
        Address::Tex(hash) => match pool {
            None | Some(OutputPool::Transparent) => Ok(Recipient::Transparent(
                TransparentAddress::PublicKeyHash(hash),
            )),
            Some(other) => Err(missing(other)),
        },
        Address::Unified(ua) => {
            let orchard = ua.orchard().copied();
            let legacy = ua
                .transparent()
                .and_then(TransparentReceiver::legacy)
                .copied();
            match pool {
                Some(OutputPool::Orchard) => orchard.map(Recipient::Orchard),
                Some(OutputPool::Ironwood) => orchard.map(Recipient::Ironwood),
                Some(OutputPool::Sapling) => ua.sapling().copied().map(Recipient::Sapling),
                Some(OutputPool::Pq) => ua.zip273().copied().map(Recipient::Pq),
                Some(OutputPool::Transparent) => legacy.map(Recipient::Transparent),
                None => orchard
                    .map(|a| {
                        if ironwood_active {
                            Recipient::Ironwood(a)
                        } else {
                            Recipient::Orchard(a)
                        }
                    })
                    .or_else(|| ua.sapling().copied().map(Recipient::Sapling))
                    .or_else(|| ua.zip273().copied().map(Recipient::Pq))
                    .or_else(|| legacy.map(Recipient::Transparent)),
            }
            .ok_or_else(|| match pool {
                Some(pool) => missing(pool),
                None => SendManualError::NoUsableReceiver(address.to_owned()),
            })
        }
    }
}

/// Chooses the recipient and encodes the memo of one output.
///
/// Preconditions: None.
///
/// Inputs: `params` and `target_height` give the network and the target block; `spec` is the
/// operator's output.
///
/// Outputs: the planned output. Errors: those of [`recipient_for`];
/// [`SendManualError::MemoToTransparent`] for a memo on a transparent or PQ output;
/// [`SendManualError::InvalidMemo`] for a memo longer than 512 bytes.
///
/// Side effects: None.
pub(crate) fn plan_output<P: Parameters>(
    params: &P,
    target_height: BlockHeight,
    spec: &OutputSpec,
) -> Result<PlannedOutput, SendManualError> {
    let recipient = recipient_for(params, target_height, spec.pool, &spec.address)?;
    let memo = match (&spec.memo, &recipient) {
        (None, _) => MemoBytes::empty(),
        (Some(_), Recipient::Transparent(_) | Recipient::Pq(_)) => {
            return Err(SendManualError::MemoToTransparent(spec.clone()));
        }
        (Some(text), _) => text
            .parse::<Memo>()
            .map(MemoBytes::from)
            .map_err(|_| SendManualError::InvalidMemo(spec.clone()))?,
    };
    Ok(PlannedOutput {
        spec: spec.clone(),
        recipient,
        memo,
    })
}

/// Chooses the change pool from the pools of the inputs.
///
/// Preconditions: None.
///
/// Inputs: `inputs` are the resolved inputs.
///
/// Outputs: the shielded pool of the inputs when they come from exactly one shielded pool.
/// Transparent inputs do not count. Errors: [`SendManualError::AmbiguousChangePool`] otherwise.
///
/// Side effects: None.
pub(crate) fn default_change_pool(inputs: &[ResolvedInput]) -> Result<OutputPool, SendManualError> {
    let pools: BTreeSet<_> = inputs
        .iter()
        .filter_map(|i| match i.input.pool {
            InputPool::Sapling => Some(0),
            InputPool::Orchard => Some(1),
            InputPool::Ironwood => Some(2),
            InputPool::Transparent => None,
        })
        .collect();
    match pools.into_iter().collect::<Vec<_>>().as_slice() {
        [0] => Ok(OutputPool::Sapling),
        [1] => Ok(OutputPool::Orchard),
        [2] => Ok(OutputPool::Ironwood),
        _ => Err(SendManualError::AmbiguousChangePool),
    }
}

/// Chooses the change account from the owners of the inputs.
///
/// Preconditions: None.
///
/// Inputs: `inputs` are the resolved inputs.
///
/// Outputs: the account that owns every input. Errors:
/// [`SendManualError::AmbiguousChangeAccount`] when the inputs belong to more than one account,
/// or when there are no inputs.
///
/// Side effects: None.
pub(crate) fn default_change_account(
    inputs: &[ResolvedInput],
) -> Result<AccountUuid, SendManualError> {
    let mut accounts = inputs.iter().map(|i| i.account);
    let first = accounts
        .next()
        .ok_or(SendManualError::AmbiguousChangeAccount)?;
    accounts
        .all(|a| a == first)
        .then_some(first)
        .ok_or(SendManualError::AmbiguousChangeAccount)
}

/// Chooses the recipient of the change output.
///
/// Preconditions: None.
///
/// Inputs: `params`, `target_height` and `db` give the network, the target block and the
/// wallet. `inputs` are the resolved inputs. `pool`, `account` and `address` are the
/// operator's `--change-pool`, `--change-account` and `--change-address`.
///
/// Outputs: with `address`, the receiver that [`recipient_for`] chooses. Otherwise, a receiver
/// of the change account in the change pool:
/// - Sapling: the account's Sapling change address;
/// - Orchard: the account's internal Orchard address at index 0;
/// - Ironwood: the internal Orchard address at index 0, in the Ironwood bundle;
/// - transparent: the account's default internal transparent address;
/// - PQ: the receiver of the account's first registered PQ key.
///
/// Errors: those of [`recipient_for`], [`default_change_pool`] and [`default_change_account`];
/// [`SendManualError::NoChangeReceiver`] when the account has no UFVK, or has no key or
/// registered PQ key for the change pool; a wallet error.
///
/// Side effects: None.
pub(crate) fn change_recipient<P, DbT>(
    params: &P,
    target_height: BlockHeight,
    db: &DbT,
    inputs: &[ResolvedInput],
    pool: Option<OutputPool>,
    account: Option<AccountUuid>,
    address: Option<&str>,
) -> Result<Recipient, SendManualError>
where
    P: Parameters,
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    if let Some(address) = address {
        return recipient_for(params, target_height, pool, address);
    }
    let pool = pool.map_or_else(|| default_change_pool(inputs), Ok)?;
    let account = account.map_or_else(|| default_change_account(inputs), Ok)?;
    let none = || SendManualError::NoChangeReceiver {
        account: account.expose_uuid(),
        pool,
    };
    let ufvk = db
        .get_account(account)?
        .and_then(|a| a.ufvk().cloned())
        .ok_or_else(none)?;
    match pool {
        OutputPool::Sapling => ufvk
            .sapling()
            .map(|dfvk| Recipient::Sapling(dfvk.change_address().1))
            .ok_or_else(none),
        OutputPool::Orchard => ufvk
            .orchard()
            .map(|fvk| Recipient::Orchard(fvk.address_at(0u32, zip32::Scope::Internal)))
            .ok_or_else(none),
        OutputPool::Ironwood => ufvk
            .orchard()
            .map(|fvk| Recipient::Ironwood(fvk.address_at(0u32, zip32::Scope::Internal)))
            .ok_or_else(none),
        OutputPool::Transparent => ufvk
            .p2pkh()
            .and_then(|tfvk| tfvk.derive_internal_ivk().ok())
            .map(|ivk| Recipient::Transparent(ivk.default_address().0))
            .ok_or_else(none),
        OutputPool::Pq => db
            .get_pq_spending_key_origins(account)?
            .first()
            .map(|(key, _)| Recipient::Pq(public_key_receiver(key)))
            .ok_or_else(none),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::wallet::send_manual::{resolve::InputSpend, spelling::InputRef};
    use transparent::bundle::TxOut;
    use uuid::Uuid;
    use zcash_primitives::transaction::TxId;
    use zcash_protocol::value::Zatoshis;

    fn input(account: u128, spend: InputSpend) -> ResolvedInput {
        ResolvedInput {
            input: InputRef {
                pool: InputPool::Transparent,
                txid: TxId::from_bytes([0; 32]),
                index: 0,
            },
            account: AccountUuid::from_uuid(Uuid::from_u128(account)),
            value: Zatoshis::ZERO,
            mined_height: None,
            spend,
        }
    }

    fn legacy() -> InputSpend {
        InputSpend::Legacy {
            coin: TxOut::new(
                Zatoshis::ZERO,
                TransparentAddress::PublicKeyHash([0; 20]).script().into(),
            ),
            address: TransparentAddress::PublicKeyHash([0; 20]),
        }
    }

    #[test]
    fn transparent_only_inputs_have_no_default_change_pool() {
        assert!(matches!(
            default_change_pool(&[input(1, legacy())]),
            Err(SendManualError::AmbiguousChangePool)
        ));
    }

    #[test]
    fn inputs_of_two_accounts_have_no_default_change_account() {
        assert!(matches!(
            default_change_account(&[input(1, legacy()), input(2, legacy())]),
            Err(SendManualError::AmbiguousChangeAccount)
        ));
    }

    #[test]
    fn inputs_of_one_account_default_to_that_account() {
        let account = default_change_account(&[input(1, legacy()), input(1, legacy())]).unwrap();
        assert_eq!(account, AccountUuid::from_uuid(Uuid::from_u128(1)));
    }
}
