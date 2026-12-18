//! The keys of a cosigner whose seed is in a hardware signer.
//!
//! A *hardware signer* is a separate device that holds the seed of a cosigner, for example
//! a Keystone. The wallet does not hold that seed, so it cannot derive the keys of the
//! cosigner. It asks the hardware signer for them, with the key request of the `pczt`
//! crate ([`pczt::pq_key_request`]):
//!
//! 1. [`key_request`] makes a PCZT that holds no transaction. The PCZT requests the keys
//!    at the key indices 0 to `count - 1` of one multisig account.
//! 2. The hardware signer shows the request to its user, and writes its public keys in
//!    the PCZT.
//! 3. [`answered_keys`] reads the keys. It accepts only the answer to a request for an
//!    account that the wallet issued.
//!
//! Nothing in the PCZT proves which party wrote a key. The user MUST carry the answer
//! straight from the hardware signer to this wallet, for example as QR codes that the
//! wallet scans from the screen of the hardware signer.

use pczt::{
    Pczt,
    pq_key_request::{self, RequestedPqKey},
    roles::{creator::Creator, updater::Updater},
};
use transparent::bundle::pq::bonsai::{KeyMode, PublicKey};
use zcash_keys::keys::transparent::pq::{PqKeyIndex, PqKeyTree};
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkType};

use super::{messages::CosignerId, store::IssuedAccount};

/// A failure to request or to read the keys of a hardware signer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum HardwareError {
    /// A key index is 2<sup>31</sup> or more.
    #[error("key index {0} is out of range")]
    IndexOutOfRange(u32),
    /// librustzcash cannot make the empty PCZT that carries the request.
    #[error("librustzcash cannot make the PCZT of the key request: {0:?}")]
    Creator(pczt::roles::creator::Error),
    /// librustzcash refused the PCZT.
    #[error("librustzcash refused the PCZT: {0:?}")]
    InvalidPczt(pczt::ValidationError),
    /// librustzcash refused the key request, or the answer to it.
    #[error("the key request or its answer is not valid: {0}")]
    KeyRequest(pq_key_request::Error),
    /// The PCZT holds no key of a hardware signer.
    #[error(
        "the PCZT holds no answer of a hardware signer; give the PCZT that the hardware signer returned, not the request"
    )]
    NoAnswer,
    /// The PCZT answers a request that this wallet did not make.
    #[error(
        "the PCZT answers a key request that this wallet did not make; make the request with `hardware-key-request` in this wallet"
    )]
    UnknownRequest,
    /// The hardware signer did not return the key at a requested key index.
    #[error("the hardware signer did not return the key at key index {0}")]
    MissingKey(u32),
}

/// Returns the origins of the first `count` keys of `cosigner`: the keys at the key
/// indices 0 to `count - 1` of its multisig account, in that order.
///
/// - Inputs: `network` is the network of the wallet. Testnet and regtest give the same
///   origins.
/// - Outputs: the origins, or [`HardwareError::IndexOutOfRange`] if `count` is more than
///   2<sup>31</sup>.
fn key_origins(
    network: NetworkType,
    cosigner: &CosignerId,
    count: u32,
) -> Result<Vec<RequestedPqKey>, HardwareError> {
    (0..count)
        .map(|index| {
            let key_index =
                PqKeyIndex::from_u32(index).ok_or(HardwareError::IndexOutOfRange(index))?;
            Ok(RequestedPqKey::external_key(
                PqKeyTree::Zip48Threshold,
                network,
                *cosigner.seed_fingerprint(),
                cosigner.account(),
                key_index,
                KeyMode::Regular,
            ))
        })
        .collect()
}

/// Makes the PCZT that asks a hardware signer for the first `count` keys of `cosigner`.
///
/// - Inputs: `network` is the network of the wallet, and `coin_type` is its SLIP 44 coin
///   type. `cosigner` names the seed of the hardware signer and the multisig account.
/// - Outputs: a PCZT in the version 3 encoding that holds the request and no transaction
///   part. The errors are those of librustzcash, and
///   [`HardwareError::IndexOutOfRange`].
/// - Side effects: none.
pub(crate) fn key_request(
    network: NetworkType,
    coin_type: u32,
    cosigner: &CosignerId,
    count: u32,
) -> Result<Pczt, HardwareError> {
    // The PCZT holds no transaction, so its expiry height has no effect.
    let empty = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), coin_type)
        .and_then(Creator::build)
        .map_err(HardwareError::Creator)?;
    Ok(Updater::new(empty)
        .map_err(HardwareError::InvalidPczt)?
        .request_pq_keys(key_origins(network, cosigner, count)?)
        .map_err(HardwareError::KeyRequest)?
        .finish())
}

/// Reads the keys that a hardware signer returned for one of the `accounts`.
///
/// - Preconditions: the wallet recorded `accounts` before it made the request, so the
///   list does not come from `answer`.
/// - Inputs: `answer` is the PCZT that the hardware signer returned. `network` is the
///   network of the wallet. `accounts` holds the multisig accounts that the wallet issued
///   for the seed of the hardware signer.
/// - Outputs: the account that the PCZT answers, and its keys, with the key at key index
///   `i` at position `i`. The errors are:
///   - [`HardwareError::NoAnswer`] if the PCZT holds no key;
///   - [`HardwareError::UnknownRequest`] if the first key is not a key of an account in
///     `accounts`;
///   - [`HardwareError::KeyRequest`] if an answer is malformed, or if the PCZT holds a
///     key that the request for that account did not name;
///   - [`HardwareError::MissingKey`] if the PCZT does not hold every key of the account.
/// - Side effects: none.
///
/// This function does not check which party wrote the keys. See the module
/// documentation.
pub(crate) fn answered_keys<'a>(
    answer: &Pczt,
    network: NetworkType,
    accounts: &'a [IssuedAccount],
) -> Result<(&'a IssuedAccount, Vec<PublicKey>), HardwareError> {
    let answers = pq_key_request::answered_keys(answer).map_err(HardwareError::KeyRequest)?;
    let (first, _) = answers.first().ok_or(HardwareError::NoAnswer)?;
    let mut requested = None;
    for account in accounts {
        let origins = key_origins(network, account.cosigner(), account.key_count())?;
        if origins.contains(first) {
            requested = Some((account, origins));
            break;
        }
    }
    let (account, origins) = requested.ok_or(HardwareError::UnknownRequest)?;
    // This call refuses a key that the request for this account did not name.
    let answers =
        pq_key_request::answered_keys_for(answer, &origins).map_err(HardwareError::KeyRequest)?;
    let keys = (0u32..)
        .zip(&origins)
        .map(|(index, origin)| {
            answers
                .iter()
                .find(|(answered, _)| answered == origin)
                .map(|(_, key)| *key)
                .ok_or(HardwareError::MissingKey(index))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((account, keys))
}

#[cfg(test)]
mod tests {
    use pczt::roles::low_level_signer;
    use secrecy::SecretVec;
    use time::OffsetDateTime;
    use zcash_keys::keys::transparent::pq::{PqKeyOrigin, SeedPqSigner};
    use zip32::{AccountId, Scope, fingerprint::SeedFingerprint};

    use super::*;
    use crate::commands::wallet::bonsai::multisig::{
        keys::CosignerKeys,
        messages::Name,
        store::{SqliteThresholdStore, ThresholdStore},
    };
    use transparent::bundle::pq::Scheme;

    const SEED: [u8; 32] = [7; 32];
    const COIN_TYPE: u32 = 1;

    fn cosigner(seed: &[u8; 32], account: u32) -> CosignerId {
        CosignerId::new(
            SeedFingerprint::from_seed(seed).unwrap(),
            AccountId::try_from(account).unwrap(),
        )
    }

    /// The accounts that a wallet issued: `account` with `count` keys.
    fn issued(cosigner: &CosignerId, count: u32) -> Vec<IssuedAccount> {
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        let transaction = connection.transaction().unwrap();
        let store = SqliteThresholdStore::open(&transaction).unwrap();
        store
            .record_account(
                cosigner,
                &Name::new("Alice".into()).unwrap(),
                count,
                OffsetDateTime::UNIX_EPOCH,
            )
            .unwrap();
        store.issued_accounts(cosigner.seed_fingerprint()).unwrap()
    }

    /// Answers `request` as a hardware signer with `seed` does: it writes the key of each
    /// requested origin of its own seed, and leaves out the origins of `skip`.
    fn answer(request: Pczt, seed: &[u8; 32], skip: &[u32]) -> Pczt {
        let keys = SeedPqSigner::new(SecretVec::new(seed.to_vec())).unwrap();
        let fingerprint = SeedFingerprint::from_seed(seed).unwrap();
        low_level_signer::Signer::new(request)
            .unwrap()
            // The Signer role asks only for the origins of this seed.
            .answer_pq_key_requests(&fingerprint, |requested| {
                let origin = requested.origin();
                let origin = PqKeyOrigin::from_registered_path(
                    NetworkType::Test,
                    *origin.zip_number(),
                    origin.path(),
                    Scheme::BONSAI,
                    KeyMode::Regular,
                )
                .unwrap();
                assert_eq!(origin.scope(), Scope::External);
                (!skip.contains(&origin.index().to_u32()))
                    .then(|| keys.public_key(&origin).unwrap())
            })
            .unwrap()
            .finish()
    }

    #[test]
    fn the_answer_gives_the_keys_that_the_seed_derives() {
        let own = cosigner(&SEED, 3);
        let accounts = issued(&own, 2);
        let request = key_request(NetworkType::Test, COIN_TYPE, &own, 2).unwrap();
        // The request passes through the PCZT encoding, as it does on the way to the
        // hardware signer.
        let request = Pczt::parse(&request.serialize().unwrap()).unwrap();

        let (account, keys) = answered_keys(
            &answer(request.clone(), &SEED, &[]),
            NetworkType::Test,
            &accounts,
        )
        .unwrap();
        assert_eq!(account.cosigner(), &own);
        let derived = CosignerKeys::new(&SEED, NetworkType::Test, own.account()).unwrap();
        assert_eq!(
            keys,
            [
                derived.public_key(PqKeyIndex::ZERO).unwrap(),
                derived
                    .public_key(PqKeyIndex::from_u32(1).unwrap())
                    .unwrap()
            ]
        );

        // The request itself holds no key.
        assert!(matches!(
            answered_keys(&request, NetworkType::Test, &accounts),
            Err(HardwareError::NoAnswer)
        ));
        // The hardware signer left out the key at key index 1.
        assert!(matches!(
            answered_keys(&answer(request, &SEED, &[1]), NetworkType::Test, &accounts),
            Err(HardwareError::MissingKey(1))
        ));
    }

    #[test]
    fn an_answer_to_another_request_is_refused() {
        let own = cosigner(&SEED, 3);
        // The wallet issued account 3 with one key. The PCZT answers a request for
        // account 4, and a request for two keys of account 3.
        let accounts = issued(&own, 1);
        let other_account = key_request(NetworkType::Test, COIN_TYPE, &cosigner(&SEED, 4), 1);
        assert!(matches!(
            answered_keys(
                &answer(other_account.unwrap(), &SEED, &[]),
                NetworkType::Test,
                &accounts
            ),
            Err(HardwareError::UnknownRequest)
        ));
        let more_keys = key_request(NetworkType::Test, COIN_TYPE, &own, 2).unwrap();
        assert!(matches!(
            answered_keys(&answer(more_keys, &SEED, &[]), NetworkType::Test, &accounts),
            Err(HardwareError::KeyRequest(
                pq_key_request::Error::UnrequestedResponse
            ))
        ));
    }
}
