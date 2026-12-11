//! Cosigner keys, threshold bodies and addresses of a post-quantum threshold wallet, as the
//! draft Revision 1 of ZIP 48 specifies them.
//!
//! A cosigner's key at index `i` of its account is the Bonsai key at
//! `m_pq / 48' / coin_type' / account' / 133273' / 0' / (i', [01, 00])`, in the ZIP 32
//! registered subtree of ZIP 48, under the context string of ZIP 333. The address at index
//! `i` of a policy commits to the threshold body of the cosigners' keys at `i`:
//!
//! ```text
//! body    = 28 key_1 ba  28 key_2 bc  ...  28 key_n bc  push(k)  9c   (keys sorted)
//! commit  = BLAKE2b-256("ZcashIP273Script", body)
//! address = Unified Address Revision 2 with one PQ receiver: scheme 01, commit
//! ```

use secrecy::zeroize::Zeroizing;
use transparent::bundle::pq::{
    Commitment,
    bonsai::{KeyMode, PUBLIC_SEED_BYTES, PublicKey, SECRET_BYTES, SigningKey, SigningSecret},
};
use zcash_address::unified::{self, Encoding, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem};
use zcash_keys::keys::transparent::pq::PqKeyIndex;
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{
    AccountId, ChildIndex,
    registered::{DerivationError, PathElement, cryptovalue_from_subpath},
};

use super::messages::{MODE_REGULAR, PQ_SCRIPT_TYPE, Policy};

/// The context string of ZIP 333, which ZIP 48 Revision 1 also uses. Provisional: no
/// Mainnet key may be derived while it is.
const CONTEXT_STRING: &[u8] = b"Zcash PQ transparent keys";

/// The ZIP number of the registered subtree of threshold-wallet keys.
const ZIP_NUMBER: u16 = 48;

/// The change level of the external branch, the only branch of ZIP 48 Revision 1.
const EXTERNAL_CHANGE: u32 = 0;

/// The scheme byte of Bonsai.
const SCHEME_BONSAI: u8 = 1;

/// The push opcode of a Bonsai public key: the push of 40 bytes.
const OP_PUSH_PUBLIC_KEY: u8 = 0x28;
/// ZIP 273 `OP_CHECKPQSIG`.
const OP_CHECKPQSIG: u8 = 0xba;
/// ZIP 273 `OP_CHECKPQSIGADD`.
const OP_CHECKPQSIGADD: u8 = 0xbc;
/// `OP_NUMEQUAL`.
const OP_NUMEQUAL: u8 = 0x9c;
/// `OP_1`. `OP_1 + (n - 1)` pushes the number `n`, for `n` from 1 to 16.
const OP_1: u8 = 0x51;
/// The largest number that one opcode pushes.
const MAX_SMALL_NUMBER: u8 = 16;

/// A failure to derive a cosigner key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum KeyError {
    /// ZIP 48 Revision 1 is provisional, and allows no Mainnet key.
    #[error("no Mainnet key can be derived while ZIP 48 Revision 1 is provisional")]
    ProvisionalMainnet,
    /// The seed is not a valid ZIP 32 seed.
    #[error("the seed is not a valid ZIP 32 seed")]
    InvalidSeed,
}

/// Derives the cosigner key at `index` of `account` from `seed`.
pub(crate) fn derive_cosigner_key(
    seed: &[u8],
    network: NetworkType,
    account: AccountId,
    index: PqKeyIndex,
) -> Result<SigningKey, KeyError> {
    if network == NetworkType::Main {
        return Err(KeyError::ProvisionalMainnet);
    }
    let tag = [SCHEME_BONSAI, MODE_REGULAR];
    let cryptovalue = Zeroizing::new(
        cryptovalue_from_subpath(
            CONTEXT_STRING,
            seed,
            ZIP_NUMBER,
            &[
                PathElement::new(ChildIndex::hardened(network.coin_type()), &[]),
                PathElement::new(ChildIndex::hardened(u32::from(account)), &[]),
                PathElement::new(ChildIndex::hardened(PQ_SCRIPT_TYPE), &[]),
                PathElement::new(ChildIndex::hardened(EXTERNAL_CHANGE), &[]),
                PathElement::new(ChildIndex::hardened(index.to_u32()), &tag),
            ],
        )
        .map_err(|error| match error {
            DerivationError::SeedInvalid => KeyError::InvalidSeed,
            // The context string is a valid constant and the subpath is not empty, so
            // only the seed can be invalid; any other case is reported as a bad seed.
            _ => KeyError::InvalidSeed,
        })?,
    );
    // The cryptovalue has 64 bytes: the signing secret is its first 40 bytes, the public
    // seed is the next 20, and the last 4 are discarded.
    let mut secret = Zeroizing::new([0; SECRET_BYTES]);
    secret.copy_from_slice(&cryptovalue[..SECRET_BYTES]);
    let mut public_seed = [0; PUBLIC_SEED_BYTES];
    public_seed.copy_from_slice(&cryptovalue[SECRET_BYTES..SECRET_BYTES + PUBLIC_SEED_BYTES]);
    Ok(SigningKey::from_seed(
        KeyMode::Regular,
        &SigningSecret::from_bytes(*secret),
        &public_seed,
    ))
}

/// The threshold body that requires `required` signatures from `keys`, with the keys
/// sorted by their bytes.
pub(crate) fn threshold_body(required: u8, keys: &[PublicKey]) -> Vec<u8> {
    let mut sorted = keys.to_vec();
    sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut body = Vec::new();
    for (position, key) in sorted.iter().enumerate() {
        body.push(OP_PUSH_PUBLIC_KEY);
        body.extend_from_slice(key.as_bytes());
        body.push(if position == 0 {
            OP_CHECKPQSIG
        } else {
            OP_CHECKPQSIGADD
        });
    }
    if required <= MAX_SMALL_NUMBER {
        // A policy requires at least one signature, so `required - 1` cannot underflow.
        body.push(OP_1 + (required - 1));
    } else {
        body.extend_from_slice(&[1, required]);
    }
    body.push(OP_NUMEQUAL);
    body
}

/// The threshold body of the address at `index` of `policy`, or `None` if the policy does
/// not define that address.
pub(crate) fn address_body(policy: &Policy, index: PqKeyIndex) -> Option<Vec<u8>> {
    policy
        .keys_at(index)
        .map(|keys| threshold_body(policy.required(), &keys))
}

/// The ZIP 273 commitment of the address at `index` of `policy`.
pub(crate) fn address_commitment(policy: &Policy, index: PqKeyIndex) -> Option<Commitment> {
    address_body(policy, index).map(|body| Commitment::from_body(&body))
}

/// The `tu` address at `index` of `policy`: a Unified Address with only the PQ receiver.
pub(crate) fn address(policy: &Policy, index: PqKeyIndex) -> Option<String> {
    let commitment = address_commitment(policy, index)?;
    let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, *commitment.as_bytes());
    Some(
        unified::Address::try_from_items(
            Revision::R2,
            vec![Uitem::Data(Receiver::PqP2sh(receiver))],
        )
        // One PQ receiver is a valid Revision 2 address.
        .expect("an address with one PQ receiver is valid")
        .encode(&policy.network()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::wallet::bonsai::multisig::messages::tests::{VECTOR, key, vector_policy};

    #[test]
    fn derivation_matches_librustzcash() {
        for (seed, account, keys, _) in VECTOR {
            for (index, expected) in (0..).zip(keys) {
                let derived = derive_cosigner_key(
                    &[seed; 32],
                    NetworkType::Test,
                    AccountId::try_from(account).unwrap(),
                    PqKeyIndex::from_u32(index).unwrap(),
                )
                .unwrap()
                .public_key();
                assert_eq!(derived, key(expected), "seed {seed} index {index}");
            }
        }
    }

    #[test]
    fn derivation_refuses_mainnet() {
        assert_eq!(
            derive_cosigner_key(
                &[1; 32],
                NetworkType::Main,
                AccountId::ZERO,
                PqKeyIndex::ZERO
            )
            .err(),
            Some(KeyError::ProvisionalMainnet)
        );
    }

    #[test]
    fn addresses_match_librustzcash() {
        let policy = vector_policy();
        // Computed with `ThresholdBody` of librustzcash for the keys of the vector.
        for (index, commitment) in [
            "f495a6d2793ce39e19613cdb772e5803196e324cc1e160b568e9593a8b131132",
            "196373d7d04322361dfb78d4c52bade4cc471a7d91350ba6745c671236902ae8",
        ]
        .into_iter()
        .enumerate()
        {
            let index = PqKeyIndex::from_u32(u32::try_from(index).unwrap()).unwrap();
            assert_eq!(address_body(&policy, index).unwrap().len(), 128);
            assert_eq!(
                hex::encode(address_commitment(&policy, index).unwrap().as_bytes()),
                commitment
            );
            assert!(address(&policy, index).unwrap().starts_with("tutest1"));
        }
        assert_eq!(address(&policy, PqKeyIndex::from_u32(2).unwrap()), None);
    }
}
