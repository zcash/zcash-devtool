//! Cosigner keys, threshold bodies and addresses of a post-quantum threshold wallet, as the
//! draft Revision 1 of ZIP 48 specifies them.
//!
//! librustzcash derives the keys and builds the threshold body. This module only names
//! the key of a cosigner and builds the address:
//!
//! - A cosigner's key at key index `i` of its multisig account is the Bonsai key at
//!   `m_pq / 48' / coin_type' / account' / 133273' / 0' / (i', [01, 00])`
//!   ([`PqKeyTree::Zip48Threshold`]).
//! - The address at index `i` of a policy commits to the threshold body of the cosigners'
//!   keys at `i` ([`ThresholdBody`]). It is a Unified Address Revision 2 with one PQ
//!   receiver.

use secrecy::SecretVec;
use transparent::{
    builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
    bundle::pq::{
        Commitment, Scheme,
        bonsai::{KeyMode, PublicKey, Signature},
        threshold::ThresholdBody,
    },
};
use zcash_address::unified::{self, Encoding, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem};
use zcash_keys::keys::transparent::pq::{
    PqDerivationError, PqKeyIndex, PqKeyOrigin, PqKeyTree, SeedPqSigner,
};
use zcash_protocol::consensus::NetworkType;
use zip32::{AccountId, Scope};

use super::messages::Policy;

/// A failure to derive or use a cosigner key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum KeyError {
    /// ZIP 48 Revision 1 is provisional, and allows no Mainnet key.
    #[error("no Mainnet key can be derived while ZIP 48 Revision 1 is provisional")]
    ProvisionalMainnet,
    /// The seed is not a valid ZIP 32 seed.
    #[error("the seed is not a valid ZIP 32 seed")]
    InvalidSeed,
    /// librustzcash refused to derive the key for another reason.
    #[error("the key cannot be derived: {0}")]
    Derivation(String),
    /// The signer did not return one signature for the request.
    #[error("the signer did not sign with the cosigner key")]
    NotSigned,
}

impl From<PqDerivationError> for KeyError {
    fn from(error: PqDerivationError) -> Self {
        match error {
            PqDerivationError::ProvisionalMainnet => Self::ProvisionalMainnet,
            PqDerivationError::InvalidSeed => Self::InvalidSeed,
            other => Self::Derivation(other.to_string()),
        }
    }
}

/// The keys of one cosigner: the keys of one multisig account of a seed.
pub(crate) struct CosignerKeys {
    signer: SeedPqSigner,
    network: NetworkType,
    account: AccountId,
}

impl CosignerKeys {
    /// The keys of the multisig account `account` of `seed`.
    pub(crate) fn new(
        seed: &[u8],
        network: NetworkType,
        account: AccountId,
    ) -> Result<Self, KeyError> {
        Ok(Self {
            signer: SeedPqSigner::new(SecretVec::new(seed.to_vec()))?,
            network,
            account,
        })
    }

    /// The origin of the key at key index `index`. ZIP 48 Revision 1 has no scope; the
    /// origin type takes one for ZIP 333, and librustzcash ignores it for this key tree.
    fn origin(&self, index: PqKeyIndex) -> PqKeyOrigin {
        PqKeyOrigin::new(
            PqKeyTree::Zip48Threshold,
            self.network,
            self.account,
            Scope::External,
            index,
            Scheme::BONSAI,
            KeyMode::Regular,
        )
    }

    /// The public key at key index `index`.
    pub(crate) fn public_key(&self, index: PqKeyIndex) -> Result<PublicKey, KeyError> {
        Ok(self.signer.public_key(&self.origin(index))?)
    }

    /// Signs `digest` with the key at key index `index`.
    pub(crate) fn sign(
        &mut self,
        index: PqKeyIndex,
        digest: [u8; 32],
    ) -> Result<Signature, KeyError> {
        let key = self.register(index)?;
        match self.signer.sign(&[PqSigningRequest::new(key, digest)]) {
            Ok(PqSigningOutcome::Signed(signatures)) => {
                signatures.into_iter().next().ok_or(KeyError::NotSigned)
            }
            Ok(_) | Err(_) => Err(KeyError::NotSigned),
        }
    }

    /// Lets the signer sign with the key at key index `index`, and returns its public key.
    pub(crate) fn register(&mut self, index: PqKeyIndex) -> Result<PublicKey, KeyError> {
        let origin = self.origin(index);
        let key = self.signer.public_key(&origin)?;
        self.signer.register(origin, key);
        Ok(key)
    }

    /// The signer for a PCZT, which signs with every key that [`Self::register`] named.
    pub(crate) fn pczt_signer(&self) -> &SeedPqSigner {
        &self.signer
    }
}

/// The threshold body of the address at `index` of `policy`, or `None` if the policy does
/// not define that address. librustzcash sorts the keys, as ZIP 48 requires.
pub(crate) fn address_body(policy: &Policy, index: PqKeyIndex) -> Option<ThresholdBody> {
    policy
        .keys_at(index)
        // A policy has from 2 to 20 distinct keys at each index and a valid threshold, so
        // the body is valid.
        .and_then(|keys| ThresholdBody::new(policy.required(), keys).ok())
}

/// The ZIP 273 commitment of the address at `index` of `policy`.
pub(crate) fn address_commitment(policy: &Policy, index: PqKeyIndex) -> Option<Commitment> {
    address_body(policy, index).map(|body| body.commitment())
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
    fn derivation_matches_the_known_keys() {
        for (seed, account, keys, _) in VECTOR {
            for (index, expected) in (0..).zip(keys) {
                let derived = CosignerKeys::new(
                    &[seed; 32],
                    NetworkType::Test,
                    AccountId::try_from(account).unwrap(),
                )
                .unwrap()
                .public_key(PqKeyIndex::from_u32(index).unwrap())
                .unwrap();
                assert_eq!(derived, key(expected), "seed {seed} index {index}");
            }
        }
    }

    #[test]
    fn derivation_refuses_mainnet() {
        assert_eq!(
            CosignerKeys::new(&[1; 32], NetworkType::Main, AccountId::ZERO)
                .unwrap()
                .public_key(PqKeyIndex::ZERO)
                .err(),
            Some(KeyError::ProvisionalMainnet)
        );
    }

    #[test]
    fn addresses_match_the_known_commitments() {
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
            assert_eq!(address_body(&policy, index).unwrap().to_body().len(), 128);
            assert_eq!(
                hex::encode(address_commitment(&policy, index).unwrap().as_bytes()),
                commitment
            );
            assert!(address(&policy, index).unwrap().starts_with("tutest1"));
        }
        assert_eq!(address(&policy, PqKeyIndex::from_u32(2).unwrap()), None);
    }
}
