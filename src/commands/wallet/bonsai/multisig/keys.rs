//! Cosigner keys, threshold bodies and addresses of a post-quantum threshold wallet, as the
//! draft Revision 1 of ZIP 48 specifies them.
//!
//! librustzcash derives the keys, builds the threshold body and encodes the address.
//! This module only names the key of a cosigner:
//!
//! - A cosigner's key at key index `i` of its multisig account is the Bonsai key at
//!   `m_pq / 48' / coin_type' / account' / 133273' / 0' / (i', [01, 00])`
//!   ([`PqKeyOrigin::zip48_threshold`]).
//! - The address at index `i` of a policy commits to the threshold body of the cosigners'
//!   keys at `i` ([`ThresholdBody`]). It is a Unified Address Revision 2 with one PQ
//!   receiver.
//! - A PCZT names the key of a cosigner with a key origin ([`pczt_key_origin`]). A signer
//!   finds its own key of an input by that origin.

use secrecy::SecretVec;
use std::collections::BTreeMap;
use transparent::bundle::pq::{
    Commitment, Scheme,
    bonsai::{KeyMode, PublicKey},
    threshold::ThresholdBody,
};

use transparent::{bundle::pq::bonsai::PUBLIC_KEY_BYTES, pczt::PqKeyOrigin as PcztKeyOrigin};
use zcash_address::unified::{Zip273Receiver, Zip273Scheme};
use zcash_keys::{
    address::UnifiedAddress,
    keys::transparent::pq::{
        PqDerivationError, PqKeyIndex, PqKeyOrigin, PqSignError, SeedPqSigner,
    },
};
use zcash_protocol::consensus::NetworkType;
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::messages::{CosignerId, Policy};

/// A failure to derive or use a cosigner key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum KeyError {
    /// librustzcash refused to derive the key.
    #[error("the key cannot be derived: {0:?}")]
    Derivation(PqDerivationError),
    /// A key origin of a PCZT names this wallet's seed, and the seed does not derive the
    /// key that the PCZT holds the origin for.
    #[error("a key origin of the PCZT names this wallet's seed, but the seed derives another key")]
    OriginKeyMismatch,
}

impl From<PqDerivationError> for KeyError {
    fn from(error: PqDerivationError) -> Self {
        Self::Derivation(error)
    }
}

/// The origin of the key at key index `index` of the multisig account `account`, on
/// `network`. Devtool derives regular Bonsai keys only.
fn key_origin(network: NetworkType, account: AccountId, index: PqKeyIndex) -> PqKeyOrigin {
    PqKeyOrigin::zip48_threshold(network, account, index, Scheme::BONSAI, KeyMode::Regular)
}

/// The key origin that a PCZT holds for the key at key index `index` of `cosigner`, on
/// `network`: the seed fingerprint of the cosigner, the ZIP number of the key tree, and
/// the path of the key.
pub(crate) fn pczt_key_origin(
    network: NetworkType,
    cosigner: &CosignerId,
    index: PqKeyIndex,
) -> PcztKeyOrigin {
    let origin = key_origin(network, cosigner.account(), index);
    PcztKeyOrigin::parse(
        cosigner.seed_fingerprint().to_bytes(),
        u32::from(origin.tree().zip_number()),
        origin.registered_path(),
        origin.scheme().to_byte(),
        origin.mode().to_byte(),
    )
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

    /// The origin of the key at key index `index`.
    fn origin(&self, index: PqKeyIndex) -> PqKeyOrigin {
        key_origin(self.network, self.account, index)
    }

    /// The public key at key index `index`.
    pub(crate) fn public_key(&self, index: PqKeyIndex) -> Result<PublicKey, KeyError> {
        Ok(self.signer.public_key(&self.origin(index))?)
    }

    /// Returns the key index that `origin` names, if `origin` is the origin of a key of
    /// this cosigner: it names the seed with the fingerprint `fingerprint`, this account
    /// and the key tree of ZIP 48 Revision 1.
    ///
    /// `fingerprint` is the fingerprint of the seed of these keys. Returns `None` for the
    /// origin of another seed, of another account, or of a single-key (ZIP 333) key.
    pub(crate) fn own_index(
        &self,
        origin: &PcztKeyOrigin,
        fingerprint: &SeedFingerprint,
    ) -> Option<PqKeyIndex> {
        PqKeyOrigin::from_pczt_origin(origin, fingerprint, self.network)
            .filter(|parsed| *parsed == self.origin(parsed.index()))
            .map(|parsed| parsed.index())
    }

    /// Lets the signer sign with the keys of one PQ input of a PCZT that name the seed of
    /// this wallet. `key_origins` is the key-origin map of the input.
    ///
    /// librustzcash derives the key of each origin that names the seed, and compares it
    /// with the key that the PCZT holds the origin for.
    ///
    /// # Errors
    ///
    /// - [`KeyError::Derivation`] if librustzcash cannot derive a key.
    /// - [`KeyError::OriginKeyMismatch`] if a derived key is not the key of its entry.
    pub(crate) fn register_origins(
        &mut self,
        key_origins: &BTreeMap<[u8; PUBLIC_KEY_BYTES], PcztKeyOrigin>,
    ) -> Result<(), KeyError> {
        match self.signer.register_pczt_origins(self.network, key_origins) {
            Ok(_) => Ok(()),
            Err(PqSignError::Derivation(error)) => Err(KeyError::Derivation(error)),
            // `PqSignError` is `non_exhaustive`. Its other case today is `KeyMismatch`.
            Err(_) => Err(KeyError::OriginKeyMismatch),
        }
    }

    /// The signer for a PCZT, which signs with every key that [`Self::register_origins`]
    /// registered.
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
    Some(pq_address(commitment.as_bytes(), policy.network()))
}

/// The Unified Address with only a Bonsai PQ receiver for `commitment`, on `network`.
pub(crate) fn pq_address(commitment: &[u8; 32], network: NetworkType) -> String {
    let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, *commitment);
    UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None)
        .to_zcash_address(network)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::wallet::bonsai::multisig::messages::{
        Name,
        tests::{VECTOR, key, numbered_batches, vector_policy},
    };
    use zcash_protocol::consensus::Network;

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
    fn the_script_type_is_the_path_element_of_librustzcash() {
        use crate::commands::wallet::bonsai::multisig::messages::PQ_SCRIPT_TYPE;

        // The path is `[coin_type, account, script_type, scope, key_index]`.
        let path =
            key_origin(NetworkType::Test, AccountId::ZERO, PqKeyIndex::ZERO).registered_path();
        assert_eq!(path.get(2), Some(&PQ_SCRIPT_TYPE));
    }

    #[test]
    fn a_cosigner_finds_only_its_own_key_origin() {
        let seed = [VECTOR[0].0; 32];
        let fingerprint = SeedFingerprint::from_seed(&seed).unwrap();
        let account = AccountId::try_from(VECTOR[0].1).unwrap();
        let other_account = AccountId::try_from(VECTOR[0].1 + 1).unwrap();
        let keys = CosignerKeys::new(&seed, NetworkType::Test, account).unwrap();
        let index = PqKeyIndex::from_u32(1).unwrap();

        // The origin that `propose` writes for this cosigner.
        let own = pczt_key_origin(
            NetworkType::Test,
            &CosignerId::new(fingerprint, account),
            index,
        );
        assert_eq!(keys.own_index(&own, &fingerprint), Some(index));

        // The same path with the seed fingerprint of another cosigner.
        let other_seed = SeedFingerprint::from_seed(&[VECTOR[1].0; 32]).unwrap();
        let of_other_seed = pczt_key_origin(
            NetworkType::Test,
            &CosignerId::new(other_seed, account),
            index,
        );
        assert_eq!(keys.own_index(&of_other_seed, &fingerprint), None);

        // Another multisig account of this seed.
        let of_other_account = pczt_key_origin(
            NetworkType::Test,
            &CosignerId::new(fingerprint, other_account),
            index,
        );
        assert_eq!(keys.own_index(&of_other_account, &fingerprint), None);

        // The same account on Mainnet, which has another coin type. Testnet and
        // regtest share one coin type.
        let of_other_network = pczt_key_origin(
            NetworkType::Main,
            &CosignerId::new(fingerprint, account),
            index,
        );
        assert_eq!(keys.own_index(&of_other_network, &fingerprint), None);

        // A single-key (ZIP 333) key of this seed and this account.
        let single = PqKeyOrigin::zip333(
            NetworkType::Test,
            account,
            zip32::Scope::External,
            index,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        let of_single_key = PcztKeyOrigin::parse(
            fingerprint.to_bytes(),
            u32::from(single.tree().zip_number()),
            single.registered_path(),
            single.scheme().to_byte(),
            single.mode().to_byte(),
        );
        assert_eq!(keys.own_index(&of_single_key, &fingerprint), None);
    }

    #[test]
    fn the_signer_refuses_an_origin_of_its_seed_for_another_key() {
        let seed = [VECTOR[0].0; 32];
        let fingerprint = SeedFingerprint::from_seed(&seed).unwrap();
        let account = AccountId::try_from(VECTOR[0].1).unwrap();
        let mut keys = CosignerKeys::new(&seed, NetworkType::Test, account).unwrap();
        let index = PqKeyIndex::ZERO;
        let origin = pczt_key_origin(
            NetworkType::Test,
            &CosignerId::new(fingerprint, account),
            index,
        );

        // The origin on the key that the seed derives.
        let own_key = keys.public_key(index).unwrap();
        let right = BTreeMap::from([(*own_key.as_bytes(), origin.clone())]);
        assert_eq!(keys.register_origins(&right), Ok(()));

        // The origin on the key of another cosigner.
        let wrong = BTreeMap::from([(*key(VECTOR[1].2[0]).as_bytes(), origin)]);
        assert_eq!(
            keys.register_origins(&wrong),
            Err(KeyError::OriginKeyMismatch)
        );
    }

    /// A threshold from 17 to 20 is pushed with two bytes, `01` and the threshold; a
    /// threshold up to 16 with one opcode. The address of each body decodes to the
    /// commitment of the body, and the body parses back to the same threshold and keys.
    #[test]
    fn thresholds_of_seventeen_to_twenty_round_trip_into_an_address() {
        /// `OP_NUMEQUAL`, the last opcode of a threshold body.
        const OP_NUMEQUAL: u8 = 0x9c;
        /// `OP_16`, the push of the number 16.
        const OP_16: u8 = 0x60;
        // Each of the 20 key entries is a push of 40 bytes (41 bytes) and a check opcode.
        const KEY_ENTRIES: usize = 20 * 42;

        for required in 16..=20 {
            let policy = Policy::from_batches(
                Name::new("G".into()).unwrap(),
                required,
                numbered_batches(20),
            )
            .unwrap();
            let body = address_body(&policy, PqKeyIndex::ZERO).unwrap();
            let script = body.to_body();
            let threshold_push: &[u8] = if required == 16 {
                &[OP_16]
            } else {
                &[0x01, required]
            };
            assert_eq!(
                script.0.len(),
                KEY_ENTRIES + threshold_push.len() + 1,
                "{required}"
            );
            assert_eq!(&script.0[KEY_ENTRIES..script.0.len() - 1], threshold_push);
            assert_eq!(script.0.last(), Some(&OP_NUMEQUAL));

            let parsed = ThresholdBody::parse(&script).unwrap();
            assert_eq!(parsed.required(), required);
            assert_eq!(parsed.keys(), body.keys());

            let encoded = address(&policy, PqKeyIndex::ZERO).unwrap();
            let decoded = UnifiedAddress::decode(&Network::TestNetwork, &encoded).unwrap();
            assert_eq!(
                decoded.pq_p2sh(),
                Some(&Zip273Receiver::from_parts(
                    Zip273Scheme::BONSAI,
                    *body.commitment().as_bytes()
                ))
            );
        }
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
            assert_eq!(address_body(&policy, index).unwrap().to_body().0.len(), 128);
            assert_eq!(
                hex::encode(address_commitment(&policy, index).unwrap().as_bytes()),
                commitment
            );
            assert!(address(&policy, index).unwrap().starts_with("tutest1"));
        }
        assert_eq!(address(&policy, PqKeyIndex::from_u32(2).unwrap()), None);
    }
}
