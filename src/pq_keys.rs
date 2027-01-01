//! A signer for post-quantum transparent coins that holds several seeds.

use std::collections::BTreeMap;

use transparent::{
    builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
    bundle::pq::bonsai::PublicKey,
};
use zcash_keys::keys::zip273::{self, KeyOrigin, SeedSigner};

use crate::seed::Seed;

/// A failure of [`PqKeys`] to sign.
pub(crate) type PqSignerError = <SeedSigner as PqSigner>::Error;

/// The signer of the post-quantum inputs of one transaction, which can belong to accounts of
/// several seeds.
#[derive(Default)]
pub(crate) struct PqKeys(Vec<SeedKeys>);

/// A seed, with the post-quantum keys that it signs for.
struct SeedKeys {
    signer: SeedSigner,
    keys: Vec<(PublicKey, KeyOrigin)>,
}

impl PqKeys {
    /// Adds the post-quantum keys of an account.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `seed` is the seed of the account; `keys` are the public keys of the account, each
    /// with its origin. An origin replaces the one that an earlier call gave for the same key.
    ///
    /// Outputs: an error if `seed` is not a ZIP 32 seed.
    ///
    /// Side effects: None apart from the change to `self`.
    pub(crate) fn register(
        &mut self,
        seed: &Seed,
        keys: Vec<(PublicKey, KeyOrigin)>,
    ) -> Result<(), zip273::DerivationError> {
        let index = match self
            .0
            .iter()
            .position(|held| &held.signer.seed_fingerprint() == seed.fingerprint())
        {
            Some(index) => index,
            None => {
                self.0.push(SeedKeys {
                    signer: SeedSigner::new(seed.clone().into_bytes())?,
                    keys: vec![],
                });
                self.0.len() - 1
            }
        };
        let held = &mut self.0[index];
        for (public_key, origin) in keys {
            // Like the signer, keep only the last origin of a key.
            held.signer.register(origin, public_key);
            held.keys
                .retain(|(registered, _)| *registered != public_key);
            held.keys.push((public_key, origin));
        }
        Ok(())
    }
}

impl SeedKeys {
    /// The origin of a public key, if the key is one of this seed.
    fn origin(&self, public_key: &PublicKey) -> Option<&KeyOrigin> {
        self.keys
            .iter()
            .find_map(|(key, origin)| (key == public_key).then_some(origin))
    }
}

impl PqSigner for PqKeys {
    type Error = PqSignerError;

    /// Signs each request with the seed whose keys include the public key of the request.
    ///
    /// The function makes no signature until it has found the key of every request, because each
    /// key can make only a limited number of signatures.
    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        // The position in `self.0` of the seed that signs each request.
        let mut owners = Vec::with_capacity(requests.len());
        for (position, request) in requests.iter().enumerate() {
            let Some((owner, held, origin)) = self.0.iter().enumerate().find_map(|(i, held)| {
                held.origin(request.public_key())
                    .map(|origin| (i, held, origin))
            }) else {
                return Ok(PqSigningOutcome::MissingKey(position));
            };
            let derived = held
                .signer
                .public_key(origin)
                .map_err(PqSignerError::Derivation)?;
            if derived != *request.public_key() {
                return Err(PqSignerError::KeyMismatch);
            }
            owners.push(owner);
        }

        let mut signatures = BTreeMap::new();
        for (index, held) in self.0.iter().enumerate() {
            let (positions, own): (Vec<_>, Vec<_>) = owners
                .iter()
                .zip(requests)
                .enumerate()
                .filter(|(_, (owner, _))| **owner == index)
                .map(|(position, (_, request))| (position, *request))
                .unzip();
            match held.signer.sign(&own)? {
                PqSigningOutcome::Signed(made) => {
                    signatures.extend(positions.into_iter().zip(made))
                }
                PqSigningOutcome::MissingKey(missing) => {
                    return Ok(PqSigningOutcome::MissingKey(positions[missing]));
                }
            }
        }
        Ok(PqSigningOutcome::Signed(signatures.into_values().collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretVec;
    use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
    use zcash_keys::keys::zip273::PqKeyIndex;
    use zcash_protocol::consensus::NetworkType;
    use zip32::{AccountId, Scope};

    fn seed(byte: u8) -> Seed {
        Seed::from_bytes(SecretVec::new(vec![byte; 32])).unwrap()
    }

    /// The public key of the post-quantum key at `index` in the first account of `seed`, with its
    /// origin.
    fn key(seed: &Seed, index: u32) -> (PublicKey, KeyOrigin) {
        let origin = KeyOrigin::zip333(
            NetworkType::Test,
            AccountId::ZERO,
            Scope::External,
            PqKeyIndex::from_u32(index).unwrap(),
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        let signer = SeedSigner::new(seed.clone().into_bytes()).unwrap();
        (signer.public_key(&origin).unwrap(), origin)
    }

    #[test]
    fn one_call_signs_with_the_keys_of_two_seeds() {
        let (first, second) = (seed(1), seed(2));
        let keys = [key(&first, 0), key(&second, 0), key(&first, 1)];
        let mut signer = PqKeys::default();
        signer.register(&first, vec![keys[0]]).unwrap();
        signer.register(&second, vec![keys[1]]).unwrap();
        // A second account of the first seed.
        signer.register(&first, vec![keys[2]]).unwrap();
        assert_eq!(signer.0.len(), 2);

        let requests: Vec<_> = (0u8..)
            .zip([keys[0], keys[1], keys[2], keys[1]])
            .map(|(digest, (public_key, _))| PqSigningRequest::new(public_key, [digest; 32]))
            .collect();
        let PqSigningOutcome::Signed(signatures) = signer.sign(&requests).unwrap() else {
            panic!("the signer has each key");
        };
        assert_eq!(signatures.len(), requests.len());
        for (request, signature) in requests.iter().zip(&signatures) {
            assert!(
                request
                    .public_key()
                    .verify(request.signature_digest(), signature)
            );
        }
    }

    #[test]
    fn a_request_for_a_key_of_no_seed_is_reported_by_its_position() {
        let (held, other) = (seed(1), seed(2));
        let (mine, origin) = key(&held, 0);
        let (foreign, _) = key(&other, 0);
        let mut signer = PqKeys::default();
        signer.register(&held, vec![(mine, origin)]).unwrap();
        let requests = [mine, foreign].map(|key| PqSigningRequest::new(key, [0; 32]));
        assert!(matches!(
            signer.sign(&requests),
            Ok(PqSigningOutcome::MissingKey(1))
        ));
        assert!(matches!(
            PqKeys::default().sign(&requests),
            Ok(PqSigningOutcome::MissingKey(0))
        ));
    }

    #[test]
    fn the_last_origin_of_a_key_replaces_the_earlier_one() {
        let seed = seed(1);
        let ((public_key, origin), (_, wrong)) = (key(&seed, 0), key(&seed, 1));
        let request = [PqSigningRequest::new(public_key, [0; 32])];
        let mut signer = PqKeys::default();
        signer.register(&seed, vec![(public_key, wrong)]).unwrap();
        assert!(matches!(
            signer.sign(&request),
            Err(PqSignerError::KeyMismatch)
        ));
        signer.register(&seed, vec![(public_key, origin)]).unwrap();
        assert!(matches!(
            signer.sign(&request),
            Ok(PqSigningOutcome::Signed(_))
        ));
    }

    #[test]
    fn a_key_that_its_seed_does_not_derive_is_refused() {
        let (first, second) = (seed(1), seed(2));
        let (foreign, origin) = key(&second, 0);
        let mut signer = PqKeys::default();
        signer.register(&first, vec![(foreign, origin)]).unwrap();
        assert!(matches!(
            signer.sign(&[PqSigningRequest::new(foreign, [0; 32])]),
            Err(PqSignerError::KeyMismatch)
        ));
    }
}
