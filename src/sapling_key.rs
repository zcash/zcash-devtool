//! Bare Sapling extended spending keys, as zcashd and some paper wallets export them.

use sapling::zip32::ExtendedSpendingKey;
use secrecy::SecretString;
use zcash_keys::{
    constants::{hrp_sapling_extended_full_viewing_key, hrp_sapling_extended_spending_key},
    encoding::{
        decode_extended_full_viewing_key, decode_extended_spending_key,
        encode_extended_spending_key,
    },
};
use zcash_protocol::consensus::NetworkType;

const NETWORKS: [NetworkType; 3] = [NetworkType::Main, NetworkType::Test, NetworkType::Regtest];

/// A reason why a text is not a Sapling extended spending key. The messages never repeat the
/// text, because it may be a secret of another kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SaplingKeyError {
    /// The text is a Sapling extended full viewing key.
    #[error(
        "this is a Sapling extended full viewing key, which cannot spend; to view its funds, use \
         `wallet init-fvk`"
    )]
    ViewingKey,
    /// The text is not a Sapling extended spending key of any network.
    #[error(
        "this is not a Sapling extended spending key; the key starts with \
         `secret-extended-key-main1` on Mainnet, `secret-extended-key-test1` on Testnet or \
         `secret-extended-key-regtest1` on regtest"
    )]
    NotASaplingKey,
}

/// Decodes a Sapling extended spending key, and finds the network of the key.
///
/// Preconditions: None.
///
/// Inputs: `text` is the Bech32 encoding of the key. Surrounding whitespace is ignored.
///
/// Outputs: the network that the encoding names, and the key. Errors:
/// [`SaplingKeyError::ViewingKey`] for a Sapling extended full viewing key;
/// [`SaplingKeyError::NotASaplingKey`] for any other text.
///
/// Side effects: None.
pub(crate) fn decode_sapling_key(
    text: &str,
) -> Result<(NetworkType, ExtendedSpendingKey), SaplingKeyError> {
    let text = text.trim();
    NETWORKS
        .into_iter()
        .find_map(|network| {
            decode_extended_spending_key(hrp_sapling_extended_spending_key(network), text)
                .ok()
                .map(|key| (network, key))
        })
        .ok_or_else(|| {
            let is_viewing_key = NETWORKS.into_iter().any(|network| {
                decode_extended_full_viewing_key(
                    hrp_sapling_extended_full_viewing_key(network),
                    text,
                )
                .is_ok()
            });
            if is_viewing_key {
                SaplingKeyError::ViewingKey
            } else {
                SaplingKeyError::NotASaplingKey
            }
        })
}

/// Returns the Bech32 encoding of `key` for `network`.
pub(crate) fn encode_sapling_key(network: NetworkType, key: &ExtendedSpendingKey) -> SecretString {
    SecretString::new(encode_extended_spending_key(
        hrp_sapling_extended_spending_key(network),
        key,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret as _;
    use zcash_keys::encoding::encode_extended_full_viewing_key;

    fn key() -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[7; 32]).unwrap()
    }

    #[test]
    fn a_key_decodes_to_its_network() {
        for network in NETWORKS {
            let encoded = encode_sapling_key(network, &key());
            assert_eq!(
                decode_sapling_key(encoded.expose_secret()),
                Ok((network, key()))
            );
        }
    }

    #[test]
    fn whitespace_around_a_key_is_ignored() {
        let encoded = encode_sapling_key(NetworkType::Main, &key());
        assert_eq!(
            decode_sapling_key(&format!("  {}\r\n", encoded.expose_secret())),
            Ok((NetworkType::Main, key()))
        );
    }

    #[test]
    fn a_viewing_key_is_refused_with_the_command_that_accepts_it() {
        for network in NETWORKS {
            #[allow(deprecated)]
            let encoded = encode_extended_full_viewing_key(
                hrp_sapling_extended_full_viewing_key(network),
                &key().to_extended_full_viewing_key(),
            );
            assert_eq!(
                decode_sapling_key(&encoded),
                Err(SaplingKeyError::ViewingKey)
            );
        }
        assert!(SaplingKeyError::ViewingKey.to_string().contains("init-fvk"));
    }

    #[test]
    fn a_mnemonic_or_a_damaged_key_is_not_a_key() {
        let encoded = encode_sapling_key(NetworkType::Main, &key());
        let truncated = &encoded.expose_secret()[..encoded.expose_secret().len() - 1];
        for text in ["wine gesture someone salmon deposit fit", "", truncated] {
            assert_eq!(
                decode_sapling_key(text),
                Err(SaplingKeyError::NotASaplingKey)
            );
        }
    }
}
