use std::fmt;

use clap::Args;
use secrecy::{ExposeSecret, SecretString};

use zcash_keys::{
    constants::hrp_sapling_extended_spending_key, encoding::encode_extended_spending_key,
    keys::sapling as sapling_keys,
};
use zcash_protocol::consensus::{NetworkConstants as _, Parameters};
use zip32::AccountId;

use crate::{
    config::WalletConfig,
    seed::{Seed, SeedMaterial},
};

// Options accepted for the `display-mnemonic` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the seeds of the wallet with
    #[arg(short, long)]
    identity: String,

    /// allow the printing of the seeds to stdout; false by default
    #[arg(long, default_value = "false")]
    enable: bool,

    /// print the Sapling extended spending key of this ZIP 32 account index of the mnemonic
    /// phrase instead of the phrase; may be repeated. Each key is the ZIP 32 key at m/32'/coin_type'/account',
    /// Bech32-encoded with the network's `secret-extended-key` prefix, as Zecwallet paper
    /// wallets spell it. Each key controls the account's external (non-change) Sapling notes
    /// only. Prints one line per index, in the order given: the index, a space, the key.
    #[arg(long, value_name = "ACCOUNT_INDEX", value_parser = parse_account_index)]
    expose_sapling_extsk: Vec<AccountId>,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;

        if !self.enable {
            println!(
                "WARNING: This command is disabled by default because it prints your unencrypted \
                 mnemonic recovery phrase, seeds or spending keys to `stdout`, which may result in them \
                 being logged in your terminal history. Call this command with the `--enable` \
                 flag set to accept this risk and display the secrets."
            );
        } else if !self.expose_sapling_extsk.is_empty() {
            let params = config.network();
            let seed = config.require_default_seed(&identities)?;
            for account_index in self.expose_sapling_extsk {
                let encoded =
                    sapling_extsk_encoding(&params, seed.bytes().expose_secret(), account_index)?;
                println!("{} {}", u32::from(account_index), encoded);
            }
        } else {
            print!(
                "{}",
                seeds_text(&config.decrypt_seeds(&identities)?).expose_secret()
            );
        }
        Ok(())
    }
}

/// Writes what the user needs in order to recover the seeds of a wallet.
///
/// Preconditions: None.
///
/// Inputs: `seeds` are the seeds of the wallet.
///
/// Outputs: if the wallet holds one seed and has a phrase for it, a line with only the phrase.
/// Otherwise, three lines for each seed: its fingerprint, its kind, and the phrase or the seed in
/// hexadecimal.
///
/// Side effects: None.
fn seeds_text(seeds: &[(SeedMaterial, Seed)]) -> SecretString {
    SecretString::new(match seeds {
        [] => "No mnemonic recovery phrase is available for this wallet.\n".to_owned(),
        [(SeedMaterial::Bip39 { phrase, .. }, _)] => format!("{}\n", phrase.expose_secret()),
        seeds => seeds
            .iter()
            .map(|(material, seed)| {
                let fingerprint = seed.fingerprint();
                match material {
                    SeedMaterial::Bip39 { phrase, language } => format!(
                        "Seed {fingerprint}\n  Kind: BIP 39 mnemonic phrase ({language})\n  \
                         Phrase: {}\n",
                        phrase.expose_secret()
                    ),
                    SeedMaterial::Raw(bytes) => format!(
                        "Seed {fingerprint}\n  Kind: seed without a mnemonic phrase\n  \
                         Hexadecimal: {}\n",
                        hex::encode(bytes.expose_secret())
                    ),
                }
            })
            .collect(),
    })
}

/// Parses a ZIP 32 account index: a decimal integer below 2^31.
fn parse_account_index(s: &str) -> Result<AccountId, String> {
    let index = s
        .parse::<u32>()
        .map_err(|e| format!("not an account index: {e}"))?;
    AccountId::try_from(index).map_err(|_| format!("account index {index} is not below 2^31"))
}

/// A reason that a seed yields no Sapling extended spending key for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtskError {
    /// The seed is shorter than the 32 bytes that ZIP 32 requires.
    SeedTooShort,
    /// ZIP 32 derivation produced no valid key along the account's path.
    NoValidKey(AccountId),
}

impl fmt::Display for ExtskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtskError::SeedTooShort => {
                write!(f, "The wallet's seed is shorter than 32 bytes.")
            }
            ExtskError::NoValidKey(account_index) => write!(
                f,
                "The seed yields no valid Sapling spending key for account index {}.",
                u32::from(*account_index)
            ),
        }
    }
}

impl std::error::Error for ExtskError {}

/// Encodes a seed's Sapling extended spending key for one ZIP 32 account.
///
/// Inputs: the network; the seed; the ZIP 32 account index.
///
/// Output: the Bech32 encoding of the ZIP 32 Sapling extended spending key at
/// m/32'/coin_type'/account', with the network's extended spending key prefix.
///
/// Errors: [`ExtskError::SeedTooShort`] for a seed shorter than 32 bytes;
/// [`ExtskError::NoValidKey`] when derivation along the path yields no valid key.
pub(crate) fn sapling_extsk_encoding<P: Parameters>(
    params: &P,
    seed: &[u8],
    account_index: AccountId,
) -> Result<String, ExtskError> {
    if seed.len() < 32 {
        return Err(ExtskError::SeedTooShort);
    }
    let extsk = sapling_keys::spending_key(seed, params.network_type().coin_type(), account_index)
        .ok_or(ExtskError::NoValidKey(account_index))?;
    Ok(encode_extended_spending_key(
        hrp_sapling_extended_spending_key(params.network_type()),
        &extsk,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    use bip0039::{English, Mnemonic};
    use secrecy::SecretVec;
    use zcash_keys::encoding::decode_extended_spending_key;
    use zcash_protocol::consensus::Network;

    use crate::seed::PhraseLanguage;

    const SEED: [u8; 32] = [7; 32];

    fn with_seed(material: SeedMaterial) -> (SeedMaterial, Seed) {
        let seed = material.seed().unwrap();
        (material, seed)
    }

    fn phrase() -> (SeedMaterial, Seed) {
        let phrase = Mnemonic::<English>::from_entropy([1; 32]).unwrap();
        with_seed(SeedMaterial::Bip39 {
            phrase: SecretString::new(phrase.phrase().to_owned()),
            language: PhraseLanguage::English,
        })
    }

    #[test]
    fn a_single_phrase_is_printed_alone() {
        let text = seeds_text(&[phrase()]);
        let expected = Mnemonic::<English>::from_entropy([1; 32]).unwrap();
        assert_eq!(text.expose_secret(), &format!("{}\n", expected.phrase()));
    }

    #[test]
    fn several_seeds_are_printed_with_their_fingerprints_and_kinds() {
        let raw = || with_seed(SeedMaterial::Raw(SecretVec::new(SEED.to_vec())));
        let raw_text = format!(
            "Seed {}\n  Kind: seed without a mnemonic phrase\n  Hexadecimal: {}\n",
            raw().1.fingerprint(),
            "07".repeat(32)
        );
        let phrase_text = format!(
            "Seed {}\n  Kind: BIP 39 mnemonic phrase (english)\n  Phrase: {}",
            phrase().1.fingerprint(),
            seeds_text(&[phrase()]).expose_secret()
        );
        assert_eq!(seeds_text(&[raw()]).expose_secret(), &raw_text);
        assert_eq!(
            seeds_text(&[phrase(), raw()]).expose_secret(),
            &(phrase_text + &raw_text)
        );
    }

    #[test]
    fn encodes_the_zip32_sapling_key_with_the_network_prefix() {
        for (network, prefix) in [
            (Network::TestNetwork, "secret-extended-key-test1"),
            (Network::MainNetwork, "secret-extended-key-main1"),
        ] {
            let encoded =
                sapling_extsk_encoding(&network, &SEED, AccountId::try_from(3).unwrap()).unwrap();
            assert!(encoded.starts_with(prefix), "{encoded}");

            let expected = sapling::zip32::ExtendedSpendingKey::from_path(
                &sapling::zip32::ExtendedSpendingKey::master(&SEED).unwrap(),
                &[
                    zip32::ChildIndex::hardened(32),
                    zip32::ChildIndex::hardened(network.coin_type()),
                    zip32::ChildIndex::hardened(3),
                ],
            )
            .unwrap();
            let decoded = decode_extended_spending_key(
                hrp_sapling_extended_spending_key(network.network_type()),
                &encoded,
            )
            .unwrap();
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn refuses_a_seed_shorter_than_32_bytes() {
        assert_eq!(
            sapling_extsk_encoding(&Network::TestNetwork, &SEED[..31], AccountId::ZERO),
            Err(ExtskError::SeedTooShort)
        );
    }

    #[test]
    fn parses_account_indices_below_2_31() {
        assert_eq!(parse_account_index("0").map(u32::from), Ok(0),);
        assert_eq!(
            parse_account_index("2147483647").map(u32::from),
            Ok((1 << 31) - 1),
        );
        assert!(parse_account_index("2147483648").is_err());
        assert!(parse_account_index("-1").is_err());
        assert!(parse_account_index("x").is_err());
    }
}
