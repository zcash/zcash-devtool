use std::fmt;

use anyhow::anyhow;
use clap::Args;
use secrecy::ExposeSecret;

use zcash_keys::{
    constants::hrp_sapling_extended_spending_key, encoding::encode_extended_spending_key,
    keys::sapling as sapling_keys,
};
use zcash_protocol::consensus::{NetworkConstants as _, Parameters};
use zip32::AccountId;

use crate::config::WalletConfig;

// Options accepted for the `display-mnemonic` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to decrypt the mnemonic phrase with
    #[arg(short, long)]
    identity: String,

    /// allow the printing of the mnemonic to stdout; false by default
    #[arg(long, default_value = "false")]
    enable: bool,

    /// print the Sapling extended spending key of this ZIP 32 account index instead of the
    /// mnemonic; may be repeated. Each key is the ZIP 32 key at m/32'/coin_type'/account',
    /// Bech32-encoded with the network's `secret-extended-key` prefix, as Zecwallet paper
    /// wallets spell it. Each key controls the account's external (non-change) Sapling notes
    /// only. Prints one line per index, in the order given: the index, a space, the key.
    #[arg(long, value_name = "ACCOUNT_INDEX", value_parser = parse_account_index)]
    expose_sapling_extsk: Vec<AccountId>,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let mut config = WalletConfig::read(wallet_dir.as_ref())?;
        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;

        if !self.enable {
            println!(
                "WARNING: This command is disabled by default because it prints your unencrypted \
                 mnemonic recovery phrase or spending keys to `stdout`, which may result in them \
                 being logged in your terminal history. Call this command with the `--enable` \
                 flag set to accept this risk and display the secrets."
            );
        } else if !self.expose_sapling_extsk.is_empty() {
            let params = config.network();
            let seed = config
                .decrypt_seed(identities.iter().map(|i| i.as_ref() as _))?
                .ok_or(anyhow!(
                    "No mnemonic recovery phrase is available for this wallet."
                ))?;
            for account_index in self.expose_sapling_extsk {
                let encoded = sapling_extsk_encoding(&params, seed.expose_secret(), account_index)?;
                println!("{} {}", u32::from(account_index), encoded);
            }
        } else if let Some(mnemonic_bytes) =
            config.decrypt_mnemonic(identities.iter().map(|i| i.as_ref() as _))?
        {
            println!("{}", std::str::from_utf8(mnemonic_bytes.expose_secret())?);
        } else {
            println!("No mnemonic recovery phrase is available for this wallet.");
        }
        Ok(())
    }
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

    use zcash_keys::encoding::decode_extended_spending_key;
    use zcash_protocol::consensus::Network;

    const SEED: [u8; 32] = [7; 32];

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
