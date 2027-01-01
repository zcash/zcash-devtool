use std::fs;
use std::num::NonZeroU8;
use std::path::PathBuf;

use anyhow::{Context, anyhow};
use clap::Args;
use secrecy::ExposeSecret;
use zcash_keys::keys::transparent::zip48;

use crate::{config::WalletConfig, seed::Seed};

// Options accepted for the `zip48 verify-account` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// A file containing the key information vector.
    #[clap(short, long)]
    key_info: PathBuf,

    /// A threshold value indicating the number of signatures required to spend from the
    /// address.
    ///
    /// This should be extracted from the wallet descriptor template. For example, if the
    /// template is `sh(sortedmulti(2,@0/**,@1/**,@2/**))` then `required = 2`.
    #[clap(long)]
    required: u8,

    /// age identity file to decrypt the seeds of the wallet with
    #[arg(short, long)]
    identity: String,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> anyhow::Result<()> {
        let config = WalletConfig::read(wallet_dir.as_ref())?;
        let params = config.network();

        let key_info_vector = fs::read_to_string(&self.key_info)?;
        let key_info_vector = || key_info_vector.lines().filter(|line| !line.is_empty());

        let key_info = key_info_vector()
            .map(|line| {
                zip48::AccountPubKey::parse_key_info_expression(line, &params)
                    .ok_or_else(|| anyhow!("Invalid key info expression: {line}"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let required = NonZeroU8::new(self.required)
            .ok_or_else(|| anyhow!("The required-signatures threshold must be nonzero"))?;
        let fvk =
            zip48::FullViewingKey::standard(required, key_info).map_err(|e| anyhow!("{e:?}"))?;

        println!(
            "Wallet descriptor template: {}",
            fvk.wallet_descriptor_template()
        );
        println!("Key information vector:");
        for line in key_info_vector() {
            println!("{line}");
        }
        println!();

        let identities = age::IdentityFile::from_file(self.identity)?.into_identities()?;
        let seeds = config
            .decrypt_seeds(&identities)
            .context("Failed to decrypt the seeds of the wallet")?
            .into_iter()
            .map(|(_, seed)| seed)
            .collect::<Vec<_>>();
        if seeds.is_empty() {
            return Err(anyhow!("Seed must be present to verify a ZIP 48 account"));
        }

        if is_participant(&fvk, &seeds)? {
            println!("This wallet is a participant in the ZIP 48 account.");
        } else {
            println!("WARNING: This wallet is not a participant in the ZIP 48 account!");
        }

        Ok(())
    }
}

/// Returns whether one of `seeds` derives a key of the ZIP 48 account that `fvk` views.
fn is_participant(fvk: &zip48::FullViewingKey, seeds: &[Seed]) -> anyhow::Result<bool> {
    seeds
        .iter()
        .map(|seed| {
            fvk.derive_matching_account_priv_key(seed.bytes().expose_secret())
                .map(|key| key.is_some())
                .map_err(|e| anyhow!("Failed to derive privkey from seed: {e}"))
        })
        .try_fold(false, |any, found| Ok(any || found?))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{data::Network, testing};

    #[test]
    fn a_wallet_is_a_participant_if_any_of_its_seeds_is() {
        let key = |byte| {
            zip48::AccountPrivKey::from_seed(
                &Network::Test,
                testing::seed(byte).bytes().expose_secret(),
                zip32::AccountId::ZERO,
            )
            .unwrap()
            .to_account_pubkey()
        };
        let fvk = zip48::FullViewingKey::standard(NonZeroU8::MIN, vec![key(1), key(2)]).unwrap();
        let participates = |bytes: &[u8]| {
            let seeds: Vec<_> = bytes.iter().map(|byte| testing::seed(*byte)).collect();
            is_participant(&fvk, &seeds).unwrap()
        };
        assert!(participates(&[1]));
        assert!(participates(&[3, 2]));
        assert!(!participates(&[3, 4]));
    }
}
