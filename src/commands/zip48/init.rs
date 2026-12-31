use std::io;

use age::secrecy::{ExposeSecret, SecretString};
use bip0039::{Count, English, Mnemonic};
use clap::Args;

use zcash_protocol::consensus::{self, Parameters};

use crate::{
    config::WalletConfig,
    data::{Network, init_dbs},
    helpers::identity::recipients_for_identity_file,
};

// Options accepted for the `zip48 init` command
#[derive(Debug, Args)]
pub(crate) struct Command {
    /// age identity file to encrypt the mnemonic phrase to (generated if it doesn't exist)
    #[arg(short, long)]
    identity: String,

    /// Initialise the wallet with a new mnemonic phrase (default is to ask for a phrase)
    #[arg(long, required = false)]
    new: bool,

    /// The network the wallet will be used with: \"test\", \"main\", or \"regtest\"
    /// (requires the `regtest_support` feature)
    #[arg(short, long)]
    #[arg(value_parser = Network::parse)]
    network: Network,
}

impl Command {
    pub(crate) fn run(self, wallet_dir: Option<String>) -> Result<(), anyhow::Error> {
        let params = self.network;

        let recipients = recipients_for_identity_file(self.identity, "the mnemonic phrase")?;

        // Parse or create the wallet's mnemonic phrase.
        let mnemonic = if self.new {
            eprintln!("Generating a new mnemonic phrase");
            Mnemonic::generate(Count::Words24)
        } else {
            eprintln!("Please enter the mnemonic phrase:");
            let mut buf = String::with_capacity(1024);
            let res = io::stdin().read_line(&mut buf);
            let phrase = SecretString::new(buf.into_boxed_str());
            res?;
            <Mnemonic<English>>::from_phrase(phrase.expose_secret())?
        };

        // Save the wallet keys to disk.
        WalletConfig::init_with_mnemonic(
            wallet_dir.as_ref(),
            recipients.iter().map(|r| r.as_ref() as _),
            &mnemonic,
            params
                .activation_height(consensus::NetworkUpgrade::Nu6)
                .expect("active"),
            self.network,
        )?;

        // Initialise the block and wallet DBs.
        let _ = init_dbs(params, wallet_dir.as_ref())?;

        Ok(())
    }
}
