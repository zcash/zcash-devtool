use clap::Subcommand;

pub(crate) mod balance;
pub(crate) mod bonsai;
pub(crate) mod delete_account;
pub(crate) mod derive_address;
pub(crate) mod derive_path;
pub(crate) mod display_mnemonic;
pub(crate) mod enhance;
pub(crate) mod fan_out;
pub(crate) mod find_account;
pub(crate) mod gen_account;
pub(crate) mod gen_addr;
pub(crate) mod get_info;
pub(crate) mod import_sapling_extsk;
pub(crate) mod import_ufvk;
pub(crate) mod import_zewif;
pub(crate) mod init;
pub(crate) mod init_fvk;
pub(crate) mod init_sapling_extsk;
pub(crate) mod init_zewif;
pub(crate) mod inspect;
pub(crate) mod list_accounts;
pub(crate) mod list_addresses;
pub(crate) mod list_tx;
pub(crate) mod list_unspent;
pub(crate) mod pay;
pub(crate) mod propose;
pub(crate) mod reset;
pub(crate) mod restore_mnemonic;
pub(crate) mod send;
pub(crate) mod send_manual;
pub(crate) mod send_max;
pub(crate) mod shield;
pub(crate) mod sync;
pub(crate) mod tree;
pub(crate) mod upgrade;
pub(crate) mod zewif;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Derive addresses and build explicit Bonsai transactions on Testnet or regtest.
    #[command(subcommand)]
    Bonsai(bonsai::Command),

    /// Initialise a new light wallet
    Init(init::Command),

    /// Initialise a new view-only light wallet
    InitFvk(init_fvk::Command),

    /// Initialise a new light wallet, without a seed, from a Sapling extended spending key
    ///
    /// The command prompts for the key, or reads one line from stdin when stdin is not a
    /// terminal.
    InitSaplingExtsk(init_sapling_extsk::Command),

    /// Initialise a new light wallet from a ZeWIF interchange file
    InitZewif(init_zewif::Command),

    /// Restore a wallet from an existing mnemonic phrase
    RestoreMnemonic(restore_mnemonic::Command),

    /// Decrypt and display the wallet's mnemonic recovery phrase, if any.
    DisplayMnemonic(display_mnemonic::Command),

    /// Reset an existing light wallet
    ///
    /// The command restores every account for which the wallet holds a seed or an imported
    /// Sapling spending key. It refuses to delete an account for which the wallet holds no key,
    /// unless you pass `--drop-view-only`.
    Reset(reset::Command),

    /// Import a UFVK
    ImportUfvk(import_ufvk::Command),

    /// Import a Sapling extended spending key as a new account of an existing wallet
    ///
    /// The command prompts for the key, or reads one line from stdin when stdin is not a
    /// terminal.
    ImportSaplingExtsk(import_sapling_extsk::Command),

    /// Import accounts from a ZeWIF interchange file into an existing wallet
    ImportZewif(import_zewif::Command),

    /// Upgrade an existing light wallet
    Upgrade(upgrade::Command),

    /// Report server and chain info as JSON (server URI, chain name, chain tip height)
    GetInfo(get_info::Command),

    /// Scan the chain and sync the wallet
    Sync(sync::Command),

    /// Ensure all transactions have full data available
    Enhance(enhance::Command),

    /// Get the balance in the wallet
    Balance(balance::Command),

    /// Generate a new account in the wallet
    GenerateAccount(gen_account::Command),

    /// Delete an account from the wallet (destructive; permanently removes account-only data)
    DeleteAccount(delete_account::Command),

    /// List the accounts in the wallet
    ListAccounts(list_accounts::Command),

    /// Find the account in the wallet that controls an address
    FindAccount(find_account::Command),

    /// Generate a new address for an account in the wallet
    GenerateAddress(gen_addr::Command),

    /// List the addresses for an account in the wallet
    ListAddresses(list_addresses::Command),

    /// Derive a mnemonic's default unified and transparent addresses, offline
    /// (no wallet or server required). Prints `Unified Address: <ua>` and
    /// `Transparent Address: <t-addr>`.
    DeriveAddress(derive_address::Command),

    /// Derive key material at a particular path below the wallet seed
    DerivePath(derive_path::Command),

    /// List the transactions in the wallet
    ListTx(list_tx::Command),

    /// List the unspent notes and coins of an account, each as a `send-manual --input`
    /// reference followed by its value
    ///
    /// The command omits each note and coin worth no more than the ZIP 317 marginal fee. It
    /// also omits the transparent coins of unmined transactions, immature coinbase coins, and
    /// PQ coins before NU8.
    ListUnspent(list_unspent::Command),

    /// Inspect a transaction the wallet holds, reporting both its structure and
    /// what the wallet's own viewing keys can decrypt
    Inspect(inspect::Command),

    /// Shield transparent funds received by the wallet
    Shield(shield::Command),

    /// Propose a transfer of funds to the given address and display the proposal
    Propose(propose::Command),

    /// Send funds to the given address
    Send(send::Command),

    /// Send all the shielded funds of an account to the given address, less the fee
    ///
    /// The command spends the Sapling, Orchard and Ironwood notes of the account. It does not
    /// spend transparent coins: use `wallet shield` first to include them. It leaves each note
    /// worth no more than the ZIP 317 marginal fee, and each note that another proposal has
    /// locked.
    SendMax(send_max::Command),

    /// Build, sign and send a transaction from the given inputs and outputs, without the
    /// wallet's input selection or change strategy
    SendManual(send_manual::Command),

    /// Self-send a small payment with a high target note count, splitting
    /// change into many notes. Run repeatedly (mining/syncing between
    /// rounds on regtest) to build a synthetic "very active wallet."
    FanOut(fan_out::Command),

    /// Create a transaction fulfilling a payment request
    Pay(pay::Command),

    /// Commands that operate directly on the note commitment trees
    #[command(subcommand)]
    Tree(tree::Command),
}
