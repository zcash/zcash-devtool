//! Tests of the import commands with spending keys.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use age::pq;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_backend::data_api::{
    Account as _, AccountPurpose, AccountSource, WalletRead as _,
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock};

use super::{
    fixtures::*,
    secrets::{OmittedKeys, SecretsError, plan_import},
    tests::{add_standalone_taddr, document, run_command_with, unmined_transaction_without_expiry},
    *,
};
use crate::{
    commands::wallet::import_zewif::IncompleteImport,
    config::{AddedKeys, HeldKeysError, WalletConfig},
    data::Network,
    spend_authority::{KeyStore, SpendAuthority},
    testing::{seed, usk},
};

/// The index of the account that contains the older addresses of a zcashd wallet.
const LEGACY_ACCOUNT: u32 = 0x7FFF_FFFF;

/// A directory with an identity file, and with a wallet after an import.
struct Imports {
    directory: tempfile::TempDir,
}

impl Imports {
    fn new() -> Self {
        Self {
            directory: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn identity(&self) -> String {
        self.path("identity.txt").to_str().unwrap().to_owned()
    }

    /// Writes a new identity to a file.
    fn add_identity(&self, name: &str) -> pq::Identity {
        let identity = pq::Identity::generate();
        let text = identity.to_string();
        std::fs::write(
            self.path(name),
            age::secrecy::ExposeSecret::expose_secret(&text),
        )
        .unwrap();
        identity
    }

    async fn run(
        &self,
        command: &str,
        document: &::zewif::Zewif,
        options: &[&str],
    ) -> anyhow::Result<()> {
        let options = [&["--offline"], options].concat();
        run_command_with(self.directory.path(), command, document, &options).await
    }

    /// Runs a command with the identity file of the directory.
    async fn run_with_keys(&self, command: &str, document: &::zewif::Zewif) -> anyhow::Result<()> {
        self.run(command, document, &["--identity", &self.identity()])
            .await
    }

    fn config_text(&self) -> String {
        std::fs::read_to_string(self.path("wallet").join("keys.toml")).unwrap()
    }

    fn db(&self) -> WalletDb<rusqlite::Connection, Network, SystemClock, UnwrapErr<SysRng>> {
        crate::wallet_db::open_wallet_db(
            Some(&self.path("wallet")),
            NETWORK,
            SystemClock,
            UnwrapErr(SysRng),
        )
        .unwrap()
    }

    /// The accounts of the wallet by name, each with its identifier, and whether the wallet can
    /// spend from it. Checks that the database marks an account as spending exactly if the wallet
    /// holds the key of its viewing key.
    fn accounts(&self) -> BTreeMap<String, (AccountUuid, bool)> {
        let db = self.db();
        let config = WalletConfig::read(Some(self.path("wallet"))).unwrap();
        let identities = if self.path("identity.txt").exists() {
            identities_of(&self.identity()).unwrap()
        } else {
            vec![]
        };
        db.get_account_ids()
            .unwrap()
            .into_iter()
            .map(|id| {
                let account = db.get_account(id).unwrap().unwrap();
                let marked = match account.source() {
                    AccountSource::Derived { .. } => true,
                    AccountSource::Imported { purpose, .. } => {
                        matches!(purpose, AccountPurpose::Spending { .. })
                    }
                };
                let authority = KeyStore::for_accounts(&config, &identities, [&account])
                    .unwrap()
                    .authority(&NETWORK, &account);
                assert_eq!(marked, authority.is_ok(), "{:?}", account.source());
                if let Ok(SpendAuthority::Seed { usk, .. } | SpendAuthority::SaplingKey { usk }) =
                    authority
                {
                    let held = usk.to_unified_full_viewing_key();
                    let ufvk = account.ufvk().unwrap();
                    assert!(
                        held.sapling().map(|key| key.to_bytes())
                            == ufvk.sapling().map(|key| key.to_bytes())
                    );
                    assert_eq!(held.has_orchard(), ufvk.has_orchard());
                }
                (account.name().unwrap().to_owned(), (id, marked))
            })
            .collect()
    }

    /// The names of the accounts of the wallet, and whether the wallet can spend from each.
    fn spendable(&self) -> Vec<(String, bool)> {
        let accounts = self.accounts().into_iter();
        accounts
            .map(|(name, (_, spendable))| (name, spendable))
            .collect()
    }
}

fn named(name: &str, mut account: ::zewif::Account) -> ::zewif::Account {
    account.set_name(name);
    account
}

/// An account with the viewing key that a seed derives at an account index.
fn unified(name: &str, byte: u8, index: u32) -> ::zewif::Account {
    let keys = usk(NETWORK, &seed(byte), index);
    named(
        name,
        account(ufvk_of(&keys), Some(source(byte, index, None))),
    )
}

/// The account of the transparent addresses that a seed derives at an account index.
fn address_set(name: &str, byte: u8, index: u32) -> ::zewif::Account {
    let viewing_key = ::zewif::AccountViewingKey::TransparentAddressSet;
    named(name, account(viewing_key, Some(source(byte, index, None))))
}

fn with_secrets(accounts: Vec<::zewif::Account>, store: ::zewif::SecretStore) -> ::zewif::Zewif {
    let mut document = document(accounts);
    document.set_secrets(::zewif::Secrets::Plain(store));
    document
}

fn expected(accounts: &[(&str, bool)]) -> Vec<(String, bool)> {
    let accounts = accounts.iter();
    accounts
        .map(|(name, spendable)| ((*name).to_owned(), *spendable))
        .collect()
}

#[tokio::test]
async fn a_new_wallet_can_spend_from_every_account_whose_key_the_document_has() {
    let imports = Imports::new();
    let (held, missing) = (sapling_key(5), sapling_key(6));
    let mut watched = sapling_account(&sapling_key(7), None);
    watched.set_purpose(::zewif::AccountPurpose::ViewOnly);
    let accounts = vec![
        unified("a unified", 1, 0),
        address_set("b addresses", 1, LEGACY_ACCOUNT),
        named("c key", sapling_account(&held, None)),
        named(
            "d legacy address",
            sapling_account(&legacy_key(1, 3), Some(source(1, LEGACY_ACCOUNT, Some(3)))),
        ),
        named(
            "e legacy address as unified",
            account(
                sapling_ufvk(&legacy_key(1, 4)),
                Some(source(1, LEGACY_ACCOUNT, Some(4))),
            ),
        ),
        named("f no key", sapling_account(&missing, None)),
        unified("g no seed", 2, 0),
        named("h watched", watched),
    ];
    let store = store(vec![raw_seed(1)], &[&held, &sapling_key(7)]);
    imports
        .run_with_keys("init-zewif", &with_secrets(accounts, store))
        .await
        .unwrap();
    assert_eq!(
        imports.spendable(),
        expected(&[
            ("a unified", true),
            ("b addresses", true),
            ("c key", true),
            ("d legacy address", true),
            ("e legacy address as unified", true),
            ("f no key", false),
            ("g no seed", false),
            ("h watched", false),
        ])
    );
}

#[tokio::test]
async fn an_import_adds_keys_and_accounts_to_an_existing_wallet() {
    let imports = Imports::new();
    let first = with_secrets(vec![unified("first", 1, 0)], store(vec![raw_seed(1)], &[]));
    imports.run_with_keys("init-zewif", &first).await.unwrap();

    // The second document has the seed of the first one too, encrypted to the same identity.
    let key = sapling_key(5);
    let accounts = vec![
        unified("second", 1, 1),
        unified("third", 2, 0),
        named("key", sapling_account(&key, None)),
    ];
    let mut second = document(accounts);
    let recipients = age::IdentityFile::from_file(imports.identity())
        .unwrap()
        .to_recipients()
        .unwrap();
    let encrypted = store(vec![raw_seed(1), raw_seed(2)], &[&key])
        .encrypt(recipients.iter().map(|recipient| recipient.as_ref() as _))
        .unwrap();
    second.set_secrets(::zewif::Secrets::Encrypted(encrypted));
    imports
        .run_with_keys("import-zewif", &second)
        .await
        .unwrap();

    assert_eq!(
        imports.spendable(),
        expected(&[
            ("first", true),
            ("key", true),
            ("second", true),
            ("third", true)
        ])
    );
    assert_eq!(imports.config_text().matches("[[seed]]").count(), 2);
}

#[tokio::test]
async fn a_view_only_import_stores_no_key() {
    let imports = Imports::new();
    let key = sapling_key(5);
    let accounts = vec![
        named("key", sapling_account(&key, None)),
        unified("unified", 1, 0),
    ];
    let document = with_secrets(accounts, store(vec![raw_seed(1)], &[&key]));
    imports
        .run("init-zewif", &document, &["--view-only"])
        .await
        .unwrap();
    assert_eq!(
        imports.spendable(),
        expected(&[("key", false), ("unified", false)])
    );
    let config = imports.config_text();
    assert!(!config.contains("seed") && !config.contains("sapling_extsk"));
}

#[tokio::test]
async fn the_user_chooses_between_keys_and_view_only() {
    let imports = Imports::new();
    let document = with_secrets(vec![unified("a", 1, 0)], store(vec![raw_seed(1)], &[]));
    for command in ["init-zewif", "import-zewif"] {
        for options in [&[][..], &["--view-only", "--identity", "identity.txt"]] {
            let error = imports.run(command, &document, options).await.unwrap_err();
            assert!(error.downcast_ref::<clap::Error>().is_some(), "{error}");
        }
    }
}

#[tokio::test]
async fn a_new_wallet_is_not_created_if_the_keys_cannot_be_read() {
    let imports = Imports::new();
    let accounts = || vec![unified("a", 1, 0)];

    let error = imports
        .run_with_keys("init-zewif", &document(accounts()))
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(SecretsError::NoSecrets)
    ));

    let recipient = pq::Identity::generate().to_public();
    let encrypted = store(vec![raw_seed(1)], &[])
        .encrypt(std::iter::once(&recipient as _))
        .unwrap();
    let mut document = document(accounts());
    document.set_secrets(::zewif::Secrets::Encrypted(encrypted));
    let error = imports
        .run_with_keys("init-zewif", &document)
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<MissingIdentityFile>().is_some());
    // The commands create an identity file only when they store keys.
    assert!(!imports.path("identity.txt").exists());

    imports.add_identity("identity.txt");
    let error = imports
        .run_with_keys("init-zewif", &document)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(SecretsError::Decrypt(_))
    ));
    assert!(!imports.path("wallet").exists());
}

/// The bytes of the files that an import changes.
fn wallet_files(wallet: &Path) -> [Vec<u8>; 2] {
    ["keys.toml", "data.sqlite"].map(|name| std::fs::read(wallet.join(name)).unwrap())
}

#[tokio::test]
async fn an_import_of_a_known_account_changes_nothing() {
    let imports = Imports::new();
    let existing = document(vec![unified("existing", 1, 0)]);
    imports
        .run("init-zewif", &existing, &["--view-only"])
        .await
        .unwrap();
    imports.add_identity("identity.txt");
    let before = wallet_files(&imports.path("wallet"));
    let id = imports.accounts()["existing"].0;

    // Only the transparent items of the two viewing keys are in the document.
    let accounts = vec![unified("new", 1, 1), address_set("same", 1, 0)];
    let document = with_secrets(accounts, store(vec![raw_seed(1)], &[]));
    let error = imports
        .run_with_keys("import-zewif", &document)
        .await
        .unwrap_err();
    let text = error.to_string();
    let Some(ZewifCommandError::KnownAccounts(known)) = error.downcast_ref() else {
        panic!("{text}");
    };
    let expected = KnownAccount {
        document: "same".to_owned(),
        wallet: "existing".to_owned(),
        id,
    };
    assert_eq!(known, &[expected]);
    assert!(text.contains("'same'") && text.contains("'existing'"));
    assert!(wallet_files(&imports.path("wallet")) == before);
}

#[tokio::test]
async fn a_document_whose_accounts_overlap_changes_nothing() {
    let imports = Imports::new();
    let first = with_secrets(vec![unified("first", 1, 0)], store(vec![raw_seed(1)], &[]));
    imports.run_with_keys("init-zewif", &first).await.unwrap();
    let before = wallet_files(&imports.path("wallet"));

    // The wallet library would add the keys of the second account to the first one, and leave
    // that account view-only.
    let keys = usk(NETWORK, &seed(2), 0);
    let mut watched = sapling_account(keys.sapling().unwrap(), None);
    watched.set_purpose(::zewif::AccountPurpose::ViewOnly);
    let accounts = vec![named("watched", watched), unified("second", 2, 0)];
    let document = with_secrets(accounts, store(vec![raw_seed(2)], &[]));
    let error = imports
        .run_with_keys("import-zewif", &document)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(SecretsError::OverlappingAccounts { .. })
    ));
    assert!(wallet_files(&imports.path("wallet")) == before);
}

#[tokio::test]
async fn an_identity_that_does_not_decrypt_the_keys_of_the_wallet_is_refused() {
    let imports = Imports::new();
    let first = with_secrets(vec![unified("first", 1, 0)], store(vec![raw_seed(1)], &[]));
    imports.run_with_keys("init-zewif", &first).await.unwrap();
    let before = wallet_files(&imports.path("wallet"));

    let second = with_secrets(vec![unified("second", 2, 0)], store(vec![raw_seed(2)], &[]));
    let other = imports.path("other.txt").to_str().unwrap().to_owned();
    let options = ["--identity", &other];
    let error = imports
        .run("import-zewif", &second, &options)
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<MissingIdentityFile>().is_some());
    imports.add_identity("other.txt");
    let error = imports
        .run("import-zewif", &second, &options)
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<HeldKeysError>().is_some(), "{error:?}");
    assert!(wallet_files(&imports.path("wallet")) == before);
}

/// Earlier versions of this tool wrote X25519 identities, and `zcashd-to-zewif` writes a
/// post-quantum identity. age does not encrypt to both kinds together.
#[tokio::test]
async fn a_file_with_two_kinds_of_identity_keeps_the_keys_of_the_wallet_under_its_own_identity() {
    const X25519: &str =
        "AGE-SECRET-KEY-1T2376TDD3NNRFPKVU9VAK8E8HP6P5HW6KL0WTYZAFKAFMQX8SKMSHNQELQ\n";
    for document_first in [false, true] {
        let imports = Imports::new();
        let file = imports.path("identity.txt");
        std::fs::write(&file, X25519).unwrap();
        let first = with_secrets(vec![unified("first", 1, 0)], store(vec![raw_seed(1)], &[]));
        imports.run_with_keys("init-zewif", &first).await.unwrap();

        let key = sapling_key(3);
        let identity = imports.add_identity("document.txt");
        let secrets = store(vec![raw_seed(2)], &[&key])
            .encrypt(std::iter::once(&identity.to_public() as _))
            .unwrap();
        let accounts = vec![
            unified("second", 2, 0),
            named("third", sapling_account(&key, None)),
        ];
        let mut second = document(accounts);
        second.set_secrets(::zewif::Secrets::Encrypted(secrets));
        let of_document = std::fs::read_to_string(imports.path("document.txt")).unwrap();
        let both = if document_first {
            of_document + "\n" + X25519
        } else {
            X25519.to_owned() + &of_document
        };
        std::fs::write(&file, both).unwrap();
        imports
            .run_with_keys("import-zewif", &second)
            .await
            .unwrap();

        // The identity of the wallet alone decrypts every key.
        std::fs::write(&file, X25519).unwrap();
        assert_eq!(
            imports.spendable(),
            expected(&[("first", true), ("second", true), ("third", true)])
        );
    }
}

#[tokio::test]
async fn an_import_that_failed_after_it_stored_the_keys_can_be_repeated() {
    let imports = Imports::new();
    let first = with_secrets(vec![unified("first", 1, 0)], store(vec![raw_seed(1)], &[]));
    imports.run_with_keys("init-zewif", &first).await.unwrap();

    // The importer refuses a transaction with another ID than the recorded one.
    let second = with_secrets(vec![unified("second", 2, 0)], store(vec![raw_seed(2)], &[]));
    let mut invalid = second.clone();
    let mut transaction = ::zewif::Transaction::new(::zewif::TxId::from_bytes([7; 32]));
    let data = unmined_transaction_without_expiry().tx_data().cloned();
    transaction.set_tx_data(data.unwrap());
    invalid.add_transaction(transaction.txid(), transaction);
    let error = imports
        .run_with_keys("import-zewif", &invalid)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(IncompleteImport::KeysOnly(ZewifCommandError::Import(_)))
    ));
    assert_eq!(imports.spendable(), expected(&[("first", true)]));
    let config = imports.config_text();
    assert_eq!(config.matches("[[seed]]").count(), 2);

    imports
        .run_with_keys("import-zewif", &second)
        .await
        .unwrap();
    assert_eq!(
        imports.spendable(),
        expected(&[("first", true), ("second", true)])
    );
    assert_eq!(imports.config_text(), config);
}

#[tokio::test]
async fn standalone_addresses_stay_with_their_account_beside_an_address_set() {
    let imports = Imports::new();
    let mut set = address_set("", 1, LEGACY_ACCOUNT);
    let of_set = add_standalone_taddr(&mut set, 0x11);
    let mut unified = unified("unified", 1, 0);
    let of_unified = add_standalone_taddr(&mut unified, 0x22);
    // The importer has no seed for this account, and leaves it out.
    let skipped = address_set("skipped", 2, 0);
    let document = with_secrets(vec![skipped, set, unified], store(vec![raw_seed(1)], &[]));
    imports
        .run_with_keys("init-zewif", &document)
        .await
        .unwrap();

    let accounts = imports.accounts();
    assert_eq!(accounts.len(), 2);
    let db = imports.db();
    for (name, own, other) in [
        ("", &of_set, &of_unified),
        ("unified", &of_unified, &of_set),
    ] {
        let id = accounts[name].0;
        let addresses = db.get_transparent_receivers(id, true, true).unwrap();
        assert!(addresses.contains_key(own) && !addresses.contains_key(other));
    }
}

#[test]
fn the_importer_cannot_return_a_key_that_the_wallet_does_not_hold() {
    let accounts = vec![unified("a", 1, 0)];
    let held = store(vec![raw_seed(1)], &[]);
    let plan = plan_import(&NETWORK, &document(accounts), Some(&held)).unwrap();
    let mut sink = StoredKeys(&plan);
    assert!(sink.store_seed(&raw_seed(1)).is_ok());
    assert!(sink.store_seed(&raw_seed(2)).is_err());
    assert!(
        sink.store_sapling_key(&sapling_entry(&sapling_key(1)))
            .is_err()
    );
}

#[test]
fn the_report_warns_about_every_kind_of_omitted_key() {
    let added = AddedKeys {
        seeds: 2,
        sapling: 1,
    };
    let id = AccountUuid::from_uuid(uuid::Uuid::from_u128(7));
    let report = KeyReport {
        spendable: vec![("savings".to_owned(), id)],
        unspendable: vec!["sprout".to_owned()],
        omitted: OmittedKeys {
            transparent: 3,
            sapling: 4,
            sprout: 5,
            unified: 6,
        },
    };
    assert_eq!(
        key_report_lines(&report, &added),
        [
            "Stored 2 new seed(s) and 1 new Sapling spending key(s)",
            "This wallet can spend from 1 imported account(s):",
            "  - 'savings' (00000000-0000-0000-0000-000000000007)",
            "WARNING: the ZeWIF file marks account 'sprout' as spending, but this wallet cannot \
             spend from it",
            "WARNING: this wallet did not store 3 standalone transparent spending key(s)",
            "WARNING: this wallet did not store 4 Sapling spending key(s) that belong to no \
             imported account",
            "WARNING: this wallet did not store 5 Sprout spending key(s)",
            "WARNING: this wallet did not store 6 unified spending key(s)",
            "Keep the ZeWIF file and its identity file: they may be the only copy of these keys.",
        ]
    );
    let complete = KeyReport {
        omitted: OmittedKeys::default(),
        unspendable: vec![],
        ..report
    };
    assert_eq!(key_report_lines(&complete, &added).len(), 3);
}
