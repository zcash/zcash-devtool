//! Opens the wallet database of an existing wallet.
//!
//! The code of a command expects the schema that the migrations of `zcash_client_sqlite`
//! make. Only `wallet upgrade` applies those migrations to an existing wallet, so after an
//! update of `zcash_client_sqlite` the database can have an older schema. Every command that
//! reads or writes an existing wallet opens it with [`open_wallet_db`] or
//! [`open_wallet_connection`], which refuse such a database.
//!
//! The commands that apply the migrations open the database themselves: `wallet upgrade`,
//! and the commands that create a wallet with [`init_dbs`].
//!
//! [`init_dbs`]: crate::data::init_dbs

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use zcash_client_sqlite::{
    WalletDb,
    wallet::init::{WalletMigrationError, WalletMigrator},
};

use crate::data::get_db_paths;

/// The reasons why a command cannot open the database of an existing wallet.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenWalletError {
    /// At least one migration of `zcash_client_sqlite` has not been applied to the database.
    #[error(
        "this wallet database needs an upgrade before this version of zcash-devtool can use it.\n\
         Run `zcash-devtool wallet -w \"{}\" upgrade`, then run this command again.",
        wallet_dir.display()
    )]
    UpgradeRequired {
        /// The directory of the wallet.
        wallet_dir: PathBuf,
    },
    /// SQLite cannot open or read the database, for example because the file does not exist.
    #[error("cannot open the wallet database {}", path.display())]
    Database {
        /// The path of the database file.
        path: PathBuf,
        source: WalletMigrationError,
    },
}

/// Opens the database of an existing wallet as a [`WalletDb`].
///
/// - Preconditions: none.
/// - Inputs: `wallet_dir` is the directory of the wallet, or `None` for the default
///   directory. `params`, `clock` and `rng` are those of [`WalletDb::from_connection`].
/// - Outputs: the wallet database, to which every migration of `zcash_client_sqlite` has been
///   applied. The errors are those of [`open_wallet_connection`].
/// - Side effects: opens the database file. It writes nothing.
pub(crate) fn open_wallet_db<D: AsRef<Path>, P, CL, R>(
    wallet_dir: Option<D>,
    params: P,
    clock: CL,
    rng: R,
) -> Result<WalletDb<Connection, P, CL, R>, OpenWalletError> {
    open_wallet_connection(wallet_dir)
        .map(|connection| WalletDb::from_connection(connection, params, clock, rng))
}

/// Opens an SQLite connection to the database of an existing wallet.
///
/// Use this function in place of [`open_wallet_db`] when a command needs the connection
/// itself, for example to run its own queries.
///
/// - Preconditions: none.
/// - Inputs: `wallet_dir` is the directory of the wallet, or `None` for the default
///   directory.
/// - Outputs: a connection that meets the requirements of [`WalletDb::from_connection`], to a
///   database to which every migration of `zcash_client_sqlite` has been applied. Errors:
///   [`OpenWalletError::UpgradeRequired`] if a migration has not been applied;
///   [`OpenWalletError::Database`] if the file does not exist, or if SQLite cannot open or
///   read it.
/// - Side effects: opens the database file. It writes nothing, and it does not create a file
///   that does not exist.
pub(crate) fn open_wallet_connection<D: AsRef<Path>>(
    wallet_dir: Option<D>,
) -> Result<Connection, OpenWalletError> {
    let (wallet_dir, path) = get_db_paths(wallet_dir);
    let opened = Connection::open_with_flags(
        &path,
        OpenFlags::default().difference(OpenFlags::SQLITE_OPEN_CREATE),
    )
    .map_err(WalletMigrationError::from)
    .and_then(|connection| {
        rusqlite::vtab::array::load_module(&connection)?;
        let wallet = WalletDb::from_connection(&connection, (), (), ());
        let pending = WalletMigrator::new().pending_migrations(&wallet)?;
        Ok((connection, pending))
    });
    match opened {
        Ok((connection, pending)) if pending.is_empty() => Ok(connection),
        Ok(_) => Err(OpenWalletError::UpgradeRequired { wallet_dir }),
        Err(source) => Err(OpenWalletError::Database { path, source }),
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::fs;

    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use tempfile::TempDir;
    use zcash_client_backend::data_api::WalletRead;
    use zcash_client_sqlite::{
        util::SystemClock,
        wallet::init::{init_wallet_db, migrations::CURRENT_LEAF_MIGRATIONS},
    };
    use zcash_protocol::consensus::TEST_NETWORK;

    use super::*;

    /// The table in which `zcash_client_sqlite` records each migration that it applied.
    const MIGRATIONS_TABLE: &str = "schemer_migrations";

    /// Creates a wallet directory whose database has every migration.
    fn migrated_wallet() -> TempDir {
        let directory = tempfile::tempdir().unwrap();
        let (_, path) = get_db_paths(Some(directory.path()));
        let mut wallet =
            WalletDb::for_path(path, TEST_NETWORK, SystemClock, UnwrapErr(SysRng)).unwrap();
        init_wallet_db(&mut wallet, None).unwrap();
        directory
    }

    fn assert_upgrade_required(directory: &TempDir) {
        let (_, path) = get_db_paths(Some(directory.path()));
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            open_wallet_connection(Some(directory.path())),
            Err(OpenWalletError::UpgradeRequired { wallet_dir }) if wallet_dir == directory.path()
        ));
        assert!(matches!(
            open_wallet_db(Some(directory.path()), TEST_NETWORK, (), ()),
            Err(OpenWalletError::UpgradeRequired { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn opens_a_wallet_that_has_every_migration() {
        let directory = migrated_wallet();
        let wallet = open_wallet_db(Some(directory.path()), TEST_NETWORK, (), ()).unwrap();
        assert!(wallet.get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn refuses_a_wallet_that_lacks_any_leaf_migration() {
        for id in CURRENT_LEAF_MIGRATIONS {
            let directory = migrated_wallet();
            let (_, path) = get_db_paths(Some(directory.path()));
            let removed = Connection::open(path)
                .unwrap()
                .execute(
                    &format!("DELETE FROM {MIGRATIONS_TABLE} WHERE id = ?1"),
                    [&id.as_bytes()[..]],
                )
                .unwrap();
            assert_eq!(removed, 1);
            assert_upgrade_required(&directory);
        }
    }

    #[test]
    fn refuses_a_database_in_which_the_migrator_never_ran() {
        let directory = tempfile::tempdir().unwrap();
        let (_, path) = get_db_paths(Some(directory.path()));
        fs::write(path, []).unwrap();
        assert_upgrade_required(&directory);
    }

    #[test]
    fn does_not_create_a_missing_database() {
        let directory = tempfile::tempdir().unwrap();
        let (_, path) = get_db_paths(Some(directory.path()));
        let error = open_wallet_connection(Some(directory.path())).unwrap_err();
        assert!(matches!(error, OpenWalletError::Database { .. }));
        assert!(error.source().is_some());
        assert!(!path.exists());
    }

    #[test]
    fn upgrade_message_names_the_command_for_the_wallet() {
        let error = OpenWalletError::UpgradeRequired {
            wallet_dir: PathBuf::from("/wallets/my wallet"),
        };
        assert!(
            error
                .to_string()
                .contains("`zcash-devtool wallet -w \"/wallets/my wallet\" upgrade`")
        );
    }
}
