//! The lock that prevents two `migration` commands from changing one wallet at the same time.
//!
//! A command reads the migration, and can then create proofs or wait for a server before it
//! writes the migration back. The store writes the whole migration, to the record that is in
//! progress at that time. Without the lock, such a write could restore a migration that
//! `migration cancel` cancelled in the meantime, or overwrite its replacement.

use std::{
    fs::{File, OpenOptions, TryLockError},
    io,
    path::{Path, PathBuf},
};

use crate::data::get_db_paths;

/// The name of the lock file in the wallet directory.
const LOCK_FILE: &str = "migration.lock";

/// The reasons why a command cannot lock the migrations of a wallet.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LockError {
    /// Another command holds the lock.
    #[error(
        "another `migration` command is changing this wallet; wait until it finishes, then run \
         this command again"
    )]
    Held,
    /// The operating system cannot open or lock the file.
    #[error("cannot lock {}", path.display())]
    Io {
        /// The path of the lock file.
        path: PathBuf,
        source: io::Error,
    },
}

/// A lock on all the migrations of a wallet.
///
/// A command that changes a migration holds this value from before it reads the migration until
/// after it writes the migration back. The operating system releases the lock when the process
/// ends, so a command that fails does not block later commands.
#[derive(Debug)]
#[must_use = "the lock is released when this value is dropped"]
pub(crate) struct MigrationLock {
    _file: File,
}

impl MigrationLock {
    /// Locks the migrations of a wallet.
    ///
    /// - Preconditions: none.
    /// - Inputs: `wallet_dir` is the directory of the wallet, or `None` for the default
    ///   directory.
    /// - Outputs: the lock. [`LockError::Held`] if another command holds it. [`LockError::Io`] if
    ///   the lock file cannot be opened or locked, for example because the directory does not
    ///   exist.
    /// - Side effects: creates the lock file if it does not exist. The file stays in the
    ///   directory after the lock is released.
    pub(crate) fn acquire<D: AsRef<Path>>(wallet_dir: Option<D>) -> Result<Self, LockError> {
        let path = get_db_paths(wallet_dir).0.join(LOCK_FILE);
        let locked = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(TryLockError::Error)
            .and_then(|file| file.try_lock().map(|()| file));
        match locked {
            Ok(file) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(LockError::Held),
            Err(TryLockError::Error(source)) => Err(LockError::Io { path, source }),
        }
    }
}
