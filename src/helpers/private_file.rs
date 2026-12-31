//! Files that hold secrets.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Creates a file that only its owner can access.
///
/// - Preconditions: none.
/// - Inputs: the path of the file.
/// - Outputs: the new file, open for writing, or an error if a file exists at `path` or if
///   the file cannot be created.
/// - Side effects: creates the file. On Unix platforms, its mode is 0600. On other platforms,
///   the file has the default access rights.
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}
