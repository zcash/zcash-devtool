//! The age identity files to which this tool encrypts secrets.

use std::fs;
use std::io::Write;
use std::path::Path;

use age::secrecy::{ExposeSecret, SecretString};

use super::private_file::create_private_file;

/// Returns the recipients of an age identity file, and creates the file if it does not exist.
///
/// - Preconditions: none.
/// - Inputs: `identity` is the path of the identity file. `secret` names what the caller
///   encrypts, for the message that tells the operator about a new identity.
/// - Outputs: the recipients that correspond to the identities in the file, or an error if
///   the file cannot be read, parsed or created.
/// - Side effects: if the file does not exist, creates its missing parent directories,
///   creates the file with a new post-quantum identity as [`create_private_file`] does, and
///   prints a message on standard error.
pub(crate) fn recipients_for_identity_file(
    identity: String,
    secret: &str,
) -> Result<Vec<Box<dyn age::Recipient + Send>>, anyhow::Error> {
    if fs::exists(&identity)? {
        return Ok(age::IdentityFile::from_file(identity)?.to_recipients()?);
    }

    eprintln!("Generating a new age identity to encrypt {secret}");
    let new_identity = age::pq::Identity::generate();
    let recipient = new_identity.to_public();
    let created = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    // The path may be inside the wallet directory, which the callers create later.
    let path = Path::new(&identity);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = create_private_file(path)?;
    writeln!(f, "# created: {created}")?;
    writeln!(f, "# public key: {recipient}")?;
    writeln!(f, "{}", new_identity.to_string().expose_secret())?;
    f.flush()?;

    Ok(vec![Box::new(recipient)])
}

/// One identity of an age identity file, and the recipients to which it corresponds.
pub(crate) struct FileIdentity {
    pub(crate) identities: Vec<Box<dyn age::Identity + Send + Sync>>,
    pub(crate) recipients: Vec<Box<dyn age::Recipient + Send>>,
}

/// Reads each identity of an age identity file together with its recipients.
///
/// - Preconditions: none.
/// - Inputs: `path` is the path of the identity file.
/// - Outputs: the identities in the order of the file, or an error if the file cannot be read or
///   parsed.
/// - Side effects: none.
pub(crate) fn file_identities(path: &str) -> Result<Vec<FileIdentity>, anyhow::Error> {
    // This error names the line that age cannot parse.
    age::IdentityFile::from_file(path.to_owned())?;
    let text = SecretString::from(fs::read_to_string(path)?);
    text.expose_secret()
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let file = || age::IdentityFile::from_buffer(line.as_bytes());
            Ok(FileIdentity {
                recipients: file()?.to_recipients()?,
                identities: file()?.into_identities()?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn a_new_identity_file_serves_again() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.txt");
        let identity = path.to_str().unwrap().to_owned();

        assert_eq!(
            recipients_for_identity_file(identity.clone(), "a test")
                .unwrap()
                .len(),
            1
        );
        let created = fs::read(&path).unwrap();
        assert_eq!(
            recipients_for_identity_file(identity, "a test")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(fs::read(&path).unwrap(), created);
    }

    /// Earlier versions of this tool wrote X25519 identities.
    #[test]
    fn an_x25519_identity_file_still_encrypts_and_decrypts() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.txt");
        fs::write(
            &path,
            "AGE-SECRET-KEY-1T2376TDD3NNRFPKVU9VAK8E8HP6P5HW6KL0WTYZAFKAFMQX8SKMSHNQELQ\n",
        )
        .unwrap();
        let identity = path.to_str().unwrap().to_owned();

        let recipients = recipients_for_identity_file(identity.clone(), "a test").unwrap();
        let encryptor =
            age::Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref() as _)).unwrap();
        let mut ciphertext = vec![];
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        writer.write_all(b"secret").unwrap();
        writer.finish().unwrap();

        let identities = age::IdentityFile::from_file(identity)
            .unwrap()
            .into_identities()
            .unwrap();
        let mut plaintext = vec![];
        age::Decryptor::new(&ciphertext[..])
            .unwrap()
            .decrypt(identities.iter().map(|i| i.as_ref() as _))
            .unwrap()
            .read_to_end(&mut plaintext)
            .unwrap();
        assert_eq!(plaintext, b"secret");
    }

    #[test]
    fn a_new_identity_file_gets_its_parent_directories() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join("a")
            .join("wallet")
            .join("identity.txt");
        recipients_for_identity_file(path.to_str().unwrap().to_owned(), "a test").unwrap();
        assert!(path.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_access_a_new_identity_file() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.txt");
        recipients_for_identity_file(path.to_str().unwrap().to_owned(), "a test").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
