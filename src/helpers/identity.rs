//! The age identity files to which this tool encrypts secrets.

use std::fs;
use std::io::Write;

use age::secrecy::ExposeSecret;

/// Returns the recipients of an age identity file, and creates the file if it does not exist.
///
/// - Preconditions: none.
/// - Inputs: `identity` is the path of the identity file. `secret` names what the caller
///   encrypts, for the message that tells the operator about a new identity.
/// - Outputs: the recipients that correspond to the identities in the file, or an error if
///   the file cannot be read, parsed or created.
/// - Side effects: if the file does not exist, creates it with a new X25519 identity, and
///   prints a message on standard error.
pub(crate) fn recipients_for_identity_file(
    identity: String,
    secret: &str,
) -> Result<Vec<Box<dyn age::Recipient + Send>>, anyhow::Error> {
    if fs::exists(&identity)? {
        return Ok(age::IdentityFile::from_file(identity)?.to_recipients()?);
    }

    eprintln!("Generating a new age identity to encrypt {secret}");
    let new_identity = age::x25519::Identity::generate();
    let recipient = new_identity.to_public();
    let created = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let mut f = fs::File::create_new(identity)?;
    writeln!(f, "# created: {created}")?;
    writeln!(f, "# public key: {recipient}")?;
    writeln!(f, "{}", new_identity.to_string().expose_secret())?;
    f.flush()?;

    Ok(vec![Box::new(recipient)])
}
