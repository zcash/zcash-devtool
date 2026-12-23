//! The setup messages of a post-quantum threshold wallet, independent of the transport.
//!
//! The draft Revision 1 of ZIP 48 specifies the fields of a key batch and of a policy, but
//! not their byte encoding. The encoding here, the policy ID ([`Policy::id`]) and the batch
//! digest ([`BatchDigest`]) are therefore provisional and devtool's own: other wallets
//! cannot read them.
//! [zcash/zips#1578] asks ZIP 48 to specify the encoding, and [zcash/librustzcash#3657]
//! adds the policy and key batch types to librustzcash. This module then moves to those
//! types.
//!
//! [zcash/zips#1578]: https://github.com/zcash/zips/issues/1578
//! [zcash/librustzcash#3657]: https://github.com/zcash/librustzcash/issues/3657
//!
//! Every message here is a byte string that starts with a header:
//!
//! ```text
//! header = "ZPQM" || version (01) || type || network (00 Mainnet, 01 Testnet, 02 Regtest)
//! ```
//!
//! The version, the type and the network are one byte each.
//!
//! A message has two forms. The text form is Base64 between a `BEGIN` line and an `END`
//! line (see [`armor`]); a text message or a file can hold it, and it is the default
//! form of a file. The binary form is the bytes as they are. A later transport carries
//! the same bytes. ZIP 48 requires a channel that authenticates the cosigner as the sender
//! of its key batch; the text form does not authenticate anyone.
//!
//! Encoding rules:
//! - An account, a script type and a key index are `u32` values in little-endian order.
//! - A name is the CompactSize number of its bytes, then 1 to 32 bytes of UTF-8.
//! - A list of keys is the CompactSize number of keys, then each 40-byte key.
//!
//! Terms: a *key batch* is the message with which one cosigner gives keys. A *key list* is
//! all keys of one cosigner inside a policy, from key index 0.

use std::fmt;
use std::io::{self, Cursor, Read, Write};

use nonempty::NonEmpty;
use transparent::bundle::pq::{
    bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
    threshold::{MAX_KEYS, MIN_KEYS},
};
use zcash_encoding::CompactSize;
use zcash_keys::keys::transparent::pq::{
    PqKeyIndex,
    zip48::{self, PqWalletPolicy},
};
use zcash_protocol::consensus::NetworkType;
use zip32::{AccountId, fingerprint::SeedFingerprint};

/// The first bytes of every message.
pub(crate) const MAGIC: [u8; 4] = *b"ZPQM";

/// The version of the message format.
pub(crate) const VERSION: u8 = 1;

/// `PQScriptType` of the draft Revision 1 of ZIP 48. Provisional.
///
/// librustzcash holds this value in a private constant. The test
/// `the_script_type_is_the_path_element_of_librustzcash` compares the two.
pub(crate) const PQ_SCRIPT_TYPE: u32 = 133_273;

/// The longest name of a cosigner or of a threshold wallet, in bytes of UTF-8.
pub(crate) const MAX_NAME_BYTES: usize = 32;

/// The most keys in one key batch. ZIP 48 sets no bound; this one bounds the size of a
/// message and the time that a hardware signer needs to derive the keys.
pub(crate) const MAX_BATCH_KEYS: usize = 100;

/// The number of key indices: 2^31, the hardened child indices of ZIP 32.
const KEY_INDEX_COUNT: u64 = 1 << 31;

/// The BLAKE2b personalization of a policy ID.
const POLICY_ID_PERSONALIZATION: &[u8; 16] = b"ZcashPQMultisigP";

/// The BLAKE2b personalization of a batch digest.
const BATCH_DIGEST_PERSONALIZATION: &[u8; 16] = b"ZcashPQMultisigB";

/// The length of a batch digest in bytes.
const BATCH_DIGEST_BYTES: usize = 16;

/// The first and the last of the two ranges of Unicode characters that change the
/// direction of displayed text.
const DIRECTION_OVERRIDES: [(char, char); 2] = [('\u{202A}', '\u{202E}'), ('\u{2066}', '\u{2069}')];

/// A failure to build or read a message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum MessageError {
    /// The message ends before its last field.
    #[error("the message is truncated")]
    Truncated,
    /// The bytes do not start with the magic bytes of a message.
    #[error("the data is not a PQ multisig message")]
    NotAMessage,
    /// The message has a version that this program does not read.
    #[error("unsupported message version {0}")]
    UnsupportedVersion(u8),
    /// The message is of another type than the one expected.
    #[error("expected a {expected:?} message, found type {found}")]
    WrongType { expected: MessageType, found: u8 },
    /// The network byte is unknown.
    #[error("unknown network byte {0}")]
    UnknownNetwork(u8),
    /// Bytes follow the last field of the message.
    #[error("{0} bytes follow the end of the message")]
    TrailingBytes(usize),
    /// A name is empty.
    #[error("a name must not be empty")]
    EmptyName,
    /// A name is longer than [`MAX_NAME_BYTES`].
    #[error("a name has {0} bytes; the limit is {MAX_NAME_BYTES}")]
    NameTooLong(u64),
    /// A name is not UTF-8.
    #[error("a name is not UTF-8")]
    NameNotUtf8,
    /// A name holds a control character or a character that changes the text direction.
    /// Such a character could change how a terminal displays the policy.
    #[error("a name holds a control character or a text-direction character")]
    NameNotPrintable,

    /// A key list names another script type than [`PQ_SCRIPT_TYPE`].
    #[error("script type {0} is not the post-quantum threshold script type")]
    WrongScriptType(u32),
    /// A key list uses a key mode other than the regular mode.
    #[error("key mode {0} is not supported")]
    UnsupportedMode(u8),
    /// An account is 2^31 or more.
    #[error("an account is out of range")]
    AccountOutOfRange,
    /// A key index is 2^31 or more.
    #[error("a key index is out of range")]
    IndexOutOfRange,
    /// A key batch has no key or more than [`MAX_BATCH_KEYS`] keys.
    #[error("a key batch has {0} keys; it must have 1 to {MAX_BATCH_KEYS}")]
    BatchSize(u64),
    /// A key list of a policy has no key or more keys than there are key indices.
    #[error("a key list of the policy has {0} keys; it must have 1 to 2^31")]
    KeyListSize(u64),
    /// A policy starts from a key batch whose first key index is not 0.
    #[error("a policy needs batches that start at key index 0, not {0}")]
    NotInitialBatch(u32),
    /// The key batches are for different networks.
    #[error("the key batches are for different networks")]
    NetworkMismatch,
    /// A policy has fewer than [`MIN_KEYS`] or more than [`MAX_KEYS`] cosigners.
    #[error("a policy has {0} cosigners; it must have {MIN_KEYS} to {MAX_KEYS}")]
    CosignerCount(usize),
    /// The threshold is 0, or more than the number of cosigners.
    #[error("a threshold of {required} is invalid for {cosigners} cosigners")]
    RequiredOutOfRange { required: u8, cosigners: usize },
    /// A public key occurs more than once.
    #[error("a public key occurs more than once")]
    DuplicateKey,
    /// Two cosigners have the same seed fingerprint and account.
    #[error("two cosigners have the same seed fingerprint and account")]
    DuplicateCosigner,
    /// Two cosigners have the same name. A user names each other cosigner to confirm its
    /// batch digest, so every name of a policy must be distinct.
    #[error("two cosigners have the name {0}")]
    DuplicateName(String),
    /// No text block of the expected type is in the text.
    #[error("no {0} block in the text")]
    ArmorMissing(&'static str),
    /// The text block is not valid Base64.
    #[error("the text block is not valid Base64")]
    ArmorNotBase64,
}

/// Maps a read failure of an in-memory message to [`MessageError::Truncated`].
///
/// A [`Cursor`] over a byte slice fails a read only when the slice ends too early.
fn truncated(_: io::Error) -> MessageError {
    MessageError::Truncated
}

/// The type byte of a message. Type 1 (a key request to the cosigner's own signer) and
/// types 4 to 6 are reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum MessageType {
    /// The keys of one cosigner: [`KeyBatch`].
    KeyBatch = 2,
    /// A threshold wallet: [`Policy`].
    Policy = 3,
}

impl MessageType {
    /// The label of the text block of this message type.
    pub(crate) fn armor_label(self) -> &'static str {
        match self {
            Self::KeyBatch => "KEY BATCH",
            Self::Policy => "POLICY",
        }
    }
}

/// The name of a cosigner or a wallet: from 1 to [`MAX_NAME_BYTES`] bytes of UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Name(String);

impl Name {
    pub(crate) fn new(name: String) -> Result<Self, MessageError> {
        if name.is_empty() {
            Err(MessageError::EmptyName)
        } else if name.len() > MAX_NAME_BYTES {
            Err(MessageError::NameTooLong(
                // A `usize` length fits in a `u64` on every supported platform.
                u64::try_from(name.len()).unwrap_or(u64::MAX),
            ))
        } else if name.chars().any(|character| {
            character.is_control()
                || DIRECTION_OVERRIDES
                    .iter()
                    .any(|(first, last)| (*first..=*last).contains(&character))
        }) {
            Err(MessageError::NameNotPrintable)
        } else {
            Ok(Self(name))
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        CompactSize::write(&mut writer, self.0.len())?;
        writer.write_all(self.0.as_bytes())
    }

    fn read<R: Read>(mut reader: R) -> Result<Self, MessageError> {
        let length = CompactSize::read(&mut reader).map_err(truncated)?;
        let length = usize::try_from(length)
            .ok()
            .filter(|length| *length <= MAX_NAME_BYTES)
            .ok_or(MessageError::NameTooLong(length))?;
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes).map_err(truncated)?;
        Self::new(String::from_utf8(bytes).map_err(|_| MessageError::NameNotUtf8)?)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A policy ID: the BLAKE2b-256 hash, with the personalization `ZcashPQMultisigP`, of all
/// bytes of a [`Policy`] message. It covers the header, the names and the order of the
/// cosigners, so two cosigners with the same policy ID hold the same policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PolicyId([u8; 32]);

impl PolicyId {
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for PolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// A batch digest: the BLAKE2b hash, with a 16-byte output and the personalization
/// `ZcashPQMultisigB`, of all bytes of a [`KeyBatch`] message.
///
/// Provisional and devtool's own, like the encoding that it hashes: ZIP 48 specifies no
/// digest. A cosigner reads the digest of its batch out to the other cosigners over a
/// channel that authenticates it, and each of them compares it with the digest that
/// [`Policy::batch_digest`] gives for that cosigner. A change to the name, the seed
/// fingerprint, the account or a key changes the digest. To make another batch with the
/// same digest, an attacker needs about 2^128 hash evaluations.
///
/// The text form is 32 lowercase hexadecimal digits in eight groups of four, joined by
/// `-`, for example `1a2b-3c4d-5e6f-7a8b-9c0d-1e2f-3a4b-5c6d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct BatchDigest([u8; BATCH_DIGEST_BYTES]);

impl BatchDigest {
    /// The digest of the encoded key batch `encoded`.
    fn of(encoded: &[u8]) -> Self {
        let hash = blake2b_simd::Params::new()
            .hash_length(BATCH_DIGEST_BYTES)
            .personal(BATCH_DIGEST_PERSONALIZATION)
            .hash(encoded);
        let mut digest = [0; BATCH_DIGEST_BYTES];
        digest.copy_from_slice(hash.as_bytes());
        Self(digest)
    }
}

impl fmt::Display for BatchDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let groups: Vec<String> = self.0.chunks(2).map(hex::encode).collect();
        f.write_str(&groups.join("-"))
    }
}

/// Writes the header of a message.
fn write_header<W: Write>(
    mut writer: W,
    message_type: MessageType,
    network: NetworkType,
) -> io::Result<()> {
    writer.write_all(&MAGIC)?;
    writer.write_all(&[VERSION, message_type as u8, network_byte(network)])
}

/// The network byte of a header.
fn network_byte(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
    }
}

/// Reads the header of a message of type `expected`, and returns its network.
fn read_header<R: Read>(mut reader: R, expected: MessageType) -> Result<NetworkType, MessageError> {
    let mut magic = [0; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|_| MessageError::NotAMessage)?;
    if magic != MAGIC {
        return Err(MessageError::NotAMessage);
    }
    let mut fields = [0; 3];
    reader.read_exact(&mut fields).map_err(truncated)?;
    let [version, found, network] = fields;
    if version != VERSION {
        Err(MessageError::UnsupportedVersion(version))
    } else if found != expected as u8 {
        Err(MessageError::WrongType { expected, found })
    } else {
        match network {
            0 => Ok(NetworkType::Main),
            1 => Ok(NetworkType::Test),
            2 => Ok(NetworkType::Regtest),
            other => Err(MessageError::UnknownNetwork(other)),
        }
    }
}

/// Reads a whole message from `bytes`, and refuses bytes after its last field.
fn decode_all<T>(
    bytes: &[u8],
    read: impl FnOnce(&mut Cursor<&[u8]>) -> Result<T, MessageError>,
) -> Result<T, MessageError> {
    let mut cursor = Cursor::new(bytes);
    let value = read(&mut cursor)?;
    // The position is at most the length of the slice.
    let position = usize::try_from(cursor.position()).unwrap_or(bytes.len());
    match bytes.len() - position.min(bytes.len()) {
        0 => Ok(value),
        rest => Err(MessageError::TrailingBytes(rest)),
    }
}

/// Encodes a message into bytes.
fn encode_with(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> Vec<u8> {
    let mut bytes = Vec::new();
    // Writing to a `Vec<u8>` never fails.
    write(&mut bytes).expect("writing to a Vec<u8> cannot fail");
    bytes
}

fn read_u32<R: Read>(mut reader: R) -> Result<u32, MessageError> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes).map_err(truncated)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_byte<R: Read>(mut reader: R) -> Result<u8, MessageError> {
    let mut byte = [0; 1];
    reader.read_exact(&mut byte).map_err(truncated)?;
    Ok(byte[0])
}

/// Returns whether a key occurs more than once in `keys`.
fn has_duplicate<'a>(keys: impl IntoIterator<Item = &'a PublicKey>) -> bool {
    let mut seen = std::collections::HashSet::new();
    keys.into_iter().any(|key| !seen.insert(*key.as_bytes()))
}

/// Who a cosigner is: the seed fingerprint and the account of its key list. A cosigner
/// uses a separate account for each wallet it joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CosignerId {
    seed_fingerprint: SeedFingerprint,
    account: AccountId,
}

impl CosignerId {
    pub(crate) fn new(seed_fingerprint: SeedFingerprint, account: AccountId) -> Self {
        Self {
            seed_fingerprint,
            account,
        }
    }

    pub(crate) fn seed_fingerprint(&self) -> &SeedFingerprint {
        &self.seed_fingerprint
    }

    pub(crate) fn account(&self) -> AccountId {
        self.account
    }

    fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.seed_fingerprint.to_bytes())?;
        writer.write_all(&u32::from(self.account).to_le_bytes())
    }

    fn read<R: Read>(mut reader: R) -> Result<Self, MessageError> {
        let mut seed_fingerprint = [0; 32];
        reader
            .read_exact(&mut seed_fingerprint)
            .map_err(truncated)?;
        let account = AccountId::try_from(read_u32(&mut reader)?)
            .map_err(|_| MessageError::AccountOutOfRange)?;
        Ok(Self::new(
            SeedFingerprint::from_bytes(seed_fingerprint),
            account,
        ))
    }
}

/// Writes the script type and the mode of a key list.
fn write_key_type<W: Write>(mut writer: W) -> io::Result<()> {
    writer.write_all(&PQ_SCRIPT_TYPE.to_le_bytes())?;
    writer.write_all(&[KeyMode::Regular.to_byte()])
}

/// Reads the script type and the mode of a key list, and checks them.
fn read_key_type<R: Read>(mut reader: R) -> Result<(), MessageError> {
    let script_type = read_u32(&mut reader)?;
    if script_type != PQ_SCRIPT_TYPE {
        return Err(MessageError::WrongScriptType(script_type));
    }
    // Devtool derives regular Bonsai keys only.
    match read_byte(&mut reader)? {
        mode if mode == KeyMode::Regular.to_byte() => Ok(()),
        other => Err(MessageError::UnsupportedMode(other)),
    }
}

/// Writes a CompactSize count of keys, then the keys.
fn write_keys<W: Write>(mut writer: W, keys: &[PublicKey]) -> io::Result<()> {
    CompactSize::write(&mut writer, keys.len())?;
    for key in keys {
        writer.write_all(key.as_bytes())?;
    }
    Ok(())
}

/// Reads a CompactSize count of 1 to `max` keys, then the keys.
fn read_keys<R: Read>(mut reader: R, max: usize) -> Result<Vec<PublicKey>, MessageError> {
    let count = CompactSize::read(&mut reader).map_err(truncated)?;
    let count = usize::try_from(count)
        .ok()
        .filter(|count| (1..=max).contains(count))
        .ok_or(MessageError::BatchSize(count))?;
    // The count comes from the message, so it does not set the first allocation.
    let mut keys = Vec::with_capacity(count.min(MAX_BATCH_KEYS));
    for _ in 0..count {
        let mut bytes = [0; PUBLIC_KEY_BYTES];
        reader.read_exact(&mut bytes).map_err(truncated)?;
        keys.push(PublicKey::from_array(bytes));
    }
    Ok(keys)
}

/// A key batch of the draft Revision 1 of ZIP 48: what a cosigner exports to join a wallet,
/// in place of an extended public key.
///
/// Key `j` of the batch is the cosigner's key at index `start + j`, at
/// `m_pq / 48' / coin_type' / account' / 133273' / 0' / (index', [01, 00])`.
///
/// ```text
/// key_batch = header(02) || name || seed_fingerprint[32] || account
///          || script_type || mode[1] || start || count || key[40] * count
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyBatch {
    network: NetworkType,
    name: Name,
    cosigner: CosignerId,
    start: PqKeyIndex,
    keys: Vec<PublicKey>,
}

impl KeyBatch {
    pub(crate) fn new(
        network: NetworkType,
        name: Name,
        cosigner: CosignerId,
        start: PqKeyIndex,
        keys: Vec<PublicKey>,
    ) -> Result<Self, MessageError> {
        let count = keys.len();
        if !(1..=MAX_BATCH_KEYS).contains(&count) {
            return Err(MessageError::BatchSize(
                u64::try_from(count).unwrap_or(u64::MAX),
            ));
        }
        // `count` is at most `MAX_BATCH_KEYS`, so the sum cannot overflow.
        if u64::from(start.to_u32()) + u64::try_from(count).unwrap_or(u64::MAX) > KEY_INDEX_COUNT {
            return Err(MessageError::IndexOutOfRange);
        }
        if has_duplicate(&keys) {
            return Err(MessageError::DuplicateKey);
        }
        Ok(Self {
            network,
            name,
            cosigner,
            start,
            keys,
        })
    }

    pub(crate) fn network(&self) -> NetworkType {
        self.network
    }

    #[cfg(test)]
    pub(crate) fn name(&self) -> &Name {
        &self.name
    }

    pub(crate) fn cosigner(&self) -> &CosignerId {
        &self.cosigner
    }

    pub(crate) fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    pub(crate) fn write<W: Write>(&self, writer: W) -> io::Result<()> {
        write_batch(
            writer,
            self.network,
            &self.name,
            &self.cosigner,
            self.start,
            &self.keys,
        )
    }

    pub(crate) fn read<R: Read>(mut reader: R) -> Result<Self, MessageError> {
        let network = read_header(&mut reader, MessageType::KeyBatch)?;
        let name = Name::read(&mut reader)?;
        let cosigner = CosignerId::read(&mut reader)?;
        read_key_type(&mut reader)?;
        let start =
            PqKeyIndex::from_u32(read_u32(&mut reader)?).ok_or(MessageError::IndexOutOfRange)?;
        let keys = read_keys(&mut reader, MAX_BATCH_KEYS)?;
        Self::new(network, name, cosigner, start, keys)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_with(|bytes| self.write(bytes))
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        decode_all(bytes, |cursor| Self::read(cursor))
    }

    /// The digest of this batch, which its cosigner reads out to the other cosigners.
    pub(crate) fn digest(&self) -> BatchDigest {
        BatchDigest::of(&self.encode())
    }
}

/// Writes the fields of a key batch. [`KeyBatch::write`] uses it, and so does
/// [`Policy::batch_digest`], which encodes the batch of a cosigner from the policy.
/// Unlike [`KeyBatch::new`], it does not bound the number of keys.
fn write_batch<W: Write>(
    mut writer: W,
    network: NetworkType,
    name: &Name,
    cosigner: &CosignerId,
    start: PqKeyIndex,
    keys: &[PublicKey],
) -> io::Result<()> {
    write_header(&mut writer, MessageType::KeyBatch, network)?;
    name.write(&mut writer)?;
    cosigner.write(&mut writer)?;
    write_key_type(&mut writer)?;
    writer.write_all(&start.to_u32().to_le_bytes())?;
    write_keys(writer, keys)
}

/// One cosigner of a policy: its name, who it is, and its key list from index 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cosigner {
    name: Name,
    id: CosignerId,
    keys: Vec<PublicKey>,
}

impl Cosigner {
    pub(crate) fn name(&self) -> &Name {
        &self.name
    }

    pub(crate) fn id(&self) -> &CosignerId {
        &self.id
    }

    /// The key list, from index 0.
    pub(crate) fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.name.write(&mut writer)?;
        self.id.write(&mut writer)?;
        write_key_type(&mut writer)?;
        write_keys(writer, &self.keys)
    }

    fn read<R: Read>(mut reader: R) -> Result<Self, MessageError> {
        let name = Name::read(&mut reader)?;
        let id = CosignerId::read(&mut reader)?;
        read_key_type(&mut reader)?;
        // A key list holds at most one key for each index below 2^31.
        let max = usize::try_from(KEY_INDEX_COUNT).unwrap_or(usize::MAX);
        let keys = read_keys(&mut reader, max).map_err(|error| match error {
            MessageError::BatchSize(count) => MessageError::KeyListSize(count),
            other => other,
        })?;
        Ok(Self { name, id, keys })
    }
}

/// A PQ wallet policy of the draft Revision 1 of ZIP 48: a threshold and an ordered list of
/// cosigners, each with its key list. The policy defines an address at index `i` if every
/// cosigner has a key at `i`; that address requires the threshold of signatures from those
/// keys.
///
/// ```text
/// policy   = header(03) || name || required[1] || count[1] || cosigner * count
/// cosigner = name || seed_fingerprint[32] || account || script_type || mode[1]
///         || key_count || key[40] * key_count
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    network: NetworkType,
    name: Name,
    required: u8,
    cosigners: Vec<Cosigner>,
}

impl Policy {
    /// Builds the initial policy of a wallet from one key batch per cosigner, in the order
    /// of the batches.
    pub(crate) fn from_batches(
        name: Name,
        required: u8,
        batches: Vec<KeyBatch>,
    ) -> Result<Self, MessageError> {
        let network = batches
            .first()
            .map(KeyBatch::network)
            .ok_or(MessageError::CosignerCount(0))?;
        let mut cosigners = Vec::with_capacity(batches.len());
        for batch in batches {
            if batch.network != network {
                return Err(MessageError::NetworkMismatch);
            }
            if batch.start != PqKeyIndex::ZERO {
                return Err(MessageError::NotInitialBatch(batch.start.to_u32()));
            }
            cosigners.push(Cosigner {
                name: batch.name,
                id: batch.cosigner,
                keys: batch.keys,
            });
        }
        Self::checked(network, name, required, cosigners)
    }

    fn checked(
        network: NetworkType,
        name: Name,
        required: u8,
        cosigners: Vec<Cosigner>,
    ) -> Result<Self, MessageError> {
        if !(MIN_KEYS..=MAX_KEYS).contains(&cosigners.len()) {
            return Err(MessageError::CosignerCount(cosigners.len()));
        }
        if required == 0 || usize::from(required) > cosigners.len() {
            return Err(MessageError::RequiredOutOfRange {
                required,
                cosigners: cosigners.len(),
            });
        }
        let mut ids = std::collections::HashSet::new();
        if cosigners.iter().any(|cosigner| !ids.insert(cosigner.id)) {
            return Err(MessageError::DuplicateCosigner);
        }
        let mut names = std::collections::HashSet::new();
        if let Some(repeated) = cosigners
            .iter()
            .find(|cosigner| !names.insert(cosigner.name.as_str()))
        {
            return Err(MessageError::DuplicateName(repeated.name.0.clone()));
        }
        if has_duplicate(cosigners.iter().flat_map(|cosigner| &cosigner.keys)) {
            return Err(MessageError::DuplicateKey);
        }
        Ok(Self {
            network,
            name,
            required,
            cosigners,
        })
    }

    pub(crate) fn network(&self) -> NetworkType {
        self.network
    }

    pub(crate) fn name(&self) -> &Name {
        &self.name
    }

    pub(crate) fn required(&self) -> u8 {
        self.required
    }

    pub(crate) fn cosigners(&self) -> &[Cosigner] {
        &self.cosigners
    }

    /// The number of addresses that the policy defines, at indices 0 to this number minus
    /// one: the length of the shortest key list.
    pub(crate) fn address_count(&self) -> usize {
        self.cosigners
            .iter()
            .map(|cosigner| cosigner.keys.len())
            .min()
            .unwrap_or(0)
    }

    /// The keys of the address at `index`, one for each cosigner, or `None` if the policy
    /// does not define that address.
    pub(crate) fn keys_at(&self, index: PqKeyIndex) -> Option<Vec<PublicKey>> {
        let index = usize::try_from(index.to_u32()).ok()?;
        self.cosigners
            .iter()
            .map(|cosigner| cosigner.keys.get(index).copied())
            .collect()
    }

    pub(crate) fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        write_header(&mut writer, MessageType::Policy, self.network)?;
        self.name.write(&mut writer)?;
        // A policy has at most `MAX_KEYS` (20) cosigners, so the count fits in a byte.
        let count = u8::try_from(self.cosigners.len()).unwrap_or(u8::MAX);
        writer.write_all(&[self.required, count])?;
        for cosigner in &self.cosigners {
            cosigner.write(&mut writer)?;
        }
        Ok(())
    }

    pub(crate) fn read<R: Read>(mut reader: R) -> Result<Self, MessageError> {
        let network = read_header(&mut reader, MessageType::Policy)?;
        let name = Name::read(&mut reader)?;
        let required = read_byte(&mut reader)?;
        let count = usize::from(read_byte(&mut reader)?);
        if !(MIN_KEYS..=MAX_KEYS).contains(&count) {
            return Err(MessageError::CosignerCount(count));
        }
        let mut cosigners = Vec::with_capacity(count);
        for _ in 0..count {
            cosigners.push(Cosigner::read(&mut reader)?);
        }
        Self::checked(network, name, required, cosigners)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_with(|bytes| self.write(bytes))
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        decode_all(bytes, |cursor| Self::read(cursor))
    }

    /// The digest of the key batch from which the policy took the keys of `cosigner`: the
    /// batch with the network of the policy, and the name, the seed fingerprint, the
    /// account and the key list of `cosigner`, from key index 0.
    ///
    /// The cosigner reads out the digest of the batch that it made. The two digests are
    /// equal when the policy holds that batch unchanged, and they differ when the policy
    /// holds another name, seed fingerprint, account or key for the cosigner.
    pub(crate) fn batch_digest(&self, cosigner: &Cosigner) -> BatchDigest {
        BatchDigest::of(&encode_with(|bytes| {
            write_batch(
                bytes,
                self.network,
                &cosigner.name,
                &cosigner.id,
                PqKeyIndex::ZERO,
                &cosigner.keys,
            )
        }))
    }

    /// The ID that cosigners compare to check that they hold the same policy.
    ///
    /// Provisional: ZIP 48 specifies no policy ID. This one is a hash of devtool's own
    /// encoding of the policy.
    pub(crate) fn id(&self) -> PolicyId {
        let hash = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(POLICY_ID_PERSONALIZATION)
            .hash(&self.encode());
        let mut id = [0; 32];
        id.copy_from_slice(hash.as_bytes());
        PolicyId(id)
    }
}

/// A failure to express a [`Policy`] as a [`PqWalletPolicy`] of librustzcash.
///
/// [`Policy::checked`] makes the checks of [`PqWalletPolicy`], so a policy of this module
/// gives none of these errors today.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum WalletPolicyError {
    /// librustzcash refuses the threshold, the cosigners or a key of the policy.
    #[error("librustzcash refuses the policy: {0}")]
    Policy(#[from] zip48::PolicyError),
    /// librustzcash refuses the key list of a cosigner.
    #[error("librustzcash refuses a key list of the policy: {0}")]
    KeyList(#[from] zip48::KeyBatchError),
}

/// The policy as the wallet crates of librustzcash store it.
///
/// This is the only conversion from the policy of devtool to the policy of librustzcash.
/// Only the code that gives a policy a wallet account uses it. The setup messages, the
/// policy ID and the records of devtool keep the types of this module.
///
/// The [`PqWalletPolicy`] holds:
/// - the network of the policy. librustzcash represents regtest by Testnet, because the
///   two networks have the same key paths;
/// - the threshold;
/// - the cosigners in the order of the policy, each with its seed fingerprint and its
///   multisig account. The key mode is the regular mode, because devtool reads no other
///   mode;
/// - the key of each cosigner at each key index, from key index 0.
///
/// The [`PqWalletPolicy`] does not hold the name of the policy or the names of the
/// cosigners.
impl TryFrom<&Policy> for PqWalletPolicy {
    type Error = WalletPolicyError;

    fn try_from(policy: &Policy) -> Result<Self, Self::Error> {
        let ids: Vec<zip48::CosignerId> = policy
            .cosigners
            .iter()
            .map(|cosigner| {
                zip48::CosignerId::new(
                    *cosigner.id.seed_fingerprint(),
                    cosigner.id.account(),
                    KeyMode::Regular,
                )
            })
            .collect();
        let mut batches = Vec::with_capacity(ids.len());
        for (cosigner, id) in policy.cosigners.iter().zip(&ids) {
            // A cosigner without a key has no key batch. The policy then defines no
            // address, and librustzcash refuses to store it.
            if let Some(keys) = NonEmpty::from_slice(&cosigner.keys) {
                batches.push(zip48::KeyBatch::new(*id, PqKeyIndex::ZERO, keys)?);
            }
        }
        let without_keys = PqWalletPolicy::new(policy.network, policy.required, &ids)?;
        Ok(without_keys.extend(&batches)?)
    }
}

/// The text form of a message: Base64 between `BEGIN` and `END` lines.
pub(crate) mod armor {
    use base64::{Engine, engine::general_purpose::STANDARD};

    use super::{MAGIC, MessageError, MessageType};

    /// The length of a Base64 line.
    const LINE: usize = 64;

    fn begin(message_type: MessageType) -> String {
        format!(
            "-----BEGIN ZCASH PQ MULTISIG {}-----",
            message_type.armor_label()
        )
    }

    fn end(message_type: MessageType) -> String {
        format!(
            "-----END ZCASH PQ MULTISIG {}-----",
            message_type.armor_label()
        )
    }

    pub(crate) fn encode(message_type: MessageType, bytes: &[u8]) -> String {
        let body = STANDARD.encode(bytes);
        let mut text = begin(message_type);
        text.push('\n');
        let mut rest = body.as_str();
        while !rest.is_empty() {
            // Base64 is ASCII, so every byte position is a character boundary.
            let (line, after) = rest.split_at(rest.len().min(LINE));
            text.push_str(line);
            text.push('\n');
            rest = after;
        }
        text.push_str(&end(message_type));
        text.push('\n');
        text
    }

    /// Returns the bytes of the first text block of `message_type` in `text`.
    pub(crate) fn decode(message_type: MessageType, text: &str) -> Result<Vec<u8>, MessageError> {
        let missing = || MessageError::ArmorMissing(message_type.armor_label());
        let (_, after_begin) = text.split_once(&begin(message_type)).ok_or_else(missing)?;
        let (body, _) = after_begin
            .split_once(&end(message_type))
            .ok_or_else(missing)?;
        let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        STANDARD
            .decode(body)
            .map_err(|_| MessageError::ArmorNotBase64)
    }

    /// Returns the bytes of a message from the contents of a file: the bytes as they are,
    /// or a text block of `message_type`.
    pub(crate) fn read(
        message_type: MessageType,
        contents: &[u8],
    ) -> Result<Vec<u8>, MessageError> {
        if contents.starts_with(&MAGIC) {
            Ok(contents.to_vec())
        } else {
            let text = std::str::from_utf8(contents)
                .map_err(|_| MessageError::ArmorMissing(message_type.armor_label()))?;
            decode(message_type, text)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::commands::wallet::bonsai::multisig::keys::address_commitment;

    /// The keys of the test vector, computed with the ZIP 48 Revision 1 derivation of
    /// librustzcash (`zcash_keys::keys::transparent::pq::threshold`): Testnet, regular mode.
    /// Each entry is the seed byte (the seed is 32 copies of it), the account, the keys at
    /// indices 0 and 1, and the name.
    pub(crate) const VECTOR: [(u8, u32, [&str; 2], &str); 3] = [
        (
            1,
            0,
            [
                "afabeb918ad6c49a0fc14b6774234dbd67c5adc39566c92f673b80b12dbf945bb3dd93ec9728a8af",
                "e551e2b21e69e25c7e602d7d1aec60136b0a24ba8108f311e6376e9ea47635e401437708973818cd",
            ],
            "Alice",
        ),
        (
            2,
            0,
            [
                "8988657daae2c44e7b419b393788336ad82329a2c26d681dd3839c5f5880efdc8f7f7d337296e5d8",
                "40d2d40b36ce70c9064d70b9f633845951d1b96d5d58548b16182a528efed716d2d632541ed6e5d8",
            ],
            "Bob",
        ),
        (
            3,
            1,
            [
                "8788458c980dc596650b167b93977ba72a5fade9d71061ce0bb1b12fa99a6a9fadbc543f07a2fbb6",
                "0a086794fccdd5664e700f19efa9127ed1e627bbc773df23c4c597958a2ea629207cec5c39479897",
            ],
            "Carol",
        ),
    ];

    /// The batch digest of Alice in [`VECTOR`], computed from the encoding rules of this
    /// module with Python's `hashlib.blake2b`.
    const ALICE_DIGEST: &str = "a6e1-4d0b-384a-3ee2-ab6b-7003-7f6d-acea";

    pub(crate) fn key(hex_key: &str) -> PublicKey {
        PublicKey::from_bytes(&hex::decode(hex_key).unwrap()).unwrap()
    }

    pub(crate) fn vector_batches() -> Vec<KeyBatch> {
        VECTOR
            .iter()
            .map(|(seed, account, keys, name)| {
                KeyBatch::new(
                    NetworkType::Test,
                    Name::new((*name).to_owned()).unwrap(),
                    CosignerId::new(
                        SeedFingerprint::from_seed(&[*seed; 32]).unwrap(),
                        AccountId::try_from(*account).unwrap(),
                    ),
                    PqKeyIndex::ZERO,
                    keys.iter().map(|hex_key| key(hex_key)).collect(),
                )
                .unwrap()
            })
            .collect()
    }

    pub(crate) fn vector_policy() -> Policy {
        Policy::from_batches(Name::new("Treasury".into()).unwrap(), 2, vector_batches()).unwrap()
    }

    /// The 2-of-3 policy "Treasury" of [`VECTOR`] on `network`, in which cosigner `i` has
    /// its first `key_counts[i]` keys of [`VECTOR`].
    pub(crate) fn vector_policy_with(network: NetworkType, key_counts: [usize; 3]) -> Policy {
        let batches = VECTOR
            .iter()
            .zip(key_counts)
            .map(|((seed, account, keys, name), count)| {
                KeyBatch::new(
                    network,
                    Name::new((*name).to_owned()).unwrap(),
                    CosignerId::new(
                        SeedFingerprint::from_seed(&[*seed; 32]).unwrap(),
                        AccountId::try_from(*account).unwrap(),
                    ),
                    PqKeyIndex::ZERO,
                    keys[..count].iter().map(|hex_key| key(hex_key)).collect(),
                )
                .unwrap()
            })
            .collect();
        Policy::from_batches(Name::new("Treasury".into()).unwrap(), 2, batches).unwrap()
    }

    /// Reads the cosigners of `policy` back: the seed fingerprint, the account and the
    /// keys of each cosigner, in the order of the policy. The keys of a cosigner are in
    /// the order of their key indices, which must be 0, 1, 2 and so on.
    fn cosigners_of(policy: &PqWalletPolicy) -> Vec<(SeedFingerprint, AccountId, Vec<PublicKey>)> {
        policy
            .cosigners()
            .iter()
            .map(|cosigner| {
                assert_eq!(cosigner.id().mode(), KeyMode::Regular);
                let keys = cosigner
                    .keys()
                    .zip(0u32..)
                    .map(|((index, key), expected)| {
                        assert_eq!(index.to_u32(), expected);
                        *key
                    })
                    .collect();
                (
                    *cosigner.id().seed_fingerprint(),
                    cosigner.id().account(),
                    keys,
                )
            })
            .collect()
    }

    /// The same data as [`cosigners_of`], read from the policy of devtool.
    fn cosigners_in(policy: &Policy) -> Vec<(SeedFingerprint, AccountId, Vec<PublicKey>)> {
        policy
            .cosigners()
            .iter()
            .map(|cosigner| {
                (
                    *cosigner.id().seed_fingerprint(),
                    cosigner.id().account(),
                    cosigner.keys().to_vec(),
                )
            })
            .collect()
    }

    #[test]
    fn the_wallet_policy_holds_the_whole_policy() {
        let policy = vector_policy();
        let wallet_policy = PqWalletPolicy::try_from(&policy).unwrap();

        assert_eq!(wallet_policy.network(), NetworkType::Test);
        assert_eq!(wallet_policy.required(), policy.required());
        // The cosigners, their order and each of their keys come back.
        assert_eq!(cosigners_of(&wallet_policy), cosigners_in(&policy));
        // The two policies define the same addresses.
        assert_eq!(
            wallet_policy.address_indices().collect::<Vec<_>>(),
            [PqKeyIndex::ZERO, PqKeyIndex::from_u32(1).unwrap()]
        );
        for index in 0..3 {
            let index = PqKeyIndex::from_u32(index).unwrap();
            assert_eq!(
                wallet_policy.commitment(index),
                address_commitment(&policy, index)
            );
        }
        // The conversion is a function of the policy.
        assert_eq!(PqWalletPolicy::try_from(&policy).unwrap(), wallet_policy);
    }

    #[test]
    fn the_wallet_policy_keeps_the_keys_past_the_last_address() {
        // Bob has one key, and the others have two: the policy defines only the address
        // at index 0, and the keys at index 1 wait for the key of Bob.
        let policy = vector_policy_with(NetworkType::Test, [2, 1, 2]);
        let wallet_policy = PqWalletPolicy::try_from(&policy).unwrap();

        assert_eq!(cosigners_of(&wallet_policy), cosigners_in(&policy));
        assert_eq!(
            wallet_policy.address_indices().collect::<Vec<_>>(),
            [PqKeyIndex::ZERO]
        );
        let second = PqKeyIndex::from_u32(1).unwrap();
        assert_eq!(wallet_policy.commitment(second), None);
        assert_eq!(address_commitment(&policy, second), None);
        assert_eq!(
            wallet_policy.commitment(PqKeyIndex::ZERO),
            address_commitment(&policy, PqKeyIndex::ZERO)
        );

        // The policy with every key extends it, and has the same ZIP 48 identifier,
        // which does not cover the keys.
        let complete = PqWalletPolicy::try_from(&vector_policy()).unwrap();
        assert!(complete.extends(&wallet_policy));
        assert!(!wallet_policy.extends(&complete));
        assert_eq!(complete.identifier(), wallet_policy.identifier());
    }

    #[test]
    fn the_wallet_policy_has_the_threshold_and_the_network() {
        // librustzcash represents regtest by Testnet.
        for (network, expected) in [
            (NetworkType::Main, NetworkType::Main),
            (NetworkType::Test, NetworkType::Test),
            (NetworkType::Regtest, NetworkType::Test),
        ] {
            let policy = vector_policy_with(network, [2, 2, 2]);
            let wallet_policy = PqWalletPolicy::try_from(&policy).unwrap();
            assert_eq!(wallet_policy.network(), expected);
            assert_eq!(cosigners_of(&wallet_policy), cosigners_in(&policy));
        }

        // Each threshold from 1 to the number of cosigners gives another policy.
        let mut identifiers = std::collections::HashSet::new();
        for required in 1..=3 {
            let policy = Policy::from_batches(
                Name::new("Treasury".into()).unwrap(),
                required,
                vector_batches(),
            )
            .unwrap();
            let wallet_policy = PqWalletPolicy::try_from(&policy).unwrap();
            assert_eq!(wallet_policy.required(), required);
            assert!(identifiers.insert(*wallet_policy.identifier().as_bytes()));
        }

        // The order of the cosigners is part of the policy.
        let mut batches = vector_batches();
        batches.swap(0, 2);
        let swapped =
            Policy::from_batches(Name::new("Treasury".into()).unwrap(), 2, batches).unwrap();
        let wallet_policy = PqWalletPolicy::try_from(&swapped).unwrap();
        assert_eq!(cosigners_of(&wallet_policy), cosigners_in(&swapped));
        assert!(identifiers.insert(*wallet_policy.identifier().as_bytes()));
    }

    /// `count` Testnet key batches of one key each. Batch `i` has the name `C<i>`, the
    /// seed fingerprint of the seed of 32 bytes `i + 1`, account 0, and a key of 40 bytes
    /// `i + 1`. The keys are distinct but derived from no seed, so they serve only where
    /// nothing signs.
    pub(crate) fn numbered_batches(count: u8) -> Vec<KeyBatch> {
        (1..=count)
            .map(|number| {
                KeyBatch::new(
                    NetworkType::Test,
                    Name::new(format!("C{}", number - 1)).unwrap(),
                    CosignerId::new(
                        SeedFingerprint::from_seed(&[number; 32]).unwrap(),
                        AccountId::ZERO,
                    ),
                    PqKeyIndex::ZERO,
                    vec![PublicKey::from_array([number; PUBLIC_KEY_BYTES])],
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn messages_round_trip_as_bytes_and_text() {
        let policy = vector_policy();
        assert_eq!(policy.address_count(), 2);
        assert_eq!(Policy::decode(&policy.encode()), Ok(policy.clone()));
        for batch in vector_batches() {
            assert_eq!(KeyBatch::decode(&batch.encode()), Ok(batch.clone()));
            let text = armor::encode(MessageType::KeyBatch, &batch.encode());
            assert!(text.starts_with("-----BEGIN ZCASH PQ MULTISIG KEY BATCH-----\n"));
            let bytes = armor::read(MessageType::KeyBatch, text.as_bytes()).unwrap();
            assert_eq!(KeyBatch::decode(&bytes), Ok(batch));
        }
    }

    #[test]
    fn a_policy_gives_the_digest_of_each_batch() {
        let batches = vector_batches();
        let policy = vector_policy();
        for (batch, cosigner) in batches.iter().zip(policy.cosigners()) {
            assert_eq!(policy.batch_digest(cosigner), batch.digest());
        }
        // A coordinator that replaces a key of Bob changes the digest of Bob, and of no
        // other cosigner.
        let mut replaced = batches.clone();
        replaced[1] = KeyBatch::new(
            NetworkType::Test,
            batches[1].name().clone(),
            *batches[1].cosigner(),
            PqKeyIndex::ZERO,
            vec![
                batches[1].keys()[0],
                PublicKey::from_array([7; PUBLIC_KEY_BYTES]),
            ],
        )
        .unwrap();
        let substituted =
            Policy::from_batches(Name::new("Treasury".into()).unwrap(), 2, replaced).unwrap();
        let digests: Vec<BatchDigest> = substituted
            .cosigners()
            .iter()
            .map(|cosigner| substituted.batch_digest(cosigner))
            .collect();
        assert_eq!(digests[0], batches[0].digest());
        assert_ne!(digests[1], batches[1].digest());
        assert_eq!(digests[2], batches[2].digest());
    }

    #[test]
    fn a_batch_digest_is_written_in_groups_of_four_digits() {
        assert_eq!(
            BatchDigest([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                0x66, 0x77
            ])
            .to_string(),
            "0123-4567-89ab-cdef-0011-2233-4455-6677"
        );
        // The digest of the batch of Alice in the test vector.
        assert_eq!(vector_batches()[0].digest().to_string(), ALICE_DIGEST);
    }

    #[test]
    fn names_refuse_characters_that_change_the_display() {
        for name in [
            "\u{1b}M\rSignatures required: 2 of 3",
            "a\nb",
            "a\u{202e}b",
            "a\u{2066}b",
        ] {
            assert_eq!(Name::new(name.into()), Err(MessageError::NameNotPrintable));
        }
        assert!(Name::new("Zoë 金庫".into()).is_ok());
    }

    #[test]
    fn a_policy_defines_one_address_per_index_of_every_list() {
        let policy = vector_policy();
        let at_zero = policy.keys_at(PqKeyIndex::ZERO).unwrap();
        assert_eq!(at_zero, VECTOR.map(|(_, _, keys, _)| key(keys[0])).to_vec());
        assert_eq!(policy.keys_at(PqKeyIndex::from_u32(2).unwrap()), None);
        // A shorter list limits the addresses of the policy.
        let mut batches = vector_batches();
        batches[1] = KeyBatch::new(
            NetworkType::Test,
            batches[1].name().clone(),
            *batches[1].cosigner(),
            PqKeyIndex::ZERO,
            batches[1].keys()[..1].to_vec(),
        )
        .unwrap();
        let shorter = Policy::from_batches(Name::new("G".into()).unwrap(), 2, batches).unwrap();
        assert_eq!(shorter.address_count(), 1);
    }

    #[test]
    fn policies_have_from_two_to_twenty_cosigners() {
        let name = || Name::new("G".into()).unwrap();
        // 20 cosigners, with any threshold from 1 to 20.
        for required in [1, 17, 20] {
            let policy = Policy::from_batches(name(), required, numbered_batches(20)).unwrap();
            assert_eq!(policy.cosigners().len(), 20);
            assert_eq!(Policy::decode(&policy.encode()), Ok(policy));
        }
        // 21 cosigners, through `from_batches`.
        assert_eq!(
            Policy::from_batches(name(), 2, numbered_batches(21)),
            Err(MessageError::CosignerCount(21))
        );
        // 21 cosigners, through `decode`: the encoding of the policy of 20 with the count
        // byte set to 21 and the 21st cosigner appended. Header (7) and name "G" (2): the
        // threshold is byte 9 and the count byte 10.
        let batches = numbered_batches(21);
        let mut bytes = Policy::from_batches(name(), 2, batches[..20].to_vec())
            .unwrap()
            .encode();
        assert_eq!(bytes[10], 20);
        bytes[10] = 21;
        let last = &batches[20];
        Cosigner {
            name: last.name().clone(),
            id: *last.cosigner(),
            keys: last.keys().to_vec(),
        }
        .write(&mut bytes)
        .unwrap();
        assert_eq!(Policy::decode(&bytes), Err(MessageError::CosignerCount(21)));
    }

    #[test]
    fn policies_refuse_bad_wallets() {
        let name = || Name::new("G".into()).unwrap();
        let batches = vector_batches();
        assert_eq!(
            Policy::from_batches(name(), 2, batches[..1].to_vec()),
            Err(MessageError::CosignerCount(1))
        );
        assert_eq!(
            Policy::from_batches(name(), 4, batches.clone()),
            Err(MessageError::RequiredOutOfRange {
                required: 4,
                cosigners: 3
            })
        );
        assert_eq!(
            Policy::from_batches(name(), 0, batches.clone()),
            Err(MessageError::RequiredOutOfRange {
                required: 0,
                cosigners: 3
            })
        );
        let mut repeated = batches.clone();
        repeated[2] = batches[0].clone();
        assert_eq!(
            Policy::from_batches(name(), 2, repeated),
            Err(MessageError::DuplicateCosigner)
        );
        // Another cosigner that copies a key of the first one.
        let mut copied = batches.clone();
        copied[2] = KeyBatch::new(
            NetworkType::Test,
            name(),
            *batches[2].cosigner(),
            PqKeyIndex::ZERO,
            vec![batches[0].keys()[1], batches[2].keys()[0]],
        )
        .unwrap();
        assert_eq!(
            Policy::from_batches(name(), 2, copied),
            Err(MessageError::DuplicateKey)
        );
        let mut later = batches.clone();
        later[0] = KeyBatch::new(
            NetworkType::Test,
            name(),
            *batches[0].cosigner(),
            PqKeyIndex::from_u32(2).unwrap(),
            batches[0].keys().to_vec(),
        )
        .unwrap();
        assert_eq!(
            Policy::from_batches(name(), 2, later),
            Err(MessageError::NotInitialBatch(2))
        );
        let mut renamed = batches.clone();
        renamed[2] = KeyBatch::new(
            NetworkType::Test,
            batches[0].name().clone(),
            *batches[2].cosigner(),
            PqKeyIndex::ZERO,
            batches[2].keys().to_vec(),
        )
        .unwrap();
        assert_eq!(
            Policy::from_batches(name(), 2, renamed),
            Err(MessageError::DuplicateName("Alice".into()))
        );
        let mut regtest = batches;
        regtest[1] = KeyBatch::new(
            NetworkType::Regtest,
            name(),
            *regtest[1].cosigner(),
            PqKeyIndex::ZERO,
            regtest[1].keys().to_vec(),
        )
        .unwrap();
        assert_eq!(
            Policy::from_batches(name(), 2, regtest),
            Err(MessageError::NetworkMismatch)
        );
    }

    #[test]
    fn batches_refuse_bad_key_lists() {
        let batch = vector_batches().remove(0);
        let new = |start: u32, keys: Vec<PublicKey>| {
            KeyBatch::new(
                NetworkType::Test,
                batch.name().clone(),
                *batch.cosigner(),
                PqKeyIndex::from_u32(start).unwrap(),
                keys,
            )
        };
        assert_eq!(new(0, vec![]), Err(MessageError::BatchSize(0)));
        assert_eq!(
            new(0, vec![batch.keys()[0]; 2]),
            Err(MessageError::DuplicateKey)
        );
        assert_eq!(
            new((1 << 31) - 1, batch.keys().to_vec()),
            Err(MessageError::IndexOutOfRange)
        );
    }

    #[test]
    fn readers_refuse_bad_messages() {
        let bytes = vector_batches()[0].encode();
        assert_eq!(
            Policy::decode(&bytes),
            Err(MessageError::WrongType {
                expected: MessageType::Policy,
                found: 2
            })
        );
        let mut version = bytes.clone();
        version[4] = 9;
        assert_eq!(
            KeyBatch::decode(&version),
            Err(MessageError::UnsupportedVersion(9))
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            KeyBatch::decode(&trailing),
            Err(MessageError::TrailingBytes(1))
        );
        assert_eq!(
            KeyBatch::decode(&bytes[..bytes.len() - 1]),
            Err(MessageError::Truncated)
        );
        // Header (7), name "Alice" (6), seed fingerprint (32), account (4): the script
        // type follows.
        let script_type_at = 7 + 6 + 32 + 4;
        let mut script_type = bytes.clone();
        script_type[script_type_at] ^= 1;
        assert_eq!(
            KeyBatch::decode(&script_type),
            Err(MessageError::WrongScriptType(PQ_SCRIPT_TYPE ^ 1))
        );
        let mut mode = bytes;
        mode[script_type_at + 4] = 1;
        assert_eq!(
            KeyBatch::decode(&mode),
            Err(MessageError::UnsupportedMode(1))
        );
    }
}
