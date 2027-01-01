//! The seeds from which a wallet derives its accounts.

use std::fmt;

use bip0039::{
    ChineseSimplified, ChineseTraditional, Czech, English, French, Italian, Japanese, Korean,
    Mnemonic, Portuguese, Spanish,
};
use secrecy::{ExposeSecret as _, SecretString, SecretVec, Zeroize as _};
use serde::{Deserialize, Serialize};
use zip32::fingerprint::SeedFingerprint;

/// The language of the word list of a BIP 39 mnemonic phrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum PhraseLanguage {
    English,
    SimplifiedChinese,
    TraditionalChinese,
    Czech,
    French,
    Italian,
    Japanese,
    Korean,
    Portuguese,
    Spanish,
}

impl fmt::Display for PhraseLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PhraseLanguage::English => "english",
            PhraseLanguage::SimplifiedChinese => "simplified-chinese",
            PhraseLanguage::TraditionalChinese => "traditional-chinese",
            PhraseLanguage::Czech => "czech",
            PhraseLanguage::French => "french",
            PhraseLanguage::Italian => "italian",
            PhraseLanguage::Japanese => "japanese",
            PhraseLanguage::Korean => "korean",
            PhraseLanguage::Portuguese => "portuguese",
            PhraseLanguage::Spanish => "spanish",
        })
    }
}

/// What a user keeps in order to recover a seed.
pub(crate) enum SeedMaterial {
    /// A BIP 39 mnemonic phrase. The seed is its BIP 39 seed with an empty passphrase.
    Bip39 {
        phrase: SecretString,
        language: PhraseLanguage,
    },
    /// The bytes of the seed. zcashd before v4.7.0 generated such seeds.
    Raw(SecretVec<u8>),
}

/// A reason why a wallet cannot use a seed. The messages never repeat a part of the seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SeedError {
    /// The phrase is not a BIP 39 mnemonic phrase of its language. The variant has no cause,
    /// because [`bip0039::Error`] can hold a word of the phrase.
    #[error("the mnemonic phrase is not valid in its language")]
    Phrase,
    /// The seed is not a ZIP 32 seed.
    #[error("the seed is not a ZIP 32 seed of 32 to 252 bytes")]
    Length,
}

/// A ZIP 32 seed with its fingerprint.
pub(crate) struct Seed {
    fingerprint: SeedFingerprint,
    bytes: SecretVec<u8>,
}

impl Seed {
    /// Constructs a seed from its bytes.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `bytes` are the bytes of the seed.
    ///
    /// Outputs: the seed, or [`SeedError::Length`] if ZIP 32 does not permit a seed of this
    /// length.
    ///
    /// Side effects: None.
    pub(crate) fn from_bytes(bytes: SecretVec<u8>) -> Result<Self, SeedError> {
        SeedFingerprint::from_seed(bytes.expose_secret())
            .map(|fingerprint| Self { fingerprint, bytes })
            .ok_or(SeedError::Length)
    }

    /// The ZIP 32 fingerprint of the seed.
    pub(crate) fn fingerprint(&self) -> &SeedFingerprint {
        &self.fingerprint
    }

    /// The bytes of the seed, which are between 32 and 252 in number.
    pub(crate) fn bytes(&self) -> &SecretVec<u8> {
        &self.bytes
    }

    /// The bytes of the seed, which are between 32 and 252 in number.
    pub(crate) fn into_bytes(self) -> SecretVec<u8> {
        self.bytes
    }
}

impl Clone for Seed {
    fn clone(&self) -> Self {
        Self {
            fingerprint: self.fingerprint,
            bytes: SecretVec::new(self.bytes.expose_secret().clone()),
        }
    }
}

/// Shows only the fingerprint.
impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seed")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl SeedMaterial {
    /// Computes the seed.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the seed. [`SeedError::Phrase`] if the phrase is not valid in its language;
    /// [`SeedError::Length`] if ZIP 32 does not permit a seed of this length.
    ///
    /// Side effects: None.
    pub(crate) fn seed(&self) -> Result<Seed, SeedError> {
        let bytes = match self {
            SeedMaterial::Bip39 { phrase, language } => {
                phrase_seed(phrase.expose_secret(), *language).ok_or(SeedError::Phrase)?
            }
            SeedMaterial::Raw(bytes) => SecretVec::new(bytes.expose_secret().clone()),
        };
        Seed::from_bytes(bytes)
    }
}

/// Returns the BIP 39 seed of a phrase, with an empty passphrase. Returns `None` if the phrase is
/// not valid in `language`.
fn phrase_seed(phrase: &str, language: PhraseLanguage) -> Option<SecretVec<u8>> {
    fn seed<L: bip0039::Language>(phrase: &str) -> Option<SecretVec<u8>> {
        let mut bytes = Mnemonic::<L>::from_phrase(phrase).ok()?.to_seed("");
        let seed = SecretVec::new(bytes.to_vec());
        bytes.zeroize();
        Some(seed)
    }

    match language {
        PhraseLanguage::English => seed::<English>(phrase),
        PhraseLanguage::SimplifiedChinese => seed::<ChineseSimplified>(phrase),
        PhraseLanguage::TraditionalChinese => seed::<ChineseTraditional>(phrase),
        PhraseLanguage::Czech => seed::<Czech>(phrase),
        PhraseLanguage::French => seed::<French>(phrase),
        PhraseLanguage::Italian => seed::<Italian>(phrase),
        PhraseLanguage::Japanese => seed::<Japanese>(phrase),
        PhraseLanguage::Korean => seed::<Korean>(phrase),
        PhraseLanguage::Portuguese => seed::<Portuguese>(phrase),
        PhraseLanguage::Spanish => seed::<Spanish>(phrase),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A phrase of 24 words in the language `L`.
    fn phrase<L: bip0039::Language>() -> String {
        Mnemonic::<L>::from_entropy([0xAB; 32])
            .unwrap()
            .phrase()
            .to_owned()
    }

    fn fingerprint(phrase: String, language: PhraseLanguage) -> Result<[u8; 32], SeedError> {
        SeedMaterial::Bip39 {
            phrase: SecretString::new(phrase),
            language,
        }
        .seed()
        .map(|seed| seed.fingerprint().to_bytes())
    }

    #[test]
    fn each_language_accepts_its_own_phrase() {
        let phrases = [
            (PhraseLanguage::English, phrase::<English>()),
            (
                PhraseLanguage::SimplifiedChinese,
                phrase::<ChineseSimplified>(),
            ),
            (
                PhraseLanguage::TraditionalChinese,
                phrase::<ChineseTraditional>(),
            ),
            (PhraseLanguage::Czech, phrase::<Czech>()),
            (PhraseLanguage::French, phrase::<French>()),
            (PhraseLanguage::Italian, phrase::<Italian>()),
            (PhraseLanguage::Japanese, phrase::<Japanese>()),
            (PhraseLanguage::Korean, phrase::<Korean>()),
            (PhraseLanguage::Portuguese, phrase::<Portuguese>()),
            (PhraseLanguage::Spanish, phrase::<Spanish>()),
        ];
        let seeds = phrases
            .iter()
            .map(|(language, phrase)| fingerprint(phrase.clone(), *language).unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(seeds.len(), phrases.len());
    }

    #[test]
    fn a_phrase_of_another_language_is_refused_without_naming_a_word() {
        let words = phrase::<Spanish>();
        let error = fingerprint(words.clone(), PhraseLanguage::English).unwrap_err();
        assert_eq!(error, SeedError::Phrase);
        let error = anyhow::Error::from(error);
        for text in [format!("{error:#}"), format!("{error:?}")] {
            let printed: Vec<_> = text.split(|c: char| !c.is_alphabetic()).collect();
            assert!(
                words
                    .split_whitespace()
                    .all(|word| !printed.contains(&word))
            );
        }
    }

    #[test]
    fn a_raw_seed_has_a_length_that_zip_32_permits() {
        let seed = |length| SeedMaterial::Raw(SecretVec::new(vec![7; length])).seed();
        assert!(matches!(seed(31), Err(SeedError::Length)));
        assert!(matches!(seed(253), Err(SeedError::Length)));
        for length in [32, 64, 252] {
            assert_eq!(
                seed(length).unwrap().into_bytes().expose_secret(),
                &vec![7; length]
            );
        }
    }

    #[test]
    fn the_debug_text_of_a_seed_has_no_seed_bytes() {
        let seed = Seed::from_bytes(SecretVec::new(vec![0xAB; 32])).unwrap();
        let text = format!("{seed:?}").to_lowercase();
        assert!(
            !text.contains("171, 171") && !text.contains("0xab, 0xab"),
            "{text}"
        );
    }
}
