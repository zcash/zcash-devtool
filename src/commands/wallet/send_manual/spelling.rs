//! The `--input` and `--output` spellings of `wallet send-manual`.

use std::{fmt, str::FromStr};

use hex::FromHex;
use transparent::bundle::OutPoint;
use zcash_primitives::transaction::TxId;
use zcash_protocol::value::Zatoshis;

/// A reason why an `--input` or `--output` argument does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SpellingError {
    #[error("expected {expected}, found {found:?}")]
    Shape {
        expected: &'static str,
        found: String,
    },
    #[error("unknown pool {0:?}")]
    UnknownPool(String),
    #[error("invalid txid {0:?}: expected 64 hexadecimal digits")]
    InvalidTxid(String),
    #[error("invalid output index {0:?}")]
    InvalidIndex(String),
    #[error("invalid zatoshi value {0:?}")]
    InvalidValue(String),
}

/// Parses a zatoshi value of the command line.
///
/// Preconditions: None.
///
/// Inputs: `s` is a decimal number of zatoshis.
///
/// Outputs: the value. Errors: [`SpellingError::InvalidValue`] when `s` is not a decimal
/// number or exceeds the maximum supply.
///
/// Side effects: None.
pub(crate) fn parse_zatoshis(s: &str) -> Result<Zatoshis, SpellingError> {
    s.parse::<u64>()
        .ok()
        .and_then(|v| Zatoshis::from_u64(v).ok())
        .ok_or_else(|| SpellingError::InvalidValue(s.to_owned()))
}

/// The pool of a note or coin that `wallet send-manual` spends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum InputPool {
    Sapling,
    Orchard,
    Ironwood,
    Transparent,
}

impl InputPool {
    const NAMES: [(&'static str, Self); 4] = [
        ("sapling", Self::Sapling),
        ("orchard", Self::Orchard),
        ("ironwood", Self::Ironwood),
        ("transparent", Self::Transparent),
    ];
}

impl fmt::Display for InputPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, _) = Self::NAMES
            .iter()
            .find(|(_, pool)| pool == self)
            .expect("NAMES lists every pool");
        f.write_str(name)
    }
}

impl FromStr for InputPool {
    type Err = SpellingError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::NAMES
            .iter()
            .find(|(name, _)| *name == s)
            .map(|(_, pool)| *pool)
            .ok_or_else(|| SpellingError::UnknownPool(s.to_owned()))
    }
}

/// The pool that an output or the change output of `wallet send-manual` pays into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OutputPool {
    Sapling,
    Orchard,
    Ironwood,
    Transparent,
    Pq,
}

impl OutputPool {
    const NAMES: [(&'static str, Self); 5] = [
        ("sapling", Self::Sapling),
        ("orchard", Self::Orchard),
        ("ironwood", Self::Ironwood),
        ("transparent", Self::Transparent),
        ("pq", Self::Pq),
    ];
}

impl fmt::Display for OutputPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, _) = Self::NAMES
            .iter()
            .find(|(_, pool)| pool == self)
            .expect("NAMES lists every pool");
        f.write_str(name)
    }
}

impl FromStr for OutputPool {
    type Err = SpellingError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::NAMES
            .iter()
            .find(|(name, _)| *name == s)
            .map(|(_, pool)| *pool)
            .ok_or_else(|| SpellingError::UnknownPool(s.to_owned()))
    }
}

/// An Input Reference: one note or coin, named by pool, transaction id and output index.
///
/// The spelling is `<pool>:<txid>:<index>`. The txid is in the byte-reversed hexadecimal form
/// that block explorers and `list-tx` show. For a Sapling, Orchard or Ironwood note, the index
/// counts the outputs or actions of that pool's bundle. For a transparent coin, the index
/// counts the transaction's transparent outputs, legacy outputs before PQ outputs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct InputRef {
    pub(crate) pool: InputPool,
    pub(crate) txid: TxId,
    pub(crate) index: u32,
}

impl InputRef {
    /// Returns the transparent outpoint that this reference names.
    pub(crate) fn outpoint(&self) -> OutPoint {
        OutPoint::new(*self.txid.as_ref(), self.index)
    }
}

impl fmt::Display for InputRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.pool, self.txid, self.index)
    }
}

impl FromStr for InputRef {
    type Err = SpellingError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let shape = || SpellingError::Shape {
            expected: "<pool>:<txid>:<index>",
            found: s.to_owned(),
        };
        let mut fields = s.split(':');
        let (Some(pool), Some(txid), Some(index), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(shape());
        };
        let pool = pool.parse()?;
        let mut bytes =
            <[u8; 32]>::from_hex(txid).map_err(|_| SpellingError::InvalidTxid(txid.to_owned()))?;
        bytes.reverse();
        Ok(Self {
            pool,
            txid: TxId::from_bytes(bytes),
            index: index
                .parse()
                .map_err(|_| SpellingError::InvalidIndex(index.to_owned()))?,
        })
    }
}

/// One output that the operator asks for.
///
/// The spelling is `[<pool>@]<address>:<zatoshis>[:<memo>]`. The memo is the rest of the
/// argument after the second `:`, so the memo can contain `:` and `@`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OutputSpec {
    pub(crate) pool: Option<OutputPool>,
    pub(crate) address: String,
    pub(crate) value: Zatoshis,
    pub(crate) memo: Option<String>,
}

impl fmt::Display for OutputSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(pool) = self.pool {
            write!(f, "{pool}@")?;
        }
        write!(f, "{}:{}", self.address, self.value.into_u64())?;
        if let Some(memo) = &self.memo {
            write!(f, ":{memo}")?;
        }
        Ok(())
    }
}

impl FromStr for OutputSpec {
    type Err = SpellingError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // A pool prefix ends at the first '@', and only if no ':' precedes that '@'. An
        // address contains neither character, so an '@' after a ':' belongs to the memo.
        let (pool, rest) = match s.split_once('@') {
            Some((pool, rest)) if !pool.contains(':') => (Some(pool.parse()?), rest),
            _ => (None, s),
        };
        let mut fields = rest.splitn(3, ':');
        let shape = || SpellingError::Shape {
            expected: "[<pool>@]<address>:<zatoshis>[:<memo>]",
            found: s.to_owned(),
        };
        let address = fields.next().filter(|a| !a.is_empty()).ok_or_else(shape)?;
        let value = parse_zatoshis(fields.next().ok_or_else(shape)?)?;
        Ok(Self {
            pool,
            address: address.to_owned(),
            value,
            memo: fields.next().map(str::to_owned),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use zcash_primitives::transaction::TxId;
    use zcash_protocol::value::{MAX_MONEY, Zatoshis};

    fn arb_input_pool() -> impl Strategy<Value = InputPool> {
        prop_oneof![
            Just(InputPool::Sapling),
            Just(InputPool::Orchard),
            Just(InputPool::Ironwood),
            Just(InputPool::Transparent),
        ]
    }

    fn arb_output_pool() -> impl Strategy<Value = OutputPool> {
        prop_oneof![
            Just(OutputPool::Sapling),
            Just(OutputPool::Orchard),
            Just(OutputPool::Ironwood),
            Just(OutputPool::Transparent),
            Just(OutputPool::Pq),
        ]
    }

    proptest! {
        #[test]
        fn input_ref_parses_back_from_its_spelling(
            pool in arb_input_pool(),
            bytes in any::<[u8; 32]>(),
            index in any::<u32>(),
        ) {
            let input = InputRef { pool, txid: TxId::from_bytes(bytes), index };
            prop_assert_eq!(input.to_string().parse::<InputRef>(), Ok(input));
        }

        #[test]
        fn output_spec_parses_back_from_its_spelling(
            pool in proptest::option::of(arb_output_pool()),
            address in "[a-z0-9]{1,90}",
            value in 0u64..=MAX_MONEY,
            memo in proptest::option::of(".*"),
        ) {
            let spec = OutputSpec {
                pool,
                address,
                value: Zatoshis::from_u64(value).unwrap(),
                memo,
            };
            prop_assert_eq!(spec.to_string().parse::<OutputSpec>(), Ok(spec));
        }
    }

    #[test]
    fn memo_with_colons_and_at_signs_stays_whole() {
        let spec: OutputSpec = "tmXYZ:1000:a:b@c".parse().unwrap();
        assert_eq!(spec.pool, None);
        assert_eq!(spec.address, "tmXYZ");
        assert_eq!(spec.memo.as_deref(), Some("a:b@c"));
    }

    #[test]
    fn pool_prefix_selects_the_pool() {
        let spec: OutputSpec = "ironwood@utest1abc:5".parse().unwrap();
        assert_eq!(spec.pool, Some(OutputPool::Ironwood));
        assert_eq!(spec.address, "utest1abc");
    }

    #[test]
    fn unknown_pool_is_refused() {
        assert_eq!(
            "lava:00:0".parse::<InputRef>(),
            Err(SpellingError::UnknownPool("lava".into()))
        );
    }

    #[test]
    fn a_value_above_the_maximum_supply_is_refused() {
        let above = (MAX_MONEY + 1).to_string();
        assert_eq!(
            parse_zatoshis(&above),
            Err(SpellingError::InvalidValue(above.clone()))
        );
        assert_eq!(parse_zatoshis("1000"), Ok(Zatoshis::const_from_u64(1_000)));
    }

    #[test]
    fn short_txid_is_refused() {
        assert!(matches!(
            "orchard:abcd:0".parse::<InputRef>(),
            Err(SpellingError::InvalidTxid(_))
        ));
    }
}
