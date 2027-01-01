use zcash_protocol::consensus::NetworkType;
use zcash_protocol::value::ZatBalance;

pub(crate) mod proposal;

const COIN: u64 = 1_0000_0000;

/// The display ticker for amounts on the given network, matching the
/// zcashd/zebra convention: `ZEC` on mainnet, `TAZ` on testnet, `REG` on
/// regtest.
pub(crate) fn ticker(network: NetworkType) -> &'static str {
    match network {
        NetworkType::Main => "ZEC",
        NetworkType::Test => "TAZ",
        NetworkType::Regtest => "REG",
    }
}

pub(crate) fn format_zec(value: impl TryInto<ZatBalance>, network: NetworkType) -> String {
    let value = i64::from(
        value
            .try_into()
            .map_err(|_| ())
            .expect("Values are formattable"),
    );
    let abs_value = value.unsigned_abs();
    // The sign is separate from the whole number of coins, because that number can be zero.
    let sign = if value.is_negative() { "-" } else { "" };
    let zec = format!("{sign}{}", abs_value / COIN);
    let frac = abs_value % COIN;
    format!("{zec:>3}.{frac:08} {}", ticker(network))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use zcash_protocol::{
        consensus::NetworkType,
        value::{MAX_MONEY, ZatBalance},
    };

    use super::format_zec;

    fn format(zatoshis: i64) -> String {
        format_zec(ZatBalance::from_i64(zatoshis).unwrap(), NetworkType::Main)
    }

    #[test]
    fn a_negative_amount_smaller_than_one_coin_has_a_sign() {
        assert_eq!(format(-50_000_000), " -0.50000000 ZEC");
        assert_eq!(format(-1), " -0.00000001 ZEC");
        assert_eq!(format(0), "  0.00000000 ZEC");
        assert_eq!(format(50_000_000), "  0.50000000 ZEC");
        assert_eq!(format(-1_250_000_000), "-12.50000000 ZEC");
    }

    proptest! {
        #[test]
        fn a_formatted_amount_has_the_value_of_the_amount(
            zatoshis in prop_oneof![-200_000_000..=200_000_000i64, -(MAX_MONEY as i64)..=MAX_MONEY as i64],
        ) {
            let text = format(zatoshis);
            let digits = text.trim().trim_end_matches(" ZEC").replace('.', "");
            prop_assert_eq!(digits.parse::<i64>().unwrap(), zatoshis);
        }
    }
}
