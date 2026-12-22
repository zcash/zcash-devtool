//! The fee and the change of a `wallet send-manual` transaction.

use std::cmp::Ordering;

use zcash_protocol::value::Zatoshis;

use super::error::SendManualError;

/// The value totals of a transaction, apart from its fee and change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Totals {
    pub(crate) inputs: Zatoshis,
    pub(crate) outputs: Zatoshis,
    pub(crate) zip233: Zatoshis,
}

/// The fee of a transaction and the value of its change output, if it has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Settlement {
    pub(crate) fee: Zatoshis,
    pub(crate) change: Option<Zatoshis>,
}

/// Adds up zatoshi values.
///
/// Preconditions: None.
///
/// Inputs: `values` are the values to add.
///
/// Outputs: their sum. Errors: [`SendManualError::ValueOverflow`] when the sum exceeds the
/// maximum supply.
///
/// Side effects: None.
pub(crate) fn sum(values: impl IntoIterator<Item = Zatoshis>) -> Result<Zatoshis, SendManualError> {
    values
        .into_iter()
        .try_fold(Zatoshis::ZERO, |acc, v| acc + v)
        .ok_or(SendManualError::ValueOverflow)
}

/// Chooses the fee and the change value of a transaction.
///
/// Preconditions: None.
///
/// Inputs:
/// - `totals`: the input, output and ZIP 233 totals.
/// - `explicit_fee`: the fee that the operator gives, or `None` for the ZIP 317 fee.
/// - `fee_with_change`: computes the ZIP 317 fee of the transaction with a change output.
/// - `fee_without_change`: computes the ZIP 317 fee of the transaction without one.
///
/// Outputs: the settlement. With an explicit fee, the change is the remainder after the
/// outputs, the ZIP 233 amount and the fee, and a zero remainder means no change output.
/// [`SendManualError::Shortfall`] is the error when the inputs cannot pay the outputs, the
/// ZIP 233 amount and the explicit fee. With the ZIP 317 fee, the function settles the
/// remainder after the outputs and the ZIP 233 amount as follows:
/// - above the fee with a change output: that fee, and the rest as change;
/// - equal to the fee without a change output: that fee, and no change output;
/// - otherwise at or above the fee without a change output: [`SendManualError::ChangeTooSmall`];
/// - below the fee without a change output: [`SendManualError::Shortfall`].
///
/// An error of either fee computation passes through unchanged.
///
/// Side effects: calls `fee_with_change` only in the ZIP 317 case. Calls `fee_without_change`
/// only in the ZIP 317 case, and only when the change would not be positive.
pub(crate) fn settle_fee(
    totals: &Totals,
    explicit_fee: Option<Zatoshis>,
    fee_with_change: impl FnOnce() -> Result<Zatoshis, SendManualError>,
    fee_without_change: impl FnOnce() -> Result<Zatoshis, SendManualError>,
) -> Result<Settlement, SendManualError> {
    let shortfall = |fee: Zatoshis| SendManualError::Shortfall {
        inputs: totals.inputs.into_u64(),
        outputs: totals.outputs.into_u64(),
        fee: fee.into_u64(),
        zip233: totals.zip233.into_u64(),
    };
    let remainder = (totals.inputs - totals.outputs)
        .and_then(|r| r - totals.zip233)
        .ok_or_else(|| shortfall(explicit_fee.unwrap_or(Zatoshis::ZERO)))?;
    match explicit_fee {
        Some(fee) => {
            let change = (remainder - fee).ok_or_else(|| shortfall(fee))?;
            Ok(Settlement {
                fee,
                change: (change > Zatoshis::ZERO).then_some(change),
            })
        }
        None => {
            let with_change = fee_with_change()?;
            match (remainder - with_change).filter(|c| *c > Zatoshis::ZERO) {
                Some(change) => Ok(Settlement {
                    fee: with_change,
                    change: Some(change),
                }),
                None => {
                    let without_change = fee_without_change()?;
                    match remainder.cmp(&without_change) {
                        Ordering::Equal => Ok(Settlement {
                            fee: without_change,
                            change: None,
                        }),
                        Ordering::Greater => Err(SendManualError::ChangeTooSmall {
                            remainder: remainder.into_u64(),
                            fee_with_change: with_change.into_u64(),
                            fee_without_change: without_change.into_u64(),
                        }),
                        Ordering::Less => Err(shortfall(without_change)),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn z(v: u64) -> Zatoshis {
        Zatoshis::from_u64(v).unwrap()
    }

    fn totals(inputs: u64, outputs: u64, zip233: u64) -> Totals {
        Totals {
            inputs: z(inputs),
            outputs: z(outputs),
            zip233: z(zip233),
        }
    }

    fn fixed(v: u64) -> impl FnOnce() -> Result<Zatoshis, SendManualError> {
        move || Ok(z(v))
    }

    #[test]
    fn zip317_remainder_above_fee_becomes_change() {
        let s = settle_fee(
            &totals(60_000, 10_000, 0),
            None,
            fixed(15_000),
            fixed(10_000),
        )
        .unwrap();
        assert_eq!(
            s,
            Settlement {
                fee: z(15_000),
                change: Some(z(35_000))
            }
        );
    }

    #[test]
    fn zip317_remainder_between_fees_is_refused() {
        // With a change output the fee is 15 000, without it 10 000; 12 000 remains.
        let e = settle_fee(
            &totals(22_000, 10_000, 0),
            None,
            fixed(15_000),
            fixed(10_000),
        );
        assert!(matches!(
            e,
            Err(SendManualError::ChangeTooSmall {
                remainder: 12_000,
                fee_with_change: 15_000,
                fee_without_change: 10_000,
            })
        ));
    }

    #[test]
    fn zip317_remainder_equal_to_fee_with_change_and_above_fee_without_is_refused() {
        // The change would be zero, and the 15 000 remainder exceeds the 10 000 fee without it.
        let e = settle_fee(
            &totals(25_000, 10_000, 0),
            None,
            fixed(15_000),
            fixed(10_000),
        );
        assert!(matches!(
            e,
            Err(SendManualError::ChangeTooSmall {
                remainder: 15_000,
                ..
            })
        ));
    }

    #[test]
    fn zip317_remainder_equal_to_fee_without_change_has_no_change() {
        let s = settle_fee(
            &totals(20_000, 10_000, 0),
            None,
            fixed(15_000),
            fixed(10_000),
        )
        .unwrap();
        assert_eq!(
            s,
            Settlement {
                fee: z(10_000),
                change: None
            }
        );
    }

    #[test]
    fn zip317_equal_fees_and_remainder_equal_to_them_has_no_change() {
        // Adding the change output does not change the fee, and the remainder is that fee.
        let s = settle_fee(
            &totals(25_000, 10_000, 0),
            None,
            fixed(15_000),
            fixed(15_000),
        )
        .unwrap();
        assert_eq!(
            s,
            Settlement {
                fee: z(15_000),
                change: None
            }
        );
    }

    #[test]
    fn zip317_remainder_below_fee_without_change_is_a_shortfall() {
        let e = settle_fee(
            &totals(15_000, 10_000, 0),
            None,
            fixed(15_000),
            fixed(10_000),
        );
        assert!(matches!(
            e,
            Err(SendManualError::Shortfall { fee: 10_000, .. })
        ));
    }

    #[test]
    fn explicit_zero_fee_leaves_all_remainder_as_change() {
        let s = settle_fee(&totals(60_000, 10_000, 0), Some(z(0)), fixed(1), fixed(1)).unwrap();
        assert_eq!(
            s,
            Settlement {
                fee: z(0),
                change: Some(z(50_000))
            }
        );
    }

    #[test]
    fn explicit_fee_equal_to_remainder_has_no_change() {
        let s = settle_fee(
            &totals(60_000, 10_000, 0),
            Some(z(50_000)),
            fixed(1),
            fixed(1),
        )
        .unwrap();
        assert_eq!(
            s,
            Settlement {
                fee: z(50_000),
                change: None
            }
        );
    }

    #[test]
    fn zip233_amount_reduces_the_change() {
        let s = settle_fee(
            &totals(60_000, 10_000, 5_000),
            Some(z(1_000)),
            fixed(1),
            fixed(1),
        )
        .unwrap();
        assert_eq!(s.change, Some(z(44_000)));
    }

    #[test]
    fn outputs_above_inputs_is_a_shortfall() {
        let e = settle_fee(&totals(1_000, 10_000, 0), Some(z(0)), fixed(1), fixed(1));
        assert!(matches!(
            e,
            Err(SendManualError::Shortfall {
                inputs: 1_000,
                outputs: 10_000,
                ..
            })
        ));
    }
}
