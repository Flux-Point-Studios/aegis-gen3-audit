//// A Liqwid market's exchange rate, read from its MarketState reference input.

use aegis/sovereign_book/g3.{RateSource}
use aiken/builtin
use aiken/collection/list
use cardano/address.{Script}
use cardano/assets
use cardano/transaction.{InlineDatum, Input}

/// `(n, d, cash)`: a receipt is worth `n / d` of the unit, and `cash` is the
/// suppliers' cash at the market's last batch.
///
/// Field 9 is the rate in lowest terms, so the receipt supply (field 2) is a
/// multiple `k` of `d`. The suppliers' claim `n * k` must lie between their
/// cash (field 0) plus the principal lent (field 3) and that sum plus accrued
/// interest (field 4).
///
/// The datum has eleven fields. The pattern names the eleventh so that a
/// datum of ten is refused, as lending.liqwid.market_rate refuses it.
pub fn rate(refs: List<Input>, s: RateSource) -> (Int, Int, Int) {
  expect Some(m) =
    list.find(
      refs,
      fn(i) {
        assets.quantity_of(i.output.value, s.state_policy, s.state_name) == 1
      },
    )
  expect m.output.address.payment_credential == Script(s.state_script)
  expect InlineDatum(raw) = m.output.datum
  expect [f0, _, f2, f3, f4, _, _, _, _, f9, _, ..] = builtin.un_list_data(raw)
  expect [n, d]: List<Int> = f9
  let cash = builtin.un_i_data(f0)
  let supply = builtin.un_i_data(f2)
  let lent = builtin.un_i_data(f3)
  let k = supply / d
  expect and {
      n > 0,
      d > 0,
      k * d == supply,
      n * k >= cash + lent,
      n * k <= cash + lent + builtin.un_i_data(f4),
    }
  (n, d, cash)
}
