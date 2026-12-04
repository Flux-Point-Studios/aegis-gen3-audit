//// The Liqwid observer: a withdraw-zero script that a pinned position's sale
//// and claim must run beside them, on a check naming the position. At a sale
//// it prices every receipt leg at the pinned market's rate and holds the row
//// to the receipt's rails and the market to its liquidity gate; at a claim it
//// holds the payout to every leg's unit and receipts. It reads everything from
//// the transaction.

use aegis/liqwid.{rate}
use aegis/policy_datum.{decode_policy_datum}
use aegis/sovereign_book/g3.{
  G3LegDatum, LiqwidCheck, RateSource, ReceiptPin, TableRow, class_of, inline, table_row,
}
use aegis/sovereign_book/receipts.{
  admissible, held, leg_ok, liquid, pin_source, pinned_source,
}
use aegis/types.{PolicyDatum}
use aiken/collection/dict
use aiken/collection/list
use cardano/address.{Credential}
use cardano/assets
use cardano/certificate.{Certificate, RegisterCredential}
use cardano/transaction.{Output, Transaction}

validator liqwid_observer(
  rates: List<RateSource>,
  plain_floor: List<ByteArray>,
  table_policy: ByteArray,
  table_name: ByteArray,
  unit_policy: ByteArray,
  unit_name: ByteArray,
) {
  withdraw(check: LiqwidCheck, _account: Credential, self: Transaction) {
    observes(
      rates,
      plain_floor,
      table_policy,
      table_name,
      unit_policy,
      unit_name,
      check,
      self,
    )
  }

  publish(_redeemer: Data, certificate: Certificate, _self: Transaction) {
    registers_only(certificate)
  }

  else(_) {
    fail
  }
}

/// A pinned policy is claimed through a withdrawal from this credential, so
/// it may be registered and never deregistered or delegated.
pub fn registers_only(certificate: Certificate) -> Bool {
  when certificate is {
    RegisterCredential { .. } -> True
    _ -> False
  }
}

/// The check's position mints or burns exactly one pair, its C and P markers:
/// a mint is its sale, judged at the policy output `at`; a burn is its claim,
/// judged at the payout `at`.
pub fn observes(
  rates: List<RateSource>,
  plain_floor: List<ByteArray>,
  table_policy: ByteArray,
  table_name: ByteArray,
  unit_policy: ByteArray,
  unit_name: ByteArray,
  check: LiqwidCheck,
  self: Transaction,
) -> Bool {
  let LiqwidCheck { position, at } = check
  expect [Pair(c_name, _),
        Pair(p_name, p)] = dict.to_pairs(assets.tokens(self.mint, position))
  expect Some(out) = list.at(self.outputs, at)
  let marked = fn(o: Output) {
    assets.quantity_of(o.value, position, c_name) == 1
  }
  if p == 1 {
    let (pd, pin) = pinned(out)
    let legs = list.filter(self.outputs, marked)
    let refs = self.reference_inputs
    let (_, _, found) = table_row(
      refs,
      table_policy,
      table_name,
      pd.oracle_nft,
      class_of(pd.risk_class),
    )
    expect Some(raw) = found
    expect row: TableRow = raw
    let (src, r) = pin_source(pin, rates, row)
    let (n, d, cash) = rate(refs, src)
    let sum_q = held(list.map(legs, fn(o) { o.value }), pin.policy, pin.name)
    and {
      assets.quantity_of(out.value, position, p_name) == 1,
      admissible(row, src, r, plain_floor),
      liquid(sum_q, n, d, cash, src.liq_div),
      list.all(
        legs,
        fn(o) {
          expect leg: G3LegDatum = inline(o.datum)
          leg_ok(
            leg.coverage,
            leg.premium,
            assets.quantity_of(o.value, unit_policy, unit_name),
            assets.quantity_of(o.value, pin.policy, pin.name),
            n,
            d,
            r,
          )
        },
      ),
    }
  } else if p == -1 {
    let spent = list.map(self.inputs, fn(i) { i.output })
    expect Some(p_in) = list.find(
      spent,
      fn(o) { assets.quantity_of(o.value, position, p_name) == 1 },
    )
    let (_, pin) = pinned(p_in)
    let src = pinned_source(pin, rates)
    let values = list.map(list.filter(spent, marked), fn(o) { o.value })
    and {
      assets.quantity_of(out.value, unit_policy, unit_name) >= held(
        values,
        unit_policy,
        unit_name,
      ),
      assets.quantity_of(out.value, src.policy, src.name) >= held(
        values,
        src.policy,
        src.name,
      ),
    }
  } else {
    False
  }
}

fn pinned(o: Output) -> (PolicyDatum, ReceiptPin) {
  let pd = decode_policy_datum(inline(o.datum))
  expect Some(raw) = pd.extension
  expect pin: ReceiptPin = raw
  (pd, pin)
}
