//// Generation-3 receipt legs: a USDCx leg may hold Liqwid receipts beside
//// plain USDCx. Receipts are priced once at sale at the rate n/d against the
//// market's cash; a claim pays every asset of every leg without reading Liqwid.

use aegis/sovereign_book/g3.{
  RateSource, Receipt, ReceiptPin, TableRow, disjoint,
}
use aegis/sovereign_book/rails.{receipt_bps_within_rails}
use aiken/collection/list
use cardano/assets.{Value}

/// The compiled rate source the pin names.
pub fn pinned_source(pin: ReceiptPin, rates: List<RateSource>) -> RateSource {
  expect Some(src) = list.find(
    rates,
    fn(s) { s.policy == pin.policy && s.name == pin.name },
  )
  src
}

pub fn pin_source(
  pin: ReceiptPin,
  rates: List<RateSource>,
  row: TableRow,
) -> (RateSource, Receipt) {
  let src = pinned_source(pin, rates)
  expect Some(r) = list.find(
    row.receipts,
    fn(x) { x.policy == pin.policy && x.name == pin.name },
  )
  (src, r)
}

pub fn admissible(
  row: TableRow,
  src: RateSource,
  r: Receipt,
  plain_floor: List<ByteArray>,
) -> Bool {
  and {
    disjoint(row.triggers, plain_floor),
    disjoint(row.triggers, src.floor),
    disjoint(row.triggers, r.exposure),
    receipt_bps_within_rails(r),
  }
}

/// `q` must be exactly the ceiling: a claim pays out every receipt in the leg,
/// so slack above the ceiling would let a buyer drag an offer's whole receipt
/// stack into one small leg.
pub fn leg_ok(
  coverage: Int,
  premium: Int,
  plain: Int,
  q: Int,
  n: Int,
  d: Int,
  r: Receipt,
) -> Bool {
  if q == 0 {
    plain == coverage
  } else {
    let short = coverage - plain
    let need = short * d * ( 10_000 + r.haircut_bps )
    and {
      plain >= premium,
      short > 0,
      short * 10_000 <= coverage * r.max_receipt_bps,
      q * n * 10_000 >= need,
      ( q - 1 ) * n * 10_000 < need,
    }
  }
}

/// A position's receipts at the rate are at most 1/liq_div of the market's cash.
pub fn liquid(sum_q: Int, n: Int, d: Int, cash: Int, liq_div: Int) -> Bool {
  sum_q * n * liq_div <= cash * d
}

pub fn held(values: List<Value>, policy: ByteArray, name: ByteArray) -> Int {
  list.foldl(
    values,
    0,
    fn(v, acc) { acc + assets.quantity_of(v, policy, name) },
  )
}

const p_q = #"0a"

const n_q = #"71555344437869"

const p_x = #"0b"

const n_x = #"78"

fn receipt(policy: ByteArray, name: ByteArray) -> Receipt {
  Receipt {
    policy,
    name,
    max_receipt_bps: 2_500,
    haircut_bps: 1_500,
    exposure: [#"e1", #"e2"],
  }
}

fn source(policy: ByteArray, name: ByteArray) -> RateSource {
  RateSource {
    policy,
    name,
    state_policy: #"5a",
    state_name: #"5b",
    state_script: #"5c",
    floor: [#"f1", #"f2"],
    liq_div: 10,
  }
}

fn row_with(receipts: List<Receipt>) -> TableRow {
  TableRow {
    feed: #"fe",
    class_tag: 1,
    kind: 0,
    triggers: [#"71", #"72"],
    receipts,
  }
}

const plain_floor = [#"b1", #"b2"]

test disjoint_no_shared_tag() {
  disjoint([#"01", #"02"], [#"03", #"04"])
}

test disjoint_empty_sides() {
  disjoint([], [#"01"]) && disjoint([#"01"], [])
}

test disjoint_refuses_one_shared_tag() {
  !disjoint([#"01", #"02"], [#"03", #"02"])
}

test pin_source_finds_matching_source_and_receipt() {
  let r = receipt(p_q, n_q)
  let s = source(p_q, n_q)
  let pin = ReceiptPin { policy: p_q, name: n_q }
  pin_source(pin, [source(p_x, n_x), s], row_with([receipt(p_x, n_x), r])) == (
    s,
    r,
  )
}

test pin_source_missing_from_rates() fail {
  let pin = ReceiptPin { policy: p_q, name: n_q }
  let (s, r) = pin_source(
    pin,
    [source(p_x, n_x)],
    row_with([receipt(p_x, n_x), receipt(p_q, n_q)]),
  )
  s.liq_div + r.haircut_bps > 0
}

test pin_source_missing_from_row() fail {
  let pin = ReceiptPin { policy: p_q, name: n_q }
  let (s, r) = pin_source(
    pin,
    [source(p_x, n_x), source(p_q, n_q)],
    row_with([receipt(p_x, n_x)]),
  )
  s.liq_div + r.haircut_bps > 0
}

test pin_source_refuses_lookalike_sources() fail {
  let pin = ReceiptPin { policy: p_q, name: n_q }
  let (s, r) = pin_source(
    pin,
    [source(p_q, n_x), source(p_x, n_q)],
    row_with([receipt(p_x, n_x), receipt(p_q, n_q)]),
  )
  s.liq_div + r.haircut_bps > 0
}

test pin_source_refuses_lookalike_receipts() fail {
  let pin = ReceiptPin { policy: p_q, name: n_q }
  let (s, r) = pin_source(
    pin,
    [source(p_x, n_x), source(p_q, n_q)],
    row_with([receipt(p_q, n_x), receipt(p_x, n_q)]),
  )
  s.liq_div + r.haircut_bps > 0
}

fn admits(r: Receipt) -> Bool {
  admissible(row_with([r]), source(p_q, n_q), r, plain_floor)
}

fn with_rails(max_receipt_bps: Int, haircut_bps: Int) -> Receipt {
  Receipt { ..receipt(p_q, n_q), max_receipt_bps, haircut_bps }
}

test admissible_admits_disjoint_tags() {
  admits(receipt(p_q, n_q))
}

test admissible_refuses_trigger_meeting_plain_floor() {
  let r = receipt(p_q, n_q)
  !admissible(row_with([r]), source(p_q, n_q), r, [#"b1", #"72"])
}

test admissible_refuses_trigger_meeting_source_floor() {
  let r = receipt(p_q, n_q)
  let s = RateSource { ..source(p_q, n_q), floor: [#"f1", #"71"] }
  !admissible(row_with([r]), s, r, plain_floor)
}

test admissible_refuses_trigger_meeting_exposure() {
  let r = Receipt { ..receipt(p_q, n_q), exposure: [#"72", #"e2"] }
  !admissible(row_with([r]), source(p_q, n_q), r, plain_floor)
}

test admissible_max_receipt_bps_rail() {
  !admits(with_rails(0, 1_500)) && admits(with_rails(1, 1_500)) && admits(
    with_rails(5_000, 1_500),
  ) && !admits(with_rails(5_001, 1_500))
}

test admissible_haircut_bps_rail() {
  !admits(with_rails(2_500, 499)) && admits(with_rails(2_500, 500)) && admits(
    with_rails(2_500, 5_000),
  ) && !admits(with_rails(2_500, 5_001))
}

// leg_ok, n = d = 1, cap 2_500, haircut 1_500.
// coverage 1_000, plain 900: short 100, need 100 * 11_500 = 1_150_000,
// ceiling q = 115.

const r_leg = receipt(p_q, n_q)

test leg_ok_admits_q_at_ceiling() {
  leg_ok(1_000, 100, 900, 115, 1, 1, r_leg)
}

test leg_ok_refuses_q_below_ceiling() {
  !leg_ok(1_000, 100, 900, 114, 1, 1, r_leg)
}

test leg_ok_refuses_q_above_ceiling() {
  !leg_ok(1_000, 100, 900, 116, 1, 1, r_leg)
}

// short 250 is 2_500 bps of 1_000: need 2_875_000, q = 288.
// short 251: need 2_886_500, q = 289, over the cap.
test leg_ok_admits_share_at_cap() {
  leg_ok(1_000, 100, 750, 288, 1, 1, r_leg)
}

test leg_ok_refuses_share_one_unit_over_cap() {
  !leg_ok(1_000, 100, 749, 289, 1, 1, r_leg)
}

test leg_ok_admits_plain_equal_premium() {
  leg_ok(1_000, 900, 900, 115, 1, 1, r_leg)
}

test leg_ok_refuses_plain_below_premium() {
  !leg_ok(1_000, 901, 900, 115, 1, 1, r_leg)
}

test leg_ok_refuses_receipts_without_short() {
  !leg_ok(1_000, 100, 1_000, 1, 1, 1, r_leg) && !leg_ok(
    1_000,
    100,
    1_001,
    1,
    1,
    1,
    r_leg,
  )
}

// With q >= 1 exactness already forces short > 0. A negative q over a plain
// excess meets every other conjunct (short -1, need -11_500, q -1 is its exact
// ceiling), so short > 0 alone refuses it.
test leg_ok_refuses_negative_q_over_coverage() {
  !leg_ok(100, 1, 101, -1, 1, 1, r_leg)
}

test leg_ok_admits_plain_only_leg_at_coverage() {
  leg_ok(1_000, 100, 1_000, 0, 1, 1, r_leg)
}

test leg_ok_refuses_plain_only_leg_off_coverage() {
  !leg_ok(1_000, 100, 999, 0, 1, 1, r_leg) && !leg_ok(
    1_000,
    100,
    1_001,
    0,
    1,
    1,
    r_leg,
  )
}

// liquid, n = 3, d = 2, liq_div 10, sum_q 20: 20 * 3 * 10 = 600 <= cash * 2.

test liquid_admits_at_boundary() {
  liquid(20, 3, 2, 300, 10)
}

test liquid_refuses_one_unit_below_boundary() {
  !liquid(20, 3, 2, 299, 10)
}

test held_sums_one_asset_across_values() {
  let values = [
    assets.from_lovelace(2_000_000)
      |> assets.add(p_q, n_q, 5)
      |> assets.add(p_x, n_x, 9),
    assets.from_asset(p_q, n_q, 7),
    assets.from_asset(p_q, n_x, 100),
    assets.from_asset(p_x, n_q, 100),
  ]
  held(values, p_q, n_q) == 12
}

test held_absent_asset_is_zero() {
  held([assets.from_asset(p_x, n_x, 9), assets.from_lovelace(1)], p_q, n_q) == 0 && held(
    [],
    p_q,
    n_q,
  ) == 0
}

// Worked case, USDCx genesis row: cap 2_500, haircut 1_500, liq_div 10, rate
// [n, d] = [33555980938, 1677242569969] (field 9 of 6dbe310a…#1).
// coverage 100_000_000, plain 75_000_000, short 25_000_000:
//   need    = 25_000_000 * 1677242569969 * 11_500 = 482207238866087500000000
//   n*10000 = 335559809380000
//   need / (n*10000) = 1437023223.24…, so q = 1_437_023_224.
// Share: 25_000_000 * 10_000 = 100_000_000 * 2_500, exactly at the cap.
// Liquidity: q * n * 10 = 482207239120073041120, so the least cash with
//   cash * d >= that is ceil(… / d) = 287_500_001.

const usdcx_n = 33555980938

const usdcx_d = 1677242569969

test usdcx_worked_case_q_is_exact() {
  leg_ok(
    100_000_000,
    1_000_000,
    75_000_000,
    1_437_023_224,
    usdcx_n,
    usdcx_d,
    r_leg,
  ) && !leg_ok(
    100_000_000,
    1_000_000,
    75_000_000,
    1_437_023_223,
    usdcx_n,
    usdcx_d,
    r_leg,
  ) && !leg_ok(
    100_000_000,
    1_000_000,
    75_000_000,
    1_437_023_225,
    usdcx_n,
    usdcx_d,
    r_leg,
  )
}

test usdcx_worked_case_share_at_cap() {
  25_000_000 * 10_000 == 100_000_000 * r_leg.max_receipt_bps
}

test usdcx_worked_case_liquidity_boundary() {
  liquid(1_437_023_224, usdcx_n, usdcx_d, 287_500_001, 10) && !liquid(
    1_437_023_224,
    usdcx_n,
    usdcx_d,
    287_500_000,
    10,
  )
}
