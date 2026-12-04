//// Transactions for the Sovereign Book's tests: a sale through the Head, its
//// settlements, and book spends. Each builder produces the honest shape; a
//// test changes one thing and names what it changed.

use aegis/oracle/types as oracle_types
use aegis/sovereign_book/datums.{
  Burn, BuyerCancel, Claim, Expire, FeedEntry, Fill, LegDatum, MintPair,
  OfferDatum, PositionRedeemer, SettleLeg, Underwrite, c_prefix, day_ms,
  p_prefix,
}
use aegis/test_helpers/fixtures
use aegis/types.{
  AegisSelf, Barrier, Depeg, PolicyDatum, RiskClass, aegis_self_canonical_nfts,
  max_reading_validity_ms, trailing_low_window_ms,
}
use aiken/builtin
use aiken/cbor
use aiken/collection/list
use aiken/crypto.{blake2b_224, blake2b_256}
use aiken/primitive/bytearray
use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{
  InlineDatum, Input, Mint, NoDatum, Output, OutputReference, Spend, Transaction,
}

pub const beacon_policy: ByteArray =
  #"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"

pub const beacon_name: ByteArray = #"41454749535f534f5645524549474e"

pub const observer: ByteArray =
  #"92c392c392c392c392c392c392c392c392c392c392c392c392c392c3"

pub const position_hash: ByteArray =
  #"50505050505050505050505050505050505050505050505050505050"

pub const book_hash: ByteArray =
  #"b00cb00cb00cb00cb00cb00cb00cb00cb00cb00cb00cb00cb00cb00c"

pub const foreign_script: ByteArray =
  #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

pub const offer_tx: ByteArray =
  #"0000000000000000000000000000000000000000000000000000000000000003"

pub const leg_tx: ByteArray =
  #"0000000000000000000000000000000000000000000000000000000000000004"

/// Not an AegisSelf feed of either network: out of every launch table.
pub const iusd: ByteArray =
  #"1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d"

pub const capital: Int = 100_000_000

pub const slice: Int = 40_000_000

/// A tenth of the slice: the ask of the default cell (rate 1000 bps) at load 0.
pub const slice_premium: Int = 4_000_000

pub const p_leg_lovelace: Int = 2_500_000

pub const fee_bps: Int = 100

pub const sale_start: Int = 1_700_100_300_000

pub const sale_term: Int = 30 * 86_400_000

/// The upper bound of `fixtures.base_tx()`'s validity range.
pub const tx_upper: Int = 1_700_100_300_000

pub const barrier_strike: Int = 500_000

pub const depeg_strike: Int = 950_000

// --- keys and addresses ------------------------------------------------------

fn key_of(seed: ByteArray, k: Int) -> ByteArray {
  bytearray.push(bytearray.drop(seed, 1), k)
}

pub fn owner_of(k: Int) -> ByteArray {
  key_of(#"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", k)
}

pub fn stake_of(k: Int) -> ByteArray {
  key_of(#"a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2", k)
}

pub fn agent() -> ByteArray {
  owner_of(200)
}

pub fn quorum_key(i: Int) -> ByteArray {
  key_of(#"c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1", i)
}

pub fn quorum() -> List<ByteArray> {
  [quorum_key(0), quorum_key(1), quorum_key(2)]
}

pub const quorum_m: Int = 2

/// E: the lovelace a quorum-signed return may fall short of its offer, which
/// pays the evacuation batch's fee.
pub const evac_allowance: Int = 600_000

pub fn staked(hash: ByteArray, k: Int) -> Address {
  Address {
    payment_credential: Script(hash),
    stake_credential: Some(Inline(VerificationKey(stake_of(k)))),
  }
}

pub fn home(k: Int) -> Address {
  Address {
    payment_credential: VerificationKey(owner_of(k)),
    stake_credential: Some(Inline(VerificationKey(stake_of(k)))),
  }
}

pub fn treasury() -> Address {
  Address(
    VerificationKey(#"7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e"),
    None,
  )
}

// --- feeds and the applied table ----------------------------------------------

fn canonical(i: Int) -> ByteArray {
  expect Some(nft) = list.at(aegis_self_canonical_nfts, i)
  nft
}

pub fn ada() -> ByteArray {
  canonical(0)
}

pub fn usdc() -> ByteArray {
  canonical(1)
}

pub fn usdt() -> ByteArray {
  canonical(2)
}

pub fn btc() -> ByteArray {
  canonical(3)
}

pub fn eth() -> ByteArray {
  canonical(4)
}

/// The RH1 FluidTokens V4 liquidation event slot, preprod's AegisSelf feed
/// RH1/EVT (configs/feed-slot-mints.preprod.json, the open row): alive
/// 1_000_000, triggered 100_000, never 0.
pub const rh1: ByteArray =
  #"8ef4aca72f671b5c81cc556594be31215be4ed284a90d021ae19b158"

/// The launch table, mainnet's: ADA, BTC and ETH as Barrier, USDC as Depeg.
pub fn launch_table() -> List<FeedEntry> {
  [
    FeedEntry(ada(), 0),
    FeedEntry(btc(), 0),
    FeedEntry(eth(), 0),
    FeedEntry(usdc(), 1),
  ]
}

/// The preprod table: the launch pairs, then the RH1 event slot under Barrier.
pub fn table() -> List<FeedEntry> {
  list.concat(launch_table(), [FeedEntry(rh1, 0)])
}

// --- the Head and the position's markers ----------------------------------------

pub fn head_ref() -> OutputReference {
  fixtures.out_ref(fixtures.tx_id_one, 0)
}

pub fn digest() -> ByteArray {
  blake2b_224(cbor.serialise(head_ref()))
}

pub fn p_name() -> ByteArray {
  bytearray.concat(p_prefix, digest())
}

pub fn c_name() -> ByteArray {
  bytearray.concat(c_prefix, digest())
}

pub fn head_value() -> assets.Value {
  assets.from_lovelace(2_000_000)
    |> assets.add(beacon_policy, beacon_name, 1)
}

pub fn head_output() -> Output {
  Output {
    address: fixtures.script_addr(position_hash),
    value: head_value(),
    datum: NoDatum,
    reference_script: None,
  }
}

pub fn head_input() -> Input {
  Input { output_reference: head_ref(), output: head_output() }
}

// --- sheets ------------------------------------------------------------------------

pub fn cell(
  class: Int,
  d_lo: Int,
  d_hi: Int,
  t_lo: Int,
  t_hi: Int,
  rate: Int,
) -> ByteArray {
  bytearray.from_int_big_endian(class, 1)
    |> bytearray.concat(bytearray.from_int_big_endian(d_lo, 2))
    |> bytearray.concat(bytearray.from_int_big_endian(d_hi, 2))
    |> bytearray.concat(bytearray.from_int_big_endian(t_lo, 2))
    |> bytearray.concat(bytearray.from_int_big_endian(t_hi, 2))
    |> bytearray.concat(bytearray.from_int_big_endian(rate, 2))
}

/// Cell 0 prices the Barrier sale (5000 bps, 30 days); cell 1 the Depeg sale
/// (500 bps, 30 days); cell 2 is a Barrier cell that also contains the Depeg
/// sale's depth and term.
pub fn sheet() -> ByteArray {
  cell(0, 4000, 6000, 14, 45, 1000)
    |> bytearray.concat(cell(1, 200, 2000, 7, 45, 1000))
    |> bytearray.concat(cell(0, 200, 6000, 7, 45, 1000))
}

pub const barrier_cell: Int = 0

pub const depeg_cell: Int = 1

pub const barrier_cell_over_depeg: Int = 2

pub fn sheet_ref() -> OutputReference {
  fixtures.out_ref(leg_tx, 99)
}

pub fn sheet_input(sheet: ByteArray) -> Input {
  fixtures.make_input(
    leg_tx,
    99,
    fixtures.pkh_addr(fixtures.insured_pkh),
    assets.from_lovelace(30_000_000),
    InlineDatum(sheet),
  )
}

// --- offers -------------------------------------------------------------------------

pub fn offer(k: Int) -> OfferDatum {
  OfferDatum {
    owner: owner_of(k),
    manager: Some(agent()),
    approval: False,
    feeds: [ada()],
    classes: 1,
    sheet: blake2b_256(sheet()),
    load_bps: 0,
    min_depth_bps: 1500,
    max_depth_bps: 6000,
    min_term_ms: 7 * day_ms,
    max_term_ms: 45 * day_ms,
    min_fill: 10_000_000,
    max_fill: 50_000_000,
    expires_at: 1_700_200_000_000,
  }
}

pub fn depeg_offer(k: Int) -> OfferDatum {
  OfferDatum { ..offer(k), feeds: [usdc()], classes: 2, min_depth_bps: 200 }
}

pub fn offer_ref(k: Int) -> OutputReference {
  fixtures.out_ref(offer_tx, k)
}

pub fn offer_output(k: Int, o: OfferDatum) -> Output {
  Output {
    address: staked(book_hash, k),
    value: assets.from_lovelace(capital),
    datum: InlineDatum(o),
    reference_script: None,
  }
}

pub fn offer_input(k: Int, o: OfferDatum) -> Input {
  Input { output_reference: offer_ref(k), output: offer_output(k, o) }
}

// --- a sale ---------------------------------------------------------------------------

/// One leg of a sale: filled from offer `k`, covering `coverage` for `premium`.
pub type LegSpec {
  k: Int,
  coverage: Int,
  premium: Int,
}

pub fn leg_datum(l: LegSpec) -> LegDatum {
  LegDatum {
    owner: owner_of(l.k),
    coverage: l.coverage,
    premium: l.premium,
    source: offer_ref(l.k),
    position: digest(),
  }
}

pub fn leg_output(l: LegSpec) -> Output {
  Output {
    address: staked(position_hash, l.k),
    value: assets.from_lovelace(l.coverage)
      |> assets.add(position_hash, c_name(), 1),
    datum: InlineDatum(leg_datum(l)),
    reference_script: None,
  }
}

/// What the offer keeps: its capital less the slice, plus the premium the
/// buyer pays in its place.
pub fn remainder(l: LegSpec) -> Int {
  capital - ( l.coverage - l.premium )
}

pub fn continuation(l: LegSpec, o: OfferDatum) -> Output {
  Output { ..offer_output(l.k, o), value: assets.from_lovelace(remainder(l)) }
}

pub fn sum_coverage(legs: List<LegSpec>) -> Int {
  list.foldl(legs, 0, fn(l, acc) { acc + l.coverage })
}

pub fn sum_premium(legs: List<LegSpec>) -> Int {
  list.foldl(legs, 0, fn(l, acc) { acc + l.premium })
}

/// The least fee the walk admits: lovelace * 10_000 >= premium * fee_bps.
pub fn fee(premium: Int) -> Int {
  ( premium * fee_bps + 9_999 ) / 10_000
}

pub fn fee_output(premium: Int) -> Output {
  Output {
    address: treasury(),
    value: assets.from_lovelace(fee(premium)),
    datum: InlineDatum(digest()),
    reference_script: None,
  }
}

pub fn legs_of(n: Int) -> List<LegSpec> {
  list.map(list.range(0, n - 1), fn(k) { LegSpec(k, slice, slice_premium) })
}

pub fn policy_datum(
  legs: List<LegSpec>,
  class: RiskClass,
  nft: ByteArray,
  strike: Int,
) -> PolicyDatum {
  PolicyDatum {
    ..fixtures.default_policy_datum_aegis_self(),
    strike_price: strike,
    coverage_amount: sum_coverage(legs),
    premium_paid: sum_premium(legs),
    start_time: sale_start,
    expiry_time: sale_start + sale_term,
    oracle_nft: nft,
    pool_script_hash: position_hash,
    pool_nft: beacon_policy,
    risk_class: class,
    payout_address: None,
  }
}

/// Everything a sale's transaction is built from.
pub type Sale {
  legs: List<LegSpec>,
  offers: List<OfferDatum>,
  pd: Data,
  nft: ByteArray,
  spot: Int,
  observed_at: Int,
  sheet: ByteArray,
  cell: Int,
}

/// n legs of the default slice, each from its own offer, as ADA Barrier cover.
pub fn barrier_sale(n: Int) -> Sale {
  let legs = legs_of(n)
  let pd: Data = policy_datum(legs, Barrier, ada(), barrier_strike)
  Sale {
    legs,
    offers: list.map(legs, fn(l) { offer(l.k) }),
    pd,
    nft: ada(),
    spot: 1_000_000,
    observed_at: 1_700_099_900_000,
    sheet: sheet(),
    cell: barrier_cell,
  }
}

/// n legs as USDC Depeg cover.
pub fn depeg_sale(n: Int) -> Sale {
  let legs = legs_of(n)
  let pd: Data = policy_datum(legs, Depeg, usdc(), depeg_strike)
  Sale {
    legs,
    offers: list.map(legs, fn(l) { depeg_offer(l.k) }),
    pd,
    nft: usdc(),
    spot: 1_000_000,
    observed_at: 1_700_100_000_000,
    sheet: sheet(),
    cell: depeg_cell,
  }
}

/// The sale re-priced for a new set of legs: the policy datum's coverage and
/// premium follow them.
pub fn with_legs(s: Sale, legs: List<LegSpec>, pd: PolicyDatum) -> Sale {
  let bound: Data = PolicyDatum {
    ..pd,
    coverage_amount: sum_coverage(legs),
    premium_paid: sum_premium(legs),
  }
  Sale { ..s, legs, pd: bound }
}

fn continuing(s: Sale) -> List<Output> {
  list.foldr(
    list.zip(s.legs, s.offers),
    [],
    fn(lo, acc) {
      let (l, o) = lo
      if remainder(l) > 0 {
        [continuation(l, o), ..acc]
      } else {
        acc
      }
    },
  )
}

pub fn underwrite(s: Sale) -> PositionRedeemer {
  let n = list.length(s.legs)
  underwrite_at(s, 2 + n, 2 + n + list.length(continuing(s)))
}

/// The sale's Underwrite, reading its continuations and its fee at the given
/// outputs.
pub fn underwrite_at(s: Sale, conts_at: Int, fee_at: Int) -> PositionRedeemer {
  Underwrite {
    coverage: sum_coverage(s.legs),
    premium: sum_premium(s.legs),
    head_at: 0,
    p_at: 1,
    legs_at: 2,
    conts_at,
    fee_at,
    cells: list.map(s.legs, fn(_) { (1, s.cell) }),
  }
}

pub fn p_output(pd: Data) -> Output {
  Output {
    address: fixtures.script_addr(position_hash),
    value: assets.from_lovelace(p_leg_lovelace)
      |> assets.add(position_hash, p_name(), 1),
    datum: InlineDatum(pd),
    reference_script: None,
  }
}

pub fn buyer_input(premium: Int) -> Input {
  fixtures.make_input(
    fixtures.tx_id_two,
    5,
    fixtures.pkh_addr(fixtures.insured_pkh),
    assets.from_lovelace(premium + 20_000_000),
    NoDatum,
  )
}

pub fn change() -> Output {
  fixtures.pkh_output(fixtures.insured_pkh, 5_000_000)
}

/// The sale's transaction without an observer attestation.
pub fn bare_sale_tx(s: Sale) -> Transaction {
  let n = list.length(s.legs)
  let head_redeemer: Data = underwrite(s)
  let fill_redeemer: Data = Fill { head_at: 0 }
  let mint_redeemer: Data = MintPair
  Transaction {
    ..fixtures.base_tx(),
    inputs: [
      head_input(),
      ..list.concat(
        list.map(
          list.zip(s.legs, s.offers),
          fn(lo) { offer_input(lo.1st.k, lo.2nd) },
        ),
        [buyer_input(sum_premium(s.legs))],
      )
    ],
    reference_inputs: [
      fixtures.aegis_self_feed_input(s.nft, s.spot, s.observed_at, feed_expiry),
      sheet_input(s.sheet),
    ],
    outputs: [
      head_output(),
      p_output(s.pd),
      ..list.concat(
        list.concat(list.map(s.legs, leg_output), continuing(s)),
        [fee_output(sum_premium(s.legs)), change()],
      )
    ],
    mint: assets.from_asset(position_hash, p_name(), 1)
      |> assets.add(position_hash, c_name(), n),
    extra_signatories: [fixtures.insured_pkh],
    redeemers: [
      Pair(Spend(head_ref()), head_redeemer),
      ..list.concat(
        list.map(s.legs, fn(l) { Pair(Spend(offer_ref(l.k)), fill_redeemer) }),
        [Pair(Mint(position_hash), mint_redeemer)],
      )
    ],
  }
}

/// The observer's reading of `aegis_self_feed_input(nft, spot, observed_at,
/// feed_expiry)`, authored here so a test compiles without the observer's
/// resolver; `sv_fixture_reading_is_the_observers` pins the two equal.
pub fn reading(spot: Int, observed_at: Int) -> oracle_types.Price {
  oracle_types.Price {
    value: spot,
    observed_at,
    valid_until: feed_expiry,
    min_price_12h: spot,
    low_observed_at: 0,
    confidence_present: False,
  }
}

pub const feed_expiry: Int = 1_700_100_400_000

pub fn observed(
  tx: Transaction,
  nft: ByteArray,
  spot: Int,
  at: Int,
) -> Transaction {
  fixtures.with_forged_attestation(
    tx,
    observer,
    AegisSelf,
    nft,
    reading(spot, at),
  )
}

pub fn sale_tx(s: Sale) -> Transaction {
  observed(bare_sale_tx(s), s.nft, s.spot, s.observed_at)
}

/// `d` with one more field after its last: a datum no strict decoder reads.
pub fn with_field(d: Data) -> Data {
  let Pair(tag, fields) = builtin.un_constr_data(d)
  builtin.constr_data(tag, list.concat(fields, [builtin.i_data(0)]))
}

// --- transaction edits ------------------------------------------------------------------

pub fn set_output(tx: Transaction, at: Int, o: Output) -> Transaction {
  Transaction {
    ..tx,
    outputs: list.concat(
      list.take(tx.outputs, at),
      [o, ..list.drop(tx.outputs, at + 1)],
    ),
  }
}

pub fn drop_output(tx: Transaction, at: Int) -> Transaction {
  Transaction {
    ..tx,
    outputs: list.concat(
      list.take(tx.outputs, at),
      list.drop(tx.outputs, at + 1),
    ),
  }
}

pub fn insert_output(tx: Transaction, at: Int, o: Output) -> Transaction {
  Transaction {
    ..tx,
    outputs: list.concat(
      list.take(tx.outputs, at),
      [o, ..list.drop(tx.outputs, at)],
    ),
  }
}

pub fn set_input(tx: Transaction, at: Int, i: Input) -> Transaction {
  Transaction {
    ..tx,
    inputs: list.concat(
      list.take(tx.inputs, at),
      [i, ..list.drop(tx.inputs, at + 1)],
    ),
  }
}

pub fn output_at(tx: Transaction, at: Int) -> Output {
  expect Some(o) = list.at(tx.outputs, at)
  o
}

pub fn input_at(tx: Transaction, at: Int) -> Input {
  expect Some(i) = list.at(tx.inputs, at)
  i
}

// --- settlements ---------------------------------------------------------------------------

pub fn p_leg_ref() -> OutputReference {
  fixtures.out_ref(fixtures.tx_id_two, 0)
}

pub fn c_leg_ref(k: Int) -> OutputReference {
  fixtures.out_ref(leg_tx, k)
}

/// A position sold at start 1_700_090_000_000 and expiring at 1_700_200_000_000,
/// so the base transaction's range sits after its claim wait and inside its term.
pub fn settle_datum(
  legs: List<LegSpec>,
  class: RiskClass,
  nft: ByteArray,
  strike: Int,
) -> PolicyDatum {
  PolicyDatum {
    ..policy_datum(legs, class, nft, strike),
    start_time: 1_700_090_000_000,
    expiry_time: 1_700_200_000_000,
  }
}

pub fn p_leg_input(pd: Data) -> Input {
  Input { output_reference: p_leg_ref(), output: p_output(pd) }
}

pub fn c_leg_input(l: LegSpec) -> Input {
  Input { output_reference: c_leg_ref(l.k), output: leg_output(l) }
}

pub fn burn(n: Int) -> assets.Value {
  assets.from_asset(position_hash, p_name(), -1)
    |> assets.add(position_hash, c_name(), -n)
}

/// The P-leg and every C-leg, spent under `p_redeemer` and SettleLeg, with the
/// whole marker set burned.
pub fn settle_body(
  legs: List<LegSpec>,
  pd: Data,
  p_redeemer: PositionRedeemer,
  outputs: List<Output>,
) -> Transaction {
  let leg_redeemer: Data = SettleLeg
  let p_data: Data = p_redeemer
  let burn_redeemer: Data = Burn
  Transaction {
    ..fixtures.base_tx(),
    inputs: [p_leg_input(pd), ..list.map(legs, c_leg_input)],
    outputs,
    mint: burn(list.length(legs)),
    redeemers: [
      Pair(Spend(p_leg_ref()), p_data),
      ..list.concat(
        list.map(legs, fn(l) { Pair(Spend(c_leg_ref(l.k)), leg_redeemer) }),
        [Pair(Mint(position_hash), burn_redeemer)],
      )
    ],
  }
}

pub fn claim_redeemer() -> PositionRedeemer {
  Claim { own_at: 0, payout_at: 0 }
}

/// A Barrier claim: the reading's spot 400_000 is under the strike.
pub fn claim_tx(legs: List<LegSpec>) -> Transaction {
  let pd: Data = settle_datum(legs, Barrier, ada(), barrier_strike)
  let body = Transaction {
    ..settle_body(
      legs,
      pd,
      claim_redeemer(),
      [fixtures.pkh_output(fixtures.insured_pkh, sum_coverage(legs))],
    ),
    reference_inputs: [
      fixtures.aegis_self_feed_input(
        ada(),
        400_000,
        1_700_099_900_000,
        feed_expiry,
      ),
    ],
  }
  observed(body, ada(), 400_000, 1_700_099_900_000)
}

pub fn expire_redeemer() -> PositionRedeemer {
  Expire { own_at: 0, returns_at: 0 }
}

/// A millisecond after settle_datum's claim grace closes: expiry plus the
/// trailing-low window plus the reading validity cap.
pub fn expire_range() -> transaction.ValidityRange {
  let closes = 1_700_200_000_000 + trailing_low_window_ms + max_reading_validity_ms
  fixtures.finite_range(closes + 1, closes + 300_000)
}

pub fn expire_tx(legs: List<LegSpec>) -> Transaction {
  let pd: Data = settle_datum(legs, Barrier, ada(), barrier_strike)
  Transaction {
    ..settle_body(
      legs,
      pd,
      expire_redeemer(),
      list.map(legs, fn(l) { return_output(l.k, l.coverage) }),
    ),
    validity_range: expire_range(),
  }
}

pub fn return_output(k: Int, lovelace: Int) -> Output {
  Output {
    address: home(k),
    value: assets.from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

/// A buyer's cancel: the insured's refund at output 0, each leg's rest home
/// after it.
pub fn cancel_redeemer() -> PositionRedeemer {
  BuyerCancel { own_at: 0, refund_at: 0, returns_at: 1 }
}

pub fn refund_of(premium: Int) -> Int {
  premium - premium * 1_000 / 10_000
}

pub fn summed_refund(legs: List<LegSpec>) -> Int {
  list.foldl(legs, 0, fn(l, acc) { acc + refund_of(l.premium) })
}

/// A cancel inside the window, on a reading of spot 1_000_000 (out of the money)
/// for a Barrier position sold at the base transaction's start.
pub fn cancel_datum(
  legs: List<LegSpec>,
  class: RiskClass,
  nft: ByteArray,
  strike: Int,
) -> PolicyDatum {
  PolicyDatum {
    ..policy_datum(legs, class, nft, strike),
    start_time: 1_700_099_000_000,
    expiry_time: 1_700_099_000_000 + sale_term,
  }
}

pub fn cancel_outputs(legs: List<LegSpec>) -> List<Output> {
  [
    fixtures.pkh_output(fixtures.insured_pkh, summed_refund(legs)),
    ..list.map(
      legs,
      fn(l) { return_output(l.k, l.coverage - refund_of(l.premium)) },
    )
  ]
}

pub fn cancel_tx_on(
  legs: List<LegSpec>,
  pd: PolicyDatum,
  nft: ByteArray,
  spot: Int,
) -> Transaction {
  let d: Data = pd
  let body = Transaction {
    ..settle_body(legs, d, cancel_redeemer(), cancel_outputs(legs)),
    reference_inputs: [
      fixtures.aegis_self_feed_input(nft, spot, 1_700_099_900_000, feed_expiry),
    ],
    extra_signatories: [fixtures.insured_pkh],
  }
  observed(body, nft, spot, 1_700_099_900_000)
}

pub fn cancel_tx(legs: List<LegSpec>) -> Transaction {
  cancel_tx_on(
    legs,
    cancel_datum(legs, Barrier, ada(), barrier_strike),
    ada(),
    1_000_000,
  )
}

// --- the book --------------------------------------------------------------------------------

/// A transaction spending offer k and nothing else, signed by `signers`.
pub fn book_tx(
  k: Int,
  o: Data,
  outputs: List<Output>,
  signers: List<ByteArray>,
) -> Transaction {
  Transaction {
    ..fixtures.base_tx(),
    inputs: [
      Input {
        output_reference: offer_ref(k),
        output: Output { ..offer_output(k, offer(k)), datum: InlineDatum(o) },
      },
    ],
    outputs,
    extra_signatories: signers,
  }
}

/// Offer k's whole value, sent home and tagged with its out-ref.
pub fn withdrawal(k: Int) -> Output {
  Output {
    address: home(k),
    value: assets.from_lovelace(capital),
    datum: InlineDatum(offer_ref(k)),
    reference_script: None,
  }
}

/// Offer k re-parked at its own address under `o`.
pub fn repriced(k: Int, o: OfferDatum) -> Output {
  offer_output(k, o)
}
