//// Generation-3 Book types: the governed table a sale reads, and the Liqwid
//// receipt a leg may hold beside its plain unit.

use aegis/types.{
  Barrier, Depeg, RiskClass, VerificationKeyHash, cancellation_window,
  claim_waiting_period_ms,
}
use aiken/builtin
use aiken/collection/list
use cardano/address.{Credential}
use cardano/assets
use cardano/transaction.{Datum, InlineDatum, Input, OutputReference}

/// The shortest policy term a generation-3 sale writes: one day. A Book sale
/// is priced from its underwriter's sheet, so the vault's seven-day floor,
/// which stands because the floor table has no band under a week, does not
/// bind it. BuyerCancel does: for `cancellation_window` after the start the
/// insured may cancel out of the money for 90% of the premium, so on a term
/// near that window the cover costs almost nothing. At one day the window is a
/// 48th of the term. A term under seven days sells only where an offer's band
/// and a cell of its sheet both reach it.
pub const min_book_term_ms: Int = 86_400_000

/// Generation 2's OfferDatum with its owner a credential. A key owner
/// approves by signing and a script owner by its own withdrawal running in the
/// transaction; every return is paid to the owner under the stake credential of
/// the UTxO returned, and a return to a script owner is tagged with the out-ref
/// of the offer it answers.
pub type G3OfferDatum {
  owner: Credential,
  manager: Option<VerificationKeyHash>,
  approval: Bool,
  feeds: List<ByteArray>,
  classes: Int,
  sheet: ByteArray,
  load_bps: Int,
  min_depth_bps: Int,
  max_depth_bps: Int,
  min_term_ms: Int,
  max_term_ms: Int,
  min_fill: Int,
  max_fill: Int,
  expires_at: Int,
}

/// A G3OfferDatum read with its feeds left as Data, as generation 2's
/// OfferView reads its own.
pub type G3OfferView {
  owner: Credential,
  manager: Option<VerificationKeyHash>,
  approval: Bool,
  feeds: Data,
  classes: Int,
  sheet: ByteArray,
  load_bps: Int,
  min_depth_bps: Int,
  max_depth_bps: Int,
  min_term_ms: Int,
  max_term_ms: Int,
  min_fill: Int,
  max_fill: Int,
  expires_at: Int,
}

/// Generation 2's LegDatum with its owner a credential. `source` is the offer
/// the leg was filled from, which tags the leg's return to a script owner.
pub type G3LegDatum {
  owner: Credential,
  coverage: Int,
  premium: Int,
  source: OutputReference,
  position: ByteArray,
}

/// The governed allowlist. A sale reads `rows` only; `pending` replaces `rows`
/// at EnactUpdate once `effective_after` has passed. A sale reads `rows` as
/// field 1 of the constructor, so the field order is load-bearing.
pub type BookTable {
  epoch: Int,
  rows: List<TableRow>,
  pending: Option<PendingRows>,
}

pub type PendingRows {
  rows: List<TableRow>,
  effective_after: Int,
}

/// `kind` is 0 for a price row and 1 for an event slot. `triggers` holds the
/// risk tags whose move fires the row; an empty `receipts` admits plain legs
/// only.
pub type TableRow {
  feed: ByteArray,
  class_tag: Int,
  kind: Int,
  triggers: List<ByteArray>,
  receipts: List<Receipt>,
}

/// A receipt a row admits. `exposure` holds the tags of what can leave the
/// receipt's market with bad debt; a sale refuses the receipt on any row whose
/// `triggers` meet it.
pub type Receipt {
  policy: ByteArray,
  name: ByteArray,
  max_receipt_bps: Int,
  haircut_bps: Int,
  exposure: List<ByteArray>,
}

/// The receipt a buyer opted into, carried in `PolicyDatum.extension`.
pub type ReceiptPin {
  policy: ByteArray,
  name: ByteArray,
}

/// A compiled valuation source: the receipt, the MarketState it is priced
/// from, `floor` (the tags of the receipt's underlying, what backs it, and its
/// venue) and the liquidity divisor.
pub type RateSource {
  policy: ByteArray,
  name: ByteArray,
  state_policy: ByteArray,
  state_name: ByteArray,
  state_script: ByteArray,
  floor: List<ByteArray>,
  liq_div: Int,
}

/// The Liqwid observer's withdraw redeemer: the position whose sale or claim
/// it judges, and that transaction's policy output (a sale) or payout (a
/// claim).
pub type LiqwidCheck {
  position: ByteArray,
  at: Int,
}

/// A row's class tag: 0 Barrier, 1 Depeg.
pub fn class_of(rc: RiskClass) -> Int {
  when rc is {
    Barrier -> 0
    Depeg -> 1
  }
}

pub fn inline(d: Datum) -> Data {
  when d is {
    InlineDatum(raw) -> raw
    _ -> fail
  }
}

/// The table under (policy, name) among `refs`, its active rows, and the row
/// pricing `feed` under `class_tag` if it lists one.
pub fn table_row(
  refs: List<Input>,
  policy: ByteArray,
  name: ByteArray,
  feed: ByteArray,
  class_tag: Int,
) -> (Input, List<Data>, Option<Data>) {
  expect Some(table_in) = list.find(
    refs,
    fn(i) { assets.quantity_of(i.output.value, policy, name) == 1 },
  )
  expect [_,
        rows, ..] = builtin.un_constr_data(inline(table_in.output.datum)).2nd
  let rows = builtin.un_list_data(rows)
  let feed_key = builtin.b_data(feed)
  let class_key = builtin.i_data(class_tag)
  (
    table_in,
    rows,
    list.find(
      rows,
      fn(r) {
        expect [f, c, ..] = builtin.un_constr_data(r).2nd
        f == feed_key && c == class_key
      },
    ),
  )
}

/// No tag of `tags` is in `floor`.
pub fn disjoint(tags: List<ByteArray>, floor: List<ByteArray>) -> Bool {
  list.all(tags, fn(t) { !list.has(floor, t) })
}

test the_cancel_window_is_at_most_a_48th_of_the_shortest_book_term() {
  min_book_term_ms >= 48 * cancellation_window
}

test no_claim_wait_eats_a_shortest_book_term() {
  and {
    claim_waiting_period_ms(Depeg) < min_book_term_ms,
    claim_waiting_period_ms(Barrier) < min_book_term_ms,
  }
}

test disjoint_under_an_empty_floor() {
  disjoint(["ADA", "CRYPTO"], [])
}

test disjoint_tags_apart() {
  disjoint(["USDT", "STABLE", "CRYPTO"], ["USDCX", "USDC"])
}

test disjoint_without_tags() {
  disjoint([], ["USDCX", "USDC"])
}

test disjoint_a_shared_tag_refused() {
  !disjoint(["USDC", "STABLE"], ["USDCX", "USDC"])
}
