//// exunits-gate for generation 3: every sale shape, Claim, Expire and
//// BuyerCancel under each currency vector, the applied arguments each run
//// decodes and the Underwrite's cast to 30 legs, as twins that
//// offchain/scripts/g3_position_gate.py prices. `sv_units_g3_<row>` runs the
//// arm and `sv_units_g3_<row>_base` builds the same transaction and arguments
//// and evaluates none of the handlers, so a row's units are run less
//// baseline. Inputs are in the worst order the ledger can produce for each
//// arm: the Head after every offer, the P-leg after every C-leg. Each
//// receipt-backed sale and the receipt Claim run the Liqwid observer beside
//// the position, and their twins measure the two together; the Expire and
//// BuyerCancel of receipt-backed legs return every leg's receipts and run no
//// observer. A wide-approval sale is the heaviest offer the walk admits:
//// every row of the vector's table listed with the sale's feed last, both
//// classes, and an approval agent of its own signing beside the insured, who
//// signs first or last. Each vector's plain sales and settlements, and the
//// Underwrite's cast, are also measured at the vector's max_legs and at the
//// leg past it, which the gate reads directly; elsewhere it interpolates
//// between twins.

use aegis/sovereign_book/datums.{
  Burn, BuyerCancel, Claim, Expire, Fill, MintPair, OfferDatum, PositionRedeemer,
  SettleLeg,
}
use aegis/sovereign_book/g3.{LiqwidCheck, RateSource}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/g3_table
use aegis/test_helpers/sovereign_book.{
  Sale, ada, barrier_sale, barrier_strike, btc, c_leg_ref, depeg_sale,
  depeg_strike, legs_of, offer_ref, owner_of, p_leg_ref, sale_tx, underwrite,
  usdt,
} as sb
use aegis/test_helpers/sovereign_book_g3 as tg
use aegis/types.{Barrier, Depeg, PolicyDatum}
use aiken/builtin
use aiken/collection/list
use cardano/address.{Address, Script}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction,
}
use liqwid_observer.{observes}
use aegis/sovereign_book/book.{BookParams}
use sovereign_book.{book_params}
use sovereign_book_g3.{book_spend}
use sovereign_position_g3.{
  PositionParams, params, position_mint, spend_as_built, usdcx_params,
}

/// Forces a value without inspecting it.
fn forced(d: Data, then: Bool) -> Bool {
  builtin.choose_data(d, then, then, then, then, then)
}

fn upto(n: Int) -> List<Int> {
  list.range(0, n - 1)
}

type Vector {
  AdaVector
  UsdcxVector
}

type Shape {
  /// An ADA/USD Barrier sale: under the USDCx vector the row's reading is the
  /// FX reading.
  BarrierRow
  /// A USDC Depeg sale, on the ADA vector's table only: the USDCx vector's
  /// floor bars it.
  UsdcRow
  /// A USDT Depeg sale: the USDCx vector reads ADA/USD beside it.
  UsdtRow
  /// A BTC/USD Barrier sale, every leg receipt-backed under the qUSDCx-i pin:
  /// the USDCx vector reads ADA/USD beside it.
  ReceiptRow
  /// An ADA/USD Barrier sale, every leg receipt-backed under the qUSDCx-i pin:
  /// the row's reading is the FX reading.
  ReceiptBarrierRow
  /// The ReceiptRow sale with every leg at an odd index plain.
  MixedRow
  /// The ReceiptBarrierRow sale with every leg at an odd index plain.
  MixedBarrierRow
}

type Mode {
  Plain
  WideApprovalFirst
  WideApprovalLast
}

/// The vector's arguments, its leg bound opened to n.
fn applied(v: Vector, n: Int) -> PositionParams {
  let p = when v is {
    AdaVector -> params()
    UsdcxVector -> usdcx_params()
  }
  PositionParams { ..p, max_legs: n }
}

fn usdt_sale(n: Int) -> Sale {
  let s = depeg_sale(n)
  let d: Data = sb.policy_datum(s.legs, Depeg, usdt(), depeg_strike)
  Sale {
    ..s,
    pd: d,
    nft: usdt(),
    offers: list.map(s.offers, fn(o) { OfferDatum { ..o, feeds: [usdt()] } }),
  }
}

fn receipt_sale(n: Int) -> Sale {
  let s = barrier_sale(n)
  Sale {
    ..s,
    pd: tg.pinned(
      sb.policy_datum(s.legs, Barrier, btc(), barrier_strike),
      tg.qusdcx_i().policy,
      #"",
    ),
    nft: btc(),
    offers: list.map(s.offers, fn(o) { OfferDatum { ..o, feeds: [btc()] } }),
  }
}

fn receipt_barrier_sale(n: Int) -> Sale {
  let s = barrier_sale(n)
  Sale {
    ..s,
    pd: tg.pinned(
      sb.policy_datum(s.legs, Barrier, ada(), barrier_strike),
      tg.qusdcx_i().policy,
      #"",
    ),
  }
}

fn agent_of(k: Int) -> ByteArray {
  owner_of(100 + k)
}

/// Every row of the vector's table, the sale's own feed last.
fn wide_feeds(v: Vector, own: ByteArray) -> List<ByteArray> {
  let rows = when v is {
    AdaVector -> sb.table()
    UsdcxVector -> tg.usdcx_table()
  }
  list.concat(
    list.filter(list.map(rows, fn(e) { e.feed }), fn(f) { f != own }),
    [own],
  )
}

fn shaped(v: Vector, shape: Shape, mode: Mode, n: Int) -> Sale {
  let s = when shape is {
    BarrierRow -> barrier_sale(n)
    UsdcRow -> depeg_sale(n)
    UsdtRow -> usdt_sale(n)
    ReceiptRow | MixedRow -> receipt_sale(n)
    ReceiptBarrierRow | MixedBarrierRow -> receipt_barrier_sale(n)
  }
  when mode is {
    Plain -> s
    _ ->
      Sale {
        ..s,
        offers: list.indexed_map(
          s.offers,
          fn(k, o) {
            OfferDatum {
              ..o,
              feeds: wide_feeds(v, s.nft),
              classes: 3,
              approval: True,
              manager: Some(agent_of(k)),
            }
          },
        ),
      }
  }
}

/// The ADA/USD reading the USDCx vector converts the donation at.
const fx: Int = 250_000

/// The USDCx sale `s` with the ADA/USD reading beside its own.
fn beside_fx(s: Sale) -> Transaction {
  tg.usdcx_sale(
    tg.also_observed(sale_tx(s), ada(), sb.reading(fx, 1_700_099_900_000)),
    underwrite(s),
    fx,
  )
}

/// The USDCx sale `tx` on `feed`'s row with every leg receipt-backed, or when
/// `mixed` every leg at an even index: the row lists qUSDCx-i and the
/// MarketState is referenced.
fn receipt_backed(tx: Transaction, feed: ByteArray, mixed: Bool) -> Transaction {
  tg.with_receipts_on(
    tx,
    tg.qusdcx_i().policy,
    #"",
    tg.receipt_short,
    tg.leg_receipts,
    fn(k) { !mixed || k % 2 == 0 },
    tg.listing(feed, g3_table.receipt()),
    tg.market_state(tg.market_fields()),
  )
}

/// The sale's transaction under the vector, the Head moved after the offers
/// and the buyer's input, and every approval agent signing beside the insured.
/// Each leg of a receipt-backed sale holds the genesis cap's share of its
/// coverage in qUSDCx-i at the isolated market's live rate.
fn g3_sale_tx(v: Vector, shape: Shape, mode: Mode, s: Sale) -> Transaction {
  let r = underwrite(s)
  let tx = when v is {
    AdaVector -> tg.lift(sale_tx(s), r)
    UsdcxVector ->
      when shape is {
        UsdtRow -> beside_fx(s)
        ReceiptRow -> receipt_backed(beside_fx(s), btc(), False)
        MixedRow -> receipt_backed(beside_fx(s), btc(), True)
        ReceiptBarrierRow ->
          receipt_backed(tg.usdcx_sale(sale_tx(s), r, s.spot), ada(), False)
        MixedBarrierRow ->
          receipt_backed(tg.usdcx_sale(sale_tx(s), r, s.spot), ada(), True)
        _ -> tg.usdcx_sale(sale_tx(s), r, s.spot)
      }
  }
  let tx = tg.owned(tx)
  expect [head, ..rest] = tx.inputs
  let agents = list.map(upto(list.length(s.offers)), agent_of)
  Transaction {
    ..tx,
    inputs: list.concat(rest, [head]),
    extra_signatories: when mode is {
      Plain -> tx.extra_signatories
      WideApprovalFirst -> [tf.insured_pkh, ..agents]
      WideApprovalLast -> list.concat(agents, [tf.insured_pkh])
    },
  }
}

fn forced_applied(a: (PositionParams, BookParams), then: Bool) -> Bool {
  let (p, bp) = a
  let p: Data = p
  let bp: Data = bp
  forced(p, forced(bp, then))
}

fn sale_args(
  v: Vector,
  shape: Shape,
  mode: Mode,
  n: Int,
) -> (
  (PositionParams, BookParams),
  Transaction,
  PositionRedeemer,
  List<(OutputReference, Data)>,
) {
  let s = shaped(v, shape, mode, n)
  let offers = list.map(
    list.zip(upto(n), s.offers),
    fn(ko) {
      let d: Data = ko.2nd
      (offer_ref(ko.1st), tg.owned_datum(d))
    },
  )
  (
    (applied(v, n), book_params()),
    g3_sale_tx(v, shape, mode, s),
    underwrite(s),
    offers,
  )
}

/// The USDCx vector's Liqwid observer on the position's output `at`.
fn liqwid_run(tx: Transaction, at: Int) -> Bool {
  let p = usdcx_params()
  observes(
    [tg.qusdcx_i()],
    p.plain_floor,
    p.table_policy,
    p.table_name,
    p.unit_policy,
    p.unit_name,
    LiqwidCheck { position: sb.position_hash, at },
    tx,
  )
}

/// The Head's Underwrite, MintPair and every Fill, in one run, and the Liqwid
/// observer beside a receipt-backed sale.
fn sale_run(v: Vector, shape: Shape, mode: Mode, n: Int) -> Bool {
  let ((p, bp), tx, r, offers) = sale_args(v, shape, mode, n)
  let fill = Fill { head_at: n + 1 }
  list.foldr(offers, and {
      spend_as_built(p, r, sb.head_ref(), tx),
      when shape is {
        ReceiptRow | ReceiptBarrierRow | MixedRow | MixedBarrierRow ->
          liqwid_run(tx, 1)
        _ -> True
      },
      position_mint(
        sb.beacon_policy,
        sb.beacon_name,
        MintPair,
        sb.position_hash,
        tx,
      ),
    }, fn(o, acc) {
      and {
        book_spend(bp, Some(o.2nd), fill, o.1st, tx),
        acc,
      }
    })
}

fn sale_base(v: Vector, shape: Shape, mode: Mode, n: Int) -> Bool {
  let (a, tx, r, _) = sale_args(v, shape, mode, n)
  let tx: Data = tx
  let r: Data = r
  let fill: Data = Fill { head_at: n + 1 }
  forced_applied(a, forced(tx, forced(r, forced(fill, True))))
}

test sv_units_g3_ada_sale_barrier_01() {
  sale_run(AdaVector, BarrierRow, Plain, 1)
}

test sv_units_g3_ada_sale_barrier_01_base() {
  sale_base(AdaVector, BarrierRow, Plain, 1)
}

test sv_units_g3_ada_sale_barrier_18() {
  sale_run(AdaVector, BarrierRow, Plain, 18)
}

test sv_units_g3_ada_sale_barrier_18_base() {
  sale_base(AdaVector, BarrierRow, Plain, 18)
}

test sv_units_g3_ada_sale_barrier_19() {
  sale_run(AdaVector, BarrierRow, Plain, 19)
}

test sv_units_g3_ada_sale_barrier_19_base() {
  sale_base(AdaVector, BarrierRow, Plain, 19)
}

test sv_units_g3_ada_sale_barrier_20() {
  sale_run(AdaVector, BarrierRow, Plain, 20)
}

test sv_units_g3_ada_sale_barrier_20_base() {
  sale_base(AdaVector, BarrierRow, Plain, 20)
}

test sv_units_g3_ada_sale_barrier_30() {
  sale_run(AdaVector, BarrierRow, Plain, 30)
}

test sv_units_g3_ada_sale_barrier_30_base() {
  sale_base(AdaVector, BarrierRow, Plain, 30)
}

test sv_units_g3_ada_sale_barrier_wide_approval_first_01() {
  sale_run(AdaVector, BarrierRow, WideApprovalFirst, 1)
}

test sv_units_g3_ada_sale_barrier_wide_approval_first_01_base() {
  sale_base(AdaVector, BarrierRow, WideApprovalFirst, 1)
}

test sv_units_g3_ada_sale_barrier_wide_approval_first_20() {
  sale_run(AdaVector, BarrierRow, WideApprovalFirst, 20)
}

test sv_units_g3_ada_sale_barrier_wide_approval_first_20_base() {
  sale_base(AdaVector, BarrierRow, WideApprovalFirst, 20)
}

test sv_units_g3_ada_sale_barrier_wide_approval_first_30() {
  sale_run(AdaVector, BarrierRow, WideApprovalFirst, 30)
}

test sv_units_g3_ada_sale_barrier_wide_approval_first_30_base() {
  sale_base(AdaVector, BarrierRow, WideApprovalFirst, 30)
}

test sv_units_g3_ada_sale_barrier_wide_approval_last_01() {
  sale_run(AdaVector, BarrierRow, WideApprovalLast, 1)
}

test sv_units_g3_ada_sale_barrier_wide_approval_last_01_base() {
  sale_base(AdaVector, BarrierRow, WideApprovalLast, 1)
}

test sv_units_g3_ada_sale_barrier_wide_approval_last_20() {
  sale_run(AdaVector, BarrierRow, WideApprovalLast, 20)
}

test sv_units_g3_ada_sale_barrier_wide_approval_last_20_base() {
  sale_base(AdaVector, BarrierRow, WideApprovalLast, 20)
}

test sv_units_g3_ada_sale_barrier_wide_approval_last_30() {
  sale_run(AdaVector, BarrierRow, WideApprovalLast, 30)
}

test sv_units_g3_ada_sale_barrier_wide_approval_last_30_base() {
  sale_base(AdaVector, BarrierRow, WideApprovalLast, 30)
}

test sv_units_g3_ada_sale_usdc_wide_approval_first_01() {
  sale_run(AdaVector, UsdcRow, WideApprovalFirst, 1)
}

test sv_units_g3_ada_sale_usdc_wide_approval_first_01_base() {
  sale_base(AdaVector, UsdcRow, WideApprovalFirst, 1)
}

test sv_units_g3_ada_sale_usdc_wide_approval_first_20() {
  sale_run(AdaVector, UsdcRow, WideApprovalFirst, 20)
}

test sv_units_g3_ada_sale_usdc_wide_approval_first_20_base() {
  sale_base(AdaVector, UsdcRow, WideApprovalFirst, 20)
}

test sv_units_g3_ada_sale_usdc_wide_approval_first_30() {
  sale_run(AdaVector, UsdcRow, WideApprovalFirst, 30)
}

test sv_units_g3_ada_sale_usdc_wide_approval_first_30_base() {
  sale_base(AdaVector, UsdcRow, WideApprovalFirst, 30)
}

test sv_units_g3_ada_sale_usdc_wide_approval_last_01() {
  sale_run(AdaVector, UsdcRow, WideApprovalLast, 1)
}

test sv_units_g3_ada_sale_usdc_wide_approval_last_01_base() {
  sale_base(AdaVector, UsdcRow, WideApprovalLast, 1)
}

test sv_units_g3_ada_sale_usdc_wide_approval_last_20() {
  sale_run(AdaVector, UsdcRow, WideApprovalLast, 20)
}

test sv_units_g3_ada_sale_usdc_wide_approval_last_20_base() {
  sale_base(AdaVector, UsdcRow, WideApprovalLast, 20)
}

test sv_units_g3_ada_sale_usdc_wide_approval_last_30() {
  sale_run(AdaVector, UsdcRow, WideApprovalLast, 30)
}

test sv_units_g3_ada_sale_usdc_wide_approval_last_30_base() {
  sale_base(AdaVector, UsdcRow, WideApprovalLast, 30)
}

test sv_units_g3_usdcx_sale_barrier_01() {
  sale_run(UsdcxVector, BarrierRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_barrier_01_base() {
  sale_base(UsdcxVector, BarrierRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_barrier_10() {
  sale_run(UsdcxVector, BarrierRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_barrier_10_base() {
  sale_base(UsdcxVector, BarrierRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_barrier_11() {
  sale_run(UsdcxVector, BarrierRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_barrier_11_base() {
  sale_base(UsdcxVector, BarrierRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_barrier_20() {
  sale_run(UsdcxVector, BarrierRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_barrier_20_base() {
  sale_base(UsdcxVector, BarrierRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_barrier_30() {
  sale_run(UsdcxVector, BarrierRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_barrier_30_base() {
  sale_base(UsdcxVector, BarrierRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_first_01() {
  sale_run(UsdcxVector, BarrierRow, WideApprovalFirst, 1)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_first_01_base() {
  sale_base(UsdcxVector, BarrierRow, WideApprovalFirst, 1)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_first_20() {
  sale_run(UsdcxVector, BarrierRow, WideApprovalFirst, 20)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_first_20_base() {
  sale_base(UsdcxVector, BarrierRow, WideApprovalFirst, 20)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_first_30() {
  sale_run(UsdcxVector, BarrierRow, WideApprovalFirst, 30)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_first_30_base() {
  sale_base(UsdcxVector, BarrierRow, WideApprovalFirst, 30)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_last_01() {
  sale_run(UsdcxVector, BarrierRow, WideApprovalLast, 1)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_last_01_base() {
  sale_base(UsdcxVector, BarrierRow, WideApprovalLast, 1)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_last_20() {
  sale_run(UsdcxVector, BarrierRow, WideApprovalLast, 20)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_last_20_base() {
  sale_base(UsdcxVector, BarrierRow, WideApprovalLast, 20)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_last_30() {
  sale_run(UsdcxVector, BarrierRow, WideApprovalLast, 30)
}

test sv_units_g3_usdcx_sale_barrier_wide_approval_last_30_base() {
  sale_base(UsdcxVector, BarrierRow, WideApprovalLast, 30)
}

test sv_units_g3_usdcx_sale_usdt_01() {
  sale_run(UsdcxVector, UsdtRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_usdt_01_base() {
  sale_base(UsdcxVector, UsdtRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_usdt_10() {
  sale_run(UsdcxVector, UsdtRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_usdt_10_base() {
  sale_base(UsdcxVector, UsdtRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_usdt_11() {
  sale_run(UsdcxVector, UsdtRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_usdt_11_base() {
  sale_base(UsdcxVector, UsdtRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_usdt_20() {
  sale_run(UsdcxVector, UsdtRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_usdt_20_base() {
  sale_base(UsdcxVector, UsdtRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_usdt_30() {
  sale_run(UsdcxVector, UsdtRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_usdt_30_base() {
  sale_base(UsdcxVector, UsdtRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_first_01() {
  sale_run(UsdcxVector, UsdtRow, WideApprovalFirst, 1)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_first_01_base() {
  sale_base(UsdcxVector, UsdtRow, WideApprovalFirst, 1)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_first_20() {
  sale_run(UsdcxVector, UsdtRow, WideApprovalFirst, 20)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_first_20_base() {
  sale_base(UsdcxVector, UsdtRow, WideApprovalFirst, 20)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_first_30() {
  sale_run(UsdcxVector, UsdtRow, WideApprovalFirst, 30)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_first_30_base() {
  sale_base(UsdcxVector, UsdtRow, WideApprovalFirst, 30)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_last_01() {
  sale_run(UsdcxVector, UsdtRow, WideApprovalLast, 1)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_last_01_base() {
  sale_base(UsdcxVector, UsdtRow, WideApprovalLast, 1)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_last_20() {
  sale_run(UsdcxVector, UsdtRow, WideApprovalLast, 20)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_last_20_base() {
  sale_base(UsdcxVector, UsdtRow, WideApprovalLast, 20)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_last_30() {
  sale_run(UsdcxVector, UsdtRow, WideApprovalLast, 30)
}

test sv_units_g3_usdcx_sale_usdt_wide_approval_last_30_base() {
  sale_base(UsdcxVector, UsdtRow, WideApprovalLast, 30)
}

// --- settlements -------------------------------------------------------------------------------

test sv_units_g3_usdcx_sale_receipts_01() {
  sale_run(UsdcxVector, ReceiptRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_01_base() {
  sale_base(UsdcxVector, ReceiptRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_10() {
  sale_run(UsdcxVector, ReceiptRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_10_base() {
  sale_base(UsdcxVector, ReceiptRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_11() {
  sale_run(UsdcxVector, ReceiptRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_11_base() {
  sale_base(UsdcxVector, ReceiptRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_20() {
  sale_run(UsdcxVector, ReceiptRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_20_base() {
  sale_base(UsdcxVector, ReceiptRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_30() {
  sale_run(UsdcxVector, ReceiptRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_receipts_30_base() {
  sale_base(UsdcxVector, ReceiptRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_receipts_barrier_01() {
  sale_run(UsdcxVector, ReceiptBarrierRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_barrier_01_base() {
  sale_base(UsdcxVector, ReceiptBarrierRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_barrier_10() {
  sale_run(UsdcxVector, ReceiptBarrierRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_barrier_10_base() {
  sale_base(UsdcxVector, ReceiptBarrierRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_barrier_11() {
  sale_run(UsdcxVector, ReceiptBarrierRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_barrier_11_base() {
  sale_base(UsdcxVector, ReceiptBarrierRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_barrier_20() {
  sale_run(UsdcxVector, ReceiptBarrierRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_barrier_20_base() {
  sale_base(UsdcxVector, ReceiptBarrierRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_barrier_30() {
  sale_run(UsdcxVector, ReceiptBarrierRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_receipts_barrier_30_base() {
  sale_base(UsdcxVector, ReceiptBarrierRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_receipts_mixed_01() {
  sale_run(UsdcxVector, MixedRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_mixed_01_base() {
  sale_base(UsdcxVector, MixedRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_mixed_10() {
  sale_run(UsdcxVector, MixedRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_mixed_10_base() {
  sale_base(UsdcxVector, MixedRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_mixed_11() {
  sale_run(UsdcxVector, MixedRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_mixed_11_base() {
  sale_base(UsdcxVector, MixedRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_mixed_20() {
  sale_run(UsdcxVector, MixedRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_mixed_20_base() {
  sale_base(UsdcxVector, MixedRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_mixed_30() {
  sale_run(UsdcxVector, MixedRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_receipts_mixed_30_base() {
  sale_base(UsdcxVector, MixedRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_01() {
  sale_run(UsdcxVector, MixedBarrierRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_01_base() {
  sale_base(UsdcxVector, MixedBarrierRow, Plain, 1)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_10() {
  sale_run(UsdcxVector, MixedBarrierRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_10_base() {
  sale_base(UsdcxVector, MixedBarrierRow, Plain, 10)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_11() {
  sale_run(UsdcxVector, MixedBarrierRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_11_base() {
  sale_base(UsdcxVector, MixedBarrierRow, Plain, 11)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_20() {
  sale_run(UsdcxVector, MixedBarrierRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_20_base() {
  sale_base(UsdcxVector, MixedBarrierRow, Plain, 20)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_30() {
  sale_run(UsdcxVector, MixedBarrierRow, Plain, 30)
}

test sv_units_g3_usdcx_sale_receipts_barrier_mixed_30_base() {
  sale_base(UsdcxVector, MixedBarrierRow, Plain, 30)
}

type Arm {
  ClaimArm
  /// The Claim of a position whose every leg holds receipts under the
  /// qUSDCx-i pin.
  ReceiptClaimArm
  ExpireArm
  CancelArm
  /// The Expire and the buyer's Cancel of such a position: each return takes
  /// its own leg's receipts.
  ReceiptExpireArm
  ReceiptCancelArm
}

/// The lovelace beside each output's unit under the USDCx vector: the payout
/// takes every leg's carrier, each return its own leg's, the refund its pad.
fn carriers(arm: Arm, n: Int) -> List<Int> {
  let each = list.map(upto(n), fn(_) { tg.leg_carrier })
  when arm is {
    ClaimArm | ReceiptClaimArm -> [n * tg.leg_carrier]
    ExpireArm | ReceiptExpireArm -> each
    CancelArm | ReceiptCancelArm -> [tg.refund_ada, ..each]
  }
}

/// `tx` from the USDCx settlement under the pinned `pd`, every leg holding
/// receipts and output k taking `taken[k]` legs' worth.
fn receipt_settled(
  tx: Transaction,
  pd: PolicyDatum,
  taken: List<Int>,
) -> Transaction {
  tg.with_settled_receipts(
    tx,
    tg.pinned(pd, tg.qusdcx_i().policy, #""),
    tg.qusdcx_i().policy,
    #"",
    tg.receipt_short,
    tg.leg_receipts,
    taken,
  )
}

/// The generation-2 fixture's Claim, Expire after the claim grace or buyer's
/// Cancel inside the window, of n legs, the P-leg after every C-leg and every
/// value in the vector's unit.
fn settle_tx(v: Vector, arm: Arm, n: Int) -> Transaction {
  let legs = legs_of(n)
  let tx = when arm is {
    ClaimArm | ReceiptClaimArm -> sb.claim_tx(legs)
    ExpireArm | ReceiptExpireArm -> sb.expire_tx(legs)
    CancelArm | ReceiptCancelArm -> sb.cancel_tx(legs)
  }
  let tx = when v is {
    AdaVector -> tx
    UsdcxVector -> tg.usdcx_settlement(tx, carriers(arm, n))
  }
  let own = list.map(upto(n), fn(_) { 1 })
  let tx = when arm is {
    ReceiptClaimArm ->
      receipt_settled(
        tx,
        sb.settle_datum(legs, Barrier, ada(), barrier_strike),
        [n],
      )
        |> tg.observed_by(tg.liqwid_hash, sb.position_hash, 0)
    ReceiptExpireArm ->
      receipt_settled(
        tx,
        sb.settle_datum(legs, Barrier, ada(), barrier_strike),
        own,
      )
    ReceiptCancelArm ->
      receipt_settled(
        tx,
        sb.cancel_datum(legs, Barrier, ada(), barrier_strike),
        [0, ..own],
      )
    _ -> tx
  }
  let tx = tg.owned(tx)
  expect [p, ..cs] = tx.inputs
  Transaction { ..tx, inputs: list.concat(cs, [p]) }
}

fn settle_redeemer(arm: Arm, n: Int) -> PositionRedeemer {
  when arm is {
    ClaimArm | ReceiptClaimArm -> Claim { own_at: n, payout_at: 0 }
    ExpireArm | ReceiptExpireArm -> Expire { own_at: n, returns_at: 0 }
    CancelArm | ReceiptCancelArm ->
      BuyerCancel { own_at: n, refund_at: 0, returns_at: 1 }
  }
}

/// The P-leg's spend, every SettleLeg and the Burn, in one run, and the
/// Liqwid observer beside a receipt Claim.
fn settle_run(v: Vector, arm: Arm, n: Int) -> Bool {
  settle_run_on(v, arm, n, settle_tx(v, arm, n))
}

fn settle_run_on(v: Vector, arm: Arm, n: Int, tx: Transaction) -> Bool {
  let p = applied(v, n)
  list.foldr(list.map(upto(n), c_leg_ref), and {
      spend_as_built(p, settle_redeemer(arm, n), p_leg_ref(), tx),
      when arm is {
        ReceiptClaimArm -> liqwid_run(tx, 0)
        _ -> True
      },
      position_mint(
        sb.beacon_policy,
        sb.beacon_name,
        Burn,
        sb.position_hash,
        tx,
      ),
    }, fn(ref, acc) {
      and {
        spend_as_built(p, SettleLeg, ref, tx),
        acc,
      }
    })
}

fn settle_base(v: Vector, arm: Arm, n: Int) -> Bool {
  settle_base_on(v, arm, n, settle_tx(v, arm, n))
}

fn settle_base_on(v: Vector, arm: Arm, n: Int, tx: Transaction) -> Bool {
  let p: Data = applied(v, n)
  let t: Data = tx
  let d: Data = settle_redeemer(arm, n)
  let own: Data = p_leg_ref()
  list.foldr(
    list.map(upto(n), c_leg_ref),
    forced(p, forced(d, forced(t, forced(own, True)))),
    fn(ref, acc) {
      let ref: Data = ref
      forced(ref, acc)
    },
  )
}

/// A script that owns every leg of a settlement.
const vault: ByteArray =
  #"5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c"

/// The settlement with every leg a script's: each return, where the arm pays
/// any, lands at that script under its leg's stake and carries the out-ref of
/// the offer that funded the leg, which the position holds it to.
fn script_owned_tx(v: Vector, arm: Arm, n: Int) -> Transaction {
  let tx = settle_tx(v, arm, n)
  let (returns_at, returns) =
    when arm is {
      ClaimArm | ReceiptClaimArm -> (0, 0)
      ExpireArm | ReceiptExpireArm -> (0, n)
      CancelArm | ReceiptCancelArm -> (1, n)
    }
  let owner: Data = Script(vault)
  Transaction {
    ..tx,
    inputs: list.map(
      tx.inputs,
      fn(i) {
        when i.output.datum is {
          InlineDatum(d) -> {
            let fields = builtin.un_constr_data(d).2nd
            if list.length(fields) == 5 {
              Input {
                ..i,
                output: Output {
                  ..i.output,
                  datum: InlineDatum(
                    builtin.constr_data(0, [owner, ..builtin.tail_list(fields)]),
                  ),
                },
              }
            } else {
              i
            }
          }
          _ -> i
        }
      },
    ),
    outputs: list.indexed_map(
      tx.outputs,
      fn(at, o) {
        if at >= returns_at && at < returns_at + returns {
          Output {
            ..o,
            address: Address(Script(vault), o.address.stake_credential),
            datum: InlineDatum(offer_ref(at - returns_at)),
          }
        } else {
          o
        }
      },
    ),
  }
}

fn script_owned_run(v: Vector, arm: Arm, n: Int) -> Bool {
  settle_run_on(v, arm, n, script_owned_tx(v, arm, n))
}

fn script_owned_base(v: Vector, arm: Arm, n: Int) -> Bool {
  settle_base_on(v, arm, n, script_owned_tx(v, arm, n))
}

test sv_units_g3_ada_claim_01() {
  settle_run(AdaVector, ClaimArm, 1)
}

test sv_units_g3_ada_claim_01_base() {
  settle_base(AdaVector, ClaimArm, 1)
}

test sv_units_g3_ada_claim_18() {
  settle_run(AdaVector, ClaimArm, 18)
}

test sv_units_g3_ada_claim_18_base() {
  settle_base(AdaVector, ClaimArm, 18)
}

test sv_units_g3_ada_claim_19() {
  settle_run(AdaVector, ClaimArm, 19)
}

test sv_units_g3_ada_claim_19_base() {
  settle_base(AdaVector, ClaimArm, 19)
}

test sv_units_g3_ada_claim_20() {
  settle_run(AdaVector, ClaimArm, 20)
}

test sv_units_g3_ada_claim_20_base() {
  settle_base(AdaVector, ClaimArm, 20)
}

test sv_units_g3_ada_claim_30() {
  settle_run(AdaVector, ClaimArm, 30)
}

test sv_units_g3_ada_claim_30_base() {
  settle_base(AdaVector, ClaimArm, 30)
}

test sv_units_g3_ada_expire_01() {
  settle_run(AdaVector, ExpireArm, 1)
}

test sv_units_g3_ada_expire_01_base() {
  settle_base(AdaVector, ExpireArm, 1)
}

test sv_units_g3_ada_expire_18() {
  settle_run(AdaVector, ExpireArm, 18)
}

test sv_units_g3_ada_expire_18_base() {
  settle_base(AdaVector, ExpireArm, 18)
}

test sv_units_g3_ada_expire_19() {
  settle_run(AdaVector, ExpireArm, 19)
}

test sv_units_g3_ada_expire_19_base() {
  settle_base(AdaVector, ExpireArm, 19)
}

test sv_units_g3_ada_expire_20() {
  settle_run(AdaVector, ExpireArm, 20)
}

test sv_units_g3_ada_expire_20_base() {
  settle_base(AdaVector, ExpireArm, 20)
}

test sv_units_g3_ada_expire_30() {
  settle_run(AdaVector, ExpireArm, 30)
}

test sv_units_g3_ada_expire_30_base() {
  settle_base(AdaVector, ExpireArm, 30)
}

test sv_units_g3_ada_cancel_01() {
  settle_run(AdaVector, CancelArm, 1)
}

test sv_units_g3_ada_cancel_01_base() {
  settle_base(AdaVector, CancelArm, 1)
}

test sv_units_g3_ada_cancel_18() {
  settle_run(AdaVector, CancelArm, 18)
}

test sv_units_g3_ada_cancel_18_base() {
  settle_base(AdaVector, CancelArm, 18)
}

test sv_units_g3_ada_cancel_19() {
  settle_run(AdaVector, CancelArm, 19)
}

test sv_units_g3_ada_cancel_19_base() {
  settle_base(AdaVector, CancelArm, 19)
}

test sv_units_g3_ada_cancel_20() {
  settle_run(AdaVector, CancelArm, 20)
}

test sv_units_g3_ada_cancel_20_base() {
  settle_base(AdaVector, CancelArm, 20)
}

test sv_units_g3_ada_cancel_30() {
  settle_run(AdaVector, CancelArm, 30)
}

test sv_units_g3_ada_cancel_30_base() {
  settle_base(AdaVector, CancelArm, 30)
}

test sv_units_g3_usdcx_claim_01() {
  settle_run(UsdcxVector, ClaimArm, 1)
}

test sv_units_g3_usdcx_claim_01_base() {
  settle_base(UsdcxVector, ClaimArm, 1)
}

test sv_units_g3_usdcx_claim_10() {
  settle_run(UsdcxVector, ClaimArm, 10)
}

test sv_units_g3_usdcx_claim_10_base() {
  settle_base(UsdcxVector, ClaimArm, 10)
}

test sv_units_g3_usdcx_claim_11() {
  settle_run(UsdcxVector, ClaimArm, 11)
}

test sv_units_g3_usdcx_claim_11_base() {
  settle_base(UsdcxVector, ClaimArm, 11)
}

test sv_units_g3_usdcx_claim_20() {
  settle_run(UsdcxVector, ClaimArm, 20)
}

test sv_units_g3_usdcx_claim_20_base() {
  settle_base(UsdcxVector, ClaimArm, 20)
}

test sv_units_g3_usdcx_claim_30() {
  settle_run(UsdcxVector, ClaimArm, 30)
}

test sv_units_g3_usdcx_claim_30_base() {
  settle_base(UsdcxVector, ClaimArm, 30)
}

test sv_units_g3_usdcx_expire_01() {
  settle_run(UsdcxVector, ExpireArm, 1)
}

test sv_units_g3_usdcx_expire_01_base() {
  settle_base(UsdcxVector, ExpireArm, 1)
}

test sv_units_g3_usdcx_expire_10() {
  settle_run(UsdcxVector, ExpireArm, 10)
}

test sv_units_g3_usdcx_expire_10_base() {
  settle_base(UsdcxVector, ExpireArm, 10)
}

test sv_units_g3_usdcx_expire_11() {
  settle_run(UsdcxVector, ExpireArm, 11)
}

test sv_units_g3_usdcx_expire_11_base() {
  settle_base(UsdcxVector, ExpireArm, 11)
}

test sv_units_g3_usdcx_expire_20() {
  settle_run(UsdcxVector, ExpireArm, 20)
}

test sv_units_g3_usdcx_expire_20_base() {
  settle_base(UsdcxVector, ExpireArm, 20)
}

test sv_units_g3_usdcx_expire_30() {
  settle_run(UsdcxVector, ExpireArm, 30)
}

test sv_units_g3_usdcx_expire_30_base() {
  settle_base(UsdcxVector, ExpireArm, 30)
}

test sv_units_g3_usdcx_cancel_01() {
  settle_run(UsdcxVector, CancelArm, 1)
}

test sv_units_g3_usdcx_cancel_01_base() {
  settle_base(UsdcxVector, CancelArm, 1)
}

test sv_units_g3_usdcx_cancel_10() {
  settle_run(UsdcxVector, CancelArm, 10)
}

test sv_units_g3_usdcx_cancel_10_base() {
  settle_base(UsdcxVector, CancelArm, 10)
}

test sv_units_g3_usdcx_cancel_11() {
  settle_run(UsdcxVector, CancelArm, 11)
}

test sv_units_g3_usdcx_cancel_11_base() {
  settle_base(UsdcxVector, CancelArm, 11)
}

test sv_units_g3_usdcx_cancel_20() {
  settle_run(UsdcxVector, CancelArm, 20)
}

test sv_units_g3_usdcx_cancel_20_base() {
  settle_base(UsdcxVector, CancelArm, 20)
}

test sv_units_g3_usdcx_cancel_30() {
  settle_run(UsdcxVector, CancelArm, 30)
}

test sv_units_g3_usdcx_cancel_30_base() {
  settle_base(UsdcxVector, CancelArm, 30)
}

test sv_units_g3_usdcx_claim_receipts_01() {
  settle_run(UsdcxVector, ReceiptClaimArm, 1)
}

test sv_units_g3_usdcx_claim_receipts_01_base() {
  settle_base(UsdcxVector, ReceiptClaimArm, 1)
}

test sv_units_g3_usdcx_claim_receipts_10() {
  settle_run(UsdcxVector, ReceiptClaimArm, 10)
}

test sv_units_g3_usdcx_claim_receipts_10_base() {
  settle_base(UsdcxVector, ReceiptClaimArm, 10)
}

test sv_units_g3_usdcx_claim_receipts_11() {
  settle_run(UsdcxVector, ReceiptClaimArm, 11)
}

test sv_units_g3_usdcx_claim_receipts_11_base() {
  settle_base(UsdcxVector, ReceiptClaimArm, 11)
}

test sv_units_g3_usdcx_claim_receipts_20() {
  settle_run(UsdcxVector, ReceiptClaimArm, 20)
}

test sv_units_g3_usdcx_claim_receipts_20_base() {
  settle_base(UsdcxVector, ReceiptClaimArm, 20)
}

test sv_units_g3_usdcx_claim_receipts_30() {
  settle_run(UsdcxVector, ReceiptClaimArm, 30)
}

test sv_units_g3_usdcx_claim_receipts_30_base() {
  settle_base(UsdcxVector, ReceiptClaimArm, 30)
}

test sv_units_g3_usdcx_expire_receipts_01() {
  settle_run(UsdcxVector, ReceiptExpireArm, 1)
}

test sv_units_g3_usdcx_expire_receipts_01_base() {
  settle_base(UsdcxVector, ReceiptExpireArm, 1)
}

test sv_units_g3_usdcx_expire_receipts_10() {
  settle_run(UsdcxVector, ReceiptExpireArm, 10)
}

test sv_units_g3_usdcx_expire_receipts_10_base() {
  settle_base(UsdcxVector, ReceiptExpireArm, 10)
}

test sv_units_g3_usdcx_expire_receipts_11() {
  settle_run(UsdcxVector, ReceiptExpireArm, 11)
}

test sv_units_g3_usdcx_expire_receipts_11_base() {
  settle_base(UsdcxVector, ReceiptExpireArm, 11)
}

test sv_units_g3_usdcx_expire_receipts_20() {
  settle_run(UsdcxVector, ReceiptExpireArm, 20)
}

test sv_units_g3_usdcx_expire_receipts_20_base() {
  settle_base(UsdcxVector, ReceiptExpireArm, 20)
}

test sv_units_g3_usdcx_expire_receipts_30() {
  settle_run(UsdcxVector, ReceiptExpireArm, 30)
}

test sv_units_g3_usdcx_expire_receipts_30_base() {
  settle_base(UsdcxVector, ReceiptExpireArm, 30)
}

test sv_units_g3_usdcx_cancel_receipts_01() {
  settle_run(UsdcxVector, ReceiptCancelArm, 1)
}

test sv_units_g3_usdcx_cancel_receipts_01_base() {
  settle_base(UsdcxVector, ReceiptCancelArm, 1)
}

test sv_units_g3_usdcx_cancel_receipts_10() {
  settle_run(UsdcxVector, ReceiptCancelArm, 10)
}

test sv_units_g3_usdcx_cancel_receipts_10_base() {
  settle_base(UsdcxVector, ReceiptCancelArm, 10)
}

test sv_units_g3_usdcx_cancel_receipts_11() {
  settle_run(UsdcxVector, ReceiptCancelArm, 11)
}

test sv_units_g3_usdcx_cancel_receipts_11_base() {
  settle_base(UsdcxVector, ReceiptCancelArm, 11)
}

test sv_units_g3_usdcx_cancel_receipts_20() {
  settle_run(UsdcxVector, ReceiptCancelArm, 20)
}

test sv_units_g3_usdcx_cancel_receipts_20_base() {
  settle_base(UsdcxVector, ReceiptCancelArm, 20)
}

test sv_units_g3_usdcx_cancel_receipts_30() {
  settle_run(UsdcxVector, ReceiptCancelArm, 30)
}

test sv_units_g3_usdcx_cancel_receipts_30_base() {
  settle_base(UsdcxVector, ReceiptCancelArm, 30)
}

// --- the applied arguments every run of a script decodes ---------------------------------------

fn params_data(v: Vector) -> Data {
  let d: Data = applied(v, 20)
  d
}

fn params_cast(d: Data) -> Bool {
  expect p: PositionParams = d
  p.max_legs == 20
}

test sv_units_g3_cast_params_ada() {
  params_cast(params_data(AdaVector))
}

test sv_units_g3_cast_params_ada_base() {
  forced(params_data(AdaVector), True)
}

test sv_units_g3_cast_params_usdcx() {
  params_cast(params_data(UsdcxVector))
}

test sv_units_g3_cast_params_usdcx_base() {
  forced(params_data(UsdcxVector), True)
}

/// The Liqwid observer's arguments, which its one run beside a receipt arm
/// decodes, in its validator's order.
type LiqwidParams {
  rates: List<RateSource>,
  plain_floor: List<ByteArray>,
  table_policy: ByteArray,
  table_name: ByteArray,
  unit_policy: ByteArray,
  unit_name: ByteArray,
}

fn liqwid_params_data() -> Data {
  let p = usdcx_params()
  let d: Data = LiqwidParams {
    rates: [tg.qusdcx_i()],
    plain_floor: p.plain_floor,
    table_policy: p.table_policy,
    table_name: p.table_name,
    unit_policy: p.unit_policy,
    unit_name: p.unit_name,
  }
  d
}

fn liqwid_params_cast(d: Data) -> Bool {
  expect p: LiqwidParams = d
  p.unit_name == tg.usdcx_name
}

test sv_units_g3_cast_liqwid_params() {
  liqwid_params_cast(liqwid_params_data())
}

test sv_units_g3_cast_liqwid_params_base() {
  forced(liqwid_params_data(), True)
}

fn liqwid_check_data() -> Data {
  let d: Data = LiqwidCheck { position: sb.position_hash, at: 1 }
  d
}

fn liqwid_check_cast(d: Data) -> Bool {
  expect c: LiqwidCheck = d
  c.at == 1
}

test sv_units_g3_cast_liqwid_check() {
  liqwid_check_cast(liqwid_check_data())
}

test sv_units_g3_cast_liqwid_check_base() {
  forced(liqwid_check_data(), True)
}

/// The book's arguments, which each of a sale's n Fill runs decodes.
fn book_params_data() -> Data {
  let d: Data = book_params()
  d
}

fn book_params_cast(d: Data) -> Bool {
  expect p: BookParams = d
  p.quorum_m == sb.quorum_m
}

test sv_units_g3_cast_book_params() {
  book_params_cast(book_params_data())
}

test sv_units_g3_cast_book_params_base() {
  forced(book_params_data(), True)
}

// --- the Underwrite's redeemer cast, measured past the generation-2 twins' 20 legs ---------------

fn underwrite_cast(n: Int) -> Bool {
  expect r: PositionRedeemer = underwrite_data(n)
  when r is {
    SettleLeg -> False
    _ -> True
  }
}

fn underwrite_data(n: Int) -> Data {
  let d: Data = underwrite(barrier_sale(n))
  d
}

test sv_units_g3_cast_underwrite_01() {
  underwrite_cast(1)
}

test sv_units_g3_cast_underwrite_01_base() {
  forced(underwrite_data(1), True)
}

test sv_units_g3_cast_underwrite_10() {
  underwrite_cast(10)
}

test sv_units_g3_cast_underwrite_10_base() {
  forced(underwrite_data(10), True)
}

test sv_units_g3_cast_underwrite_11() {
  underwrite_cast(11)
}

test sv_units_g3_cast_underwrite_11_base() {
  forced(underwrite_data(11), True)
}

test sv_units_g3_cast_underwrite_18() {
  underwrite_cast(18)
}

test sv_units_g3_cast_underwrite_18_base() {
  forced(underwrite_data(18), True)
}

test sv_units_g3_cast_underwrite_19() {
  underwrite_cast(19)
}

test sv_units_g3_cast_underwrite_19_base() {
  forced(underwrite_data(19), True)
}

test sv_units_g3_cast_underwrite_20() {
  underwrite_cast(20)
}

test sv_units_g3_cast_underwrite_20_base() {
  forced(underwrite_data(20), True)
}

test sv_units_g3_cast_underwrite_30() {
  underwrite_cast(30)
}

test sv_units_g3_cast_underwrite_30_base() {
  forced(underwrite_data(30), True)
}

// --- settlements of script-owned legs, at each vector's max_legs ---------------

test sv_units_g3_ada_script_owned_claim_18() {
  script_owned_run(AdaVector, ClaimArm, 18)
}

test sv_units_g3_ada_script_owned_claim_18_base() {
  script_owned_base(AdaVector, ClaimArm, 18)
}

test sv_units_g3_ada_script_owned_expire_18() {
  script_owned_run(AdaVector, ExpireArm, 18)
}

test sv_units_g3_ada_script_owned_expire_18_base() {
  script_owned_base(AdaVector, ExpireArm, 18)
}

test sv_units_g3_ada_script_owned_cancel_18() {
  script_owned_run(AdaVector, CancelArm, 18)
}

test sv_units_g3_ada_script_owned_cancel_18_base() {
  script_owned_base(AdaVector, CancelArm, 18)
}

test sv_units_g3_usdcx_script_owned_claim_10() {
  script_owned_run(UsdcxVector, ClaimArm, 10)
}

test sv_units_g3_usdcx_script_owned_claim_10_base() {
  script_owned_base(UsdcxVector, ClaimArm, 10)
}

test sv_units_g3_usdcx_script_owned_claim_receipts_10() {
  script_owned_run(UsdcxVector, ReceiptClaimArm, 10)
}

test sv_units_g3_usdcx_script_owned_claim_receipts_10_base() {
  script_owned_base(UsdcxVector, ReceiptClaimArm, 10)
}

test sv_units_g3_usdcx_script_owned_expire_10() {
  script_owned_run(UsdcxVector, ExpireArm, 10)
}

test sv_units_g3_usdcx_script_owned_expire_10_base() {
  script_owned_base(UsdcxVector, ExpireArm, 10)
}

test sv_units_g3_usdcx_script_owned_cancel_10() {
  script_owned_run(UsdcxVector, CancelArm, 10)
}

test sv_units_g3_usdcx_script_owned_cancel_10_base() {
  script_owned_base(UsdcxVector, CancelArm, 10)
}

test sv_units_g3_usdcx_script_owned_expire_receipts_10() {
  script_owned_run(UsdcxVector, ReceiptExpireArm, 10)
}

test sv_units_g3_usdcx_script_owned_expire_receipts_10_base() {
  script_owned_base(UsdcxVector, ReceiptExpireArm, 10)
}

test sv_units_g3_usdcx_script_owned_cancel_receipts_10() {
  script_owned_run(UsdcxVector, ReceiptCancelArm, 10)
}

test sv_units_g3_usdcx_script_owned_cancel_receipts_10_base() {
  script_owned_base(UsdcxVector, ReceiptCancelArm, 10)
}
