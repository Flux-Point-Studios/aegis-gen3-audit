//// Generation-3 transactions for the position's tests: the governed table a
//// sale reads, the Treasury donation, and the USDCx instance's values. Each
//// builder takes a generation-2 transaction from aegis/test_helpers/
//// sovereign_book and adds or re-denominates only what generation 3 reads.

use aegis/oracle.{Attestation}
use aegis/oracle/types as oracle_types
use aegis/sovereign_book/datums.{FeedEntry, PositionRedeemer, Underwrite}
use aegis/sovereign_book/g3.{
  BookTable, LiqwidCheck, RateSource, Receipt, ReceiptPin, TableRow,
}
use aegis/test_helpers/fixtures
use aegis/test_helpers/sovereign_book as sb
use aegis/types.{AegisSelf, PolicyDatum}
use aiken/builtin
use aiken/collection/list
use cardano/address.{Address, Script, VerificationKey}
use cardano/assets.{Value}
use cardano/transaction.{
  Datum, InlineDatum, Input, Output, Transaction, Withdraw,
}

/// Distinct from table_hash, so a position that reads the token under the
/// table's script hash, or holds the table's address to the token's policy,
/// fails the tests that name each.
pub const table_policy: ByteArray =
  #"7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"

pub const table_name: ByteArray = "AEGIS_BOOK_TABLE"

pub const table_hash: ByteArray =
  #"7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b"

pub const accrual_hash: ByteArray =
  #"acacacacacacacacacacacacacacacacacacacacacacacacacacacac"

pub const donation_bps: Int = 50

/// The USDCx vector's liqwid_observer.
pub const liqwid_hash: ByteArray =
  #"1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e"

/// `tx` with a zero withdrawal from the observer `observer` on a check naming
/// `position` and its output `at`.
pub fn observed_by(
  tx: Transaction,
  observer: ByteArray,
  position: ByteArray,
  at: Int,
) -> Transaction {
  let check: Data = LiqwidCheck { position, at }
  Transaction {
    ..tx,
    withdrawals: [Pair(Script(observer), 0), ..tx.withdrawals],
    redeemers: [Pair(Withdraw(Script(observer)), check), ..tx.redeemers],
  }
}

// --- the governed table -------------------------------------------------------------

/// The trigger tags of a feed: a depeg row's asset and STABLE, a price row's
/// asset class CRYPTO.
pub fn triggers(feed: ByteArray) -> List<ByteArray> {
  if feed == sb.usdc() {
    ["USDC", "STABLE"]
  } else if feed == sb.usdt() {
    ["USDT", "STABLE", "CRYPTO"]
  } else {
    ["CRYPTO"]
  }
}

pub fn row(e: FeedEntry) -> TableRow {
  TableRow {
    feed: e.feed,
    class_tag: e.class_tag,
    kind: 0,
    triggers: triggers(e.feed),
    receipts: [],
  }
}

pub fn book_table(entries: List<FeedEntry>) -> BookTable {
  BookTable { epoch: 0, rows: list.map(entries, row), pending: None }
}

pub fn table_input(t: BookTable) -> Input {
  fixtures.make_input(
    sb.leg_tx,
    98,
    Address(Script(table_hash), None),
    assets.from_lovelace(5_000_000)
      |> assets.add(table_policy, table_name, 1),
    InlineDatum(t),
  )
}

/// The least donation the ADA instance owes: premium x donation_bps / 10_000,
/// rounded up.
pub fn donation(premium: Int) -> Int {
  donation_at(premium, 1, 1)
}

/// The least lovelace owed on `premium` at an ADA/USD reading of `fx` under
/// `fx_scale`, rounded up.
pub fn donation_at(premium: Int, fx_scale: Int, fx: Int) -> Int {
  let owed = premium * donation_bps * fx_scale
  ( owed + 10_000 * fx - 1 ) / ( 10_000 * fx )
}

fn premium_of(r: PositionRedeemer) -> Option<Int> {
  when r is {
    Underwrite { premium, .. } -> Some(premium)
    _ -> None
  }
}

/// `tx` with the table reference input placed last, so the sheet indices in
/// `cells` stay put, and an Underwrite's donation.
pub fn lift_on(
  tx: Transaction,
  r: PositionRedeemer,
  entries: List<FeedEntry>,
) -> Transaction {
  with_table(
    Transaction {
      ..tx,
      treasury_donation: when premium_of(r) is {
        Some(p) -> Some(donation(p))
        None -> tx.treasury_donation
      },
    },
    book_table(entries),
  )
}

pub fn lift(tx: Transaction, r: PositionRedeemer) -> Transaction {
  lift_on(tx, r, sb.table())
}

pub fn with_table(tx: Transaction, t: BookTable) -> Transaction {
  Transaction {
    ..tx,
    reference_inputs: list.concat(tx.reference_inputs, [table_input(t)]),
  }
}

// --- the USDCx instance ----------------------------------------------------------------

pub const usdcx_policy: ByteArray =
  #"d8906ca5c7ba124a0407a32dab37b2c82b13b3dcd9111e42940dcea4"

pub const usdcx_name: ByteArray = #"5553444378"

pub const leg_carrier: Int = 2_500_000

pub const fx_scale: Int = 1_000_000

/// The lovelace an offer holds beside its USDCx: room for one fill's carrier.
pub const offer_ada: Int = 10_000_000

pub const fee_ada: Int = 1_500_000

pub const refund_ada: Int = 1_300_000

/// The isolated sUSDr-USDCx market's receipt source (USDCx spec 3.1).
pub fn qusdcx_i() -> RateSource {
  RateSource {
    policy: #"4c7cebfb861d35028b3e592d40d7b8de4edc4f7ffe6998f1cf46f529",
    name: #"",
    state_policy: #"a105d84b0a59ce79a155ce99933b6ee9d942d390d8abe97b3516a5c3",
    state_name: #"",
    state_script: #"7ab46d57e607f4e18990c12d7bc060aeb846a915cc812696e9e2fc47",
    floor: ["USDCX", "USDC", "LIQWID"],
    liq_div: 10,
  }
}

/// The USDCx table: the generation-2 rows and USDT/USD as Depeg.
pub fn usdcx_table() -> List<FeedEntry> {
  list.concat(sb.table(), [FeedEntry(sb.usdt(), 1)])
}

/// `v`'s lovelace re-denominated as USDCx, beside `ada` lovelace.
pub fn in_unit(v: Value, ada: Int) -> Value {
  assets.without_lovelace(v)
    |> assets.add(usdcx_policy, usdcx_name, assets.lovelace_of(v))
    |> assets.add(#"", #"", ada)
}

fn re_denominated(o: Output, ada: Int) -> Output {
  Output { ..o, value: in_unit(o.value, ada) }
}

fn at_script(o: Output, hash: ByteArray) -> Bool {
  o.address.payment_credential == Script(hash)
}

fn holds_c_marker(v: Value) -> Bool {
  assets.quantity_of(v, sb.position_hash, sb.c_name()) == 1
}

/// A generation-2 sale's offers, legs, continuations and fee in USDCx, its
/// donation owed at the ADA/USD reading `fx`, and the USDCx table read.
pub fn usdcx_sale(tx: Transaction, r: PositionRedeemer, fx: Int) -> Transaction {
  let premium = when premium_of(r) is {
    Some(p) -> p
    None -> 0
  }
  with_table(
    Transaction {
      ..tx,
      inputs: list.map(
        tx.inputs,
        fn(i) {
          if at_script(i.output, sb.book_hash) {
            Input { ..i, output: re_denominated(i.output, offer_ada) }
          } else {
            i
          }
        },
      ),
      outputs: list.map(
        tx.outputs,
        fn(o) {
          if at_script(o, sb.book_hash) {
            re_denominated(o, offer_ada - leg_carrier)
          } else if at_script(o, sb.position_hash) && holds_c_marker(o.value) {
            re_denominated(o, leg_carrier)
          } else if o.address == sb.treasury() {
            re_denominated(o, fee_ada)
          } else {
            o
          }
        },
      ),
      treasury_donation: Some(donation_at(premium, fx_scale, fx)),
    },
    book_table(usdcx_table()),
  )
}

/// A settlement's C-legs in USDCx, and output k re-denominated beside
/// `ada[k]` lovelace.
pub fn usdcx_settlement(tx: Transaction, ada: List<Int>) -> Transaction {
  Transaction {
    ..tx,
    inputs: list.map(
      tx.inputs,
      fn(i) {
        if holds_c_marker(i.output.value) {
          Input { ..i, output: re_denominated(i.output, leg_carrier) }
        } else {
          i
        }
      },
    ),
    outputs: list.indexed_map(
      tx.outputs,
      fn(k, o) {
        when list.at(ada, k) is {
          Some(a) -> re_denominated(o, a)
          None -> o
        }
      },
    ),
  }
}

/// `tx` with a second attestation beside its own: the observer's reading of
/// `nft` at `price`.
pub fn also_observed(
  tx: Transaction,
  nft: ByteArray,
  price: oracle_types.Price,
) -> Transaction {
  let purpose = Withdraw(Script(sb.observer))
  Transaction {
    ..tx,
    redeemers: list.map(
      tx.redeemers,
      fn(p) {
        if p.1st == purpose {
          expect atts: List<Attestation> = p.2nd
          let more: Data = [
            Attestation { provider: AegisSelf, oracle_nft: nft, price },
            ..atts
          ]
          Pair(p.1st, more)
        } else {
          p
        }
      },
    ),
  }
}

/// An output at the accrual script carrying `lovelace` and the sale's digest.
pub fn accrual_output(lovelace: Int) -> Output {
  Output {
    address: Address(Script(accrual_hash), None),
    value: assets.from_lovelace(lovelace),
    datum: InlineDatum(sb.digest()),
    reference_script: None,
  }
}

// --- receipts --------------------------------------------------------------------------

/// `pd` opting into the receipt (policy, name), as a Sale's datum.
pub fn pinned(pd: PolicyDatum, policy: ByteArray, name: ByteArray) -> Data {
  let pin: Data = ReceiptPin { policy, name }
  let d: Data = PolicyDatum { ..pd, extension: Some(pin) }
  d
}

/// The isolated market's suppliers' cash and rate at 6dbe310a…#1 (USDCx spec
/// 0.2); its supply, field 2, is ten times the rate's denominator.
pub const market_cash: Int = 335_056_293_071

pub const rate_n: Int = 33_555_980_938

pub const rate_d: Int = 1_677_242_569_969

pub const market_supply: Int = 16_772_425_699_690

/// 10 USDCx of a 40 USDCx slice in receipts: the genesis cap of 2,500 bps.
pub const receipt_short: Int = 10_000_000

/// The exact ceiling of receipt_short at the live rate under the genesis 1,500
/// bps haircut: 10_000_000 x rate_d x 11_500 / (rate_n x 10_000), rounded up.
pub const leg_receipts: Int = 574_809_290

/// What each offer holds of the pinned receipt before a sale.
pub const offer_receipts: Int = 1_000_000_000

fn i(n: Int) -> Data {
  builtin.i_data(n)
}

/// The MarketState datum's eleven fields at 6dbe310a…#1.
pub fn market_fields() -> List<Data> {
  [
    i(market_cash),
    i(94_844),
    i(market_supply),
    i(500_000_000),
    i(4_395_387),
    i(16_924_603),
    builtin.list_data(
      [i(2_598_280_766_424_820_806_687), i(838_901_721_145_000_000_000_000_000)],
    ),
    i(1_794_333_938_201),
    i(1_794_334_020_000),
    builtin.list_data([i(rate_n), i(rate_d)]),
    i(3_000_000),
  ]
}

/// A reference input at `script` holding one `token` and the datum `d`.
pub fn state_at(script: ByteArray, token: ByteArray, d: Data) -> Input {
  fixtures.make_input(
    #"6dbe310ab5cbcd909bfb9a04031a0751e52c18164555b197d438305864a7c98d",
    1,
    Address(Script(script), None),
    assets.from_lovelace(3_000_000) |> assets.add(token, #"", 1),
    InlineDatum(d),
  )
}

/// The isolated market's MarketState holding `fields`.
pub fn market_state(fields: List<Data>) -> Input {
  let src = qusdcx_i()
  state_at(src.state_script, src.state_policy, builtin.list_data(fields))
}

/// The USDCx table with `edit` applied to `feed`'s row.
pub fn table_editing(
  feed: ByteArray,
  edit: fn(TableRow) -> TableRow,
) -> BookTable {
  BookTable {
    epoch: 0,
    rows: list.map(
      usdcx_table(),
      fn(e) {
        if e.feed == feed {
          edit(row(e))
        } else {
          row(e)
        }
      },
    ),
    pending: None,
  }
}

/// The USDCx table with `feed`'s row listing `r`.
pub fn listing(feed: ByteArray, r: Receipt) -> BookTable {
  table_editing(feed, fn(t) { TableRow { ..t, receipts: [r] } })
}

/// A USDCx sale from usdcx_sale under a pin on (policy, name): each leg moves
/// `short` of its coverage into `q` receipts from its offer, which holds
/// offer_receipts and re-parks the rest; the table `t` replaces the USDCx
/// table, `state` is referenced after it, and the Liqwid observer runs on the
/// sale's policy output.
pub fn with_receipts(
  tx: Transaction,
  policy: ByteArray,
  name: ByteArray,
  short: Int,
  q: Int,
  t: BookTable,
  state: Input,
) -> Transaction {
  with_receipts_on(tx, policy, name, short, q, fn(_) { True }, t, state)
}

/// `f(k, x)` in place of the k-th element `holds` is true of, the rest as
/// they are.
fn map_kth(xs: List<a>, holds: fn(a) -> Bool, f: fn(Int, a) -> a) -> List<a> {
  let (mapped, _) =
    list.foldl(
      xs,
      ([], 0),
      fn(x, acc) {
        let (done, k) = acc
        if holds(x) {
          ([f(k, x), ..done], k + 1)
        } else {
          ([x, ..done], k)
        }
      },
    )
  list.reverse(mapped)
}

/// with_receipts for a sale that mixes receipt-backed legs with plain ones.
/// Offer k, leg k and continuation k are one fill, each counted among its own
/// kind in transaction order: where `backed(k)` holds, the leg moves `short`
/// into `q` receipts and the continuation re-parks the rest of the offer's;
/// elsewhere the leg stays plain and the continuation re-parks every receipt
/// its offer held. Every offer of the sale leaves a continuation.
pub fn with_receipts_on(
  tx: Transaction,
  policy: ByteArray,
  name: ByteArray,
  short: Int,
  q: Int,
  backed: fn(Int) -> Bool,
  t: BookTable,
  state: Input,
) -> Transaction {
  let n = list.length(tx.reference_inputs)
  let tx = observed_by(tx, liqwid_hash, sb.position_hash, 1)
  Transaction {
    ..tx,
    inputs: list.map(
      tx.inputs,
      fn(x) {
        if at_script(x.output, sb.book_hash) {
          Input {
            ..x,
            output: Output {
              ..x.output,
              value: assets.add(x.output.value, policy, name, offer_receipts),
            },
          }
        } else {
          x
        }
      },
    ),
    outputs: map_kth(
      map_kth(
        tx.outputs,
        fn(o) { holds_c_marker(o.value) },
        fn(k, o) {
          if backed(k) {
            Output { ..o, value: moved(o.value, policy, name, short, q) }
          } else {
            o
          }
        },
      ),
      fn(o) { at_script(o, sb.book_hash) },
      fn(k, o) {
        let (back, taken) =
          if backed(k) {
            (short, q)
          } else {
            (0, 0)
          }
        Output {
          ..o,
          value: moved(o.value, policy, name, -back, offer_receipts - taken),
        }
      },
    ),
    reference_inputs: list.concat(
      list.take(tx.reference_inputs, n - 1),
      [table_input(t), state],
    ),
  }
}

/// `v` less `short` USDCx and plus `q` of (policy, name).
fn moved(
  v: Value,
  policy: ByteArray,
  name: ByteArray,
  short: Int,
  q: Int,
) -> Value {
  v
    |> assets.add(usdcx_policy, usdcx_name, -short)
    |> assets.add(policy, name, q)
}

/// A USDCx settlement from usdcx_settlement under the pinned policy `pd`: every
/// C-leg moves `short` of its coverage into `q` receipts of (policy, name), and
/// output k takes `legs[k]` legs' worth of that move.
pub fn with_settled_receipts(
  tx: Transaction,
  pd: Data,
  policy: ByteArray,
  name: ByteArray,
  short: Int,
  q: Int,
  legs: List<Int>,
) -> Transaction {
  Transaction {
    ..tx,
    inputs: list.map(
      tx.inputs,
      fn(x) {
        if holds_c_marker(x.output.value) {
          Input {
            ..x,
            output: Output {
              ..x.output,
              value: moved(x.output.value, policy, name, short, q),
            },
          }
        } else if x.output_reference == sb.p_leg_ref() {
          Input { ..x, output: Output { ..x.output, datum: InlineDatum(pd) } }
        } else {
          x
        }
      },
    ),
    outputs: list.indexed_map(
      tx.outputs,
      fn(k, o) {
        when list.at(legs, k) is {
          Some(m) ->
            Output {
              ..o,
              value: moved(o.value, policy, name, m * short, m * q),
            }
          None -> o
        }
      },
    ),
  }
}

// --- generation 3's owner -------------------------------------------------------------

fn is_constr(d: Data) -> Bool {
  builtin.choose_data(d, True, False, False, False, False)
}

fn is_bytes(d: Data) -> Bool {
  builtin.choose_data(d, False, False, False, False, True)
}

/// A generation-2 offer or leg with its owner, a key hash, re-written as the
/// key credential generation 3 holds. A datum whose first field is not bytes
/// is left as it is, so one already in generation 3's shape passes through.
pub fn owned_datum(d: Data) -> Data {
  if is_constr(d) {
    let record = builtin.un_constr_data(d)
    when record.2nd is {
      [owner, ..rest] ->
        if is_bytes(owner) {
          let key: Data = VerificationKey(builtin.un_b_data(owner))
          builtin.constr_data(record.1st, [key, ..rest])
        } else {
          d
        }
      [] -> d
    }
  } else {
    d
  }
}

fn fields_of(d: Data) -> Int {
  if is_constr(d) {
    list.length(builtin.un_constr_data(d).2nd)
  } else {
    0
  }
}

/// Every offer and leg, wherever a test puts it: an offer has fourteen fields
/// and a leg five, give or take the one a test adds or drops. An out-ref tag
/// has two; a P-leg's policy, which sits at the position alone, has more than
/// a leg, and its first field is bytes that are no owner.
fn owned_output(o: Output) -> Output {
  let datum: Datum =
    when o.datum is {
      InlineDatum(d) -> {
        let n = fields_of(d)
        let leg = n >= 4 && n <= 6
        let offer =
          n >= 13 && n <= 15 && o.address.payment_credential != Script(
            sb.position_hash,
          )
        if leg || offer {
          InlineDatum(owned_datum(d))
        } else {
          o.datum
        }
      }
      _ -> o.datum
    }
  Output { ..o, datum: datum }
}

/// A generation-2 fixture's transaction as generation 3 reads it: every offer
/// and leg it spends or makes under a key credential.
pub fn owned(tx: Transaction) -> Transaction {
  Transaction {
    ..tx,
    inputs: list.map(
      tx.inputs,
      fn(i) { Input { ..i, output: owned_output(i.output) } },
    ),
    outputs: list.map(tx.outputs, owned_output),
  }
}
