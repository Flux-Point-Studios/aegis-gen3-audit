//// Each generation-2 arm as an execution-units twin. `sv_units_<row>` runs the arm
//// and `sv_units_<row>_base` builds the same transaction and arguments and
//// evaluates none of the handlers, so a row's units are run less baseline.
//// Inputs are in the worst order the ledger can produce for each arm: the Head
//// after every offer, the P-leg after every C-leg.

use aegis/sovereign_book/datums.{
  BookRedeemer, Burn, BuyerCancel, Cancel, Claim, Expire, Fill, MintPair,
  OfferDatum, PositionMintRedeemer, PositionRedeemer, Reprice, SettleLeg,
  Withdraw,
}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/sovereign_book.{
  LegSpec, Sale, ada, agent, barrier_sale, barrier_strike, btc, c_leg_ref,
  cancel_datum, cancel_outputs, depeg_sale, depeg_strike, eth, evac_allowance,
  expire_range, feed_expiry, legs_of, observed, offer, offer_input, offer_ref,
  owner_of, p_leg_ref, quorum_key, repriced, sale_tx, settle_body, settle_datum,
  stake_of, sum_coverage, underwrite, usdc,
} as sb
use aegis/types.{Barrier, Depeg, RiskClass}
use aiken/builtin
use aiken/collection/list
use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{InlineDatum, Output, OutputReference, Transaction}
use oracle_observer
use aegis/sovereign_book/book.{BookParams}
use sovereign_book.{book_params, book_spend}
use sovereign_position_g2.{PositionParams, params, position_mint, spend_with}

/// Forces a value without inspecting it.
fn forced(d: Data, then: Bool) -> Bool {
  builtin.choose_data(d, then, then, then, then, then)
}

fn upto(n: Int) -> List<Int> {
  list.range(0, n - 1)
}

// --- a whole sale -------------------------------------------------------------------------

type Mode {
  Plain
  Wide
  Wide5
  ApprovalFirst
  ApprovalLast
}

fn agent_of(k: Int) -> ByteArray {
  owner_of(100 + k)
}

/// The preprod table's five feeds, RH1 among them, the sale's own last.
fn wide5_feeds(own: ByteArray) -> List<ByteArray> {
  list.concat(
    list.filter(list.map(sb.table(), fn(e) { e.feed }), fn(f) { f != own }),
    [own],
  )
}

/// The launch table's four feeds, the sale's own last.
fn wide_feeds(own: ByteArray) -> List<ByteArray> {
  list.concat(
    list.filter([ada(), btc(), eth(), usdc()], fn(f) { f != own }),
    [own],
  )
}

fn unit_offer(o: OfferDatum, k: Int, mode: Mode, own: ByteArray) -> OfferDatum {
  when mode is {
    Plain -> o
    Wide -> OfferDatum { ..o, feeds: wide_feeds(own), classes: 3 }
    Wide5 -> OfferDatum { ..o, feeds: wide5_feeds(own), classes: 3 }
    _ -> OfferDatum { ..o, approval: True, manager: Some(agent_of(k)) }
  }
}

fn unit_sale(depeg: Bool, mode: Mode, n: Int) -> Sale {
  let s = if depeg {
    depeg_sale(n)
  } else {
    barrier_sale(n)
  }
  Sale {
    ..s,
    offers: list.indexed_map(
      s.offers,
      fn(k, o) { unit_offer(o, k, mode, s.nft) },
    ),
  }
}

/// The sale with the Head moved after the offers and the buyer's input, and
/// every approval agent signing with the insured first or last.
fn unit_sale_tx(s: Sale, mode: Mode, n: Int) -> Transaction {
  let tx = sale_tx(s)
  expect [head, ..rest] = tx.inputs
  let agents = list.map(upto(n), agent_of)
  let signers = when mode is {
    ApprovalFirst -> [tf.insured_pkh, ..agents]
    ApprovalLast -> list.concat(agents, [tf.insured_pkh])
    _ -> [tf.insured_pkh]
  }
  Transaction {
    ..tx,
    inputs: list.concat(rest, [head]),
    extra_signatories: signers,
  }
}

/// The parameters a ceremony applies, which the ledger hands a script as
/// constants: built in the baseline as well as the run.
fn applied() -> (PositionParams, BookParams) {
  (params(), book_params())
}

fn forced_applied(a: (PositionParams, BookParams), then: Bool) -> Bool {
  let (p, bp) = a
  let p: Data = p
  let bp: Data = bp
  forced(p, forced(bp, then))
}

/// Everything a sale's run is handed: the applied parameters, the transaction,
/// the Head's redeemer, the Fill redeemer and each offer's out-ref and datum.
fn sale_args(
  depeg: Bool,
  mode: Mode,
  n: Int,
) -> (
  (PositionParams, BookParams),
  Transaction,
  PositionRedeemer,
  BookRedeemer,
  List<(OutputReference, Data)>,
) {
  let s = unit_sale(depeg, mode, n)
  let offers = list.map(
    list.zip(upto(n), s.offers),
    fn(ko) {
      let d: Data = ko.2nd
      (offer_ref(ko.1st), d)
    },
  )
  (
    applied(),
    unit_sale_tx(s, mode, n),
    underwrite(s),
    Fill { head_at: n + 1 },
    offers,
  )
}

/// The Head's Underwrite, MintPair and every Fill, in one run.
fn sale_run(depeg: Bool, mode: Mode, n: Int) -> Bool {
  let ((p, bp), tx, r, fill, offers) = sale_args(depeg, mode, n)
  list.foldr(offers, and {
      spend_with(p, r, sb.head_ref(), tx),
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

fn sale_base(depeg: Bool, mode: Mode, n: Int) -> Bool {
  let (a, tx, r, fill, _) = sale_args(depeg, mode, n)
  let tx: Data = tx
  let r: Data = r
  let fill: Data = fill
  forced_applied(a, forced(tx, forced(r, forced(fill, True))))
}

test sv_units_sale_barrier_plain_01() {
  sale_run(False, Plain, 1)
}

test sv_units_sale_barrier_plain_01_base() {
  sale_base(False, Plain, 1)
}

test sv_units_sale_barrier_plain_20() {
  sale_run(False, Plain, 20)
}

test sv_units_sale_barrier_plain_20_base() {
  sale_base(False, Plain, 20)
}

test sv_units_sale_barrier_wide_01() {
  sale_run(False, Wide, 1)
}

test sv_units_sale_barrier_wide_01_base() {
  sale_base(False, Wide, 1)
}

test sv_units_sale_barrier_wide_20() {
  sale_run(False, Wide, 20)
}

test sv_units_sale_barrier_wide_20_base() {
  sale_base(False, Wide, 20)
}

test sv_units_sale_barrier_wide5_01() {
  sale_run(False, Wide5, 1)
}

test sv_units_sale_barrier_wide5_01_base() {
  sale_base(False, Wide5, 1)
}

test sv_units_sale_barrier_wide5_20() {
  sale_run(False, Wide5, 20)
}

test sv_units_sale_barrier_wide5_20_base() {
  sale_base(False, Wide5, 20)
}

test sv_units_sale_depeg_wide5_01() {
  sale_run(True, Wide5, 1)
}

test sv_units_sale_depeg_wide5_01_base() {
  sale_base(True, Wide5, 1)
}

test sv_units_sale_depeg_wide5_20() {
  sale_run(True, Wide5, 20)
}

test sv_units_sale_depeg_wide5_20_base() {
  sale_base(True, Wide5, 20)
}

test sv_units_sale_barrier_approval_first_01() {
  sale_run(False, ApprovalFirst, 1)
}

test sv_units_sale_barrier_approval_first_01_base() {
  sale_base(False, ApprovalFirst, 1)
}

test sv_units_sale_barrier_approval_first_20() {
  sale_run(False, ApprovalFirst, 20)
}

test sv_units_sale_barrier_approval_first_20_base() {
  sale_base(False, ApprovalFirst, 20)
}

test sv_units_sale_barrier_approval_last_01() {
  sale_run(False, ApprovalLast, 1)
}

test sv_units_sale_barrier_approval_last_01_base() {
  sale_base(False, ApprovalLast, 1)
}

test sv_units_sale_barrier_approval_last_20() {
  sale_run(False, ApprovalLast, 20)
}

test sv_units_sale_barrier_approval_last_20_base() {
  sale_base(False, ApprovalLast, 20)
}

test sv_units_sale_depeg_plain_01() {
  sale_run(True, Plain, 1)
}

test sv_units_sale_depeg_plain_01_base() {
  sale_base(True, Plain, 1)
}

test sv_units_sale_depeg_plain_20() {
  sale_run(True, Plain, 20)
}

test sv_units_sale_depeg_plain_20_base() {
  sale_base(True, Plain, 20)
}

test sv_units_sale_depeg_wide_01() {
  sale_run(True, Wide, 1)
}

test sv_units_sale_depeg_wide_01_base() {
  sale_base(True, Wide, 1)
}

test sv_units_sale_depeg_wide_20() {
  sale_run(True, Wide, 20)
}

test sv_units_sale_depeg_wide_20_base() {
  sale_base(True, Wide, 20)
}

test sv_units_sale_depeg_approval_first_01() {
  sale_run(True, ApprovalFirst, 1)
}

test sv_units_sale_depeg_approval_first_01_base() {
  sale_base(True, ApprovalFirst, 1)
}

test sv_units_sale_depeg_approval_first_20() {
  sale_run(True, ApprovalFirst, 20)
}

test sv_units_sale_depeg_approval_first_20_base() {
  sale_base(True, ApprovalFirst, 20)
}

test sv_units_sale_depeg_approval_last_01() {
  sale_run(True, ApprovalLast, 1)
}

test sv_units_sale_depeg_approval_last_01_base() {
  sale_base(True, ApprovalLast, 1)
}

test sv_units_sale_depeg_approval_last_20() {
  sale_run(True, ApprovalLast, 20)
}

test sv_units_sale_depeg_approval_last_20_base() {
  sale_base(True, ApprovalLast, 20)
}

// --- settlements ----------------------------------------------------------------------------

type Arm {
  ClaimArm
  CancelArm
  ExpireArm
}

fn class_of(depeg: Bool) -> (RiskClass, ByteArray, Int) {
  if depeg {
    (Depeg, usdc(), depeg_strike)
  } else {
    (Barrier, ada(), barrier_strike)
  }
}

/// The settlement with its P-leg moved after every C-leg.
fn p_leg_last(tx: Transaction) -> Transaction {
  expect [p, ..legs] = tx.inputs
  Transaction { ..tx, inputs: list.concat(legs, [p]) }
}

/// A triggered Claim: spot 10% under the strike after the claim wait.
fn claim_body(legs: List<LegSpec>, depeg: Bool) -> Transaction {
  let (class, nft, strike) = class_of(depeg)
  let pd: Data = settle_datum(legs, class, nft, strike)
  let spot = strike * 9 / 10
  let body = Transaction {
    ..settle_body(
      legs,
      pd,
      Claim { own_at: 0, payout_at: 0 },
      [tf.pkh_output(tf.insured_pkh, sum_coverage(legs))],
    ),
    reference_inputs: [
      tf.aegis_self_feed_input(nft, spot, 1_700_099_900_000, feed_expiry),
    ],
  }
  observed(body, nft, spot, 1_700_099_900_000)
}

/// A buyer's Cancel inside the window, out of the money.
fn cancel_body(legs: List<LegSpec>, depeg: Bool) -> Transaction {
  let (class, nft, strike) = class_of(depeg)
  let pd: Data = cancel_datum(legs, class, nft, strike)
  let body = Transaction {
    ..settle_body(
      legs,
      pd,
      BuyerCancel { own_at: 0, refund_at: 0, returns_at: 1 },
      cancel_outputs(legs),
    ),
    reference_inputs: [
      tf.aegis_self_feed_input(nft, 1_000_000, 1_700_099_900_000, feed_expiry),
    ],
    extra_signatories: [tf.insured_pkh],
  }
  observed(body, nft, 1_000_000, 1_700_099_900_000)
}

fn expire_body(legs: List<LegSpec>) -> Transaction {
  Transaction {
    ..settle_body(
      legs,
      settle_datum(legs, Barrier, ada(), barrier_strike),
      Expire { own_at: 0, returns_at: 0 },
      list.map(legs, fn(l) { sb.return_output(l.k, l.coverage) }),
    ),
    validity_range: expire_range(),
  }
}

fn settlement(arm: Arm, depeg: Bool, n: Int) -> (Transaction, PositionRedeemer) {
  let legs = legs_of(n)
  when arm is {
    ClaimArm ->
      (p_leg_last(claim_body(legs, depeg)), Claim { own_at: n, payout_at: 0 })
    CancelArm ->
      (
        p_leg_last(cancel_body(legs, depeg)),
        BuyerCancel { own_at: n, refund_at: 0, returns_at: 1 },
      )
    ExpireArm ->
      (p_leg_last(expire_body(legs)), Expire { own_at: n, returns_at: 0 })
  }
}

/// The P-leg's spend, every SettleLeg and the Burn, in one run.
fn settle_run(arm: Arm, depeg: Bool, n: Int) -> Bool {
  let (p, _) = applied()
  let (tx, r) = settlement(arm, depeg, n)
  list.foldr(list.map(upto(n), c_leg_ref), and {
      spend_with(p, r, p_leg_ref(), tx),
      position_mint(
        sb.beacon_policy,
        sb.beacon_name,
        Burn,
        sb.position_hash,
        tx,
      ),
    }, fn(ref, acc) {
      and {
        spend_with(p, SettleLeg, ref, tx),
        acc,
      }
    })
}

fn settle_base(arm: Arm, depeg: Bool, n: Int) -> Bool {
  let a = applied()
  let (tx, r) = settlement(arm, depeg, n)
  let t: Data = tx
  let d: Data = r
  let own: Data = p_leg_ref()
  list.foldr(
    list.map(upto(n), c_leg_ref),
    forced_applied(a, forced(d, forced(t, forced(own, True)))),
    fn(ref, acc) {
      let ref: Data = ref
      forced(ref, acc)
    },
  )
}

test sv_units_claim_barrier_01() {
  settle_run(ClaimArm, False, 1)
}

test sv_units_claim_barrier_01_base() {
  settle_base(ClaimArm, False, 1)
}

test sv_units_claim_barrier_20() {
  settle_run(ClaimArm, False, 20)
}

test sv_units_claim_barrier_20_base() {
  settle_base(ClaimArm, False, 20)
}

test sv_units_claim_depeg_01() {
  settle_run(ClaimArm, True, 1)
}

test sv_units_claim_depeg_01_base() {
  settle_base(ClaimArm, True, 1)
}

test sv_units_claim_depeg_20() {
  settle_run(ClaimArm, True, 20)
}

test sv_units_claim_depeg_20_base() {
  settle_base(ClaimArm, True, 20)
}

test sv_units_cancel_barrier_01() {
  settle_run(CancelArm, False, 1)
}

test sv_units_cancel_barrier_01_base() {
  settle_base(CancelArm, False, 1)
}

test sv_units_cancel_barrier_20() {
  settle_run(CancelArm, False, 20)
}

test sv_units_cancel_barrier_20_base() {
  settle_base(CancelArm, False, 20)
}

test sv_units_cancel_depeg_01() {
  settle_run(CancelArm, True, 1)
}

test sv_units_cancel_depeg_01_base() {
  settle_base(CancelArm, True, 1)
}

test sv_units_cancel_depeg_20() {
  settle_run(CancelArm, True, 20)
}

test sv_units_cancel_depeg_20_base() {
  settle_base(CancelArm, True, 20)
}

test sv_units_expire_01() {
  settle_run(ExpireArm, False, 1)
}

test sv_units_expire_01_base() {
  settle_base(ExpireArm, False, 1)
}

test sv_units_expire_20() {
  settle_run(ExpireArm, False, 20)
}

test sv_units_expire_20_base() {
  settle_base(ExpireArm, False, 20)
}

// --- the book's other arms ------------------------------------------------------------------

/// Offer k of the one (owner, manager) pair an evacuation batch returns, listing
/// the applied table's four feeds.
fn pair_offer(k: Int) -> OfferDatum {
  OfferDatum {
    ..offer(k),
    owner: owner_of(0),
    feeds: [ada(), btc(), eth(), usdc()],
    classes: 3,
  }
}

fn evac_home(k: Int) -> Output {
  Output {
    address: Address(
      VerificationKey(owner_of(0)),
      Some(Inline(VerificationKey(stake_of(k)))),
    ),
    value: assets.from_lovelace(sb.capital - evac_allowance),
    datum: InlineDatum(offer_ref(k)),
    reference_script: None,
  }
}

fn evac_tx(b: Int) -> Transaction {
  Transaction {
    ..tf.base_tx(),
    inputs: list.map(upto(b), fn(k) { offer_input(k, pair_offer(k)) }),
    outputs: list.map(upto(b), evac_home),
    extra_signatories: [quorum_key(0), quorum_key(1)],
  }
}

/// Each offer's out-ref, datum and Withdraw redeemer.
fn evac_args(b: Int) -> List<(OutputReference, Data, BookRedeemer)> {
  list.map(
    upto(b),
    fn(k) {
      let d: Data = pair_offer(k)
      (offer_ref(k), d, Withdraw { return_at: k })
    },
  )
}

fn evac_run(b: Int) -> Bool {
  let (_, bp) = applied()
  let tx = evac_tx(b)
  list.foldr(
    evac_args(b),
    True,
    fn(o, acc) {
      and {
        book_spend(bp, Some(o.2nd), o.3rd, o.1st, tx),
        acc,
      }
    },
  )
}

fn evac_base(b: Int) -> Bool {
  let a = applied()
  let t: Data = evac_tx(b)
  forced_applied(a, forced(t, True))
}

test sv_units_evac_01() {
  evac_run(1)
}

test sv_units_evac_01_base() {
  evac_base(1)
}

test sv_units_evac_02() {
  evac_run(2)
}

test sv_units_evac_02_base() {
  evac_base(2)
}

test sv_units_evac_03() {
  evac_run(3)
}

test sv_units_evac_03_base() {
  evac_base(3)
}

test sv_units_evac_04() {
  evac_run(4)
}

test sv_units_evac_04_base() {
  evac_base(4)
}

test sv_units_evac_05() {
  evac_run(5)
}

test sv_units_evac_05_base() {
  evac_base(5)
}

test sv_units_evac_06() {
  evac_run(6)
}

test sv_units_evac_06_base() {
  evac_base(6)
}

test sv_units_evac_07() {
  evac_run(7)
}

test sv_units_evac_07_base() {
  evac_base(7)
}

test sv_units_evac_08() {
  evac_run(8)
}

test sv_units_evac_08_base() {
  evac_base(8)
}

/// Offer 0 spent alone under `r`, paying `outputs`, signed by `signers`.
fn one_offer(
  o: OfferDatum,
  r: BookRedeemer,
  outputs: List<Output>,
  signers: List<ByteArray>,
) -> (Transaction, Data, BookRedeemer) {
  let d: Data = o
  (sb.book_tx(0, d, outputs, signers), d, r)
}

fn book_run(t: (Transaction, Data, BookRedeemer)) -> Bool {
  let (_, bp) = applied()
  let (tx, d, r) = t
  book_spend(bp, Some(d), r, offer_ref(0), tx)
}

fn book_base(t: (Transaction, Data, BookRedeemer)) -> Bool {
  let (_tx, _, _) = t
  True
}

fn withdraw_agent() {
  one_offer(offer(0), Withdraw { return_at: 0 }, [sb.withdrawal(0)], [agent()])
}

fn book_cancel() {
  one_offer(offer(0), Cancel, [], [owner_of(0)])
}

fn reprice() {
  let o = OfferDatum {
    ..offer(0),
    load_bps: 100,
    feeds: [ada(), btc()],
    classes: 3,
  }
  one_offer(
    o,
    Reprice { at: 0 },
    [repriced(0, OfferDatum { ..o, load_bps: 150 })],
    [agent()],
  )
}

test sv_units_withdraw_agent_01() {
  book_run(withdraw_agent())
}

test sv_units_withdraw_agent_01_base() {
  book_base(withdraw_agent())
}

test sv_units_book_cancel_01() {
  book_run(book_cancel())
}

test sv_units_book_cancel_01_base() {
  book_base(book_cancel())
}

test sv_units_reprice_01() {
  book_run(reprice())
}

test sv_units_reprice_01_base() {
  book_base(reprice())
}

// --- the handler wrappers' redeemer casts -------------------------------------------------------

fn position_cast(d: Data) -> Bool {
  expect r: PositionRedeemer = d
  when r is {
    SettleLeg -> False
    _ -> True
  }
}

fn mint_cast(d: Data) -> Bool {
  expect r: PositionMintRedeemer = d
  when r is {
    MintPair -> True
    Burn -> True
  }
}

fn book_cast(d: Data) -> Bool {
  expect r: BookRedeemer = d
  when r is {
    Cancel -> False
    _ -> True
  }
}

fn underwrite_data(n: Int) -> Data {
  let d: Data = underwrite(barrier_sale(n))
  d
}

test sv_units_cast_underwrite_01() {
  position_cast(underwrite_data(1))
}

test sv_units_cast_underwrite_01_base() {
  forced(underwrite_data(1), True)
}

test sv_units_cast_underwrite_20() {
  position_cast(underwrite_data(20))
}

test sv_units_cast_underwrite_20_base() {
  forced(underwrite_data(20), True)
}

fn fill_data() -> Data {
  let d: Data = Fill { head_at: 20 }
  d
}

test sv_units_cast_fill() {
  book_cast(fill_data())
}

test sv_units_cast_fill_base() {
  forced(fill_data(), True)
}

fn withdraw_data() -> Data {
  let d: Data = Withdraw { return_at: 7 }
  d
}

test sv_units_cast_withdraw() {
  book_cast(withdraw_data())
}

test sv_units_cast_withdraw_base() {
  forced(withdraw_data(), True)
}

fn mint_data() -> Data {
  let d: Data = MintPair
  d
}

test sv_units_cast_mint() {
  mint_cast(mint_data())
}

test sv_units_cast_mint_base() {
  forced(mint_data(), True)
}

fn burn_data() -> Data {
  let d: Data = Burn
  d
}

test sv_units_cast_burn() {
  mint_cast(burn_data())
}

test sv_units_cast_burn_base() {
  forced(burn_data(), True)
}

fn settle_leg_data() -> Data {
  let d: Data = SettleLeg
  d
}

test sv_units_cast_settle_leg() {
  expect r: PositionRedeemer = settle_leg_data()
  r == SettleLeg
}

test sv_units_cast_settle_leg_base() {
  forced(settle_leg_data(), True)
}

fn claim_data() -> Data {
  let d: Data = Claim { own_at: 20, payout_at: 0 }
  d
}

test sv_units_cast_claim() {
  position_cast(claim_data())
}

test sv_units_cast_claim_base() {
  forced(claim_data(), True)
}

fn expire_data() -> Data {
  let d: Data = Expire { own_at: 20, returns_at: 0 }
  d
}

test sv_units_cast_expire() {
  position_cast(expire_data())
}

test sv_units_cast_expire_base() {
  forced(expire_data(), True)
}

fn cancel_data() -> Data {
  let d: Data = BuyerCancel { own_at: 20, refund_at: 0, returns_at: 1 }
  d
}

test sv_units_cast_cancel() {
  position_cast(cancel_data())
}

test sv_units_cast_cancel_base() {
  forced(cancel_data(), True)
}

// --- the observer each sale and triggered settlement carries --------------------------------------

/// The observer's withdrawal over a transaction's own attestation.
fn observer_args(tx: Transaction) -> (Data, Transaction) {
  expect [Pair(_, att), ..] = tx.redeemers
  (att, tx)
}

fn observer_run(a: (Data, Transaction)) -> Bool {
  let (att, tx) = a
  oracle_observer.oracle_observer.withdraw(
    sb.observer,
    att,
    Script(sb.observer),
    tx,
  )
}

fn observer_base(a: (Data, Transaction)) -> Bool {
  let (att, tx) = a
  let tx: Data = tx
  let tag: Data = sb.observer
  let account: Data = Script(sb.observer)
  forced(att, forced(tx, forced(tag, forced(account, True))))
}

fn sale_observed(depeg: Bool) -> (Data, Transaction) {
  let s = unit_sale(depeg, Plain, 20)
  observer_args(unit_sale_tx(s, Plain, 20))
}

fn claim_observed(depeg: Bool) -> (Data, Transaction) {
  let (tx, _) = settlement(ClaimArm, depeg, 20)
  observer_args(tx)
}

test sv_units_observer_sale_barrier_20() {
  observer_run(sale_observed(False))
}

test sv_units_observer_sale_barrier_20_base() {
  observer_base(sale_observed(False))
}

test sv_units_observer_sale_depeg_20() {
  observer_run(sale_observed(True))
}

test sv_units_observer_sale_depeg_20_base() {
  observer_base(sale_observed(True))
}

test sv_units_observer_claim_barrier_20() {
  observer_run(claim_observed(False))
}

test sv_units_observer_claim_barrier_20_base() {
  observer_base(claim_observed(False))
}

test sv_units_observer_claim_depeg_20() {
  observer_run(claim_observed(True))
}

test sv_units_observer_claim_depeg_20_base() {
  observer_base(claim_observed(True))
}
