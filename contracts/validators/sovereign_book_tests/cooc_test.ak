//// co-occurrence: a sale or a settlement beside another line's scripts. No
//// sovereign obligation is met by a Saturn, pooled or treasury output, and the
//// walk stays open to a Saturn fill spent beside it.

use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/sovereign_book.{
  agent, barrier_sale, book_hash, book_tx, capital, claim_redeemer, claim_tx,
  drop_output, legs_of, offer, output_at, owner_of, remainder, sale_tx,
  set_input, set_output, slice, staked, underwrite, underwrite_at, withdrawal,
} as sb
use aegis/validation.{sum_lovelace_to_address_with_inline_datum}
use aiken/collection/list
use cardano/assets
use cardano/transaction.{InlineDatum, Input, NoDatum, Output, Transaction}
use sovereign_book.{
  Book, cancels, non_bytes_offer, quorum_signers, run_book, withdraws,
}
use sovereign_position_g2.{run_p_leg, run_sale}

/// A Saturn V2 order script and the order a composed sale fills beside it.
const saturn: ByteArray =
  #"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

fn saturn_order() -> Data {
  let order: Data = [tf.out_ref(tf.tx_id_one, 11)]
  order
}

/// The one-leg sale; its outputs are Head 0, P-leg 1, leg 2, continuation 3,
/// fee 4, change 5.
fn tx1() -> Transaction {
  sale_tx(barrier_sale(1))
}

fn r1() {
  underwrite(barrier_sale(1))
}

/// A Saturn order filled beside the sale: its input at the Saturn script, and
/// its owner payout carrying the order's tag.
fn with_saturn_fill(tx: Transaction) -> Transaction {
  let order = tf.make_input(
    tf.tx_id_one,
    11,
    tf.script_addr(saturn),
    assets.from_lovelace(30_000_000),
    InlineDatum(saturn_order()),
  )
  let payout = Output {
    address: tf.pkh_addr(tf.insured_pkh),
    value: assets.from_lovelace(30_000_000),
    datum: InlineDatum(saturn_order()),
    reference_script: None,
  }
  Transaction {
    ..tx,
    inputs: list.concat(tx.inputs, [order]),
    outputs: list.concat(tx.outputs, [payout]),
  }
}

test sv_cooc_saturn_fill_beside_a_sale_admitted() {
  run_sale(with_saturn_fill(tx1()), r1())
}

/// The offer's continuation replaced by an output tagged as the Saturn order's
/// payout, at the offer's own address: the one output would answer both.
test sv_cooc_saturn_payout_as_continuation_rejected() {
  let tx = with_saturn_fill(tx1())
  let cont = output_at(tx, 3)
  !run_sale(
    set_output(tx, 3, Output { ..cont, datum: InlineDatum(saturn_order()) }),
    r1(),
  )
}

/// The P-leg read from a pooled policy output: the pooled line's policy
/// script, its own datum, no P marker.
test sv_cooc_pooled_policy_output_as_p_leg_rejected() {
  let pooled = Output {
    address: tf.script_addr(tf.policy_script_hash),
    value: assets.from_lovelace(2_000_000),
    datum: InlineDatum(tf.default_policy_datum_aegis_self()),
    reference_script: None,
  }
  !run_sale(set_output(tx1(), 1, pooled), r1())
}

/// The continuation dropped and the fee output named in its place.
test sv_cooc_treasury_output_as_continuation_rejected() {
  let s = barrier_sale(1)
  expect [l] = s.legs
  and {
    remainder(l) > 0,
    !run_sale(drop_output(tx1(), 3), underwrite_at(s, 3, 3)),
  }
}

test sv_cooc_settlement_with_a_foreign_script_rejected() fail {
  let tx = claim_tx(legs_of(2))
  let order = tf.make_input(
    tf.tx_id_one,
    11,
    tf.script_addr(saturn),
    assets.from_lovelace(30_000_000),
    NoDatum,
  )
  run_p_leg(
    Transaction { ..tx, inputs: list.concat(tx.inputs, [order]) },
    claim_redeemer(),
  )
}

/// A pooled Claim's two script inputs: the vault and the triggered policy.
fn pooled_claim_inputs() -> List<Input> {
  [
    tf.make_input(
      tf.tx_id_one,
      77,
      tf.script_addr(tf.pool_script_hash),
      assets.from_lovelace(500_000_000),
      NoDatum,
    ),
    tf.make_input(
      tf.tx_id_one,
      78,
      tf.script_addr(sb.foreign_script),
      assets.from_lovelace(2_000_000),
      NoDatum,
    ),
  ]
}

/// A pooled policy whose committed payout is offer 0's full address and datum,
/// beside a sale of that offer: the walk admits the body, and the continuation
/// meets pool_vault's paid sum. The Book assumes no pooled policy commits a
/// payout at the book's or the position's payment credential; the pooled
/// Underwrite builder refuses one.
test sv_cooc_pooled_payout_at_an_offer_as_continuation_admitted() {
  let tx = tx1()
  let o: Data = offer(0)
  and {
    run_sale(
      Transaction {
        ..tx,
        inputs: list.concat(tx.inputs, pooled_claim_inputs()),
      },
      r1(),
    ),
    sum_lovelace_to_address_with_inline_datum(
      tx.outputs,
      staked(book_hash, 0),
      o,
    ) >= capital - slice,
  }
}

/// The offer with feeds [ADA, 5] fills a sale, and Cancel, the agent's
/// Withdraw and the quorum's Withdraw each move it.
pub fn case_every_offer_the_walk_admits_is_evacuable(book: Book) -> Bool {
  let s = barrier_sale(1)
  let tx = sale_tx(s)
  let offer_in = sb.input_at(tx, 1)
  let tx = set_input(
    tx,
    1,
    Input {
      ..offer_in,
      output: Output {
        ..offer_in.output,
        datum: InlineDatum(non_bytes_offer()),
      },
    },
  )
  let cont = sb.output_at(tx, 3)
  let walked = run_sale(
    sb.set_output(
      tx,
      3,
      Output { ..cont, datum: InlineDatum(non_bytes_offer()) },
    ),
    underwrite(s),
  )
  and {
    walked,
    cancels(book, non_bytes_offer(), [owner_of(0)]),
    withdraws(
      book,
      book_tx(0, non_bytes_offer(), [withdrawal(0)], [agent()]),
      non_bytes_offer(),
      0,
      0,
    ),
    withdraws(
      book,
      book_tx(0, non_bytes_offer(), [withdrawal(0)], quorum_signers()),
      non_bytes_offer(),
      0,
      0,
    ),
  }
}

test sv_book_every_offer_the_walk_admits_is_evacuable() {
  case_every_offer_the_walk_admits_is_evacuable(run_book)
}
