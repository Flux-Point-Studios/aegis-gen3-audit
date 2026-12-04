//// Each conjunct of the generation-3 position held alone: per site, an honest
//// control beside the one transaction that differs from it only where that
//// conjunct looks, so deleting the conjunct, making it True or moving its
//// bound fails a test here. A boundary control asserts its fixture sits on the
//// boundary, so a fixture drifting off it fails rather than passing blind.
//// Every test here starts `sv_g3c_`; a site's tests share a further prefix.

use aegis/oracle/types as oracle_types
use aegis/sovereign_book/datums.{c_prefix, p_prefix}
use aegis/sovereign_book/g3.{TableRow}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/g3_table
use aegis/test_helpers/sovereign_book.{
  LegSpec, Sale, ada, barrier_sale, barrier_strike, burn, c_name, cancel_datum,
  cancel_redeemer, cancel_tx, claim_redeemer, claim_tx, digest, expire_redeemer,
  expire_tx, feed_expiry, head_ref, input_at, legs_of, observer, output_at,
  p_name, policy_datum, position_hash, remainder, sale_tx, set_input, set_output,
  slice, slice_premium, underwrite,
}
use aegis/test_helpers/sovereign_book_g3.{
  donation_bps, leg_receipts, lift, market_fields, market_state, pinned,
  receipt_short, table_editing, usdcx_sale, with_receipts,
}
use aegis/types.{AegisSelf, Barrier}
use aiken/cbor
use aiken/collection/list
use aiken/crypto.{blake2b_224}
use aiken/primitive/bytearray
use cardano/assets
use cardano/transaction.{Input, Output, Transaction}
use sovereign_position_g3.{
  params, run_p_leg, run_sale, spend_with, usdcx_params,
}

/// Another position's digest: the out-ref of a Head this sale does not spend.
fn other_digest() -> ByteArray {
  blake2b_224(cbor.serialise(tf.out_ref(tf.tx_id_two, 42)))
}

/// `v` with its quantity of `from` under the position policy, a mint's or a
/// burn's alike, held under `to` instead.
fn renamed(v: assets.Value, from: ByteArray, to: ByteArray) -> assets.Value {
  let q = assets.quantity_of(v, position_hash, from)
  v
    |> assets.add(position_hash, from, -q)
    |> assets.add(position_hash, to, q)
}

/// The one-leg sale with its transaction edited, judged by the Head.
fn one_leg_sale_with(edit: fn(Transaction) -> Transaction) -> Bool {
  let s = barrier_sale(1)
  run_sale(edit(sale_tx(s)), underwrite(s))
}

// --- Underwrite: the P marker minted under p_prefix ++ digest -----------------------

/// The one-leg sale with its P marker minted as `name`; the P-leg still holds
/// p_name, so the mint is the only place the sale differs.
fn sale_minting_p_as(name: ByteArray) -> Bool {
  one_leg_sale_with(
    fn(tx) { Transaction { ..tx, mint: renamed(tx.mint, p_name(), name) } },
  )
}

test sv_g3c_mint_p_name_minted_as_p_name_admitted() {
  sale_minting_p_as(p_name())
}

/// A P marker named for another position, which sorts after c_name as p_name
/// does, so the mint keeps the pair's shape.
test sv_g3c_mint_p_name_minted_as_another_positions_rejected() {
  !sale_minting_p_as(bytearray.concat(p_prefix, other_digest()))
}

// --- Underwrite: the C marker minted under c_prefix ++ digest -----------------------

/// The one-leg sale with its C marker minted as `name`; the leg still holds
/// c_name, so the mint is the only place the sale differs.
fn sale_minting_c_as(name: ByteArray) -> Bool {
  one_leg_sale_with(
    fn(tx) { Transaction { ..tx, mint: renamed(tx.mint, c_name(), name) } },
  )
}

test sv_g3c_mint_c_name_minted_as_c_name_admitted() {
  sale_minting_c_as(c_name())
}

/// A C marker named for another position, which sorts before p_name as c_name
/// does, so the mint keeps the pair's shape.
test sv_g3c_mint_c_name_minted_as_another_positions_rejected() {
  !sale_minting_c_as(bytearray.concat(c_prefix, other_digest()))
}

// --- settlement: the spent marker's first byte is p_prefix -------------------------------

/// The two-leg Claim with the P-leg's marker, and its burn, named `name`.
fn claim_on_p_marker(name: ByteArray) -> Bool {
  let tx = claim_tx(legs_of(2))
  let p_in = input_at(tx, 0)
  let tx = set_input(
    tx,
    0,
    Input {
      ..p_in,
      output: Output {
        ..p_in.output,
        value: renamed(p_in.output.value, p_name(), name),
      },
    },
  )
  run_p_leg(
    Transaction { ..tx, mint: renamed(burn(2), p_name(), name) },
    claim_redeemer(),
  )
}

test sv_g3c_settle_prefix_p_marker_claims_admitted() {
  claim_on_p_marker(p_name())
}

/// The digest behind a first byte other than p_prefix, one that sorts after
/// c_prefix so the burn keeps the pair's shape.
test sv_g3c_settle_prefix_q_marker_claims_rejected() {
  !claim_on_p_marker(bytearray.concat(#"51", digest()))
}

// --- holds(): tokens exact, lovelace at least -------------------------------------------

/// The one-leg sale with its continuation, output 3, holding `lovelace`.
fn sale_continuing_with(lovelace: Int) -> Bool {
  one_leg_sale_with(
    fn(tx) {
      let cont = output_at(tx, 3)
      set_output(
        tx,
        3,
        Output { ..cont, value: assets.from_lovelace(lovelace) },
      )
    },
  )
}

fn one_leg_remainder() -> Int {
  remainder(LegSpec(0, slice, slice_premium))
}

test sv_g3c_holds_continuation_at_exactly_the_remainder_admitted() {
  and {
    assets.lovelace_of(output_at(sale_tx(barrier_sale(1)), 3).value) == one_leg_remainder(),
    sale_continuing_with(one_leg_remainder()),
  }
}

test sv_g3c_holds_continuation_a_lovelace_short_rejected() {
  !sale_continuing_with(one_leg_remainder() - 1)
}

/// The two-leg Expire with leg 1's return, output 1, holding `lovelace`.
fn expire_returning(lovelace: Int) -> Bool {
  let tx = expire_tx(legs_of(2))
  let ret = output_at(tx, 1)
  run_p_leg(
    set_output(tx, 1, Output { ..ret, value: assets.from_lovelace(lovelace) }),
    expire_redeemer(),
  )
}

/// Leg 1 holds its coverage and its C marker; its return owes all of it but
/// the marker.
test sv_g3c_holds_return_at_exactly_the_leg_admitted() {
  let tx = expire_tx(legs_of(2))
  and {
    assets.lovelace_of(input_at(tx, 2).output.value) == slice,
    assets.quantity_of(input_at(tx, 2).output.value, position_hash, c_name()) == 1,
    assets.lovelace_of(output_at(tx, 1).value) == slice,
    expire_returning(slice),
  }
}

test sv_g3c_holds_return_a_lovelace_short_rejected() {
  !expire_returning(slice - 1)
}

// --- donated_at: x * 10_000 * fx >= owed through the treasury donation -------------------------

/// The one-leg sale with the transaction's donation set to `x` lovelace.
fn sale_donating(x: Int) -> Bool {
  let s = barrier_sale(1)
  let r = underwrite(s)
  let tx = lift(sale_tx(s), r)
  spend_with(
    params(),
    r,
    head_ref(),
    Transaction { ..tx, treasury_donation: Some(x) },
  )
}

/// The one leg's premium owes exactly 20_000 lovelace under the ADA vector
/// (fx 1, fx_scale 1): no rounding, so the donation meets owed with equality.
test sv_g3c_donation_at_exactly_the_owed_share_admitted() {
  and {
    params().fx_scale == 1,
    params().fx_feed == #"",
    20_000 * 10_000 == slice_premium * donation_bps * params().fx_scale,
    sale_donating(20_000),
  }
}

test sv_g3c_donation_a_lovelace_short_rejected() {
  !sale_donating(19_999)
}

// --- cancel_low: an undated low under the strike cancels, a dated one does not -----------------

/// The two-leg Cancel on a reading with spot over the strike and its 12-hour
/// low under it, the low dated `low_at` (0 is a reading with no date).
fn cancel_on_a_low_at(low_at: Int) -> Bool {
  let tx = cancel_tx(legs_of(2))
  run_p_leg(
    tf.with_forged_attestation(
      Transaction {
        ..tx,
        validity_range: tf.finite_range(1_700_099_900_000, 1_700_100_300_000),
        withdrawals: [],
        redeemers: list.drop(tx.redeemers, 1),
      },
      observer,
      AegisSelf,
      ada(),
      oracle_types.Price {
        value: 1_000_000,
        observed_at: 1_700_099_900_000,
        valid_until: feed_expiry,
        min_price_12h: 400_000,
        low_observed_at: low_at,
        confidence_present: False,
      },
    ),
    cancel_redeemer(),
  )
}

/// A reading with no date on its low settles on spot alone.
test sv_g3c_cancel_low_undated_under_the_strike_admitted() {
  and {
    400_000 < barrier_strike,
    barrier_strike < 1_000_000,
    cancel_on_a_low_at(0),
  }
}

/// A low dated exactly at the start fell during the policy: in the money.
test sv_g3c_cancel_low_dated_at_the_start_rejected() {
  let start = cancel_datum(legs_of(2), Barrier, ada(), barrier_strike).start_time
  !cancel_on_a_low_at(start)
}

// --- floor_ok: a pinned sale's row triggers no plain-floor asset ------------------------------

/// The one-leg USDCx Barrier sale under the qUSDCx-i pin, its ADA/USD row
/// tagged `triggers`, judged by the position alone: the USDCx Liqwid observer
/// holds the same floor, so only the position's own conjunct is under test.
fn pinned_sale_on_a_row_tagged(triggers: List<ByteArray>) -> Bool {
  let receipt = g3_table.receipt()
  let base = barrier_sale(1)
  let s = Sale {
    ..base,
    pd: pinned(
      policy_datum(base.legs, Barrier, ada(), barrier_strike),
      receipt.policy,
      #"",
    ),
  }
  let r = underwrite(s)
  let tx = with_receipts(
    usdcx_sale(sale_tx(s), r, s.spot),
    receipt.policy,
    #"",
    receipt_short,
    leg_receipts,
    table_editing(
      ada(),
      fn(t) { TableRow { ..t, triggers, receipts: [receipt] } },
    ),
    market_state(market_fields()),
  )
  spend_with(usdcx_params(), r, head_ref(), tx)
}

test sv_g3c_floor_pinned_row_off_the_floor_admitted() {
  pinned_sale_on_a_row_tagged(["EXO"])
}

test sv_g3c_floor_holds_usdc_on_the_usdcx_vector() {
  list.has(usdcx_params().plain_floor, "USDC")
}

/// USDC is on the USDCx vector's plain floor.
test sv_g3c_floor_pinned_row_on_the_floor_rejected() {
  !pinned_sale_on_a_row_tagged(["USDC"])
}
