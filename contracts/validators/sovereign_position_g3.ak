//// Generation-3 sovereign position: one source, applied once per currency.
//// The lane Heads, and each position's P-leg and C-legs. A Head's Underwrite
//// is the one coordinator of a sale: it judges every offer the sale consumes,
//// reads the governed table, and takes the protocol fee and the Treasury
//// donation. A P-leg's Claim, Expire or BuyerCancel is the one coordinator of a
//// settlement. Every other spend proves only that its coordinator runs in the
//// same transaction. Every value is measured in the instance's `unit` beside
//// lovelace; the ADA instance is the case where the two are one commodity.

use aegis/oracle.{attested_price}
use aegis/oracle/fallback
use aegis/oracle/types as oracle_types
use aegis/policy_datum.{decode_policy_datum}
use aegis/pricing.{calculate_refund}
use aegis/sovereign_book/datums.{
  Burn, BuyerCancel, Claim, Expire, FeedEntry, LegDatum, MintPair, OfferDatum,
  OfferView, PositionMintRedeemer, PositionRedeemer, SettleLeg, Underwrite,
  c_prefix, claim_grace_ms, day_ms, max_legs, min_leg_premium, p_prefix,
}
use aegis/sovereign_book/g3.{
  BookTable, G3OfferView, LiqwidCheck, PendingRows, RateSource, Receipt,
  ReceiptPin, TableRow,
  class_of, disjoint, inline, min_book_term_ms, table_row,
}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/g3_table
use aegis/test_helpers/sovereign_book.{
  LegSpec, ada, barrier_cell_over_depeg, barrier_sale, barrier_strike, btc, burn,
  c_leg_input, c_name, cancel_datum, cancel_outputs, cancel_redeemer, cancel_tx,
  cancel_tx_on, claim_redeemer, claim_tx, depeg_sale, depeg_strike,
  expire_redeemer, expire_tx, fee, fee_output, foreign_script, head_input,
  head_output, head_ref, head_value, home, input_at, iusd, leg_datum, leg_output,
  legs_of, observer, offer, offer_input, output_at, owner_of, p_leg_input,
  p_leg_ref, p_name, position_hash, return_output, sale_tx, set_input,
  set_output, settle_datum, sheet, slice, stake_of, staked, summed_refund,
  tx_upper, underwrite, usdc, usdt, with_legs,
} as sb
use aegis/test_helpers/sovereign_book_g3.{lift, lift_on} as tg
use aegis/types.{
  AegisSelf, Barrier, Charli3, Depeg, PolicyDatum, RiskClass,
  VerificationKeyHash, cancellation_window, claim_waiting_period_ms,
  max_policy_term_ms, max_spot_age_ms, max_underwrite_span_ms, min_premium,
  min_utxo_lovelace,
}
use aegis/validation.{get_lower_bound, get_upper_bound}
use aegis/vault.{
  barrier_touched, policy_fallback_feed_id, policy_waiting_period_ms,
  pre_start_breach, reading_fresh, underwrite_baseline_ok,
}
use aiken/builtin
use aiken/cbor
use aiken/collection/dict
use aiken/collection/list
use aiken/collection/pairs
use aiken/crypto.{blake2b_224, blake2b_256}
use aiken/math
use aiken/primitive/bytearray
use cardano/certificate.{
  AlwaysAbstain, DelegateCredential, DelegateVote, RegisterCredential,
  UnregisterCredential,
}
use liqwid_observer.{observes, registers_only}
use cardano/address.{
  Address, Inline, Pointer, Script, StakeCredential, VerificationKey,
}
use cardano/assets.{PolicyId, Value}
use cardano/script_context.{ScriptContext, Withdrawing}
use cardano/transaction.{
  Datum, DatumHash, InlineDatum, Input, NoDatum, Output, OutputReference,
  Transaction, ValidityRange,
}

validator sovereign_position_g3(
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  observer_script_hash: ByteArray,
  book_hash: ByteArray,
  table_policy: ByteArray,
  table_name: ByteArray,
  table_hash: ByteArray,
  treasury: Address,
  fee_bps: Int,
  donation_bps: Int,
  accrual_hash: ByteArray,
  unit_policy: ByteArray,
  unit_name: ByteArray,
  leg_carrier: Int,
  min_leg_coverage: Int,
  min_leg_premium: Int,
  min_premium: Int,
  max_legs: Int,
  fx_feed: ByteArray,
  fx_scale: Int,
  plain_floor: List<ByteArray>,
  liqwid_hash: ByteArray,
) {
  spend(
    _datum: Option<Data>,
    redeemer: PositionRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    position_spend(
      beacon_policy,
      beacon_name,
      observer_script_hash,
      book_hash,
      table_policy,
      table_name,
      table_hash,
      treasury,
      fee_bps,
      donation_bps,
      accrual_hash,
      unit_policy,
      unit_name,
      leg_carrier,
      min_leg_coverage,
      min_leg_premium,
      min_premium,
      max_legs,
      fx_feed,
      fx_scale,
      plain_floor,
      liqwid_hash,
      redeemer,
      own_ref,
      self,
    )
  }

  mint(redeemer: PositionMintRedeemer, policy_id: PolicyId, self: Transaction) {
    position_mint(beacon_policy, beacon_name, redeemer, policy_id, self)
  }

  else(_) {
    fail
  }
}

pub fn position_spend(
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  observer_script_hash: ByteArray,
  book_hash: ByteArray,
  table_policy: ByteArray,
  table_name: ByteArray,
  table_hash: ByteArray,
  treasury: Address,
  fee_bps: Int,
  donation_bps: Int,
  accrual_hash: ByteArray,
  unit_policy: ByteArray,
  unit_name: ByteArray,
  leg_carrier: Int,
  min_leg_coverage: Int,
  min_leg_premium: Int,
  min_premium: Int,
  max_legs: Int,
  fx_feed: ByteArray,
  fx_scale: Int,
  plain_floor: List<ByteArray>,
  liqwid_hash: ByteArray,
  redeemer: PositionRedeemer,
  own_ref: OutputReference,
  self: Transaction,
) -> Bool {
  let inputs = self.inputs
  let outputs = self.outputs
  let mint = self.mint
  let withdrawals = self.withdrawals
  let validity_range = self.validity_range
  let extra_signatories = self.extra_signatories
  let tx_lower = get_lower_bound(validity_range)
  let tx_upper = get_upper_bound(validity_range)
  when redeemer is {
    Underwrite {
      coverage,
      premium,
      head_at,
      p_at,
      legs_at,
      conts_at,
      fee_at,
      cells,
    } -> {
      expect Some(own_input) = transaction.find_input(inputs, own_ref)
      expect Script(own_hash) = own_input.output.address.payment_credential
      let own_cred = Script(own_hash)
      let own_value = own_input.output.value
      expect Some(head_out) = list.at(outputs, head_at)
      let head_continues = and {
        head_out.address == own_input.output.address,
        assets.quantity_of(head_out.value, beacon_policy, beacon_name) == 1,
        assets.without_lovelace(head_out.value) == assets.without_lovelace(
          own_value,
        ),
        assets.lovelace_of(head_out.value) >= assets.lovelace_of(own_value),
        head_out.datum == own_input.output.datum,
        head_out.reference_script == None,
      }
      let digest = blake2b_224(cbor.serialise(own_ref))
      let p_name = bytearray.concat(p_prefix, digest)
      let c_name = bytearray.concat(c_prefix, digest)
      expect [Pair(minted_c, n),
            Pair(minted_p, 1)] = dict.to_pairs(assets.tokens(mint, own_hash))
      expect Some(p_out) = list.at(outputs, p_at)
      expect Some(fee_out) = list.at(outputs, fee_at)
      let pd = decode_policy_datum(inline(p_out.datum))
      let leg_shape = add_val(
        assets.from_asset(own_hash, c_name, 1),
        unit_policy,
        unit_name,
        0,
        leg_carrier,
      )
      let legs = list.map(
        list.take(list.drop(outputs, legs_at), n),
        fn(o) {
          expect leg: LegView = inline(o.datum)
          (o, leg)
        },
      )
      let (sum_c, sum_p, legs_ok) = list.foldl(
        legs,
        (0, 0, True),
        fn(ol, acc) {
          let (o, leg) = ol
          let (sc, sp, ok) = acc
          (sc + leg.coverage, sp + leg.premium, and {
              ok,
              o.address.payment_credential == own_cred,
              has_inline_stake(o.address),
              leg.position == digest,
              leg.coverage >= min_leg_coverage,
              leg.premium >= min_leg_premium,
              leg.premium * 50 >= leg.coverage,
              leg.premium * coverage >= min_premium * leg.coverage,
              leg.premium < leg.coverage,
            })
        },
      )
      let class_tag = class_of(pd.risk_class)
      let refs = self.reference_inputs
      let (table_in, rows, found) =
        table_row(refs, table_policy, table_name, pd.oracle_nft, class_tag)
      // A pin in the policy is the buyer's opt-in to receipts: every leg may
      // hold the pinned receipt beside its plain unit, and the Liqwid
      // observer, on a check naming this position and its policy output,
      // prices them at the pinned market's rate and holds the row to the
      // receipt's rails. With no pin every leg is plain.
      let (row_ok, rp, rn, pinned) =
        when found is {
          None -> (False, #"", #"", False)
          Some(raw) -> {
            expect row: TableRow = raw
            let floor_ok = disjoint(row.triggers, plain_floor)
            when pd.extension is {
              None -> (floor_ok, #"", #"", False)
              Some(raw) -> {
                expect pin: ReceiptPin = raw
                (
                  floor_ok && liqwid_observed(self.redeemers, liqwid_hash, own_hash, p_at),
                  pin.policy,
                  pin.name,
                  True,
                )
              }
            }
          }
        }
      let in_mandate = and {
        // A staked table passes on purpose: book_table refuses a grafted stake credential, so the one-shot token and this credential name the one table.
        table_in.output.address.payment_credential == Script(table_hash),
        row_ok,
      }
      let pd_bound = and {
        pd.pool_nft == beacon_policy,
        pd.pool_script_hash == own_hash,
        pd.coverage_amount == coverage,
        pd.premium_paid == premium,
        when pd.oracle_provider is {
          AegisSelf -> True
          _ -> False
        },
        payout_to_the_insured(pd),
        payout_stake_ok(pd.payout_address),
        pd.receipt_commitment == None,
        pd.payout_datum == None,
        pd.partner_share_bps == 0,
        policy_fallback_feed_id(pd) == #"",
      }
      let window_ok = and {
        tx_upper - tx_lower <= max_underwrite_span_ms,
        pd.start_time >= tx_upper,
        policy_waiting_period_ms(pd) == claim_waiting_period_ms(pd.risk_class),
      }
      let price = attested_price(
        self,
        observer_script_hash,
        AegisSelf,
        pd.oracle_nft,
      )
      let effective_spot = math.min(price.value, price.min_price_12h)
      let fresh = and {
        pd.start_time <= price.observed_at + max_spot_age_ms(pd.risk_class),
        tx_upper <= price.valid_until,
        price.observed_at <= tx_upper,
        price.min_price_12h <= price.value,
      }
      let term_ms = pd.expiry_time - pd.start_time
      let baseline = underwrite_baseline_ok(
        pd.risk_class,
        effective_spot,
        price.min_price_12h,
        pd.strike_price,
        premium,
        coverage,
        term_ms,
        in_mandate,
        True,
        min_premium,
        min_book_term_ms,
        max_policy_term_ms,
      )
      // Every offer this transaction spends, in input order. This walk is the
      // book's only protection, so an offer it does not reach fails the sale.
      let offers = list.filter(
        inputs,
        fn(i) { i.output.address.payment_credential == Script(book_hash) },
      )
      let sale = Sale {
        own_hash,
        depth_bps: ( effective_spot - pd.strike_price ) * 10_000 / effective_spot,
        term_ms,
        oracle_nft: pd.oracle_nft,
        tx_upper,
        class_tag,
      }
      let owed = premium * donation_bps * fx_scale
      let donated = if fx_feed == #"" {
        donated_at(self, accrual_hash, digest, owed, 1)
      } else {
        let fx = attested_price(self, observer_script_hash, AegisSelf, fx_feed)
        and {
          reading_fresh(
            fx.low_observed_at,
            fx.observed_at,
            fx.valid_until,
            tx_lower,
            tx_upper,
          ),
          donated_at(self, accrual_hash, digest, owed, fx.value),
        }
      }
      and {
        head_continues,
        minted_c == c_name,
        minted_p == p_name,
        n >= 1,
        n <= max_legs,
        list.length(legs) == n,
        legs_ok,
        sum_c == coverage,
        sum_p == premium,
        p_out.address == Address(own_cred, None),
        assets.without_lovelace(p_out.value) == assets.from_asset(
          own_hash,
          p_name,
          1,
        ),
        pd_bound,
        list.has(extra_signatories, pd.insured),
        window_ok,
        fresh,
        baseline,
        // Every other obligation of a sale sits at this script or at the
        // book, so a treasury at neither is one no output can pay while
        // meeting another obligation.
        treasury.payment_credential != Script(book_hash),
        fee_out.address == treasury,
        fee_out.datum == InlineDatum(digest),
        assets.quantity_of(fee_out.value, unit_policy, unit_name) * 10_000 >= premium * fee_bps,
        donated,
        fills_ok(
          offers,
          cells,
          legs,
          list.drop(outputs, conts_at),
          refs,
          sale,
          list.length(rows),
          unit_policy,
          unit_name,
          leg_carrier,
          leg_shape,
          rp,
          rn,
          pinned,
        ),
      }
    }

    // A leg holds exactly its plain unit, its carrier and, under a pin, its
    // receipts, all of which the payout takes, so a Claim owes no contributor
    // a return. Unpinned, the plain unit is the coverage; pinned, the Liqwid
    // observer, on a check naming this position and the payout, holds the
    // payout to every leg's unit and receipts.
    Claim { own_at, payout_at } -> {
      let (legs, pd, ok, own_hash, _) = settled_position(
        own_ref,
        own_at,
        inputs,
        mint,
        withdrawals,
        beacon_policy,
        observer_script_hash,
        liqwid_hash,
      )
      let price = settle_price(observer_script_hash, pd, self)
      let triggered = and {
        if price.low_observed_at <= 0 {
          and {
            price.value <= pd.strike_price,
            price.observed_at >= pd.start_time,
            price.observed_at <= pd.expiry_time,
          }
        } else {
          and {
            price.min_price_12h <= pd.strike_price,
            price.low_observed_at >= pd.start_time,
            price.low_observed_at <= pd.expiry_time,
          }
        },
        reading_fresh(
          price.low_observed_at,
          price.observed_at,
          price.valid_until,
          tx_lower,
          tx_upper,
        ),
        tx_lower >= pd.start_time + policy_waiting_period_ms(pd),
      }
      expect Some(paid) = list.at(outputs, payout_at)
      let datum_ok = when pd.payout_datum is {
        None -> True
        Some(d) -> paid.datum == InlineDatum(d)
      }
      let unit_paid = when pd.extension is {
        None ->
          assets.quantity_of(paid.value, unit_policy, unit_name) >= pd.coverage_amount
        Some(_) -> liqwid_observed(self.redeemers, liqwid_hash, own_hash, payout_at)
      }
      and {
        ok,
        triggered,
        payout_not_script(pd.payout_address),
        paid.address == payee(pd),
        datum_ok,
        unit_paid,
        assets.lovelace_of(paid.value) >= list.length(legs) * leg_carrier,
      }
    }

    Expire { own_at, returns_at } -> {
      let (legs, pd, ok, own_hash, c_name) = settled_position(
        own_ref,
        own_at,
        inputs,
        mint,
        withdrawals,
        beacon_policy,
        observer_script_hash,
        liqwid_hash,
      )
      and {
        ok,
        tx_lower > pd.expiry_time + claim_grace_ms,
        returns_paid(
          legs,
          list.drop(outputs, returns_at),
          False,
          own_hash,
          c_name,
          unit_policy,
          unit_name,
        ),
      }
    }

    // The insured's cancel inside the window, refused in the money on the
    // reading Claim would settle on: the payee gets the summed refunds in
    // one output, and leg k's owner its leg less refund_k.
    BuyerCancel { own_at, refund_at, returns_at } -> {
      let (legs, pd, ok, own_hash, c_name) = settled_position(
        own_ref,
        own_at,
        inputs,
        mint,
        withdrawals,
        beacon_policy,
        observer_script_hash,
        liqwid_hash,
      )
      let price = settle_price(observer_script_hash, pd, self)
      let refund = list.foldl(
        legs,
        0,
        fn(il, acc) { acc + calculate_refund(il.2nd.premium) },
      )
      expect Some(paid) = list.at(outputs, refund_at)
      and {
        ok,
        list.has(extra_signatories, pd.insured),
        tx_upper <= pd.start_time + cancellation_window,
        // Not in the money and not born broken: !barrier_touched and
        // !pre_start_breach, restated without a negation.
        price.value > pd.strike_price,
        or {
          price.min_price_12h > pd.strike_price,
          and {
            price.low_observed_at <= 0,
            price.low_observed_at < pd.start_time,
          },
        },
        reading_fresh(
          price.low_observed_at,
          price.observed_at,
          price.valid_until,
          tx_lower,
          tx_upper,
        ),
        paid.address == payee(pd),
        assets.quantity_of(paid.value, unit_policy, unit_name) >= refund,
        refund_at < returns_at || refund_at >= returns_at + list.length(legs),
        returns_paid(
          legs,
          list.drop(outputs, returns_at),
          True,
          own_hash,
          c_name,
          unit_policy,
          unit_name,
        ),
      }
    }

    // A C-leg defers to its own P-leg: the P marker exists once, in the
    // P-leg, so burning it means the P-leg is spent here, and a P-leg is
    // spendable only through Claim, Expire or BuyerCancel, which account for
    // every C-leg.
    // d is the one the C marker in this input names. The datum is the
    // buyer's writing, so reading d from it would let a leg wait on a burn
    // that never happens; a P-leg or a Head holds no C marker and fails.
    SettleLeg -> {
      let held = own_ref_output(inputs, own_ref)
      expect Script(own_hash) = held.address.payment_credential
      let c_name = marker_name(held.value, own_hash)
      expect bytearray.take(c_name, 1) == c_prefix
      assets.quantity_of(
        mint,
        own_hash,
        bytearray.concat(p_prefix, bytearray.drop(c_name, 1)),
      ) == -1
    }
  }
}

/// MintPair only beside a spent Head at this script, whose Underwrite judges
/// the pair; Burn only burns.
pub fn position_mint(
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  redeemer: PositionMintRedeemer,
  policy_id: PolicyId,
  self: Transaction,
) -> Bool {
  when redeemer is {
    MintPair ->
      list.any(
        self.inputs,
        fn(i) {
          assets.quantity_of(i.output.value, beacon_policy, beacon_name) >= 1 && i.output.address.payment_credential == Script(
            policy_id,
          )
        },
      )
    Burn ->
      list.all(
        dict.to_pairs(assets.tokens(self.mint, policy_id)),
        fn(p) { p.2nd < 0 },
      )
  }
}

/// The spent input's output. A C-leg's policy id is its own script hash;
/// reading it from the input keeps the arm parameter-free.
fn own_ref_output(inputs: List<Input>, own_ref: OutputReference) -> Output {
  expect Some(i) = transaction.find_input(inputs, own_ref)
  i.output
}

/// A G3LegDatum read with its owner and its source left as Data: the walk
/// holds each equal to its offer's, and a leg holds a C marker only from a
/// sale.
type LegView {
  owner: Data,
  coverage: Int,
  premium: Int,
  source: Data,
  position: ByteArray,
}

pub type Sale {
  own_hash: ByteArray,
  depth_bps: Int,
  term_ms: Int,
  oracle_nft: ByteArray,
  tx_upper: Int,
  class_tag: Int,
}

/// Offer k funds C-leg k with its plain unit less p_k, its carrier and its
/// receipts (rp, rn), the buyer the rest; any remainder re-parks in the next
/// continuation. An offer left over when the legs run out fails the sale. A
/// leg holds exactly its C marker, its carrier, its plain unit and its
/// receipts; unpinned, the plain unit is the coverage.
fn fills_ok(
  offers: List<Input>,
  cells: List<(Int, Int)>,
  legs: List<(Output, LegView)>,
  conts: List<Output>,
  refs: List<Input>,
  sale: Sale,
  max_feeds: Int,
  unit_policy: ByteArray,
  unit_name: ByteArray,
  leg_carrier: Int,
  leg_shape: Value,
  rp: ByteArray,
  rn: ByteArray,
  pinned: Bool,
) -> Bool {
  when offers is {
    [] -> legs == []
    [offer_in, ..rest] -> {
      expect [(sheet_at, cell), ..rest_cells] = cells
      expect Some(sheet_in) = list.at(refs, sheet_at)
      expect InlineDatum(sheet_raw) = sheet_in.output.datum
      expect asks: ByteArray = sheet_raw
      expect [(c_out, leg), ..rest_legs] = legs
      expect offer: G3OfferView = inline(offer_in.output.datum)
      let own_addr = offer_in.output.address
      let owner: Data = offer.owner
      let source: Data = offer_in.output_reference
      let base = cell * 11
      let plain = if pinned {
        assets.quantity_of(c_out.value, unit_policy, unit_name)
      } else {
        leg.coverage
      }
      let q = if pinned {
        assets.quantity_of(c_out.value, rp, rn)
      } else {
        0
      }
      let rem = add_val(
        offer_in.output.value,
        unit_policy,
        unit_name,
        leg.premium - plain,
        -leg_carrier,
      )
        |> assets.add(rp, rn, -q)
      let rem_unit = assets.quantity_of(rem, unit_policy, unit_name)
      let rem_q = if pinned {
        assets.quantity_of(rem, rp, rn)
      } else {
        0
      }
      // The offer holds no token but the unit and the pinned receipt, and
      // covers the fill and its carrier.
      let rem_ok = and {
        rem_unit >= 0,
        assets.lovelace_of(rem) >= 0,
        rem_q >= 0,
        assets.without_lovelace(rem) == assets.without_lovelace(
          add_val(assets.zero, unit_policy, unit_name, rem_unit, 0)
            |> assets.add(rp, rn, rem_q),
        ),
      }
      let (cont_ok, rest_conts) = if rem_ok && rem != assets.zero {
        expect [cont, ..after] = conts
        (and {
            cont.address == own_addr,
            cont.datum == offer_in.output.datum,
            holds(cont.value, rem),
            cont.reference_script == None,
          }, after)
      } else {
        (True, conts)
      }
      and {
        c_out.value == (
          assets.add(leg_shape, unit_policy, unit_name, plain)
            |> assets.add(rp, rn, q)
        ),
        rem_ok,
        offer_in.output.reference_script == None,
        c_out.address == Address(
          Script(sale.own_hash),
          own_addr.stake_credential,
        ),
        leg.owner == owner,
        // A credential of one 28-byte hash, the only one an address can
        // hold, serialises to 34 bytes.
        builtin.length_of_bytearray(cbor.serialise(offer.owner)) == 34,
        manager_signable(offer.manager),
        leg.source == source,
        leg.coverage >= offer.min_fill,
        leg.coverage <= offer.max_fill,
        admits_feed(
          builtin.un_list_data(offer.feeds),
          builtin.b_data(sale.oracle_nft),
          max_feeds,
        ),
        offer.classes / ( sale.class_tag + 1 ) % 2 == 1,
        offer.min_depth_bps <= sale.depth_bps,
        sale.depth_bps <= offer.max_depth_bps,
        offer.min_term_ms <= sale.term_ms,
        sale.term_ms <= offer.max_term_ms,
        blake2b_256(asks) == offer.sheet,
        bytearray.at(asks, base) == sale.class_tag,
        u16(asks, base + 1) <= sale.depth_bps,
        sale.depth_bps <= u16(asks, base + 3),
        u16(asks, base + 5) * day_ms <= sale.term_ms,
        sale.term_ms <= u16(asks, base + 7) * day_ms,
        leg.premium * 100_000_000 >= leg.coverage * u16(asks, base + 9) * (
          10_000 + offer.load_bps
        ),
        sale.tx_upper <= offer.expires_at,
        cont_ok,
        fills_ok(
          rest,
          rest_cells,
          rest_legs,
          rest_conts,
          refs,
          sale,
          max_feeds,
          unit_policy,
          unit_name,
          leg_carrier,
          leg_shape,
          rp,
          rn,
          pinned,
        ),
      }
    }
  }
}

/// The P-leg's prologue for Claim, Expire and BuyerCancel, in one pass over
/// the inputs. The spent input is the P-leg; every script input is this
/// script's and is either the P-leg or a C-leg of its digest (one position per
/// transaction, no foreign script); the whole marker set is burned and nothing
/// else is minted; no withdrawal runs beside it but the two observers', so no
/// foreign withdraw or mint script can count a payout or a refund as its own;
/// the slices sum to the policy's coverage, so no C-leg can be left behind. It
/// returns the legs, the policy, that verdict and the C marker's policy and
/// name.
fn settled_position(
  own_ref: OutputReference,
  own_at: Int,
  inputs: List<Input>,
  mint: assets.Value,
  withdrawals: Pairs<address.Credential, Int>,
  beacon_policy: ByteArray,
  observer_script_hash: ByteArray,
  liqwid_hash: ByteArray,
) -> (List<(Input, LegView)>, PolicyDatum, Bool, ByteArray, ByteArray) {
  expect Some(p_in) = list.at(inputs, own_at)
  expect Script(own_hash) = p_in.output.address.payment_credential
  let p_name = marker_name(p_in.output.value, own_hash)
  let c_name = bytearray.concat(c_prefix, bytearray.drop(p_name, 1))
  let legs = list.foldr(
    inputs,
    [],
    fn(i, acc) {
      when i.output.address.payment_credential is {
        Script(h) ->
          if h != own_hash {
            fail
          } else if i.output_reference == own_ref {
            acc
          } else if assets.quantity_of(i.output.value, own_hash, c_name) == 1 {
            expect leg: LegView = inline(i.output.datum)
            [(i, leg), ..acc]
          } else {
            fail
          }
        VerificationKey(_) -> acc
      }
    },
  )
  let n = list.length(legs)
  let pd = decode_policy_datum(inline(p_in.output.datum))
  let sum_c = list.foldl(legs, 0, fn(il, acc) { acc + il.2nd.coverage })
  let minted: Data = mint
  let ok = and {
    p_in.output_reference == own_ref,
    p_in.output.address.stake_credential == None,
    bytearray.take(p_name, 1) == p_prefix,
    dict.to_pairs(assets.tokens(mint, own_hash)) == [
      Pair(c_name, -n),
      Pair(p_name, -1),
    ],
    // One policy in the mint, the burn above naming it as this one.
    builtin.null_list(builtin.tail_list(builtin.un_map_data(minted))),
    list.all(
      pairs.keys(withdrawals),
      fn(c) { c == Script(observer_script_hash) || c == Script(liqwid_hash) },
    ),
    pd.pool_nft == beacon_policy,
    pd.pool_script_hash == own_hash,
    sum_c == pd.coverage_amount,
  }
  (legs, pd, ok, own_hash, c_name)
}

/// The reading a settlement judges: the policy's own feed, through the
/// observer, with both magnitudes positive. This is exactly
/// fallback.settle_price with the fallback feed #"" (whose outage branch then
/// always fails), written out so that dead branch is not compiled in; keep the
/// two in step.
fn settle_price(
  observer_script_hash: ByteArray,
  pd: PolicyDatum,
  self: Transaction,
) {
  let p = attested_price(self, observer_script_hash, AegisSelf, pd.oracle_nft)
  if and {
    p.value > 0,
    p.min_price_12h > 0,
  } {
    p
  } else {
    fail
  }
}

/// C-leg k is paid by output k of the block, at its own return address: its
/// value less its C marker, at expiry everything, on a cancel everything but
/// its refund in the unit; tokens exact, lovelace at least. Distinct indices
/// mean no output meets two obligations. A return to a script owner carries
/// the out-ref of the offer that funded the leg, so the owner can tell its
/// returns apart and count none twice; a key owner's return is held to no
/// datum.
fn returns_paid(
  legs: List<(Input, LegView)>,
  block: List<Output>,
  refunding: Bool,
  own_hash: ByteArray,
  c_name: ByteArray,
  unit_policy: ByteArray,
  unit_name: ByteArray,
) -> Bool {
  when legs is {
    [] -> True
    [(c, leg), ..rest] -> {
      expect [o, ..rest_o] = block
      let refund = if refunding {
        calculate_refund(leg.premium)
      } else {
        0
      }
      let paid_to: Data = o.address
      let stake: Data = c.output.address.stake_credential
      and {
        paid_to == builtin.constr_data(0, [leg.owner, stake]),
        or {
          builtin.un_constr_data(leg.owner).1st == 0,
          o.datum == InlineDatum(leg.source),
        },
        holds(
          o.value,
          add_val(
            assets.add(c.output.value, own_hash, c_name, -1),
            unit_policy,
            unit_name,
            -refund,
            0,
          ),
        ),
        returns_paid(
          rest,
          rest_o,
          refunding,
          own_hash,
          c_name,
          unit_policy,
          unit_name,
        ),
      }
    }
  }
}

/// `v` with `u` of the unit and `l` lovelace added. With the unit ADA both are
/// lovelace, and adding 0 leaves `v` as it is.
fn add_val(
  v: Value,
  unit_policy: ByteArray,
  unit_name: ByteArray,
  u: Int,
  l: Int,
) -> Value {
  v
    |> assets.add(unit_policy, unit_name, u)
    |> assets.add(#"", #"", l)
}

/// Tokens exact, lovelace at least.
fn holds(v: Value, want: Value) -> Bool {
  and {
    assets.without_lovelace(v) == assets.without_lovelace(want),
    assets.lovelace_of(v) >= assets.lovelace_of(want),
  }
}

/// The Treasury's cut, `owed` = premium x donation_bps x fx_scale against
/// lovelace x 10_000 x the ADA/USD reading `fx`: the transaction's donation,
/// or an output at the unstaked accrual script carrying the sale's digest.
/// Neither divides, so the least lovelace that passes is the ceiling. The
/// transaction's donation is one field every sale in the body would read
/// against its own due, so it counts only where this sale's pair is the
/// whole mint: a sale beside any other mint, a second instance's pair among
/// them, donates through its own output.
fn donated_at(
  self: Transaction,
  accrual_hash: ByteArray,
  digest: ByteArray,
  owed: Int,
  fx: Int,
) -> Bool {
  let whole_mint: Data = self.mint
  or {
    when self.treasury_donation is {
      Some(x) ->
        x * 10_000 * fx >= owed && builtin.null_list(
          builtin.tail_list(builtin.un_map_data(whole_mint)),
        )
      None -> False
    },
    list.any(
      self.outputs,
      fn(o) {
        and {
          o.address == Address(Script(accrual_hash), None),
          o.datum == InlineDatum(digest),
          assets.lovelace_of(o.value) * 10_000 * fx >= owed,
        }
      },
    ),
  }
}

/// The Liqwid observer's withdrawal runs in this transaction on a check naming
/// this position and its output `at`.
fn liqwid_observed(
  redeemers: Pairs<transaction.ScriptPurpose, Data>,
  liqwid_hash: ByteArray,
  own_hash: ByteArray,
  at: Int,
) -> Bool {
  let check: Data = LiqwidCheck { position: own_hash, at }
  pairs.get_first(redeemers, transaction.Withdraw(Script(liqwid_hash))) == Some(check)
}

/// Where Claim pays and BuyerCancel refunds: the committed payout address, or
/// the insured's enterprise key.
pub fn payee(pd: PolicyDatum) -> Address {
  when pd.payout_address is {
    None -> Address(VerificationKey(pd.insured), None)
    Some(a) -> a
  }
}

fn marker_name(v: assets.Value, own_hash: ByteArray) -> ByteArray {
  when dict.to_pairs(assets.tokens(v, own_hash)) is {
    [Pair(name, 1)] -> name
    _ -> #""
  }
}

fn payout_to_the_insured(pd: PolicyDatum) -> Bool {
  when pd.payout_address is {
    None -> True
    Some(a) -> a.payment_credential == VerificationKey(pd.insured)
  }
}

fn payout_not_script(payout: Option<Address>) -> Bool {
  when payout is {
    None -> True
    Some(a) ->
      when a.payment_credential is {
        Script(_) -> False
        VerificationKey(_) -> True
      }
  }
}

/// The sale's feed is among the offer's feeds, and the offer lists at most
/// `room` of them; an entry that is not the feed's bytes never matches.
fn admits_feed(feeds: List<Data>, feed: Data, room: Int) -> Bool {
  when feeds is {
    [] -> False
    [f, ..rest] ->
      if room == 0 {
        False
      } else if f == feed {
        builtin.null_list(list.drop(rest, room - 1))
      } else {
        admits_feed(rest, feed, room - 1)
      }
  }
}

/// A manager, when the offer names one, is a key hash a signature can carry.
fn manager_signable(manager: Option<VerificationKeyHash>) -> Bool {
  when manager is {
    None -> True
    Some(m) -> builtin.length_of_bytearray(m) == 28
  }
}

/// Claim and Cancel pay this address exactly, so its stake part must be one
/// a ledger address can hold: none, or an inline 28-byte hash.
fn payout_stake_ok(payout: Option<Address>) -> Bool {
  when payout is {
    None -> True
    Some(a) ->
      when a.stake_credential is {
        None -> True
        Some(Inline(VerificationKey(h))) -> builtin.length_of_bytearray(h) == 28
        Some(Inline(Script(h))) -> builtin.length_of_bytearray(h) == 28
        Some(_) -> False
      }
  }
}

fn has_inline_stake(a: Address) -> Bool {
  when a.stake_credential is {
    Some(Inline(_)) -> True
    _ -> False
  }
}


fn u16(table: ByteArray, at: Int) -> Int {
  bytearray.at(table, at) * 256 + bytearray.at(table, at + 1)
}

// ---------------------------------------------------------------------------
// Tests under the ADA vector: the entry points, then each rule of a sale and
// of a settlement.
// ---------------------------------------------------------------------------

/// The validator's own entry points under the ADA vector.
fn handler_spend(
  tx: Transaction,
  redeemer: PositionRedeemer,
  own_ref: OutputReference,
) -> Bool {
  let p = params()
  sovereign_position_g3.spend(
    p.beacon_policy,
    p.beacon_name,
    p.observer_script_hash,
    p.book_hash,
    p.table_policy,
    p.table_name,
    p.table_hash,
    p.treasury,
    p.fee_bps,
    p.donation_bps,
    p.accrual_hash,
    p.unit_policy,
    p.unit_name,
    p.leg_carrier,
    p.min_leg_coverage,
    p.min_leg_premium,
    p.min_premium,
    p.max_legs,
    p.fx_feed,
    p.fx_scale,
    p.plain_floor,
    p.liqwid_hash,
    None,
    redeemer,
    own_ref,
    tg.owned(lift(tx, redeemer)),
  )
}

fn handler_mint(tx: Transaction, redeemer: PositionMintRedeemer) -> Bool {
  let p = params()
  sovereign_position_g3.mint(
    p.beacon_policy,
    p.beacon_name,
    p.observer_script_hash,
    p.book_hash,
    p.table_policy,
    p.table_name,
    p.table_hash,
    p.treasury,
    p.fee_bps,
    p.donation_bps,
    p.accrual_hash,
    p.unit_policy,
    p.unit_name,
    p.leg_carrier,
    p.min_leg_coverage,
    p.min_leg_premium,
    p.min_premium,
    p.max_legs,
    p.fx_feed,
    p.fx_scale,
    p.plain_floor,
    p.liqwid_hash,
    redeemer,
    sb.position_hash,
    tx,
  )
}

test sv_sale_through_the_validator_admitted() {
  let s = sb.barrier_sale(3)
  handler_spend(sb.sale_tx(s), sb.underwrite(s), sb.head_ref())
}

test sv_settle_claim_through_the_validator_admitted() {
  handler_spend(sb.claim_tx(sb.legs_of(3)), sb.claim_redeemer(), sb.p_leg_ref())
}

test sv_sale_mint_pair_beside_the_head_admitted() {
  handler_mint(sb.sale_tx(sb.barrier_sale(1)), MintPair)
}

test sv_sale_mint_pair_without_a_head_rejected() {
  let tx = sb.sale_tx(sb.barrier_sale(1))
  !handler_mint(Transaction { ..tx, inputs: list.drop(tx.inputs, 1) }, MintPair)
}

/// The position run for any purpose but spend and mint, here as a withdraw
/// script.
test sv_sale_position_under_another_purpose_rejected() fail {
  let r: Data = 0
  let p = params()
  sovereign_position_g3.else(
    p.beacon_policy,
    p.beacon_name,
    p.observer_script_hash,
    p.book_hash,
    p.table_policy,
    p.table_name,
    p.table_hash,
    p.treasury,
    p.fee_bps,
    p.donation_bps,
    p.accrual_hash,
    p.unit_policy,
    p.unit_name,
    p.leg_carrier,
    p.min_leg_coverage,
    p.min_leg_premium,
    p.min_premium,
    p.max_legs,
    p.fx_feed,
    p.fx_scale,
    p.plain_floor,
    p.liqwid_hash,
    ScriptContext {
      transaction: sb.sale_tx(sb.barrier_sale(1)),
      redeemer: r,
      info: Withdrawing(Script(sb.position_hash)),
    },
  )
}

/// settle_price is the shared fallback.settle_price with no fallback feed, on
/// every reading it admits: a Claim's spot under and over the strike, and a
/// trailing low under spot.
test sv_settle_price_is_the_shared_resolution_without_a_fallback() {
  let legs = sb.legs_of(2)
  let pd = sb.settle_datum(legs, Barrier, sb.ada(), sb.barrier_strike)
  let range = sb.claim_tx(legs).validity_range
  list.all(
    [400_000, 1_000_000],
    fn(spot) {
      let tx = tf.with_observer_attestation(
        Transaction {
          ..sb.claim_tx(legs),
          reference_inputs: [
            tf.aegis_self_feed_input_full(
              sb.ada(),
              spot,
              1_700_099_900_000,
              sb.feed_expiry,
              spot / 2,
              1_700_099_000_000,
            ),
          ],
          withdrawals: [],
          redeemers: list.drop(sb.claim_tx(legs).redeemers, 1),
        },
        sb.observer,
        [(AegisSelf, sb.ada())],
      )
      settle_price(sb.observer, pd, tx) == fallback.settle_price(
        tx,
        sb.observer,
        #"",
        pd.oracle_nft,
        pd.risk_class,
        pd.start_time,
        get_lower_bound(range),
        get_upper_bound(range),
      )
    },
  )
}

/// The position's applied parameters, so a test can vary one of them.
pub type PositionParams {
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  observer_script_hash: ByteArray,
  book_hash: ByteArray,
  table_policy: ByteArray,
  table_name: ByteArray,
  table_hash: ByteArray,
  treasury: Address,
  fee_bps: Int,
  donation_bps: Int,
  accrual_hash: ByteArray,
  unit_policy: ByteArray,
  unit_name: ByteArray,
  leg_carrier: Int,
  min_leg_coverage: Int,
  min_leg_premium: Int,
  min_premium: Int,
  max_legs: Int,
  fx_feed: ByteArray,
  fx_scale: Int,
  plain_floor: List<ByteArray>,
  liqwid_hash: ByteArray,
}

/// The ADA vector's test parameters: generation 2's arguments and floors, with
/// the table read in place of the applied table.
pub fn params() -> PositionParams {
  PositionParams {
    beacon_policy: sb.beacon_policy,
    beacon_name: sb.beacon_name,
    observer_script_hash: sb.observer,
    book_hash: sb.book_hash,
    table_policy: tg.table_policy,
    table_name: tg.table_name,
    table_hash: tg.table_hash,
    treasury: sb.treasury(),
    fee_bps: sb.fee_bps,
    donation_bps: tg.donation_bps,
    accrual_hash: tg.accrual_hash,
    unit_policy: #"",
    unit_name: #"",
    leg_carrier: 0,
    min_leg_coverage: min_utxo_lovelace,
    min_leg_premium,
    min_premium,
    max_legs,
    fx_feed: #"",
    fx_scale: 1,
    plain_floor: [],
    liqwid_hash: #"",
  }
}

/// The USDCx vector's test parameters (USDCx spec 1.1), its FX reading the ADA/USD
/// feed, at the generation-2 min_premium the slice fixtures sell at.
pub fn usdcx_params() -> PositionParams {
  PositionParams {
    ..params(),
    unit_policy: tg.usdcx_policy,
    unit_name: tg.usdcx_name,
    leg_carrier: tg.leg_carrier,
    min_premium: 2_000_000,
    fx_feed: sb.ada(),
    fx_scale: tg.fx_scale,
    plain_floor: ["USDCX", "USDC"],
    liqwid_hash: tg.liqwid_hash,
  }
}

/// The position on a generation-2 fixture: every offer and leg of `tx` is
/// read under a key credential, as generation 3 holds its owner.
pub fn spend_with(
  p: PositionParams,
  r: PositionRedeemer,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  spend_as_built(p, r, own_ref, tg.owned(tx))
}

/// The position on `tx` as it stands.
pub fn spend_as_built(
  p: PositionParams,
  r: PositionRedeemer,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  position_spend(
    p.beacon_policy,
    p.beacon_name,
    p.observer_script_hash,
    p.book_hash,
    p.table_policy,
    p.table_name,
    p.table_hash,
    p.treasury,
    p.fee_bps,
    p.donation_bps,
    p.accrual_hash,
    p.unit_policy,
    p.unit_name,
    p.leg_carrier,
    p.min_leg_coverage,
    p.min_leg_premium,
    p.min_premium,
    p.max_legs,
    p.fx_feed,
    p.fx_scale,
    p.plain_floor,
    p.liqwid_hash,
    r,
    own_ref,
    tx,
  )
}

/// A sale judged by the Head, its transaction lifted with the table and the
/// donation.
pub fn run_sale(tx: Transaction, r: PositionRedeemer) -> Bool {
  spend_with(params(), r, sb.head_ref(), lift(tx, r))
}

/// The sale as built, judged by the Head.
pub fn sells(s: sb.Sale) -> Bool {
  run_sale(sb.sale_tx(s), sb.underwrite(s))
}

pub fn run_p_leg(tx: Transaction, r: PositionRedeemer) -> Bool {
  spend_with(params(), r, sb.p_leg_ref(), tx)
}

pub fn run_c_leg(tx: Transaction, k: Int) -> Bool {
  spend_with(params(), SettleLeg, sb.c_leg_ref(k), tx)
}

pub fn run_mint(tx: Transaction, r: PositionMintRedeemer) -> Bool {
  position_mint(sb.beacon_policy, sb.beacon_name, r, sb.position_hash, tx)
}

// --- helpers ---------------------------------------------------------------

/// The one-leg Barrier sale; its outputs are Head 0, P-leg 1, leg 2,
/// continuation 3, fee 4, change 5.
fn one() -> sb.Sale {
  barrier_sale(1)
}

fn tx1() {
  sale_tx(one())
}

fn r1() {
  underwrite(one())
}

/// The one-leg sale with output `at` replaced.
fn with_output(at: Int, o: Output) -> Bool {
  run_sale(set_output(tx1(), at, o), r1())
}

/// The one-leg sale filled from `o` instead of the default offer.
fn with_offer(o: OfferDatum) -> sb.Sale {
  sb.Sale { ..one(), offers: [o] }
}

/// The one-leg sale with leg 0 re-written.
fn with_leg(leg: LegDatum) -> Bool {
  with_output(
    2,
    Output {
      ..leg_output(LegSpec(0, slice, 4_000_000)),
      datum: InlineDatum(leg),
    },
  )
}

fn barrier_pd() -> PolicyDatum {
  sb.policy_datum(one().legs, Barrier, ada(), 500_000)
}

fn with_pd(pd: PolicyDatum) -> Bool {
  let d: Data = pd
  sells(sb.Sale { ..one(), pd: d })
}

/// A sb.Sale on `nft` under `class_tag`, its offer selling that feed and class.
fn sale_on(nft: ByteArray, class_tag: Int) -> sb.Sale {
  if class_tag == 1 {
    let s = depeg_sale(1)
    let d: Data = sb.policy_datum(s.legs, Depeg, nft, 950_000)
    sb.Sale {
      ..s,
      pd: d,
      nft,
      offers: [OfferDatum { ..fixtures_depeg_offer(), feeds: [nft] }],
    }
  } else {
    let s = one()
    let d: Data = sb.policy_datum(s.legs, Barrier, nft, 500_000)
    sb.Sale {
      ..s,
      pd: d,
      nft,
      offers: [OfferDatum { ..offer(0), feeds: [nft] }],
    }
  }
}

fn fixtures_depeg_offer() -> OfferDatum {
  sb.depeg_offer(0)
}

/// A sheet whose cell 3 is a cheap Barrier cell (rate 10 bps), so a test on
/// the per-leg baseline shares is judged on those shares alone.
fn cheap_sheet() -> ByteArray {
  bytearray.concat(sheet(), sb.cell(0, 200, 6000, 7, 45, 10))
}

fn cheap_offer(k: Int) -> OfferDatum {
  OfferDatum {
    ..offer(k),
    sheet: blake2b_256(cheap_sheet()),
    max_fill: 100_000_000,
  }
}

fn cheap_sale(legs: List<LegSpec>) -> sb.Sale {
  let s = with_legs(one(), legs, barrier_pd())
  sb.Sale {
    ..s,
    offers: list.map(legs, fn(l) { cheap_offer(l.k) }),
    sheet: cheap_sheet(),
    cell: 3,
  }
}

fn sale_of(legs: List<LegSpec>) -> sb.Sale {
  let s = with_legs(one(), legs, barrier_pd())
  sb.Sale { ..s, offers: list.map(legs, fn(l) { offer(l.k) }) }
}

fn offer_with_fills(min_fill: Int, max_fill: Int) -> OfferDatum {
  OfferDatum { ..offer(0), min_fill, max_fill }
}

fn hash29() -> ByteArray {
  bytearray.push(tf.insured_pkh, 7)
}

// --- marker supply -----------------------------------------------------------

test sv_sale_three_legs_admitted() {
  sells(barrier_sale(3))
}

test sv_sale_twenty_legs_admitted() {
  sells(barrier_sale(20))
}

test sv_sale_twenty_one_legs_rejected() {
  !sells(barrier_sale(21))
}

/// C:3 minted, two legs written last, the third unit parked in the buyer's
/// change: the walk runs out of outputs one leg short.
test sv_sale_leg_count_short_of_the_mint_rejected() {
  let s = barrier_sale(2)
  let tx = sale_tx(s)
  let rest = list.drop(tx.outputs, 4)
  let k = list.length(rest)
  let parked = Output {
    ..sb.change(),
    value: assets.add(sb.change().value, position_hash, c_name(), 1),
  }
  !run_sale(
    Transaction {
      ..tx,
      outputs: list.concat(
        list.take(tx.outputs, 2),
        list.concat(
          list.concat(list.take(rest, k - 1), [parked]),
          list.take(list.drop(tx.outputs, 2), 2),
        ),
      ),
      mint: assets.add(tx.mint, position_hash, c_name(), 1),
    },
    Underwrite {
      coverage: sb.sum_coverage(s.legs),
      premium: sb.sum_premium(s.legs),
      head_at: 0,
      p_at: 1,
      legs_at: 2 + k,
      conts_at: 2,
      fee_at: k,
      cells: list.map(s.legs, fn(_) { (1, s.cell) }),
    },
  )
}

/// Two lane Heads in one transaction.
test sv_sale_two_heads_rejected() fail {
  let second = Input {
    output_reference: tf.out_ref(tf.tx_id_one, 1),
    output: head_output(),
  }
  let tx = tx1()
  let tx = Transaction { ..tx, inputs: [second, ..tx.inputs] }
  run_sale(tx, r1()) && spend_with(
    params(),
    r1(),
    second.output_reference,
    lift(tx, r1()),
  )
}

test sv_sale_p_leg_alone_at_the_unstaked_position_admitted() {
  sells(one())
}

test sv_sale_p_marker_to_a_key_address_rejected() {
  !with_output(
    1,
    Output { ..output_at(tx1(), 1), address: tf.pkh_addr(tf.insured_pkh) },
  )
}

test sv_sale_p_leg_at_a_staked_address_rejected() {
  !with_output(
    1,
    Output { ..output_at(tx1(), 1), address: staked(position_hash, 9) },
  )
}

test sv_sale_p_leg_with_an_extra_token_rejected() {
  let p = output_at(tx1(), 1)
  !with_output(
    1,
    Output { ..p, value: assets.add(p.value, sb.foreign_script, #"01", 1) },
  )
}

/// The P marker leaves the P-leg for the buyer's change.
test sv_sale_p_leg_without_the_marker_rejected() {
  let p = output_at(tx1(), 1)
  let tx = set_output(
    tx1(),
    1,
    Output { ..p, value: assets.from_lovelace(2_500_000) },
  )
  let change = output_at(tx, 5)
  let tx = set_output(
    tx,
    5,
    Output {
      ..change,
      value: assets.add(change.value, position_hash, p_name(), 1),
    },
  )
  !run_sale(tx, r1())
}

test sv_sale_p_leg_with_a_datum_hash_rejected() fail {
  with_output(1, Output { ..output_at(tx1(), 1), datum: DatumHash(#"00") })
}

// --- one offer to one leg ----------------------------------------------------

test sv_sale_every_offer_paired_admitted() {
  sells(barrier_sale(2))
}

/// Offers 0 and 1 spent, one leg written from 0: offer 1's lovelace reaches
/// the buyer's change.
test sv_sale_offer_left_unpaired_rejected() fail {
  let tx = tx1()
  let tx = Transaction {
    ..tx,
    inputs: list.concat(
      list.take(tx.inputs, 2),
      [offer_input(1, offer(1)), ..list.drop(tx.inputs, 2)],
    ),
  }
  run_sale(tx, r1())
}

// --- each leg bound to its offer ---------------------------------------------

test sv_sale_leg_at_the_offer_stake_admitted() {
  sells(one())
}

test sv_sale_leg_restaked_rejected() {
  let leg = output_at(tx1(), 2)
  !with_output(2, Output { ..leg, address: staked(position_hash, 77) })
}

test sv_sale_offer_at_an_inline_stake_admitted() {
  sells(one())
}

/// The offer and its leg share a Pointer stake, which no return can carry.
test sv_sale_offer_at_a_pointer_address_rejected() {
  let pointer = Address(Script(sb.book_hash), Some(Pointer(1, 2, 3)))
  let tx = tx1()
  let offer_in = input_at(tx, 1)
  let tx = set_input(
    tx,
    1,
    Input { ..offer_in, output: Output { ..offer_in.output, address: pointer } },
  )
  let leg = output_at(tx, 2)
  let tx = set_output(
    tx,
    2,
    Output {
      ..leg,
      address: Address(Script(position_hash), Some(Pointer(1, 2, 3))),
    },
  )
  let cont = output_at(tx, 3)
  let tx = set_output(tx, 3, Output { ..cont, address: pointer })
  !run_sale(tx, r1())
}

test sv_sale_depeg_only_offer_fills_barrier_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), classes: 2 }))
}

test sv_sale_offer_with_empty_feeds_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), feeds: [] }))
}

test sv_sale_leg_position_and_pool_fields_bound_admitted() {
  sells(one())
}

test sv_sale_leg_position_not_the_digest_rejected() {
  !with_leg(
    LegDatum {
      ..leg_datum(LegSpec(0, slice, 4_000_000)),
      position: #"deadbeef",
    },
  )
}

test sv_sale_pool_nft_not_the_beacon_rejected() {
  !with_pd(PolicyDatum { ..barrier_pd(), pool_nft: sb.foreign_script })
}

test sv_sale_pool_script_hash_not_the_position_rejected() {
  !with_pd(PolicyDatum { ..barrier_pd(), pool_script_hash: sb.foreign_script })
}

test sv_sale_leg_bound_to_its_offer_admitted() {
  sells(one())
}

test sv_sale_leg_owner_not_the_offer_owner_rejected() {
  !with_leg(
    LegDatum {
      ..leg_datum(LegSpec(0, slice, 4_000_000)),
      owner: tf.insured_pkh,
    },
  )
}

test sv_sale_leg_source_not_the_offer_rejected() {
  !with_leg(
    LegDatum {
      ..leg_datum(LegSpec(0, slice, 4_000_000)),
      source: tf.out_ref(sb.offer_tx, 9),
    },
  )
}

test sv_sale_at_the_offer_band_edges_admitted() {
  sells(
    with_offer(
      OfferDatum {
        ..offer(0),
        min_depth_bps: 5000,
        max_depth_bps: 5000,
        min_term_ms: 30 * day_ms,
        max_term_ms: 30 * day_ms,
      },
    ),
  )
}

test sv_sale_depth_under_the_offer_band_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), min_depth_bps: 5001 }))
}

test sv_sale_depth_over_the_offer_band_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), max_depth_bps: 4999 }))
}

test sv_sale_term_under_the_offer_band_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), min_term_ms: 30 * day_ms + 1 }))
}

test sv_sale_term_over_the_offer_band_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), max_term_ms: 30 * day_ms - 1 }))
}

test sv_sale_offer_at_its_expiry_admitted() {
  sells(with_offer(OfferDatum { ..offer(0), expires_at: tx_upper }))
}

test sv_sale_offer_past_its_expiry_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), expires_at: tx_upper - 1 }))
}

test sv_sale_leg_at_min_and_max_fill_admitted() {
  sells(
    sale_of(
      [LegSpec(0, 10_000_000, 1_000_000), LegSpec(1, 50_000_000, 5_000_000)],
    ),
  )
}

test sv_sale_leg_over_max_fill_rejected() {
  let s = sale_of([LegSpec(0, 31_000_000, 3_100_000)])
  !sells(sb.Sale { ..s, offers: [offer_with_fills(10_000_000, 30_000_000)] })
}

test sv_sale_leg_under_min_fill_rejected() {
  let s = sale_of([LegSpec(0, 19_000_000, 2_000_000)])
  !sells(sb.Sale { ..s, offers: [offer_with_fills(20_000_000, 50_000_000)] })
}

test sv_sale_offer_owner_a_key_hash_admitted() {
  sells(one())
}

fn owned_by(owner: ByteArray) -> Bool {
  let s = with_offer(OfferDatum { ..offer(0), owner })
  let tx = sale_tx(s)
  let leg = output_at(tx, 2)
  run_sale(
    set_output(
      tx,
      2,
      Output {
        ..leg,
        datum: InlineDatum(
          LegDatum { ..leg_datum(LegSpec(0, slice, 4_000_000)), owner },
        ),
      },
    ),
    underwrite(s),
  )
}

test sv_sale_offer_owner_not_a_key_hash_rejected() {
  !owned_by(hash29())
}

test sv_sale_offer_owner_short_of_a_key_hash_rejected() {
  !owned_by(bytearray.drop(tf.insured_pkh, 1))
}

test sv_sale_offer_manager_of_29_bytes_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), manager: Some(hash29()) }))
}

test sv_sale_offer_manager_of_27_bytes_rejected() {
  !sells(
    with_offer(
      OfferDatum {
        ..offer(0),
        manager: Some(bytearray.drop(tf.insured_pkh, 1)),
      },
    ),
  )
}

test sv_sale_offer_manager_a_key_hash_or_none_admitted() {
  let s = barrier_sale(2)
  sells(
    sb.Sale {
      ..s,
      offers: [offer(0), OfferDatum { ..offer(1), manager: None }],
    },
  )
}

/// The applied table's feeds, `feed` last: as many as the table has entries.
fn table_feeds_last(feed: ByteArray) -> List<ByteArray> {
  list.concat(
    list.filter(list.map(sb.table(), fn(e) { e.feed }), fn(f) { f != feed }),
    [feed],
  )
}

test sv_sale_offer_feeds_at_the_table_size_admitted() {
  sells(with_offer(OfferDatum { ..offer(0), feeds: table_feeds_last(ada()) }))
}

test sv_sale_offer_feeds_over_the_table_rejected() {
  !sells(
    with_offer(
      OfferDatum { ..offer(0), feeds: [iusd, ..table_feeds_last(ada())] },
    ),
  )
}

/// A datum-heavy offer: 2,000 empty entries before the sale's feed exhaust
/// the table's room.
test sv_sale_offer_padded_feeds_rejected() {
  !sells(
    with_offer(
      OfferDatum {
        ..offer(0),
        feeds: list.concat(list.repeat(#"", 2000), [ada()]),
      },
    ),
  )
}

test sv_sale_offer_with_a_reference_script_rejected() {
  let tx = tx1()
  let offer_in = input_at(tx, 1)
  !run_sale(
    set_input(
      tx,
      1,
      Input {
        ..offer_in,
        output: Output {
          ..offer_in.output,
          reference_script: Some(sb.foreign_script),
        },
      },
    ),
    r1(),
  )
}

test sv_sale_reference_script_on_the_buyers_change_admitted() {
  with_output(
    5,
    Output { ..output_at(tx1(), 5), reference_script: Some(sb.foreign_script) },
  )
}

// --- the ask floor -----------------------------------------------------------

/// At load 2500 the cell's 1000 bps asks 12.5% of the slice: 5 ADA on 40.
fn loaded(premium: Int) -> sb.Sale {
  let s = sale_of([LegSpec(0, slice, premium)])
  sb.Sale { ..s, offers: [OfferDatum { ..offer(0), load_bps: 2500 }] }
}

test sv_sale_slice_at_the_loaded_ask_admitted() {
  sells(loaded(5_000_000))
}

test sv_sale_slice_under_the_loaded_ask_rejected() {
  !sells(loaded(4_999_999))
}

test sv_sale_unpinned_sheet_rejected() {
  !sells(
    with_offer(OfferDatum { ..offer(0), sheet: blake2b_256(cheap_sheet()) }),
  )
}

test sv_sale_depeg_priced_on_a_barrier_cell_rejected() {
  !sells(sb.Sale { ..depeg_sale(1), cell: barrier_cell_over_depeg })
}

// --- conservation ------------------------------------------------------------

test sv_sale_leg_over_its_coverage_rejected() {
  let leg = output_at(tx1(), 2)
  !with_output(
    2,
    Output { ..leg, value: assets.add(leg.value, #"", #"", 1_000_000) },
  )
}

/// The leg records 5 ADA of premium while the buyer funds 4.
test sv_sale_leg_premium_over_the_buyer_funding_rejected() {
  !with_leg(
    LegDatum { ..leg_datum(LegSpec(0, slice, 4_000_000)), premium: 5_000_000 },
  )
}

test sv_sale_premium_over_the_legs_sum_rejected() {
  let s = one()
  let pd: Data = PolicyDatum { ..barrier_pd(), premium_paid: 5_000_000 }
  let s = sb.Sale { ..s, pd }
  let tx = set_output(sale_tx(s), 4, fee_output(5_000_000))
  !run_sale(
    tx,
    Underwrite {
      coverage: slice,
      premium: 5_000_000,
      head_at: 0,
      p_at: 1,
      legs_at: 2,
      conts_at: 3,
      fee_at: 4,
      cells: [(1, s.cell)],
    },
  )
}

/// The fee is paid, and the leg is one fee short of its slice.
test sv_sale_fee_taken_from_a_leg_rejected() {
  let leg = output_at(tx1(), 2)
  !with_output(
    2,
    Output { ..leg, value: assets.add(leg.value, #"", #"", -fee(4_000_000)) },
  )
}

test sv_sale_legs_at_their_ratio_share_admitted() {
  sells(
    cheap_sale(
      [LegSpec(0, 50_000_000, 1_000_000), LegSpec(1, 50_000_000, 10_000_000)],
    ),
  )
}

/// 1.1 ADA on a 60 ADA leg is under 1/50; the other leg carries the sale's
/// summed ratio and the per-leg minimum-premium share holds.
test sv_sale_leg_under_its_ratio_share_rejected() {
  !sells(
    cheap_sale(
      [LegSpec(0, 60_000_000, 1_100_000), LegSpec(1, 50_000_000, 25_000_000)],
    ),
  )
}

/// 1 ADA on a 40 ADA leg of a 70 ADA sale is under min_premium x 40 / 70.
test sv_sale_leg_under_its_min_premium_share_rejected() {
  !sells(
    cheap_sale(
      [LegSpec(0, 40_000_000, 1_000_000), LegSpec(1, 30_000_000, 15_000_000)],
    ),
  )
}

// --- the remainder -----------------------------------------------------------

test sv_sale_remainder_reparked_admitted() {
  sells(one())
}

/// No continuation: the offer's remainder reaches the buyer's change.
test sv_sale_remainder_to_the_buyer_rejected() {
  !run_sale(sb.drop_output(tx1(), 3), sb.underwrite_at(one(), 3, 3))
}

test sv_sale_remainder_with_no_continuation_left_rejected() fail {
  let tx = tx1()
  run_sale(sb.drop_output(tx, 3), sb.underwrite_at(one(), 5, 3))
}

test sv_sale_continuation_datum_changed_rejected() {
  !with_output(
    3,
    Output {
      ..output_at(tx1(), 3),
      datum: InlineDatum(OfferDatum { ..offer(0), load_bps: 0 - 1 }),
    },
  )
}

test sv_sale_continuation_at_another_address_rejected() {
  !with_output(
    3,
    Output { ..output_at(tx1(), 3), address: tf.pkh_addr(tf.insured_pkh) },
  )
}

test sv_sale_continuation_restaked_rejected() {
  !with_output(
    3,
    Output { ..output_at(tx1(), 3), address: staked(sb.book_hash, 77) },
  )
}

test sv_sale_continuation_with_a_reference_script_rejected() {
  !with_output(
    3,
    Output { ..output_at(tx1(), 3), reference_script: Some(sb.foreign_script) },
  )
}

// --- the Head ----------------------------------------------------------------

test sv_sale_head_under_underwrite_admitted() {
  sells(one())
}

/// The spent P-leg of another position judged under Underwrite.
test sv_sale_p_leg_under_underwrite_rejected() {
  let tx = tx1()
  let tx = Transaction {
    ..tx,
    inputs: [p_leg_input(output_at(tx, 1).datum |> inline_data), ..tx.inputs],
  }
  !position_spend_at(tx, p_leg_ref())
}

fn inline_data(d: Datum) -> Data {
  expect InlineDatum(raw) = d
  raw
}

fn position_spend_at(tx: Transaction, own_ref: OutputReference) -> Bool {
  spend_with(params(), r1(), own_ref, lift(tx, r1()))
}

test sv_sale_head_continuation_at_the_spent_address_admitted() {
  with_output(
    0,
    Output { ..head_output(), value: assets.add(head_value(), #"", #"", 1) },
  )
}

test sv_sale_head_continuation_at_another_script_rejected() {
  !with_output(
    0,
    Output { ..head_output(), address: tf.script_addr(sb.foreign_script) },
  )
}

test sv_sale_head_continuation_under_a_stake_rejected() {
  !with_output(0, Output { ..head_output(), address: staked(position_hash, 1) })
}

test sv_sale_head_continuation_with_a_datum_rejected() {
  !with_output(0, Output { ..head_output(), datum: InlineDatum(0) })
}

test sv_sale_head_continuation_with_an_extra_token_rejected() {
  !with_output(
    0,
    Output {
      ..head_output(),
      value: assets.add(head_value(), sb.foreign_script, #"01", 1),
    },
  )
}

test sv_sale_head_continuation_with_lovelace_reduced_rejected() {
  !with_output(
    0,
    Output { ..head_output(), value: assets.add(head_value(), #"", #"", -1) },
  )
}

test sv_sale_head_continuation_with_a_reference_script_rejected() {
  !with_output(
    0,
    Output { ..head_output(), reference_script: Some(sb.foreign_script) },
  )
}

// --- the window per class ----------------------------------------------------

fn observed(s: sb.Sale, age: Int) -> Bool {
  sells(sb.Sale { ..s, observed_at: tx_upper - age })
}

test sv_sale_barrier_at_600_s_admitted() {
  observed(one(), 600_000)
}

test sv_sale_barrier_at_601_s_rejected() {
  !observed(one(), 601_000)
}

test sv_sale_depeg_at_300_s_admitted() {
  observed(depeg_sale(1), 300_000)
}

test sv_sale_depeg_at_301_s_rejected() {
  !observed(depeg_sale(1), 301_000)
}

// --- the applied (feed, class) table -----------------------------------------

test sv_sale_usdc_as_depeg_admitted() {
  sells(sale_on(usdc(), 1))
}

test sv_sale_usdc_as_barrier_rejected() {
  !sells(sale_on(usdc(), 0))
}

test sv_sale_usdt_as_depeg_rejected() {
  !sells(sale_on(usdt(), 1))
}

test sv_sale_usdt_as_barrier_rejected() {
  !sells(sale_on(usdt(), 0))
}

test sv_sale_ada_as_depeg_rejected() {
  !sells(sale_on(ada(), 1))
}

/// iUSD is no AegisSelf feed of the launch set, so its reading is attested
/// directly: the refusal is the table's.
test sv_sale_iusd_off_the_launch_table_rejected() {
  let s = sale_on(iusd, 1)
  let tx = tf.with_forged_attestation(
    sb.bare_sale_tx(s),
    sb.observer,
    AegisSelf,
    iusd,
    oracle_types.Price {
      value: 1_000_000,
      observed_at: s.observed_at,
      valid_until: 1_700_100_400_000,
      min_price_12h: 1_000_000,
      low_observed_at: s.observed_at,
      confidence_present: False,
    },
  )
  !run_sale(tx, underwrite(s))
}

test sv_sale_feed_off_the_applied_table_rejected() {
  !spend_with(
    params(),
    r1(),
    sb.head_ref(),
    lift_on(tx1(), r1(), [FeedEntry(btc(), 0)]),
  )
}

// --- the protocol fee --------------------------------------------------------

test sv_sale_fee_exact_admitted() {
  with_output(4, fee_output(4_000_000))
}

test sv_sale_fee_to_the_buyer_rejected() {
  !with_output(
    4,
    Output { ..fee_output(4_000_000), address: tf.pkh_addr(tf.insured_pkh) },
  )
}

test sv_sale_fee_output_short_rejected() {
  !with_output(
    4,
    Output {
      ..fee_output(4_000_000),
      value: assets.from_lovelace(fee(4_000_000) - 1),
    },
  )
}

test sv_sale_fee_without_the_digest_rejected() {
  !with_output(4, Output { ..fee_output(4_000_000), datum: NoDatum })
}

/// One leg of a fee sale: its coverage and premium, and whether it fills its
/// offer whole, leaving no continuation.
pub type FeeLeg {
  coverage: Int,
  premium: Int,
  whole: Bool,
}

/// The fixture sheet with a 10 bps cell for each class (cells 3 and 4), so any
/// premium from coverage / 50 clears the ask.
fn fee_sheet() -> ByteArray {
  sheet()
    |> bytearray.concat(sb.cell(0, 200, 6000, 7, 45, 10))
    |> bytearray.concat(sb.cell(1, 200, 2000, 7, 45, 10))
}

/// The capital of the offer `l` fills: what the leg takes when it fills the
/// offer whole, and the coverage more otherwise, which the continuation keeps.
fn fee_capital(l: FeeLeg) -> Int {
  if l.whole {
    l.coverage - l.premium
  } else {
    2 * l.coverage - l.premium
  }
}

pub fn fee_premium(legs: List<FeeLeg>) -> Int {
  list.foldl(legs, 0, fn(l, sum) { sum + l.premium })
}

/// The `class` sale of `legs`, each from its own offer, whose capital and fill
/// band are its leg's, under an applied fee_bps of `bps`, its fee output paying
/// the treasury `lovelace`.
pub fn sells_paying_fee(
  class: RiskClass,
  legs: List<FeeLeg>,
  bps: Int,
  lovelace: Int,
) -> Bool {
  let specs = list.indexed_map(
    legs,
    fn(k, l) { LegSpec(k, l.coverage, l.premium) },
  )
  let (base, nft, strike, cell) = when class is {
    Barrier -> (one(), ada(), barrier_strike, 3)
    Depeg -> (depeg_sale(1), usdc(), depeg_strike, 4)
  }
  let offers = list.map(
    specs,
    fn(l) {
      let o = when class is {
        Barrier -> offer(l.k)
        Depeg -> sb.depeg_offer(l.k)
      }
      OfferDatum {
        ..o,
        sheet: blake2b_256(fee_sheet()),
        min_fill: l.coverage,
        max_fill: l.coverage,
      }
    },
  )
  let s = sb.Sale {
    ..with_legs(base, specs, sb.policy_datum(specs, class, nft, strike)),
    offers,
    sheet: fee_sheet(),
    cell,
  }
  let filled = list.zip(list.zip(specs, legs), offers)
  let offer_inputs = list.map(
    filled,
    fn(f) {
      let ((spec, leg), o) = f
      Input {
        output_reference: sb.offer_ref(spec.k),
        output: Output {
          ..sb.offer_output(spec.k, o),
          value: assets.from_lovelace(fee_capital(leg)),
        },
      }
    },
  )
  let continuations = list.foldr(
    filled,
    [],
    fn(f, acc) {
      let ((spec, leg), o) = f
      if leg.whole {
        acc
      } else {
        [
          Output {
            ..sb.offer_output(spec.k, o),
            value: assets.from_lovelace(leg.coverage),
          },
          ..acc
        ]
      }
    },
  )
  let n = list.length(legs)
  let premium = fee_premium(legs)
  let fee_paid = Output {
    ..fee_output(premium),
    value: assets.from_lovelace(lovelace),
  }
  let tx = Transaction {
    ..sale_tx(s),
    inputs: [
      head_input(),
      ..list.concat(offer_inputs, [sb.buyer_input(premium)])
    ],
    outputs: [
      head_output(),
      sb.p_output(s.pd),
      ..list.concat(
        list.concat(list.map(specs, leg_output), continuations),
        [fee_paid, sb.change()],
      )
    ],
  }
  let r = sb.underwrite_at(s, 2 + n, 2 + n + list.length(continuations))
  spend_with(
    PositionParams { ..params(), fee_bps: bps },
    r,
    sb.head_ref(),
    lift(tx, r),
  )
}

/// Sales whose (sum p_i) x fee_bps leaves a remainder under 5,000, where the
/// round-up owes one lovelace more than both the truncated and the
/// round-half-up fee: one Barrier leg of 4,000,001 lovelace on a 40 ADA slice
/// at fee_bps 100, 1, 7 and 30; twenty such legs of 6,000,001 at 100, whose
/// round-up fee of 1,200,001 is over the treasury output's min-UTxO; one Depeg
/// leg of 4,500,001 on 45,000,001 at 30; and twenty Barrier legs of 300,000,001
/// on 1,500,000,007 at 100, every other one filling its offer whole, whose
/// premiums sum to 6,000,000,020, past 2^32.
fn rounding_points() -> List<(RiskClass, List<FeeLeg>, Int)> {
  let one_leg = [FeeLeg { coverage: slice, premium: 4_000_001, whole: False }]
  [
    (Barrier, one_leg, 100),
    (Barrier, one_leg, 1),
    (Barrier, one_leg, 7),
    (Barrier, one_leg, 30),
    (
      Barrier,
      list.map(
        list.range(0, 19),
        fn(_) { FeeLeg { coverage: slice, premium: 6_000_001, whole: False } },
      ),
      100,
    ),
    (
      Depeg,
      [FeeLeg { coverage: 45_000_001, premium: 4_500_001, whole: False }],
      30,
    ),
    (
      Barrier,
      list.map(
        list.range(0, 19),
        fn(k) {
          FeeLeg {
            coverage: 1_500_000_007,
            premium: 300_000_001,
            whole: k % 2 == 0,
          }
        },
      ),
      100,
    ),
  ]
}

fn truncated_fee_admitted_somewhere() -> Bool {
  list.any(
    rounding_points(),
    fn(point) {
      let (class, legs, bps) = point
      sells_paying_fee(class, legs, bps, fee_premium(legs) * bps / 10_000)
    },
  )
}

test sv_sale_fee_rounded_down_rejected() {
  !truncated_fee_admitted_somewhere()
}

test sv_sale_fee_rounded_up_admitted() {
  list.all(
    rounding_points(),
    fn(point) {
      let (class, legs, bps) = point
      sells_paying_fee(
        class,
        legs,
        bps,
        ( fee_premium(legs) * bps + 9_999 ) / 10_000,
      )
    },
  )
}

test sv_sale_treasury_at_the_book_rejected() {
  let at_book = Address(Script(sb.book_hash), None)
  let applied = PositionParams { ..params(), treasury: at_book }
  let tx = set_output(
    tx1(),
    4,
    Output { ..fee_output(4_000_000), address: at_book },
  )
  !spend_with(applied, r1(), sb.head_ref(), lift(tx, r1()))
}

// --- partner attribution -----------------------------------------------------

test sv_sale_partner_named_share_zero_admitted() {
  with_pd(
    PolicyDatum {
      ..barrier_pd(),
      partner_address: Some(tf.pkh_addr(tf.attacker_pkh)),
      partner_share_bps: 0,
    },
  )
}

test sv_sale_partner_share_nonzero_rejected() {
  !with_pd(
    PolicyDatum {
      ..barrier_pd(),
      partner_address: Some(tf.pkh_addr(tf.attacker_pkh)),
      partner_share_bps: 100,
    },
  )
}

// --- the insured -------------------------------------------------------------

test sv_sale_insured_signs_admitted() {
  sells(one())
}

test sv_sale_insured_not_a_signer_rejected() {
  !run_sale(Transaction { ..tx1(), extra_signatories: [] }, r1())
}

test sv_sale_payout_to_another_key_rejected() {
  !with_pd(
    PolicyDatum {
      ..barrier_pd(),
      payout_address: Some(tf.pkh_addr(tf.attacker_pkh)),
    },
  )
}

fn payout_staked(stake: Option<StakeCredential>) -> Bool {
  with_pd(
    PolicyDatum {
      ..barrier_pd(),
      payout_address: Some(Address(VerificationKey(tf.insured_pkh), stake)),
    },
  )
}

test sv_sale_payout_stake_hash28_admitted() {
  payout_staked(Some(Inline(VerificationKey(stake_of(3)))))
}

test sv_sale_payout_stake_key_of_29_bytes_rejected() {
  !payout_staked(Some(Inline(VerificationKey(hash29()))))
}

test sv_sale_payout_stake_script_of_27_bytes_rejected() {
  !payout_staked(Some(Inline(Script(bytearray.drop(tf.insured_pkh, 1)))))
}

test sv_sale_payout_stake_pointer_rejected() {
  !payout_staked(Some(Pointer(1, 2, 3)))
}

fn wait_pinned(wait_ms: Int) -> Bool {
  sells(
    sb.Sale {
      ..one(),
      pd: tf.policy_datum_with_pins(barrier_pd(), wait_ms, #""),
    },
  )
}

test sv_sale_wait_pin_at_the_class_value_admitted() {
  wait_pinned(claim_waiting_period_ms(Barrier))
}

test sv_sale_wait_pin_over_the_class_value_rejected() {
  !wait_pinned(claim_waiting_period_ms(Barrier) + 1)
}

test sv_sale_wait_pin_under_the_class_value_rejected() {
  !wait_pinned(claim_waiting_period_ms(Barrier) - 1)
}

test sv_sale_wait_pin_to_the_whole_term_rejected() {
  !wait_pinned(30 * day_ms)
}

/// The fixtures author the observer's reading; this is the observer's own
/// resolution of the same feed input, for every reading they author: the
/// Barrier sale's, which the cancel reuses, the Depeg sale's and the claim's.
test sv_fixture_reading_is_the_observers() {
  let resolves = fn(nft, spot, at) {
    let feed = tf.aegis_self_feed_input(nft, spot, at, sb.feed_expiry)
    oracle.resolve_oracle_price(tf.base_tx(), [feed], AegisSelf, nft) == sb.reading(
      spot,
      at,
    )
  }
  and {
    list.all(
      [barrier_sale(1), depeg_sale(1)],
      fn(s) { resolves(s.nft, s.spot, s.observed_at) },
    ),
    resolves(ada(), 400_000, 1_700_099_900_000),
  }
}

// --- the pair mints only beside a Head; Burn only burns ----------------------

test sv_sale_pair_minted_beside_the_head_admitted() {
  run_mint(tx1(), MintPair)
}

test sv_sale_pair_minted_without_a_head_rejected() {
  let tx = tx1()
  !run_mint(Transaction { ..tx, inputs: list.drop(tx.inputs, 1) }, MintPair)
}

/// A script input at the position that holds no beacon: a P-leg or C-leg of
/// another position.
test sv_sale_pair_minted_beside_a_script_input_without_the_beacon_rejected() {
  let head = head_input()
  let bare = Input {
    ..head,
    output: Output { ..head.output, value: assets.from_lovelace(2_000_000) },
  }
  !run_mint(set_input(tx1(), 0, bare), MintPair)
}

/// The beacon itself, moved to a key: whoever holds it could mint a pair.
test sv_sale_pair_minted_beside_a_beacon_at_a_key_address_rejected() {
  let head = head_input()
  let keyed = Input {
    ..head,
    output: Output { ..head.output, address: tf.pkh_addr(tf.attacker_pkh) },
  }
  !run_mint(set_input(tx1(), 0, keyed), MintPair)
}

test sv_sale_burn_redeemer_minting_a_marker_rejected() {
  !run_mint(tx1(), Burn)
}

test sv_sale_burn_redeemer_burning_the_pair_admitted() {
  run_mint(sb.claim_tx(sb.legs_of(2)), Burn)
}

// --- a leg's premium, its offer's capital, a whole fill ----------------------

test sv_sale_leg_premium_at_its_coverage_rejected() {
  !sells(sale_of([LegSpec(0, 12_000_000, 12_000_000)]))
}

/// 120 ADA of cover against 100 ADA of capital and 13 ADA of premium.
test sv_sale_leg_over_the_offer_capital_rejected() {
  let s = sale_of([LegSpec(0, 120_000_000, 13_000_000)])
  !sells(sb.Sale { ..s, offers: [offer_with_fills(10_000_000, 200_000_000)] })
}

/// c - p equals the offer's capital: nothing re-parks and no continuation is
/// owed.
test sv_sale_offer_filled_whole_admitted() {
  let s = sale_of([LegSpec(0, 112_000_000, 12_000_000)])
  sells(sb.Sale { ..s, offers: [offer_with_fills(10_000_000, 200_000_000)] })
}

// --- a named refusal for each walk conjunct ----------------------------------

/// The three-leg sale with its policy datum edited and its redeemer honest.
fn three_with_pd(edit: fn(PolicyDatum) -> PolicyDatum) -> Bool {
  let s = barrier_sale(3)
  expect pd: PolicyDatum = s.pd
  let d: Data = edit(pd)
  run_sale(sale_tx(sb.Sale { ..s, pd: d }), underwrite(s))
}

/// pd.coverage_amount one lovelace over the legs' sum: settlement would refuse
/// every Claim, Expire and Cancel of the position.
test sv_sale_policy_coverage_not_the_legs_sum_rejected() {
  !three_with_pd(
    fn(pd) { PolicyDatum { ..pd, coverage_amount: pd.coverage_amount + 1 } },
  )
}

test sv_sale_policy_premium_not_the_legs_sum_rejected() {
  !three_with_pd(
    fn(pd) { PolicyDatum { ..pd, premium_paid: pd.premium_paid + 1 } },
  )
}

/// Outputs of the three-leg sale: legs at 2 to 4, continuations at 5 to 7.
fn three_with_output(at: Int, o: Output) -> Transaction {
  set_output(sale_tx(barrier_sale(3)), at, o)
}

/// C:3 minted and three legs written, leg 2 holding no C marker and that C
/// unit in the buyer's change: no SettleLeg can ever spend leg 2.
test sv_sale_leg_without_its_c_marker_rejected() {
  let tx = three_with_output(
    4,
    Output {
      ..leg_output(LegSpec(2, slice, 4_000_000)),
      value: assets.from_lovelace(slice),
    },
  )
  let change = Output {
    ..tf.pkh_output(tf.insured_pkh, 2_000_000),
    value: assets.from_lovelace(2_000_000)
      |> assets.add(position_hash, c_name(), 1),
  }
  !run_sale(
    Transaction { ..tx, outputs: list.concat(tx.outputs, [change]) },
    underwrite(barrier_sale(3)),
  )
}

test sv_sale_leg_with_an_extra_token_rejected() {
  let leg = leg_output(LegSpec(2, slice, 4_000_000))
  !run_sale(
    three_with_output(
      4,
      Output {
        ..leg,
        value: assets.add(leg.value, sb.foreign_script, #"01", 1),
      },
    ),
    underwrite(barrier_sale(3)),
  )
}

/// One sheet: the sale's cell (4000-6000 bps, 14-45 days) and a cell meeting
/// the sale (5000 bps, 30 days) at all four edges, both at 1000 bps, where the
/// 4 ADA on 40 ADA sits exactly at the ask; then four cells at 100 bps, each
/// missing the sale at one bound by one bps or one day, so only containment
/// refuses them; and the sale's cell asking one bps over its premium.
pub fn r19_cells() -> ByteArray {
  list.foldr(
    [
      sb.cell(0, 4000, 6000, 14, 45, 1000),
      sb.cell(0, 5000, 5000, 30, 30, 1000),
      sb.cell(0, 5001, 6000, 14, 45, 100),
      sb.cell(0, 4000, 4999, 14, 45, 100),
      sb.cell(0, 4000, 6000, 31, 45, 100),
      sb.cell(0, 4000, 6000, 14, 29, 100),
      sb.cell(0, 4000, 6000, 14, 45, 1001),
    ],
    #"",
    fn(c, acc) { bytearray.concat(c, acc) },
  )
}

pub fn sells_on_cell(at: Int) -> Bool {
  sells(
    sb.Sale {
      ..one(),
      offers: [OfferDatum { ..offer(0), sheet: blake2b_256(r19_cells()) }],
      sheet: r19_cells(),
      cell: at,
    },
  )
}

test sv_sale_on_the_cell_meeting_the_sale_admitted() {
  sells_on_cell(1)
}

test sv_sale_depth_under_the_cell_rejected() {
  !sells_on_cell(2)
}

test sv_sale_depth_over_the_cell_rejected() {
  !sells_on_cell(3)
}

test sv_sale_term_under_the_cell_rejected() {
  !sells_on_cell(4)
}

test sv_sale_term_over_the_cell_rejected() {
  !sells_on_cell(5)
}

/// One Barrier cell over days 0 to 1, so the cell admits every term up to a
/// day and the position's own floor is the bound a short sale meets.
fn one_day_cells() -> ByteArray {
  sb.cell(0, 4000, 6000, 0, 1, 1000)
}

/// The one-leg sale of `term`, from an offer whose term band opens a
/// millisecond under a day and whose sheet is `one_day_cells`.
fn sells_for_term(term: Int) -> Bool {
  let d: Data = PolicyDatum { ..barrier_pd(), expiry_time: sb.sale_start + term }
  sells(
    sb.Sale {
      ..one(),
      pd: d,
      offers: [
        OfferDatum {
          ..offer(0),
          sheet: blake2b_256(one_day_cells()),
          min_term_ms: day_ms - 1,
        },
      ],
      sheet: one_day_cells(),
      cell: 0,
    },
  )
}

test sv_sale_term_at_the_book_floor_admitted() {
  sells_for_term(day_ms)
}

test sv_sale_term_under_the_book_floor_rejected() {
  !sells_for_term(day_ms - 1)
}

/// An owner's token in the offer: the buyer's change would take it.
test sv_sale_offer_with_a_token_rejected() {
  let i = input_at(tx1(), 1)
  !run_sale(
    set_input(
      tx1(),
      1,
      Input {
        ..i,
        output: Output {
          ..i.output,
          value: assets.add(i.output.value, sb.foreign_script, #"01", 1),
        },
      },
    ),
    r1(),
  )
}

/// A griefer's dust token on the continuation: every later sale of the offer
/// fails the offer's own lovelace-only check.
test sv_sale_continuation_with_a_token_rejected() {
  let cont = output_at(tx1(), 3)
  !with_output(
    3,
    Output {
      ..cont,
      value: assets.add(cont.value, sb.foreign_script, #"01", 1),
    },
  )
}

/// Leg 1 is paid 999,999 lovelace, which meets its ratio, its minimum-premium
/// share and the ask: only min_leg_premium refuses it.
test sv_sale_leg_under_the_min_leg_premium_rejected() {
  !sells(
    cheap_sale(
      [LegSpec(0, 45_000_000, 1_700_000), LegSpec(1, 10_000_000, 999_999)],
    ),
  )
}

test sv_sale_leg_at_the_min_leg_premium_admitted() {
  sells(
    cheap_sale(
      [LegSpec(0, 45_000_000, 1_700_000), LegSpec(1, 10_000_000, 1_000_000)],
    ),
  )
}

// --- a named refusal at each walk conjunct's own edge ------------------------

/// The one-leg sale priced on the observer's reading `price`.
fn priced_on(price: oracle_types.Price) -> Bool {
  run_sale(
    tf.with_forged_attestation(
      sb.bare_sale_tx(one()),
      sb.observer,
      AegisSelf,
      ada(),
      price,
    ),
    r1(),
  )
}

fn read_at(observed_at: Int, valid_until: Int) -> oracle_types.Price {
  oracle_types.Price { ..sb.reading(1_000_000, observed_at), valid_until }
}

/// A five-key reading at spot 1 ADA whose dated twelve-hour low is `low`.
fn on_a_low(low: Int) -> oracle_types.Price {
  oracle_types.Price {
    ..sb.reading(1_000_000, 1_700_099_900_000),
    min_price_12h: low,
    low_observed_at: 1_700_099_000_000,
  }
}

test sv_sale_reading_valid_until_exactly_tx_upper_admitted() {
  priced_on(read_at(1_700_099_900_000, tx_upper))
}

test sv_sale_reading_expired_before_tx_upper_rejected() {
  !priced_on(read_at(1_700_099_900_000, tx_upper - 1))
}

test sv_sale_reading_observed_exactly_at_tx_upper_admitted() {
  priced_on(read_at(tx_upper, sb.feed_expiry))
}

test sv_sale_reading_observed_after_tx_upper_rejected() {
  !priced_on(read_at(tx_upper + 1, sb.feed_expiry))
}

test sv_sale_reading_low_at_spot_admitted() {
  priced_on(on_a_low(1_000_000))
}

/// A five-key reading whose twelve-hour low sits one lovelace above spot.
test sv_sale_reading_low_over_spot_rejected() {
  !priced_on(on_a_low(1_000_001))
}

/// A low of 0.9 ADA puts the depth at 4,444 bps, inside the 4,000-6,000 cell.
test sv_sale_depth_read_from_the_low_admitted() {
  priced_on(on_a_low(900_000))
}

/// A low of 0.6 ADA puts the depth at 1,666 bps, under the cell; read from
/// spot it would be 5,000 bps and priced as the deep cover it is not.
test sv_sale_depth_read_from_the_low_under_the_cell_rejected() {
  !priced_on(on_a_low(600_000))
}

fn starting(start: Int) -> Bool {
  with_pd(PolicyDatum { ..barrier_pd(), start_time: start })
}

test sv_sale_start_at_tx_upper_admitted() {
  starting(tx_upper)
}

/// Backdated by 1 ms: a sale backdated by the claim wait would be claimable
/// the moment spot crosses.
test sv_sale_start_before_tx_upper_rejected() {
  !starting(tx_upper - 1)
}

fn spanning(span: Int) -> Bool {
  run_sale(
    Transaction {
      ..tx1(),
      validity_range: tf.finite_range(tx_upper - span, tx_upper),
    },
    r1(),
  )
}

test sv_sale_validity_span_at_the_maximum_admitted() {
  spanning(max_underwrite_span_ms)
}

test sv_sale_validity_span_over_the_maximum_rejected() {
  !spanning(max_underwrite_span_ms + 1)
}

/// The continuation at the offer's address and datum holds one lovelace less
/// than the remainder: the buyer's change keeps it.
test sv_sale_continuation_short_of_the_remainder_rejected() {
  !with_output(
    3,
    Output {
      ..output_at(tx1(), 3),
      value: assets.from_lovelace(sb.capital - slice + 4_000_000 - 1),
    },
  )
}

test sv_sale_leg_premium_at_the_buyer_funding_admitted() {
  sells(sale_of([LegSpec(0, slice, 5_000_000)]))
}

/// The three-leg sale with the redeemer's and the policy's coverage and
/// premium replaced; the fee follows the premium.
fn three_summing(coverage: Int, premium: Int) -> Bool {
  let s = barrier_sale(3)
  let d: Data = PolicyDatum {
    ..sb.policy_datum(s.legs, Barrier, ada(), 500_000),
    coverage_amount: coverage,
    premium_paid: premium,
  }
  run_sale(
    set_output(sale_tx(sb.Sale { ..s, pd: d }), 8, fee_output(premium)),
    Underwrite {
      coverage,
      premium,
      head_at: 0,
      p_at: 1,
      legs_at: 2,
      conts_at: 5,
      fee_at: 8,
      cells: [(1, s.cell), (1, s.cell), (1, s.cell)],
    },
  )
}

/// Three legs summing C, the redeemer and pd.coverage_amount both at C + 1:
/// settled_position would refuse every settlement of the position.
test sv_sale_redeemer_coverage_not_the_legs_sum_rejected() {
  !three_summing(3 * slice + 1, 3 * 4_000_000)
}

/// The redeemer and pd.premium_paid one lovelace over the legs' sum, above
/// the baseline's premium floor.
test sv_sale_redeemer_premium_not_the_legs_sum_rejected() {
  !three_summing(3 * slice, 3 * 4_000_000 + 1)
}

/// Leg 0 of three carries a stray token: the fold must judge every leg.
test sv_sale_first_of_three_legs_with_an_extra_token_rejected() {
  let leg = leg_output(LegSpec(0, slice, 4_000_000))
  !run_sale(
    three_with_output(
      2,
      Output {
        ..leg,
        value: assets.add(leg.value, sb.foreign_script, #"01", 1),
      },
    ),
    underwrite(barrier_sale(3)),
  )
}

/// Offer 1 of two carries a token: the walk must judge every offer.
test sv_sale_second_offer_with_a_token_rejected() {
  let s = barrier_sale(2)
  let tx = sale_tx(s)
  let i = input_at(tx, 2)
  !run_sale(
    set_input(
      tx,
      2,
      Input {
        ..i,
        output: Output {
          ..i.output,
          value: assets.add(i.output.value, sb.foreign_script, #"01", 1),
        },
      },
    ),
    underwrite(s),
  )
}

/// A Head holding two beacon units: its continuation keeps both, and only the
/// beacon count refuses it.
test sv_sale_head_holding_two_beacons_rejected() {
  let two = assets.add(head_value(), sb.beacon_policy, sb.beacon_name, 1)
  let tx = set_output(tx1(), 0, Output { ..head_output(), value: two })
  !run_sale(
    set_input(
      tx,
      0,
      Input { ..head_input(), output: Output { ..head_output(), value: two } },
    ),
    r1(),
  )
}

/// Offers that take any fill from 1 ADA to 100 ADA, on the cheap sheet.
fn wide_sale(legs: List<LegSpec>) -> sb.Sale {
  let s = cheap_sale(legs)
  sb.Sale {
    ..s,
    offers: list.map(
      legs,
      fn(l) {
        OfferDatum {
          ..cheap_offer(l.k),
          min_fill: 1_000_000,
          max_fill: 100_000_000,
        }
      },
    ),
  }
}

test sv_sale_leg_at_the_min_utxo_admitted() {
  sells(
    wide_sale(
      [
        LegSpec(0, 45_000_000, 2_000_000),
        LegSpec(1, min_utxo_lovelace, 1_000_000),
      ],
    ),
  )
}

/// Leg 1 holds 1.5 ADA, under the 2 ADA min-UTxO a leg must hold.
test sv_sale_leg_under_the_min_utxo_rejected() {
  !sells(
    wide_sale(
      [LegSpec(0, 45_000_000, 2_000_000), LegSpec(1, 1_500_000, 1_000_000)],
    ),
  )
}

/// A BTC barrier sale on an offer listing BTC: BTC is in the applied table.
test sv_sale_btc_barrier_on_the_table_admitted() {
  sells(sale_on(btc(), 0))
}

/// A policy whose settlement pins name a Pyth fallback feed.
test sv_sale_fallback_feed_named_rejected() {
  !sells(
    sb.Sale {
      ..one(),
      pd: tf.policy_datum_with_pins(
        barrier_pd(),
        claim_waiting_period_ms(Barrier),
        #"10",
      ),
    },
  )
}

/// A policy recording another oracle provider than the one the sale read.
test sv_sale_policy_naming_another_provider_rejected() {
  !with_pd(PolicyDatum { ..barrier_pd(), oracle_provider: Charli3 })
}

test sv_sale_receipt_commitment_set_rejected() {
  !with_pd(
    PolicyDatum {
      ..barrier_pd(),
      receipt_commitment: Some(
        #"0000000000000000000000000000000000000000000000000000000000000000",
      ),
    },
  )
}

/// A sale of a plain offer, signed by the insured alone.
fn plain_offer_sale() -> sb.Sale {
  sb.Sale { ..one(), offers: [OfferDatum { ..offer(0), manager: None }] }
}

test sv_sale_plain_offer_signed_by_the_insured_admitted() {
  let s = plain_offer_sale()
  and {
    sale_tx(s).extra_signatories == [tf.insured_pkh],
    sells(s),
  }
}

/// The same sale committing a payout datum: the payee is the insured's key, so
/// the datum unlocks nothing and only weighs on whoever settles the position.
test sv_sale_payout_datum_committed_rejected() {
  let d: Data = PolicyDatum { ..barrier_pd(), payout_datum: Some(payout_tag()) }
  !sells(sb.Sale { ..plain_offer_sale(), pd: d })
}

/// Offer 0 is filled whole and re-parks nothing, so the first output of the
/// continuation block is offer 1's; one shaped as offer 0's continuation there
/// is refused as offer 1's.
test sv_sale_whole_fill_given_a_continuation_rejected() {
  let s = barrier_sale(2)
  let tx = sale_tx(s)
  let offer_0 = input_at(tx, 1)
  let tx = set_input(
    tx,
    1,
    Input {
      ..offer_0,
      output: Output {
        ..offer_0.output,
        value: assets.from_lovelace(slice - 4_000_000),
      },
    },
  )
  !run_sale(
    set_output(
      tx,
      4,
      Output { ..output_at(tx, 4), value: assets.from_lovelace(1_000_000) },
    ),
    underwrite(s),
  )
}

// --- each pattern-held rule refused alone ------------------------------------

/// The sale with one more unit of `name` under the position policy minted
/// into the buyer's change, its last output.
fn minting_also(tx: Transaction, name: ByteArray) -> Transaction {
  let last = list.length(tx.outputs) - 1
  let change = output_at(tx, last)
  Transaction {
    ..set_output(
      tx,
      last,
      Output {
        ..change,
        value: assets.add(change.value, position_hash, name, 1),
      },
    ),
    mint: assets.add(tx.mint, position_hash, name, 1),
  }
}

/// The literal 1 of Underwrite's mint pattern: P++d minted twice, the second
/// unit in the buyer's change, where a buyer-written PolicyDatum beside it
/// would Claim every C-leg of d.
test sv_sale_second_p_unit_minted_rejected() fail {
  run_sale(
    minting_also(sale_tx(barrier_sale(3)), p_name()),
    underwrite(barrier_sale(3)),
  )
}

/// The pattern's two-name shape: a third name, P++d' for another position,
/// minted beside the pair.
test sv_sale_foreign_p_marker_minted_rejected() fail {
  let other = blake2b_224(cbor.serialise(tf.out_ref(tf.tx_id_two, 42)))
  run_sale(
    minting_also(sale_tx(barrier_sale(3)), bytearray.concat(p_prefix, other)),
    underwrite(barrier_sale(3)),
  )
}

/// head_at names no output: the Head is spent and its beacon goes to the
/// buyer's change.
test sv_sale_head_not_continued_rejected() fail {
  let change = output_at(tx1(), 5)
  let tx = set_output(
    tx1(),
    5,
    Output { ..change, value: assets.merge(change.value, head_value()) },
  )
  run_sale(
    Transaction { ..tx, outputs: list.drop(tx.outputs, 1) },
    Underwrite {
      coverage: slice,
      premium: 4_000_000,
      head_at: 99,
      p_at: 0,
      legs_at: 1,
      conts_at: 2,
      fee_at: 3,
      cells: [(1, one().cell)],
    },
  )
}

/// fee_at names no output and the sale pays no fee.
test sv_sale_without_a_fee_output_rejected() fail {
  run_sale(
    sb.drop_output(tx1(), 4),
    Underwrite {
      coverage: slice,
      premium: 4_000_000,
      head_at: 0,
      p_at: 1,
      legs_at: 2,
      conts_at: 3,
      fee_at: 99,
      cells: [(1, one().cell)],
    },
  )
}

/// Leg 1's datum carries a sixth field. settled_position decodes a leg
/// strictly, so no Claim, Expire or Cancel of the position could ever run.
test sv_sale_leg_datum_with_an_extra_field_rejected() fail {
  let leg: Data = leg_datum(LegSpec(1, slice, 4_000_000))
  run_sale(
    three_with_output(
      3,
      Output {
        ..leg_output(LegSpec(1, slice, 4_000_000)),
        datum: InlineDatum(sb.with_field(leg)),
      },
    ),
    underwrite(barrier_sale(3)),
  )
}

/// Offer 1's datum, and so its continuation's, carries a fifteenth field.
/// The book's Cancel and Withdraw decode an offer strictly, so its remainder
/// could never be cancelled or evacuated.
test sv_sale_offer_datum_with_an_extra_field_rejected() fail {
  let raw: Data = offer(1)
  let wide = InlineDatum(sb.with_field(raw))
  let tx = three_with_output(
    6,
    Output { ..output_at(sale_tx(barrier_sale(3)), 6), datum: wide },
  )
  let i = input_at(tx, 2)
  run_sale(
    set_input(tx, 2, Input { ..i, output: Output { ..i.output, datum: wide } }),
    underwrite(barrier_sale(3)),
  )
}

/// Two offers, one leg and one continuation, a cell hinted for each: offer 1
/// is consumed with nothing written for it, so its capital goes to the change.
test sv_sale_second_offer_without_a_leg_rejected() fail {
  let tx = tx1()
  run_sale(
    Transaction {
      ..tx,
      inputs: list.concat(
        list.take(tx.inputs, 2),
        [offer_input(1, offer(1)), ..list.drop(tx.inputs, 2)],
      ),
    },
    Underwrite {
      coverage: slice,
      premium: 4_000_000,
      head_at: 0,
      p_at: 1,
      legs_at: 2,
      conts_at: 3,
      fee_at: 4,
      cells: [(1, one().cell), (1, one().cell)],
    },
  )
}

/// A remainder above 0 and conts_at past the outputs: the offer's remainder
/// goes to the change with no continuation.
test sv_sale_remainder_with_no_continuation_output_rejected() fail {
  run_sale(sb.drop_output(tx1(), 3), sb.underwrite_at(one(), 99, 3))
}

/// The offer lists BTC only and the sale is on ADA.
test sv_sale_offer_not_listing_the_feed_rejected() {
  !sells(with_offer(OfferDatum { ..offer(0), feeds: [btc()] }))
}

/// The sale's feed first, then as many more as the table has entries: one
/// over the table.
test sv_sale_offer_listing_its_feed_first_over_the_table_rejected() {
  !sells(
    with_offer(
      OfferDatum {
        ..offer(0),
        feeds: [ada(), ..list.repeat(iusd, list.length(sb.table()))],
      },
    ),
  )
}

// --- the RH1 event slot (alive 1_000_000, triggered 100_000, strike 500_000) ---

/// Three legs on RH1 under Barrier, each offer listing RH1 alone, priced on
/// the reading `price`.
fn rh1_sale(table: List<FeedEntry>, price: oracle_types.Price) -> Bool {
  let s = barrier_sale(3)
  let d: Data = sb.policy_datum(s.legs, Barrier, sb.rh1, 500_000)
  let s = sb.Sale {
    ..s,
    pd: d,
    nft: sb.rh1,
    spot: price.value,
    offers: list.map(
      s.legs,
      fn(l) { OfferDatum { ..offer(l.k), feeds: [sb.rh1] } },
    ),
  }
  spend_with(
    params(),
    underwrite(s),
    sb.head_ref(),
    lift_on(
      tf.with_forged_attestation(
        sb.bare_sale_tx(s),
        sb.observer,
        AegisSelf,
        sb.rh1,
        price,
      ),
      underwrite(s),
      table,
    ),
  )
}

fn rh1_reading(spot: Int) -> oracle_types.Price {
  sb.reading(spot, 1_700_099_900_000)
}

/// Alive now, its twelve-hour low `low` observed before the sale.
fn rh1_after_a_flip(low: Int) -> oracle_types.Price {
  oracle_types.Price {
    ..rh1_reading(1_000_000),
    min_price_12h: low,
    low_observed_at: 1_700_099_000_000,
  }
}

test sv_sale_rh1_event_slot_on_the_preprod_table_admitted() {
  rh1_sale(sb.table(), rh1_reading(1_000_000))
}

test sv_sale_rh1_event_slot_off_the_mainnet_table_rejected() {
  !rh1_sale(sb.launch_table(), rh1_reading(1_000_000))
}

test sv_sale_rh1_alive_with_an_alive_low_admitted() {
  rh1_sale(sb.table(), rh1_after_a_flip(1_000_000))
}

test sv_sale_rh1_alive_again_within_12_h_of_a_flip_rejected() {
  !rh1_sale(sb.table(), rh1_after_a_flip(100_000))
}

test sv_sale_rh1_triggered_slot_rejected() {
  !rh1_sale(sb.table(), rh1_reading(100_000))
}

fn two() -> List<LegSpec> {
  legs_of(2)
}

// --- SettleLeg ---------------------------------------------------------------

test sv_settle_c_leg_under_settle_leg_admitted() {
  run_c_leg(claim_tx(two()), 1)
}

/// The P-leg holds the P marker and no C marker.
test sv_settle_p_leg_under_settle_leg_rejected() fail {
  spend_with(params(), SettleLeg, p_leg_ref(), claim_tx(two()))
}

/// The same P-leg at a staked address: only its P prefix refuses it.
test sv_settle_staked_p_leg_under_settle_leg_rejected() fail {
  let tx = claim_tx(two())
  let p_in = sb.input_at(tx, 0)
  let tx = set_input(
    tx,
    0,
    Input {
      ..p_in,
      output: Output { ..p_in.output, address: staked(position_hash, 0) },
    },
  )
  spend_with(params(), SettleLeg, p_leg_ref(), tx)
}

/// A Head beside a settling position holds the beacon and no C marker.
test sv_settle_head_under_settle_leg_rejected() fail {
  let tx = claim_tx(two())
  let tx = Transaction { ..tx, inputs: [head_input(), ..tx.inputs] }
  spend_with(params(), SettleLeg, head_ref(), tx)
}

/// The leg's datum names another position; its marker names this one, and
/// this one's P marker burns.
test sv_settle_leg_reads_d_from_its_marker_admitted() {
  let tx = claim_tx(two())
  let leg = c_leg_input(LegSpec(1, slice, 4_000_000))
  let foreign = Input {
    ..leg,
    output: Output {
      ..leg.output,
      datum: InlineDatum(
        LegDatum {
          ..leg_datum(LegSpec(1, slice, 4_000_000)),
          position: #"0f0f",
        },
      ),
    },
  }
  run_c_leg(set_input(tx, 2, foreign), 1)
}

/// The leg's datum names a position whose P marker this transaction burns;
/// its own marker's P marker does not burn, so it does not settle.
test sv_settle_leg_under_a_foreign_datum_position_rejected() {
  let other = blake2b_224(cbor.serialise(tf.out_ref(tf.tx_id_two, 42)))
  let leg = c_leg_input(LegSpec(1, slice, 4_000_000))
  let foreign = Input {
    ..leg,
    output: Output {
      ..leg.output,
      datum: InlineDatum(
        LegDatum { ..leg_datum(LegSpec(1, slice, 4_000_000)), position: other },
      ),
    },
  }
  let tx = Transaction { ..claim_tx(two()), inputs: [foreign] }
  let tx = Transaction {
    ..tx,
    mint: assets.from_asset(position_hash, bytearray.concat(#"50", other), -1),
  }
  !run_c_leg(tx, 1)
}

// --- every leg, no foreign input ---------------------------------------------

test sv_settle_claim_every_leg_admitted() {
  run_p_leg(claim_tx(legs_of(3)), claim_redeemer())
}

test sv_settle_claim_leaving_a_leg_behind_rejected() {
  let tx = claim_tx(legs_of(3))
  let short = Transaction {
    ..tx,
    inputs: list.take(tx.inputs, 3),
    mint: burn(2),
  }
  !run_p_leg(short, claim_redeemer())
}

test sv_settle_expire_leaving_a_leg_behind_rejected() {
  let tx = expire_tx(legs_of(3))
  let short = Transaction {
    ..tx,
    inputs: list.take(tx.inputs, 3),
    mint: burn(2),
  }
  !run_p_leg(short, expire_redeemer())
}

test sv_settle_cancel_leaving_a_leg_behind_rejected() {
  let tx = cancel_tx(legs_of(3))
  let short = Transaction {
    ..tx,
    inputs: list.take(tx.inputs, 3),
    mint: burn(2),
  }
  !run_p_leg(short, cancel_redeemer())
}

/// A pooled vault input rides along.
test sv_settle_cancel_with_a_pool_input_rejected() fail {
  let tx = cancel_tx(two())
  let pool = tf.make_input(
    tf.tx_id_one,
    9,
    tf.script_addr(tf.pool_script_hash),
    assets.from_lovelace(500_000_000),
    NoDatum,
  )
  run_p_leg(
    Transaction { ..tx, inputs: list.concat(tx.inputs, [pool]) },
    cancel_redeemer(),
  )
}

test sv_settle_claim_with_a_foreign_script_input_rejected() fail {
  let tx = claim_tx(two())
  let foreign = tf.make_input(
    tf.tx_id_one,
    9,
    tf.script_addr(sb.foreign_script),
    assets.from_lovelace(5_000_000),
    NoDatum,
  )
  run_p_leg(
    Transaction { ..tx, inputs: list.concat(tx.inputs, [foreign]) },
    claim_redeemer(),
  )
}

/// One C marker is burned short and rides out in an output.
test sv_settle_claim_with_a_position_token_in_an_output_rejected() {
  let tx = claim_tx(two())
  let out = sb.output_at(tx, 0)
  let tx = set_output(
    tx,
    0,
    Output { ..out, value: assets.add(out.value, position_hash, c_name(), 1) },
  )
  !run_p_leg(
    Transaction { ..tx, mint: assets.add(tx.mint, position_hash, c_name(), 1) },
    claim_redeemer(),
  )
}

// --- the claim pays the insured ----------------------------------------------

test sv_settle_claim_to_the_insured_admitted() {
  run_p_leg(claim_tx(legs_of(1)), claim_redeemer())
}

test sv_settle_claim_payout_short_of_the_coverage_rejected() {
  let tx = claim_tx(two())
  !run_p_leg(
    set_output(tx, 0, tf.pkh_output(tf.insured_pkh, 2 * slice - 1)),
    claim_redeemer(),
  )
}

/// Claim needs no signer, so a front-runner pays itself.
test sv_settle_claim_payout_to_another_key_rejected() {
  let tx = claim_tx(two())
  !run_p_leg(
    set_output(tx, 0, tf.pkh_output(tf.attacker_pkh, 2 * slice)),
    claim_redeemer(),
  )
}

/// A policy whose committed payout is a script is paid there by nobody.
test sv_settle_claim_payout_to_a_script_rejected() {
  let legs = two()
  let payout = Address(Script(sb.foreign_script), None)
  let pd: Data = PolicyDatum {
    ..settle_datum(legs, Barrier, ada(), barrier_strike),
    payout_address: Some(payout),
  }
  let tx = claim_tx(legs)
  let tx = set_input(tx, 0, p_leg_input(pd))
  let tx = set_output(
    tx,
    0,
    Output {
      address: payout,
      value: assets.from_lovelace(2 * slice),
      datum: NoDatum,
      reference_script: None,
    },
  )
  !run_p_leg(tx, claim_redeemer())
}

/// The trailing low touched the strike before the policy began: spot sits above
/// it now.
test sv_settle_claim_on_a_pre_start_breach_rejected() {
  let legs = two()
  let tx = claim_tx(legs)
  let body = Transaction {
    ..tx,
    reference_inputs: [
      tf.aegis_self_feed_input_full(
        ada(),
        600_000,
        1_700_099_900_000,
        1_700_100_400_000,
        400_000,
        1_700_089_000_000,
      ),
    ],
    withdrawals: [],
    redeemers: list.drop(tx.redeemers, 1),
  }
  !run_p_leg(
    tf.with_observer_attestation(body, observer, [(AegisSelf, ada())]),
    claim_redeemer(),
  )
}

/// A USDC Depeg position presented with the ADA feed's reading: settlement
/// reads only the policy's own feed.
test sv_settle_depeg_claim_off_a_barrier_feed_rejected() fail {
  let legs = two()
  let pd: Data = settle_datum(legs, Depeg, usdc(), depeg_strike)
  run_p_leg(set_input(claim_tx(legs), 0, p_leg_input(pd)), claim_redeemer())
}

test sv_settle_claim_twenty_legs_admitted() {
  run_p_leg(claim_tx(legs_of(20)), claim_redeemer())
}

// --- expire returns each leg home --------------------------------------------

test sv_settle_expire_each_leg_home_admitted() {
  run_p_leg(expire_tx(two()), expire_redeemer())
}

test sv_settle_expire_twenty_legs_admitted() {
  run_p_leg(expire_tx(legs_of(20)), expire_redeemer())
}

test sv_settle_expire_before_expiry_rejected() {
  let tx = expire_tx(two())
  !run_p_leg(
    Transaction {
      ..tx,
      validity_range: tf.finite_range(1_700_200_000_000, 1_700_200_300_000),
    },
    expire_redeemer(),
  )
}

test sv_settle_expire_return_short_rejected() {
  !run_p_leg(
    set_output(expire_tx(two()), 1, return_output(1, slice - 1)),
    expire_redeemer(),
  )
}

test sv_settle_expire_return_to_another_key_rejected() {
  let back = return_output(1, slice)
  !run_p_leg(
    set_output(
      expire_tx(two()),
      1,
      Output {
        ..back,
        address: Address(
          VerificationKey(tf.attacker_pkh),
          Some(Inline(VerificationKey(stake_of(1)))),
        ),
      },
    ),
    expire_redeemer(),
  )
}

test sv_settle_expire_return_grafted_stake_rejected() {
  let back = return_output(1, slice)
  !run_p_leg(
    set_output(
      expire_tx(two()),
      1,
      Output {
        ..back,
        address: Address(
          VerificationKey(sb.owner_of(1)),
          Some(Inline(VerificationKey(tf.attacker_stake_pkh))),
        ),
      },
    ),
    expire_redeemer(),
  )
}

/// Legs 0 and 1 belong to one owner and one stake; one output of both legs'
/// lovelace answers them.
fn one_owner_legs(tx: Transaction) -> Transaction {
  let leg = c_leg_input(LegSpec(1, slice, 4_000_000))
  let same = Input {
    ..leg,
    output: Output {
      ..leg.output,
      address: staked(position_hash, 0),
      datum: InlineDatum(
        LegDatum {
          ..leg_datum(LegSpec(1, slice, 4_000_000)),
          owner: sb.owner_of(0),
        },
      ),
    },
  }
  set_input(tx, 2, same)
}

test sv_settle_expire_one_output_for_two_legs_rejected() fail {
  let tx = one_owner_legs(expire_tx(two()))
  run_p_leg(
    Transaction { ..tx, outputs: [return_output(0, 2 * slice)] },
    expire_redeemer(),
  )
}

// --- the buyer's cancel ------------------------------------------------------

test sv_settle_cancel_out_of_the_money_admitted() {
  run_p_leg(cancel_tx(legs_of(1)), cancel_redeemer())
}

test sv_settle_cancel_refunds_the_summed_legs_admitted() {
  run_p_leg(cancel_tx(legs_of(3)), cancel_redeemer())
}

test sv_settle_cancel_by_a_third_party_rejected() {
  !run_p_leg(
    Transaction { ..cancel_tx(two()), extra_signatories: [tf.attacker_pkh] },
    cancel_redeemer(),
  )
}

test sv_settle_cancel_after_the_window_rejected() {
  let legs = two()
  let pd = PolicyDatum {
    ..cancel_datum(legs, Barrier, ada(), barrier_strike),
    start_time: sb.tx_upper - 1_800_001,
    expiry_time: sb.tx_upper + 30 * 86_400_000,
  }
  !run_p_leg(cancel_tx_on(legs, pd, ada(), 1_000_000), cancel_redeemer())
}

/// A USDC Depeg buyer on a 3-key reading under its strike.
test sv_settle_cancel_in_the_money_rejected() {
  let legs = two()
  !run_p_leg(
    cancel_tx_on(
      legs,
      cancel_datum(legs, Depeg, usdc(), depeg_strike),
      usdc(),
      900_000,
    ),
    cancel_redeemer(),
  )
}

test sv_settle_cancel_refund_short_of_the_sum_rejected() {
  let legs = legs_of(3)
  !run_p_leg(
    set_output(
      cancel_tx(legs),
      0,
      tf.pkh_output(tf.insured_pkh, summed_refund(legs) - 1),
    ),
    cancel_redeemer(),
  )
}

test sv_settle_cancel_return_short_rejected() {
  let legs = two()
  !run_p_leg(
    set_output(cancel_tx(legs), 2, return_output(1, slice - 3_600_000 - 1)),
    cancel_redeemer(),
  )
}

test sv_settle_cancel_one_output_for_two_returns_rejected() fail {
  let legs = two()
  let tx = one_owner_legs(cancel_tx(legs))
  let tx = Transaction {
    ..tx,
    outputs: [
      tf.pkh_output(tf.insured_pkh, summed_refund(legs)),
      return_output(0, 2 * ( slice - 3_600_000 )),
    ],
  }
  run_p_leg(tx, cancel_redeemer())
}

/// A one-leg Cancel on `outputs` whose insured underwrote its own leg and is
/// paid at the leg's home.
fn self_underwritten(outputs: List<Output>) -> Transaction {
  let legs = legs_of(1)
  let pd = PolicyDatum {
    ..cancel_datum(legs, Barrier, ada(), barrier_strike),
    insured: owner_of(0),
    payout_address: Some(home(0)),
  }
  Transaction {
    ..cancel_tx_on(legs, pd, ada(), 1_000_000),
    outputs,
    extra_signatories: [owner_of(0)],
  }
}

/// The refund output named inside the returns block meets two obligations at
/// one address, so it would pay only the larger of the refund and the return.
test sv_settle_cancel_refund_inside_the_returns_block_rejected() {
  !run_p_leg(
    self_underwritten([return_output(0, slice)]),
    BuyerCancel { own_at: 0, refund_at: 0, returns_at: 0 },
  )
}

test sv_settle_cancel_self_underwritten_refund_beside_the_return_admitted() {
  run_p_leg(
    self_underwritten(
      [
        return_output(0, summed_refund(legs_of(1))),
        ..list.drop(cancel_outputs(legs_of(1)), 1)
      ],
    ),
    cancel_redeemer(),
  )
}

/// A ratio-bound 20-leg USDC sale at the 1 ADA leg minimum: the summed 0.9 ADA
/// of refunds rides in one output, so no refund sits under the ledger's minimum.
test sv_settle_cancel_min_leg_premium_legs_admitted() {
  let legs = list.map(
    list.range(0, 19),
    fn(k) { LegSpec(k, 50_000_000, 1_000_000) },
  )
  run_p_leg(
    cancel_tx_on(
      legs,
      cancel_datum(legs, Depeg, usdc(), depeg_strike),
      usdc(),
      1_000_000,
    ),
    cancel_redeemer(),
  )
}

// --- each return, the refund's payee, and the reading ------------------------

fn cancel_with_output(at: Int, o: Output) -> Bool {
  run_p_leg(set_output(cancel_tx(two()), at, o), cancel_redeemer())
}

test sv_settle_cancel_return_to_another_key_rejected() {
  let back = sb.output_at(cancel_tx(two()), 1)
  !cancel_with_output(
    1,
    Output {
      ..back,
      address: Address {
        ..back.address,
        payment_credential: VerificationKey(tf.attacker_pkh),
      },
    },
  )
}

test sv_settle_cancel_return_grafted_stake_rejected() {
  let back = sb.output_at(cancel_tx(two()), 1)
  !cancel_with_output(
    1,
    Output {
      ..back,
      address: Address {
        ..back.address,
        stake_credential: Some(Inline(VerificationKey(stake_of(9)))),
      },
    },
  )
}

test sv_settle_cancel_refund_to_another_key_rejected() {
  let refund = sb.output_at(cancel_tx(two()), 0)
  !cancel_with_output(
    0,
    Output { ..refund, address: tf.pkh_addr(tf.attacker_pkh) },
  )
}

/// The insured underwrote leg 0 and is paid at leg 0's home: one output would
/// answer the refund and the return at once.
test sv_settle_cancel_refund_counted_as_a_return_rejected() {
  !run_p_leg(
    self_underwritten([return_output(0, slice)]),
    BuyerCancel { own_at: 0, refund_at: 0, returns_at: 0 },
  )
}

test sv_settle_cancel_refund_beside_the_returns_admitted() {
  run_p_leg(
    self_underwritten(
      [
        return_output(0, summed_refund(legs_of(1))),
        ..list.drop(cancel_outputs(legs_of(1)), 1)
      ],
    ),
    cancel_redeemer(),
  )
}

/// The cancel's own transaction presented with the reading `price`.
fn cancel_reading(
  price: oracle_types.Price,
  range: ValidityRange,
) -> Transaction {
  let tx = cancel_tx(two())
  tf.with_forged_attestation(
    Transaction {
      ..tx,
      validity_range: range,
      withdrawals: [],
      redeemers: list.drop(tx.redeemers, 1),
    },
    observer,
    AegisSelf,
    ada(),
    price,
  )
}

fn five_key(value: Int, min_12h: Int, low_at: Int) -> oracle_types.Price {
  oracle_types.Price {
    value,
    observed_at: 1_700_099_900_000,
    valid_until: sb.feed_expiry,
    min_price_12h: min_12h,
    low_observed_at: low_at,
    confidence_present: False,
  }
}

fn cancel_range() -> ValidityRange {
  tf.finite_range(1_700_099_900_000, 1_700_100_300_000)
}

/// Spot above the strike now, the 12-hour low under it before the policy
/// started: the policy was born broken.
test sv_settle_cancel_on_a_pre_start_breach_rejected() {
  !run_p_leg(
    cancel_reading(
      five_key(600_000, 400_000, 1_700_089_000_000),
      cancel_range(),
    ),
    cancel_redeemer(),
  )
}

test sv_settle_cancel_on_a_five_key_reading_admitted() {
  run_p_leg(
    cancel_reading(
      five_key(1_000_000, 600_000, 1_700_095_000_000),
      cancel_range(),
    ),
    cancel_redeemer(),
  )
}

test sv_settle_cancel_on_a_reading_after_the_window_opens_rejected() {
  !run_p_leg(
    cancel_reading(
      five_key(1_000_000, 600_000, 1_700_095_000_000),
      tf.finite_range(1_700_099_899_999, 1_700_100_300_000),
    ),
    cancel_redeemer(),
  )
}

// --- a claim owes no return --------------------------------------------------

test sv_settle_claim_with_no_returns_admitted() {
  let tx = claim_tx(two())
  and {
    list.length(tx.outputs) == 1,
    run_p_leg(tx, claim_redeemer()),
  }
}

// --- no foreign withdrawal or mint beside a settlement -----------------------

/// A withdrawal at a credential other than the observer's: premium_stake's
/// permissionless keeper split, beside a Claim, would count the insured's
/// default payout as its own user sum.
fn with_foreign_withdrawal(tx: Transaction) -> Transaction {
  Transaction {
    ..tx,
    withdrawals: list.concat(
      tx.withdrawals,
      [Pair(Script(foreign_script), 5_000_000)],
    ),
  }
}

test sv_settle_claim_with_the_observer_withdrawal_admitted() {
  run_p_leg(claim_tx(two()), claim_redeemer())
}

test sv_settle_claim_beside_a_foreign_withdrawal_rejected() {
  !run_p_leg(with_foreign_withdrawal(claim_tx(two())), claim_redeemer())
}

test sv_settle_claim_beside_a_foreign_mint_rejected() {
  let tx = claim_tx(two())
  !run_p_leg(
    Transaction { ..tx, mint: assets.add(tx.mint, foreign_script, #"01", 1) },
    claim_redeemer(),
  )
}

test sv_settle_cancel_beside_a_foreign_withdrawal_rejected() {
  !run_p_leg(with_foreign_withdrawal(cancel_tx(two())), cancel_redeemer())
}

test sv_settle_expire_beside_a_foreign_withdrawal_rejected() {
  !run_p_leg(with_foreign_withdrawal(expire_tx(two())), expire_redeemer())
}

/// The buyer Cancel's positive gates, as the position states them, equal
/// !barrier_touched and !pre_start_breach on every ordering of the spot, the
/// 12h low and the strike, and of the low's timestamp against 0 and the start.
test sv_settle_cancel_gates_restated_equal() {
  let prices = [0, 1, 2]
  let times = [-1, 0, 1, 2]
  list.all(
    prices,
    fn(v) {
      list.all(
        prices,
        fn(m) {
          list.all(
            prices,
            fn(k) { list.all(times, fn(low) { list.all(times, fn(s) { and {
                        v > k,
                        or {
                          m > k,
                          and {
                            low <= 0,
                            low < s,
                          },
                        },
                      } == and {
                        !barrier_touched(v, m, low, k, s),
                        !pre_start_breach(m, low, k, s),
                      } }) }) },
          )
        },
      )
    },
  )
}

// --- each settlement gate at its own edge ------------------------------------

/// The Cancel at the last instant of its window: tx_upper is start + 30 min.
test sv_settle_cancel_at_the_window_edge_admitted() {
  let legs = two()
  let pd = PolicyDatum {
    ..cancel_datum(legs, Barrier, ada(), barrier_strike),
    start_time: sb.tx_upper - cancellation_window,
    expiry_time: sb.tx_upper + 30 * 86_400_000,
  }
  run_p_leg(cancel_tx_on(legs, pd, ada(), 1_000_000), cancel_redeemer())
}

/// Spot above the strike, the low under it and undated (a four-key reading
/// decodes its low's time as 0): not in the money and not born broken.
test sv_settle_cancel_on_a_four_key_low_under_the_strike_admitted() {
  run_p_leg(
    cancel_reading(five_key(1_000_000, 400_000, 0), cancel_range()),
    cancel_redeemer(),
  )
}

test sv_settle_cancel_on_a_four_key_reading_in_the_money_rejected() {
  !run_p_leg(
    cancel_reading(five_key(450_000, 400_000, 0), cancel_range()),
    cancel_redeemer(),
  )
}

/// A five-key reading whose dated twelve-hour low sits exactly at the strike.
test sv_settle_cancel_on_a_low_at_the_strike_rejected() {
  !run_p_leg(
    cancel_reading(
      five_key(1_000_000, barrier_strike, 1_700_098_500_000),
      cancel_range(),
    ),
    cancel_redeemer(),
  )
}

/// Spot exactly at the strike on a three-key reading.
test sv_settle_cancel_with_spot_at_the_strike_rejected() {
  !run_p_leg(
    cancel_reading(
      sb.reading(barrier_strike, 1_700_099_900_000),
      cancel_range(),
    ),
    cancel_redeemer(),
  )
}

/// Both returns first and the refund right after the block, at returns_at + n.
test sv_settle_cancel_refund_after_the_returns_admitted() {
  let legs = two()
  let outs = cancel_outputs(legs)
  run_p_leg(
    Transaction {
      ..cancel_tx(legs),
      outputs: list.concat(list.drop(outs, 1), list.take(outs, 1)),
    },
    BuyerCancel { own_at: 0, refund_at: 2, returns_at: 0 },
  )
}

/// The Claim of two legs with its P-leg input rewritten by `f`.
fn claim_with_p_leg(f: fn(Output) -> Output) -> Bool {
  let tx = claim_tx(two())
  let p_in = sb.input_at(tx, 0)
  run_p_leg(
    set_input(tx, 0, Input { ..p_in, output: f(p_in.output) }),
    claim_redeemer(),
  )
}

/// The Claim of two legs under `pd`, on a reading of `spot`, paying `paid`.
fn claim_on(pd: PolicyDatum, spot: Int, paid: Output) -> Bool {
  let legs = two()
  let d: Data = pd
  let body = Transaction {
    ..sb.settle_body(legs, d, claim_redeemer(), [paid]),
    reference_inputs: [
      tf.aegis_self_feed_input(ada(), spot, 1_700_099_900_000, sb.feed_expiry),
    ],
  }
  run_p_leg(sb.observed(body, ada(), spot, 1_700_099_900_000), claim_redeemer())
}

fn barrier_settle() -> PolicyDatum {
  settle_datum(two(), Barrier, ada(), barrier_strike)
}

fn payout_tag() -> Data {
  let tag: Data = sb.digest()
  tag
}

fn committed() -> PolicyDatum {
  PolicyDatum { ..barrier_settle(), payout_datum: Some(payout_tag()) }
}

test sv_settle_claim_of_a_staked_p_leg_rejected() {
  !claim_with_p_leg(fn(o) { Output { ..o, address: staked(position_hash, 5) } })
}

/// Spot 600,000 over a 500,000 strike: the policy is not in the money.
test sv_settle_claim_out_of_the_money_rejected() {
  !claim_on(barrier_settle(), 600_000, tf.pkh_output(tf.insured_pkh, 2 * slice))
}

test sv_settle_claim_payout_with_its_committed_datum_admitted() {
  claim_on(
    committed(),
    400_000,
    Output {
      ..tf.pkh_output(tf.insured_pkh, 2 * slice),
      datum: InlineDatum(payout_tag()),
    },
  )
}

test sv_settle_claim_payout_without_its_committed_datum_rejected() {
  !claim_on(committed(), 400_000, tf.pkh_output(tf.insured_pkh, 2 * slice))
}

test sv_settle_claim_under_another_pool_nft_rejected() {
  !claim_with_p_leg(
    fn(o) {
      Output {
        ..o,
        datum: InlineDatum(
          PolicyDatum { ..barrier_settle(), pool_nft: foreign_script },
        ),
      }
    },
  )
}

test sv_settle_claim_under_another_pool_script_rejected() {
  !claim_with_p_leg(
    fn(o) {
      Output {
        ..o,
        datum: InlineDatum(
          PolicyDatum { ..barrier_settle(), pool_script_hash: foreign_script },
        ),
      }
    },
  )
}

/// Every C marker burned, the P marker kept in the insured's output.
test sv_settle_claim_without_burning_the_p_marker_rejected() {
  let tx = claim_tx(two())
  !run_p_leg(
    Transaction {
      ..tx,
      mint: assets.from_asset(position_hash, c_name(), -2),
      outputs: list.concat(
        tx.outputs,
        [
          Output {
            ..tf.pkh_output(tf.insured_pkh, 2_000_000),
            value: assets.from_lovelace(2_000_000)
              |> assets.add(position_hash, sb.p_name(), 1),
          },
        ],
      ),
    },
    claim_redeemer(),
  )
}

// --- an index naming no output, and a Head beside a Claim --------------------

/// refund_at names no output: the refund is not paid to the payee.
test sv_settle_cancel_without_a_refund_output_rejected() fail {
  let tx = cancel_tx(two())
  let refund = sb.output_at(tx, 0)
  run_p_leg(
    set_output(
      tx,
      0,
      Output { ..refund, address: tf.pkh_addr(tf.attacker_pkh) },
    ),
    BuyerCancel { own_at: 0, refund_at: 9, returns_at: 1 },
  )
}

/// payout_at names no output: the Claim burns the markers and the coverage
/// goes to whoever built it.
test sv_settle_claim_without_a_payout_output_rejected() fail {
  run_p_leg(
    Transaction {
      ..claim_tx(two()),
      outputs: [tf.pkh_output(tf.attacker_pkh, 2 * slice)],
    },
    Claim { own_at: 0, payout_at: 1 },
  )
}

/// The returns block runs out after leg 0: leg 1's capital is paid to no one.
test sv_settle_expire_second_leg_without_a_return_rejected() fail {
  run_p_leg(
    Transaction {
      ..expire_tx(two()),
      outputs: [tf.pkh_output(tf.attacker_pkh, slice), return_output(0, slice)],
    },
    Expire { own_at: 0, returns_at: 1 },
  )
}

/// A lane Head spent under Claim beside its position's real Claim, own_at
/// naming the P-leg, so its beacon rides out.
test sv_settle_head_beside_a_claim_rejected() fail {
  let tx = claim_tx(two())
  spend_with(
    params(),
    claim_redeemer(),
    head_ref(),
    Transaction { ..tx, inputs: list.concat(tx.inputs, [head_input()]) },
  )
}

// --- an RH1 position claims on the triggered reading -------------------------

/// A three-leg RH1 Barrier Claim at strike 500_000, the observer resolving
/// the slot's own reading of `spot`.
fn rh1_claim(spot: Int) -> Bool {
  rh1_claim_on(
    tf.aegis_self_feed_input(sb.rh1, spot, 1_700_099_900_000, sb.feed_expiry),
  )
}

fn rh1_claim_on(feed: Input) -> Bool {
  let legs = legs_of(3)
  let d: Data = settle_datum(legs, Barrier, sb.rh1, barrier_strike)
  let body = Transaction {
    ..sb.settle_body(
      legs,
      d,
      claim_redeemer(),
      [tf.pkh_output(tf.insured_pkh, 3 * slice)],
    ),
    reference_inputs: [feed],
  }
  run_p_leg(
    tf.with_observer_attestation(body, observer, [(AegisSelf, sb.rh1)]),
    claim_redeemer(),
  )
}

test sv_settle_rh1_claims_at_the_triggered_value_admitted() {
  rh1_claim(100_000)
}

test sv_settle_rh1_alive_value_not_claimable_rejected() {
  !rh1_claim(1_000_000)
}

test sv_settle_rh1_zero_reading_refused() fail {
  rh1_claim(0)
}

/// A live spot over a zero twelve-hour low: the low's own gate refuses it.
test sv_settle_rh1_live_spot_over_a_zero_low_refused() fail {
  rh1_claim_on(
    tf.aegis_self_feed_input_full(
      sb.rh1,
      1_000_000,
      1_700_099_900_000,
      sb.feed_expiry,
      0,
      1_700_099_000_000,
    ),
  )
}

/// A zero spot under a live twelve-hour low: the spot's own gate refuses it.
test sv_settle_rh1_zero_spot_under_a_live_low_refused() fail {
  rh1_claim_on(
    tf.aegis_self_feed_input_full(
      sb.rh1,
      0,
      1_700_099_900_000,
      sb.feed_expiry,
      100_000,
      1_700_099_000_000,
    ),
  )
}

// --- the claim grace ---------------------------------------------------------
// settle_datum's position: start 1_700_090_000_000, expiry E = 1_700_200_000_000,
// strike 500_000, a one-hour claim wait. The grace G is the evidence horizon,
// trailing_low_window_ms + max_reading_validity_ms (48 h): a low dated at expiry
// is still the trailing low of a reading observed one window later, and that
// reading stays fresh for at most the validity cap.

const r57_expiry: Int = 1_700_200_000_000

const r57_start: Int = 1_700_090_000_000

fn r57_grace() -> Int {
  types.trailing_low_window_ms + types.max_reading_validity_ms
}

/// A reading observed at `observed_at` and fresh for 70 minutes after it.
fn r57_reading(
  value: Int,
  min_12h: Int,
  low_at: Int,
  observed_at: Int,
) -> oracle_types.Price {
  oracle_types.Price {
    value,
    observed_at,
    valid_until: observed_at + 4_200_000,
    min_price_12h: min_12h,
    low_observed_at: low_at,
    confidence_present: False,
  }
}

/// The two-leg Claim presented with `price` over [lower, lower + 5 min].
fn r57_claim(price: oracle_types.Price, lower: Int) -> Bool {
  let tx = claim_tx(two())
  run_p_leg(
    tf.with_forged_attestation(
      Transaction {
        ..tx,
        validity_range: tf.finite_range(lower, lower + 300_000),
        withdrawals: [],
        redeemers: list.drop(tx.redeemers, 1),
      },
      observer,
      AegisSelf,
      ada(),
      price,
    ),
    claim_redeemer(),
  )
}

/// The two-leg Expire over [lower, lower + 5 min].
fn r57_expire(lower: Int) -> Bool {
  let tx = expire_tx(two())
  run_p_leg(
    Transaction {
      ..tx,
      validity_range: tf.finite_range(lower, lower + 300_000),
    },
    expire_redeemer(),
  )
}

/// The keeper missed expiry by a minute; the undated print it read ten
/// minutes before expiry is still fresh.
test sv_settle_claim_after_expiry_on_an_in_term_print_admitted() {
  r57_claim(
    r57_reading(400_000, 400_000, 0, r57_expiry - 600_000),
    r57_expiry + 60_000,
  )
}

test sv_settle_claim_after_expiry_on_a_print_at_expiry_admitted() {
  r57_claim(r57_reading(400_000, 400_000, 0, r57_expiry), r57_expiry)
}

/// The barrier broke a millisecond after the cover ended.
test sv_settle_claim_after_expiry_on_a_post_expiry_print_rejected() {
  !r57_claim(
    r57_reading(400_000, 400_000, 0, r57_expiry + 1),
    r57_expiry + 60_000,
  )
}

/// The publisher was dark across expiry and came back six hours later: spot
/// has recovered, the trailing low dates the breach an hour before expiry.
test sv_settle_claim_after_expiry_on_an_in_term_low_admitted() {
  r57_claim(
    r57_reading(
      600_000,
      400_000,
      r57_expiry - 3_600_000,
      r57_expiry + 21_600_000,
    ),
    r57_expiry + 21_660_000,
  )
}

test sv_settle_claim_after_expiry_on_a_low_at_expiry_admitted() {
  r57_claim(
    r57_reading(600_000, 400_000, r57_expiry, r57_expiry + 21_600_000),
    r57_expiry + 21_660_000,
  )
}

test sv_settle_claim_after_expiry_on_a_post_expiry_low_rejected() {
  !r57_claim(
    r57_reading(600_000, 400_000, r57_expiry + 1, r57_expiry + 21_600_000),
    r57_expiry + 21_660_000,
  )
}

/// The last instant the evidence horizon allows: a low dated at expiry on a
/// reading observed a trailing window later, valid for the whole validity cap,
/// claimed in its last five minutes.
test sv_settle_claim_at_the_end_of_the_claim_grace_admitted() {
  let price = oracle_types.Price {
    ..r57_reading(
      600_000,
      400_000,
      r57_expiry,
      r57_expiry + types.trailing_low_window_ms,
    ),
    valid_until: r57_expiry + r57_grace(),
  }
  r57_claim(price, r57_expiry + r57_grace() - 300_000)
}

/// A minute past the horizon: the reading that would carry the claim is
/// observed a minute later, so the oldest low it may date is a minute after
/// expiry.
test sv_settle_claim_after_the_claim_grace_rejected() {
  let observed_at = r57_expiry + types.trailing_low_window_ms + 60_000
  let price = oracle_types.Price {
    ..r57_reading(
      600_000,
      400_000,
      observed_at - types.trailing_low_window_ms,
      observed_at,
    ),
    valid_until: observed_at + types.max_reading_validity_ms,
  }
  !r57_claim(price, r57_expiry + r57_grace() + 1)
}

/// Spot still under the strike, the reading's dated low before the start: the
/// policy was born broken.
test sv_settle_claim_on_a_dated_pre_start_low_with_spot_under_rejected() {
  !r57_claim(
    r57_reading(450_000, 400_000, r57_start - 1, 1_700_099_900_000),
    1_700_100_000_000,
  )
}

test sv_settle_claim_on_a_dated_low_at_the_start_admitted() {
  r57_claim(
    r57_reading(600_000, 400_000, r57_start, 1_700_099_900_000),
    1_700_100_000_000,
  )
}

test sv_settle_claim_on_a_dated_low_at_the_strike_admitted() {
  r57_claim(
    r57_reading(600_000, barrier_strike, 1_700_099_000_000, 1_700_099_900_000),
    1_700_100_000_000,
  )
}

test sv_settle_claim_on_a_dated_low_over_the_strike_rejected() {
  !r57_claim(
    r57_reading(
      600_000,
      barrier_strike + 1,
      1_700_099_000_000,
      1_700_099_900_000,
    ),
    1_700_100_000_000,
  )
}

test sv_settle_claim_with_spot_at_the_strike_admitted() {
  r57_claim(
    r57_reading(barrier_strike, barrier_strike, 0, 1_700_099_900_000),
    1_700_100_000_000,
  )
}

test sv_settle_claim_at_the_end_of_the_wait_admitted() {
  r57_claim(
    r57_reading(400_000, 400_000, 0, r57_start + 3_600_000),
    r57_start + 3_600_000,
  )
}

test sv_settle_claim_inside_the_wait_rejected() {
  !r57_claim(
    r57_reading(400_000, 400_000, 0, r57_start + 3_599_999),
    r57_start + 3_599_999,
  )
}

/// The claim's range opens before the reading it rests on was observed.
test sv_settle_claim_before_its_reading_rejected() {
  !r57_claim(
    r57_reading(400_000, 400_000, 0, 1_700_100_000_001),
    1_700_100_000_000,
  )
}

/// An undated print under the strike observed a millisecond before the start,
/// still fresh when the wait ends: the breach predates the cover.
test sv_settle_claim_on_an_undated_pre_start_print_rejected() {
  !r57_claim(
    r57_reading(400_000, 400_000, 0, r57_start - 1),
    r57_start + 3_600_000,
  )
}

test sv_settle_claim_on_an_undated_print_at_the_start_admitted() {
  r57_claim(r57_reading(400_000, 400_000, 0, r57_start), r57_start + 3_600_000)
}

test sv_settle_expire_inside_the_claim_grace_rejected() {
  !r57_expire(r57_expiry + 1)
}

/// Expire opens strictly after the grace: at its last instant a claim on a
/// low dated at expiry can still land.
test sv_settle_expire_at_the_end_of_the_claim_grace_rejected() {
  !r57_expire(r57_expiry + r57_grace())
}

test sv_settle_expire_just_after_the_claim_grace_admitted() {
  r57_expire(r57_expiry + r57_grace() + 1)
}

/// On every honest reading of a pre-expiry Claim (the low no later than the
/// spot's own observation, a dated low no later than the reading, the spot
/// observed between start and expiry), the evidence the position states equals
/// the shared barrier_touched, over every ordering of spot, low, strike, start
/// and the low's date.
test sv_settle_claim_gates_restated_equal() {
  let prices = [0, 1, 2]
  let lows = [0, 1, 2, 3]
  let starts = [1, 2]
  let e = 3
  list.all(
    prices,
    fn(v) {
      list.all(
        prices,
        fn(m) {
          list.all(
            prices,
            fn(k) {
              list.all(
                lows,
                fn(low) {
                  list.all(
                    starts,
                    fn(s) {
                      let stated = or {
                        and {
                          v <= k,
                          low <= 0,
                        },
                        and {
                          m <= k,
                          low >= s,
                          low <= e,
                        },
                      }
                      m > v || stated == barrier_touched(v, m, low, k, s)
                    },
                  )
                },
              )
            },
          )
        },
      )
    },
  )
}

// ---------------------------------------------------------------------------
// Generation 3: the table read, the Treasury donation, and the USDCx vector.
// ---------------------------------------------------------------------------

fn run_lifted(tx: Transaction) -> Bool {
  spend_with(params(), r1(), sb.head_ref(), tx)
}

fn lifted() -> Transaction {
  lift(tx1(), r1())
}

/// The one-leg sale lifted, its table input (the last reference input)
/// replaced by `f` of itself.
fn with_table_input(f: fn(Input) -> Input) -> Bool {
  let tx = lifted()
  let n = list.length(tx.reference_inputs)
  expect Some(t) = list.at(tx.reference_inputs, n - 1)
  run_lifted(
    Transaction {
      ..tx,
      reference_inputs: list.concat(
        list.take(tx.reference_inputs, n - 1),
        [f(t)],
      ),
    },
  )
}

fn table_moved_to(a: Address) -> fn(Input) -> Input {
  fn(t) { Input { ..t, output: Output { ..t.output, address: a } } }
}

// --- the governed table ------------------------------------------------------

test g3_sale_table_at_its_script_admitted() {
  with_table_input(fn(t) { t })
}

/// The table's script under a staking part: the payment credential is the
/// table's.
test g3_sale_table_at_its_script_staked_admitted() {
  with_table_input(table_moved_to(staked(tg.table_hash, 1)))
}

test g3_sale_table_token_at_a_key_address_rejected() {
  !with_table_input(table_moved_to(Address(VerificationKey(owner_of(9)), None)))
}

test g3_sale_table_token_at_another_script_rejected() {
  !with_table_input(table_moved_to(Address(Script(foreign_script), None)))
}

/// The table's rows at its script under a token of another name: no table is
/// read.
test g3_sale_table_under_a_look_alike_token_rejected() fail {
  with_table_input(
    fn(t) {
      Input {
        ..t,
        output: Output {
          ..t.output,
          value: assets.from_lovelace(5_000_000)
            |> assets.add(tg.table_policy, "AEGIS_BOOK_TABLF", 1),
        },
      }
    },
  )
}

test g3_sale_without_the_table_rejected() fail {
  run_lifted(
    Transaction {
      ..tx1(),
      treasury_donation: Some(tg.donation(sb.slice_premium)),
    },
  )
}

/// The sale's row only in the pending update: a sale reads the active rows.
test g3_sale_row_only_pending_rejected() {
  let tx = Transaction {
    ..tx1(),
    treasury_donation: Some(tg.donation(sb.slice_premium)),
  }
  !run_lifted(
    tg.with_table(
      tx,
      BookTable {
        epoch: 0,
        rows: [],
        pending: Some(
          PendingRows { rows: list.map(sb.table(), tg.row), effective_after: 0 },
        ),
      },
    ),
  )
}

/// A two-row table: an offer may list at most two feeds.
test g3_sale_room_is_the_table_read() {
  let rows = [FeedEntry(btc(), 0), FeedEntry(ada(), 0)]
  let s2 = with_offer(OfferDatum { ..offer(0), feeds: [btc(), ada()] })
  let s3 = with_offer(OfferDatum { ..offer(0), feeds: [btc(), iusd, ada()] })
  and {
    spend_with(
      params(),
      r1(),
      sb.head_ref(),
      lift_on(sb.sale_tx(s2), r1(), rows),
    ),
    !spend_with(
      params(),
      r1(),
      sb.head_ref(),
      lift_on(sb.sale_tx(s3), r1(), rows),
    ),
  }
}

// --- the Treasury donation ---------------------------------------------------

test g3_sale_without_the_donation_rejected() {
  !run_lifted(Transaction { ..lifted(), treasury_donation: None })
}

test g3_sale_donation_one_lovelace_short_rejected() {
  !run_lifted(
    Transaction {
      ..lifted(),
      treasury_donation: Some(tg.donation(sb.slice_premium) - 1),
    },
  )
}

/// 4_000_001 x 50 / 10_000 rounds up to 20_001; 20_000 is short.
test g3_sale_donation_rounded_up_admitted() {
  let s = sale_of([LegSpec(0, slice, 4_000_001)])
  let r = underwrite(s)
  let tx = lift(sb.sale_tx(s), r)
  and {
    tx.treasury_donation == Some(20_001),
    spend_with(params(), r, sb.head_ref(), tx),
    !spend_with(
      params(),
      r,
      sb.head_ref(),
      Transaction { ..tx, treasury_donation: Some(20_000) },
    ),
  }
}

fn accrued(o: Output) -> Bool {
  let tx = lifted()
  run_lifted(
    Transaction {
      ..tx,
      treasury_donation: None,
      outputs: list.concat(tx.outputs, [o]),
    },
  )
}

test g3_sale_donation_through_the_accrual_output_admitted() {
  accrued(tg.accrual_output(tg.donation(sb.slice_premium)))
}

test g3_sale_accrual_output_one_lovelace_short_rejected() {
  !accrued(tg.accrual_output(tg.donation(sb.slice_premium) - 1))
}

test g3_sale_accrual_output_without_the_digest_rejected() {
  !accrued(
    Output {
      ..tg.accrual_output(tg.donation(sb.slice_premium)),
      datum: InlineDatum(sb.p_name()),
    },
  )
}

test g3_sale_accrual_output_staked_rejected() {
  !accrued(
    Output {
      ..tg.accrual_output(tg.donation(sb.slice_premium)),
      address: staked(tg.accrual_hash, 1),
    },
  )
}

test g3_sale_accrual_output_at_another_script_rejected() {
  !accrued(
    Output {
      ..tg.accrual_output(tg.donation(sb.slice_premium)),
      address: Address(Script(foreign_script), None),
    },
  )
}

// --- the receipt pin under the ADA vector --------------------------------------------------

fn pinned() -> Data {
  let d: Data = ReceiptPin { policy: tg.qusdcx_i().policy, name: #"" }
  d
}

/// The ADA vector compiles no rate source, so a pinned sale names none.
test g3_ada_vector_refuses_a_pinned_sale() fail {
  with_pd(PolicyDatum { ..barrier_pd(), extension: Some(pinned()) })
}

// --- the vector's floors and leg bound ------------------------------------------------------

fn sells_under(p: PositionParams, s: sb.Sale) -> Bool {
  let r = underwrite(s)
  spend_with(p, r, sb.head_ref(), lift(sb.sale_tx(s), r))
}

test g3_sale_max_legs_is_the_vector_s() {
  let p = PositionParams { ..params(), max_legs: 3 }
  sells_under(p, barrier_sale(3)) && !sells_under(p, barrier_sale(4))
}

test g3_sale_min_leg_coverage_is_the_vector_s() {
  !sells_under(
    PositionParams { ..params(), min_leg_coverage: slice + 1 },
    one(),
  )
}

test g3_sale_min_leg_premium_is_the_vector_s() {
  !sells_under(
    PositionParams { ..params(), min_leg_premium: sb.slice_premium + 1 },
    one(),
  )
}

test g3_sale_min_premium_is_the_vector_s() {
  !sells_under(
    PositionParams { ..params(), min_premium: sb.slice_premium + 1 },
    one(),
  )
}

// --- the USDCx vector: a sale ------------------------------------------------------------------

fn usdcx_run(tx: Transaction, r: PositionRedeemer) -> Bool {
  spend_with(usdcx_params(), r, sb.head_ref(), tx)
}

/// The sale in USDCx, its own ADA/USD reading the FX reading.
fn usdcx_tx(s: sb.Sale) -> Transaction {
  tg.usdcx_sale(sb.sale_tx(s), underwrite(s), s.spot)
}

fn usdcx_sells(s: sb.Sale) -> Bool {
  usdcx_run(usdcx_tx(s), underwrite(s))
}

test g3_usdcx_sale_admitted() {
  usdcx_sells(one())
}

test g3_usdcx_sale_of_three_legs_admitted() {
  usdcx_sells(barrier_sale(3))
}

/// The generation-2 sale, every value in lovelace, under the USDCx vector.
test g3_usdcx_vector_refuses_a_lovelace_sale() {
  !usdcx_run(lift_on(tx1(), r1(), tg.usdcx_table()), r1())
}

/// The USDCx sale under the ADA vector.
test g3_ada_vector_refuses_a_usdcx_sale() {
  !run_lifted(usdcx_tx(one()))
}

fn fx_reading(fx: Int) -> oracle_types.Price {
  sb.reading(fx, 1_700_099_900_000)
}

fn usdt_sale() -> sb.Sale {
  sale_on(usdt(), 1)
}

/// The USDT Depeg sale in USDCx, the observer attesting ADA/USD at `price`
/// beside it.
fn usdt_tx(price: oracle_types.Price) -> Transaction {
  let s = usdt_sale()
  tg.usdcx_sale(
    tg.also_observed(sb.sale_tx(s), ada(), price),
    underwrite(s),
    price.value,
  )
}

fn usdt_sells(tx: Transaction) -> Bool {
  usdcx_run(tx, underwrite(usdt_sale()))
}

test g3_usdcx_sale_on_usdt_with_the_ada_reading_admitted() {
  usdt_sells(usdt_tx(fx_reading(250_000)))
}

test g3_usdcx_sale_on_usdt_without_the_ada_reading_rejected() fail {
  let s = usdt_sale()
  usdt_sells(tg.usdcx_sale(sb.sale_tx(s), underwrite(s), 250_000))
}

test g3_usdcx_sale_on_an_expired_ada_reading_rejected() {
  !usdt_sells(
    usdt_tx(
      oracle_types.Price { ..fx_reading(250_000), valid_until: tx_upper - 1 },
    ),
  )
}

// --- the ADA/USD reading: every conjunct of reading_fresh --------------------------------

/// The USDT sale on the ADA/USD reading `edit` makes of the default one, its
/// donation converted at that reading.
fn fx_sells(edit: fn(oracle_types.Price) -> oracle_types.Price) -> Bool {
  usdt_sells(usdt_tx(edit(fx_reading(250_000))))
}

fn fx_low_at(at: Int) -> fn(oracle_types.Price) -> oracle_types.Price {
  fn(p) { oracle_types.Price { ..p, low_observed_at: at } }
}

fn fx_observed_at(at: Int) -> fn(oracle_types.Price) -> oracle_types.Price {
  fn(p) { oracle_types.Price { ..p, observed_at: at } }
}

fn fx_valid_until(at: Int) -> fn(oracle_types.Price) -> oracle_types.Price {
  fn(p) { oracle_types.Price { ..p, valid_until: at } }
}

fn fx_observed() -> Int {
  fx_reading(250_000).observed_at
}

fn sale_lower() -> Int {
  get_lower_bound(tx1().validity_range)
}

test g3_usdcx_ada_reading_low_at_its_observation_admitted() {
  fx_sells(fx_low_at(fx_observed()))
}

test g3_usdcx_ada_reading_low_after_its_observation_rejected() {
  !fx_sells(fx_low_at(fx_observed() + 1))
}

test g3_usdcx_ada_reading_low_at_the_window_start_admitted() {
  fx_sells(fx_low_at(fx_observed() - types.trailing_low_window_ms))
}

test g3_usdcx_ada_reading_low_before_the_window_rejected() {
  !fx_sells(fx_low_at(fx_observed() - types.trailing_low_window_ms - 1))
}

test g3_usdcx_ada_reading_observed_at_the_lower_bound_admitted() {
  fx_sells(fx_observed_at(sale_lower()))
}

test g3_usdcx_ada_reading_observed_after_the_lower_bound_rejected() {
  !fx_sells(fx_observed_at(sale_lower() + 1))
}

test g3_usdcx_ada_reading_valid_until_the_upper_bound_admitted() {
  fx_sells(fx_valid_until(tx_upper))
}

test g3_usdcx_ada_reading_valid_for_two_hours_admitted() {
  fx_sells(fx_valid_until(fx_observed() + types.max_reading_validity_ms))
}

test g3_usdcx_ada_reading_valid_over_two_hours_rejected() {
  !fx_sells(fx_valid_until(fx_observed() + types.max_reading_validity_ms + 1))
}

/// The USDC/USD reading attested where the ADA/USD reading belongs, at the
/// sale's own reading and with the donation converted at it: no ADA/USD
/// reading is attested, so the sale aborts.
test g3_usdcx_ada_reading_replaced_by_usdc_rejected() fail {
  let s = usdt_sale()
  usdt_sells(
    tg.usdcx_sale(
      tg.also_observed(
        sb.sale_tx(s),
        usdc(),
        sb.reading(s.spot, s.observed_at),
      ),
      underwrite(s),
      s.spot,
    ),
  )
}

/// No donation is enough at a zero reading: the sale carries what a reading
/// of a millionth of a USD per ADA would owe.
test g3_usdcx_sale_on_a_zero_ada_reading_rejected() {
  let s = usdt_sale()
  !usdt_sells(
    tg.usdcx_sale(
      tg.also_observed(sb.sale_tx(s), ada(), fx_reading(0)),
      underwrite(s),
      1,
    ),
  )
}

/// 4 USDCx at 50 bps is 0.02 USD, 80_000 lovelace at 0.25 USD per ADA.
test g3_usdcx_donation_at_the_reading_admitted() {
  let tx = usdt_tx(fx_reading(250_000))
  tx.treasury_donation == Some(80_000) && usdt_sells(tx)
}

test g3_usdcx_donation_one_lovelace_short_rejected() {
  let tx = usdt_tx(fx_reading(250_000))
  !usdt_sells(Transaction { ..tx, treasury_donation: Some(79_999) })
}

/// At 0.001 USD per ADA the donation is 20 ADA; an accrual output carrying it
/// as USDCx beside 2 ADA is short.
test g3_usdcx_accrual_output_in_usdcx_rejected() {
  let tx = usdt_tx(fx_reading(1_000))
  let in_usdcx = Output {
    ..tg.accrual_output(2_000_000),
    value: assets.from_lovelace(2_000_000)
      |> assets.add(tg.usdcx_policy, tg.usdcx_name, 20_000_000),
  }
  let paying = fn(o) {
    Transaction {
      ..tx,
      treasury_donation: None,
      outputs: list.concat(tx.outputs, [o]),
    }
  }
  and {
    tx.treasury_donation == Some(20_000_000),
    usdt_sells(paying(tg.accrual_output(20_000_000))),
    !usdt_sells(paying(in_usdcx)),
  }
}

test g3_usdcx_sale_on_a_usdc_depeg_row_rejected() {
  let s = sale_on(usdc(), 1)
  !usdcx_run(
    tg.usdcx_sale(
      tg.also_observed(sb.sale_tx(s), ada(), fx_reading(250_000)),
      underwrite(s),
      250_000,
    ),
    underwrite(s),
  )
}

// --- the USDCx vector: legs, offers, continuations, fee ---------------------------------------

/// The one-leg USDCx sale with output `at` re-valued by `f`.
fn usdcx_output(at: Int, f: fn(assets.Value) -> assets.Value) -> Bool {
  usdcx_run(revalued(usdcx_tx(one()), at, f), r1())
}

/// The one-leg USDCx sale with its offer (input 1) re-valued by `f`.
fn usdcx_offer(f: fn(assets.Value) -> assets.Value) -> Bool {
  let tx = usdcx_tx(one())
  usdcx_run(set_input(tx, 1, input_valued(input_at(tx, 1), f)), r1())
}

fn input_valued(i: Input, f: fn(assets.Value) -> assets.Value) -> Input {
  Input { ..i, output: Output { ..i.output, value: f(i.output.value) } }
}

fn lovelace(q: Int) -> fn(assets.Value) -> assets.Value {
  fn(v) { assets.add(v, #"", #"", q) }
}

fn usdcx(q: Int) -> fn(assets.Value) -> assets.Value {
  fn(v) { assets.add(v, tg.usdcx_policy, tg.usdcx_name, q) }
}

fn token(policy: ByteArray, name: ByteArray) -> fn(assets.Value) -> assets.Value {
  fn(v) { assets.add(v, policy, name, 1) }
}

/// The value with all of its USDCx moved to (policy, name).
fn unit_as(
  policy: ByteArray,
  name: ByteArray,
) -> fn(assets.Value) -> assets.Value {
  fn(v) {
    let q = assets.quantity_of(v, tg.usdcx_policy, tg.usdcx_name)
    assets.add(v, tg.usdcx_policy, tg.usdcx_name, -q)
      |> assets.add(policy, name, q)
  }
}

const look_alike_name: ByteArray = #"5553444379"

test g3_usdcx_leg_carrier_one_lovelace_short_rejected() {
  !usdcx_output(2, lovelace(-1))
}

test g3_usdcx_leg_carrier_one_lovelace_over_rejected() {
  !usdcx_output(2, lovelace(1))
}

test g3_usdcx_leg_one_unit_short_rejected() {
  !usdcx_output(2, usdcx(-1))
}

test g3_usdcx_leg_in_lovelace_rejected() {
  !usdcx_output(2, unit_as(#"", #""))
}

test g3_usdcx_leg_in_a_look_alike_name_rejected() {
  !usdcx_output(2, unit_as(tg.usdcx_policy, look_alike_name))
}

test g3_usdcx_leg_in_a_look_alike_policy_rejected() {
  !usdcx_output(2, unit_as(foreign_script, tg.usdcx_name))
}

test g3_usdcx_leg_holding_a_receipt_rejected() {
  !usdcx_output(2, token(tg.qusdcx_i().policy, #""))
}

test g3_usdcx_continuation_with_more_lovelace_admitted() {
  usdcx_output(3, lovelace(1))
}

test g3_usdcx_continuation_one_lovelace_short_rejected() {
  !usdcx_output(3, lovelace(-1))
}

test g3_usdcx_continuation_one_unit_short_rejected() {
  !usdcx_output(3, usdcx(-1))
}

test g3_usdcx_continuation_one_unit_over_rejected() {
  !usdcx_output(3, usdcx(1))
}

test g3_usdcx_continuation_with_a_stray_token_rejected() {
  !usdcx_output(3, token(foreign_script, #"01"))
}

/// The one-leg sale `tx` under `p` with its offer (input 1) and its
/// continuation (output 3) both re-valued by `f`: the continuation keeps
/// exactly what `f` adds, so only the offer's own rule can refuse it.
fn offer_and_continuation(
  p: PositionParams,
  tx: Transaction,
  f: fn(assets.Value) -> assets.Value,
) -> Bool {
  let tx = revalued(tx, 3, f)
  let offer = input_valued(input_at(tx, 1), f)
  spend_with(p, r1(), sb.head_ref(), set_input(tx, 1, offer))
}

test g3_usdcx_offer_holding_a_receipt_rejected() {
  !offer_and_continuation(
    usdcx_params(),
    usdcx_tx(one()),
    token(tg.qusdcx_i().policy, #""),
  )
}

test g3_usdcx_offer_holding_a_stray_token_rejected() {
  !offer_and_continuation(
    usdcx_params(),
    usdcx_tx(one()),
    token(foreign_script, #"01"),
  )
}

test g3_ada_offer_holding_a_receipt_rejected() {
  !offer_and_continuation(params(), lifted(), token(tg.qusdcx_i().policy, #""))
}

test g3_ada_offer_holding_a_stray_token_rejected() {
  !offer_and_continuation(params(), lifted(), token(foreign_script, #"01"))
}

test g3_usdcx_offer_short_of_the_carrier_rejected() {
  !usdcx_offer(lovelace(tg.leg_carrier - tg.offer_ada - 1))
}

/// The offer with `v`, its continuation dropped and the fee at output 3.
fn usdcx_offer_spent(v: assets.Value) -> Bool {
  let tx = usdcx_tx(one())
  usdcx_run(
    sb.drop_output(
      set_input(tx, 1, input_valued(input_at(tx, 1), fn(_) { v })),
      3,
    ),
    sb.underwrite_at(one(), 99, 3),
  )
}

/// An offer holding exactly the fill's USDCx and its carrier: nothing is left,
/// so no continuation follows.
test g3_usdcx_offer_filled_whole_admitted() {
  usdcx_offer_spent(
    assets.from_lovelace(tg.leg_carrier)
      |> assets.add(tg.usdcx_policy, tg.usdcx_name, slice - sb.slice_premium),
  )
}

/// The fill's USDCx exactly, its lovelace over the carrier: the lovelace left
/// needs a continuation.
test g3_usdcx_offer_lovelace_left_without_a_continuation_rejected() fail {
  usdcx_offer_spent(
    assets.from_lovelace(tg.offer_ada)
      |> assets.add(tg.usdcx_policy, tg.usdcx_name, slice - sb.slice_premium),
  )
}

test g3_usdcx_fee_in_lovelace_rejected() {
  !usdcx_output(4, unit_as(#"", #""))
}

test g3_usdcx_fee_one_unit_short_rejected() {
  !usdcx_output(4, usdcx(-1))
}

test g3_usdcx_fee_in_the_unit_admitted() {
  usdcx_output(4, unit_as(tg.usdcx_policy, tg.usdcx_name))
}

test g3_usdcx_fee_in_a_look_alike_name_rejected() {
  !usdcx_output(4, unit_as(tg.usdcx_policy, look_alike_name))
}

test g3_usdcx_fee_in_a_look_alike_policy_rejected() {
  !usdcx_output(4, unit_as(foreign_script, tg.usdcx_name))
}

test g3_usdcx_offer_capital_in_the_unit_admitted() {
  usdcx_offer(unit_as(tg.usdcx_policy, tg.usdcx_name))
}

test g3_usdcx_offer_capital_in_a_look_alike_name_rejected() {
  !usdcx_offer(unit_as(tg.usdcx_policy, look_alike_name))
}

test g3_usdcx_offer_capital_in_a_look_alike_policy_rejected() {
  !usdcx_offer(unit_as(foreign_script, tg.usdcx_name))
}

/// The one-leg USDCx sale whose offer holds `u` USDCx beside its lovelace,
/// its continuation keeping the lovelace over the leg's carrier.
fn usdcx_offer_holding(u: Int) -> Bool {
  let tx = usdcx_tx(one())
  let offer = input_valued(
    input_at(tx, 1),
    fn(_) {
      assets.from_lovelace(tg.offer_ada)
        |> assets.add(tg.usdcx_policy, tg.usdcx_name, u)
    },
  )
  usdcx_run(
    revalued(
      set_input(tx, 1, offer),
      3,
      fn(_) { assets.from_lovelace(tg.offer_ada - tg.leg_carrier) },
    ),
    r1(),
  )
}

test g3_usdcx_offer_exactly_the_fill_admitted() {
  usdcx_offer_holding(slice - sb.slice_premium)
}

test g3_usdcx_offer_one_unit_short_of_the_fill_rejected() {
  !usdcx_offer_holding(slice - sb.slice_premium - 1)
}

// --- the USDCx vector: settlement ----------------------------------------------------------------

fn usdcx_settles(tx: Transaction, r: PositionRedeemer) -> Bool {
  spend_with(usdcx_params(), r, p_leg_ref(), tx)
}

fn usdcx_claim() -> Transaction {
  tg.usdcx_settlement(claim_tx(two()), [2 * tg.leg_carrier])
}

fn usdcx_expire() -> Transaction {
  tg.usdcx_settlement(expire_tx(two()), [tg.leg_carrier, tg.leg_carrier])
}

fn usdcx_cancel() -> Transaction {
  tg.usdcx_settlement(
    cancel_tx(two()),
    [tg.refund_ada, tg.leg_carrier, tg.leg_carrier],
  )
}

fn revalued(
  tx: Transaction,
  at: Int,
  f: fn(assets.Value) -> assets.Value,
) -> Transaction {
  let o = output_at(tx, at)
  set_output(tx, at, Output { ..o, value: f(o.value) })
}

test g3_usdcx_claim_admitted() {
  usdcx_settles(usdcx_claim(), claim_redeemer())
}

test g3_usdcx_claim_one_unit_short_rejected() {
  !usdcx_settles(revalued(usdcx_claim(), 0, usdcx(-1)), claim_redeemer())
}

test g3_usdcx_claim_one_carrier_lovelace_short_rejected() {
  !usdcx_settles(revalued(usdcx_claim(), 0, lovelace(-1)), claim_redeemer())
}

/// The legs in USDCx, the payout their coverage in lovelace.
test g3_usdcx_claim_in_lovelace_rejected() {
  !usdcx_settles(tg.usdcx_settlement(claim_tx(two()), []), claim_redeemer())
}

test g3_usdcx_claim_payout_in_the_unit_admitted() {
  usdcx_settles(
    revalued(usdcx_claim(), 0, unit_as(tg.usdcx_policy, tg.usdcx_name)),
    claim_redeemer(),
  )
}

test g3_usdcx_claim_payout_in_a_look_alike_name_rejected() {
  !usdcx_settles(
    revalued(usdcx_claim(), 0, unit_as(tg.usdcx_policy, look_alike_name)),
    claim_redeemer(),
  )
}

test g3_usdcx_claim_payout_in_a_look_alike_policy_rejected() {
  !usdcx_settles(
    revalued(usdcx_claim(), 0, unit_as(foreign_script, tg.usdcx_name)),
    claim_redeemer(),
  )
}

test g3_ada_vector_refuses_a_usdcx_claim() {
  !run_p_leg(usdcx_claim(), claim_redeemer())
}

test g3_usdcx_expire_admitted() {
  usdcx_settles(usdcx_expire(), expire_redeemer())
}

test g3_usdcx_expire_return_with_more_lovelace_admitted() {
  usdcx_settles(revalued(usdcx_expire(), 1, lovelace(1)), expire_redeemer())
}

test g3_usdcx_expire_return_one_unit_short_rejected() {
  !usdcx_settles(revalued(usdcx_expire(), 1, usdcx(-1)), expire_redeemer())
}

test g3_usdcx_expire_return_one_unit_over_rejected() {
  !usdcx_settles(revalued(usdcx_expire(), 1, usdcx(1)), expire_redeemer())
}

test g3_usdcx_expire_return_short_of_the_carrier_rejected() {
  !usdcx_settles(revalued(usdcx_expire(), 0, lovelace(-1)), expire_redeemer())
}

test g3_usdcx_expire_return_with_a_stray_token_rejected() {
  !usdcx_settles(
    revalued(usdcx_expire(), 0, token(foreign_script, #"01")),
    expire_redeemer(),
  )
}

/// A return carrying a token its leg did not hold: returns hold tokens
/// exactly.
test g3_expire_return_carrying_a_token_rejected() {
  !run_p_leg(
    revalued(expire_tx(two()), 0, token(foreign_script, #"01")),
    expire_redeemer(),
  )
}

test g3_cancel_return_carrying_a_token_rejected() {
  !run_p_leg(
    revalued(cancel_tx(two()), 1, token(foreign_script, #"01")),
    cancel_redeemer(),
  )
}

test g3_usdcx_cancel_admitted() {
  usdcx_settles(usdcx_cancel(), cancel_redeemer())
}

test g3_usdcx_cancel_refund_one_unit_short_rejected() {
  !usdcx_settles(revalued(usdcx_cancel(), 0, usdcx(-1)), cancel_redeemer())
}

/// The refund paid in lovelace, the returns in USDCx.
test g3_usdcx_cancel_refund_in_lovelace_rejected() {
  !usdcx_settles(
    set_output(usdcx_cancel(), 0, output_at(cancel_tx(two()), 0)),
    cancel_redeemer(),
  )
}

test g3_usdcx_cancel_refund_in_the_unit_admitted() {
  usdcx_settles(
    revalued(usdcx_cancel(), 0, unit_as(tg.usdcx_policy, tg.usdcx_name)),
    cancel_redeemer(),
  )
}

test g3_usdcx_cancel_refund_in_a_look_alike_name_rejected() {
  !usdcx_settles(
    revalued(usdcx_cancel(), 0, unit_as(tg.usdcx_policy, look_alike_name)),
    cancel_redeemer(),
  )
}

test g3_usdcx_cancel_refund_in_a_look_alike_policy_rejected() {
  !usdcx_settles(
    revalued(usdcx_cancel(), 0, unit_as(foreign_script, tg.usdcx_name)),
    cancel_redeemer(),
  )
}

test g3_usdcx_cancel_return_keeping_the_refund_rejected() {
  !usdcx_settles(
    revalued(usdcx_cancel(), 1, usdcx(calculate_refund(sb.slice_premium))),
    cancel_redeemer(),
  )
}

// ---------------------------------------------------------------------------
// Receipts (USDCx spec 3.3, 3.4, 8): a pinned sale, its legs, its offers, the
// MarketState it reads, and the settlements of a pinned position.
// ---------------------------------------------------------------------------

/// qUSDCx-i, the isolated sUSDr-USDCx market's receipt.
fn qi() -> ByteArray {
  tg.qusdcx_i().policy
}

/// Ada-USDCx's receipt: a market of the same isolated shape, compiled into no
/// rate source.
const ada_usdcx_receipt: ByteArray =
  #"99f6e407a28375499cc40632905f4c21749a83fc1e071dc7f2f58fab"

fn qi_q(q: Int) -> fn(assets.Value) -> assets.Value {
  fn(v) { assets.add(v, qi(), #"", q) }
}

/// `s` with `pd` opting into (policy, "").
fn pin_sale(s: sb.Sale, pd: PolicyDatum, policy: ByteArray) -> sb.Sale {
  sb.Sale { ..s, pd: tg.pinned(pd, policy, #"") }
}

/// The one-leg ADA/USD Barrier sale under the qUSDCx-i pin.
fn rsale() -> sb.Sale {
  pin_sale(one(), barrier_pd(), qi())
}

/// The USDCx transaction of `s`, each leg `short` of its coverage in `q`
/// receipts of (policy, ""), reading the table `t` and the MarketState `state`.
fn rtx_of(
  s: sb.Sale,
  policy: ByteArray,
  short: Int,
  q: Int,
  t: BookTable,
  state: Input,
) -> Transaction {
  tg.with_receipts(usdcx_tx(s), policy, #"", short, q, t, state)
}

/// The isolated market's MarketState at 6dbe310a…#1.
fn live() -> Input {
  tg.market_state(tg.market_fields())
}

/// The USDCx table, its ADA/USD Barrier row listing qUSDCx-i at genesis.
fn listed() -> BookTable {
  tg.listing(ada(), g3_table.receipt())
}

/// The pinned one-leg sale: its leg holds 30 USDCx and the exact ceiling of
/// qUSDCx-i for the other 10 at the live rate.
fn rtx() -> Transaction {
  rtx_of(rsale(), qi(), tg.receipt_short, tg.leg_receipts, listed(), live())
}

/// The pinned sale judged by the Head and by the USDCx Liqwid observer.
fn rsells(tx: Transaction) -> Bool {
  usdcx_run(tx, r1()) && usdcx_observes(tx)
}

/// The pinned sale `s` as `tx`, judged by the Head and the observer.
fn rsells_as(s: sb.Sale, tx: Transaction) -> Bool {
  usdcx_run(tx, underwrite(s)) && usdcx_observes(tx)
}

/// The USDCx vector's Liqwid observer on the check `tx` carries for it.
fn usdcx_observes(tx: Transaction) -> Bool {
  let p = usdcx_params()
  expect Some(raw) =
    pairs.get_first(
      tx.redeemers,
      transaction.Withdraw(Script(tg.liqwid_hash)),
    )
  expect check: LiqwidCheck = raw
  observes(
    [tg.qusdcx_i()],
    p.plain_floor,
    p.table_policy,
    p.table_name,
    p.unit_policy,
    p.unit_name,
    check,
    tg.owned(tx),
  )
}

/// `tx` with no Liqwid observer.
fn unobserved(tx: Transaction) -> Transaction {
  Transaction {
    ..tx,
    withdrawals: pairs.delete_all(tx.withdrawals, Script(tg.liqwid_hash)),
    redeemers: pairs.delete_all(
      tx.redeemers,
      transaction.Withdraw(Script(tg.liqwid_hash)),
    ),
  }
}

/// `tx` with its Liqwid observer replaced by `observer` on a check naming
/// `position` and output `at`.
fn reobserved(
  tx: Transaction,
  observer: ByteArray,
  position: ByteArray,
  at: Int,
) -> Transaction {
  tg.observed_by(unobserved(tx), observer, position, at)
}

/// A script that is not the vector's Liqwid observer.
const look_alike: ByteArray =
  #"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f"

test g3_receipt_sale_reobserved_as_built_admitted() {
  rsells(reobserved(rtx(), tg.liqwid_hash, position_hash, 1))
}

test g3_receipt_sale_without_the_liqwid_observer_rejected() {
  !usdcx_run(unobserved(rtx()), r1())
}

test g3_receipt_sale_beside_a_look_alike_observer_rejected() {
  !usdcx_run(reobserved(rtx(), look_alike, position_hash, 1), r1())
}

test g3_receipt_sale_observed_for_another_position_rejected() {
  !usdcx_run(reobserved(rtx(), tg.liqwid_hash, sb.book_hash, 1), r1())
}

test g3_receipt_sale_observed_at_another_output_rejected() {
  !usdcx_run(reobserved(rtx(), tg.liqwid_hash, position_hash, 2), r1())
}

/// A second position's marker pair minted beside the sale's.
test g3_liqwid_observer_refuses_two_positions_in_one_tx() fail {
  let tx = rtx()
  usdcx_observes(
    Transaction {
      ..tx,
      mint: tx.mint
        |> assets.add(position_hash, bytearray.concat(c_prefix, #"00"), 1)
        |> assets.add(position_hash, bytearray.concat(p_prefix, #"00"), 1),
    },
  )
}

/// A third token under the position's policy minted beside the pair, its
/// name sorting after both markers.
test g3_liqwid_observer_refuses_a_third_token_under_the_position_policy() fail {
  let tx = rtx()
  usdcx_observes(
    Transaction { ..tx, mint: assets.add(tx.mint, position_hash, #"ff", 1) },
  )
}

test g3_liqwid_observer_judges_the_one_position_of_a_sale() {
  usdcx_observes(rtx())
}

/// The observer reads the policy only from the output holding the P marker.
test g3_liqwid_observer_refuses_a_policy_output_without_the_p_marker() {
  !usdcx_observes(
    revalued(rtx(), 1, fn(v) { assets.add(v, position_hash, sb.p_name(), -1) }),
  )
}

test g3_liqwid_observer_refuses_a_check_past_the_outputs() fail {
  usdcx_observes(reobserved(rtx(), tg.liqwid_hash, position_hash, 99))
}

/// An unpinned sale names no receipt for the observer to price.
test g3_liqwid_observer_refuses_an_unpinned_sale() fail {
  usdcx_observes(
    tg.observed_by(usdcx_tx(one()), tg.liqwid_hash, position_hash, 1),
  )
}

test g3_liqwid_observer_refuses_a_sale_on_a_row_the_table_does_not_list() fail {
  usdcx_observes(
    rtx_of(
      rsale(),
      qi(),
      tg.receipt_short,
      tg.leg_receipts,
      BookTable { epoch: 0, rows: [], pending: None },
      live(),
    ),
  )
}

/// The sale's row cut to its key: a feed and a class, no triggers or receipts.
test g3_liqwid_observer_refuses_a_row_that_is_no_table_row() fail {
  let tx = rtx()
  let row = builtin.constr_data(0, [builtin.b_data(ada()), builtin.i_data(0)])
  let raw =
    builtin.constr_data(
      0,
      [builtin.i_data(0), builtin.list_data([row]), builtin.constr_data(1, [])],
    )
  usdcx_observes(
    Transaction {
      ..tx,
      reference_inputs: list.map(
        tx.reference_inputs,
        fn(i) {
          if assets.quantity_of(i.output.value, tg.table_policy, tg.table_name) == 1 {
            Input { ..i, output: Output { ..i.output, datum: InlineDatum(raw) } }
          } else {
            i
          }
        },
      ),
    },
  )
}

/// A C-marked output whose datum is the P-leg's policy datum.
test g3_liqwid_observer_refuses_a_leg_that_is_no_leg() fail {
  let tx = rtx()
  let leg = output_at(tx, 2)
  usdcx_observes(
    set_output(tx, 2, Output { ..leg, datum: output_at(tx, 1).datum }),
  )
}

/// A burn whose P marker no spent input holds.
test g3_liqwid_observer_refuses_a_claim_without_its_p_leg() fail {
  let tx = rclaim()
  usdcx_observes(
    Transaction {
      ..tx,
      inputs: list.filter(
        tx.inputs,
        fn(i) { assets.quantity_of(i.output.value, position_hash, sb.p_name()) == 0 },
      ),
    },
  )
}

/// A Claim pinned to Ada-USDCx's receipt, which the USDCx vector compiles no
/// source for, every leg holding it.
test g3_liqwid_observer_refuses_a_claim_pinned_to_an_uncompiled_receipt() fail {
  rclaims(
    tg.observed_by(
      tg.with_settled_receipts(
        usdcx_claim(),
        tg.pinned(settled_pd(), ada_usdcx_receipt, #""),
        ada_usdcx_receipt,
        #"",
        tg.receipt_short,
        tg.leg_receipts,
        [2],
      ),
      tg.liqwid_hash,
      position_hash,
      0,
    ),
  )
}

test g3_liqwid_observer_registers() {
  registers_only(RegisterCredential { credential: Script(tg.liqwid_hash), deposit: Never })
}

test g3_liqwid_observer_refuses_deregistration() {
  !registers_only(
    UnregisterCredential { credential: Script(tg.liqwid_hash), refund: Never },
  )
}

test g3_liqwid_observer_refuses_delegation() {
  !registers_only(
    DelegateCredential {
      credential: Script(tg.liqwid_hash),
      delegate: DelegateVote(AlwaysAbstain),
    },
  )
}

/// The pinned one-leg sale on the MarketState `state`.
fn on_state(state: Input) -> Bool {
  rsells(
    rtx_of(rsale(), qi(), tg.receipt_short, tg.leg_receipts, listed(), state),
  )
}

/// The live MarketState's fields with field `at` replaced by `f`.
fn field_set(at: Int, f: Data) -> List<Data> {
  let fields = tg.market_fields()
  list.concat(list.take(fields, at), [f, ..list.drop(fields, at + 1)])
}

fn int_data(n: Int) -> Data {
  builtin.i_data(n)
}

fn rate_data(n: Int, d: Int) -> Data {
  builtin.list_data([int_data(n), int_data(d)])
}

// --- a pinned sale -----------------------------------------------------------------------

test g3_receipt_sale_admitted() {
  rsells(rtx())
}

test g3_receipt_sale_of_three_legs_admitted() {
  let s =
    pin_sale(
      barrier_sale(3),
      sb.policy_datum(legs_of(3), Barrier, ada(), barrier_strike),
      qi(),
    )
  rsells_as(
    s,
    rtx_of(s, qi(), tg.receipt_short, tg.leg_receipts, listed(), live()),
  )
}

/// A pinned sale's leg may be plain: no receipt, its whole coverage in USDCx.
test g3_receipt_sale_with_a_plain_leg_admitted() {
  rsells(rtx_of(rsale(), qi(), 0, 0, listed(), live()))
}

/// A pinned sale may mix its legs: of three, the first and the third are
/// receipt-backed and the second plain, its offer re-parking every receipt.
test g3_receipt_sale_of_backed_and_plain_legs_admitted() {
  let s =
    pin_sale(
      barrier_sale(3),
      sb.policy_datum(legs_of(3), Barrier, ada(), barrier_strike),
      qi(),
    )
  rsells_as(
    s,
    tg.with_receipts_on(
      usdcx_tx(s),
      qi(),
      #"",
      tg.receipt_short,
      tg.leg_receipts,
      fn(k) { k % 2 == 0 },
      listed(),
      live(),
    ),
  )
}

// --- the receipt quantity: the exact ceiling, the share cap, the premium ------------------

/// The leg holding `by` more receipts than its ceiling, its continuation `by`
/// fewer, so only the leg's own rule judges it.
fn receipts_moved(by: Int) -> Transaction {
  revalued(revalued(rtx(), 2, qi_q(by)), 3, qi_q(-by))
}

test g3_receipt_leg_one_over_the_ceiling_rejected() {
  !rsells(receipts_moved(1))
}

test g3_receipt_leg_one_under_the_ceiling_rejected() {
  !rsells(receipts_moved(-1))
}

/// A short of 10_000_001 of 40_000_000 is one unit over the 2,500 bps cap,
/// held at its own exact ceiling of 574_809_347.
test g3_receipt_leg_share_one_unit_over_the_cap_rejected() {
  !rsells(
    rtx_of(rsale(), qi(), tg.receipt_short + 1, 574_809_347, listed(), live()),
  )
}

/// The one-leg pinned sale of a leg whose premium is its plain part plus
/// `over`.
fn premium_over_plain(over: Int) -> Bool {
  let legs = [LegSpec(0, slice, slice - tg.receipt_short + over)]
  let pd =
    PolicyDatum {
      ..barrier_pd(),
      coverage_amount: sb.sum_coverage(legs),
      premium_paid: sb.sum_premium(legs),
    }
  let s = pin_sale(sale_of(legs), pd, qi())
  rsells_as(
    s,
    rtx_of(s, qi(), tg.receipt_short, tg.leg_receipts, listed(), live()),
  )
}

test g3_receipt_leg_plain_at_the_premium_admitted() {
  premium_over_plain(0)
}

test g3_receipt_leg_plain_under_the_premium_rejected() {
  !premium_over_plain(1)
}

/// A receipt beside a plain part that is the whole coverage.
test g3_receipt_leg_receipts_without_a_short_rejected() {
  !rsells(rtx_of(rsale(), qi(), 0, 1, listed(), live()))
}

// --- the receipt's identity ----------------------------------------------------------------

/// The one-leg sale pinned to `policy`, which the ADA/USD row lists at the
/// genesis cap and haircut, its leg holding the live ceiling of it.
fn pinned_to(policy: ByteArray) -> Bool {
  rsells(
    rtx_of(
      pin_sale(one(), barrier_pd(), policy),
      policy,
      tg.receipt_short,
      tg.leg_receipts,
      tg.listing(ada(), Receipt { ..g3_table.receipt(), policy }),
      live(),
    ),
  )
}

/// qUSDCx, whose market's sole collateral is qADA, is listed but compiled into
/// no rate source.
test g3_receipt_sale_under_a_qusdcx_pin_rejected() fail {
  pinned_to(g3_table.qusdcx)
}

test g3_receipt_sale_under_the_ada_usdcx_receipt_rejected() fail {
  pinned_to(ada_usdcx_receipt)
}

/// The leg holding one qUSDCx beside its qUSDCx-i.
test g3_receipt_leg_holding_another_receipt_rejected() {
  !rsells(revalued(rtx(), 2, token(g3_table.qusdcx, #"")))
}

test g3_receipt_sale_on_a_row_listing_no_receipt_rejected() fail {
  rsells(
    rtx_of(
      rsale(),
      qi(),
      tg.receipt_short,
      tg.leg_receipts,
      tg.book_table(tg.usdcx_table()),
      live(),
    ),
  )
}

/// Under a qUSDCx-i pin, an offer holding a qUSDCx too.
test g3_receipt_offer_holding_another_receipt_rejected() {
  !offer_and_continuation(usdcx_params(), rtx(), token(g3_table.qusdcx, #""))
}

/// The offer holding one receipt fewer than its leg takes, its continuation
/// carrying the deficit.
test g3_receipt_offer_one_receipt_short_rejected() {
  !offer_and_continuation(
    usdcx_params(),
    rtx(),
    qi_q(tg.leg_receipts - tg.offer_receipts - 1),
  )
}

/// The offer holding exactly its leg's receipts: none are left to re-park.
test g3_receipt_offer_holding_exactly_the_leg_s_receipts_admitted() {
  offer_and_continuation(
    usdcx_params(),
    rtx(),
    qi_q(tg.leg_receipts - tg.offer_receipts),
  )
}

test g3_receipt_continuation_one_receipt_short_rejected() {
  !rsells(revalued(rtx(), 3, qi_q(-1)))
}

test g3_receipt_continuation_one_receipt_over_rejected() {
  !rsells(revalued(rtx(), 3, qi_q(1)))
}

// --- the MarketState ----------------------------------------------------------------------

test g3_receipt_sale_without_the_state_token_rejected() fail {
  on_state(
    Input {
      ..live(),
      output: Output { ..live().output, value: assets.from_lovelace(3_000_000) },
    },
  )
}

test g3_receipt_sale_state_token_at_another_script_rejected() fail {
  on_state(
    tg.state_at(
      foreign_script,
      tg.qusdcx_i().state_policy,
      builtin.list_data(tg.market_fields()),
    ),
  )
}

/// The USDCx market's MarketState at its own script, under its own token.
test g3_receipt_sale_on_another_markets_state_rejected() fail {
  on_state(
    tg.state_at(
      #"24a0efa07b46ee7de5a5dcbfd75856c7b78f95e9000a3910d93ccb05",
      #"f1d69259c4cda26297c1489d3140b770819eb06e155e8896f99e4ccd",
      builtin.list_data(
        [
          int_data(198_924_926_235), int_data(6_133_786),
          int_data(3_342_973_719_856), int_data(1_662_230_298),
          int_data(11_028_683), int_data(17_111_037),
          rate_data(
            436_855_214_520_630_972_774_227_050_703,
            134_619_163_303_073_546_240_000_000_000_000_000,
          ), int_data(1_794_010_504_334), int_data(1_794_012_233_000),
          rate_data(200_595_979_479, 3_342_973_719_856), int_data(3_000_000),
        ],
      ),
    ),
  )
}

test g3_receipt_sale_state_not_a_list_rejected() fail {
  let src = tg.qusdcx_i()
  on_state(tg.state_at(src.state_script, src.state_policy, int_data(0)))
}

test g3_receipt_sale_state_of_nine_fields_rejected() fail {
  on_state(tg.market_state(list.take(tg.market_fields(), 9)))
}

test g3_receipt_sale_state_of_ten_fields_rejected() fail {
  on_state(tg.market_state(list.take(tg.market_fields(), 10)))
}

test g3_receipt_sale_rate_over_zero_rejected() fail {
  on_state(tg.market_state(field_set(9, rate_data(tg.rate_n, 0))))
}

test g3_receipt_sale_denominator_not_dividing_the_supply_rejected() fail {
  on_state(tg.market_state(field_set(2, int_data(tg.market_supply + 1))))
}

/// Cash raised one unit past n x k less the principal lent.
test g3_receipt_sale_claim_under_the_bracket_rejected() fail {
  on_state(
    tg.market_state(field_set(0, int_data(335_559_809_380 - 500_000_000 + 1))),
  )
}

/// Accrued interest zeroed, so cash and principal fall short of n x k.
test g3_receipt_sale_claim_over_the_bracket_rejected() fail {
  on_state(tg.market_state(field_set(4, int_data(0))))
}

/// The live rate in lowest terms, its supply ten times the denominator: the
/// tripwire admits any whole multiple of the denominator.
test g3_receipt_sale_on_a_supply_ten_times_the_denominator_admitted() {
  tg.market_supply == 10 * tg.rate_d && on_state(live())
}

/// The state of a market `cash` deep whose claim n x k is exactly cash and
/// principal: field 3 makes up the rest, and no interest accrues.
fn market_of_cash(cash: Int) -> Input {
  let k = tg.market_supply / tg.rate_d
  tg.market_state(
    field_set(0, int_data(cash))
      |> fn(fs) {
           list.concat(
             list.take(fs, 3),
             [
               int_data(tg.rate_n * k - cash), int_data(0),
               ..list.drop(fs, 5)
             ],
           )
         },
  )
}

/// 574_809_290 receipts at the live rate need 115_000_001 of cash: their
/// value times liq_div 10, over the denominator, rounded up.
test g3_receipt_sale_at_the_liquidity_boundary_admitted() {
  on_state(market_of_cash(115_000_001))
}

test g3_receipt_sale_cash_under_ten_times_the_receipts_rejected() {
  !on_state(market_of_cash(115_000_000))
}

/// The pinned sale of two 50 USDCx legs on a market `cash` deep, each leg
/// 12.5 USDCx in receipts at its exact ceiling of 718_511_612.
fn two_legs_on_cash(cash: Int) -> Bool {
  let legs =
    [LegSpec(0, 50_000_000, 5_000_000), LegSpec(1, 50_000_000, 5_000_000)]
  let pd =
    PolicyDatum {
      ..barrier_pd(),
      coverage_amount: sb.sum_coverage(legs),
      premium_paid: sb.sum_premium(legs),
    }
  let s = pin_sale(sale_of(legs), pd, qi())
  rsells_as(
    s,
    rtx_of(s, qi(), 12_500_000, 718_511_612, listed(), market_of_cash(cash)),
  )
}

/// The gate reads the receipts of every leg: the two legs' 1_437_023_224 need
/// 287_500_001 of cash, where either leg alone needs 143_750_001.
test g3_receipt_sale_of_two_legs_at_the_liquidity_boundary_admitted() {
  two_legs_on_cash(287_500_001)
}

test g3_receipt_sale_of_two_legs_cash_under_ten_times_their_receipts_rejected() {
  !two_legs_on_cash(287_500_000)
}

/// A dust market of supply 50 and cash 3 at the rate 3/50: the leg at that
/// rate's exact ceiling of 191_666_667 is far deeper than the market's cash.
test g3_receipt_sale_on_a_market_of_supply_fifty_rejected() {
  let dust =
    tg.market_state(
      [
        int_data(3), int_data(0), int_data(50), int_data(0), int_data(0),
        int_data(16_777_216), rate_data(1, 1), int_data(0), int_data(0),
        rate_data(3, 50), int_data(3_000_000),
      ],
    )
  !rsells(
    rtx_of(rsale(), qi(), tg.receipt_short, 191_666_667, listed(), dust),
  )
}

// --- wrong-way rows ------------------------------------------------------------------------

/// The pinned USDT Depeg sale beside the ADA/USD reading, its row listing `r`.
fn usdt_listing(r: Receipt) -> Bool {
  let base = usdt_sale()
  let s =
    pin_sale(base, sb.policy_datum(base.legs, Depeg, usdt(), 950_000), qi())
  let tx =
    tg.with_receipts(
      tg.usdcx_sale(
        tg.also_observed(sb.sale_tx(s), ada(), fx_reading(250_000)),
        underwrite(s),
        250_000,
      ),
      qi(),
      #"",
      tg.receipt_short,
      tg.leg_receipts,
      tg.listing(usdt(), r),
      live(),
    )
  rsells_as(s, tx)
}

/// STABLE is both a USDT Depeg trigger and qUSDCx-i's exposure.
test g3_receipt_sale_on_usdt_depeg_rejected() {
  !usdt_listing(g3_table.receipt())
}

/// The same sale, its receipt exposed to USDRF alone, sells.
test g3_receipt_sale_on_usdt_depeg_with_a_disjoint_exposure_admitted() {
  usdt_listing(Receipt { ..g3_table.receipt(), exposure: ["USDRF"] })
}

/// The pinned one-leg sale on an ADA/USD row tagged `triggers`.
fn tagged(triggers: List<ByteArray>) -> Bool {
  rsells(
    rtx_of(
      rsale(),
      qi(),
      tg.receipt_short,
      tg.leg_receipts,
      tg.table_editing(
        ada(),
        fn(t) { TableRow { ..t, triggers, receipts: [g3_table.receipt()] } },
      ),
      live(),
    ),
  )
}

test g3_receipt_sale_on_an_exo_row_admitted() {
  tagged(["EXO"])
}

/// EXO beside STABLE: the event tag clears no other trigger.
test g3_receipt_sale_exo_beside_a_wrong_way_tag_rejected() {
  !tagged(["EXO", "STABLE"])
}

/// The pinned sale filled from an offer whose capital is lovelace, as the ADA
/// book's is.
test g3_ada_offer_under_a_pinned_usdcx_head_rejected() {
  let tx = rtx()
  !rsells(set_input(tx, 1, input_valued(input_at(tx, 1), unit_as(#"", #""))))
}

// --- settling a pinned position --------------------------------------------------------------

/// `tx` from the two-leg USDCx settlement under the pinned `pd`, each leg 10
/// USDCx of its 40 in receipts at the live ceiling, output k taking `legs[k]`
/// legs' worth.
fn settled(tx: Transaction, pd: PolicyDatum, legs: List<Int>) -> Transaction {
  tg.with_settled_receipts(
    tx,
    tg.pinned(pd, qi(), #""),
    qi(),
    #"",
    tg.receipt_short,
    tg.leg_receipts,
    legs,
  )
}

fn settled_pd() -> PolicyDatum {
  sb.settle_datum(two(), Barrier, ada(), barrier_strike)
}

/// The pinned Claim, the Liqwid observer on its payout.
fn rclaim() -> Transaction {
  tg.observed_by(
    settled(usdcx_claim(), settled_pd(), [2]),
    tg.liqwid_hash,
    position_hash,
    0,
  )
}

/// The pinned Claim judged by the P-leg and by the USDCx Liqwid observer.
fn rclaims(tx: Transaction) -> Bool {
  usdcx_settles(tx, claim_redeemer()) && usdcx_observes(tx)
}

test g3_receipt_claim_without_the_liqwid_observer_rejected() {
  !usdcx_settles(unobserved(rclaim()), claim_redeemer())
}

/// A look-alike's withdrawal is off the settlement's allowlist, which refuses
/// it whatever check it carries.
test g3_receipt_claim_with_a_withdrawal_off_the_allowlist_rejected() {
  !usdcx_settles(
    reobserved(rclaim(), look_alike, position_hash, 0),
    claim_redeemer(),
  )
}

test g3_receipt_claim_observed_for_another_position_rejected() {
  !usdcx_settles(
    reobserved(rclaim(), tg.liqwid_hash, sb.book_hash, 0),
    claim_redeemer(),
  )
}

test g3_receipt_claim_observed_at_another_output_rejected() {
  !usdcx_settles(
    reobserved(rclaim(), tg.liqwid_hash, position_hash, 1),
    claim_redeemer(),
  )
}

test g3_receipt_claim_admitted() {
  rclaims(rclaim())
}

test g3_receipt_claim_one_unit_short_rejected() {
  !rclaims(revalued(rclaim(), 0, usdcx(-1)))
}

test g3_receipt_claim_one_receipt_short_rejected() {
  !rclaims(revalued(rclaim(), 0, qi_q(-1)))
}

test g3_receipt_claim_one_carrier_lovelace_short_rejected() {
  !rclaims(revalued(rclaim(), 0, lovelace(-1)))
}

/// Both receipt legs claimed with the whole coverage in USDCx and no receipt,
/// as a plain position's payout.
test g3_receipt_claim_with_a_plain_only_payout_rejected() {
  !rclaims(
    revalued(
      rclaim(),
      0,
      fn(v) { qi_q(-2 * tg.leg_receipts)(usdcx(2 * tg.receipt_short)(v)) },
    ),
  )
}

/// The ADA vector compiles no rate source, so a pinned Claim names none.
test g3_ada_vector_refuses_a_pinned_claim() fail {
  run_p_leg(
    tg.with_settled_receipts(
      claim_tx(two()),
      tg.pinned(settled_pd(), qi(), #""),
      qi(),
      #"",
      0,
      0,
      [],
    ),
    claim_redeemer(),
  )
}

test g3_ada_vector_refuses_a_pinned_usdcx_claim() fail {
  run_p_leg(rclaim(), claim_redeemer())
}

fn rexpire() -> Transaction {
  settled(usdcx_expire(), settled_pd(), [1, 1])
}

test g3_receipt_expire_admitted() {
  usdcx_settles(rexpire(), expire_redeemer())
}

test g3_receipt_expire_return_one_receipt_short_rejected() {
  !usdcx_settles(revalued(rexpire(), 1, qi_q(-1)), expire_redeemer())
}

fn rcancel() -> Transaction {
  settled(
    usdcx_cancel(),
    sb.cancel_datum(two(), Barrier, ada(), barrier_strike),
    [0, 1, 1],
  )
}

test g3_receipt_cancel_admitted() {
  usdcx_settles(rcancel(), cancel_redeemer())
}

test g3_receipt_cancel_return_one_receipt_short_rejected() {
  !usdcx_settles(revalued(rcancel(), 2, qi_q(-1)), cancel_redeemer())
}

// --- an extension that is no pin -------------------------------------------------------------

fn extended(pd: PolicyDatum) -> Data {
  let d: Data = PolicyDatum { ..pd, extension: Some(int_data(0)) }
  d
}

/// An extension that is no ReceiptPin opts into nothing, so the sale names no
/// receipt rule it could be held to.
test g3_receipt_sale_under_an_extension_that_is_no_pin_rejected() fail {
  usdcx_sells(sb.Sale { ..one(), pd: extended(barrier_pd()) })
}

/// No sale writes such a policy; a Claim of one pays nothing on a guess.
test g3_receipt_claim_under_an_extension_that_is_no_pin_rejected() fail {
  rclaims(
    tg.observed_by(
      tg.with_settled_receipts(
        usdcx_claim(),
        extended(settled_pd()),
        qi(),
        #"",
        0,
        0,
        [],
      ),
      tg.liqwid_hash,
      position_hash,
      0,
    ),
  )
}

/// Expire never reads the extension.
test g3_receipt_expire_beside_an_extension_that_is_no_pin_admitted() {
  usdcx_settles(
    tg.with_settled_receipts(
      usdcx_expire(),
      extended(settled_pd()),
      qi(),
      #"",
      0,
      0,
      [],
    ),
    expire_redeemer(),
  )
}

/// BuyerCancel never reads the extension.
test g3_receipt_cancel_beside_an_extension_that_is_no_pin_admitted() {
  usdcx_settles(
    tg.with_settled_receipts(
      usdcx_cancel(),
      extended(sb.cancel_datum(two(), Barrier, ada(), barrier_strike)),
      qi(),
      #"",
      0,
      0,
      [],
    ),
    cancel_redeemer(),
  )
}

// --- the receipt's own floor and rails ---------------------------------------------------------

/// LIQWID is on qUSDCx-i's own floor, and on neither the plain floor nor the
/// receipt's exposure.
test g3_receipt_sale_on_a_row_tagged_liqwid_rejected() {
  !tagged(["CRYPTO", "LIQWID"])
}

/// The ADA/USD row listing qUSDCx-i at `max_receipt_bps`, the leg 10 USDCx of
/// its 40 in receipts.
fn capped_at(max_receipt_bps: Int) -> Bool {
  rsells(
    rtx_of(
      rsale(),
      qi(),
      tg.receipt_short,
      tg.leg_receipts,
      tg.listing(ada(), Receipt { ..g3_table.receipt(), max_receipt_bps }),
      live(),
    ),
  )
}

test g3_receipt_sale_under_a_receipt_at_its_rail_admitted() {
  capped_at(5_000)
}

/// A table row past the receipt rails is refused at sale as at the table.
test g3_receipt_sale_under_a_receipt_past_its_rail_rejected() {
  !capped_at(5_001)
}

// --- the body's donation counts only where this pair is the whole mint ------

const other_position: ByteArray =
  #"51515151515151515151515151515151515151515151515151515151"

const other_book: ByteArray =
  #"b11cb11cb11cb11cb11cb11cb11cb11cb11cb11cb11cb11cb11cb11c"

const other_beacon: ByteArray =
  #"b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"

fn other_ref(r: OutputReference) -> OutputReference {
  OutputReference { ..r, transaction_id: blake2b_256(r.transaction_id) }
}

fn other_digest() -> ByteArray {
  blake2b_224(cbor.serialise(other_ref(head_ref())))
}

/// A hash or token name of the fixture's instance as the second instance's:
/// its position, its book, its beacon and every name ending in its digest.
fn other_bytes(b: ByteArray) -> ByteArray {
  let n = bytearray.length(b)
  if b == position_hash {
    other_position
  } else if b == sb.book_hash {
    other_book
  } else if b == sb.beacon_policy {
    other_beacon
  } else if n >= 28 && bytearray.drop(b, n - 28) == sb.digest() {
    bytearray.concat(bytearray.take(b, n - 28), other_digest())
  } else {
    b
  }
}

fn data_kind(d: Data) -> Int {
  builtin.choose_data(d, 0, 1, 2, 3, 4)
}

fn names_an_out_ref(fields: List<Data>) -> Bool {
  when fields is {
    [id, at] ->
      data_kind(id) == 4 && data_kind(at) == 3 && bytearray.length(
        builtin.un_b_data(id),
      ) == 32
    _ -> False
  }
}

/// A datum of the fixture's instance as the second instance's: every out-ref
/// it names moved as other_ref moves an input's, every hash and name as
/// other_bytes.
fn other_data(d: Data) -> Data {
  let k = data_kind(d)
  if k == 0 {
    let Pair(tag, fields) = builtin.un_constr_data(d)
    if tag == 0 && names_an_out_ref(fields) {
      expect [id, at] = fields
      builtin.constr_data(
        0,
        [builtin.b_data(blake2b_256(builtin.un_b_data(id))), at],
      )
    } else {
      builtin.constr_data(tag, list.map(fields, other_data))
    }
  } else if k == 1 {
    builtin.map_data(
      list.map(
        builtin.un_map_data(d),
        fn(p) { Pair(other_data(p.1st), other_data(p.2nd)) },
      ),
    )
  } else if k == 2 {
    builtin.list_data(list.map(builtin.un_list_data(d), other_data))
  } else if k == 3 {
    d
  } else {
    builtin.b_data(other_bytes(builtin.un_b_data(d)))
  }
}

fn other_value(v: Value) -> Value {
  list.foldl(
    assets.flatten(v),
    assets.zero,
    fn(held, acc) {
      assets.add(acc, other_bytes(held.1st), other_bytes(held.2nd), held.3rd)
    },
  )
}

fn other_output(o: Output) -> Output {
  let datum: Datum =
    when o.datum is {
      InlineDatum(d) -> InlineDatum(other_data(d))
      _ -> o.datum
    }
  Output {
    ..o,
    address: when o.address.payment_credential is {
      Script(h) ->
        Address { ..o.address, payment_credential: Script(other_bytes(h)) }
      VerificationKey(_) -> o.address
    },
    value: other_value(o.value),
    datum,
  }
}

fn other_input(i: Input) -> Input {
  Input {
    output_reference: other_ref(i.output_reference),
    output: other_output(i.output),
  }
}

fn other_params() -> PositionParams {
  PositionParams {
    ..params(),
    beacon_policy: other_beacon,
    book_hash: other_book,
  }
}

/// The one-leg ADA sale as generation 3 reads it.
fn ada_sale() -> Transaction {
  tg.owned(lift(tx1(), r1()))
}

/// The same sale in USDCx.
fn usdcx_sale_built() -> Transaction {
  tg.owned(tg.usdcx_sale(tx1(), r1(), one().spot))
}

/// The second instance's own one-leg ADA sale: its Head, offer, pair, leg,
/// continuation and fee, and the first's buyer, reading and table.
fn other_sale() -> Transaction {
  let a = ada_sale()
  Transaction {
    ..a,
    inputs: list.map(a.inputs, other_input),
    outputs: list.map(a.outputs, other_output),
    mint: other_value(a.mint),
  }
}

/// `first` with the second instance's sale beside it, and one donation.
fn beside_the_other_sale(first: Transaction, donated: Int) -> Transaction {
  let b = other_sale()
  Transaction {
    ..first,
    inputs: list.concat(first.inputs, b.inputs),
    outputs: list.concat(first.outputs, b.outputs),
    mint: assets.merge(first.mint, b.mint),
    treasury_donation: Some(donated),
  }
}

/// The second instance's Head on `tx`, its own outputs `shift` places in.
fn other_head_admits(tx: Transaction, shift: Int) -> Bool {
  expect Underwrite {
    coverage,
    premium,
    head_at,
    p_at,
    legs_at,
    conts_at,
    fee_at,
    cells,
  } = r1()
  spend_as_built(
    other_params(),
    Underwrite {
      coverage,
      premium,
      head_at: head_at + shift,
      p_at: p_at + shift,
      legs_at: legs_at + shift,
      conts_at: conts_at + shift,
      fee_at: fee_at + shift,
      cells,
    },
    other_ref(head_ref()),
    tx,
  )
}

fn premium_1() -> Int {
  expect Underwrite { premium, .. } = r1()
  premium
}

/// Two ADA instances' sales, one sale's due donated once.
fn two_ada_sales() -> Transaction {
  beside_the_other_sale(ada_sale(), tg.donation(premium_1()))
}

/// A USDCx instance's sale and an ADA instance's, the larger due donated once.
fn usdcx_and_ada_sales() -> Transaction {
  beside_the_other_sale(
    usdcx_sale_built(),
    math.max(
      tg.donation(premium_1()),
      tg.donation_at(premium_1(), tg.fx_scale, one().spot),
    ),
  )
}

/// The second instance's sale alone is a sale its Head takes, so what refuses
/// it beside the first is the donation the two would share.
test sv_sale_of_a_second_instance_alone_admitted() {
  other_head_admits(other_sale(), 0)
}

test sv_sale_beside_another_instances_sale_on_one_donation_rejected() {
  !spend_as_built(params(), r1(), head_ref(), two_ada_sales())
}

test sv_sale_of_a_second_instance_beside_the_first_on_one_donation_rejected() {
  !other_head_admits(two_ada_sales(), list.length(ada_sale().outputs))
}

test sv_sale_in_usdcx_beside_an_ada_instances_sale_on_one_donation_rejected() {
  !spend_as_built(usdcx_params(), r1(), head_ref(), usdcx_and_ada_sales())
}

test sv_sale_of_an_ada_instance_beside_a_usdcx_sale_on_one_donation_rejected() {
  !other_head_admits(
    usdcx_and_ada_sales(),
    list.length(usdcx_sale_built().outputs),
  )
}

/// Each instance's own accrual output, under its own digest, beside the two
/// sales: each due is paid, and both Heads take the body.
test sv_sale_beside_another_instances_sale_each_donating_its_own_admitted() {
  let tx = two_ada_sales()
  let due = tg.donation(premium_1())
  let paid = Transaction {
    ..tx,
    treasury_donation: None,
    outputs: list.concat(
      tx.outputs,
      [tg.accrual_output(due), other_output(tg.accrual_output(due))],
    ),
  }
  and {
    spend_as_built(params(), r1(), head_ref(), paid),
    other_head_admits(paid, list.length(ada_sale().outputs)),
  }
}

/// What a FluidTokens V4 borrow adds beside a sale: a pool input at another
/// script, that pool's withdrawal, and a loan and its bonds, each named by one
/// 28-byte hash, under two more policies.
fn beside_a_borrow(tx: Transaction) -> Transaction {
  let loan = #"1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c"
  Transaction {
    ..tx,
    inputs: list.concat(
      tx.inputs,
      [
        tf.make_input(
          tf.tx_id_one,
          77,
          tf.script_addr(foreign_script),
          assets.from_lovelace(900_000_000),
          NoDatum,
        ),
      ],
    ),
    mint: tx.mint
      |> assets.add(foreign_script, loan, 1)
      |> assets.add(other_book, loan, 2),
    withdrawals: list.concat(tx.withdrawals, [Pair(Script(foreign_script), 0)]),
  }
}

/// `tx` with the body's donation removed and `due` donated through the sale's
/// accrual output.
fn accruing(tx: Transaction, due: Int) -> Transaction {
  Transaction {
    ..tx,
    treasury_donation: None,
    outputs: list.concat(tx.outputs, [tg.accrual_output(due)]),
  }
}

test sv_sale_beside_a_borrow_donating_through_the_accrual_output_admitted() {
  spend_as_built(
    params(),
    r1(),
    head_ref(),
    accruing(beside_a_borrow(ada_sale()), tg.donation(premium_1())),
  )
}

test sv_sale_in_usdcx_beside_a_borrow_donating_through_the_accrual_output_admitted() {
  spend_as_built(
    usdcx_params(),
    r1(),
    head_ref(),
    accruing(
      beside_a_borrow(usdcx_sale_built()),
      tg.donation_at(premium_1(), tg.fx_scale, one().spot),
    ),
  )
}

test sv_sale_beside_a_borrow_donating_in_the_body_rejected() {
  !spend_as_built(params(), r1(), head_ref(), beside_a_borrow(ada_sale()))
}

/// A foreign script input and a foreign withdrawal mint nothing, so the body's
/// donation still counts beside them.
test sv_sale_beside_a_foreign_withdrawal_and_script_input_admitted() {
  let tx = beside_a_borrow(ada_sale())
  spend_as_built(
    params(),
    r1(),
    head_ref(),
    Transaction { ..tx, mint: ada_sale().mint },
  )
}

/// One token of any other policy beside the pair, the donation in the body.
test sv_sale_beside_one_foreign_token_donating_in_the_body_rejected() {
  let tx = ada_sale()
  !spend_as_built(
    params(),
    r1(),
    head_ref(),
    Transaction { ..tx, mint: assets.add(tx.mint, foreign_script, #"01", 1) },
  )
}

// Claim pays and BuyerCancel refunds the committed payee whole, stake part included.

fn base_payee() -> Address {
  Address(VerificationKey(tf.insured_pkh), Some(Inline(VerificationKey(stake_of(3)))))
}

fn claim_paying(committed: Option<Address>, to: Address) -> Bool {
  claim_on(
    PolicyDatum { ..barrier_settle(), payout_address: committed },
    400_000,
    Output { ..tf.pkh_output(tf.insured_pkh, 2 * slice), address: to },
  )
}

test g3_payee_claim_base_payee_paid_at_base_admitted() {
  claim_paying(Some(base_payee()), base_payee())
}

test g3_payee_claim_base_payee_paid_at_enterprise_rejected() {
  !claim_paying(Some(base_payee()), tf.pkh_addr(tf.insured_pkh))
}

test g3_payee_claim_base_payee_paid_under_another_stake_rejected() {
  !claim_paying(
    Some(base_payee()),
    Address(VerificationKey(tf.insured_pkh), Some(Inline(VerificationKey(stake_of(9))))),
  )
}

test g3_payee_claim_no_payee_paid_at_base_rejected() {
  !claim_paying(None, base_payee())
}

test g3_payee_claim_no_payee_paid_at_enterprise_admitted() {
  claim_paying(None, tf.pkh_addr(tf.insured_pkh))
}

fn cancel_paying(committed: Option<Address>, to: Address) -> Bool {
  let legs = two()
  let pd =
    PolicyDatum {
      ..cancel_datum(legs, Barrier, ada(), barrier_strike),
      payout_address: committed,
    }
  let tx = cancel_tx_on(legs, pd, ada(), 1_000_000)
  let refund = sb.output_at(tx, 0)
  run_p_leg(set_output(tx, 0, Output { ..refund, address: to }), cancel_redeemer())
}

test g3_payee_cancel_base_payee_refunded_at_base_admitted() {
  cancel_paying(Some(base_payee()), base_payee())
}

test g3_payee_cancel_base_payee_refunded_at_enterprise_rejected() {
  !cancel_paying(Some(base_payee()), tf.pkh_addr(tf.insured_pkh))
}

test g3_payee_cancel_no_payee_refunded_at_base_rejected() {
  !cancel_paying(None, base_payee())
}

test g3_payee_cancel_no_payee_refunded_at_enterprise_admitted() {
  cancel_paying(None, tf.pkh_addr(tf.insured_pkh))
}

test g3_payee_sale_no_payee_admitted() {
  with_pd(barrier_pd())
}

test g3_payee_sale_base_payee_admitted() {
  with_pd(PolicyDatum { ..barrier_pd(), payout_address: Some(base_payee()) })
}
