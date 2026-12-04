//// Generation-2 sovereign position: the lane Heads, and each position's P-leg
//// and C-legs. A Head's Underwrite is the one coordinator of a sale: it judges
//// every offer the sale consumes. A P-leg's Claim, Expire or BuyerCancel is
//// the one coordinator of a settlement. Every other spend proves only that its
//// coordinator runs in the same transaction.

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
use aegis/test_helpers/fixtures as tf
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
use aegis/types.{
  AegisSelf, Barrier, Charli3, Depeg, PolicyDatum, RiskClass,
  VerificationKeyHash, cancellation_window, claim_waiting_period_ms,
  max_policy_term_ms, max_spot_age_ms, max_underwrite_span_ms,
  min_policy_term_ms, min_premium, min_utxo_lovelace,
}
use aegis/validation.{get_lower_bound, get_upper_bound}
use aegis/vault.{
  barrier_touched, policy_fallback_feed_id,
  policy_waiting_period_ms, pre_start_breach, reading_fresh,
  underwrite_baseline_ok,
}
use aiken/builtin
use aiken/cbor
use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{blake2b_224, blake2b_256}
use aiken/math
use aiken/primitive/bytearray
use cardano/address.{
  Address, Inline, Pointer, Script, StakeCredential, VerificationKey,
}
use cardano/assets.{PolicyId}
use cardano/script_context.{ScriptContext, Withdrawing}
use cardano/transaction.{
  Datum, DatumHash, InlineDatum, Input, NoDatum, Output, OutputReference,
  Transaction, ValidityRange,
}

validator sovereign_position_g2(
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  observer_script_hash: ByteArray,
  book_hash: ByteArray,
  table: List<FeedEntry>,
  treasury: Address,
  fee_bps: Int,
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
      table,
      treasury,
      fee_bps,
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

fn handler_spend(
  tx: Transaction,
  redeemer: PositionRedeemer,
  own_ref: OutputReference,
) -> Bool {
  sovereign_position_g2.spend(
    sb.beacon_policy,
    sb.beacon_name,
    sb.observer,
    sb.book_hash,
    sb.table(),
    sb.treasury(),
    sb.fee_bps,
    None,
    redeemer,
    own_ref,
    tx,
  )
}

pub fn position_spend(
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  observer_script_hash: ByteArray,
  book_hash: ByteArray,
  table: List<FeedEntry>,
  treasury: Address,
  fee_bps: Int,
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
      let c_marker = assets.from_asset(own_hash, c_name, 1)
      let legs = list.map(
        list.take(list.drop(outputs, legs_at), n),
        fn(o) {
          expect leg: LegDatum = inline(o.datum)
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
              assets.without_lovelace(o.value) == c_marker,
              leg.position == digest,
              leg.coverage >= min_utxo_lovelace,
              leg.premium >= min_leg_premium,
              leg.premium * 50 >= leg.coverage,
              leg.premium * coverage >= min_premium * leg.coverage,
              leg.premium < leg.coverage,
              assets.lovelace_of(o.value) == leg.coverage,
            })
        },
      )
      let class_tag = when pd.risk_class is {
        Barrier -> 0
        Depeg -> 1
      }
      let in_mandate = list.any(
        table,
        fn(e) { e.feed == pd.oracle_nft && e.class_tag == class_tag },
      )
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
        min_policy_term_ms,
        max_policy_term_ms,
      )
      // Every offer this transaction spends, in input order: the book's
      // only protection is this walk, so an offer the walk does not reach
      // is a refusal, never a pass.
      let refs = self.reference_inputs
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
        assets.lovelace_of(fee_out.value) * 10_000 >= premium * fee_bps,
        fills_ok(
          offers,
          cells,
          legs,
          list.drop(outputs, conts_at),
          refs,
          sale,
          list.length(table),
        ),
      }
    }

    // A leg holds exactly its coverage, all of which the payout takes, so a
    // Claim owes no contributor a return.
    Claim { own_at, payout_at } -> {
      let (_, pd, ok) = settled_position(
        own_ref,
        own_at,
        inputs,
        mint,
        withdrawals,
        beacon_policy,
        observer_script_hash,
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
      and {
        ok,
        triggered,
        payout_not_script(pd.payout_address),
        paid.address == payee(pd),
        datum_ok,
        assets.lovelace_of(paid.value) >= pd.coverage_amount,
      }
    }

    Expire { own_at, returns_at } -> {
      let (legs, pd, ok) = settled_position(
        own_ref,
        own_at,
        inputs,
        mint,
        withdrawals,
        beacon_policy,
        observer_script_hash,
      )
      and {
        ok,
        tx_lower > pd.expiry_time + claim_grace_ms,
        returns_paid(legs, list.drop(outputs, returns_at), False),
      }
    }

    // The insured's cancel inside the window, refused in the money on the
    // reading Claim would settle on: the payee gets the summed refunds in
    // one output, and leg k's owner its leg less refund_k.
    BuyerCancel { own_at, refund_at, returns_at } -> {
      let (legs, pd, ok) = settled_position(
        own_ref,
        own_at,
        inputs,
        mint,
        withdrawals,
        beacon_policy,
        observer_script_hash,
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
        assets.lovelace_of(paid.value) >= refund,
        refund_at < returns_at || refund_at >= returns_at + list.length(legs),
        returns_paid(legs, list.drop(outputs, returns_at), True),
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

pub type Sale {
  own_hash: ByteArray,
  depth_bps: Int,
  term_ms: Int,
  oracle_nft: ByteArray,
  tx_upper: Int,
  class_tag: Int,
}

/// Offer k funds C-leg k with c_k - p_k, the buyer the rest; an offer left
/// with any remainder re-parks it in the next continuation. Every offer must
/// be paired: an offer left over when the legs run out fails the sale.
fn fills_ok(
  offers: List<Input>,
  cells: List<(Int, Int)>,
  legs: List<(Output, LegDatum)>,
  conts: List<Output>,
  refs: List<Input>,
  sale: Sale,
  max_feeds: Int,
) -> Bool {
  when offers is {
    [] -> legs == []
    [offer_in, ..rest] -> {
      expect [(sheet_at, cell), ..rest_cells] = cells
      expect Some(sheet_in) = list.at(refs, sheet_at)
      expect InlineDatum(sheet_raw) = sheet_in.output.datum
      expect asks: ByteArray = sheet_raw
      expect [(c_out, leg), ..rest_legs] = legs
      expect offer: OfferView = inline(offer_in.output.datum)
      let own_addr = offer_in.output.address
      let capital = assets.lovelace_of(offer_in.output.value)
      let base = cell * 11
      let remainder = capital - leg.coverage + leg.premium
      let (cont_ok, rest_conts) = if remainder > 0 {
        expect [cont, ..after] = conts
        (and {
            cont.address == own_addr,
            cont.datum == offer_in.output.datum,
            assets.lovelace_of(cont.value) >= remainder,
            assets.without_lovelace(cont.value) == assets.zero,
            cont.reference_script == None,
          }, after)
      } else {
        (True, conts)
      }
      and {
        assets.without_lovelace(offer_in.output.value) == assets.zero,
        offer_in.output.reference_script == None,
        c_out.address == Address(
          Script(sale.own_hash),
          own_addr.stake_credential,
        ),
        leg.owner == offer.owner,
        builtin.length_of_bytearray(offer.owner) == 28,
        manager_signable(offer.manager),
        leg.source == offer_in.output_reference,
        leg.coverage >= offer.min_fill,
        leg.coverage <= offer.max_fill,
        remainder >= 0,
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
        fills_ok(rest, rest_cells, rest_legs, rest_conts, refs, sale, max_feeds),
      }
    }
  }
}

/// The P-leg's prologue for Claim, Expire and BuyerCancel, in one pass over
/// the inputs:
/// the spent input is the P-leg; every script input is this script's and is
/// either the P-leg or a C-leg of its digest (one position per transaction,
/// no foreign script); the whole marker set is burned and nothing else is
/// minted; no withdrawal but the observer's runs beside it, so no foreign
/// withdraw or mint script can count a payout or a refund as its own; the
/// slices sum to the policy's coverage, so no C-leg can be left behind.
fn settled_position(
  own_ref: OutputReference,
  own_at: Int,
  inputs: List<Input>,
  mint: assets.Value,
  withdrawals: Pairs<address.Credential, Int>,
  beacon_policy: ByteArray,
  observer_script_hash: ByteArray,
) -> (List<(Input, LegDatum)>, PolicyDatum, Bool) {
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
            expect leg: LegDatum = inline(i.output.datum)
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
    when withdrawals is {
      [] -> True
      [Pair(c, _)] -> c == Script(observer_script_hash)
      _ -> False
    },
    pd.pool_nft == beacon_policy,
    pd.pool_script_hash == own_hash,
    sum_c == pd.coverage_amount,
  }
  (legs, pd, ok)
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

/// C-leg k is paid by output k of the block, at its own return address: at
/// expiry everything, on a cancel everything but its refund. Distinct indices
/// mean no output meets two obligations.
fn returns_paid(
  legs: List<(Input, LegDatum)>,
  block: List<Output>,
  refunding: Bool,
) -> Bool {
  when legs is {
    [] -> True
    [(c, leg), ..rest] -> {
      expect [o, ..rest_o] = block
      let owed = if refunding {
        assets.lovelace_of(c.output.value) - calculate_refund(leg.premium)
      } else {
        assets.lovelace_of(c.output.value)
      }
      and {
        o.address == Address(
          VerificationKey(leg.owner),
          c.output.address.stake_credential,
        ),
        assets.lovelace_of(o.value) >= owed,
        returns_paid(rest, rest_o, refunding),
      }
    }
  }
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

fn inline(d: Datum) -> Data {
  when d is {
    InlineDatum(raw) -> raw
    _ -> fail
  }
}

fn u16(table: ByteArray, at: Int) -> Int {
  bytearray.at(table, at) * 256 + bytearray.at(table, at + 1)
}

// --- tests -----------------------------------------------------------------

test sv_sale_through_the_validator_admitted() {
  let s = sb.barrier_sale(3)
  handler_spend(sb.sale_tx(s), sb.underwrite(s), sb.head_ref())
}

test sv_settle_claim_through_the_validator_admitted() {
  handler_spend(sb.claim_tx(sb.legs_of(3)), sb.claim_redeemer(), sb.p_leg_ref())
}

test sv_sale_mint_pair_beside_the_head_admitted() {
  sovereign_position_g2.mint(
    sb.beacon_policy,
    sb.beacon_name,
    sb.observer,
    sb.book_hash,
    sb.table(),
    sb.treasury(),
    sb.fee_bps,
    MintPair,
    sb.position_hash,
    sb.sale_tx(sb.barrier_sale(1)),
  )
}

test sv_sale_mint_pair_without_a_head_rejected() {
  let tx = sb.sale_tx(sb.barrier_sale(1))
  !sovereign_position_g2.mint(
    sb.beacon_policy,
    sb.beacon_name,
    sb.observer,
    sb.book_hash,
    sb.table(),
    sb.treasury(),
    sb.fee_bps,
    MintPair,
    sb.position_hash,
    Transaction { ..tx, inputs: list.drop(tx.inputs, 1) },
  )
}

/// The position run for any purpose but spend and mint, here as a withdraw
/// script.
test sv_sale_position_under_another_purpose_rejected() fail {
  let r: Data = 0
  sovereign_position_g2.else(
    sb.beacon_policy,
    sb.beacon_name,
    sb.observer,
    sb.book_hash,
    sb.table(),
    sb.treasury(),
    sb.fee_bps,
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
  table: List<FeedEntry>,
  treasury: Address,
  fee_bps: Int,
}

pub fn params() -> PositionParams {
  PositionParams {
    beacon_policy: sb.beacon_policy,
    beacon_name: sb.beacon_name,
    observer_script_hash: sb.observer,
    book_hash: sb.book_hash,
    table: sb.table(),
    treasury: sb.treasury(),
    fee_bps: sb.fee_bps,
  }
}

pub fn spend_with(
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
    p.table,
    p.treasury,
    p.fee_bps,
    r,
    own_ref,
    tx,
  )
}

pub fn run_sale(tx: Transaction, r: PositionRedeemer) -> Bool {
  spend_with(params(), r, sb.head_ref(), tx)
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

/// A sb.Sale on `nft` under `class`, its offer selling that feed and class.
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

// --- marker supply ------------------------------------------------------------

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
  run_sale(tx, r1()) && spend_with(params(), r1(), second.output_reference, tx)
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

// --- one offer to one leg --------------------------------------------------------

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

// --- each leg bound to its offer ----------------------------------------------------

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

/// A datum-heavy offer: 2,000 empty entries before the sale's feed.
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

// --- the ask floor -----------------------------------------------------------------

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

// --- conservation ---------------------------------------------------------------------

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

// --- the remainder ---------------------------------------------------------------------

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

// --- the Head -----------------------------------------------------------------------------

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
  spend_with(params(), r1(), own_ref, tx)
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

// --- the window per class ------------------------------------------------------------------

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

// --- the applied (feed, class) table --------------------------------------------------------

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
  let applied = PositionParams { ..params(), table: [FeedEntry(btc(), 0)] }
  !spend_with(applied, r1(), sb.head_ref(), tx1())
}

// --- the protocol fee -----------------------------------------------------------------------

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
  spend_with(
    PositionParams { ..params(), fee_bps: bps },
    sb.underwrite_at(s, 2 + n, 2 + n + list.length(continuations)),
    sb.head_ref(),
    tx,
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
  !spend_with(applied, r1(), sb.head_ref(), tx)
}

// --- partner attribution -----------------------------------------------------------------------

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

// --- the insured ---------------------------------------------------------------------------------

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

// --- the pair mints only beside a Head; Burn only burns ----------------------------------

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

// --- a leg's premium, its offer's capital, a whole fill -----------------------------------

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

// --- a named refusal for each walk conjunct no other test holds ----------------------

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

// --- a named refusal at each walk conjunct's own edge ---------------------------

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

/// Leg 0 of three carries a stray token: the fold must judge every leg, not
/// only the last.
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

// --- each pattern-held rule refused alone ------------------------------------------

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

// --- the RH1 event slot (alive 1_000_000, triggered 100_000, strike 500_000) --------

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
    PositionParams { ..params(), table },
    underwrite(s),
    sb.head_ref(),
    tf.with_forged_attestation(
      sb.bare_sale_tx(s),
      sb.observer,
      AegisSelf,
      sb.rh1,
      price,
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

// --- SettleLeg --------------------------------------------------------------------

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

// --- every leg, no foreign input ---------------------------------------------------------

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

// --- the claim pays the insured ---------------------------------------------------------------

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

// --- expire returns each leg home ----------------------------------------------------------------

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

// --- the buyer's cancel -----------------------------------------------------------------------------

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

/// The refund output named inside the returns block meets two obligations.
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

/// The insured underwrote its own leg, so its refund and its return share an
/// address; one output answering both pays only the larger of the two.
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

/// A ratio-bound 20-leg USDC sale at the 1 ADA leg minimum: one refund output of
/// the summed 0.9 ADA refunds, never 20 outputs under the ledger's minimum.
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

// --- each return, the refund's payee, and the reading --------------------------------------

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

// --- a claim owes no return -------------------------------------------------------------------

test sv_settle_claim_with_no_returns_admitted() {
  let tx = claim_tx(two())
  and {
    list.length(tx.outputs) == 1,
    run_p_leg(tx, claim_redeemer()),
  }
}

// --- no foreign withdrawal or mint beside a settlement ------------------------------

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

// --- each settlement gate at its own edge --------------------------------------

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

// --- an index naming no output, and a Head beside a Claim -----------------------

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

// --- an RH1 position claims on the triggered reading -----------------------------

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

// --- the claim grace --------------------------------------------------------------------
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
