//// Pyth Lazer resolver. Pyth Lazer on Cardano is a trusted-signer Ed25519 model. A consuming tx
//// (a) references the Pyth State UTxO, which carries an NFT under `pyth_state_nft_policy` at the
//// Pyth script address, and (b) withdraws 0 ADA from the Pyth withdraw script, whose redeemer
//// carries the signed price updates. The withdraw script verifies the signatures, and
//// `pyth.get_updates(pyth_id, self)` from pyth-network/pyth-lazer-cardano reads the verified
//// updates.
////
//// The withdraw script enforces neither freshness nor replay ("It does not enforce freshness of
//// the update, nor does it disallow verifying the same update multiple times"), so a still-valid
//// signature over an old update can be re-presented. Aegis enforces both: `update.timestamp_us`
//// becomes `Price.observed_at` in POSIX ms, `valid_until = observed_at + pyth_ordinary_window_ms`,
//// and the consumer's freshness gate (`vault.reading_fresh`) requires
////
////   tx_lower >= observed_at && tx_lower <= valid_until && tx_upper <= valid_until
////
//// which refuses a stale or future-dated update and binds the price to this tx's validity range.
//// A replayed update fails `tx_upper <= valid_until` once the current slot passes its window.
////
//// Trust handshake:
////   1. `pyth_state_nft_policy` is pinned per network. `get_updates` accepts only a state UTxO
////      carrying a "Pyth State" token under this policy (`assets.has_nft_strict`) at a Script
////      address, so a forged state UTxO under another policy is refused inside the lib.
////   2. The lib resolves the current withdraw script hash from the state datum and reads that
////      script's redeemer; the Ed25519 signature is verified by the withdraw script, which must
////      withdraw in the same tx.
////   3. The target `feed_id`, carried big-endian in `PolicyDatum.oracle_nft`, must match exactly,
////      so a wrong-feed update is refused.
////
//// References: github.com/pyth-network/pyth-lazer-cardano (lib/pyth.ak);
//// docs.pyth.network/price-feeds/pro/integrate-as-consumer/cardano.

use aegis/oracle/types.{Price}
use aegis/test_helpers/pyth_fixtures
use aegis/types as aegis_types
use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/transaction.{Transaction, Withdraw}
use pyth
use types/u32
use types/u64

/// The Lazer feed id from the handle in `PolicyDatum.oracle_nft`, which for Pyth is the feed id
/// big-endian (ADA/USD is feed 16, #"10"). The field is reused so the PolicyDatum shape does not
/// change.
pub fn decode_feed_id(handle: ByteArray) -> Int {
  bytearray.to_int_big_endian(handle)
}

/// 10^n for n >= 0, and 1 for n < 0. Real Pyth exponents satisfy |exponent| <= ~18, so the fold
/// is cheap.
pub fn pow10(n: Int) -> Int {
  if n <= 0 {
    1
  } else {
    10 * pow10(n - 1)
  }
}

/// Rescale a Pyth price (`real = price * 10^exponent`, exponent typically negative) to the 1e6
/// scale: `value_1e6 = price * 10^(exponent + 6)`. With net = exponent + pyth_price_scale_exp,
///   * net >= 0 multiplies by 10^net, exactly;
///   * net <  0 divides by 10^(-net), floor-rounded, so it never inflates a price and cannot push
///     an OTM position into the money, then clamps a positive result at one ULP so a positive
///     price never becomes 0. A true 0 stays 0.
pub fn rescale_to_1e6(price: Int, exponent: Int) -> Int {
  let net = exponent + aegis_types.pyth_price_scale_exp
  if net >= 0 {
    price * pow10(net)
  } else {
    // A floor to 0 would make settlement refuse the reading (it requires a positive price), so the
    // maximum-payout depeg, an asset collapsing below 1e-6, would be the one event it cannot
    // process. The buyer is paid full coverage either way, so one ULP of imprecision costs
    // nothing. An input of exactly 0 is a publisher bug or an absent reading and still yields 0
    // for the gate to refuse.
    let scaled = price / pow10(-net)
    if scaled == 0 && price > 0 {
      1
    } else {
      scaled
    }
  }
}

/// Refuses a reading whose confidence interval is too wide to settle money against:
/// confidence / price > pyth_max_confidence_bps, in cross-multiplied integer form. A negative
/// confidence is refused. An absent confidence follows `pyth_reject_absent_confidence`, False
/// until the Lazer subscription is confirmed to always deliver it.
pub fn confidence_ok(price: Int, confidence: Option<Option<Int>>) -> Bool {
  when confidence is {
    Some(Some(c)) -> c >= 0 && c * 10_000 <= price * aegis_types.pyth_max_confidence_bps
    _ -> !aegis_types.pyth_reject_absent_confidence
  }
}

/// The verified (value_1e6, timestamp_us, feed_id, confidence_present) for `feed_id` across all
/// Pyth updates in the tx. Aborts when no update carries the feed with both a price and an
/// exponent.
///
/// The newest reading wins (max parent `update.timestamp_us`). The claimant orders the redeemer
/// list, so a first-match rule would let them pick any signed reading in a batch by position: low
/// to trip a Barrier at Claim, high to prove OTM at Cancel. Newest-wins removes only that ordering
/// choice; it bounds no age, and an all-old batch still resolves. The caller must bound the age,
/// as `fallback.settle_price` does with `tx_upper <= observed_at + max_spot_age_ms(risk_class)`;
/// the returned timestamp is exact but unjudged.
pub fn find_feed_reading(
  self: Transaction,
  feed_id: Int,
) -> (Int, Int, Int, Bool) {
  let updates = pyth.get_updates(aegis_types.pyth_state_nft_policy, self)
  let readings =
    list.filter_map(
      updates,
      fn(update) {
        when
          list.find(
            update.feeds,
            fn(feed) { u32.as_int(feed.feed_id) == feed_id },
          )
        is {
          Some(feed) ->
            when (feed.price, feed.exponent) is {
              // `Some(Some(p))` is a real quote; `Some(None)` or `None` means no value this round.
              (Some(Some(p)), Some(exp)) -> {
                // A matched feed with too wide a confidence aborts, even beside a tighter reading
                // of the same feed: nothing wide may enter the batch.
                expect confidence_ok(p, feed.confidence)
                // Presence travels with the reading; only the sale-side pull leg may demand it.
                let has_conf =
                  when feed.confidence is {
                    Some(Some(_)) -> True
                    _ -> False
                  }
                Some(
                  (
                    rescale_to_1e6(p, exp),
                    u64.as_int(update.timestamp_us),
                    has_conf,
                  ),
                )
              }
              _ -> None
            }
          None -> None
        }
      },
    )
  when newest_reading(readings) is {
    Some((value_1e6, observed_at_us, has_conf)) ->
      (value_1e6, observed_at_us, feed_id, has_conf)
    None -> fail @"Pyth: target feed-id not found with a populated price"
  }
}

/// Max-by-timestamp over (value, observed_at_us, has_conf) readings. Ties keep the earlier entry;
/// genuine same-instant readings are identical.
pub fn newest_reading(readings: List<(Int, Int, Bool)>) -> Option<(Int, Int, Bool)> {
  list.reduce(
    readings,
    None,
    fn(acc, r) {
      when acc is {
        None -> Some(r)
        Some((_, best_ts, _)) ->
          if r.2nd > best_ts {
            Some(r)
          } else {
            acc
          }
      }
    },
  )
}

test s4h_newest_reading_picks_max_timestamp() {
  and {
    newest_reading([(100, 5, False), (90, 9, True), (95, 7, False)]) == Some(
      (90, 9, True),
    ),
    newest_reading([(90, 9, True), (100, 5, False)]) == Some((90, 9, True)),
    newest_reading([(42, 1, False)]) == Some((42, 1, False)),
    newest_reading([]) == None,
    // tie keeps the first entry
    newest_reading([(1, 5, False), (2, 5, True)]) == Some((1, 5, False)),
  }
}

test s4h_duplicated_update_batch_resolves_identically() {
  // The real signed payload twice in one redeemer resolves to the single-update reading.
  let raw_updates: Data =
    [pyth_fixtures.pyth_test_update, pyth_fixtures.pyth_test_update]
  let base = pyth_fixtures.pyth_tx()
  let tx =
    Transaction {
      ..base,
      redeemers: [
        Pair(
          Withdraw(Script(pyth_fixtures.pyth_test_withdraw_hash)),
          raw_updates,
        ),
      ],
    }
  let p = resolve(tx, #"02")
  p.value == pyth_fixtures.feed2_value_1e6 && p.observed_at == pyth_fixtures.feed_observed_at_ms
}

/// Resolve the Pyth Lazer reading for the feed id in `handle` into a `Price`. See the module header
/// for the trust handshake and the freshness gate. `observed_at` is the signed payload's own
/// timestamp, so the freshness anchor is exact.
pub fn resolve(self: Transaction, handle: ByteArray) -> Price {
  let feed_id = decode_feed_id(handle)
  let (value_1e6, observed_at_us, _matched_feed, confidence_present) =
    find_feed_reading(self, feed_id)
  // Pyth timestamps are microseconds; the validity range and every Price are POSIX ms.
  let observed_at_ms = observed_at_us / 1_000
  Price {
    value: value_1e6,
    observed_at: observed_at_ms,
    valid_until: observed_at_ms + aegis_types.pyth_ordinary_window_ms,
    // Pyth publishes no trailing low. `min_price_12h` falls back to spot (never 0: a 0 makes the
    // Claim `min_price_12h <= strike` leg pass for every policy), and `low_observed_at` is the `0`
    // no-provenance sentinel, so `vault.pre_start_breach` never reads a collapsed spot pair as a
    // low that pre-dates the policy and vetoes an honest spot-at-claim settlement.
    min_price_12h: value_1e6,
    low_observed_at: 0,
    confidence_present,
  }
}

test pyth_decode_feed_id_ada_usd_is_16() {
  decode_feed_id(#"10") == 16
}

test pyth_decode_feed_id_multibyte() {
  // A 2-byte feed-id round-trips big-endian: 0x0120 = 288.
  decode_feed_id(#"0120") == 288
}

test pyth_decode_feed_id_zero_for_empty() {
  decode_feed_id(#"") == 0
}

test pyth_pow10_base_cases() {
  pow10(0) == 1 && pow10(1) == 10 && pow10(6) == 1_000_000
}

test pyth_pow10_negative_clamps_to_one() {
  pow10(-3) == 1
}

test pyth_rescale_exp_minus_8_divides_by_100() {
  // 38_500_000 at exponent -8 is 0.385; net -2 divides by 100.
  rescale_to_1e6(38_500_000, -8) == 385_000
}

test pyth_rescale_exp_minus_6_is_identity() {
  // exponent -6 => net 0 => value unchanged (already 1e6 scale).
  rescale_to_1e6(385_000, -6) == 385_000
}

test pyth_rescale_exp_minus_4_multiplies_by_100() {
  // exponent -4 => net +2 => multiply by 100. 3_850 * 100 = 385_000.
  rescale_to_1e6(3_850, -4) == 385_000
}

test pyth_rescale_floor_rounds_down() {
  // 38_500_001 at exponent -8 floors to 385_000; the divide never rounds up.
  rescale_to_1e6(38_500_001, -8) == 385_000
}

test pyth_rescale_btc_like_large_value() {
  // 65_000.123456 at exponent -8 is price 6_500_012_345_600; net -2 divides by 100.
  rescale_to_1e6(6_500_012_345_600, -8) == 65_000_123_456
}

// A sub-1e-6 price must not truncate to zero: the zero-price gate would refuse the reading and
// the maximum-payout depeg would not settle (see `rescale_to_1e6`).

test pyth_rescale_a_total_collapse_does_not_truncate_to_zero() {
  // 1e-8 real at exponent -8 is price 1, which floors to 0; clamped, it settles at one ULP.
  rescale_to_1e6(1, -8) == 1
}

test pyth_rescale_a_sub_ulp_price_clamps_rather_than_vanishing() {
  // 99 at exponent -8 is 9.9e-7 real — under one 1e6 ULP. Floor: 0.
  rescale_to_1e6(99, -8) == 1
}

test pyth_rescale_clamp_does_not_touch_a_true_zero() {
  // Exactly 0 is a publisher bug or an absent reading, and the gate must still refuse it.
  rescale_to_1e6(0, -8) == 0
}

test pyth_rescale_clamp_leaves_the_multiply_leg_alone() {
  // net >= 0 cannot lose precision, so there is nothing to clamp; a zero there
  // stays zero for the same reason as above.
  rescale_to_1e6(0, -4) == 0
}

test pyth_rescale_clamp_never_raises_a_representable_price() {
  // The boundary at exponent -8 (divisor 100), where a rounding bug would give 2:
  //   99  divides to 0 and the clamp engages     -> 1
  //   100 is the smallest representable input    -> 1, by division
  //   199 floors to 1 with remainder 99          -> 1, never rounded up
  // The clamp raises nothing that survived the divide and cannot push an OTM position ITM.
  and {
    rescale_to_1e6(99, -8) == 1,
    rescale_to_1e6(100, -8) == 1,
    rescale_to_1e6(199, -8) == 1,
  }
}

// The Price handed to the validator carries observed_at in POSIX ms (from microseconds) and
// valid_until exactly one window later, the values the freshness gate consumes.

test pyth_freshness_observed_at_converts_us_to_ms() {
  let observed_at_us = 1_700_000_000_000_000
  let observed_at_ms = observed_at_us / 1_000
  observed_at_ms == 1_700_000_000_000
}

test pyth_freshness_valid_until_is_window_after_observed() {
  let observed_at_ms = 1_700_000_000_000
  let valid_until = observed_at_ms + aegis_types.pyth_ordinary_window_ms
  valid_until == 1_700_000_000_000 + 15 * 60 * 1_000 && aegis_types.pyth_ordinary_window_ms == 900_000
}

// POSITIVE: a fresh update yields a Price whose window admits a same-slot tx.
test pyth_positive_fresh_update_passes_3leg_gate() {
  // The freshness gate's predicate on a tx from observed_at to 30 s later.
  let observed_at_ms = 1_700_000_000_000
  let valid_until = observed_at_ms + aegis_types.pyth_ordinary_window_ms
  let price =
    Price {
      value: 385_000,
      observed_at: observed_at_ms,
      valid_until,
      min_price_12h: 385_000,
      low_observed_at: observed_at_ms,
      confidence_present: False,
    }
  let tx_lower = observed_at_ms
  let tx_upper = observed_at_ms + 30_000
  let oracle_fresh =
    tx_lower >= price.observed_at && tx_lower <= price.valid_until && tx_upper <= price.valid_until
  oracle_fresh
}

// A stale update is refused: an old, still validly signed update re-presented later yields a
// valid_until behind the tx's validity range.
test pyth_negative_stale_update_rejected_by_gate() {
  let observed_at_ms = 1_700_000_000_000
  let valid_until = observed_at_ms + aegis_types.pyth_ordinary_window_ms
  let price =
    Price {
      value: 385_000,
      observed_at: observed_at_ms,
      valid_until,
      min_price_12h: 385_000,
      low_observed_at: observed_at_ms,
      confidence_present: False,
    }
  // tx_lower 71 minutes after observation, past valid_until.
  let tx_lower = observed_at_ms + 71 * 60 * 1_000
  let tx_upper = tx_lower + 30_000
  let oracle_fresh =
    tx_lower >= price.observed_at && tx_lower <= price.valid_until && tx_upper <= price.valid_until
  oracle_fresh == False
}

// A replayed update with tx_upper 1 ms past valid_until is refused: no off-by-one slack.
test pyth_negative_replay_at_window_boundary_rejected() {
  let observed_at_ms = 1_700_000_000_000
  let valid_until = observed_at_ms + aegis_types.pyth_ordinary_window_ms
  let price =
    Price {
      value: 385_000,
      observed_at: observed_at_ms,
      valid_until,
      min_price_12h: 385_000,
      low_observed_at: observed_at_ms,
      confidence_present: False,
    }
  let tx_lower = observed_at_ms + 10_000
  let tx_upper = valid_until + 1
  let oracle_fresh =
    tx_lower >= price.observed_at && tx_lower <= price.valid_until && tx_upper <= price.valid_until
  oracle_fresh == False
}

// A future-dated update (tx_lower before observed_at) is refused, so a tx cannot claim an
// artificially future observation to dodge the upper-bound staleness check.
test pyth_negative_future_dated_update_rejected() {
  let observed_at_ms = 1_700_000_000_000
  let valid_until = observed_at_ms + aegis_types.pyth_ordinary_window_ms
  let price =
    Price {
      value: 385_000,
      observed_at: observed_at_ms,
      valid_until,
      min_price_12h: 385_000,
      low_observed_at: observed_at_ms,
      confidence_present: False,
    }
  let tx_lower = observed_at_ms - 5 * 60 * 1_000
  let tx_upper = observed_at_ms + 30_000
  let oracle_fresh =
    tx_lower >= price.observed_at && tx_lower <= price.valid_until && tx_upper <= price.valid_until
  oracle_fresh == False
}

// The feed-matching predicate, `u32.as_int(feed.feed_id) == feed_id`, against constructed Feed
// fixtures.

test pyth_feed_id_match_predicate_positive() {
  let feed =
    pyth.Feed {
      feed_id: u32.from_int(16),
      price: Some(Some(38_500_000)),
      best_bid_price: None,
      best_ask_price: None,
      publisher_count: None,
      exponent: Some(-8),
      confidence: None,
      funding_rate: None,
      funding_timestamp: None,
      funding_rate_interval: None,
      market_session: None,
      ema_price: None,
      ema_confidence: None,
      feed_update_timestamp: None,
    }
  u32.as_int(feed.feed_id) == 16
}

// A wrong feed id does not match the target, so find_feed_reading skips that feed.
test pyth_negative_wrong_feed_id_does_not_match() {
  let feed =
    pyth.Feed {
      feed_id: u32.from_int(2),
      // SOL/USD-style reading present, but target is feed 16 (ADA/USD).
      price: Some(Some(150_000_000_000)),
      best_bid_price: None,
      best_ask_price: None,
      publisher_count: None,
      exponent: Some(-8),
      confidence: None,
      funding_rate: None,
      funding_timestamp: None,
      funding_rate_interval: None,
      market_session: None,
      ema_price: None,
      ema_confidence: None,
      feed_update_timestamp: None,
    }
  let target_feed_id = 16
  ( u32.as_int(feed.feed_id) == target_feed_id ) == False
}

// A feed with no price (`Some(None)`) is never treated as a quote.
test pyth_negative_feed_with_no_price_is_skipped() {
  let feed =
    pyth.Feed {
      feed_id: u32.from_int(16),
      price: Some(None),
      best_bid_price: None,
      best_ask_price: None,
      publisher_count: None,
      exponent: Some(-8),
      confidence: None,
      funding_rate: None,
      funding_timestamp: None,
      funding_rate_interval: None,
      market_session: None,
      ema_price: None,
      ema_confidence: None,
      feed_update_timestamp: None,
    }
  let has_real_price =
    when feed.price is {
      Some(Some(_)) -> True
      _ -> False
    }
  has_real_price == False
}

// POSITIVE end-to-end math: a populated feed at exp -8 rescales correctly and
// the unwrap path yields the expected 1e6 value.
test pyth_positive_populated_feed_yields_correct_1e6_value() {
  let feed =
    pyth.Feed {
      feed_id: u32.from_int(16),
      price: Some(Some(38_500_000)),
      best_bid_price: None,
      best_ask_price: None,
      publisher_count: None,
      exponent: Some(-8),
      confidence: None,
      funding_rate: None,
      funding_timestamp: None,
      funding_rate_interval: None,
      market_session: None,
      ema_price: None,
      ema_confidence: None,
      feed_update_timestamp: None,
    }
  expect Some(Some(p)) = feed.price
  expect Some(exp) = feed.exponent
  rescale_to_1e6(p, exp) == 385_000
}

// Whole-transaction tests: resolve -> find_feed_reading -> pyth.get_updates over a tx with the
// State NFT reference input and a genuine signed Lazer message (aegis/test_helpers/pyth_fixtures).
// One positive per documented feed, plus the fail-closed shapes a claim tx could present.

test s0_resolve_extracts_feed2_end_to_end() {
  let price = resolve(pyth_fixtures.pyth_tx(), #"02")
  and {
    price.value == pyth_fixtures.feed2_value_1e6,
    price.observed_at == pyth_fixtures.feed_observed_at_ms,
    price.valid_until == pyth_fixtures.feed_observed_at_ms + aegis_types.pyth_ordinary_window_ms,
    // Spot-only provider: the 12h-low leg collapses to spot-at-claim, and
    // `low_observed_at` is the `0` no-provenance sentinel because Pyth has no
    // trailing low and cannot say when one fell.
    price.min_price_12h == price.value,
    price.low_observed_at == 0,
  }
}

test s0_resolve_extracts_feed112_end_to_end() {
  let price = resolve(pyth_fixtures.pyth_tx(), #"70")
  price.value == pyth_fixtures.feed112_value_1e6 && price.observed_at == pyth_fixtures.feed_observed_at_ms
}

test s0_resolve_unknown_feed_fails() fail {
  // Feed 99 is absent from the update. The result must be used or the compiler elides the call.
  resolve(pyth_fixtures.pyth_tx(), #"63").value > 0
}

test s0_resolve_without_state_ref_input_fails() fail {
  resolve(pyth_fixtures.pyth_tx_no_state(), #"02").value > 0
}

test s0_resolve_wrong_withdraw_script_fails() fail {
  // redeemer parked under a script the State datum does not name
  resolve(pyth_fixtures.pyth_tx_wrong_withdraw(), #"02").value > 0
}

test s1_confidence_rejects_wide_interval() {
  // 2% confidence on a 1e6 price vs the 1% ceiling
  !confidence_ok(1_000_000, Some(Some(20_000)))
}

test s1_confidence_accepts_tight_interval() {
  confidence_ok(1_000_000, Some(Some(9_999)))
}

test s1_confidence_rejects_negative() {
  !confidence_ok(1_000_000, Some(Some(-1)))
}

test s1_confidence_absent_follows_oq3_flag() {
  confidence_ok(1_000_000, None) == !aegis_types.pyth_reject_absent_confidence && confidence_ok(
    1_000_000,
    Some(None),
  ) == !aegis_types.pyth_reject_absent_confidence
}
