//// The provider-uniform price record. Every oracle parser emits this shape, so validator
//// branches never see a provider's datum layout and a parser bug stays inside its own module.

/// `value` and `min_price_12h` are scaled by 1e6, the protocol-wide `price_scale`; Orcfax
/// converts its `Rational` as `num * 1_000_000 / denom`, floor-rounded.
///
/// `valid_until` is the publisher's own expiry where the datum carries one, else `observed_at`
/// plus the provider's consumer-side window. The freshness gate checks both ends of the validity
/// range (`tx_lower <= valid_until && tx_upper <= valid_until`): a lower-bound check alone lets a
/// transaction whose upper bound runs past the reading settle on it.
pub type Price {
  /// Compared directly against `policy_datum.strike_price`, which uses the same 1e6 scale.
  value: Int,
  /// POSIX ms at which the upstream provider published the reading.
  observed_at: Int,
  /// POSIX ms beyond which the reading is stale.
  valid_until: Int,
  /// Trailing-12h low, so a barrier policy stays claimable for ~12h after spot touches the
  /// strike even if spot recovers. Only AegisSelf carries a real value (datum key 3); every other
  /// parser sets it equal to `value`. A parser must never default it to 0: that makes
  /// `min_price_12h <= strike` true for every policy and drains the pool.
  min_price_12h: Int,
  /// POSIX ms at which the `min_price_12h` low was observed (datum key 4), or the no-provenance
  /// sentinel `0` when the reading carries none. Claim requires `low_observed_at >= start_time`,
  /// which refuses a policy bought after a dip claiming on that dip; the sentinel disarms both the
  /// 12h leg and the pre-start-breach veto, leaving spot-at-claim.
  low_observed_at: Int,
  /// Whether the upstream reading carried a confidence interval. The magnitude is gated at parse
  /// time (`pyth.confidence_ok`), so a too-wide reading never becomes a Price. Presence is
  /// buyer-controlled, since Lazer subscribers choose the `properties` list, so it is surfaced for
  /// the sale-side pull leg to demand per mandate; settlement does not demand it, because there a
  /// denied honest claimant is the worse failure. Push providers publish no interval and set False.
  confidence_present: Bool,
}

test price_record_construction() {
  let p =
    Price {
      value: 350_000,
      observed_at: 1_700_000_000_000,
      valid_until: 1_700_001_800_000,
      min_price_12h: 350_000,
      low_observed_at: 1_700_000_000_000,
      confidence_present: False,
    }
  p.value == 350_000 && p.valid_until == 1_700_001_800_000
}

test price_freshness_window_within_bounds() {
  let observed_at = 1_700_000_000_000
  let valid_until = observed_at + 30 * 60 * 1_000
  let tx_lower = observed_at + 15 * 60 * 1_000
  tx_lower <= valid_until
}

test price_stale_reading_fails_freshness() {
  let observed_at = 1_700_000_000_000
  let valid_until = observed_at + 30 * 60 * 1_000
  let tx_lower = observed_at + 31 * 60 * 1_000
  tx_lower <= valid_until == False
}
