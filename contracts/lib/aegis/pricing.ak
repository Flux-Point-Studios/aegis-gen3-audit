// =============================================================================
// Premium adequacy checks and fee arithmetic. The full pricing calculation
// happens off-chain; these functions check that a submitted premium meets the
// minimums. All amounts are lovelace and all rates are bps of 10_000.
// =============================================================================

use aegis/types.{max_coverage_ratio, min_premium}
use aiken/math

// ---------------------------------------------------------------------------
// Premium Validation
// ---------------------------------------------------------------------------

/// `min_premium` is network-scoped: 20 ADA on mainnet, 2 ADA on testnets.
pub fn is_above_minimum(premium: Int) -> Bool {
  premium >= min_premium
}

/// Coverage may be at most `max_coverage_ratio` (50) times the premium, which
/// refuses leveraged policies that could drain the pool. The comparison is
/// multiplicative because `coverage / premium <= 50` truncates and would admit
/// `coverage = premium * 50 + 1`.
pub fn is_ratio_acceptable(premium: Int, coverage: Int) -> Bool {
  premium > 0 && coverage <= premium * max_coverage_ratio
}

pub fn is_premium_adequate(premium: Int, coverage: Int) -> Bool {
  is_above_minimum(premium) && is_ratio_acceptable(premium, coverage)
}

// ---------------------------------------------------------------------------
// Protocol fee, with the min-utxo floor inside the fee carve
// ---------------------------------------------------------------------------

/// The raw protocol fee, rounded down, with no min-utxo floor. The treasury cut
/// is a share of this raw fee; `calculate_fee_total` applies the floor.
pub fn calculate_protocol_fee(premium: Int, fee_bps: Int) -> Int {
  premium * fee_bps / 10_000
}

/// `max(min_utxo_lovelace, raw_fee)`. The floor sits inside the carve, so the
/// pool's take is reduced by exactly `fee_total` and the user pays
/// `premium + treasury_cut + tx_fee`. Below `min_utxo * 10_000 / fee_bps`
/// (100 ADA at 200 bps) the LP absorbs the floor; at or above it
/// `fee_total == raw_fee`.
pub fn calculate_fee_total(
  premium: Int,
  fee_bps: Int,
  min_utxo_lovelace: Int,
) -> Int {
  math.max(min_utxo_lovelace, calculate_protocol_fee(premium, fee_bps))
}

/// The lovelace a premium leaves in the pool once `fee_total` goes to the team
/// and partner outputs.
pub fn calculate_net_pool_growth(
  premium: Int,
  fee_bps: Int,
  min_utxo_lovelace: Int,
) -> Int {
  premium - calculate_fee_total(premium, fee_bps, min_utxo_lovelace)
}

/// `premium - raw_fee` with no min-utxo floor; the floored form is
/// `calculate_net_pool_growth`.
pub fn net_premium(premium: Int, fee_bps: Int) -> Int {
  premium - calculate_protocol_fee(premium, fee_bps)
}

// ---------------------------------------------------------------------------
// Treasury Donation Calculation
// ---------------------------------------------------------------------------

/// The share of a premium routed to the Cardano treasury through the Conway
/// `treasury_donation` body field. It comes out of the protocol fee and adds
/// nothing to the user's premium or the LPs' loss budget; at 200 bps fee and
/// 2500 bps share it is 0.5% of the premium.
///
/// The two-stage division rounds down at the same step as
/// `calculate_protocol_fee`, so a non-divisible remainder stays with the user.
pub fn calculate_treasury_cut(
  premium: Int,
  protocol_fee_bps: Int,
  treasury_share_bps: Int,
) -> Int {
  premium * protocol_fee_bps / 10_000 * treasury_share_bps / 10_000
}

/// Returns `(team_cut, partner_cut)` with `team_cut + partner_cut == fee_total`
/// exactly and `partner_cut == 0 || partner_cut >= min_utxo_lovelace`.
///
/// When the rounded-down partner share is below `min_utxo_lovelace`, no partner
/// output is emitted and the team absorbs the whole fee. PolicyDatum still
/// records `partner_address` and `partner_share_bps`, so the partner registry
/// can reconstruct the forgone amount off-chain. The caller computes the
/// floored `fee_total` once so the validator and off-chain math split the same
/// input.
pub fn calculate_protocol_fee_split(
  fee_total: Int,
  partner_share_bps: Int,
  min_utxo_lovelace: Int,
) -> (Int, Int) {
  let partner_cut_raw = fee_total * partner_share_bps / 10_000
  let partner_cut =
    if partner_cut_raw >= min_utxo_lovelace {
      partner_cut_raw
    } else {
      0
    }
  let team_cut = fee_total - partner_cut
  (team_cut, partner_cut)
}

// ---------------------------------------------------------------------------
// Cancellation Fee Calculation
// ---------------------------------------------------------------------------

/// 1000 bps (10%) of the premium, rounded down.
pub fn calculate_cancellation_fee(premium: Int) -> Int {
  premium * 1_000 / 10_000
}

pub fn calculate_refund(premium: Int) -> Int {
  premium - calculate_cancellation_fee(premium)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// Premium-boundary tests are relative to `min_premium` so they hold on every
// network, and so a ratio test can never pass by tripping the minimum check.
test minimum_premium_met() {
  is_above_minimum(min_premium) == True
}

test minimum_premium_exceeded() {
  is_above_minimum(min_premium + 3_000_000) == True
}

test minimum_premium_not_met() {
  is_above_minimum(min_premium - 1) == False
}

test minimum_premium_zero() {
  is_above_minimum(0) == False
}

test ratio_acceptable_low_leverage() {
  // 10 ADA premium, 100 ADA coverage -> 10x ratio
  is_ratio_acceptable(10_000_000, 100_000_000) == True
}

test ratio_acceptable_at_max() {
  // 10 ADA premium, 500 ADA coverage -> 50x ratio (exactly at max)
  is_ratio_acceptable(10_000_000, 500_000_000) == True
}

test ratio_unacceptable_over_max() {
  // 10 ADA premium, 510 ADA coverage -> 51x ratio (over max)
  is_ratio_acceptable(10_000_000, 510_000_000) == False
}

test ratio_unacceptable_zero_premium() {
  is_ratio_acceptable(0, 100_000_000) == False
}

test premium_adequate_valid() {
  // At the minimum premium, 20x coverage -> above min, inside the 50x ratio.
  is_premium_adequate(min_premium, min_premium * 20) == True
}

test premium_adequate_fails_minimum() {
  // One lovelace below the minimum at a 10x ratio: only the minimum leg can
  // reject it.
  is_premium_adequate(min_premium - 1, ( min_premium - 1 ) * 10) == False
}

test premium_adequate_fails_ratio() {
  // At the minimum premium only the ratio leg can reject: 100x is twice the cap.
  is_premium_adequate(min_premium, min_premium * ( max_coverage_ratio * 2 )) == False
}

test protocol_fee_calculation() {
  // 200 bps (2%) on 10 ADA = 0.2 ADA = 200_000 lovelace
  calculate_protocol_fee(10_000_000, 200) == 200_000
}

test protocol_fee_zero_bps() {
  calculate_protocol_fee(10_000_000, 0) == 0
}

test protocol_fee_full() {
  // 10000 bps (100%) on 10 ADA = 10 ADA
  calculate_protocol_fee(10_000_000, 10_000) == 10_000_000
}

test net_premium_after_fee() {
  // 10 ADA premium, 200 bps fee -> 9.8 ADA net
  net_premium(10_000_000, 200) == 9_800_000
}

test cancellation_fee_calculation() {
  // 10% of 10 ADA = 1 ADA
  calculate_cancellation_fee(10_000_000) == 1_000_000
}

test refund_calculation() {
  // 10 ADA - 1 ADA fee = 9 ADA refund
  calculate_refund(10_000_000) == 9_000_000
}

test refund_small_premium() {
  // 2 ADA - 0.2 ADA fee = 1.8 ADA refund
  calculate_refund(2_000_000) == 1_800_000
}

// ---------------------------------------------------------------------------
// Premium edge cases
// ---------------------------------------------------------------------------

test ratio_rejects_negative_premium() {
  is_ratio_acceptable(-1_000_000, 100_000_000) == False
}

test ratio_boundary_exactly_at_max() {
  // Minimum premium, coverage exactly 50x -> at the cap, accepted.
  is_premium_adequate(min_premium, min_premium * max_coverage_ratio) == True
}

// One lovelace past 50x, which `coverage / premium` would truncate back to 50.
// The premium sits at the minimum so only the ratio leg can reject it.
test ratio_truncation_one_lovelace_over_now_rejected_a014() {
  is_premium_adequate(min_premium, min_premium * max_coverage_ratio + 1) == False
}

test ratio_at_exactly_50x_passes() {
  is_premium_adequate(min_premium, min_premium * max_coverage_ratio) == True
}

test ratio_clearly_over_max() {
  is_premium_adequate(min_premium, min_premium * ( max_coverage_ratio + 1 )) == False
}

// Fractional over-coverage past the one-lovelace edge is refused too.
test ratio_post_a014_rejects_fractional_overshoot() {
  // 2_000_001 * 50 = 100_000_050 < 100_000_100
  is_ratio_acceptable(2_000_001, 100_000_100) == False
}

test net_premium_zero_fee() {
  net_premium(10_000_000, 0) == 10_000_000
}

test cancellation_fee_on_minimum_premium() {
  calculate_cancellation_fee(min_premium) == min_premium / 10
}

test refund_always_less_than_premium() {
  let premium = 50_000_000
  calculate_refund(premium) < premium
}

// ---------------------------------------------------------------------------
// Treasury Cut Tests
// ---------------------------------------------------------------------------

// A zero cut lets the donation field be `None` when nothing is owed.
test treasury_cut_zero_premium_yields_zero() {
  calculate_treasury_cut(0, 200, 2_500) == 0
}

test treasury_cut_zero_fee_yields_zero() {
  calculate_treasury_cut(10_000_000_000, 0, 2_500) == 0
}

// The deployed pin: 200 bps fee, 2500 bps share.
test treasury_cut_default_100ada_premium() {
  // 100_000_000 * 200 / 10_000 * 2_500 / 10_000
  //   = 2_000_000 * 2_500 / 10_000
  //   = 500_000
  calculate_treasury_cut(100_000_000, 200, 2_500) == 500_000
}

test treasury_cut_large_premium_no_overflow() {
  // 10_000_000_000_000 * 200 / 10_000 * 2_500 / 10_000
  //   = 200_000_000_000 * 2_500 / 10_000
  //   = 50_000_000_000
  calculate_treasury_cut(10_000_000_000_000, 200, 2_500) == 50_000_000_000
}

// The cut rounds down, so a fractional lovelace never makes a valid tx fail
// as an under-donation.
test treasury_cut_tiny_premium_floors_to_zero() {
  // 1 * 200 / 10_000 * 2_500 / 10_000
  //   = 0 * 2_500 / 10_000
  //   = 0
  calculate_treasury_cut(1, 200, 2_500) == 0
}

// cut == fee * share_bps / 10_000, on a premium not divisible by both stages.
test treasury_cut_matches_fee_times_share() {
  let premium = 250_000_000
  let fee = calculate_protocol_fee(premium, 200)
  let expected = fee * 2_500 / 10_000
  calculate_treasury_cut(premium, 200, 2_500) == expected
}

// ---------------------------------------------------------------------------
// Floored fee and partner split
// ---------------------------------------------------------------------------

test fee_total_floors_to_min_utxo_on_small_premium() {
  // 20 ADA premium, 2% fee = 0.4 ADA raw, floors to 2 ADA fee_total.
  calculate_fee_total(20_000_000, 200, 2_000_000) == 2_000_000
}

test fee_total_passes_through_on_threshold_premium() {
  // 100 ADA premium, 2% fee = 2 ADA raw, exactly at floor.
  calculate_fee_total(100_000_000, 200, 2_000_000) == 2_000_000
}

test fee_total_above_floor_on_500_ada() {
  // 500 ADA premium, 2% fee = 10 ADA raw, above floor.
  calculate_fee_total(500_000_000, 200, 2_000_000) == 10_000_000
}

test net_pool_growth_on_20_ada_premium_yields_18_ada() {
  // 20 ADA premium, 2 ADA floored fee → net = 18 ADA.
  calculate_net_pool_growth(20_000_000, 200, 2_000_000) == 18_000_000
}

test net_pool_growth_on_100_ada_premium_yields_98_ada() {
  // 100 ADA premium: raw_fee = floor = 2 ADA, net = 98 ADA.
  calculate_net_pool_growth(100_000_000, 200, 2_000_000) == 98_000_000
}

test net_pool_growth_on_500_ada_premium_yields_490_ada() {
  // 500 ADA premium: fee_total = 10 ADA, net = 490 ADA.
  calculate_net_pool_growth(500_000_000, 200, 2_000_000) == 490_000_000
}

test split_solo_policy_routes_full_fee_total_to_team() {
  // fee_total = 2 ADA, no partner → team = 2, partner = 0.
  let (team, partner) =
    calculate_protocol_fee_split(2_000_000, 0, 2_000_000)
  team == 2_000_000 && partner == 0
}

test split_partner_at_max_cap_500_ada_premium_absorbs() {
  // 500 ADA premium, fee_total = 10 ADA, partner @ 20% (2000 bps):
  //   partner_cut_raw = 10 × 2000 / 10_000 = 2 ADA (exactly at floor)
  // 2 >= min_utxo, so partner_cut = 2, team_cut = 8.
  let (team, partner) =
    calculate_protocol_fee_split(10_000_000, 2_000, 2_000_000)
  team == 8_000_000 && partner == 2_000_000
}

test split_silent_absorb_on_500_ada_premium_15pct_partner() {
  // 500 ADA premium, fee_total = 10 ADA, partner @ 15% (1500 bps):
  //   partner_cut_raw = 10 × 1500 / 10_000 = 1.5 ADA (below floor)
  // partner_cut absorbed → 0, team_cut = full 10 ADA.
  let (team, partner) =
    calculate_protocol_fee_split(10_000_000, 1_500, 2_000_000)
  team == 10_000_000 && partner == 0
}

test split_partner_above_floor_on_1000_ada_premium_15pct() {
  // 1000 ADA premium, fee_total = 20 ADA, partner @ 15%:
  //   partner_cut_raw = 20 × 1500 / 10_000 = 3 ADA (above floor)
  // partner_cut = 3, team_cut = 17.
  let (team, partner) =
    calculate_protocol_fee_split(20_000_000, 1_500, 2_000_000)
  team == 17_000_000 && partner == 3_000_000
}

test split_sum_equals_fee_total_silently_absorbed() {
  // team + partner == fee_total whether or not the partner cut is absorbed.
  let fee_total = 12_345_678
  let (team, partner) =
    calculate_protocol_fee_split(fee_total, 1_337, 2_000_000)
  team + partner == fee_total
}

test split_zero_fee_yields_zero_both_sides() {
  // The min-utxo floor keeps fee_total above 0; the split still returns zeros.
  let (team, partner) = calculate_protocol_fee_split(0, 2_000, 2_000_000)
  team == 0 && partner == 0
}

test split_partner_share_zero_routes_full_fee_to_team() {
  // A datum may carry a partner_address with share 0; the split matches solo.
  let (team, partner) =
    calculate_protocol_fee_split(2_000_000, 0, 2_000_000)
  team == 2_000_000 && partner == 0
}

test net_premium_v12_compat_unchanged_for_large_premium() {
  // Above the floor fee_total == raw_fee, so the two net forms agree.
  net_premium(500_000_000, 200) == calculate_net_pool_growth(
    500_000_000,
    200,
    2_000_000,
  )
}

test net_premium_v12_diverges_from_v12_2_on_small_premium() {
  // Below 100 ADA only calculate_net_pool_growth applies the floor.
  let v12_net = net_premium(20_000_000, 200)
  let v12_2_net = calculate_net_pool_growth(20_000_000, 200, 2_000_000)
  v12_net == 19_600_000 && v12_2_net == 18_000_000 && v12_net != v12_2_net
}

// ---------------------------------------------------------------------------
// Property-style invariant tests
// ---------------------------------------------------------------------------

test invariant_1_premium_conservation_holds() {
  // premium == net_pool_growth + team_cut + partner_cut.
  let premium = 12_345_678
  let fee_total = calculate_fee_total(premium, 200, 2_000_000)
  let (team, partner) =
    calculate_protocol_fee_split(fee_total, 1_500, 2_000_000)
  let net = premium - fee_total
  premium == net + team + partner
}

test invariant_2_fee_floor_holds_on_small_premium() {
  let fee_total = calculate_fee_total(20_000_000, 200, 2_000_000)
  fee_total >= 2_000_000 && fee_total >= 400_000
}

test invariant_2_fee_floor_holds_on_large_premium() {
  let fee_total = calculate_fee_total(500_000_000, 200, 2_000_000)
  fee_total >= 2_000_000 && fee_total >= 10_000_000
}

test invariant_3_partner_consistency_silent_absorb_at_500() {
  let (_, partner) =
    calculate_protocol_fee_split(10_000_000, 1_500, 2_000_000)
  partner == 0 || partner >= 2_000_000
}

test invariant_3_partner_consistency_above_floor_at_1000() {
  let (_, partner) =
    calculate_protocol_fee_split(20_000_000, 1_500, 2_000_000)
  partner == 0 || partner >= 2_000_000
}

test invariant_4_team_safe_silent_absorb_path() {
  let fee_total = calculate_fee_total(100_000_000, 200, 2_000_000)
  let (team, _) =
    calculate_protocol_fee_split(fee_total, 2_000, 2_000_000)
  team >= 2_000_000
}

test invariant_4_team_safe_partner_pays_path() {
  let fee_total = calculate_fee_total(1_000_000_000, 200, 2_000_000)
  let (team, partner) =
    calculate_protocol_fee_split(fee_total, 2_000, 2_000_000)
  team >= 2_000_000 && team == 16_000_000 && partner == 4_000_000
}

test invariant_4_team_safe_solo_path() {
  let fee_total = calculate_fee_total(20_000_000, 200, 2_000_000)
  let (team, _) =
    calculate_protocol_fee_split(fee_total, 0, 2_000_000)
  team >= 2_000_000
}

test invariant_7_pool_delta_20_ada() {
  calculate_net_pool_growth(20_000_000, 200, 2_000_000) == 18_000_000
}

test invariant_7_pool_delta_500_ada() {
  calculate_net_pool_growth(500_000_000, 200, 2_000_000) == 490_000_000
}

test invariant_7_pool_delta_breakeven_at_100_ada() {
  calculate_net_pool_growth(100_000_000, 200, 2_000_000) == 98_000_000
}
