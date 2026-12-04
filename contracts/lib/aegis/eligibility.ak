//// Swappable eligibility rules: the strike-, duration- and vol-aware premium
//// floor and the product dispatch. This is the one part of coverage pricing
//// that upgrades through the registry beacon without a vault redeploy. Oracle
//// resolution and freshness stay in the immutable vault, which supplies a
//// resolved spot.
////
//// Trust boundary: the logic returns a Bool over numbers the vault supplies
//// and pins to the real policy outputs. A malicious enacted logic can only
//// approve an underpriced policy or deny a fair one, a repricing attack bounded
//// by the 72h timelock that lets LPs exit first. It cannot move value, mint
//// aLP, redirect a payout, or change the spot, premium or coverage.

use aegis/floor_table.{
  meets_barrier_floor, meets_depeg_floor, depeg_strike_in_band,
  min_strike_distance_bps,
}
use aegis/types.{Barrier, Depeg, RiskClass, depeg_eligible_nfts}
use aiken/collection/list

/// Per-policy terms the vault pins to each new policy output. `oracle_nft`
/// restricts the Depeg branch to established-stablecoin feeds; Barrier ignores
/// it.
pub type PolicyTerms {
  risk_class: RiskClass,
  strike: Int,
  premium: Int,
  coverage: Int,
  term_days: Int,
  oracle_nft: ByteArray,
}

/// The withdraw redeemer. `spot` is the vault-resolved, fresh spot that every
/// barrier policy in the batch is priced against; Depeg entries ignore it.
pub type EligibilityClaim {
  spot: Int,
  policies: List<PolicyTerms>,
}

/// Barrier strike distance in bps, `(spot - strike) / spot`, rounded down.
/// Requires spot > 0, which `policy_eligible` checks.
pub fn barrier_distance_bps(spot: Int, strike: Int) -> Int {
  ( spot - strike ) * 10_000 / spot
}

/// Mirrors `policy_floor_ok` in validators/pool.ak without the freshness check.
pub fn policy_eligible(spot: Int, p: PolicyTerms) -> Bool {
  when p.risk_class is {
    Barrier ->
      if spot <= 0 {
        False
      } else {
        let d_bps = barrier_distance_bps(spot, p.strike)
        d_bps >= min_strike_distance_bps && meets_barrier_floor(
          p.premium,
          p.coverage,
          d_bps,
          p.term_days,
        )
      }
    Depeg ->
      list.has(depeg_eligible_nfts, p.oracle_nft) && depeg_strike_in_band(
        p.strike,
      ) && meets_depeg_floor(p.premium, p.coverage, p.term_days)
  }
}

/// Every policy must clear the floor. An empty list passes; the vault refuses
/// a 0-policy Underwrite on its own, since it has no coverage to reserve.
pub fn claim_eligible(claim: EligibilityClaim) -> Bool {
  list.all(claim.policies, fn(p) { policy_eligible(claim.spot, p) })
}

// ---------------------------------------------------------------------------
// Floor-cell values are pinned in floor_table.ak. These tests prove the
// dispatch and the gates: min strike distance, depeg band and allowlist, spot
// guard, all-must-pass.
// ---------------------------------------------------------------------------

// A 30d barrier at 4000 bps from spot 100, with a premium of 50% of coverage,
// far above every barrier floor cell.
fn barrier_ok() -> PolicyTerms {
  PolicyTerms {
    risk_class: Barrier,
    strike: 60,
    premium: 500_000_000,
    coverage: 1_000_000_000,
    term_days: 30,
    oracle_nft: #"",
  }
}

test eligibility_barrier_generous_premium_passes() {
  policy_eligible(100, barrier_ok())
}

test eligibility_barrier_below_min_strike_distance_rejected() {
  // 1000 bps is under the 1500 bps minimum; no premium buys a near-money barrier.
  let near = PolicyTerms { ..barrier_ok(), strike: 90 }
  !policy_eligible(100, near)
}

test eligibility_barrier_underpriced_premium_rejected() {
  // A premium of 0.001% of coverage misses the floor even at a deep strike.
  let cheap = PolicyTerms { ..barrier_ok(), premium: 10 }
  !policy_eligible(100, cheap)
}

test eligibility_barrier_nonpositive_spot_fails_closed() {
  and {
    !policy_eligible(0, barrier_ok()),
    !policy_eligible(-5, barrier_ok()),
  }
}

test eligibility_barrier_ignores_oracle_nft() {
  // The depeg allowlist gates only Depeg.
  policy_eligible(100, PolicyTerms { ..barrier_ok(), oracle_nft: #"deadbeef" })
}

// A depeg policy on the network's first allowlisted feed with an in-band
// strike. Tests using it pass vacuously when the allowlist is empty.
fn depeg_ok() -> PolicyTerms {
  let nft =
    when depeg_eligible_nfts is {
      [first, ..] -> first
      [] -> #""
    }
  PolicyTerms {
    risk_class: Depeg,
    // 80% of a $1 peg scaled 1e6, inside the 50%-95% insurable band.
    strike: 800_000,
    premium: 500_000_000,
    coverage: 1_000_000_000,
    term_days: 30,
    oracle_nft: nft,
  }
}

test eligibility_depeg_allowlisted_in_band_passes() {
  when depeg_eligible_nfts is {
    [] -> True
    _ -> policy_eligible(0, depeg_ok())
  }
}

test eligibility_depeg_non_allowlisted_feed_rejected() {
  // Refuses an ADA or BTC feed labelled Depeg, which would skip the barrier
  // floor and spot read through the cheaper duration-only depeg floor.
  !policy_eligible(0, PolicyTerms { ..depeg_ok(), oracle_nft: #"c0ffee" })
}

test eligibility_depeg_out_of_band_strike_rejected() {
  // A strike at 99% of peg is above the 95% insurable ceiling.
  when depeg_eligible_nfts is {
    [] -> True
    _ -> !policy_eligible(0, PolicyTerms { ..depeg_ok(), strike: 990_000 })
  }
}

test eligibility_depeg_does_not_use_spot() {
  // The depeg trigger sits near peg by construction, so spot 0 still passes.
  when depeg_eligible_nfts is {
    [] -> True
    _ -> policy_eligible(0, depeg_ok())
  }
}

test eligibility_claim_all_must_pass() {
  let good = barrier_ok()
  let bad = PolicyTerms { ..barrier_ok(), premium: 1 }
  and {
    claim_eligible(EligibilityClaim { spot: 100, policies: [good, good] }),
    // one bad policy fails the whole claim
    !claim_eligible(EligibilityClaim { spot: 100, policies: [good, bad] }),
  }
}

test eligibility_claim_empty_is_vacuously_true() {
  claim_eligible(EligibilityClaim { spot: 100, policies: [] })
}
