//// LP share math and the per-arm accounting predicates of the immutable vault.
//// `backing` is the vault's derived spendable lovelace (utxo - min_utxo -
//// reserve), so a donation, which lands in `reserve`, cannot move the share price.
////
//// Shares carry the ERC-4626 virtual-offset defense: the `+ OFFSET` and `+ 1`
//// virtual terms make the "deposit 1, donate a lot, steal the next depositor's
//// funds" inflation attack cost OFFSET times the victim's deposit.

use aegis/eligibility.{PolicyTerms}
use aegis/floor_table.{
  depeg_peg_is_healthy, depeg_strike_in_band, min_strike_distance_bps,
}
use aegis/pricing.{is_ratio_acceptable}
use aegis/test_helpers/fixtures
use aegis/types.{
  Barrier, Depeg, PolicyDatum, RiskClass, claim_waiting_period_ms,
  max_policy_term_ms, max_reading_validity_ms, min_policy_term_ms, min_premium,
  price_scale, trailing_low_window_ms,
}
use cardano/address.{Address, Inline, Script, VerificationKey}

/// Virtual-share offset. An inflation attack costs this multiple of the victim's
/// deposit; 10^6 is ample and keeps share magnitudes well inside Int.
pub const vshare_offset: Int = 1_000_000

/// Explicit equality: a derived `==` on a sum type is a known silent miscompile
/// in the Windows aiken build.
pub fn risk_class_eq(a: RiskClass, b: RiskClass) -> Bool {
  when a is {
    Barrier ->
      when b is {
        Barrier -> True
        Depeg -> False
      }
    Depeg ->
      when b is {
        Barrier -> False
        Depeg -> True
      }
  }
}

/// Only AddLiquidity and RemoveLiquidity may mint or burn aLP. The vault calls
/// this from `base_ok`, which every arm conjoins, so no arm can omit it: an aLP
/// co-mint inside Underwrite or Claim would be redeemable later through
/// RemoveLiquidity.
pub fn alp_mint_allowed(redeemer: VaultRedeemer, alp_minted: Int) -> Bool {
  when redeemer is {
    AddLiquidity { .. } -> True
    RemoveLiquidity { .. } -> True
    _ -> alp_minted == 0
  }
}

/// Refuses a `payout_address` whose payment credential is the vault or policy
/// script: the vault's own continuation would then satisfy the payout check, so
/// the insured is cheated and the coverage stays in the pool. Matching the
/// payment credential alone also refuses any stake credential grafted onto it.
/// `None` pays the insured directly. Underwrite checks it at sale and Claim again
/// at payout.
pub fn payout_not_aliased(
  payout: Option<Address>,
  vault_hash: ByteArray,
  policy_hash: ByteArray,
) -> Bool {
  when payout is {
    None -> True
    Some(a) -> and {
        a.payment_credential != Script(vault_hash),
        a.payment_credential != Script(policy_hash),
      }
  }
}

/// The `PolicyTerms` the swappable logic judged must equal, field for field, the
/// `PolicyDatum` the vault pins into the policy output. With the vault also
/// requiring the redeemer's spot to equal its own resolved spot, a logic cannot
/// approve one set of numbers while the output carries another (a cheap premium
/// against a large coverage). `term_days` is floored from the pinned window, as
/// the floor table's T bands floor it.
pub fn terms_match_datum(t: PolicyTerms, pd: PolicyDatum) -> Bool {
  and {
    t.strike == pd.strike_price,
    t.premium == pd.premium_paid,
    t.coverage == pd.coverage_amount,
    t.oracle_nft == pd.oracle_nft,
    risk_class_eq(t.risk_class, pd.risk_class),
    t.term_days == ( pd.expiry_time - pd.start_time ) / 86_400_000,
  }
}

/// The Underwrite floor the immutable vault enforces itself, over the spot its
/// pinned resolver produced; a logic or redeemer never supplies `resolved_spot`.
/// The actuarial curve belongs to the swappable eligibility logic, so a hostile
/// enacted logic can at worst price between this floor and the correct curve, a
/// bounded under-pricing that the 72 h registry timelock covers.
///
/// `in_mandate` says the feed is in the governed mandate list.
/// `in_depeg_allowlist` says it is in `depeg_eligible_nfts`, which keeps any
/// other feed off the cheap duration-only depeg floor.
pub fn underwrite_baseline_ok(
  risk_class: RiskClass,
  resolved_spot: Int,
  resolved_min_12h: Int,
  strike: Int,
  premium: Int,
  coverage: Int,
  term_ms: Int,
  in_mandate: Bool,
  in_depeg_allowlist: Bool,
  // Governed Budgets.min_premium / term_min_ms / term_max_ms, rail-bounded and
  // passed in so the compiled constants stay off the vault's hash.
  min_premium_b: Int,
  term_min_ms: Int,
  term_max_ms: Int,
) -> Bool {
  and {
    // The pool underwrites only feeds in its governed mandate list.
    in_mandate,
    // The strike must clear the reading's trailing low as well as its spot. A
    // spot print can be up to `max_spot_age_ms` stale, so a buyer watching a DEX
    // could buy cover on a barrier already through, wait out the claim period and
    // collect on a loss that predates the term. The trailing low remembers the
    // break the stale spot missed. Refusing the sale costs an honest claimant
    // nothing, where a backward-looking claim rule would deny a genuine in-term
    // break whose window also held an older dip.
    //
    // Parsers default `min_price_12h` to spot when the publisher writes no key
    // 3, so on a 3-key feed this collapses to the spot gate below.
    resolved_min_12h > strike,
    // min-premium + coverage/premium ratio baseline (prevents zero / negative /
    // absurd premium regardless of what the swappable logic says)
    premium >= min_premium_b && is_ratio_acceptable(premium, coverage),
    // Duration ceiling: the vault bounds how long LP capital can be locked, so a
    // hostile logic's worst case stays a bounded under-pricing with no
    // arbitrarily long-dated cheap option.
    term_ms > 0,
    term_ms <= term_max_ms,
    // Duration floor: `floor_table.t_band_index` maps every `t_days < 7` to band
    // 0, a literal 0 bps in every strike-distance band, so a shorter term would
    // carry no actuarial premium at all.
    term_ms >= term_min_ms,
    when risk_class is {
      Barrier ->
        // near-money guard over the VAULT-resolved spot (>= 15% strike distance)
        resolved_spot > 0 && {
          let d_bps = ( resolved_spot - strike ) * 10_000 / resolved_spot
          d_bps >= min_strike_distance_bps
        }
      Depeg ->
        and {
          // Only established-stablecoin feeds may take the cheap duration-only
          // depeg floor, and the strike must sit in the band.
          in_depeg_allowlist,
          depeg_strike_in_band(strike),
          // The arm needs no `resolved_spot > 0` or
          // `d_bps >= min_depeg_distance_bps` conjunct: `depeg_strike_in_band`
          // caps the strike at 95% of peg and `depeg_peg_is_healthy` pins spot at
          // >= 99% of peg, so the tightest admissible pair, 950_000 against
          // 990_000, is 404 bps apart, twice the 200 bps margin, and a healthy peg
          // is positive. `floor_table
          // ::depeg_band_and_healthy_peg_imply_the_distance_margin` pins that
          // implication, so widening the band or softening the peg floor fails a
          // test.
          //
          // The peg itself must be intact. A spot-relative margin only proves
          // the strike is out of the money: a coin already collapsed to ~$0.52
          // would clear it at a $0.50 strike and buy cover priced off the
          // healthy-peg hazard curve. Anchoring to the peg keeps deep
          // total-collapse cover buyable while the peg holds and refuses a live
          // depeg at any depth.
          depeg_peg_is_healthy(resolved_spot),
        }
    }
  }
}

// ---------------------------------------------------------------------------
// Vault datum and redeemer. One canonical Vault UTxO carries the one-shot pool
// NFT and all LP value; backing is derived from its lovelace and never stored.
//
// Exits are atomic: RemoveLiquidity burns the exiter's own aLP in the same tx
// and pays pro-rata of liquid backing. The ledger refuses a burn of tokens the
// tx does not hold, so there is no exit intent to forge. A queued exit must
// bind its intent to a real burn through a minted intent token, since a bare
// datum field can be forged.
// ---------------------------------------------------------------------------

pub type VaultState {
  Vault {
    lp_supply: Int,
    active_coverage: Int,
    reserve: Int,
    registry_nft: ByteArray,
  }
}

pub type VaultRedeemer {
  /// permissionless deposit; mints aLP pro-rata on the full pool total
  AddLiquidity { amount: Int }
  /// atomic exit; burn the caller's own aLP, pay pro-rata of liquid backing
  RemoveLiquidity { shares: Int }
  /// segregated first-loss/donation credit; no aLP minted
  DepositRevenue { amount: Int }
  Underwrite { coverage: Int, premium: Int }
  Claim { payout: Int }
  AcceptCancellation
  Expire { total_returned: Int }
}

/// aLP minted for a deposit; `base` and `lp_supply` are pre-deposit. A first
/// deposit (supply 0, base 0) mints deposit * OFFSET. The caller must refuse a
/// result of 0, which a dust deposit into a large pool rounds to.
pub fn lp_mint(deposit: Int, base: Int, lp_supply: Int) -> Int {
  deposit * ( lp_supply + vshare_offset ) / ( base + 1 )
}

/// Inverse of `lp_mint`; the shared virtual terms make a round trip conserve.
/// Exits pass `base = backing`, so burning at most `lp_supply` shares yields at
/// most liquid backing and never reaches parked coverage.
pub fn lp_withdraw(lp_burned: Int, base: Int, lp_supply: Int) -> Int {
  lp_burned * ( base + 1 ) / ( lp_supply + vshare_offset )
}

// ---------------------------------------------------------------------------
// Backing + pool total.
// ---------------------------------------------------------------------------

/// Liquid backing behind aLP, floored at 0 for an unfunded vault or a reserve
/// above the balance. Written coverage has left the vault for self-funded policy
/// UTxOs, so it is outside this figure.
pub fn derive_backing(own_lovelace: Int, min_utxo: Int, reserve: Int) -> Int {
  let b = own_lovelace - min_utxo - reserve
  if b > 0 {
    b
  } else {
    0
  }
}

/// LP-attributable capital: liquid backing plus the coverage parked in live
/// policies, which returns on expiry and is lost on a claim. Deposits must price
/// against this total; pricing against `backing` alone over-mints to a joining
/// LP and dilutes the incumbents. It is rebuilt from physical lovelace and the
/// vault-controlled `active_coverage` counter, so there is no stored total for a
/// malicious logic to inflate.
pub fn pool_total(backing: Int, active_coverage: Int) -> Int {
  backing + active_coverage
}

// ---------------------------------------------------------------------------
// Arm accounting predicates: the money math of each arm. The validator checks
// structural continuity (NFT, value preservation, registry pin). Each predicate
// pins every datum field its arm does not change.
// ---------------------------------------------------------------------------

/// AddLiquidity mints exactly the pro-rata aLP against `pool_total`, grows the
/// vault by the deposit and moves only `lp_supply`. `alp_minted` is the tx's net
/// aLP mint.
pub fn add_liquidity_ok(
  old: VaultState,
  new: VaultState,
  amount: Int,
  backing: Int,
  own_lovelace: Int,
  cont_lovelace: Int,
  alp_minted: Int,
) -> Bool {
  let lp_supply = old.lp_supply
  let active_coverage = old.active_coverage
  let reserve = old.reserve
  let ns = new.lp_supply
  let nc = new.active_coverage
  let nr = new.reserve
  let minted = lp_mint(amount, pool_total(backing, active_coverage), lp_supply)
  and {
    amount > 0,
    alp_minted == minted,
    minted > 0,
    cont_lovelace == own_lovelace + amount,
    ns == lp_supply + minted,
    nc == active_coverage,
    nr == reserve,
  }
}

/// RemoveLiquidity burns exactly `shares` aLP and pays pro-rata of liquid
/// backing. `paid` is the lovelace sent to the exiter's address, which the
/// validator checks. While coverage is parked the exiter receives less than a
/// full-book share and forgoes that coverage's pending risk and reward.
pub fn remove_liquidity_ok(
  old: VaultState,
  new: VaultState,
  shares: Int,
  backing: Int,
  own_lovelace: Int,
  cont_lovelace: Int,
  alp_minted: Int,
  paid: Int,
) -> Bool {
  let lp_supply = old.lp_supply
  let active_coverage = old.active_coverage
  let reserve = old.reserve
  let ns = new.lp_supply
  let nc = new.active_coverage
  let nr = new.reserve
  let payout = lp_withdraw(shares, backing, lp_supply)
  and {
    shares > 0,
    shares <= lp_supply,
    // There is deliberately no exit-side book cap. The no-worsening form's
    // escape hatch is unreachable (disjunct 1 guarantees post_total >= 3*nc, so
    // the next pre_total >= 3*nc and the strict-`>` hatch never opens; every
    // other arm only grows the slack, and genesis writes active_coverage 0). In
    // practice it is the naive mirror, whose whole-pool exit allowance
    // `backing - 2*active_coverage` is zero at the 33% design point: it would
    // lock exits, and any buyer could freeze the pool ahead of an exit with a
    // permissionless pool-funded Underwrite for a premium of ~2% of the coverage
    // parked. The LP-vs-LP fairness gap stays as an accepted cost. An exit-side
    // cap must be laxer than the sale-side one so the design point is not the
    // lock point (e.g. `nc * 2`, leaving a third of the pool withdrawable at full
    // utilisation), and it needs an off-chain mirror in the same change.
    // Supply may not reach zero while coverage is parked. That coverage returns
    // on Expire, and with no shares outstanding the virtual-share offset prices a
    // later deposit of X at exactly X, so the returned book is reachable by
    // nobody. The last LP waits for the book to settle or leaves a share behind.
    ns > 0 || active_coverage == 0,
    alp_minted == -shares,
    paid >= payout,
    cont_lovelace == own_lovelace - payout,
    ns == lp_supply - shares,
    nc == active_coverage,
    nr == reserve,
  }
}

pub fn deposit_revenue_ok(
  old: VaultState,
  new: VaultState,
  amount: Int,
  own_lovelace: Int,
  cont_lovelace: Int,
  alp_minted: Int,
) -> Bool {
  let lp_supply = old.lp_supply
  let active_coverage = old.active_coverage
  let reserve = old.reserve
  let ns = new.lp_supply
  let nc = new.active_coverage
  let nr = new.reserve
  and {
    amount > 0,
    alp_minted == 0,
    cont_lovelace == own_lovelace + amount,
    nr == reserve + amount,
    ns == lp_supply,
    nc == active_coverage,
  }
}

/// Underwrite moves `coverage` out of the vault into the self-funded policy UTxO
/// and grows `active_coverage` by the same amount, so `pool_total` is preserved.
/// Of `premium`, `net_growth` stays in the vault and the fee goes to team and
/// partner outputs the validator checks.
pub fn underwrite_ok(
  old: VaultState,
  new: VaultState,
  coverage: Int,
  premium: Int,
  net_growth: Int,
  own_lovelace: Int,
  cont_lovelace: Int,
  marker_minted: Int,
  policy_lovelace: Int,
  min_utxo: Int,
) -> Bool {
  let lp_supply = old.lp_supply
  let active_coverage = old.active_coverage
  let reserve = old.reserve
  let ns = new.lp_supply
  let nc = new.active_coverage
  let nr = new.reserve
  let post_backing = derive_backing(cont_lovelace, min_utxo, reserve)
  let post_total = pool_total(post_backing, nc)
  and {
    coverage > 0,
    premium > 0,
    net_growth >= 0,
    // coverage must clear min-utxo so the exact-funded policy output is valid
    coverage >= min_utxo,
    cont_lovelace == own_lovelace + net_growth - coverage,
    nc == active_coverage + coverage,
    ns == lp_supply,
    nr == reserve,
    marker_minted == 1,
    policy_lovelace >= coverage,
    // 33% accumulation cap: the live book <= 1/3 of the total
    nc * 3 <= post_total,
  }
}

/// True when the reading carries a trailing-low timestamp. `low_observed_at` is
/// 0 when the publisher wrote no key 4, as every live depeg feed does. A 3-key
/// reading settles on spot alone; a 5-key reading may also use its trailing low.
pub fn has_trailing_low(low_observed_at: Int) -> Bool {
  low_observed_at > 0
}

/// The reading shows the strike was already broken before this policy started.
/// The cover had not attached, so paying would sell a free option: buy on a
/// stale print while the price is already through the strike, wait out the
/// period, collect on a breach that predates the term.
///
/// Only a reading with a trailing low can show this; a 3-key reading leaves the
/// veto disarmed. `underwrite_baseline_ok` refuses to sell such a policy
/// (`resolved_min_12h > strike`), so the veto can fire only in the minutes
/// between the strike-setting print and `start_time`, and never denies an honest
/// in-term break.
pub fn pre_start_breach(
  min_price_12h: Int,
  low_observed_at: Int,
  strike: Int,
  start_time: Int,
) -> Bool {
  and {
    has_trailing_low(low_observed_at),
    min_price_12h <= strike,
    low_observed_at < start_time,
  }
}

/// The barrier is touched when spot is at or under the strike, or when the
/// trailing low is at or under the strike and fell during the policy
/// (`low_observed_at >= start_time`), and the reading shows no pre-start breach.
/// Claim requires touched and Cancel requires untouched, so both read this one
/// definition.
pub fn barrier_touched(
  spot: Int,
  min_price_12h: Int,
  low_observed_at: Int,
  strike: Int,
  start_time: Int,
) -> Bool {
  and {
    !pre_start_breach(min_price_12h, low_observed_at, strike, start_time),
    spot <= strike || min_price_12h <= strike && low_observed_at >= start_time,
  }
}

/// A reading is fresh for settlement when the tx window sits inside its
/// [observed_at, valid_until] validity. Claim and Cancel want a recent reading
/// (`tx_lower >= observed_at`), the opposite direction from the Underwrite
/// freshness leg.
///
/// It also bounds the publisher-authored `low_observed_at` against the reading
/// it travels with, since that field alone decides whether a touch fell during
/// the policy:
///   * a low stamped after its own reading makes a pre-policy touch look
///     in-term, paying full coverage on an event that already happened;
///   * a low stamped before the trailing window reads as untouched, denying a
///     genuine claim and letting Cancel refund an in-the-money policy.
/// Every arm that judges a reading routes through here, so a new settlement arm
/// inherits the bound.
pub fn reading_fresh(
  low_observed_at: Int,
  observed_at: Int,
  valid_until: Int,
  tx_lower: Int,
  tx_upper: Int,
) -> Bool {
  and {
    // Bound the trailing low only when the reading carries one: a 3-key reading
    // has no key 4, and bounding its `0` sentinel would refuse the datum shape
    // every live depeg feed publishes. One conjunct per direction, so each is
    // deletable on its own against its own named test.
    !has_trailing_low(low_observed_at) || low_observed_at <= observed_at,
    !has_trailing_low(low_observed_at) || low_observed_at >= observed_at - trailing_low_window_ms,
    tx_lower >= observed_at,
    tx_lower <= valid_until,
    tx_upper <= valid_until,
    // The validator bounds the publisher's validity window: a feed with
    // `valid_until = observed_at + 100y` would otherwise stay claim-fresh forever
    // after its publisher dies or its price freezes.
    valid_until <= observed_at + max_reading_validity_ms,
  }
}

test reading_fresh_rejects_unbounded_publisher_validity() {
  // Refuses a publisher validity window past the ceiling even with the tx inside
  // it; without the ceiling a publisher could keep a reading claim-fresh forever.
  let observed_at = 1_700_000_000_000
  let hundred_years = 100 * 365 * 86_400_000
  !reading_fresh(
    observed_at,
    observed_at,
    observed_at + hundred_years,
    observed_at + 1_000,
    observed_at + 2_000,
  )
}

test reading_fresh_accepts_validity_at_the_ceiling() {
  // A validity window exactly at the ceiling is fresh: the bound is inclusive.
  let observed_at = 1_700_000_000_000
  reading_fresh(
    observed_at,
    observed_at,
    observed_at + max_reading_validity_ms,
    observed_at + 1_000,
    observed_at + 2_000,
  )
}

test reading_fresh_rejects_validity_one_ms_over_ceiling() {
  let observed_at = 1_700_000_000_000
  !reading_fresh(
    observed_at,
    observed_at,
    observed_at + max_reading_validity_ms + 1,
    observed_at + 1_000,
    observed_at + 2_000,
  )
}

/// The vault recomputes the claim trigger from a freshly resolved price and the
/// policy's pinned strike and window and trusts no stored verdict, so a policy
/// claims correctly after a newer logic is enacted. The freshness legs refuse a
/// stale-reading replay and `within_expiry` refuses a claim after expiry.
///
/// `waiting_period_ms` is the policy's pinned claim delay, enforced on
/// `within_start` above the trigger's disjunction: `spot <= strike` carries no
/// time gate, so a wait on the trailing-low disjunct alone would leave the
/// buy-stale, claim-next-block cycle open. The wait delays a claim without
/// erasing the event: the trailing low and `low_observed_at` keep a break inside
/// the period claimable after it, even once spot has recovered.
///
/// Cancel takes no waiting period: it asks only whether the policy is in the
/// money, and delaying that answer would hand the insured the optionality the
/// out-of-the-money check removes.
pub fn claim_trigger_ok(
  spot: Int,
  min_price_12h: Int,
  low_observed_at: Int,
  observed_at: Int,
  valid_until: Int,
  strike: Int,
  start_time: Int,
  expiry_time: Int,
  tx_lower: Int,
  tx_upper: Int,
  waiting_period_ms: Int,
) -> Bool {
  let within_start = tx_lower >= start_time + waiting_period_ms
  let within_expiry = tx_upper <= expiry_time
  and {
    barrier_touched(spot, min_price_12h, low_observed_at, strike, start_time),
    reading_fresh(
      low_observed_at,
      observed_at,
      valid_until,
      tx_lower,
      tx_upper,
    ),
    within_start,
    within_expiry,
  }
}

/// The waiting period this policy was sold under: the pin set at Underwrite, or
/// the CORE floor for its class when the datum carries no settlement pins.
/// Underwrite refuses a pin below that floor, so trusting a pin that travels in
/// the claimant-supplied policy can only lengthen the wait.
pub fn policy_waiting_period_ms(pd: PolicyDatum) -> Int {
  when pd.settlement_pins is {
    None -> claim_waiting_period_ms(pd.risk_class)
    Some(p) -> p.claim_waiting_period_ms
  }
}

/// The Pyth outage feed this policy was sold under. `#""` means no fallback: a
/// mandate arming no second leg carries it, and a datum without settlement pins
/// yields it. Underwrite binds the pin equal to the governed mandate's fallback,
/// so settlement resolves the leg from the policy alone, reads a feed governance
/// named for this underlying, and needs no registry input (Invariant S).
pub fn policy_fallback_feed_id(pd: PolicyDatum) -> ByteArray {
  when pd.settlement_pins is {
    None -> #""
    Some(p) -> p.fallback_feed_id
  }
}

/// Underwrite's check on the pin: a policy may disclose a wait at or above the
/// CORE floor for its class and no longer than its own term.
pub fn waiting_period_pin_ok(pd: PolicyDatum) -> Bool {
  when pd.settlement_pins is {
    None -> True
    Some(p) -> and {
        p.claim_waiting_period_ms >= claim_waiting_period_ms(pd.risk_class),
        p.claim_waiting_period_ms <= pd.expiry_time - pd.start_time,
      }
  }
}

/// Claim pays `payout`, the consumed policy's coverage, to the insured, returns
/// the policy UTxO's self-held lovelace (`policy_lovelace`) to the vault, burns
/// its marker and releases the coverage.
pub fn claim_ok(
  old: VaultState,
  new: VaultState,
  payout: Int,
  policy_coverage: Int,
  own_lovelace: Int,
  cont_lovelace: Int,
  policy_lovelace: Int,
  marker_minted: Int,
) -> Bool {
  let lp_supply = old.lp_supply
  let active_coverage = old.active_coverage
  let reserve = old.reserve
  let ns = new.lp_supply
  let nc = new.active_coverage
  let nr = new.reserve
  // First-loss draw: a claim's loss hits the `reserve` tranche before LP
  // backing. The policy self-funds the payout, so lowering the reserve counter
  // relabels that lovelace as backing and offsets the LP loss.
  let from_reserve =
    if payout <= reserve {
      payout
    } else {
      reserve
    }
  and {
    // payout is exactly the policy's coverage (no over/under-pay to the insured)
    payout == policy_coverage,
    payout >= 0,
    // cannot release more coverage than is outstanding
    payout <= active_coverage,
    cont_lovelace == own_lovelace + policy_lovelace - payout,
    nc == active_coverage - payout,
    nc >= 0,
    ns == lp_supply,
    nr == reserve - from_reserve,
    nr >= 0,
    marker_minted == -1,
  }
}

/// Expire returns an expired, unclaimed policy's self-held lovelace wholly to
/// the vault and releases its coverage, so the pool does not lose capacity as
/// policies age out. The validator checks expiry (`tx_lower > expiry_time`)
/// against the validity range.
pub fn expire_ok(
  old: VaultState,
  new: VaultState,
  coverage: Int,
  own_lovelace: Int,
  cont_lovelace: Int,
  policy_lovelace: Int,
  marker_minted: Int,
) -> Bool {
  let lp_supply = old.lp_supply
  let active_coverage = old.active_coverage
  let reserve = old.reserve
  let ns = new.lp_supply
  let nc = new.active_coverage
  let nr = new.reserve
  and {
    coverage > 0,
    // cannot release more coverage than is outstanding (keeps nc >= 0)
    coverage <= active_coverage,
    // every lovelace the policy self-held returns to the pool; none leaves
    cont_lovelace == own_lovelace + policy_lovelace,
    nc == active_coverage - coverage,
    nc >= 0,
    ns == lp_supply,
    nr == reserve,
    marker_minted == -1,
  }
}

/// AcceptCancellation: the insured cancels an out-of-the-money policy inside the
/// cancellation window and receives `refund` (`calculate_refund(premium)`, about
/// 90%). The retained premium is already in the vault as LP profit, and the
/// coverage returns to it. The validator lets only a policy with
/// `payout_address == None` cancel, so a buyer cannot pocket a refund on a
/// premium a DAO paid.
pub fn cancel_ok(
  old: VaultState,
  new: VaultState,
  coverage: Int,
  refund: Int,
  own_lovelace: Int,
  cont_lovelace: Int,
  policy_lovelace: Int,
  marker_minted: Int,
) -> Bool {
  let lp_supply = old.lp_supply
  let active_coverage = old.active_coverage
  let reserve = old.reserve
  let ns = new.lp_supply
  let nc = new.active_coverage
  let nr = new.reserve
  and {
    coverage > 0,
    coverage <= active_coverage,
    refund >= 0,
    // the refund can never exceed what the policy returns — no pool drain even
    // if a premium were somehow pinned absurdly large (defense in depth; the
    // validator separately binds refund == calculate_refund(pinned premium))
    refund <= policy_lovelace,
    cont_lovelace == own_lovelace + policy_lovelace - refund,
    nc == active_coverage - coverage,
    nc >= 0,
    ns == lp_supply,
    nr == reserve,
    marker_minted == -1,
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn vs(supply: Int, cov: Int, reserve: Int) -> VaultState {
  Vault { lp_supply: supply, active_coverage: cov, reserve, registry_nft: #"aa" }
}

test lp_mint_first_depositor_gets_offset_scaled_shares() {
  lp_mint(100_000_000, 0, 0) == 100_000_000 * vshare_offset
}

test lp_mint_dust_into_huge_pool_stays_positive_here() {
  let backing = 1_000_000_000
  let supply = 1_000_000_000 * vshare_offset
  lp_mint(1, backing, supply) > 0
}

test inflation_attack_is_unprofitable() {
  // First depositor puts in 1 lovelace, then donates 10^12. Donations land in
  // `reserve`, outside backing; this takes the worse case where the donation does
  // reach backing, and the virtual shares still protect the victim.
  let attacker_deposit = 1
  let att_shares = lp_mint(attacker_deposit, 0, 0)
  let donation = 1_000_000_000_000
  let backing_after = attacker_deposit + donation
  let victim_deposit = 100_000_000
  let victim_shares = lp_mint(victim_deposit, backing_after, att_shares)
  let total_shares = att_shares + victim_shares
  let total_backing = backing_after + victim_deposit
  let attacker_redeem = lp_withdraw(att_shares, total_backing, total_shares)
  and {
    att_shares == vshare_offset,
    victim_shares > 0,
    attacker_redeem <= attacker_deposit + donation,
  }
}

test lp_roundtrip_returns_about_deposit() {
  let deposit = 500_000_000
  let shares = lp_mint(deposit, 0, 0)
  let out = lp_withdraw(shares, deposit, shares)
  and {
    out <= deposit,
    out >= deposit - 2,
  }
}

test lp_second_depositor_pro_rata_is_fair() {
  let d = 1_000_000_000
  let s1 = lp_mint(d, 0, 0)
  let s2 = lp_mint(d, d, s1)
  let total_backing = d + d
  let total_supply = s1 + s2
  let lp2_out = lp_withdraw(s2, total_backing, total_supply)
  and {
    lp2_out <= d,
    lp2_out >= d - d / 1_000_000,
  }
}

// --- backing derivation ---

test derive_backing_subtracts_min_and_reserve() {
  derive_backing(1_000_000_000, 2_000_000, 50_000_000) == 948_000_000
}

test derive_backing_floors_at_zero() {
  and {
    derive_backing(1_000_000, 2_000_000, 0) == 0,
    derive_backing(10_000_000, 2_000_000, 50_000_000) == 0,
  }
}

// --- AddLiquidity ---

test add_liquidity_first_deposit_ok() {
  let old = vs(0, 0, 0)
  let minted = lp_mint(500_000_000, 0, 0)
  let new = vs(minted, 0, 0)
  add_liquidity_ok(old, new, 500_000_000, 0, 2_000_000, 502_000_000, minted)
}

test add_liquidity_wrong_mint_rejected() {
  let old = vs(0, 0, 0)
  let minted = lp_mint(500_000_000, 0, 0)
  let new = vs(minted, 0, 0)
  and {
    !add_liquidity_ok(old, new, 500_000_000, 0, 2_000_000, 502_000_000, minted + 1),
    !add_liquidity_ok(old, vs(minted + 1, 0, 0), 500_000_000, 0, 2_000_000, 502_000_000, minted),
  }
}

test add_liquidity_value_skim_rejected() {
  let old = vs(0, 0, 0)
  let minted = lp_mint(500_000_000, 0, 0)
  let new = vs(minted, 0, 0)
  !add_liquidity_ok(old, new, 500_000_000, 0, 2_000_000, 501_999_999, minted)
}

test add_liquidity_cannot_touch_coverage_or_reserve() {
  let old = vs(0, 0, 0)
  let minted = lp_mint(500_000_000, 0, 0)
  and {
    !add_liquidity_ok(old, vs(minted, 1, 0), 500_000_000, 0, 2_000_000, 502_000_000, minted),
    !add_liquidity_ok(old, vs(minted, 0, 1), 500_000_000, 0, 2_000_000, 502_000_000, minted),
  }
}

test add_liquidity_prices_against_full_book_not_just_liquid() {
  // LP1 deposits 1000 ADA, a 300 ADA policy is written (backing ~729, active 300)
  // and LP2 deposits 1000. Refuses pricing against liquid backing alone, which
  // over-mints to LP2 and dilutes LP1.
  let d = 1_000_000_000
  let s1 = lp_mint(d, 0, 0)
  let backing = 729_000_000
  let active = 300_000_000
  let minted_correct = lp_mint(d, pool_total(backing, active), s1)
  let minted_buggy = lp_mint(d, backing, s1)
  and {
    minted_correct < minted_buggy,
    add_liquidity_ok(vs(s1, active, 0), vs(s1 + minted_correct, active, 0), d, backing, backing + 2_000_000, backing + 2_000_000 + d, minted_correct),
    !add_liquidity_ok(vs(s1, active, 0), vs(s1 + minted_buggy, active, 0), d, backing, backing + 2_000_000, backing + 2_000_000 + d, minted_buggy),
  }
}

// --- RemoveLiquidity ---

test remove_liquidity_solo_full_returns_deposit() {
  let d = 500_000_000
  let s = lp_mint(d, 0, 0)
  let payout = lp_withdraw(s, d, s)
  let old = vs(s, 0, 0)
  let new = vs(0, 0, 0)
  and {
    remove_liquidity_ok(old, new, s, d, d + 2_000_000, d + 2_000_000 - payout, -s, payout),
    payout <= d,
    payout >= d - 2,
  }
}

test remove_liquidity_must_burn_exactly_shares() {
  let d = 500_000_000
  let s = lp_mint(d, 0, 0)
  let payout = lp_withdraw(s, d, s)
  let old = vs(s, 0, 0)
  let new = vs(0, 0, 0)
  and {
    // under-burn (attacker keeps aLP) -> reject
    !remove_liquidity_ok(old, new, s, d, d + 2_000_000, d + 2_000_000 - payout, -( s - 1 ), payout),
    // no burn at all -> reject
    !remove_liquidity_ok(old, new, s, d, d + 2_000_000, d + 2_000_000 - payout, 0, payout),
  }
}

test remove_liquidity_over_drain_rejected() {
  // Refuses a continuation one lovelace short of own - payout.
  let d = 500_000_000
  let s = lp_mint(d, 0, 0)
  let payout = lp_withdraw(s, d, s)
  let old = vs(s, 0, 0)
  let new = vs(0, 0, 0)
  !remove_liquidity_ok(old, new, s, d, d + 2_000_000, d + 2_000_000 - payout - 1, -s, payout)
}

test remove_liquidity_underpay_the_exiter_rejected() {
  // Refuses paying the exiter one lovelace under the pro-rata payout.
  let d = 500_000_000
  let s = lp_mint(d, 0, 0)
  let payout = lp_withdraw(s, d, s)
  let old = vs(s, 0, 0)
  let new = vs(0, 0, 0)
  !remove_liquidity_ok(old, new, s, d, d + 2_000_000, d + 2_000_000 - payout, -s, payout - 1)
}

test remove_liquidity_partial_pro_rata_is_fair() {
  // two equal LPs; LP1 removes all their shares, gets ~half the backing.
  let d = 500_000_000
  let s1 = lp_mint(d, 0, 0)
  let s2 = lp_mint(d, d, s1)
  let backing = d + d
  let supply = s1 + s2
  let payout = lp_withdraw(s1, backing, supply)
  let old = vs(supply, 0, 0)
  let new = vs(supply - s1, 0, 0)
  and {
    remove_liquidity_ok(old, new, s1, backing, backing + 2_000_000, backing + 2_000_000 - payout, -s1, payout),
    payout <= d + 1,
    payout >= d - 2,
  }
}

test remove_liquidity_payout_never_exceeds_backing() {
  // Burning the whole supply pays at most liquid backing, never parked coverage.
  let backing = 400_000_000
  let supply = 1_000_000 * vshare_offset
  let payout = lp_withdraw(supply, backing, supply)
  payout <= backing
}

// --- DepositRevenue ---

test deposit_revenue_ok_and_rejects_alp_mint() {
  let old = vs(1000, 500, 10)
  let new = vs(1000, 500, 10 + 40_000_000)
  and {
    deposit_revenue_ok(old, new, 40_000_000, 100_000_000, 140_000_000, 0),
    !deposit_revenue_ok(old, new, 40_000_000, 100_000_000, 140_000_000, 1),
    !deposit_revenue_ok(old, vs(1000, 500, 10), 40_000_000, 100_000_000, 140_000_000, 0),
  }
}

// --- Underwrite accounting ---

fn uw_old() -> VaultState {
  vs(1_000_000_000, 0, 0)
}

test underwrite_happy_path() {
  let old = uw_old()
  let new = vs(1_000_000_000, 300_000_000, 0)
  underwrite_ok(old, new, 300_000_000, 30_000_000, 29_000_000, 1_002_000_000, 731_000_000, 1, 300_000_000, 2_000_000)
}

test underwrite_rejects_coverage_inflation() {
  let old = uw_old()
  let bad = vs(1_000_000_000, 300_000_001, 0)
  !underwrite_ok(old, bad, 300_000_000, 30_000_000, 29_000_000, 1_002_000_000, 731_000_000, 1, 300_000_000, 2_000_000)
}

test underwrite_rejects_value_skim() {
  let old = uw_old()
  let new = vs(1_000_000_000, 300_000_000, 0)
  and {
    !underwrite_ok(old, new, 300_000_000, 30_000_000, 29_000_000, 1_002_000_000, 731_000_001, 1, 300_000_000, 2_000_000),
    !underwrite_ok(old, new, 300_000_000, 30_000_000, 29_000_000, 1_002_000_000, 731_000_000, 1, 299_999_999, 2_000_000),
  }
}

test underwrite_requires_exactly_one_marker() {
  let old = uw_old()
  let new = vs(1_000_000_000, 300_000_000, 0)
  and {
    !underwrite_ok(old, new, 300_000_000, 30_000_000, 29_000_000, 1_002_000_000, 731_000_000, 0, 300_000_000, 2_000_000),
    !underwrite_ok(old, new, 300_000_000, 30_000_000, 29_000_000, 1_002_000_000, 731_000_000, 2, 300_000_000, 2_000_000),
  }
}

test underwrite_cannot_mint_alp_or_touch_supply() {
  let old = uw_old()
  let bad = vs(1_000_000_001, 300_000_000, 0)
  !underwrite_ok(old, bad, 300_000_000, 30_000_000, 29_000_000, 1_002_000_000, 731_000_000, 1, 300_000_000, 2_000_000)
}

test underwrite_enforces_33pct_accumulation_cap() {
  let old = vs(100_000_000, 0, 0)
  let new = vs(100_000_000, 90_000_000, 0)
  !underwrite_ok(old, new, 90_000_000, 10_000_000, 9_000_000, 102_000_000, 21_000_000, 1, 90_000_000, 2_000_000)
}

// --- Claim accounting ---

test claim_happy_path() {
  let old = vs(1_000_000_000, 300_000_000, 0)
  let new = vs(1_000_000_000, 0, 0)
  claim_ok(old, new, 300_000_000, 300_000_000, 731_000_000, 731_000_000, 300_000_000, -1)
}

test claim_rejects_payout_not_equal_coverage() {
  let old = vs(1_000_000_000, 300_000_000, 0)
  and {
    // over-pay drain -> reject (active would go to -1)
    !claim_ok(old, vs(1_000_000_000, -1, 0), 300_000_001, 300_000_000, 731_000_000, 730_999_999, 300_000_000, -1),
    // under-pay cheats the insured -> reject
    !claim_ok(old, vs(1_000_000_000, 1, 0), 299_999_999, 300_000_000, 731_000_000, 731_000_001, 300_000_000, -1),
  }
}

test claim_rejects_active_coverage_underflow() {
  let old = vs(1_000_000_000, 100_000_000, 0)
  let new = vs(1_000_000_000, -200_000_000, 0)
  !claim_ok(old, new, 300_000_000, 300_000_000, 731_000_000, 731_000_000, 300_000_000, -1)
}

test claim_requires_marker_burn() {
  let old = vs(1_000_000_000, 300_000_000, 0)
  let new = vs(1_000_000_000, 0, 0)
  and {
    !claim_ok(old, new, 300_000_000, 300_000_000, 731_000_000, 731_000_000, 300_000_000, 0),
    !claim_ok(old, new, 300_000_000, 300_000_000, 731_000_000, 731_000_000, 300_000_000, 1),
  }
}

test claim_rejects_pool_value_skim() {
  let old = vs(1_000_000_000, 300_000_000, 0)
  let new = vs(1_000_000_000, 0, 0)
  !claim_ok(old, new, 300_000_000, 300_000_000, 731_000_000, 731_000_001, 300_000_000, -1)
}

test claim_draws_reserve_first() {
  // A 300 ADA claim against a 100 ADA reserve draws the whole reserve, so the LP
  // loss is 200 ADA.
  let old = vs(1_000_000_000, 300_000_000, 100_000_000)
  let new = vs(1_000_000_000, 0, 0)
  claim_ok(old, new, 300_000_000, 300_000_000, 831_000_000, 831_000_000, 300_000_000, -1)
}

test claim_reserve_draw_is_capped_at_reserve() {
  // A 500 ADA reserve absorbs only the 300 ADA payout and keeps 200.
  let old = vs(1_000_000_000, 300_000_000, 500_000_000)
  let new = vs(1_000_000_000, 0, 200_000_000)
  and {
    claim_ok(old, new, 300_000_000, 300_000_000, 831_000_000, 831_000_000, 300_000_000, -1),
    // draining MORE than min(payout,reserve) from the reserve is rejected
    !claim_ok(old, vs(1_000_000_000, 0, 199_000_000), 300_000_000, 300_000_000, 831_000_000, 831_000_000, 300_000_000, -1),
  }
}

// --- claim trigger ---
// Fixture: strike 100, policy window [1000, 5000], a fresh reading observed at
// 1500 valid_until 4000, 12h-low 120 first seen at 1500. Claim tx range [2000,2100].

test claim_trigger_barrier_touch_now_passes() {
  // spot 90 <= strike 100 -> touched; fresh + in window
  claim_trigger_ok(90, 120, 1500, 1500, 4000, 100, 1000, 5000, 2000, 2100, 0)
}

test claim_trigger_no_touch_rejected() {
  // spot 150 > 100 and the 12h-low 120 > 100 -> never touched
  !claim_trigger_ok(150, 120, 1500, 1500, 4000, 100, 1000, 5000, 2000, 2100, 0)
}

test claim_trigger_12h_low_during_window_passes() {
  // spot 150 now, but the 12h low 90 <= strike AND its low fell at 1500 >= start
  claim_trigger_ok(150, 90, 1500, 1500, 4000, 100, 1000, 5000, 2000, 2100, 0)
}

test claim_trigger_12h_low_before_start_rejected() {
  // the 12h low 90 touched, but it fell at 500 < start 1000 -> not counted
  !claim_trigger_ok(150, 90, 500, 1500, 4000, 100, 1000, 5000, 2000, 2100, 0)
}

test claim_trigger_stale_reading_rejected() {
  // tx_lower 2000 < observed_at 2500 -> reading is in the FUTURE / not yet seen
  !claim_trigger_ok(90, 120, 2500, 2500, 4000, 100, 1000, 5000, 2000, 2100, 0)
}

test claim_trigger_reading_past_validity_rejected() {
  // tx_upper 4500 > valid_until 4000 -> the reading has expired
  !claim_trigger_ok(90, 120, 1500, 1500, 4000, 100, 1000, 5000, 3900, 4500, 0)
}

test claim_trigger_after_expiry_rejected() {
  // tx_upper 6000 > expiry 5000 -> policy already ended
  !claim_trigger_ok(90, 120, 5500, 5500, 7000, 100, 1000, 5000, 5500, 6000, 0)
}

test claim_trigger_before_start_rejected() {
  // tx_lower 500 < start 1000 -> policy not yet active
  !claim_trigger_ok(90, 120, 400, 400, 4000, 100, 1000, 5000, 500, 600, 0)
}

// --- claim trigger: waiting period and the bounded trailing low ---
// The fixtures above pass a zero waiting period so each isolates one leg; a real
// period would move every one of them. These pin the period on the same window.

test claim_trigger_inside_the_waiting_period_rejected() {
  // spot 90 <= strike 100 and the reading is fresh, so the ONLY thing that can
  // reject this is the wait: tx_lower 1200 < start 1000 + 500.
  !claim_trigger_ok(90, 120, 1100, 1100, 4000, 100, 1000, 5000, 1200, 1300, 500)
}

test claim_trigger_at_the_waiting_period_boundary_passes() {
  // tx_lower EXACTLY at start + wait. The bound is inclusive, so the first
  // block after the period is claimable and the period is not off by one.
  claim_trigger_ok(90, 120, 1400, 1400, 4000, 100, 1000, 5000, 1500, 1600, 500)
}

test claim_trigger_break_that_recovered_inside_the_wait_still_pays() {
  // Spot is back above the strike (150 > 100) when the wait ends, but the
  // trailing low 90 at `low_observed_at` 1100 places the break inside the policy,
  // so the claim pays at 1600.
  claim_trigger_ok(150, 90, 1100, 1600, 5000, 100, 1000, 5000, 1600, 1700, 500)
}

// --- claim trigger: an event-slot flip carries the liquidation time ---
// The FluidTokens watcher publishes a flip with key 3 = the triggered value and
// key 4 = the liquidation's block time T, so pre_start_breach refuses every
// policy that started after T: a buyer who saw the liquidation cannot buy cover
// that pays on it. Values: triggered 100_000, strike 500_000, Barrier's one-hour
// wait, the flip first published 40 minutes after T.

test claim_trigger_event_flip_pays_a_policy_started_at_the_liquidation() {
  let t = 1_790_000_000_000
  let observed_at = t + 2_400_000
  claim_trigger_ok(
    100_000,
    100_000,
    t,
    observed_at,
    observed_at + 4_200_000,
    500_000,
    t,
    t + 86_400_000,
    t + 3_600_000,
    t + 3_600_100,
    3_600_000,
  )
}

test claim_trigger_event_flip_refuses_a_policy_started_after_the_liquidation() {
  let t = 1_790_000_000_000
  let observed_at = t + 2_400_000
  !claim_trigger_ok(
    100_000,
    100_000,
    t,
    observed_at,
    observed_at + 4_200_000,
    500_000,
    t + 1,
    t + 86_400_001,
    t + 3_600_001,
    t + 3_600_101,
    3_600_000,
  )
}

test claim_trigger_event_flip_published_at_the_window_edge_still_settles() {
  // The watcher's last flip, observed 10 minutes before the trailing-low window
  // closes, still settles. Expiry sits an hour past that edge, which moves with
  // the window (46 h), so the claim stays in term.
  let t = 1_790_000_000_000
  let observed_at = t + trailing_low_window_ms - 600_000
  claim_trigger_ok(
    100_000,
    100_000,
    t,
    observed_at,
    observed_at + 4_200_000,
    500_000,
    t,
    t + trailing_low_window_ms + 3_600_000,
    observed_at,
    observed_at + 100,
    3_600_000,
  )
}

test reading_fresh_rejects_a_low_stamped_after_its_own_reading() {
  // Refuses a low stamped after the reading that carries it, which would make a
  // pre-policy touch look in-term.
  !reading_fresh(2001, 2000, 4000, 2000, 2100)
}

test reading_fresh_rejects_a_low_older_than_the_trailing_window() {
  // Refuses a low older than the trailing window, which would read as untouched
  // and let Cancel refund an in-the-money policy.
  let observed_at = 1_700_000_000_000
  and {
    !reading_fresh(
      observed_at - trailing_low_window_ms - 1,
      observed_at,
      observed_at + 4_200_000,
      observed_at,
      observed_at + 100,
    ),
    // exactly at the edge of the window is honest
    reading_fresh(
      observed_at - trailing_low_window_ms,
      observed_at,
      observed_at + 4_200_000,
      observed_at,
      observed_at + 100,
    ),
  }
}

// --- Underwrite baseline ---

test baseline_barrier_deep_strike_adequate_premium_passes() {
  // spot 100, strike 60 -> 40% distance (>>15%); premium 500 ADA on 1000 ADA
  // coverage (ratio 2x <= 50x, premium >> 20 ADA min); 7-day term. The reading's
  // trailing low is at spot: an ordinary market that has not been near 60.
  underwrite_baseline_ok(
    Barrier, 100, 100, 60, 500_000_000, 1_000_000_000, 7 * 86_400_000, True,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

test baseline_barrier_near_money_rejected() {
  // strike 90 vs spot 100 -> 10% distance < 15% min
  !underwrite_baseline_ok(
    Barrier, 100, 100, 90, 500_000_000, 1_000_000_000, 7 * 86_400_000, True,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

test baseline_rejects_out_of_mandate() {
  // in_mandate False -> reject regardless of everything else
  !underwrite_baseline_ok(
    Barrier, 100, 100, 60, 500_000_000, 1_000_000_000, 7 * 86_400_000, False,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

test baseline_rejects_below_min_premium() {
  // premium 10 ADA < 20 ADA mainnet min
  !underwrite_baseline_ok(
    Barrier, 100, 100, 60, 10_000_000, 1_000_000_000, 7 * 86_400_000, True,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

test baseline_rejects_over_leveraged_ratio() {
  // coverage 2000 ADA > 50x a 20-ADA premium (1000 ADA cap) -> reject
  !underwrite_baseline_ok(
    Barrier, 100, 100, 60, 20_000_000, 2_000_000_000, 7 * 86_400_000, True,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

test baseline_rejects_nonpositive_spot() {
  and {
    !underwrite_baseline_ok(
      Barrier, 0, 0, 60, 500_000_000, 1_000_000_000, 7 * 86_400_000, True, False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    !underwrite_baseline_ok(
      Barrier, -5, -5, 60, 500_000_000, 1_000_000_000, 7 * 86_400_000, True,
      False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

// Refuses cover on a strike the trailing low has already touched, on both
// classes. A spot print may be up to `max_spot_age_ms` stale, so a buyer can see
// the barrier through while the print says otherwise. Every other leg passes
// here; only `resolved_min_12h > strike` refuses.
test baseline_refuses_a_strike_the_trailing_low_has_already_touched() {
  and {
    // Barrier: spot 100 (40% clear of a 60 strike) but the reading remembers a
    // print AT 60 inside the trailing twelve hours.
    !underwrite_baseline_ok(
      Barrier, 100, 60, 60, 500_000_000, 1_000_000_000, 7 * 86_400_000, True,
      False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    // Depeg: peg reads a healthy 1.00 and the strike sits in band 20% below —
    // but the coin printed 0.80 within the trailing window.
    !underwrite_baseline_ok(
      Depeg, 1_000_000, 800_000, 800_000, 500_000_000, 1_000_000_000,
      7 * 86_400_000, True, True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

test baseline_accepts_a_trailing_low_one_unit_above_the_strike() {
  // A trailing low one unit above the strike is still insurable; a low equal to
  // the strike is a touch, so the gate is a strict `>`.
  and {
    underwrite_baseline_ok(
      Barrier, 100, 61, 60, 500_000_000, 1_000_000_000, 7 * 86_400_000, True,
      False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    underwrite_baseline_ok(
      Depeg, 1_000_000, 800_001, 800_000, 500_000_000, 1_000_000_000,
      7 * 86_400_000, True, True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

test baseline_depeg_allowlisted_in_band_passes() {
  // strike 800_000 = 80% of a HEALTHY 1e6 peg: in the 50-95% band, and the
  // trailing low sits at peg so nothing has been near the strike.
  underwrite_baseline_ok(
    Depeg,
    1_000_000,
    1_000_000,
    800_000,
    500_000_000,
    1_000_000_000,
    7 * 86_400_000,
    True,
    True,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

// Refuses a feed outside the depeg allowlist. The spot is a healthy peg and
// every other leg passes, so the allowlist flag is the only refusing leg.
test baseline_depeg_not_allowlisted_rejected() {
  !underwrite_baseline_ok(
    Depeg,
    1_000_000,
    1_000_000,
    800_000,
    500_000_000,
    1_000_000_000,
    7 * 86_400_000,
    True,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

// Refuses a strike outside the depeg band at either end, against a healthy peg,
// so the strike is the only out-of-range quantity.
test baseline_depeg_out_of_band_rejected() {
  and {
    // 99% of peg — above the 95% insurable ceiling
    !underwrite_baseline_ok(
      Depeg,
      1_000_000,
      1_000_000,
      990_000,
      500_000_000,
      1_000_000_000,
      7 * 86_400_000,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    // 40% of peg — below the 50% floor
    !underwrite_baseline_ok(
      Depeg,
      1_000_000,
      1_000_000,
      400_000,
      500_000_000,
      1_000_000_000,
      7 * 86_400_000,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

// Refuses depeg cover on a peg that is already broken, which a buyer could take
// mid-depeg and claim the next block.
test baseline_depeg_rejects_already_broken_peg() {
  and {
    // peg already BELOW the strike -> the policy is born in the money
    !underwrite_baseline_ok(
      Depeg,
      790_000,
      790_000,
      800_000,
      500_000_000,
      1_000_000_000,
      7 * 86_400_000,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    // A peg one unit under the 99% floor is refused however far the strike
    // sits; `depeg_peg_is_healthy` is the refusing leg.
    !underwrite_baseline_ok(
      Depeg,
      989_999,
      989_999,
      800_000,
      500_000_000,
      1_000_000_000,
      7 * 86_400_000,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    // an unresolvable / zero spot must fail CLOSED, never open
    !underwrite_baseline_ok(
      Depeg,
      0,
      0,
      800_000,
      500_000_000,
      1_000_000_000,
      7 * 86_400_000,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

// Refuses depeg cover on a collapsed peg at a deep strike. The duration-only
// hazard curve assumes a healthy peg (λ = 0.08/yr of touching 0.95), so cover on
// a coin already at $0.52 at a $0.50 strike would be mispriced by orders of
// magnitude; the guard is anchored to the peg.
test baseline_depeg_rejects_collapsed_peg_at_deep_strike() {
  and {
    // USDC has already broken to $0.52; strike at the band floor of $0.50.
    !underwrite_baseline_ok(
      Depeg,
      520_000,
      520_000,
      500_000,
      500_000_000,
      1_000_000_000,
      7 * 86_400_000,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    // Softer but still broken: $0.90 against the shallowest allowed strike.
    !underwrite_baseline_ok(
      Depeg,
      900_000,
      900_000,
      850_000,
      500_000_000,
      1_000_000_000,
      7 * 86_400_000,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

test baseline_depeg_accepts_healthy_peg_at_deep_strike() {
  // The same $0.50 strike stays buyable while the peg is intact: the guard bounds
  // the peg and leaves the strike depth free.
  underwrite_baseline_ok(
    Depeg,
    price_scale,
    price_scale,
    500_000,
    500_000_000,
    1_000_000_000,
    7 * 86_400_000,
    True,
    True,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

// Refuses a term over the ceiling on both classes: a hostile enacted logic could
// otherwise sell arbitrarily long, cheap cover that locks LP capital past the
// 72 h timelock's worst case.
test baseline_rejects_over_max_term() {
  and {
    // one ms over the ceiling -> rejected though the price legs are fine.
    // Expressed against the constant so it tracks any change to the ceiling.
    !underwrite_baseline_ok(
      Barrier,
      100,
      100,
      60,
      500_000_000,
      1_000_000_000,
      max_policy_term_ms + 1,
      True,
      False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    // the Depeg path must be bounded on duration too (healthy peg, in band)
    !underwrite_baseline_ok(
      Depeg,
      1_000_000,
      1_000_000,
      800_000,
      500_000_000,
      1_000_000_000,
      max_policy_term_ms + 1,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

test baseline_accepts_exactly_max_term() {
  underwrite_baseline_ok(
    Barrier, 100, 100, 60, 500_000_000, 1_000_000_000, max_policy_term_ms, True,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

// Refuses a term under the floor on both classes. `floor_table.t_band_index`
// maps every `t_days < 7` to band 0, which prices Barrier at 0 bps in every
// strike-distance row, leaving only the 50x ratio cap's effective 200 bps
// against an honest 7-day 15%-OTM rate of 1203 bps.
test baseline_rejects_under_min_term() {
  and {
    !underwrite_baseline_ok(
      Barrier,
      100,
      100,
      60,
      500_000_000,
      1_000_000_000,
      min_policy_term_ms - 1,
      True,
      False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    // the Depeg path is bounded at the bottom too (healthy peg, in band)
    !underwrite_baseline_ok(
      Depeg,
      1_000_000,
      1_000_000,
      800_000,
      500_000_000,
      1_000_000_000,
      min_policy_term_ms - 1,
      True,
      True,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

test baseline_accepts_exactly_min_term() {
  // Seven days is the floor: the shortest term the buy UI offers and the first
  // the table prices above zero.
  underwrite_baseline_ok(
    Barrier, 100, 100, 60, 500_000_000, 1_000_000_000, min_policy_term_ms, True,
    False,
    min_premium,
    min_policy_term_ms,
    max_policy_term_ms,
  )
}

test baseline_rejects_nonpositive_term() {
  and {
    !underwrite_baseline_ok(
      Barrier, 100, 100, 60, 500_000_000, 1_000_000_000, 0, True, False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
    !underwrite_baseline_ok(
      Barrier, 100, 100, 60, 500_000_000, 1_000_000_000, -1, True, False,
      min_premium,
      min_policy_term_ms,
      max_policy_term_ms,
    ),
  }
}

// --- payout aliasing (shared Underwrite/Claim guard) ---

test payout_none_is_safe() {
  payout_not_aliased(None, #"aa", #"bb")
}

test payout_to_unrelated_wallet_passes() {
  let insured =
    Address {
      payment_credential: VerificationKey(#"cc"),
      stake_credential: None,
    }
  payout_not_aliased(Some(insured), #"aa", #"bb")
}

test payout_aliased_to_vault_rejected() {
  // Refuses a payout to the vault's payment credential, with or without a
  // grafted stake credential.
  let to_vault =
    Address { payment_credential: Script(#"aa"), stake_credential: None }
  and {
    !payout_not_aliased(Some(to_vault), #"aa", #"bb"),
    !payout_not_aliased(
      Some(
        Address {
          payment_credential: Script(#"aa"),
          stake_credential: Some(Inline(VerificationKey(#"dd"))),
        },
      ),
      #"aa",
      #"bb",
    ),
  }
}

test payout_aliased_to_policy_script_rejected() {
  let to_policy =
    Address { payment_credential: Script(#"bb"), stake_credential: None }
  !payout_not_aliased(Some(to_policy), #"aa", #"bb")
}

test risk_class_eq_reflexive_and_distinct() {
  and {
    risk_class_eq(Barrier, Barrier),
    risk_class_eq(Depeg, Depeg),
    !risk_class_eq(Barrier, Depeg),
    !risk_class_eq(Depeg, Barrier),
  }
}

// --- aLP mint discipline ---

test alp_mint_allowed_liquidity_arms_may_mint_or_burn() {
  and {
    alp_mint_allowed(AddLiquidity { amount: 100 }, 5),
    alp_mint_allowed(RemoveLiquidity { shares: 5 }, -5),
    alp_mint_allowed(AddLiquidity { amount: 100 }, 0),
  }
}

test alp_mint_allowed_coverage_arms_forbid_any_mint() {
  // Refuses any aLP mint or burn in a non-liquidity arm, which would let a free
  // co-mint be redeemed later through RemoveLiquidity.
  and {
    !alp_mint_allowed(Underwrite { coverage: 1, premium: 1 }, 5),
    !alp_mint_allowed(Claim { payout: 1 }, 5),
    !alp_mint_allowed(Claim { payout: 1 }, -5),
    !alp_mint_allowed(DepositRevenue { amount: 1 }, 5),
    !alp_mint_allowed(Expire { total_returned: 1 }, 5),
    !alp_mint_allowed(AcceptCancellation, 5),
  }
}

test alp_mint_allowed_coverage_arms_pass_with_zero_mint() {
  and {
    alp_mint_allowed(Underwrite { coverage: 1, premium: 1 }, 0),
    alp_mint_allowed(Claim { payout: 1 }, 0),
    alp_mint_allowed(DepositRevenue { amount: 1 }, 0),
    alp_mint_allowed(AcceptCancellation, 0),
    alp_mint_allowed(Expire { total_returned: 1 }, 0),
  }
}

// --- Expire arm accounting (coverage returns to pool, no payout) ---

test expire_returns_coverage_and_burns_marker() {
  // A 50-ADA-coverage policy self-held 50 ADA; on expiry all 50 return to the
  // pool, active_coverage drops 200->150, one marker burned, nothing paid out.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 10_000_000)
  expire_ok(old, new, 50_000_000, 100_000_000, 150_000_000, 50_000_000, -1)
}

test expire_rejects_skimmed_return() {
  // Refuses a continuation short of own + policy_lovelace, which leaks LP capital
  // on expiry.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 10_000_000)
  !expire_ok(old, new, 50_000_000, 100_000_000, 149_000_000, 50_000_000, -1)
}

test expire_rejects_coverage_not_released() {
  // Refuses leaving active_coverage unchanged, which keeps the released coverage
  // on the book as a ghost.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 200_000_000, 10_000_000)
  !expire_ok(old, new, 50_000_000, 100_000_000, 150_000_000, 50_000_000, -1)
}

test expire_rejects_no_marker_burn() {
  // Refuses an expiry without the marker burn, which leaves the policy reusable.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 10_000_000)
  !expire_ok(old, new, 50_000_000, 100_000_000, 150_000_000, 50_000_000, 0)
}

test expire_rejects_reserve_touched() {
  // Refuses any change to the first-loss reserve.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 9_000_000)
  !expire_ok(old, new, 50_000_000, 100_000_000, 150_000_000, 50_000_000, -1)
}

test expire_rejects_over_release() {
  // Refuses releasing more coverage than is outstanding.
  let old = vs(1000, 40_000_000, 10_000_000)
  let new = vs(1000, -10_000_000, 10_000_000)
  !expire_ok(old, new, 50_000_000, 100_000_000, 150_000_000, 50_000_000, -1)
}

// --- barrier_touched ---

test barrier_touched_spot_low_and_sec_f1_boundary() {
  and {
    // spot at/under strike -> touched
    barrier_touched(90, 200, 5, 100, 1),
    // trailing-12h low at/under strike AND the low fell DURING the policy -> touched
    barrier_touched(200, 90, 5, 100, 1),
    // fully out of the money -> NOT touched (cancellable)
    !barrier_touched(200, 200, 5, 100, 1),
    // a 12h low at/under strike but observed BEFORE start -> NOT touched
    !barrier_touched(200, 90, 0, 100, 1),
  }
}

// --- AcceptCancellation accounting (refund to insured, coverage to pool) ---

test cancel_refunds_insured_and_burns_marker() {
  // 50-ADA-coverage policy self-held 50 ADA; premium was 5 ADA -> refund 4.5.
  // cont = 100 + 50 - 4.5 = 145.5; active_coverage 200->150; marker burned.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 10_000_000)
  cancel_ok(old, new, 50_000_000, 4_500_000, 100_000_000, 145_500_000, 50_000_000, -1)
}

test cancel_rejects_refund_exceeding_return() {
  // Refuses a refund larger than the policy's returning lovelace.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 10_000_000)
  !cancel_ok(old, new, 50_000_000, 60_000_000, 100_000_000, 90_000_000, 50_000_000, -1)
}

test cancel_rejects_skimmed_continuation() {
  // Refuses a continuation short of own + policy_lovelace - refund.
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 10_000_000)
  !cancel_ok(old, new, 50_000_000, 4_500_000, 100_000_000, 144_500_000, 50_000_000, -1)
}

test cancel_rejects_coverage_not_released() {
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 200_000_000, 10_000_000)
  !cancel_ok(old, new, 50_000_000, 4_500_000, 100_000_000, 145_500_000, 50_000_000, -1)
}

test cancel_rejects_no_marker_burn() {
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 10_000_000)
  !cancel_ok(old, new, 50_000_000, 4_500_000, 100_000_000, 145_500_000, 50_000_000, 0)
}

test cancel_rejects_reserve_touched() {
  let old = vs(1000, 200_000_000, 10_000_000)
  let new = vs(1000, 150_000_000, 9_000_000)
  !cancel_ok(old, new, 50_000_000, 4_500_000, 100_000_000, 145_500_000, 50_000_000, -1)
}

test terms_match_datum_exact_match_passes() {
  let pd = fixtures.default_policy_datum()
  // term = (expiry - start)/86_400_000 = 604_800_000/86_400_000 = 7 days
  let t =
    PolicyTerms {
      risk_class: Barrier,
      strike: 350_000,
      premium: 200_000_000,
      coverage: 5_000_000_000,
      term_days: 7,
      oracle_nft: pd.oracle_nft,
    }
  terms_match_datum(t, pd)
}

test terms_match_datum_any_field_divergence_rejected() {
  let pd = fixtures.default_policy_datum()
  let base =
    PolicyTerms {
      risk_class: Barrier,
      strike: 350_000,
      premium: 200_000_000,
      coverage: 5_000_000_000,
      term_days: 7,
      oracle_nft: pd.oracle_nft,
    }
  and {
    // the attack: logic judged a cheap premium / big coverage while the pinned
    // datum carries different (real) numbers -> reject each divergence
    !terms_match_datum(PolicyTerms { ..base, premium: 199_999_999 }, pd),
    !terms_match_datum(PolicyTerms { ..base, coverage: 5_000_000_001 }, pd),
    !terms_match_datum(PolicyTerms { ..base, strike: 350_001 }, pd),
    !terms_match_datum(PolicyTerms { ..base, term_days: 6 }, pd),
    !terms_match_datum(PolicyTerms { ..base, oracle_nft: #"deadbeef" }, pd),
    !terms_match_datum(PolicyTerms { ..base, risk_class: Depeg }, pd),
  }
}

// ---------------------------------------------------------------------------
// Orphaned book: the last LP may not exit while coverage is parked, since that
// coverage returns on Expire to a pool with no shares against it.
// ---------------------------------------------------------------------------

test ec_last_lp_may_not_exit_while_the_book_is_still_live() {
  // Refuses the sole LP burning every share while a 150 ADA policy is live.
  let d = 500_000_000
  let s = lp_mint(d, 0, 0)
  let coverage = 150_000_000
  let backing = d - coverage
  let payout = lp_withdraw(s, backing, s)
  let old = vs(s, coverage, 0)
  let new = vs(0, coverage, 0)
  !remove_liquidity_ok(
    old,
    new,
    s,
    backing,
    backing + 2_000_000,
    backing + 2_000_000 - payout,
    -s,
    payout,
  )
}

test ec_a_deposit_into_the_orphaned_pool_redeems_at_par() {
  // An orphaned book is lost: the virtual-share offset prices a deposit into a
  // zero-supply pool at par, so 100 ADA into a pool holding 150 ADA redeems for
  // about 100 ADA and the 150 is unreachable.
  let stranded = 150_000_000
  let deposit = 100_000_000
  let minted = lp_mint(deposit, stranded, 0)
  let back = lp_withdraw(minted, stranded + deposit, minted)
  and {
    minted > 0,
    back <= deposit,
    back >= deposit - 100,
  }
}

// Exits that orphan nothing still pass: an LP leaving a live book while another
// LP stays, and the last LP leaving an empty book.
test ec_honest_anchor_exits_that_orphan_nothing_still_work() {
  let d = 500_000_000
  let s1 = lp_mint(d, 0, 0)
  let s2 = lp_mint(d, d, s1)
  let coverage = 150_000_000
  let backing = d + d - coverage
  let supply = s1 + s2
  let partial = lp_withdraw(s1, backing, supply)
  let solo = lp_withdraw(s1, d, s1)
  and {
    // a live book, but s2 stays: the exit orphans nothing
    remove_liquidity_ok(
      vs(supply, coverage, 0),
      vs(supply - s1, coverage, 0),
      s1,
      backing,
      backing + 2_000_000,
      backing + 2_000_000 - partial,
      -s1,
      partial,
    ),
    // the last LP of an EMPTY book may still leave entirely
    remove_liquidity_ok(
      vs(s1, 0, 0),
      vs(0, 0, 0),
      s1,
      d,
      d + 2_000_000,
      d + 2_000_000 - solo,
      -s1,
      solo,
    ),
  }
}


test barrier_touched_fires_when_the_clamped_ulp_meets_a_one_ulp_strike() {
  // A maximum depeg settles at one ULP: `rescale_to_1e6` floors a sub-1e-6 price
  // to 1, where a 0 would fail the zero-price gate, so a clamped spot of 1 against
  // a strike of 1 must read touched. min_price_12h sits above the strike so the
  // verdict rests on the spot leg alone.
  and {
    barrier_touched(1, 2, 0, 1, 0),
    // one ULP ABOVE the strike, with no trailing low to reach it either
    !barrier_touched(2, 2, 0, 1, 0),
    // and the trailing-low leg still reaches a strike the spot has left
    barrier_touched(5, 1, 10, 1, 10),
  }
}
