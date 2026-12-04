use aegis/types/preprod as network
use aiken/cbor
use aiken/collection/list
use aiken/crypto.{Blake2b_224, Hash, Script, VerificationKey, blake2b_256}
use aiken/primitive/bytearray
use cardano/address.{Address, VerificationKey as PaymentVKCred}

pub type VerificationKeyHash =
  Hash<Blake2b_224, VerificationKey>

pub type ScriptHash =
  Hash<Blake2b_224, Script>

pub type OracleProvider {
  Charli3
  Orcfax
  AegisSelf
  Indigo
  // Pyth Lazer (trusted-signer Ed25519). Constructor indices are the CBOR tags
  // live PolicyDatums encode `oracle_provider` by (Charli3=0, Orcfax=1,
  // AegisSelf=2, Indigo=3, Pyth=4), so a new provider is only ever appended.
  Pyth
}

/// Risk class of a policy: selects the premium-floor table Underwrite applies
/// and how the trigger is parameterised. Set at Underwrite, immutable after.
///
///   * `Barrier`: one-touch down-and-in barrier on a price. Pays `coverage` if
///     the underlying touches `strike = spot × (1 − d)` at any fresh oracle
///     observation in `[start, expiry]`. The floor is strike-distance-,
///     duration- and vol-aware (GBM first passage at σ = 85%), so Underwrite
///     derives `d` from a fresh spot.
///   * `Depeg`: a stablecoin leaving its peg. The strike is a fixed band below
///     the peg (e.g. 0.95 × peg) and the floor is hazard-driven and
///     duration-only, so Underwrite uses the spot only to check peg health.
pub type RiskClass {
  Barrier
  Depeg
}

pub type PolicyDatum {
  policy_id: ByteArray,
  insured: VerificationKeyHash,
  strike_price: Int,
  coverage_amount: Int,
  premium_paid: Int,
  start_time: Int,
  expiry_time: Int,
  oracle_nft: ByteArray,
  pool_script_hash: ScriptHash,
  pool_nft: ByteArray,
  oracle_provider: OracleProvider,
  partner_address: Option<Address>,
  partner_share_bps: Int,
  risk_class: RiskClass,
  // Fields 14-18 are an appended tail of Options: a datum written before a
  // tail field existed decodes it as None, so new fields only ever append.
  // 14: None pays coverage to the `insured` enterprise key address; Some(addr)
  // pays this exact address (payment and stake), admitting a script
  // beneficiary. `insured` stays the Cancel signer and refund recipient.
  payout_address: Option<Address>,
  // 15: AI-cover binding, blake2b-256(receipt_id ++ threshold_be8 ++
  // config_hash); None for every non-AI policy. When Some, the policy is
  // claimable only via `ClaimWithReceipt`, whose revealed preimage must hash to
  // this value, binding the payout to the exact attested receipt and threshold.
  receipt_commitment: Option<ByteArray>,
  // 16: inline datum the Claim coverage output to `payout_address` must carry.
  // A Plutus V1/V2 spend script cannot spend a datum-less output, so coverage
  // paid to a Plutus treasury without one would be locked forever. When
  // Some(d) the output must carry `InlineDatum(d)` exactly (`unit` suits a
  // treasury that ignores datum contents); None keeps the datum-less output
  // for native-script and key treasuries. Buyer-committed at Underwrite.
  payout_datum: Option<Data>,
  // 17: governed values copied out of registry config at Underwrite, so
  // settlement reads no mutable config. None: the policy settles on the
  // vault's compiled constants. Pins may only widen what a policy permits: a
  // validator compiled before this field ignores it, so a restriction placed
  // here is invisible exactly where it matters.
  settlement_pins: Option<SettlementPins>,
  /// 18: reserved trailing slot, decoded by index and defaulted to None, so
  /// the next value a policy must carry costs no vault generation. Known
  /// claimants share this one slot: a 32-byte freeze-attestation hash, and a
  /// short sale-side trailing low (the long claim-side low would keep cover
  /// unbuyable for its whole window after a dip). A deployed vault ignores a
  /// tail it does not know, so anything placed here can only widen what a
  /// policy permits.
  extension: Option<Data>,
}

/// The governed values Underwrite copies into each new policy, so settlement
/// never reads mutable config (Invariant S) and a hostile registry can shape
/// only future business. Class-shaped budgets are resolved to the policy's own
/// class at Underwrite, so pins carry plain numbers.
pub type SettlementPins {
  /// Pyth Lazer feed id the fallback leg may settle against; empty means no
  /// fallback. Underwrite requires it to equal the mandate's own fallback, and
  /// settlement reads it through `vault.policy_fallback_feed_id`.
  fallback_feed_id: ByteArray,
  // The six fields below are disclosure only: no validator reads them, and
  // each doc names the compiled value settlement reads instead.
  /// Disclosed. Settlement checks the signer against `aegis_self_publisher_vkh`.
  publisher_vkh: ByteArray,
  /// Disclosed. Settlement invokes pool_vault's `observer_script_hash` compile
  /// parameter, which is more immutable than any pin.
  observer_script_hash: ByteArray,
  /// Disclosed. `vault.reading_fresh` reads the compiled `max_reading_validity_ms`.
  max_reading_validity_ms: Int,
  /// Disclosed. The Pyth leg opens on the compiled `pyth_fallback_grace_ms`.
  fallback_grace_ms: Int,
  /// Disclosed. Cancel uses the compiled `cancellation_window`. The registry
  /// rail on this pin is 24x `claim_waiting_period_ms`, and
  /// `cancel_window_closes_before_any_policy_can_claim` binds only the
  /// constant, so a reader of this pin needs that rail tightened first.
  cancellation_window_ms: Int,
  /// Disclosed. `pricing.calculate_cancellation_fee` hardcodes 10%.
  cancellation_fee_bps: Int,
  /// Delay from `start_time` before this policy may be claimed, disclosed to
  /// the buyer before paying. Underwrite floors it at `claim_waiting_period_ms`
  /// for the policy's class, so a pin is never less safe than the constant.
  claim_waiting_period_ms: Int,
}

pub type PoolDatum {
  total_liquidity: Int,
  active_coverage: Int,
  lp_token_policy: ByteArray,
  protocol_fee_bps: Int,
  pool_nft: ByteArray,
  lp_supply: Int,
  // 6: protocol-owned first-loss capital, credited only by `DepositRevenue`
  // and drawn first on `ProcessClaim`, ahead of LP-attributable
  // `total_liquidity`. Excluded from `calculate_withdrawal`, so accruing it
  // never raises the LP redemption price. Appended last so fields 0-5 keep
  // their indices.
  reserve: Int,
}

pub type PolicyRedeemer {
  Claim
  BatchClaim
  Expire
  BatchExpire
  Cancel
  // Claims an AI-cover policy by revealing the receipt preimage bound at
  // Underwrite. Appended last so constructor indices 0-4 are unchanged.
  ClaimWithReceipt { receipt: ReceiptWitness }
}

/// The revealed preimage of a policy's `receipt_commitment`. The
/// `ClaimWithReceipt` path recomputes the commitment from these fields and
/// requires it to equal `PolicyDatum.receipt_commitment`, so a committed policy
/// names the exact Materios receipt + threshold it settles against, on-chain.
pub type ReceiptWitness {
  /// Materios receiptId (Bytes32, exactly 32 bytes).
  receipt_id: ByteArray,
  /// The PUBLIC risk threshold (Uint64) proven by the Midnight circuit.
  threshold: Int,
  /// Hash of the AI-cover config the proof was produced under (Bytes32, 32 bytes).
  config_hash: ByteArray,
}

/// Canonical on-chain receipt commitment: blake2b-256 over
/// `receipt_id (32B) ++ threshold (Uint64 big-endian, 8B) ++ config_hash (32B)`.
/// Off-chain builders MUST reproduce this byte layout exactly to bind a policy.
pub fn receipt_commitment_hash(w: ReceiptWitness) -> ByteArray {
  blake2b_256(
    w.receipt_id
      |> bytearray.concat(bytearray.from_int_big_endian(w.threshold, 8))
      |> bytearray.concat(w.config_hash),
  )
}

/// Fail-closed structural check on a revealed witness: a 32-byte receiptId, a
/// 32-byte config hash, and a non-negative Uint64 threshold (so the 8-byte
/// big-endian encoding above is well-defined and unambiguous).
pub fn receipt_witness_ok(w: ReceiptWitness) -> Bool {
  bytearray.length(w.receipt_id) == 32 && bytearray.length(w.config_hash) == 32 && w.threshold >= 0 && w.threshold < 18_446_744_073_709_551_616
}

pub type PoolRedeemer {
  Underwrite { coverage: Int, premium: Int }
  ProcessClaim { payout: Int }
  AddLiquidity { amount: Int }
  RemoveLiquidity { amount: Int }
  BatchUnderwrite { total_coverage: Int, total_premium: Int }
  BatchExpireProcess { total_returned: Int }
  AcceptCancellation
  // Credits the first-loss `reserve` with `amount` lovelace from the
  // premium_stake rail: the only arm that adds lovelace without minting LP or
  // burning a marker. Appended last (constructor 7).
  DepositRevenue { amount: Int }
}

pub type LPTokenRedeemer {
  MintLP
  BurnLP
}

pub type MarkerRedeemer {
  MintMarkers { count: Int }
  BurnForClaim
  BurnForCancel
  BurnForExpire { count: Int }
}

// Per-enrollee terms baked into the premium_stake `cover_terms` param at
// enrollment and carried inline on every cover_escrow UTxO; changing them
// means unenroll and re-enroll. They pin the policy a permissionless Convert
// may buy: `min_strike` floors the trigger (a deep out-of-the-money strike
// passes every premium floor and never pays), `max_rate_bps` caps
// premium/coverage, and `min_duration_days` bounds the shortest policy.
pub type CoverTerms {
  user_vkh: VerificationKeyHash,
  oracle_nft: ByteArray,
  min_strike: Int,
  max_rate_bps: Int,
  min_duration_days: Int,
}

pub type EscrowRedeemer {
  // Permissionless: spends the escrow into a policy for `user_vkh` through the
  // pool's Underwrite arm in the same tx.
  Convert
  // User-signed: free exit of accrued premium at any time.
  Reclaim
}

// `"AEGIS_POLICY"` (12 bytes) — discriminator on marker policy id.
pub const policy_marker_asset_name: ByteArray = #"41454749535f504f4c494359"

// ---------------------------------------------------------------------------
// Cross-network protocol constants
// ---------------------------------------------------------------------------

pub const max_coverage_ratio: Int = 50

/// Vault-enforced ceiling on policy term, in ms. The swappable pricing logic
/// owns the actuarial curve; this immutable bound stops a hostile enacted logic
/// selling arbitrarily long, cheap cover. It is the floor table's domain:
/// `floor_table.t_band_index` saturates at band 6 = 180 days, so a longer term
/// would be priced as 180 days (a 400-day Depeg at ~464 bps against an honest
/// ~839). Raise it only together with bands past 180 days.
pub const max_policy_term_ms: Int = 180 * 86_400_000

/// Vault-enforced floor on policy term, in ms, for the same reason as the
/// ceiling. `floor_table.t_band_index` maps every term under 7 days to band 0,
/// which is 0 bps for Barrier, leaving only the 200 bps ratio floor
/// (`max_coverage_ratio = 50`): about 6x under an honest 7-day 15%-OTM rate of
/// 1203 bps, on exactly the short near-money barriers a crash pays out on.
/// Depeg's band 0 (2 bps) is dominated by that ratio floor. The buy UI's
/// shortest term is also 7 days. Lower this only together with sub-7-day bands.
pub const min_policy_term_ms: Int = 7 * 86_400_000

/// Ceiling on how long a reading stays claim-valid after its own
/// `observed_at`, in ms. `reading_fresh` requires
/// `valid_until <= observed_at + max_reading_validity_ms`, so a dead or
/// misconfigured publisher's last reading (a stale frozen price, exactly what a
/// barrier claim needs) expires within this window whatever `valid_until` it
/// wrote. The publisher writes
/// 70-minute windows (`created_at + 4_200_000`); 2 h gives ~1.7x headroom.
/// Raise only with a matching publisher-window change.
pub const max_reading_validity_ms: Int = 2 * 60 * 60 * 1000

/// Ceiling on an Underwrite's validity span `tx_upper - tx_lower`, in ms, for a
/// path with no feed `valid_until` to bound it: without it a tx_upper years
/// ahead could start coverage in the far future, since `start_time` is only
/// bounded into the tx range.
pub const max_underwrite_span_ms: Int = 1_200_000

/// Max age of the resolved spot at the instant coverage begins, in ms. Judged
/// at `start_time` because the ledger only requires `invalidBefore <=
/// currentSlot`, so a bound on `tx_lower` is vacuous against a feed of any age.
/// With `start_time >= tx_upper` and the ledger's `currentSlot <
/// invalidHereafter`, it also bounds the reading's age at inclusion, which is
/// what every stale-spot attack exploits: `barrier_touched`'s `spot <= strike`
/// disjunct has no time gate, and `underwrite_baseline_ok` measures the strike
/// distance against this same reading. Per class because the margins differ
/// 7.5x (`min_strike_distance_bps` 1500, `min_depeg_distance_bps` 200).
pub fn max_spot_age_ms(risk_class: RiskClass) -> Int {
  when risk_class is {
    Barrier -> 600_000
    Depeg -> 300_000
  }
}

/// Delay after `start_time` before a policy becomes claimable, in ms; pinned
/// per policy at Underwrite (`SettlementPins`) and floored here. The print that
/// sets the strike is up to `max_spot_age_ms` old, and a buyer watching a DEX
/// knows when it is already wrong; `barrier_touched`'s `spot <= strike`
/// disjunct has no time gate, so the next print would pay full coverage.
/// Delaying the claim removes the hindsight's value, because the trade only
/// pays if the money arrives before the market corrects. Held at
/// `>= 6 * max_spot_age_ms(c)` per class (`waiting_period_is_six_budgets_or_more`):
/// lengthening the wait is free, while shrinking the spot budget means
/// publishing more often (the AegisSelf publisher burns ~175 ADA/day).
///
/// It delays claiming and never erases the event: the trailing low
/// (`min_price_12h`) is a low-water mark, so a genuine break inside the waiting
/// period stays claimable after it, even one that has fully recovered.
pub fn claim_waiting_period_ms(risk_class: RiskClass) -> Int {
  when risk_class is {
    Barrier -> 3_600_000
    Depeg -> 3_600_000
  }
}

/// Trailing-low freshness window, in ms: the trailing low's observation may
/// pre-date its reading by at most this and may not post-date it. 46 h makes
/// claim grace (window + `max_reading_validity_ms`) 48 h, so the observer must
/// retain 48 h of history. The datum field keeps the name `min_price_12h`.
pub const trailing_low_window_ms: Int = 46 * 60 * 60 * 1000

/// How long after `start_time` the insured may cancel for a 90% refund, in ms.
/// It must close strictly before the policy can claim
/// (`cancel_window_closes_before_any_policy_can_claim`): a hindsight buyer's
/// breach pre-dates `start_time`, so once spot recovers the policy reads out of
/// the money and AcceptCancellation would refund 90% of the losing bet, a free
/// option. Half the shortest waiting period, which gives an honest buyer thirty
/// minutes to change their mind.
pub const cancellation_window: Int = 1_800_000

pub const cancellation_fee_bps: Int = 1_000

pub const price_scale: Int = 1_000_000

pub const min_utxo_lovelace: Int = 2_000_000

// 25% of the 2% protocol fee (0.5% of premium) goes to the Conway
// treasury_donation. Compiled into the validator hash, so no datum can move it.
pub const treasury_share_bps: Int = 2_500

pub const orcfax_ada_usd_feed_id: ByteArray = #"4345522f4144412d5553442f"

pub const orcfax_fs_asset_name: ByteArray = #""

pub const orcfax_fsp_asset_name: ByteArray = #"000de140"

// 70 min clears the mainnet Orcfax cadence (mean 45 min, p95 51 min, max 55 min).
pub const orcfax_freshness_window_ms: Int = 70 * 60 * 1_000

// 2000 bps of protocol fee = 20% of fee = 0.4% of premium max per partner.
pub const partner_share_cap_bps: Int = 2_000

// ---------------------------------------------------------------------------
// Pyth Lazer freshness and scale
//
// The Pyth withdraw script verifies the update's Ed25519 signature but neither
// enforces freshness nor prevents replay of an old, validly signed update.
// `aegis/oracle/pyth.ak` closes both: `timestamp_us` becomes `observed_at` in
// POSIX ms, `valid_until` is `observed_at + pyth_ordinary_window_ms`, and the
// freshness gate (`tx_lower >= observed_at`, `tx_lower <= valid_until`,
// `tx_upper <= valid_until`) refuses stale and future-dated updates and binds
// the price to this tx's validity range. Prices are rescaled from the feed's
// `exponent` to the 1e6 fixed point as `price * 10^(exponent + 6)`, flooring
// on the divide leg as the Orcfax resolver does.
// ---------------------------------------------------------------------------

// Three Pyth-related windows with opposite justifications, kept apart:
//
//   SALE-SIDE  `max_spot_age_ms(risk_class)`: 300 s Depeg, 600 s Barrier;
//              bounds the Underwrite min leg.
//   ORDINARY   `pyth_ordinary_window_ms`: the ordinary fallback carries no
//              provenance, so age is the risk, and a wide window lets a
//              claimant shop the worst validly signed print inside it. Over
//              26,903 ADA-USD 5-minute candles, Indigo's 280 s window caps
//              divergence at 2.50% and 70 min at 7.00%; the fit (divergence
//              proportional to t^0.380) gives 3.90% at 900 s, rounded down
//              from the 18-minute geometric mean. The leg opens only after
//              ~100 min of proven primary silence, so the window need only
//              cover pull to inclusion.
//   REPLAY     `pyth_replay_window_ms`: 70 min. A replayed payload is old by
//              design (CDP freeze to liquidation median 165 s, plus keeper
//              delay), and its age is justified by provenance: it is the one
//              message that condemned this CDP. No arm consumes it until the
//              replay path carries a provenance predicate.
//
// `pyth_ordinary_window_is_never_the_binding_settlement_leg` pins the relation.
pub const pyth_ordinary_window_ms: Int = 15 * 60 * 1_000

pub const pyth_replay_window_ms: Int = 70 * 60 * 1_000

// price_scale = 1e6, so exponent 6: a Pyth price renormalises with
// net_exp = feed.exponent + pyth_price_scale_exp.
pub const pyth_price_scale_exp: Int = 6

// Max Pyth confidence interval in bps of the price (100 bps = 1%); a wider
// reading is too uncertain to settle against and `pyth.confidence_ok` rejects it.
pub const pyth_max_confidence_bps: Int = 100

// Whether a reading with no confidence field is rejected. False because the
// current signed Lazer test vectors omit the property; True is the fail-closed
// end state once the subscription is confirmed to always deliver it.
pub const pyth_reject_absent_confidence: Bool = False

/// The second Underwrite leg, combined with the primary print through `min`.
/// `underwrite_baseline_ok` is monotone non-decreasing in the resolved spot
/// for both classes, so the buyer always wants the print high and a lower leg
/// can only refuse him: a stale leg can only cause a false denial. That is why
/// a buyer-supplied pull attestation is admissible here when it is
/// inadmissible as the strike-setting primary. `min` defends against selection
/// among sources at one instant and offers nothing against correlated
/// staleness, so the push leg's cadence still carries the pool's freshness.
pub type SecondLeg {
  /// No second leg: `min` degenerates to the primary print. The reversible
  /// genesis posture for a pair whose second source is not provisioned.
  NoSecondLeg
  /// The same feed's key 3 `min_price_12h`, the publisher's memory of a break
  /// the stale spot forgot. For USDM, DJED and iUSD, which have no Pyth Lazer
  /// feed, this leg is not source-independent: it defends against staleness
  /// and a forgotten break and offers nothing against a compromised AegisSelf
  /// publisher. A DEX reference input is no alternative: at DJED/ADA's ~$206K
  /// depth, faking peg health by 1% costs ~$514 against a ~490 ADA edge per
  /// policy. Free to arm: the validator already reads keys 3/4, and its
  /// `low_observed_at >= observed_at - trailing_low_window_ms` bound is a
  /// ceiling a shorter publisher window also meets. On the 3-key shape parsers
  /// default `min_price_12h` to spot, so the leg is inert.
  TrailingLowLeg
  /// A buyer-supplied Pyth Lazer pull attestation on `feed_id`, an independent
  /// source with its own signers (USDC, USDT, ADA). Mandatory: an absent or
  /// stale leg refuses the sale, because a leg that can be omitted is no leg.
  /// `require_confidence` can only restrict the buyer, who supplies both the
  /// payload and its confidence. It is per mandate because flipping the global
  /// `pyth_reject_absent_confidence` would brick real payloads: subscribers
  /// choose the `properties` list, and the vendored signed fixtures carry no
  /// confidence.
  PythPullLeg { feed_id: ByteArray, require_confidence: Bool }
}

// One mandate entry: a primary AegisSelf feed and its optional Pyth fallback.
// `fallback_feed_id` is the big-endian Lazer feed id and must be in
// `pyth_canonical_feed_ids`; #"" means no fallback (AegisSelf-only pairs such
// as the iUSD relay, Surf events and USDM).
pub type OracleMandate {
  primary_nft: ByteArray,
  fallback_feed_id: ByteArray,
  /// Which second leg a pair carries is governed and reversible; the `min`
  /// mechanism that consumes it is compiled, so it ships at genesis and the
  /// Pyth leg can be armed per pair later without a migration.
  second_leg: SecondLeg,
}

// Push-leg spot-age budget, in ms, when a valid independent pull leg is in the
// same tx: `min` lets the fresh pull leg cap a stale push print, so a slow
// publisher stops denying sales without granting hindsight. `TrailingLowLeg`
// does not qualify: it is the same publisher's memory and goes stale with the
// spot, the correlated staleness `min` cannot catch.
pub const max_dual_leg_spot_age_ms: Int = 3_600_000

// How long past the primary feed's `valid_until` the ledger must certify
// silence before the Pyth leg opens, in ms. With the ~70-minute publish
// window the fallback opens after ~100 min of publisher silence. Per class so
// the two can diverge without an API change.
pub fn pyth_fallback_grace_ms(risk_class: RiskClass) -> Int {
  when risk_class is {
    Barrier -> 1_800_000
    Depeg -> 1_800_000
  }
}

// ---------------------------------------------------------------------------
// Per-network re-exports
//
// The network module is chosen by the `use ... as network` line at the top of
// this file, the only source edit network promotion needs. It rotates
// validator hashes, so the selection is observable on chain.
// ---------------------------------------------------------------------------

pub const min_premium: Int = network.min_premium

pub const registry_timelock_ms: Int = network.registry_timelock_ms

pub const cancel_cooldown_ms: Int = network.cancel_cooldown_ms

pub const charli3_oracle_script_hash: ByteArray =
  network.charli3_oracle_script_hash

pub const charli3_ada_usd_nft_policy: ByteArray =
  network.charli3_ada_usd_nft_policy

pub const orcfax_fsp_script_hash: ByteArray = network.orcfax_fsp_script_hash

pub const aegis_self_publisher_vkh: ByteArray = network.aegis_self_publisher_vkh

pub const aegis_self_canonical_nfts: List<ByteArray> =
  network.aegis_self_canonical_nfts

pub const canonical_nft_count: Int = network.canonical_nft_count

/// AegisSelf allowlist membership. Aiken inlines a constant at every use site
/// and hoists a function used more than once, so routing every reader through
/// this function keeps one copy of the list per script.
pub fn is_canonical_aegis_self_nft(oracle_nft: ByteArray) -> Bool {
  list.has(aegis_self_canonical_nfts, oracle_nft)
}

pub const ceremony_role_by_slot: List<ByteArray> = network.ceremony_role_by_slot

pub const ceremony_role_names: List<ByteArray> = network.ceremony_role_names

pub const depeg_eligible_nfts: List<ByteArray> = network.depeg_eligible_nfts

// Pyth State NFT policy, the `pyth_id` argument to `pyth.get_updates`. Every
// consuming tx references the shared State UTxO carrying this token; pinning
// it per network stops a preprod or attacker State UTxO satisfying a mainnet
// policy.
pub const pyth_state_nft_policy: ByteArray = network.pyth_state_nft_policy

pub const pyth_canonical_feed_ids: List<ByteArray> =
  network.pyth_canonical_feed_ids

pub const pyth_fallback_feed_ids_by_slot: List<ByteArray> =
  network.pyth_fallback_feed_ids_by_slot

// The active network's genesis mandate list: canonical primaries zipped with
// the positional fallback map. list.map2 truncates on a length mismatch, so
// `s5_parity_fallback_map_lengths_match_canonical` is what refuses drift.
pub fn oracle_mandate_entries() -> List<OracleMandate> {
  list.map2(
    aegis_self_canonical_nfts,
    pyth_fallback_feed_ids_by_slot,
    // Genesis arms the trailing-low leg on every pair and the Pyth pull leg on
    // none. On the 3-key shape the live publisher writes the leg is inert; once
    // the publisher arms keys 3/4 it bites with no validator change.
    fn(nft, fb) {
      OracleMandate {
        primary_nft: nft,
        fallback_feed_id: fb,
        second_leg: TrailingLowLeg,
      }
    },
  )
}

pub const team_address: Address = network.team_address

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test policy_datum_construction() {
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 350_000,
    coverage_amount: 5_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"886dcb2363e160c944e63cf544ce6f6265b22ef7c4e2478dd975078e",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: Charli3,
    partner_address: None,
    partner_share_bps: 0,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: None,
    payout_datum: None,
    settlement_pins: None,
    extension: None,
  }
  datum.strike_price == 350_000 && datum.coverage_amount == 5_000_000_000
}

// Wire pin: payout_address (14), receipt_commitment (15), payout_datum (16),
// settlement_pins (17) and extension (18) serialise after risk_class, in that
// order. The on-chain counterpart of the SDK `encodePolicyDatum` golden.
test policy_datum_v6_none_trailing_options_serialise_after_payout_address() {
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 350_000,
    coverage_amount: 5_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"886dcb2363e160c944e63cf544ce6f6265b22ef7c4e2478dd975078e",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: Charli3,
    partner_address: None,
    partner_share_bps: 0,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: None,
    payout_datum: None,
    settlement_pins: None,
    extension: None,
  }
  let bytes = cbor.serialise(datum)
  let n = bytearray.length(bytes)
  // risk_class Barrier (d87980), five trailing Nones (d87a80 each), then the
  // Constr indefinite-array break (ff).
  bytearray.drop(bytes, n - 19) == #"d87980d87a80d87a80d87a80d87a80d87a80ff"
}

test policy_datum_v6_some_receipt_then_payout_datum_none() {
  let commitment = #"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 350_000,
    coverage_amount: 5_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"886dcb2363e160c944e63cf544ce6f6265b22ef7c4e2478dd975078e",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: Charli3,
    partner_address: None,
    partner_share_bps: 0,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: Some(commitment),
    payout_datum: None,
    settlement_pins: None,
    extension: None,
  }
  let bytes = cbor.serialise(datum)
  let n = bytearray.length(bytes)
  // risk_class Barrier (d87980), payout_address None (d87a80), receipt
  // Some(commitment) = d8799f 5820 <32B> ff, then payout_datum, settlement_pins
  // and extension None (d87a80 each) and the outer Constr break (ff): 54 bytes.
  bytearray.drop(bytes, n - 54) == bytearray.concat(
    #"d87980d87a80d8799f5820",
    bytearray.concat(commitment, #"ffd87a80d87a80d87a80ff"),
  )
}

// Wire pin for a Plutus treasury's `unit` payout datum: Some(Void) encodes as
// d8799f d87980 ff. The tail is risk_class Barrier (d87980), payout_address and
// receipt None (d87a80 each), payout_datum Some(unit), settlement_pins and
// extension None (d87a80 each), then the outer Constr break (ff).
test policy_datum_v6_some_payout_datum_unit_is_last_field() {
  let unit: Data = Void
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 350_000,
    coverage_amount: 5_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"886dcb2363e160c944e63cf544ce6f6265b22ef7c4e2478dd975078e",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: Charli3,
    partner_address: None,
    partner_share_bps: 0,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: None,
    payout_datum: Some(unit),
    settlement_pins: None,
    extension: None,
  }
  let bytes = cbor.serialise(datum)
  let n = bytearray.length(bytes)
  bytearray.drop(bytes, n - 23) == #"d87980d87a80d87a80d8799fd87980ffd87a80d87a80ff"
}

test pool_datum_construction() {
  let datum = PoolDatum {
    total_liquidity: 100_000_000_000,
    active_coverage: 20_000_000_000,
    lp_token_policy: #"aabb",
    protocol_fee_bps: 200,
    pool_nft: #"ccdd",
    lp_supply: 100_000_000_000,
    reserve: 0,
  }
  datum.total_liquidity == 100_000_000_000 && datum.protocol_fee_bps == 200 && datum.reserve == 0
}

// Wire pin: `reserve` (index 6) serialises last in PoolDatum; off-chain
// builders must append it last to stay byte-compatible.
test pool_datum_reserve_serialises_last() {
  let datum = PoolDatum {
    total_liquidity: 100_000_000_000,
    active_coverage: 20_000_000_000,
    lp_token_policy: #"aabb",
    protocol_fee_bps: 200,
    pool_nft: #"ccdd",
    lp_supply: 100_000_000_000,
    reserve: 7_000_000,
  }
  let bytes = cbor.serialise(datum)
  let n = bytearray.length(bytes)
  // … lp_supply, then reserve = 7_000_000 = 0x6ACFC0 -> 1a006acfc0, then the
  // outer Constr indefinite-array break (ff).
  bytearray.drop(bytes, n - 6) == #"1a006acfc0ff"
}

// Pins the relation the three Pyth windows sit in, as a theorem with no
// transaction witness: `settlement_price_and_age_ok` bounds every provider by
// its class budget, so the ordinary window is dominated wherever it is reached
// and no transaction distinguishes it. Refuses inversion: an ordinary window
// below a class budget would expire a reading before its budget (a liveness
// break), and a replay window at or under the ordinary one collapses the split.
test pyth_ordinary_window_is_never_the_binding_settlement_leg() {
  and {
    max_spot_age_ms(Barrier) <= pyth_ordinary_window_ms,
    max_spot_age_ms(Depeg) <= pyth_ordinary_window_ms,
    pyth_ordinary_window_ms < pyth_replay_window_ms,
  }
}

test spot_age_split_is_ordered_and_bounded() {
  // The per-class split must not collapse back to one constant, and neither
  // budget may exceed the span ceiling, past which `now < tx_upper <=
  // observed_at + budget` stops bounding staleness at inclusion. Depeg is
  // tighter because its 200 bps margin is 7.5x thinner than Barrier's 1500.
  and {
    max_spot_age_ms(Depeg) < max_spot_age_ms(Barrier),
    max_spot_age_ms(Barrier) <= max_underwrite_span_ms,
    max_spot_age_ms(Depeg) > 0,
  }
}

test waiting_period_outruns_the_hindsight_it_neutralises() {
  // A waiting period at or under the class's spot-age budget leaves the
  // buy-stale, claim-next-block cycle intact: the print that priced the strike
  // is still inside the window when the claim lands.
  and {
    claim_waiting_period_ms(Barrier) > max_spot_age_ms(Barrier),
    claim_waiting_period_ms(Depeg) > max_spot_age_ms(Depeg),
    // neither may eat a whole minimum-length policy
    claim_waiting_period_ms(Depeg) < min_policy_term_ms,
    claim_waiting_period_ms(Barrier) < min_policy_term_ms,
  }
}

test waiting_period_is_six_budgets_or_more() {
  // Stronger than outrunning: the multiple must not shrink as the budget grows,
  // so raising `max_spot_age_ms` for a class forces the wait to follow.
  and {
    claim_waiting_period_ms(Barrier) >= 6 * max_spot_age_ms(Barrier),
    claim_waiting_period_ms(Depeg) >= 6 * max_spot_age_ms(Depeg),
  }
}

test cancel_window_closes_before_any_policy_can_claim() {
  // A cancel window still open when claiming opens would refund 90% of a
  // losing hindsight bet. Strictly less for both classes; the constant is half
  // the shortest wait so an honest buyer keeps a real window.
  and {
    cancellation_window < claim_waiting_period_ms(Barrier),
    cancellation_window < claim_waiting_period_ms(Depeg),
    cancellation_window > 0,
  }
}

test max_term_within_floor_table_domain() {
  // The term ceiling must stay inside the floor table's 180-day domain.
  max_policy_term_ms <= 180 * 86_400_000
}

test depeg_feeds_are_canonical() {
  // Genesis authors the mandate list from the allowlist, so a depeg-eligible
  // feed missing from it is unmandated and Depeg cover becomes unbuyable.
  list.all(
    depeg_eligible_nfts,
    fn(n) { list.has(aegis_self_canonical_nfts, n) },
  )
}

test constants_are_reasonable() {
  // `min_premium` is per network (2 ADA preprod, 20 ADA mainnet), so it gets
  // the bound that matters: a premium below `min_utxo_lovelace` cannot form a
  // valid output.
  min_premium >= min_utxo_lovelace && max_coverage_ratio == 50 && cancellation_window == 1_800_000 && cancellation_fee_bps == 1_000
}

test orcfax_freshness_window_widened_for_v7() {
  orcfax_freshness_window_ms == 4_200_000 && orcfax_freshness_window_ms > 65 * 60 * 1_000
}

test aegis_self_publisher_vkh_is_well_formed() {
  // A per-network value pin is inexpressible in a test that must pass under
  // every network module; the deploy-time network fingerprint, which compares
  // compiled validators against AEGIS_NETWORK, guards the value.
  bytearray.length(aegis_self_publisher_vkh) == 28 && aegis_self_publisher_vkh != #""
}

test policy_datum_aegis_self_variant_constructs() {
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 1_000_000,
    coverage_amount: 10_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"d2f08410f9f999b2afff902ec4ef47cc7b1677709887d20e0f13938f",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: AegisSelf,
    partner_address: None,
    partner_share_bps: 0,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: None,
    payout_datum: None,
    settlement_pins: None,
    extension: None,
  }
  let is_aegis_self = when datum.oracle_provider is {
    AegisSelf -> True
    _ -> False
  }
  datum.strike_price == 1_000_000 && is_aegis_self
}

// Invariants that hold under every network module; the per-network size pin
// is `canonical_nft_count`, declared beside the list it guards.
test allowlist_is_structurally_sound() {
  let n = list.length(aegis_self_canonical_nfts)
  and {
    n > 0,
    // duplicates would silently weaken the count pin
    list.length(list.unique(aegis_self_canonical_nfts)) == n,
    // every entry is a 28-byte policy id
    list.all(aegis_self_canonical_nfts, fn(x) { bytearray.length(x) == 28 }),
  }
}

test allowlist_primary_feed_is_well_formed() {
  // The first entry is the network's primary AegisSelf feed, and the shared
  // fixtures derive from it (`fixtures.aegis_self_ada_nft`).
  expect [primary, ..] = aegis_self_canonical_nfts
  bytearray.length(primary) == 28
}

test allowlist_rejects_non_canonical_nft() {
  !list.has(
    aegis_self_canonical_nfts,
    #"00112233445566778899001122334455667788990011223344556677",
  )
}

test allowlist_rejects_empty_nft() {
  !list.has(aegis_self_canonical_nfts, #"")
}

// Drift guard: an allowlist edit must also edit `canonical_nft_count` in the
// network module.
test allowlist_size_pinned_per_profile() {
  list.length(aegis_self_canonical_nfts) == canonical_nft_count
}

// The role map is positional with the allowlist, so a slot appended to one and
// not the other shifts every later role onto a feed it does not name.
// list.map2 would truncate; this refuses.
test ceremony_role_by_slot_is_positional_with_the_allowlist() {
  list.length(ceremony_role_by_slot) == canonical_nft_count
}

// Flat (role, asset name) pairs: an odd length pairs a role with the next role's
// name all the way down, and every named role must own a slot or be one of the
// two one-shots that own none.
test ceremony_role_names_are_well_formed_pairs() {
  let n = list.length(ceremony_role_names)
  and {
    n > 0,
    n % 2 == 0,
    !list.has(ceremony_role_names, #""),
    list.length(list.unique(ceremony_role_names)) == n,
  }
}

// Every role that owns a canonical slot must also declare the asset name it has
// to carry, or the policy half is bound and the name half is not.
test every_slot_role_declares_a_name() {
  list.all(
    list.filter(ceremony_role_by_slot, fn(r) { r != #"" }),
    fn(role) { list.has(ceremony_role_names, role) },
  )
}

test team_address_payment_credential_28_bytes() {
  when team_address.payment_credential is {
    PaymentVKCred(h) -> bytearray.length(h) == 28
    _ -> False
  }
}

test team_address_has_stake_credential() {
  team_address.stake_credential != None
}

test partner_share_cap_bps_is_2000() {
  partner_share_cap_bps == 2_000
}

test policy_datum_v12_no_partner() {
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 350_000,
    coverage_amount: 5_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"d2f08410f9f999b2afff902ec4ef47cc7b1677709887d20e0f13938f",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: AegisSelf,
    partner_address: None,
    partner_share_bps: 0,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: None,
    payout_datum: None,
    settlement_pins: None,
    extension: None,
  }
  datum.partner_share_bps == 0 && datum.partner_address == None
}

test policy_datum_v12_with_partner() {
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 350_000,
    coverage_amount: 5_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"d2f08410f9f999b2afff902ec4ef47cc7b1677709887d20e0f13938f",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: AegisSelf,
    partner_address: Some(team_address),
    partner_share_bps: 2_000,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: None,
    payout_datum: None,
    settlement_pins: None,
    extension: None,
  }
  datum.partner_share_bps == 2_000
}

// The Indigo resolver is retired but its constructor stays: `oracle_provider`
// is encoded by constructor index, so dropping `Indigo` would renumber `Pyth`
// from 4 to 3 and re-interpret every deployed policy and off-chain codec. An
// Indigo-tagged datum must still decode; it can no longer be minted or settled.
test policy_datum_indigo_variant_still_decodes() {
  let datum = PolicyDatum {
    policy_id: #"aabb",
    insured: #"0011223344556677889900112233445566778899001122334455667788",
    strike_price: 1_000_000,
    coverage_amount: 10_000_000_000,
    premium_paid: 100_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: #"b5b0ea68368eea547c79042a92a3779564e4987b4709d73b2e7e1ea5",
    pool_script_hash: #"aabbccdd11223344556677889900112233445566778899001122334455",
    pool_nft: #"deadbeef00112233445566778899aabbccddeeff00112233445566",
    oracle_provider: Indigo,
    partner_address: None,
    partner_share_bps: 0,
    risk_class: Barrier,
    payout_address: None,
    receipt_commitment: None,
    payout_datum: None,
    settlement_pins: None,
    extension: None,
  }
  let is_indigo = when datum.oracle_provider is {
    Indigo -> True
    _ -> False
  }
  datum.strike_price == 1_000_000 && is_indigo
}

// `is_canonical_oracle_nft(Pyth, ..)` reads a 1-byte Lazer feed id where
// AegisSelf and Indigo handles are 28-byte policy ids, so no handle is both
// Pyth-canonical and a mandate primary or allowlist entry. If one were,
// `in_mandate`, `canonical_feed` and `underwrite_baseline_ok` would all hold
// for provider=Pyth, and a pull oracle whose price the buyer supplies would
// set the strike distance. Refuses a widening of `pyth_canonical_feed_ids`
// that rejoins the two spaces.
test pyth_feed_ids_disjoint_from_nft_allowlists() {
  let primaries = list.map(oracle_mandate_entries(), fn(m) { m.primary_nft })
  list.all(
    pyth_canonical_feed_ids,
    fn(id) {
      !list.has(primaries, id) && !list.has(aegis_self_canonical_nfts, id)
    },
  )
}

test aegis_self_canonical_nfts_all_entries_28_bytes() {
  list.all(aegis_self_canonical_nfts, fn(n) { bytearray.length(n) == 28 })
}
