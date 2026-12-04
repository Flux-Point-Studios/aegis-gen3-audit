//// Pyth fallback stale gate. The Pyth leg is admissible only when the AegisSelf primary is
//// ledger-provably stale: the claim tx presents the primary feed UTxO as a reference input, and
//// its published expiry plus grace must lie strictly before the tx's lower bound. While the
//// primary is healthy the predicate is False, so no oracle choice exists. When the feed UTxO is
//// not presented the predicate aborts: an absence proof would be forgeable by omitting the
//// reference input.
////
//// Strict singleton: exactly one reference input may qualify as the primary feed, carrying exactly
//// one token under the primary policy, so a claimant who presents two feed UTxOs cannot pick whose
//// staleness counts. The open minting policies make a second unit possible (see the
//// `aegis/oracle/aegis_self` module header).
////
//// Identity matches `aegis_self.find_feed_output`: policy membership for the handle and the
//// publisher payment credential, so a decoy under another policy or at a foreign address can
//// neither prove staleness nor mask the real feed.

use aegis/oracle
use aegis/oracle/charli3.{
  OracleDatum, create_oracle_datum_with_min, get_oracle_expiry,
}
use aegis/oracle/types as oracle_types
use aegis/test_helpers/fixtures
use aegis/test_helpers/pyth_fixtures
use aegis/types as aegis_types
use aiken/collection/dict
use aiken/collection/list
use cardano/address.{Address, VerificationKey}
use cardano/assets
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction,
}

/// True iff the primary feed named by `primary_nft` is ledger-provably stale: its `valid_until`
/// (datum key 2) plus `grace_ms` lies strictly before `tx_lower`, the bound the ledger certifies
/// is at or before inclusion. Aborts when the feed UTxO is absent, duplicated, over-carried,
/// non-canonical or malformed.
pub fn primary_stale_proven(
  reference_inputs: List<Input>,
  primary_nft: ByteArray,
  grace_ms: Int,
  tx_lower: Int,
) -> Bool {
  // Allowlist membership is decided at the sale against `cfg.mandates` (see
  // `aegis_self.find_feed_datum`); the singleton legs below carry the weight here.
  let publisher_credential = VerificationKey(
    aegis_types.aegis_self_publisher_vkh,
  )
  // STRICT SINGLETON leg 1: exactly one qualifying reference input.
  expect [feed_input] = list.filter(
    reference_inputs,
    fn(input) {
      list.has(assets.policies(input.output.value), primary_nft) && input.output.address.payment_credential == publisher_credential
    },
  )
  // STRICT SINGLETON leg 2: that UTxO carries exactly one token (qty 1)
  // under the primary policy.
  expect [Pair(_, 1)] = dict.to_pairs(
    assets.tokens(feed_input.output.value, primary_nft),
  )
  expect InlineDatum(raw) = feed_input.output.datum
  expect datum: OracleDatum = raw
  get_oracle_expiry(datum) + grace_ms < tx_lower
}

// Test fixtures derive the feed identity from the active network module, so the tests hold on
// either profile. Times are POSIX ms.

const s2_grace_ms: Int = 1_800_000

fn s2_primary_nft() -> ByteArray {
  expect [nft, ..] = aegis_types.aegis_self_canonical_nfts
  nft
}

fn s2_publisher_addr() -> Address {
  Address(VerificationKey(aegis_types.aegis_self_publisher_vkh), None)
}

fn s2_feed_input(tag: ByteArray, qty: Int, at: Address, expiry: Int) -> Input {
  s2_feed_input_priced(tag, qty, at, expiry, 600_000)
}

fn s2_feed_input_split(
  tag: ByteArray,
  qty: Int,
  at: Address,
  expiry: Int,
  price: Int,
  min_12h: Int,
) -> Input {
  Input(
    OutputReference(tag, 0),
    Output {
      address: at,
      value: assets.from_asset(s2_primary_nft(), "F", qty),
      datum: InlineDatum(
        create_oracle_datum_with_min(
          price,
          expiry - 4_200_000,
          expiry,
          min_12h,
          expiry - 4_200_000,
        ),
      ),
      reference_script: None,
    },
  )
}

fn s2_feed_input_priced(
  tag: ByteArray,
  qty: Int,
  at: Address,
  expiry: Int,
  price: Int,
) -> Input {
  Input(
    OutputReference(tag, 0),
    Output {
      address: at,
      value: assets.from_asset(s2_primary_nft(), "F", qty),
      datum: InlineDatum(
        create_oracle_datum_with_min(
          price,
          expiry - 4_200_000,
          expiry,
          price,
          expiry - 4_200_000,
        ),
      ),
      reference_script: None,
    },
  )
}

test s2_stale_primary_proven() {
  // valid_until 1_000, grace 1_800_000 -> stale from 1_801_001 onward
  let refs = [s2_feed_input(#"01", 1, s2_publisher_addr(), 1_000)]
  primary_stale_proven(refs, s2_primary_nft(), s2_grace_ms, 1_801_001)
}

test s2_fresh_primary_not_stale() {
  // expiry far beyond tx_lower -> healthy -> the Pyth leg stays closed
  let refs = [s2_feed_input(#"01", 1, s2_publisher_addr(), 9_000_000)]
  !primary_stale_proven(refs, s2_primary_nft(), s2_grace_ms, 1_801_001)
}

test s2_boundary_exact_not_stale() {
  // valid_until + grace == tx_lower is NOT stale (strict <)
  let refs = [s2_feed_input(#"01", 1, s2_publisher_addr(), 1_000)]
  !primary_stale_proven(refs, s2_primary_nft(), s2_grace_ms, 1_801_000)
}

test s2_boundary_one_ms_past_is_stale() {
  let refs = [s2_feed_input(#"01", 1, s2_publisher_addr(), 1_000)]
  primary_stale_proven(refs, s2_primary_nft(), s2_grace_ms, 1_801_001)
}

test s2_two_feed_substitution_aborts() fail {
  // A stale-looking UTxO presented beside the real feed: two qualifying inputs abort, never
  // pick-first.
  let refs = [
    s2_feed_input(#"01", 1, s2_publisher_addr(), 1_000),
    s2_feed_input(#"02", 1, s2_publisher_addr(), 9_000_000),
  ]
  primary_stale_proven(refs, s2_primary_nft(), s2_grace_ms, 1_801_001) || True
}

test s2_qty_two_aborts() fail {
  let refs = [s2_feed_input(#"01", 2, s2_publisher_addr(), 1_000)]
  primary_stale_proven(refs, s2_primary_nft(), s2_grace_ms, 1_801_001) || True
}

test s2_absent_feed_aborts() fail {
  // Absence cannot prove staleness, so it aborts.
  primary_stale_proven([], s2_primary_nft(), s2_grace_ms, 1_801_001) || True
}

test s2_decoy_at_foreign_address_aborts() fail {
  // the real feed missing; a decoy at a non-publisher address never qualifies
  let decoy_addr = Address(
    VerificationKey(#"00000000000000000000000000000000000000000000000000000000"),
    None,
  )
  let refs = [s2_feed_input(#"01", 1, decoy_addr, 1_000)]
  primary_stale_proven(refs, s2_primary_nft(), s2_grace_ms, 1_801_001) || True
}

test s2_noncanonical_handle_aborts() fail {
  let refs = [s2_feed_input(#"01", 1, s2_publisher_addr(), 1_000)]
  primary_stale_proven(refs, #"deadbeef", s2_grace_ms, 1_801_001) || True
}

/// The one Claim/Cancel price resolution. The primary comes first: when the observer attests the
/// policy's own AegisSelf feed, that price settles and the fallback is never consulted. The Pyth
/// leg opens only when the policy pins a non-empty fallback feed id, that id is canonical, the
/// primary is ledger-provably stale, and the Pyth reading is within the per-class spot-age budget
/// of tx_upper and no older than the policy's start_time. The vault's claim_trigger_ok,
/// reading_fresh and otm_ok conjuncts then apply to the returned Price unchanged.
///
/// `fallback_feed_id` is the policy's own pin, which Underwrite binds to the governed mandate's
/// fallback for the policy's `oracle_nft` (`pool_vault` `fallback_pin_ok`).
pub fn settle_price(
  self: Transaction,
  observer_script_hash: ByteArray,
  fallback_feed_id: ByteArray,
  primary_nft: ByteArray,
  risk_class: aegis_types.RiskClass,
  start_time: Int,
  tx_lower: Int,
  tx_upper: Int,
) -> oracle_types.Price {
  let settled = when
    oracle.attested_price_opt(
      self,
      observer_script_hash,
      aegis_types.AegisSelf,
      primary_nft,
    )
  is {
    Some(p) -> p
    None -> {
      expect fallback_feed_id != #""
      expect oracle.is_canonical_oracle_nft(aegis_types.Pyth, fallback_feed_id)
      expect
        primary_stale_proven(
          self.reference_inputs,
          primary_nft,
          aegis_types.pyth_fallback_grace_ms(risk_class),
          tx_lower,
        )
      let p = oracle.attested_price(
        self,
        observer_script_hash,
        aegis_types.Pyth,
        fallback_feed_id,
      )
      // The age budget is judged against tx_upper, the only bound the ledger forces forward
      // (`currentSlot < invalidHereafter`), so it caps the reading's age at inclusion. tx_lower is
      // certified only as `invalidBefore <= currentSlot` and can be back-dated to the
      // `reading_fresh` floor (`tx_lower >= observed_at`), where a tx_lower budget holds for a
      // reading of any age. With that floor the two legs clamp the validity range inside
      // [observed_at, observed_at + budget]. The start_time leg refuses a reading from before the
      // policy started, which would grant retroactive coverage.
      expect tx_upper <= p.observed_at + aegis_types.max_spot_age_ms(risk_class)
      expect p.observed_at >= start_time
      p
    }
  }
  // Neither magnitude may be zero: `pyth.confidence_ok` passes a zero price with zero confidence,
  // and `vault.barrier_touched` puts no lower bound on `spot <= strike` or
  // `min_price_12h <= strike`, so a zero settles every barrier policy at full coverage. A zero
  // confidence at a real price is legitimate, so the gate cannot live in `confidence_ok`.
  // `settlement_price_and_age_ok` re-asserts both where its provider arms converge; this copy
  // keeps the invariant unit-testable here, at ~744k cpu.
  expect settled.value > 0
  expect settled.min_price_12h > 0
  settled
}

// The Pyth side uses the real signed Lazer payload (pyth_fixtures, feed 2 at 1772613309000 ms);
// the AegisSelf side uses the s2 feed fixtures. Attestations are packed by
// `fixtures.with_observer_attestation`, which resolves them and fabricates nothing.

const s4_obs: ByteArray = #"92c3"

const s4_pyth_ts: Int = 1_772_613_309_000

/// The policy's pinned fallback, as Underwrite copies it from the governed mandate. Feed 2 is the
/// vendored Lazer payload.
const s4_pinned_feed: ByteArray = #"02"

/// A settle tx on the FALLBACK leg: pyth machinery + a primary feed UTxO with
/// the given expiry + a genuine (Pyth, #"02") observer attestation.
fn s4_fallback_tx(primary_expiry: Int) -> Transaction {
  let base = pyth_fixtures.pyth_tx()
  let with_primary = Transaction {
    ..base,
    reference_inputs: [
      s2_feed_input(#"aa", 1, s2_publisher_addr(), primary_expiry),
      ..base.reference_inputs
    ],
  }
  fixtures.with_observer_attestation(
    with_primary,
    s4_obs,
    [(aegis_types.Pyth, #"02")],
  )
}

test s4_primary_present_settles_primary() {
  // fresh primary attested -> its price returns; fallback machinery absent.
  let base = Transaction {
    ..fixtures.base_tx(),
    reference_inputs: [
      s2_feed_input(#"aa", 1, s2_publisher_addr(), 9_000_000_000),
    ],
  }
  let tx = fixtures.with_observer_attestation(
    base,
    s4_obs,
    [(aegis_types.AegisSelf, s2_primary_nft())],
  )
  let p = settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    0,
    1_000,
    2_000,
  )
  p.value == 600_000
}

test s4_zero_price_never_settles() fail {
  // Refuses a zero AegisSelf price, which would otherwise settle every barrier policy at full
  // coverage (see the positivity gate in `settle_price`).
  let base = Transaction {
    ..fixtures.base_tx(),
    reference_inputs: [
      s2_feed_input_priced(#"aa", 1, s2_publisher_addr(), 9_000_000_000, 0),
    ],
  }
  let tx = fixtures.with_observer_attestation(
    base,
    s4_obs,
    [(aegis_types.AegisSelf, s2_primary_nft())],
  )
  let p = settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    0,
    1_000,
    2_000,
  )
  p.value == 0
}

test s4_zero_trailing_low_never_settles() fail {
  // Refuses a real spot with an explicit zero trailing low, which satisfies `barrier_touched`'s
  // `min_price_12h <= strike` disjunct for every policy. The parser defaults an absent key 3 to
  // spot, so this is the zero a compromised or buggy publisher writes.
  let base = Transaction {
    ..fixtures.base_tx(),
    reference_inputs: [
      s2_feed_input_split(
        #"aa",
        1,
        s2_publisher_addr(),
        9_000_000_000,
        600_000,
        0,
      ),
    ],
  }
  let tx = fixtures.with_observer_attestation(
    base,
    s4_obs,
    [(aegis_types.AegisSelf, s2_primary_nft())],
  )
  let p = settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    0,
    1_000,
    2_000,
  )
  p.min_price_12h == 0
}

test s4_fallback_settles_on_stale_primary() {
  // Stale primary (expiry 1_000, grace 30 min) with a Pyth attestation: the Pyth price settles.
  // tx_upper is inside the 10-minute Barrier budget of the payload timestamp.
  let tx = s4_fallback_tx(1_000)
  let p = settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts + 60_000,
    s4_pyth_ts + 120_000,
  )
  p.value == pyth_fixtures.feed2_value_1e6 && p.min_price_12h == p.value
}

test s4_fresh_primary_blocks_fallback() fail {
  // A healthy primary (expiry far in the future) keeps the Pyth leg closed.
  let tx = s4_fallback_tx(9_000_000_000_000)
  settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts + 60_000,
    s4_pyth_ts + 120_000,
  ).value > 0
}

test s4_empty_fallback_id_aborts() fail {
  // A policy sold under a mandate with no fallback pins #"", so no Pyth leg exists for it and a
  // stale primary strands the claim.
  let tx = s4_fallback_tx(1_000)
  settle_price(
    tx,
    s4_obs,
    #"",
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts + 60_000,
    s4_pyth_ts + 120_000,
  ).value > 0
}

test s4_noncanonical_pinned_feed_aborts() fail {
  // The pin travels in the buyer-authored datum, so the canonical check stands between it and
  // `attested_price`, behind Underwrite's binding of the pin to the governed mandate.
  let tx = s4_fallback_tx(1_000)
  settle_price(
    tx,
    s4_obs,
    #"deadbeef",
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts + 60_000,
    s4_pyth_ts + 120_000,
  ).value > 0
}

test s4_spot_age_budget_kills_cherry_pick() fail {
  // tx_lower at observed_at and tx_upper at the reading's full validity window. Judged on
  // tx_upper, the reading is past the 10-minute Barrier budget and is refused; a tx_lower budget
  // would accept it, because tx_lower can be back-dated to the `reading_fresh` floor.
  let tx = s4_fallback_tx(1_000)
  settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts,
    s4_pyth_ts + aegis_types.pyth_ordinary_window_ms,
  ).value > 0
}

test s4_spot_age_budget_accepts_tx_upper_at_the_edge() {
  // tx_upper exactly at observed_at + the class budget is accepted (inclusive), so an honest claim
  // built on the boundary is not refused.
  let tx = s4_fallback_tx(1_000)
  let p = settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts,
    s4_pyth_ts + aegis_types.max_spot_age_ms(aegis_types.Barrier),
  )
  p.value == pyth_fixtures.feed2_value_1e6
}

test s4_spot_age_budget_rejects_one_ms_past_the_edge() fail {
  // One millisecond past that instant, everything else identical.
  let tx = s4_fallback_tx(1_000)
  settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts,
    s4_pyth_ts + aegis_types.max_spot_age_ms(aegis_types.Barrier) + 1,
  ).value > 0
}

test s4_spot_age_budget_is_per_class_depeg() {
  // Depeg's budget is 300 s, half of Barrier's, so the class argument is load-bearing. Accepted
  // exactly at the Depeg edge...
  let tx = s4_fallback_tx(1_000)
  let p = settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Depeg,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts,
    s4_pyth_ts + aegis_types.max_spot_age_ms(aegis_types.Depeg),
  )
  p.value == pyth_fixtures.feed2_value_1e6
}

test s4_spot_age_budget_depeg_rejects_barrier_edge() fail {
  // ...and rejected at the Barrier edge, which is 300s beyond it.
  let tx = s4_fallback_tx(1_000)
  settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Depeg,
    s4_pyth_ts - 86_400_000,
    s4_pyth_ts,
    s4_pyth_ts + aegis_types.max_spot_age_ms(aegis_types.Barrier),
  ).value > 0
}

test s4_start_gate_kills_pre_start_reading() fail {
  // policy starts AFTER the pyth reading -> pre-start coverage forbidden.
  let tx = s4_fallback_tx(1_000)
  settle_price(
    tx,
    s4_obs,
    s4_pinned_feed,
    s2_primary_nft(),
    aegis_types.Barrier,
    s4_pyth_ts + 1,
    s4_pyth_ts + 60_000,
    s4_pyth_ts + 120_000,
  ).value > 0
}
