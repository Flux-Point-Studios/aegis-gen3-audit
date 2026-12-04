//// Forward-compatible PolicyDatum decoding.
////
//// The vault hash is frozen, so one validator reads every policy ever written
//// at this address and both arity mismatches occur in production. A policy
//// underwritten before a field existed must still settle, so a missing tail
//// field defaults to its pre-field semantics. A builder may append a field the
//// deployed vault does not know, so extra trailing fields are ignored.
//// `expect pd: PolicyDatum = raw` demands exact arity: appending one field
//// would strand every outstanding policy and every deployed vault.
////
//// The head (indices 0-13) carries the money terms and is required; a policy
//// missing any of it is malformed. Only the Option tail defaults, and only to
//// None.
////
//// Constraint on future fields: a deployed vault ignores a tail it does not
//// know, so an appended field can only widen what a policy permits. A field
//// that restricts settlement is invisible to live vaults and must not be added
//// this way.

use aegis/test_helpers/fixtures.{pkh_addr}
use aegis/types.{
  AegisSelf, Barrier, OracleProvider, PolicyDatum, RiskClass, SettlementPins,
}
use aiken/builtin
use aiken/collection/list
use cardano/address.{Address}

/// Decode a policy datum by field index, defaulting the Option tail.
pub fn decode_policy_datum(raw: Data) -> PolicyDatum {
  let Pair(tag, fields) = builtin.un_constr_data(raw)
  expect tag == 0
  expect [
    f_policy_id, f_insured, f_strike_price, f_coverage_amount, f_premium_paid,
    f_start_time, f_expiry_time, f_oracle_nft, f_pool_script_hash, f_pool_nft,
    f_oracle_provider, f_partner_address, f_partner_share_bps, f_risk_class,
    ..tail
  ] = fields
  expect policy_id: ByteArray = f_policy_id
  expect insured: ByteArray = f_insured
  expect strike_price: Int = f_strike_price
  expect coverage_amount: Int = f_coverage_amount
  expect premium_paid: Int = f_premium_paid
  expect start_time: Int = f_start_time
  expect expiry_time: Int = f_expiry_time
  expect oracle_nft: ByteArray = f_oracle_nft
  expect pool_script_hash: ByteArray = f_pool_script_hash
  expect pool_nft: ByteArray = f_pool_nft
  expect oracle_provider: OracleProvider = f_oracle_provider
  expect partner_address: Option<Address> = f_partner_address
  expect partner_share_bps: Int = f_partner_share_bps
  expect risk_class: RiskClass = f_risk_class
  let payout_address: Option<Address> =
    when list.at(tail, 0) is {
      None -> None
      Some(field) -> {
        expect value: Option<Address> = field
        value
      }
    }
  let receipt_commitment: Option<ByteArray> =
    when list.at(tail, 1) is {
      None -> None
      Some(field) -> {
        expect value: Option<ByteArray> = field
        value
      }
    }
  let payout_datum: Option<Data> =
    when list.at(tail, 2) is {
      None -> None
      Some(field) -> {
        expect value: Option<Data> = field
        value
      }
    }
  let settlement_pins: Option<SettlementPins> =
    when list.at(tail, 3) is {
      None -> None
      Some(field) -> decode_settlement_pins(field)
    }
  let extension: Option<Data> =
    when list.at(tail, 4) is {
      None -> None
      Some(field) -> {
        expect value: Option<Data> = field
        value
      }
    }
  PolicyDatum {
    policy_id,
    insured,
    strike_price,
    coverage_amount,
    premium_paid,
    start_time,
    expiry_time,
    oracle_nft,
    pool_script_hash,
    pool_nft,
    oracle_provider,
    partner_address,
    partner_share_bps,
    risk_class,
    payout_address,
    receipt_commitment,
    payout_datum,
    settlement_pins,
    extension,
  }
}

/// Decodes `settlement_pins` field by field, like the head. Under aiken 1.1.22 a
/// blanket `expect value: Option<SettlementPins> = field` passes wherever the
/// compiler can trace the value's construction, as in a test that builds the
/// datum in one expression, and crashes on identical bytes read from a
/// transaction's `InlineDatum`, where the full runtime check runs. A policy
/// carrying pins would then be undecodable by the validator that settles it.
fn decode_settlement_pins(raw: Data) -> Option<SettlementPins> {
  let Pair(opt_tag, opt_fields) = builtin.un_constr_data(raw)
  if opt_tag == 1 {
    None
  } else {
    expect opt_tag == 0
    expect [inner] = opt_fields
    let Pair(pins_tag, f) = builtin.un_constr_data(inner)
    expect pins_tag == 0
    // Eight fields. pyth_state_nft, pyth_freshness_window_ms,
    // pyth_max_confidence_bps and pyth_reject_absent_confidence are enforced in
    // `oracle/pyth.ak` inside `oracle_observer`. The vault sees only the
    // observer's attested `Price` and cannot check them, so a copy here would
    // be a second source of truth with no arbiter.
    expect [
      f_fallback_feed_id, f_publisher_vkh, f_observer_script_hash,
      f_max_reading_validity_ms, f_fallback_grace_ms,
      f_cancellation_window_ms, f_cancellation_fee_bps, f_claim_waiting_period_ms,
    ] = f
    expect fallback_feed_id: ByteArray = f_fallback_feed_id
    expect publisher_vkh: ByteArray = f_publisher_vkh
    expect observer_script_hash: ByteArray = f_observer_script_hash
    expect max_reading_validity_ms: Int = f_max_reading_validity_ms
    expect fallback_grace_ms: Int = f_fallback_grace_ms
    expect cancellation_window_ms: Int = f_cancellation_window_ms
    expect cancellation_fee_bps: Int = f_cancellation_fee_bps
    expect claim_waiting_period_ms: Int = f_claim_waiting_period_ms
    Some(
      SettlementPins {
        fallback_feed_id,
        publisher_vkh,
        observer_script_hash,
        max_reading_validity_ms,
        fallback_grace_ms,
        cancellation_window_ms,
        cancellation_fee_bps,
        claim_waiting_period_ms,
      },
    )
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const sample_policy_id: ByteArray = #"aabbccdd"

const sample_insured: ByteArray =
  #"00112233445566778899aabbccddeeff00112233445566778899aabb"

const sample_pool_hash: ByteArray =
  #"ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544"

const sample_oracle_nft: ByteArray =
  #"192e7af49c73f13aafd1649b2c2e43574272dd4bb47da5af7260b17f"

const sample_pool_nft: ByteArray =
  #"954aa87d6e15ce01b1988403ed1843e5af9b7b1f70329f90dbbc241a"

const sample_strike: Int = 350_000

const sample_coverage: Int = 5_000_000_000

const sample_premium: Int = 200_000_000

const sample_start: Int = 1_700_000_000_000

const sample_expiry: Int = 1_700_604_800_000

/// Every arity below carries the same policy and must decode to exactly this
/// value. Comparing whole records makes the tail assertions total.
fn expected_policy() -> PolicyDatum {
  PolicyDatum {
    policy_id: sample_policy_id,
    insured: sample_insured,
    strike_price: sample_strike,
    coverage_amount: sample_coverage,
    premium_paid: sample_premium,
    start_time: sample_start,
    expiry_time: sample_expiry,
    oracle_nft: sample_oracle_nft,
    pool_script_hash: sample_pool_hash,
    pool_nft: sample_pool_nft,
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
}

/// The fourteen-field head every policy carries.
fn head_fields() -> List<Data> {
  let no_partner: Option<Address> = None
  let policy_id: Data = sample_policy_id
  let insured: Data = sample_insured
  let strike_price: Data = sample_strike
  let coverage_amount: Data = sample_coverage
  let premium_paid: Data = sample_premium
  let start_time: Data = sample_start
  let expiry_time: Data = sample_expiry
  let oracle_nft: Data = sample_oracle_nft
  let pool_script_hash: Data = sample_pool_hash
  let pool_nft: Data = sample_pool_nft
  let oracle_provider: Data = AegisSelf
  let partner_address: Data = no_partner
  let partner_share_bps: Data = 0
  let risk_class: Data = Barrier
  [
    policy_id, insured, strike_price, coverage_amount, premium_paid, start_time,
    expiry_time, oracle_nft, pool_script_hash, pool_nft, oracle_provider,
    partner_address, partner_share_bps, risk_class,
  ]
}

/// Tail indices 14-16, all None.
fn none_tail() -> List<Data> {
  let no_address: Option<Address> = None
  let no_commitment: Option<ByteArray> = None
  let no_datum: Option<Data> = None
  let payout_address: Data = no_address
  let receipt_commitment: Data = no_commitment
  let payout_datum: Data = no_datum
  [payout_address, receipt_commitment, payout_datum]
}

const sample_payout_pkh: ByteArray =
  #"7c3f1e5a908b2d46e1f0a7c58b39d2604e8a1f37bd902c4a6e5f8013"

const sample_commitment: ByteArray =
  #"5b1d0c7e3a49f286c0d5b8e21f7a634095cd8e1b27f40a6d3e9c5817"

/// A stand-in for what the reserved extension slot will carry, sized for one
/// 32-byte hash. A function because `const _: Data = ..` panics aiken 1.1.22.
fn sample_extension() -> Data {
  let ext: Data = sample_commitment
  ext
}

/// An Int, so a decoder that mistakes this slot for `receipt_commitment`
/// crashes on `un_b_data` and cannot silently return the wrong field.
fn sample_payout_datum() -> Data {
  let inline: Data = 987_654
  inline
}

/// The same three fields set to distinguishable values. Three `None`s are
/// byte-identical, so a decoder reading the tail at the wrong index would still
/// match; these values pin indices 14, 15 and 16 to their own fields.
fn some_tail() -> List<Data> {
  let address: Option<Address> = Some(pkh_addr(sample_payout_pkh))
  let commitment: Option<ByteArray> = Some(sample_commitment)
  let inline: Option<Data> = Some(sample_payout_datum())
  let payout_address: Data = address
  let receipt_commitment: Data = commitment
  let payout_datum: Data = inline
  [payout_address, receipt_commitment, payout_datum]
}

fn constr0(fields: List<Data>) -> Data {
  builtin.constr_data(0, fields)
}

/// The fourteen-field head and nothing else.
fn legacy_v4_datum() -> Data {
  constr0(head_fields())
}

/// The head plus a set payout_address, without receipt_commitment or
/// payout_datum.
fn legacy_v5_datum() -> Data {
  constr0(list.concat(head_fields(), list.take(some_tail(), 1)))
}

/// The seventeen-field shape ending at payout_datum.
fn current_datum() -> Data {
  constr0(list.concat(head_fields(), none_tail()))
}

/// A datum from a builder that has outgrown this decoder: two unknown fields
/// after the pins (index 17) and the reserved `extension` (index 18), both at
/// their defaults. The deployed vault must ignore the unknown tail, which
/// begins at index 19. Index 18 is decoded as `Option<Data>`, so a future datum
/// must write a well-formed Option there; that is what makes it a reservation,
/// since a field placed in an ignored slot is unreadable by a vault already
/// live.
fn future_datum() -> Data {
  let no_pins: Option<SettlementPins> = None
  let pins: Data = no_pins
  let no_ext: Option<Data> = None
  let ext: Data = no_ext
  let unknown_bytes: Data = #"deadbeef"
  let unknown_int: Data = 42
  constr0(
    list.concat(
      list.concat(head_fields(), none_tail()),
      [pins, ext, unknown_bytes, unknown_int],
    ),
  )
}

/// A direct `expect` refuses a fourteen-field policy outright, the hazard this
/// module removes. If this ever stops failing, the arity coupling has gone for a
/// reason worth knowing.
test legacy_datum_is_undecodable_by_direct_expect() fail {
  expect _pd: PolicyDatum = legacy_v4_datum()
  True
}

test legacy_v4_datum_decodes_with_defaulted_tail() {
  decode_policy_datum(legacy_v4_datum()) == expected_policy()
}

/// Index 14 is set and 15-16 are absent, which pins `payout_address` to its own
/// slot: a decoder reading one step off finds nothing and defaults to None.
test legacy_v5_datum_decodes_with_defaulted_tail() {
  decode_policy_datum(legacy_v5_datum()) == PolicyDatum {
    ..expected_policy(),
    payout_address: Some(pkh_addr(sample_payout_pkh)),
  }
}

test current_datum_decodes_unchanged() {
  decode_policy_datum(current_datum()) == expected_policy()
}

/// Fails if any of indices 14, 15 or 16 is read from the wrong position.
test populated_tail_decodes_by_index() {
  decode_policy_datum(constr0(list.concat(head_fields(), some_tail()))) == PolicyDatum {
    ..expected_policy(),
    payout_address: Some(pkh_addr(sample_payout_pkh)),
    receipt_commitment: Some(sample_commitment),
    payout_datum: Some(sample_payout_datum()),
  }
}

test future_datum_ignores_unknown_tail() {
  decode_policy_datum(future_datum()) == expected_policy()
}

/// Every value distinct, so record equality covers all eight fields.
fn sample_pins() -> SettlementPins {
  SettlementPins {
    fallback_feed_id: #"10",
    publisher_vkh: #"b1",
    observer_script_hash: #"d3",
    max_reading_validity_ms: 7_200_000,
    fallback_grace_ms: 1_800_000,
    cancellation_window_ms: 3_600_000,
    cancellation_fee_bps: 1_000,
    claim_waiting_period_ms: 5_400_000,
  }
}

fn pins_tail() -> List<Data> {
  let pins: Option<SettlementPins> = Some(sample_pins())
  let settlement_pins: Data = pins
  [settlement_pins]
}

/// A 17-field policy ending at payout_datum decodes with the pins defaulted,
/// so policies written before the pins slot keep settling.
test seventeen_field_pre_pins_datum_has_no_pins() {
  decode_policy_datum(current_datum()).settlement_pins == None
}

/// An 18-field policy: pins present and read from index 17.
test populated_pins_decode_by_index() {
  decode_policy_datum(
    constr0(
      list.concat(list.concat(head_fields(), some_tail()), pins_tail()),
    ),
  ) == PolicyDatum {
    ..expected_policy(),
    payout_address: Some(pkh_addr(sample_payout_pkh)),
    receipt_commitment: Some(sample_commitment),
    payout_datum: Some(sample_payout_datum()),
    settlement_pins: Some(sample_pins()),
    extension: None,
  }
}

/// An 18-field policy, the shape an Underwrite writes, decodes with `extension`
/// defaulted, so every policy written before the slot is used still settles
/// against a vault that reads it.
test eighteen_field_pre_extension_datum_has_no_extension() {
  decode_policy_datum(
    constr0(list.concat(list.concat(head_fields(), some_tail()), pins_tail())),
  ).extension == None
}

/// A 19-field policy carries `extension` at index 18, which separates the slot
/// from the unknown tail the decoder ignores.
test populated_extension_decodes_by_index() {
  let ext: Option<Data> = Some(sample_extension())
  let ext_field: Data = ext
  decode_policy_datum(
    constr0(
      list.concat(
        list.concat(list.concat(head_fields(), some_tail()), pins_tail()),
        [ext_field],
      ),
    ),
  ) == PolicyDatum {
    ..expected_policy(),
    payout_address: Some(pkh_addr(sample_payout_pkh)),
    receipt_commitment: Some(sample_commitment),
    payout_datum: Some(sample_payout_datum()),
    settlement_pins: Some(sample_pins()),
    extension: Some(sample_extension()),
  }
}

/// A tail field defaults only when absent; a present malformed slot is
/// corruption and is refused.
test garbage_pins_slot_fails_closed() fail {
  let not_pins: Data = 42
  let pd =
    decode_policy_datum(
      constr0(
        list.concat(list.concat(head_fields(), none_tail()), [not_pins]),
      ),
    )
  pd == pd
}

// The fail-closed tests assert `pd == pd`, which is True whenever decoding
// returns, so they pass only by crashing. `let _pd = decode(..)` would be
// eliminated before it could crash, and a comparison returning False would
// satisfy `fail` without any rejection.

/// Refuses a policy missing a head field.
test truncated_head_fails_closed() fail {
  let pd = decode_policy_datum(constr0(list.take(head_fields(), 13)))
  pd == pd
}

test empty_fields_fail_closed() fail {
  let pd = decode_policy_datum(constr0([]))
  pd == pd
}

/// A different constructor is a different type and is refused.
test wrong_constructor_fails_closed() fail {
  let pd = decode_policy_datum(builtin.constr_data(1, head_fields()))
  pd == pd
}
