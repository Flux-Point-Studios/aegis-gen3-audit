use aegis/types.{ScriptHash, VerificationKeyHash}

use aiken/collection/list
use aiken/interval.{Finite}
use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, ValidityRange,
}

// ---------------------------------------------------------------------------
// Signature Checks
// ---------------------------------------------------------------------------

pub fn must_be_signed_by(
  extra_signatories: List<VerificationKeyHash>,
  pkh: VerificationKeyHash,
) -> Bool {
  list.has(extra_signatories, pkh)
}

// ---------------------------------------------------------------------------
// Time Boundary Extraction
// ---------------------------------------------------------------------------

/// The validity range's lower bound in POSIX milliseconds.
pub fn get_lower_bound(range: ValidityRange) -> Int {
  when range.lower_bound.bound_type is {
    Finite(time) -> time
    _ -> fail @"Transaction has no finite lower bound"
  }
}

/// The validity range's upper bound in POSIX milliseconds.
pub fn get_upper_bound(range: ValidityRange) -> Int {
  when range.upper_bound.bound_type is {
    Finite(time) -> time
    _ -> fail @"Transaction has no finite upper bound"
  }
}

// ---------------------------------------------------------------------------
// Output Searching
// ---------------------------------------------------------------------------

pub fn find_output_to_script(
  outputs: List<Output>,
  script_hash: ScriptHash,
) -> Option<Output> {
  list.find(
    outputs,
    fn(output) {
      output.address.payment_credential == Script(script_hash)
    },
  )
}

pub fn find_output_to_address(
  outputs: List<Output>,
  target: Address,
) -> Option<Output> {
  list.find(outputs, fn(output) { output.address == target })
}

/// Lovelace summed over every output whose payment credential is `pkh`. Summing
/// all outputs lets a caller require `>= amount` without a decoy earlier output
/// satisfying or blocking the check. The stake credential is unconstrained, so a
/// payout to the insured must use `sum_lovelace_to_enterprise_pkh`.
pub fn sum_lovelace_to_pkh(
  outputs: List<Output>,
  pkh: VerificationKeyHash,
) -> Int {
  list.foldl(
    outputs,
    0,
    fn(out, acc) {
      if out.address.payment_credential == VerificationKey(pkh) {
        acc + assets.lovelace_of(out.value)
      } else {
        acc
      }
    },
  )
}

/// Constrains nothing by itself: each caller's predicate carries its address rule.
fn sum_lovelace_where(outputs: List<Output>, pred: fn(Output) -> Bool) -> Int {
  list.foldl(
    outputs,
    0,
    fn(out, acc) {
      if pred(out) {
        acc + assets.lovelace_of(out.value)
      } else {
        acc
      }
    },
  )
}

/// Lovelace summed over outputs to the enterprise address of `pkh` (no stake
/// credential). Anyone can build a claim, so a payout to a base address could
/// carry the builder's stake credential and earn it the payout's staking rewards;
/// an enterprise address earns none.
pub fn sum_lovelace_to_enterprise_pkh(
  outputs: List<Output>,
  pkh: VerificationKeyHash,
) -> Int {
  sum_lovelace_where(
    outputs,
    fn(out) {
      out.address.payment_credential == VerificationKey(pkh) && out.address.stake_credential == None
    },
  )
}

/// Lovelace summed over outputs whose full address, payment and stake
/// credential, equals `target`: the payout address the buyer committed in the
/// policy datum at Underwrite. Full equality stops a claim builder grafting its
/// own stake credential onto the payout, and summing every output stops a decoy
/// earlier output from satisfying or blocking the check.
pub fn sum_lovelace_to_address(outputs: List<Output>, target: Address) -> Int {
  sum_lovelace_where(outputs, fn(out) { out.address == target })
}

/// Lovelace summed over outputs whose full address equals `target` and whose
/// datum is exactly `InlineDatum(inline)`, for a payout address that also
/// committed a datum (a Plutus treasury). A treasury validator that reads its
/// datum cannot spend a datum-less output, so such a payout would lock forever.
/// The datum is the buyer's commitment at Underwrite, so a claim builder cannot
/// substitute its own. Datum equality is structural.
pub fn sum_lovelace_to_address_with_inline_datum(
  outputs: List<Output>,
  target: Address,
  inline: Data,
) -> Int {
  sum_lovelace_where(
    outputs,
    fn(out) { out.address == target && out.datum == InlineDatum(inline) },
  )
}

// ---------------------------------------------------------------------------
// Input Counting (Double Satisfaction Prevention)
// ---------------------------------------------------------------------------

/// Callers require a count of 1: two inputs from the same script in one
/// transaction could both be satisfied by a single output (double satisfaction).
pub fn count_script_inputs(inputs: List<Input>, script_hash: ScriptHash) -> Int {
  list.foldl(
    inputs,
    0,
    fn(input, acc) {
      if input.output.address.payment_credential == Script(script_hash) {
        acc + 1
      } else {
        acc
      }
    },
  )
}

// ---------------------------------------------------------------------------
// Value Checks
// ---------------------------------------------------------------------------

pub fn output_has_min_lovelace(output: Output, min_lovelace: Int) -> Bool {
  assets.lovelace_of(output.value) >= min_lovelace
}

/// True when the output holds any token under `nft_policy`; the asset name is unchecked.
pub fn output_has_nft(output: Output, nft_policy: ByteArray) -> Bool {
  assets.policies(output.value)
    |> list.has(nft_policy)
}

/// First output at the pool script holding a `pool_nft` token. The NFT singles
/// out the canonical pool UTxO among any others parked at the script address.
pub fn find_canonical_pool_output(
  outputs: List<Output>,
  script_hash: ScriptHash,
  pool_nft: ByteArray,
) -> Option<Output> {
  list.find(
    outputs,
    fn(output) {
      output.address.payment_credential == Script(script_hash) && output_has_nft(
        output,
        pool_nft,
      )
    },
  )
}

/// True when some input holds the canonical pool NFT. The marker policy uses it
/// to defer mint and burn to the pool's spend rules (Underwrite and
/// BatchUnderwrite mint; ProcessClaim, AcceptCancellation and BatchExpireProcess
/// burn). Keying on the NFT binds the marker to the one canonical pool UTxO, and
/// the NFT policy id is fixed before the pool and policy validators are
/// parameterized, so the marker can reference it without a circular hash
/// dependency.
pub fn pool_is_consumed_via_nft(
  inputs: List<Input>,
  pool_nft_policy_id: ByteArray,
  pool_nft_asset_name: ByteArray,
) -> Bool {
  list.any(
    inputs,
    fn(input) {
      assets.quantity_of(
        input.output.value,
        pool_nft_policy_id,
        pool_nft_asset_name,
      ) >= 1
    },
  )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test signed_by_present() {
  let signatories =
    [
      #"aabb00112233445566778899aabb00112233445566778899aabb0011",
      #"ccdd00112233445566778899ccdd00112233445566778899ccdd0011",
    ]
  must_be_signed_by(
    signatories,
    #"aabb00112233445566778899aabb00112233445566778899aabb0011",
  ) == True
}

test signed_by_absent() {
  let signatories =
    [#"aabb00112233445566778899aabb00112233445566778899aabb0011"]
  must_be_signed_by(
    signatories,
    #"ccdd00112233445566778899ccdd00112233445566778899ccdd0011",
  ) == False
}

test signed_by_empty() {
  must_be_signed_by(
    [],
    #"aabb00112233445566778899aabb00112233445566778899aabb0011",
  ) == False
}

// ---------------------------------------------------------------------------
// Security Tests: count_script_inputs (Double Satisfaction Prevention)
// ---------------------------------------------------------------------------

test count_script_inputs_empty_list() {
  count_script_inputs(
    [],
    #"aabb00112233445566778899aabb00112233445566778899aabb0011",
  ) == 0
}

test count_script_inputs_single_match() {
  let script_hash = #"aabb00112233445566778899aabb00112233445566778899aabb0011"
  let fake_input =
    Input {
      output_reference: OutputReference {
        transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
        output_index: 0,
      },
      output: Output {
        address: Address {
          payment_credential: Script(script_hash),
          stake_credential: None,
        },
        value: assets.from_lovelace(5_000_000),
        datum: NoDatum,
        reference_script: None,
      },
    }
  count_script_inputs([fake_input], script_hash) == 1
}

test count_script_inputs_multiple_same_script() {
  // Two inputs from one script count 2, the case callers refuse as double satisfaction.
  let script_hash = #"aabb00112233445566778899aabb00112233445566778899aabb0011"
  let make_input =
    fn(idx) {
      Input {
        output_reference: OutputReference {
          transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
          output_index: idx,
        },
        output: Output {
          address: Address {
            payment_credential: Script(script_hash),
            stake_credential: None,
          },
          value: assets.from_lovelace(5_000_000),
          datum: NoDatum,
          reference_script: None,
        },
      }
    }
  count_script_inputs([make_input(0), make_input(1)], script_hash) == 2
}

test count_script_inputs_different_scripts_not_counted() {
  let target_hash = #"aabb00112233445566778899aabb00112233445566778899aabb0011"
  let other_hash = #"ccdd00112233445566778899ccdd00112233445566778899ccdd0011"
  let other_input =
    Input {
      output_reference: OutputReference {
        transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
        output_index: 0,
      },
      output: Output {
        address: Address {
          payment_credential: Script(other_hash),
          stake_credential: None,
        },
        value: assets.from_lovelace(5_000_000),
        datum: NoDatum,
        reference_script: None,
      },
    }
  count_script_inputs([other_input], target_hash) == 0
}

test count_script_inputs_pubkey_inputs_not_counted() {
  // A key credential carrying the script's hash bytes is not a script input.
  let target_hash = #"aabb00112233445566778899aabb00112233445566778899aabb0011"
  let pkh_input =
    Input {
      output_reference: OutputReference {
        transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
        output_index: 0,
      },
      output: Output {
        address: Address {
          payment_credential: VerificationKey(target_hash),
          stake_credential: None,
        },
        value: assets.from_lovelace(5_000_000),
        datum: NoDatum,
        reference_script: None,
      },
    }
  count_script_inputs([pkh_input], target_hash) == 0
}

// ---------------------------------------------------------------------------
// sum_lovelace_to_address: exact full-address payout
// ---------------------------------------------------------------------------

fn addr_output(addr: Address, lovelace: Int) -> Output {
  Output {
    address: addr,
    value: assets.from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

test sum_to_address_exact_script_match_accepts() {
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  sum_lovelace_to_address([addr_output(target, 5_000_000)], target) == 5_000_000
}

test sum_to_address_grafted_stake_rejected() {
  // Refuses a claim builder's stake credential grafted onto the committed address.
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  let grafted =
    Address {
      payment_credential: Script(#"abcd"),
      stake_credential: Some(Inline(VerificationKey(#"deadbeef"))),
    }
  sum_lovelace_to_address([addr_output(grafted, 5_000_000)], target) == 0
}

test sum_to_address_aggregates_split_outputs() {
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  sum_lovelace_to_address(
    [addr_output(target, 3_000_000), addr_output(target, 4_000_000)],
    target,
  ) == 7_000_000
}

test sum_to_address_ignores_unrelated() {
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  let other =
    Address { payment_credential: Script(#"ef01"), stake_credential: None }
  sum_lovelace_to_address([addr_output(other, 5_000_000)], target) == 0
}

test sum_to_address_delegated_target_accepts_exact() {
  let stake = Inline(VerificationKey(#"57a4e0"))
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: Some(stake) }
  sum_lovelace_to_address([addr_output(target, 9_000_000)], target) == 9_000_000
}

// ---------------------------------------------------------------------------
// sum_lovelace_to_address_with_inline_datum: datum-gated payout
// ---------------------------------------------------------------------------

fn addr_output_with_datum(addr: Address, inline: Data, lovelace: Int) -> Output {
  Output {
    address: addr,
    value: assets.from_lovelace(lovelace),
    datum: InlineDatum(inline),
    reference_script: None,
  }
}

test sum_with_datum_matching_inline_accepts() {
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  let d: Data = 42
  sum_lovelace_to_address_with_inline_datum(
    [addr_output_with_datum(target, d, 5_000_000)],
    target,
    d,
  ) == 5_000_000
}

test sum_with_datum_datumless_rejected() {
  // Refuses a datum-less payout, which the treasury validator could not spend.
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  let d: Data = 42
  sum_lovelace_to_address_with_inline_datum(
    [addr_output(target, 5_000_000)],
    target,
    d,
  ) == 0
}

test sum_with_datum_mismatched_inline_rejected() {
  // Refuses a payout carrying a datum other than the committed one.
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  let committed: Data = 42
  let other: Data = 7
  sum_lovelace_to_address_with_inline_datum(
    [addr_output_with_datum(target, other, 5_000_000)],
    target,
    committed,
  ) == 0
}

test sum_with_datum_grafted_stake_rejected() {
  // Refuses a grafted stake credential even when the datum matches.
  let d: Data = 42
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  let grafted =
    Address {
      payment_credential: Script(#"abcd"),
      stake_credential: Some(Inline(VerificationKey(#"deadbeef"))),
    }
  sum_lovelace_to_address_with_inline_datum(
    [addr_output_with_datum(grafted, d, 5_000_000)],
    target,
    d,
  ) == 0
}

test sum_with_datum_aggregates_split_outputs() {
  let target =
    Address { payment_credential: Script(#"abcd"), stake_credential: None }
  let d: Data = 42
  sum_lovelace_to_address_with_inline_datum(
    [
      addr_output_with_datum(target, d, 3_000_000),
      addr_output_with_datum(target, d, 4_000_000),
    ],
    target,
    d,
  ) == 7_000_000
}
