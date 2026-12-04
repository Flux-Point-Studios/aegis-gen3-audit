//// Shared test builders: transactions, inputs, outputs and datums.

use aegis/oracle.{Attestation, create_oracle_datum, resolve_oracle_price}
use aegis/oracle/charli3.{create_oracle_datum_with_min}
use aegis/oracle/types as oracle_types
use aegis/types.{
  AegisSelf, Barrier, Charli3, OracleProvider, Orcfax, PolicyDatum, PoolDatum,
  SettlementPins, aegis_self_canonical_nfts, aegis_self_publisher_vkh,
  orcfax_ada_usd_feed_id, orcfax_fs_asset_name, orcfax_fsp_asset_name,
  policy_marker_asset_name,
}
use aiken/builtin
use aiken/collection/list
use aiken/crypto.{ScriptHash}
use aiken/interval.{Finite, Interval, IntervalBound}
use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{
  Datum, InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
  ValidityRange, Withdraw,
}

// --- canonical test identities ---------------------------------------------

pub const policy_script_hash: ScriptHash =
  #"8ea5aed0e4f66e9ce6593fbed30856c8997441b1e5cd8bc3085e943f"

pub const pool_script_hash: ScriptHash =
  #"c366b0ea2667b432a432999f54e11978c0ed37c7c4b971067fb1589f"

pub const lp_token_policy_id: ByteArray =
  #"0402df9c420213421d894b00ee5b23391cb36dc3c2a436b48229c10a"

/// The canonical Charli3 ADA/USD NFT policy id of the compiled network module.
/// The parser pins this handle, so the fixture follows whichever profile is
/// compiled. `oracle_nft_policy_alt` is the non-canonical id for spoofing tests.
pub const oracle_nft_policy: ByteArray = types.charli3_ada_usd_nft_policy

pub const pool_nft_policy: ByteArray =
  #"deadbeef00112233445566778899aabbccddeeff00112233445566"

pub const pool_nft_name: ByteArray = #"414547495350"

pub const insured_pkh: ByteArray =
  #"00112233445566778899aabbccddeeff00112233445566778899aabb"

pub const attacker_pkh: ByteArray =
  #"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

pub const tx_id_zero: ByteArray =
  #"0000000000000000000000000000000000000000000000000000000000000000"

pub const tx_id_one: ByteArray =
  #"0000000000000000000000000000000000000000000000000000000000000001"

pub const tx_id_two: ByteArray =
  #"0000000000000000000000000000000000000000000000000000000000000002"

pub fn script_addr(hash: ScriptHash) -> Address {
  Address { payment_credential: Script(hash), stake_credential: None }
}

pub fn pkh_addr(pkh: ByteArray) -> Address {
  Address { payment_credential: VerificationKey(pkh), stake_credential: None }
}

// --- datum builders --------------------------------------------------------

pub fn default_policy_datum() -> PolicyDatum {
  PolicyDatum {
    policy_id: #"aabbccdd",
    insured: insured_pkh,
    strike_price: 350_000,
    coverage_amount: 5_000_000_000,
    premium_paid: 200_000_000,
    start_time: 1_700_000_000_000,
    expiry_time: 1_700_604_800_000,
    oracle_nft: oracle_nft_policy,
    pool_script_hash,
    pool_nft: pool_nft_policy,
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
}

/// A policy in its fourteen-field on-chain shape with no tail: the CBOR of every
/// policy underwritten before `payout_address` existed. Those UTxOs stay
/// spendable, so every validator that settles policies must read this arity.
/// Each dropped tail field defaults to `None`, so a datum built from a `pd`
/// whose tail is already `None` must settle exactly as `pd` does.
pub fn legacy_head_datum(pd: PolicyDatum) -> Data {
  builtin.constr_data(0, list.take(policy_datum_fields(pd), 14))
}

/// A policy in its seventeen-field shape, without `settlement_pins`, which an
/// older transaction builder still writes at Underwrite. The pins are an Option
/// tail, so this datum must bind and later settle with pins = None.
pub fn pre_pins_datum(pd: PolicyDatum) -> Data {
  builtin.constr_data(0, list.take(policy_datum_fields(pd), 17))
}

fn policy_datum_fields(pd: PolicyDatum) -> List<Data> {
  let raw: Data = pd
  let Pair(_tag, fields) = builtin.un_constr_data(raw)
  fields
}

/// A drain-attack policy whose strike is so high that any reading triggers a Claim.
pub fn synthetic_attack_policy_datum() -> PolicyDatum {
  PolicyDatum {
    policy_id: #"61747461636b",
    insured: attacker_pkh,
    strike_price: 999_999_999_999,
    coverage_amount: 2_000_000,
    premium_paid: 0,
    start_time: 0,
    expiry_time: 99_999_999_999_999,
    oracle_nft: oracle_nft_policy,
    pool_script_hash,
    pool_nft: pool_nft_policy,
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
}

/// `default_policy_datum` bound to Orcfax. Its `oracle_nft` carries an Orcfax
/// FSP script hash, which is no NFT policy id; its meaning branches on
/// `oracle_provider`.
pub fn default_policy_datum_orcfax() -> PolicyDatum {
  PolicyDatum {
    ..default_policy_datum(),
    oracle_nft: orcfax_fsp_hash_test,
    oracle_provider: Orcfax,
  }
}

/// A mock Orcfax FSP script hash, so tests depend on no external state. A
/// deployment pins the mock validator's hash on preprod and the canonical Orcfax
/// FSP hash on preview and mainnet.
pub const orcfax_fsp_hash_test: ByteArray =
  #"0690081bc113f74e04640ea78a87d88abbd2f18831c44c4064524230"

/// A mock Orcfax FS validator and policy hash. In production the consumer reads
/// this hash from the FSP datum at claim time.
pub const orcfax_fs_hash_test: ByteArray =
  #"193ee65211bb39193ee65211bb39193ee65211bb39193ee65211bb39"

pub const orcfax_test_feed_id: ByteArray = orcfax_ada_usd_feed_id

/// A mock Orcfax FSP UTxO: the FSP NFT (`orcfax_fsp_asset_name`) under the FSP
/// script's own hash, and an inline datum of the FS validator hash's bytes, as
/// Orcfax's FSP datum carries it.
pub fn orcfax_fsp_input(target_fs_hash: ByteArray) -> Input {
  let fsp_value =
    assets.from_lovelace(2_000_000)
      |> assets.add(orcfax_fsp_hash_test, orcfax_fsp_asset_name, 1)
  make_input(
    tx_id_two,
    1,
    Address {
      payment_credential: Script(orcfax_fsp_hash_test),
      stake_credential: None,
    },
    fsp_value,
    InlineDatum(target_fs_hash),
  )
}

/// A mock Orcfax FS UTxO carrying the FS NFT and an `FsDat<Rational>` inline
/// datum on `orcfax_ada_usd_feed_id` (`"CER/ADA-USD/"`). The FS NFT policy is the
/// FS validator hash itself and its asset name is empty, as Orcfax deploys them.
/// The price is `num/denom` USD per ADA; `created_at` is POSIX milliseconds.
pub fn orcfax_fs_input(num: Int, denom: Int, created_at: Int) -> Input {
  orcfax_fs_input_with_feed(num, denom, created_at, orcfax_ada_usd_feed_id)
}

/// `orcfax_fs_input` on `feed_id`, for wrong-feed negative tests such as the
/// ADA-USDM trailing slash.
pub fn orcfax_fs_input_with_feed(
  num: Int,
  denom: Int,
  created_at: Int,
  feed_id: ByteArray,
) -> Input {
  let rational_body = OrcfaxFixtureRational { num, denom }
  let stmt = OrcfaxFixtureStatement { feed_id, created_at, body: rational_body }
  let fs_dat = OrcfaxFixtureFsDat { statement: stmt, context: 0 }
  let fs_value =
    assets.from_lovelace(2_000_000)
      |> assets.add(orcfax_fs_hash_test, orcfax_fs_asset_name, 1)
  make_input(
    tx_id_two,
    2,
    Address {
      payment_credential: Script(orcfax_fs_hash_test),
      stake_credential: None,
    },
    fs_value,
    InlineDatum(fs_dat),
  )
}

/// A mirror of `aegis/oracle/orcfax.Statement<t>`, its fields in the same order
/// so its CBOR matches the production type byte for byte. Importing the
/// production types would form a module cycle through `aegis/oracle`.
pub type OrcfaxFixtureStatement<t> {
  feed_id: ByteArray,
  created_at: Int,
  body: t,
}

/// A mirror of `aegis/oracle/orcfax.Rational`.
pub type OrcfaxFixtureRational {
  num: Int,
  denom: Int,
}

/// A mirror of `aegis/oracle/orcfax.FsDat<t>`.
pub type OrcfaxFixtureFsDat<t> {
  statement: OrcfaxFixtureStatement<t>,
  context: Data,
}

pub fn default_pool_datum() -> PoolDatum {
  PoolDatum {
    total_liquidity: 1_000_000_000_000,
    active_coverage: 100_000_000_000,
    lp_token_policy: lp_token_policy_id,
    protocol_fee_bps: 200,
    pool_nft: pool_nft_policy,
    lp_supply: 1_000_000_000_000,
    reserve: 0,
  }
}

// --- input and output builders ----------------------------------------------

pub fn out_ref(tx_id: ByteArray, idx: Int) -> OutputReference {
  OutputReference { transaction_id: tx_id, output_index: idx }
}

pub fn make_input(
  tx_id: ByteArray,
  idx: Int,
  address: Address,
  value: assets.Value,
  datum: Datum,
) -> Input {
  Input {
    output_reference: out_ref(tx_id, idx),
    output: Output { address, value, datum, reference_script: None },
  }
}

pub fn pkh_output(pkh: ByteArray, lovelace: Int) -> Output {
  Output {
    address: pkh_addr(pkh),
    value: assets.from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

// --- stake-credential grafting ----------------------------------------------

/// An output paid to `pkh` under a stake credential: a claim bot splicing its
/// own stake credential onto the insured's payout.
pub fn pkh_output_with_stake(
  pkh: ByteArray,
  stake_pkh: ByteArray,
  lovelace: Int,
) -> Output {
  Output {
    address: Address {
      payment_credential: VerificationKey(pkh),
      stake_credential: Some(Inline(VerificationKey(stake_pkh))),
    },
    value: assets.from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

/// The stake credential an attacker grafts onto a payout.
pub const attacker_stake_pkh: ByteArray =
  #"badf00dbadf00dbadf00dbadf00dbadf00dbadf00dbadf00dbadf00d"

/// A datum-less coverage output at a script enterprise address: the shape the
/// treasury cover pays a native-script DAO treasury, which spends a `NoDatum`
/// output.
pub fn script_output(hash: ScriptHash, lovelace: Int) -> Output {
  Output {
    address: script_addr(hash),
    value: assets.from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

/// A coverage output at the script payment credential under a grafted stake
/// credential: the stake-graft attack on a policy bound to a script
/// `payout_address`. `sum_lovelace_to_address` matches the full address, so this
/// output counts for 0.
pub fn script_output_with_stake(
  hash: ScriptHash,
  stake_pkh: ByteArray,
  lovelace: Int,
) -> Output {
  Output {
    address: Address {
      payment_credential: Script(hash),
      stake_credential: Some(Inline(VerificationKey(stake_pkh))),
    },
    value: assets.from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

/// A coverage output at a script enterprise address carrying
/// `InlineDatum(inline)`: the shape a Plutus V2 or V3 DAO treasury cover pays,
/// the committed `payout_datum` inline so the treasury's own validator can spend
/// it.
pub fn script_output_with_datum(
  hash: ScriptHash,
  inline: Data,
  lovelace: Int,
) -> Output {
  Output {
    address: script_addr(hash),
    value: assets.from_lovelace(lovelace),
    datum: InlineDatum(inline),
    reference_script: None,
  }
}

// --- a second oracle feed, for batch oracle uniformity ----------------------

/// An oracle NFT policy distinct from `oracle_nft_policy`, for a BatchClaim that
/// mixes policies bound to two feeds such as ADA/USD and DJED/USD.
pub const oracle_nft_policy_alt: ByteArray =
  #"0123456789abcdef0123456789abcdef0123456789abcdef01234567"

pub fn default_policy_datum_alt_oracle() -> PolicyDatum {
  PolicyDatum { ..default_policy_datum(), oracle_nft: oracle_nft_policy_alt }
}

pub fn pool_continuation(
  lovelace: Int,
  with_nft: Bool,
  datum: PoolDatum,
) -> Output {
  let base_value = assets.from_lovelace(lovelace)
  let value =
    if with_nft {
      assets.add(base_value, pool_nft_policy, pool_nft_name, 1)
    } else {
      base_value
    }
  Output {
    address: script_addr(pool_script_hash),
    value,
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

pub fn policy_input(
  tx_id: ByteArray,
  idx: Int,
  lovelace: Int,
  datum: PolicyDatum,
) -> Input {
  make_input(
    tx_id,
    idx,
    script_addr(policy_script_hash),
    assets.from_lovelace(lovelace),
    InlineDatum(datum),
  )
}

pub fn pool_input(
  tx_id: ByteArray,
  idx: Int,
  lovelace: Int,
  datum: PoolDatum,
) -> Input {
  make_input(
    tx_id,
    idx,
    script_addr(pool_script_hash),
    assets.add(
      assets.from_lovelace(lovelace),
      pool_nft_policy,
      pool_nft_name,
      1,
    ),
    InlineDatum(datum),
  )
}

pub fn oracle_ref_input(price: Int, timestamp: Int, expiry: Int) -> Input {
  oracle_ref_input_at(types.charli3_oracle_script_hash, price, timestamp, expiry)
}

/// The canonical-NFT oracle UTxO at `script_hash`. Anyone may pay any address,
/// so the NFT-policy pin alone is not enough: the finder must also require the
/// canonical oracle script hash, and a test of that needs a wrong address.
pub fn oracle_ref_input_at(
  script_hash: ByteArray,
  price: Int,
  timestamp: Int,
  expiry: Int,
) -> Input {
  let datum = create_oracle_datum(price, timestamp, expiry)
  make_input(
    tx_id_two,
    0,
    Address {
      payment_credential: Script(script_hash),
      stake_credential: None,
    },
    assets.add(
      assets.from_lovelace(2_000_000),
      oracle_nft_policy,
      #"4f5241434c45",
      1,
    ),
    InlineDatum(datum),
  )
}

pub fn finite_range(lower: Int, upper: Int) -> ValidityRange {
  Interval {
    lower_bound: IntervalBound { bound_type: Finite(lower), is_inclusive: True },
    upper_bound: IntervalBound { bound_type: Finite(upper), is_inclusive: True },
  }
}

pub fn base_tx() -> Transaction {
  Transaction {
    ..transaction.placeholder,
    validity_range: finite_range(1_700_100_000_000, 1_700_100_300_000),
  }
}

// --- AegisSelf and Materios EVENT_SLOT feeds --------------------------------

/// The first entry of `aegis_self_canonical_nfts`, the canonical AegisSelf
/// ADA/USD NFT policy id of the compiled network module. A Materios EVENT_SLOT
/// feed shares this publisher-NFT trust anchor, since the Claim check is generic
/// over the oracle value.
pub fn aegis_self_ada_nft() -> ByteArray {
  expect [nft, ..] = aegis_self_canonical_nfts
  nft
}

/// An NFT policy id outside `aegis_self_canonical_nfts`, so `find_feed_datum`
/// aborts at its membership check before the address check runs.
pub const aegis_self_noncanonical_nft: ByteArray =
  #"00112233445566778899001122334455667788990011223344556677"

/// `default_policy_datum` on the AegisSelf rail, which a Materios EVENT_SLOT
/// also settles through, bound to the canonical AegisSelf publisher NFT.
pub fn default_policy_datum_aegis_self() -> PolicyDatum {
  PolicyDatum {
    ..default_policy_datum(),
    oracle_nft: aegis_self_ada_nft(),
    oracle_provider: AegisSelf,
  }
}

/// An AegisSelf feed reference input at the publisher key address: a token under
/// `nft_policy` and a Charli3-compatible GenericData datum with all five keys,
/// the trailing-12h low at key 3 and its observation time at key 4. For an
/// EVENT_SLOT, `value` is the binary event encoding, at or under the strike when
/// the event fired, and parses as a price does.
///
/// `aegis_self_feed_input` writes three keys, under which the low defaults to
/// spot and its time to `created_ms`, so `barrier_touched`'s retro disjunct
/// cannot fire apart from the spot disjunct. A test of a back-dated low needs
/// this builder.
pub fn aegis_self_feed_input_full(
  nft_policy: ByteArray,
  value: Int,
  created_ms: Int,
  expiry_ms: Int,
  min_price_12h: Int,
  low_observed_at: Int,
) -> Input {
  let datum =
    create_oracle_datum_with_min(
      value,
      created_ms,
      expiry_ms,
      min_price_12h,
      low_observed_at,
    )
  make_input(
    tx_id_two,
    0,
    Address {
      payment_credential: VerificationKey(aegis_self_publisher_vkh),
      stake_credential: None,
    },
    assets.add(assets.from_lovelace(2_000_000), nft_policy, #"4145474953", 1),
    InlineDatum(datum),
  )
}

/// `pd` with a `settlement_pins` tail carrying `wait_ms` as its claim waiting
/// period and `fallback_feed_id` as the feed settlement resolves the Pyth leg
/// against. Underwrite refuses a fallback feed other than the one the governed
/// mandate armed, so a scenario passes its own. The other pins are
/// distinguishable placeholders: those two are the only pins a validator reads,
/// and real-looking values would suggest a pin copy the vault does not verify.
///
/// Built field by field through `builtin.constr_data`, the construction
/// `policy_datum.populated_pins_decode_by_index` proves decodes. A
/// `PolicyDatum { ..pd, settlement_pins: Some(..) }` cast to Data decodes when
/// `decode_policy_datum` is called on it directly and fails that same `expect`
/// when the value arrives through a transaction's `InlineDatum` (Aiken 1.1.22).
pub fn policy_datum_with_pins(
  pd: PolicyDatum,
  wait_ms: Int,
  fallback_feed_id: ByteArray,
) -> Data {
  let pins: Option<SettlementPins> =
    Some(
      SettlementPins {
        fallback_feed_id,
        publisher_vkh: #"b1",
        observer_script_hash: #"d3",
        max_reading_validity_ms: 7_200_000,
        fallback_grace_ms: 1_800_000,
        cancellation_window_ms: 3_600_000,
        cancellation_fee_bps: 1_000,
        claim_waiting_period_ms: wait_ms,
      },
    )
  let policy_id: Data = pd.policy_id
  let insured: Data = pd.insured
  let strike_price: Data = pd.strike_price
  let coverage_amount: Data = pd.coverage_amount
  let premium_paid: Data = pd.premium_paid
  let start_time: Data = pd.start_time
  let expiry_time: Data = pd.expiry_time
  let oracle_nft: Data = pd.oracle_nft
  let pool_script_hash: Data = pd.pool_script_hash
  let pool_nft: Data = pd.pool_nft
  let oracle_provider: Data = pd.oracle_provider
  let partner_address: Data = pd.partner_address
  let partner_share_bps: Data = pd.partner_share_bps
  let risk_class: Data = pd.risk_class
  let payout_address: Data = pd.payout_address
  let receipt_commitment: Data = pd.receipt_commitment
  let payout_datum: Data = pd.payout_datum
  let settlement_pins: Data = pins
  builtin.constr_data(
    0,
    [
      policy_id, insured, strike_price, coverage_amount, premium_paid,
      start_time, expiry_time, oracle_nft, pool_script_hash, pool_nft,
      oracle_provider, partner_address, partner_share_bps, risk_class,
      payout_address, receipt_commitment, payout_datum, settlement_pins,
    ],
  )
}

pub fn aegis_self_feed_input(
  nft_policy: ByteArray,
  value: Int,
  created_ms: Int,
  expiry_ms: Int,
) -> Input {
  // Three keys: the shape the publisher writes for every feed except ADA/USD
  // (`publisher/main.py::TRAILING_LOW_PAIR`), and on ADA/USD during a
  // Pyth-failover tick or a history I/O error.
  let datum = create_oracle_datum(value, created_ms, expiry_ms)
  make_input(
    tx_id_two,
    0,
    Address {
      payment_credential: VerificationKey(aegis_self_publisher_vkh),
      stake_credential: None,
    },
    assets.add(
      assets.from_lovelace(2_000_000),
      nft_policy,
      #"4145474953", // "AEGIS"
      1,
    ),
    InlineDatum(datum),
  )
}

/// `tx` with the oracle observer's withdrawal and a redeemer attesting the
/// genuine readings of `feeds`, resolved from `tx.reference_inputs` by the
/// `resolve_oracle_price` the observer runs: the shape the off-chain builder
/// produces, so every pool and policy test on an oracle path threads its
/// transaction through this. A feed absent from the reference inputs aborts
/// here, as the observer fails closed.
pub fn with_observer_attestation(
  tx: Transaction,
  observer_script_hash: ByteArray,
  feeds: List<(OracleProvider, ByteArray)>,
) -> Transaction {
  let obs_cred = Script(observer_script_hash)
  let attestations =
    list.map(
      feeds,
      fn(f) {
        Attestation {
          provider: f.1st,
          oracle_nft: f.2nd,
          price: resolve_oracle_price(tx, tx.reference_inputs, f.1st, f.2nd),
        }
      },
    )
  let att_redeemer: Data = attestations
  Transaction {
    ..tx,
    withdrawals: [Pair(obs_cred, 0), ..tx.withdrawals],
    redeemers: [Pair(Withdraw(obs_cred), att_redeemer), ..tx.redeemers],
  }
}

/// The same splice with a Price the caller writes. A stake script an attacker
/// controls can answer True to any zero withdrawal and put any bytes in that
/// redeemer, and `attested_price` takes a reading's genuineness wholly from the
/// identity of the observer it reads, so a test asks which hash the vault
/// resolves.
pub fn with_forged_attestation(
  tx: Transaction,
  observer_script_hash: ByteArray,
  provider: OracleProvider,
  oracle_nft: ByteArray,
  price: oracle_types.Price,
) -> Transaction {
  let obs_cred = Script(observer_script_hash)
  let att: Data = [Attestation { provider, oracle_nft, price }]
  Transaction {
    ..tx,
    withdrawals: [Pair(obs_cred, 0), ..tx.withdrawals],
    redeemers: [Pair(Withdraw(obs_cred), att), ..tx.redeemers],
  }
}

pub fn marker_value(marker_policy_id: ByteArray, qty: Int) -> assets.Value {
  assets.from_asset(marker_policy_id, policy_marker_asset_name, qty)
}

/// A policy input at the policy script holding lovelace, one policy marker and
/// `datum`. Every legitimate policy UTxO holds the marker; without it the Claim
/// branch's `has_marker` fails.
pub fn policy_input_with_marker(
  tx_id: ByteArray,
  idx: Int,
  lovelace: Int,
  marker_policy_id: ByteArray,
  datum: PolicyDatum,
) -> Input {
  make_input(
    tx_id,
    idx,
    script_addr(policy_script_hash),
    assets.from_lovelace(lovelace)
      |> assets.merge(marker_value(marker_policy_id, 1)),
    InlineDatum(datum),
  )
}
