//// Orcfax V1 resolver. Walks the FSP -> FS pointer indirection in `reference_inputs`, parses the
//// `FsDat<Rational>`, checks the feed id, derives the freshness window and converts the rational
//// price to the 1e6 scale.
////
//// The upstream types (FsDat, Statement, Rational) are re-declared here and match the upstream
//// CBOR positionally, so the wire format is identical without a dependency on
//// orcfax/orcfax-aiken; an upstream schema change must be mirrored here. Upstream:
//// https://github.com/orcfax/orcfax-aiken (lib/orcfax/types.ak, tokens.ak, feed_id.ak,
//// validity_range.ak) and https://docs.orcfax.io/consume.
////
//// Orcfax is not an enabled provider: `resolve` fails, and the module stays so existing datums
//// carrying `oracle_provider: Orcfax` decode for off-chain analytics.

use aegis/oracle/types.{Price}
use aegis/types as aegis_types
use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets
use cardano/transaction.{InlineDatum, Input}

/// Orcfax `Statement<t>`, positionally matching upstream `lib/orcfax/types.ak`.
///
/// `feed_id` example: hex `4345522f4144412d5553442f` is `"CER/ADA-USD/"`. The mandatory trailing
/// slash keeps `ADA-USDM` from matching `ADA-USD`. Matching is by prefix, so a versioned feed such
/// as `"CER/ADA-USD/3/"` is accepted without a redeploy.
pub type Statement<t> {
  feed_id: ByteArray,
  /// POSIX ms at which the upstream signed the statement. Orcfax has no on-chain expiry, so this
  /// anchors `Price.valid_until`.
  created_at: Int,
  body: t,
}

/// Orcfax `Rational`, positionally matching upstream `lib/orcfax/rational.ak`. Converted to the
/// 1e6 scale as `num * 1_000_000 / denom`, floor-rounded.
pub type Rational {
  num: Int,
  denom: Int,
}

/// Orcfax `FsDat<t>`, positionally matching upstream `lib/orcfax/types.ak`. `context` is opaque
/// and ignored.
pub type FsDat<t> {
  statement: Statement<t>,
  context: Data,
}

/// A CER (currency exchange rate) fact statement.
pub type RationalFsDat =
  FsDat<Rational>

/// The FSP reference input, under two bindings:
///   1. exactly 1 token under policy `fsp_hash` with asset name `orcfax_fsp_asset_name` (the
///      CIP-67 reference NFT label); the FSP NFT is one-shot per network;
///   2. payment credential `Script(fsp_hash)`, since the FSP NFT policy is the FSP validator, so
///      an FSP NFT moved to any other address is refused.
/// Either failing yields None, and the resolver's `expect Some` fails closed.
fn find_fsp_input(
  reference_inputs: List<Input>,
  fsp_hash: ByteArray,
) -> Option<Input> {
  list.find(
    reference_inputs,
    fn(i) {
      let qty =
        assets.quantity_of(
          i.output.value,
          fsp_hash,
          aegis_types.orcfax_fsp_asset_name,
        )
      let at_canonical_fsp =
        when i.output.address.payment_credential is {
          Script(h) -> h == fsp_hash
          _ -> False
        }
      qty == 1 && at_canonical_fsp
    },
  )
}

/// The FS reference input for the `fs_hash` read from the FSP datum, under the same two bindings:
/// exactly 1 token under `fs_hash` with the empty asset name `orcfax_fs_asset_name`, at
/// `Script(fs_hash)`, since Orcfax pins the FS NFT policy to the FS validator hash.
fn find_fs_input(
  reference_inputs: List<Input>,
  fs_hash: ByteArray,
) -> Option<Input> {
  list.find(
    reference_inputs,
    fn(i) {
      let qty =
        assets.quantity_of(
          i.output.value,
          fs_hash,
          aegis_types.orcfax_fs_asset_name,
        )
      let at_canonical_fs =
        when i.output.address.payment_credential is {
          Script(h) -> h == fs_hash
          _ -> False
        }
      qty == 1 && at_canonical_fs
    },
  )
}

/// Prefix match of the Orcfax `feed_id`, the upstream convention, so a versioned feed
/// (`"CER/ADA-USD/3/"`) is accepted under its unversioned base. The prefix's trailing slash is
/// load-bearing: `"CER/ADA-USD/"` does not match `"CER/ADA-USDM/"`.
fn feed_id_starts_with(candidate: ByteArray, prefix: ByteArray) -> Bool {
  let prefix_len = bytearray.length(prefix)
  let candidate_len = bytearray.length(candidate)
  if candidate_len < prefix_len {
    False
  } else {
    bytearray.take(candidate, prefix_len) == prefix
  }
}

/// Resolve an Orcfax reading into a `Price`. Aborts unless:
///   1. an FSP input sits at `Script(fsp_hash)` carrying the FSP NFT;
///   2. the FSP datum is an inline ByteArray holding the dynamic `fs_hash`;
///   3. an FS input sits at `Script(fs_hash)` carrying the FS NFT;
///   4. the FS datum is an inline `FsDat<Rational>`;
///   5. `statement.feed_id` starts with `feed_id_prefix`;
///   6. `statement.body.denom != 0`.
///
/// The price is `num * 1_000_000 / denom`, floor-rounded. Floor reports a slightly lower price,
/// which errs toward Claim eligibility; over-reporting would suppress legitimate claims. Orcfax
/// has no on-chain expiry, so `valid_until = created_at + orcfax_freshness_window_ms`.
pub fn resolve_with_feed(
  reference_inputs: List<Input>,
  fsp_hash: ByteArray,
  feed_id_prefix: ByteArray,
) -> Price {
  // Pinned to the active network's canonical FSP hash: the FSP credential is checked against this
  // same value, so a caller-supplied hash would admit an attacker's permissive FSP+FS pair.
  expect fsp_hash == aegis_types.orcfax_fsp_script_hash

  expect Some(fsp_input) = find_fsp_input(reference_inputs, fsp_hash)
  expect InlineDatum(fsp_idat) = fsp_input.output.datum
  expect fs_hash: ByteArray = fsp_idat

  expect Some(fs_input) = find_fs_input(reference_inputs, fs_hash)
  expect InlineDatum(fs_idat) = fs_input.output.datum
  expect fs_dat: RationalFsDat = fs_idat

  expect feed_id_starts_with(fs_dat.statement.feed_id, feed_id_prefix)

  expect fs_dat.statement.body.denom != 0

  let scaled =
    fs_dat.statement.body.num * 1_000_000 / fs_dat.statement.body.denom

  let valid_until =
    fs_dat.statement.created_at + aegis_types.orcfax_freshness_window_ms

  Price {
    value: scaled,
    observed_at: fs_dat.statement.created_at,
    valid_until,
    // Orcfax publishes no trailing low. `min_price_12h` falls back to spot (never 0), and
    // `low_observed_at` is the `0` no-provenance sentinel, so `vault.pre_start_breach` never reads
    // a collapsed spot pair as a low that pre-dates the policy and vetoes an honest settlement.
    min_price_12h: scaled,
    low_observed_at: 0,
    confidence_present: False,
  }
}

pub fn resolve(_reference_inputs: List<Input>, _fsp_hash: ByteArray) -> Price {
  fail @"Orcfax provider not enabled."
}

test feed_id_starts_with_exact_match() {
  feed_id_starts_with(#"4345522f4144412d5553442f", #"4345522f4144412d5553442f") == True
}

test feed_id_starts_with_versioned_match() {
  // A versioned `"CER/ADA-USD/3/"` still matches its base prefix.
  let versioned = #"4345522f4144412d5553442f332f"
  // "CER/ADA-USD/3/"
  let base_prefix = #"4345522f4144412d5553442f"
  // "CER/ADA-USD/"
  feed_id_starts_with(versioned, base_prefix) == True
}

test feed_id_starts_with_rejects_ada_usdm() {
  // Byte 11 of `"CER/ADA-USDM/"` is `M` (0x4d) where the prefix has `/` (0x2f): the trailing-slash
  // defense.
  let ada_usdm = #"4345522f4144412d5553444d2f"
  // "CER/ADA-USDM/"
  let ada_usd_prefix = #"4345522f4144412d5553442f"
  // "CER/ADA-USD/"
  feed_id_starts_with(ada_usdm, ada_usd_prefix) == False
}

test feed_id_starts_with_rejects_unrelated_pair() {
  let btc_usd = #"4345522f4254432d5553442f"
  // "CER/BTC-USD/"
  let ada_usd_prefix = #"4345522f4144412d5553442f"
  // "CER/ADA-USD/"
  feed_id_starts_with(btc_usd, ada_usd_prefix) == False
}

test feed_id_starts_with_shorter_candidate_rejected() {
  let too_short = #"4345522f4144412d"
  // "CER/ADA-"
  let prefix = #"4345522f4144412d5553442f"
  // "CER/ADA-USD/"
  feed_id_starts_with(too_short, prefix) == False
}

test rational_to_scaled_basic_conversion() {
  // 0.45 USD per ADA → num=45, denom=100 → scaled = 45 * 1_000_000 / 100 = 450_000.
  let num: Int = 45
  let denom: Int = 100
  let scaled = num * 1_000_000 / denom
  scaled == 450_000
}

test rational_to_scaled_floor_rounding_bias() {
  // 4473 / 10000 is 0.4473, so 447_300 at the 1e6 scale.
  let num: Int = 4_473
  let denom: Int = 10_000
  let scaled = num * 1_000_000 / denom
  scaled == 447_300
}

test rational_to_scaled_high_precision_orcfax_example() {
  // `CER/ADA-USD/` quotes USD per 1 ADA, the direction of the strike, so 4473 / 10000 is $0.4473.
  let num: Int = 4_473
  let denom: Int = 10_000
  let scaled = num * 1_000_000 / denom
  scaled == 447_300
}

test orcfax_freshness_window_is_70_minutes() {
  aegis_types.orcfax_freshness_window_ms == 70 * 60 * 1_000
}

test orcfax_valid_until_derivation_matches_window() {
  let created_at: Int = 1_700_000_000_000
  let valid_until = created_at + aegis_types.orcfax_freshness_window_ms
  valid_until == created_at + 70 * 60 * 1_000
}
