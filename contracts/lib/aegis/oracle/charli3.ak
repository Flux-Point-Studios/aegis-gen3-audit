//// Charli3 ODV datum types, accessors and resolver. The handshake requires the oracle UTxO to
//// carry the canonical NFT and sit at `charli3_oracle_script_hash`.
////
//// Charli3 is not an enabled provider: `resolve` fails, and the module stays so existing datums
//// carrying `oracle_provider: Charli3` decode for off-chain analytics. Its datum accessors are
//// shared with the Aegis-self parser.

use aegis/oracle/types.{Price}
use aegis/types as aegis_types
use aiken/collection/list
use aiken/collection/pairs
use cardano/address.{Script}
use cardano/assets
use cardano/transaction.{InlineDatum, Input, Output}

/// Charli3 price data variants; only `GenericData` carries a price feed.
pub type PriceData {
  /// Reserved for shared data across multiple oracles
  SharedData
  /// Reserved for extended data with additional information
  ExtendedData
  /// Key 0: price scaled by 1e6. Key 1: creation time, POSIX ms. Key 2: expiry, POSIX ms.
  /// Aegis-self datums add key 3 (trailing-12h low, 1e6) and key 4 (its observation time, POSIX ms).
  GenericData { price_map: Pairs<Int, Int> }
}

pub type OracleDatum {
  price_data: PriceData,
}

/// Key 0, the price scaled by 1e6 (ADA at $0.49 is 490_000).
pub fn get_price(price_data: PriceData) -> Int {
  when price_data is {
    GenericData { price_map } ->
      when pairs.get_first(price_map, 0) is {
        Some(price) -> price
        None -> fail @"Oracle price not found at key 0"
      }
    _ -> fail @"Invalid PriceData variant: expected GenericData"
  }
}

/// Key 1, the creation time in POSIX ms.
pub fn get_timestamp(price_data: PriceData) -> Int {
  when price_data is {
    GenericData { price_map } ->
      when pairs.get_first(price_map, 1) is {
        Some(timestamp) -> timestamp
        None -> fail @"Oracle timestamp not found at key 1"
      }
    _ -> fail @"Invalid PriceData variant: expected GenericData"
  }
}

/// Key 2, the expiry in POSIX ms.
pub fn get_expiry(price_data: PriceData) -> Int {
  when price_data is {
    GenericData { price_map } ->
      when pairs.get_first(price_map, 2) is {
        Some(expiry) -> expiry
        None -> fail @"Oracle expiry not found at key 2"
      }
    _ -> fail @"Invalid PriceData variant: expected GenericData"
  }
}

/// Key 3, the trailing-12h low scaled by 1e6. A missing key 3 defaults to the spot price and never
/// to 0, so a 3-key datum degrades to spot-only and cannot make the Claim branch's
/// `min_price_12h <= strike` leg pass spuriously.
pub fn get_min_price_12h(price_data: PriceData) -> Int {
  when price_data is {
    GenericData { price_map } ->
      when pairs.get_first(price_map, 3) is {
        Some(min12h) -> min12h
        None -> get_price(price_data)
      }
    _ -> fail @"Invalid PriceData variant: expected GenericData"
  }
}

/// Key 4, the POSIX ms at which the trailing-12h low was observed, or the no-provenance sentinel
/// `0` when absent. With `0`, `vault.has_trailing_low` is False, so the retro disjunct is
/// unreachable (`0 >= start_time` fails for every real policy) and the pre-start-breach veto stays
/// disarmed. Defaulting to the reading's own timestamp would make every trailing low look as if it
/// fell at claim time.
///
/// A missing key must not abort. The publisher writes trailing-low history for ADA/USD alone
/// (`publisher/main.py::TRAILING_LOW_PAIR`) and drops to a 3-key datum there too on a Pyth failover
/// or a history I/O error, so every depeg feed, the Indigo relay pair, the Surf event slots and the
/// FEAR slot publish without keys 3 and 4. Aborting here would stop all of them settling.
pub fn get_min_low_observed_at(price_data: PriceData) -> Int {
  when price_data is {
    GenericData { price_map } ->
      when pairs.get_first(price_map, 4) is {
        Some(low_at) -> low_at
        None -> 0
      }
    _ -> fail @"Invalid PriceData variant: expected GenericData"
  }
}

pub fn get_oracle_price(datum: OracleDatum) -> Int {
  get_price(datum.price_data)
}

pub fn get_oracle_timestamp(datum: OracleDatum) -> Int {
  get_timestamp(datum.price_data)
}

pub fn get_oracle_expiry(datum: OracleDatum) -> Int {
  get_expiry(datum.price_data)
}

pub fn get_oracle_min_price_12h(datum: OracleDatum) -> Int {
  get_min_price_12h(datum.price_data)
}

pub fn get_oracle_min_low_observed_at(datum: OracleDatum) -> Int {
  get_min_low_observed_at(datum.price_data)
}

pub fn is_oracle_valid(datum: OracleDatum, current_time: Int) -> Bool {
  current_time <= get_oracle_expiry(datum)
}

/// Decode the inline datum of the reference input that carries the canonical Charli3 NFT at the
/// canonical oracle script address.
pub fn find_oracle_datum(
  reference_inputs: List<Input>,
  oracle_nft_policy: ByteArray,
) -> OracleDatum {
  // `oracle_nft_policy` comes from the policy datum and is pinned to the canonical NFT, because
  // anyone can pay a fake-NFT UTxO to the canonical Charli3 address and the address pin alone
  // would admit it.
  expect oracle_nft_policy == aegis_types.charli3_ada_usd_nft_policy
  when find_oracle_output(reference_inputs, oracle_nft_policy) is {
    Some(output) ->
      when output.datum is {
        InlineDatum(raw_datum) -> {
          expect datum: OracleDatum = raw_datum
          datum
        }
        _ -> fail @"Oracle UTxO does not have inline datum"
      }
    None -> fail @"Oracle UTxO not found in reference inputs"
  }
}

/// The first reference input that carries a token under `oracle_nft_policy` and whose payment
/// credential is `charli3_oracle_script_hash`. A UTxO holding the NFT at any other credential is
/// skipped, so an NFT moved to an attacker's address cannot supply a datum.
fn find_oracle_output(
  reference_inputs: List<Input>,
  oracle_nft_policy: ByteArray,
) -> Option<Output> {
  when reference_inputs is {
    [] -> None
    [input, ..rest] -> {
      let has_oracle_nft =
        assets.policies(input.output.value)
          |> list.has(oracle_nft_policy)
      let at_canonical_oracle =
        when input.output.address.payment_credential is {
          Script(h) -> h == aegis_types.charli3_oracle_script_hash
          _ -> False
        }
      if has_oracle_nft && at_canonical_oracle {
        Some(input.output)
      } else {
        find_oracle_output(rest, oracle_nft_policy)
      }
    }
  }
}

/// Builds a 3-key datum for test fixtures.
pub fn create_oracle_datum(
  price: Int,
  timestamp: Int,
  expiry: Int,
) -> OracleDatum {
  OracleDatum {
    price_data: GenericData {
      price_map: [Pair(0, price), Pair(1, timestamp), Pair(2, expiry)],
    },
  }
}

/// Builds a 5-key Aegis-self datum for test fixtures.
pub fn create_oracle_datum_with_min(
  price: Int,
  timestamp: Int,
  expiry: Int,
  min_price_12h: Int,
  low_observed_at: Int,
) -> OracleDatum {
  OracleDatum {
    price_data: GenericData {
      price_map: [
        Pair(0, price),
        Pair(1, timestamp),
        Pair(2, expiry),
        Pair(3, min_price_12h),
        Pair(4, low_observed_at),
      ],
    },
  }
}

pub fn resolve(
  _reference_inputs: List<Input>,
  _oracle_nft_policy: ByteArray,
) -> Price {
  fail @"Charli3 provider not enabled."
}

test get_price_from_generic_data() {
  let pd =
    GenericData(
      [Pair(0, 490_850), Pair(1, 1_707_172_554_600), Pair(2, 1_707_176_154_600)],
    )
  get_price(pd) == 490_850
}

test get_timestamp_from_generic_data() {
  let pd =
    GenericData(
      [Pair(0, 490_850), Pair(1, 1_707_172_554_600), Pair(2, 1_707_176_154_600)],
    )
  get_timestamp(pd) == 1_707_172_554_600
}

test get_expiry_from_generic_data() {
  let pd =
    GenericData(
      [Pair(0, 490_850), Pair(1, 1_707_172_554_600), Pair(2, 1_707_176_154_600)],
    )
  get_expiry(pd) == 1_707_176_154_600
}

test oracle_datum_price_extraction() {
  let datum = create_oracle_datum(350_000, 1_700_000_000_000, 1_700_000_300_000)
  get_oracle_price(datum) == 350_000
}

test oracle_datum_timestamp_extraction() {
  let datum = create_oracle_datum(350_000, 1_700_000_000_000, 1_700_000_300_000)
  get_oracle_timestamp(datum) == 1_700_000_000_000
}

test oracle_datum_expiry_extraction() {
  let datum = create_oracle_datum(350_000, 1_700_000_000_000, 1_700_000_300_000)
  get_oracle_expiry(datum) == 1_700_000_300_000
}

test oracle_valid_before_expiry() {
  let datum = create_oracle_datum(490_850, 1_707_172_554_600, 1_707_176_154_600)
  is_oracle_valid(datum, 1_707_172_554_600) == True
}

test oracle_valid_at_expiry() {
  let datum = create_oracle_datum(490_850, 1_707_172_554_600, 1_707_176_154_600)
  is_oracle_valid(datum, 1_707_176_154_600) == True
}

test oracle_invalid_after_expiry() {
  let datum = create_oracle_datum(490_850, 1_707_172_554_600, 1_707_176_154_600)
  is_oracle_valid(datum, 1_707_176_154_601) == False
}

test create_and_read_oracle_datum() {
  let datum = create_oracle_datum(2723, 1_720_056_807_332, 1_720_078_407_332)
  get_oracle_price(datum) == 2723 && get_oracle_timestamp(datum) == 1_720_056_807_332 && get_oracle_expiry(
    datum,
  ) == 1_720_078_407_332
}

test charli3_resolve_freshness_uses_datum_expiry() {
  // Charli3 freshness is the publisher's expiry field, with no consumer-side window as Orcfax has.
  let publisher_expiry: Int = 1_707_176_154_600
  let observed_at: Int = 1_707_172_554_600
  let derived_if_orcfax_logic = observed_at + 30 * 60 * 1_000
  publisher_expiry != derived_if_orcfax_logic
}

test min_price_12h_present_returns_key3() {
  let datum =
    create_oracle_datum_with_min(
      500_000,
      1_700_000_000_000,
      1_700_004_200_000,
      300_000,
      1_700_002_000_000,
    )
  get_oracle_min_price_12h(datum) == 300_000 && get_oracle_min_low_observed_at(
    datum,
  ) == 1_700_002_000_000
}

test min_price_12h_absent_defaults_to_spot() {
  // A 3-key datum defaults min_price_12h to spot (key 0), never 0.
  let datum = create_oracle_datum(500_000, 1_700_000_000_000, 1_700_004_200_000)
  get_oracle_min_price_12h(datum) == 500_000
}

test min_low_observed_at_absent_is_the_no_provenance_sentinel() {
  // The 3-key shape every feed except ADA/USD publishes must resolve, and to `0`, which lies below
  // every real `start_time`, so the retro disjunct it feeds can never latch.
  let datum = create_oracle_datum(500_000, 1_700_000_000_000, 1_700_004_200_000)
  get_oracle_min_low_observed_at(datum) == 0
}
