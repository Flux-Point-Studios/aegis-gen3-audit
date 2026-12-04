//// Aegis-self resolver. Reads the reference input at the publisher's address that carries an
//// allowlisted feed NFT and parses its inline datum in the Charli3 `GenericData` shape, which the
//// publisher writes so the parser is shared.
////
//// Trust handshake:
////   1. The UTxO carries a token under the supplied `oracle_nft` policy id. This refuses a feed
////      minted under a stranger's policy.
////   2. Its payment credential is `VerificationKey(aegis_self_publisher_vkh)`. This refuses an
////      allowlisted NFT moved to an address the publisher key does not control.
////
//// Neither layer refuses a duplicate. The canonical policies are native scripts of the form
//// `all[sig K]` with no time bound (on mainnet: eleven policies, eleven distinct minting keys, none
//// of them the publisher's), so a second unit can be minted while K exists anywhere, which no
//// chain observer can check, and paying it to the publisher address needs no key.
//// `find_feed_output` takes the first qualifying reference input in the order the transaction
//// author chose, and `resolve` checks no signature over the datum, so a forged unit settles claims
//// beside the real feed while the real feed keeps publishing and every monitor reports it
//// healthy. The NFT is the entire authentication.
////
//// Supply is fixed once a feed is minted under `all[sig K, before LOCK]` and the chain passes
//// LOCK: from then on a false price requires spending the real feed UTxO, which a monitor can see.
//// Between mint and LOCK the property is not yet established, and
//// offchain/scripts/verify_feed_oneshots.py reports that state separately. Re-minting changes the
//// policy ids in `aegis_self_canonical_nfts` and every hash derived from them; this module does
//// not change. Ceremony: docs/v8-stable-vault/FEED-REMINT-RUNBOOK.md.

use aegis/oracle/charli3.{
  OracleDatum, create_oracle_datum, get_oracle_expiry,
  get_oracle_min_low_observed_at, get_oracle_min_price_12h, get_oracle_price,
  get_oracle_timestamp,
}
use aegis/oracle/types.{Price}
use aegis/types as aegis_types
use aiken/collection/list
use aiken/option
use cardano/address.{Address, Credential, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{InlineDatum, Input, Output, OutputReference}

/// The first reference input that carries a token under `oracle_nft` and sits at the publisher's
/// payment credential. This is a filter and proves no uniqueness: the transaction author orders
/// `reference_inputs`, so when two UTxOs qualify the author picks which one is read. Uniqueness
/// rests on the minting policy alone (see the module header).
fn find_feed_output(
  reference_inputs: List<Input>,
  oracle_nft: ByteArray,
) -> Option<Output> {
  let publisher_credential =
    VerificationKey(aegis_types.aegis_self_publisher_vkh)
  reference_inputs
    |> list.find(
        fn(input) {
          list.has(assets.policies(input.output.value), oracle_nft) && input.output.address.payment_credential == publisher_credential
        },
      )
    |> option.map(fn(input) { input.output })
}

/// Decode the feed UTxO's inline datum in the Charli3 `OracleDatum` shape.
pub fn find_feed_datum(
  reference_inputs: List<Input>,
  oracle_nft: ByteArray,
) -> OracleDatum {
  // Allowlist membership is decided once, at Underwrite, by `in_mandate` against the governed
  // `cfg.mandates`. `pd.oracle_nft` cannot change afterwards, since `policy_v8` admits a spend only
  // with a marker burn, so the datum Underwrite validated is the one settlement reads. Here the
  // publisher-credential filter in `find_feed_output` refuses a forged NFT held anywhere else.
  when find_feed_output(reference_inputs, oracle_nft) is {
    Some(output) ->
      when output.datum is {
        InlineDatum(raw) -> {
          expect datum: OracleDatum = raw
          datum
        }
        _ -> fail @"Aegis-self feed UTxO does not have inline datum"
      }
    None -> fail @"Aegis-self feed UTxO not found in reference inputs"
  }
}

/// Resolve an Aegis-self reading into a `Price`. `oracle_nft` is the per-network publisher NFT
/// policy id from `PolicyDatum.oracle_nft`. The publisher writes the price at 1e6 scale (key 0) and
/// a per-publish expiry (key 2, typically `created_at + 70 min`), which becomes `valid_until`.
pub fn resolve(reference_inputs: List<Input>, oracle_nft: ByteArray) -> Price {
  let datum = find_feed_datum(reference_inputs, oracle_nft)
  Price {
    value: get_oracle_price(datum),
    observed_at: get_oracle_timestamp(datum),
    valid_until: get_oracle_expiry(datum),
    // Real trailing-12h low (publisher key 3); defaults to spot if absent.
    min_price_12h: get_oracle_min_price_12h(datum),
    // Key 4, or the `0` no-provenance sentinel when absent: `has_trailing_low(0)` is False, so the
    // retro claim disjunct is unreachable and the pre-start veto stays disarmed. An off-chain
    // builder must write `0` too; the observer's strict `==` refuses `observed_at`.
    low_observed_at: get_oracle_min_low_observed_at(datum),
    confidence_present: False,
  }
}

test reuses_charli3_datum_shape() {
  // Pins the shared `OracleDatum` shape: a change to Charli3's datum must be answered by
  // re-vendoring these accessors here.
  let datum = create_oracle_datum(420_000, 1_700_000_000_000, 1_700_004_200_000)
  get_oracle_price(datum) == 420_000
}

// Behavioural tests of the two-layer handshake. The reference input is built inline because
// test_helpers/fixtures imports `aegis/oracle`, which imports this module.

fn canonical_feed_nft() -> ByteArray {
  expect [nft, ..] = aegis_types.aegis_self_canonical_nfts
  nft
}

fn feed_input_at(payment_credential: Credential, oracle_nft: ByteArray) -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000000",
      output_index: 0,
    },
    output: Output {
      address: Address { payment_credential, stake_credential: None },
      value: assets.add(
        assets.from_lovelace(2_000_000),
        oracle_nft,
        #"4f5241434c45",
        1,
      ),
      datum: InlineDatum(
        create_oracle_datum(420_000, 1_700_000_000_000, 1_700_004_200_000),
      ),
      reference_script: None,
    },
  }
}

test trust_handshake_accepts_feed_at_publisher_credential() {
  // Both layers hold, so the feed resolves.
  let nft = canonical_feed_nft()
  let input =
    feed_input_at(VerificationKey(aegis_types.aegis_self_publisher_vkh), nft)
  get_oracle_price(find_feed_datum([input], nft)) == 420_000
}

test trust_handshake_rejects_canonical_nft_at_foreign_key() fail {
  // Refuses a canonical NFT with a valid datum at a foreign key address: the moved-NFT case
  // layer 2 exists for.
  let nft = canonical_feed_nft()
  let attacker =
    VerificationKey(
      #"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    )
  get_oracle_price(find_feed_datum([feed_input_at(attacker, nft)], nft)) == 420_000
}

test trust_handshake_rejects_canonical_nft_at_script_address() fail {
  // Refuses the NFT at a script whose hash equals the publisher VKH bytes. Credential equality is
  // constructor-sensitive, so `Script(h)` never satisfies a `VerificationKey(h)` pin.
  let nft = canonical_feed_nft()
  let spoof = Script(aegis_types.aegis_self_publisher_vkh)
  get_oracle_price(find_feed_datum([feed_input_at(spoof, nft)], nft)) == 420_000
}

// An empty reference-input list aborts: `find_feed_output` finds nothing, so the resolver fails
// before membership is ever asked.
test resolver_aborts_when_no_feed_output_carries_the_nft() fail {
  let oracle_nft =
    #"00112233445566778899001122334455667788990011223344556677"
  let datum = find_feed_datum([], oracle_nft)
  get_oracle_price(datum) == 0
}

test resolver_aborts_on_an_empty_nft_with_no_feed_output() fail {
  let datum = find_feed_datum([], #"")
  get_oracle_price(datum) == 0
}
