//// Oracle dispatcher. `resolve_oracle_price` matches the policy's `oracle_provider` tag and
//// delegates to that provider's parser; each parser owns its trust handshake and emits the
//// provider-uniform `Price`.
////
//// The exhaustive `when` is the provider allowlist: admitting a provider means extending
//// `OracleProvider` and adding a branch here, and both rotate the validator hash. A free-form
//// script-hash field would need either a compiled list, which rotates the hash anyway, or a
//// registry UTxO, which is a large new audit surface.

use aegis/oracle/aegis_self
use aegis/oracle/charli3
use aegis/oracle/orcfax
use aegis/oracle/pyth
use aegis/oracle/types as oracle_types
use aegis/test_helpers/pyth_fixtures
use aegis/types.{
  AegisSelf, Charli3, Indigo, OracleProvider, Orcfax, Pyth,
  aegis_self_canonical_nfts, charli3_ada_usd_nft_policy,
  is_canonical_aegis_self_nft,
  orcfax_fsp_script_hash, pyth_canonical_feed_ids,
}
use aiken/collection/list
use aiken/collection/pairs
use aiken/primitive/bytearray
use cardano/address.{Credential, Script}
use cardano/transaction.{Input, Transaction, Withdraw}

// The pool and policy validators cannot both inline `resolve_oracle_price` (its Pyth branch alone
// is ~7.5 KB) under the 16 KB max-tx-size, so `oracle_observer` resolves once and attests the
// result in its withdraw redeemer, and they read it back through `attested_price`.

/// One reading the observer attests for a (provider, oracle_nft). The observer proves
/// `resolve_oracle_price(self, …) == price` for every entry, and Conway admits a Withdraw
/// redeemer only when its script returned True.
pub type Attestation {
  provider: OracleProvider,
  oracle_nft: ByteArray,
  price: oracle_types.Price,
}

/// Resolve a reading for `provider`. `oracle_nft` is a provider-specific handle:
///   * `Charli3`   -> the Charli3 oracle NFT policy id.
///   * `Orcfax`    -> the Orcfax FSP script hash; the per-fact FS hash is read from the FSP datum.
///   * `AegisSelf` -> the per-network publisher feed NFT policy id.
///   * `Pyth`      -> the Lazer feed id, big-endian.
///
/// Each parser owns its canonical-address binding and the dispatcher repeats none of it. Any
/// mismatch (missing reference input, wrong address, NFT or feed id, stale reading, decode
/// failure) aborts; no default price is ever returned.
///
/// `Pyth` reads the whole transaction: the Pyth State reference input and the signed update in
/// the Pyth withdraw-script redeemer. The other providers read only `reference_inputs`, which the
/// caller passes equal to `self.reference_inputs`.
pub fn resolve_oracle_price(
  self: Transaction,
  reference_inputs: List<Input>,
  provider: OracleProvider,
  oracle_nft: ByteArray,
) -> oracle_types.Price {
  when provider is {
    Charli3 -> charli3.resolve(reference_inputs, oracle_nft)
    Orcfax -> orcfax.resolve(reference_inputs, oracle_nft)
    AegisSelf -> aegis_self.resolve(reference_inputs, oracle_nft)
    // Indigo publishes no standing price datum (the price rides each consuming tx as a signed Pyth
    // message), so there is no UTxO to read and the arm fails closed.
    Indigo -> fail @"Indigo oracle retired: datum publishing ended 2026-05-28"
    Pyth -> pyth.resolve(self, oracle_nft)
  }
}

/// The observer's attested Price for `(provider, oracle_nft)`, aborting where
/// `attested_price_opt` would return None. Every caller that must not settle on a missing
/// attestation uses this form.
pub fn attested_price(
  self: Transaction,
  observer_script_hash: ByteArray,
  provider: OracleProvider,
  oracle_nft: ByteArray,
) -> oracle_types.Price {
  expect Some(p) =
    attested_price_opt(self, observer_script_hash, provider, oracle_nft)
  p
}

/// Whether `oracle_nft` is a canonical handle for `provider`. Underwrite admits a policy only on a
/// canonical handle, so no Indigo, Charli3 or Orcfax policy can be minted; the Charli3 and Orcfax
/// resolvers remain so existing datums still decode for off-chain analytics.
pub fn is_canonical_oracle_nft(
  provider: OracleProvider,
  oracle_nft: ByteArray,
) -> Bool {
  when provider is {
    Charli3 -> False
    Orcfax -> False
    // AegisSelf membership is governed data, decided at the sale against `cfg.mandates`.
    AegisSelf -> True
    Indigo -> False
    // The handle is a big-endian feed id and must be an explicit member of the per-network
    // allowlist, which the registry cross-checks; this pins which markets may settle money. The
    // State-NFT trust anchor lives in `pyth.resolve`.
    Pyth -> list.has(pyth_canonical_feed_ids, oracle_nft)
  }
}

// Pass-through wrappers over `aegis/oracle/charli3` for callers that import these names from
// `aegis/oracle`.

pub fn find_oracle_datum(
  reference_inputs: List<Input>,
  oracle_nft_policy: ByteArray,
) -> charli3.OracleDatum {
  charli3.find_oracle_datum(reference_inputs, oracle_nft_policy)
}

pub fn get_oracle_price(datum: charli3.OracleDatum) -> Int {
  charli3.get_oracle_price(datum)
}

pub fn get_oracle_timestamp(datum: charli3.OracleDatum) -> Int {
  charli3.get_oracle_timestamp(datum)
}

pub fn get_oracle_expiry(datum: charli3.OracleDatum) -> Int {
  charli3.get_oracle_expiry(datum)
}

pub fn is_oracle_valid(datum: charli3.OracleDatum, current_time: Int) -> Bool {
  charli3.is_oracle_valid(datum, current_time)
}

pub fn create_oracle_datum(
  price: Int,
  timestamp: Int,
  expiry: Int,
) -> charli3.OracleDatum {
  charli3.create_oracle_datum(price, timestamp, expiry)
}

test dispatcher_charli3_branch_compiles() {
  // A new `OracleProvider` variant fails to compile here, as it does in the dispatcher, which has
  // no `_` arm.
  let provider: OracleProvider = Charli3
  when provider is {
    Charli3 -> True
    Orcfax -> False
    AegisSelf -> False
    Indigo -> False
    Pyth -> False
  }
}

test dispatcher_orcfax_branch_compiles() {
  let provider: OracleProvider = Orcfax
  when provider is {
    Charli3 -> False
    Orcfax -> True
    AegisSelf -> False
    Indigo -> False
    Pyth -> False
  }
}

test dispatcher_aegis_self_branch_compiles() {
  let provider: OracleProvider = AegisSelf
  when provider is {
    Charli3 -> False
    Orcfax -> False
    AegisSelf -> True
    Indigo -> False
    Pyth -> False
  }
}

test dispatcher_indigo_branch_compiles() {
  let provider: OracleProvider = Indigo
  when provider is {
    Charli3 -> False
    Orcfax -> False
    AegisSelf -> False
    Indigo -> True
    Pyth -> False
  }
}

test dispatcher_pyth_branch_compiles() {
  let provider: OracleProvider = Pyth
  when provider is {
    Charli3 -> False
    Orcfax -> False
    AegisSelf -> False
    Indigo -> False
    Pyth -> True
  }
}

test is_canonical_accepts_pyth_nonempty_feed_id() {
  // ADA/USD is Lazer feed 16, handle #"10".
  is_canonical_oracle_nft(Pyth, #"10")
}

test is_canonical_rejects_pyth_empty_feed_id() {
  // An empty handle (feed 0) is refused.
  !is_canonical_oracle_nft(Pyth, #"")
}

test dispatcher_v5_compat_create_and_read() {
  let datum = create_oracle_datum(420_000, 1_700_000_000_000, 1_700_999_999_999)
  get_oracle_price(datum) == 420_000 && get_oracle_timestamp(datum) == 1_700_000_000_000 && get_oracle_expiry(
    datum,
  ) == 1_700_999_999_999
}

test is_canonical_rejects_charli3_under_v12_2() {
  // Refuses even the pinned canonical Charli3 NFT: the provider is disabled.
  !is_canonical_oracle_nft(Charli3, charli3_ada_usd_nft_policy)
}

test is_canonical_rejects_orcfax_under_v12_2() {
  // Refuses even the pinned canonical Orcfax FSP hash.
  !is_canonical_oracle_nft(Orcfax, orcfax_fsp_script_hash)
}

test is_canonical_rejects_charli3_with_any_bytes() {
  // Refuses arbitrary bytes: the Charli3 arm is False for every handle.
  !is_canonical_oracle_nft(
    Charli3,
    #"00000000000000000000000000000000000000000000000000000000",
  )
}

test is_canonical_rejects_orcfax_with_any_bytes() {
  !is_canonical_oracle_nft(
    Orcfax,
    #"ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  )
}

test is_canonical_accepts_every_aegis_self_feed() {
  // Drives `is_canonical_aegis_self_nft` directly, because the AegisSelf provider arm is constant
  // True. The set still carries weight: `depeg_feeds_are_canonical` rests on it and the ceremony
  // authors `config.mandates` from it.
  list.all(
    aegis_self_canonical_nfts,
    fn(n) { is_canonical_aegis_self_nft(n) },
  )
}

// The false direction. A predicate tested only where it must accept would pass as
// `fn(_) { True }`. The witness is derived (the first canonical entry with a byte prepended), so
// it is absent from either profile's list without a literal that a later allowlist edit could
// turn into a member.
test aegis_self_refuses_an_nft_outside_the_allowlist() {
  expect [first, ..] = aegis_self_canonical_nfts
  let absent = bytearray.push(first, 0xff)
  and {
    !list.has(aegis_self_canonical_nfts, absent),
    !is_canonical_aegis_self_nft(absent),
    !is_canonical_aegis_self_nft(#""),
    // The provider-uniform arm accepts both by design: AegisSelf membership is
    // governed data, decided once at the sale by `in_mandate` from `cfg.mandates`.
    // Asserting the always-true arm keeps that design and its gate visible.
    is_canonical_oracle_nft(AegisSelf, absent),
    is_canonical_oracle_nft(AegisSelf, #""),
    // Pyth is untouched: its allowlist is a registry-cross-checked rail, not the
    // identity root of a publisher feed, so the false direction still holds here.
    !is_canonical_oracle_nft(Pyth, absent),
  }
}

// Indigo publishes no standing price datum, so the `Indigo` arm would parse a UTxO nobody updates.
// No handle is canonical under Indigo, and Underwrite admits a policy only on a canonical handle,
// so no Indigo policy can be minted. Both networks' former canonical NFTs are named so the
// assertion holds non-vacuously under either compiled profile.
test indigo_is_retired_so_no_nft_is_canonical() {
  and {
    !is_canonical_oracle_nft(
      Indigo,
      #"e3455f2715338b454fb853442f72dc03b98396854f97510027fe22ff",
    ),
    !is_canonical_oracle_nft(
      Indigo,
      #"b5b0ea68368eea547c79042a92a3779564e4987b4709d73b2e7e1ea5",
    ),
    !is_canonical_oracle_nft(Indigo, #""),
    list.all(
      aegis_self_canonical_nfts,
      fn(n) { !is_canonical_oracle_nft(Indigo, n) },
    ),
  }
}

test s1_pyth_canonical_rejects_unknown_feed() {
  // Feed 99 is outside the allowlist.
  !is_canonical_oracle_nft(Pyth, #"63")
}

test s1_pyth_canonical_accepts_listed_feed() {
  // Derived from the active network's allowlist, so it holds on either profile.
  expect [first, ..] = pyth_canonical_feed_ids
  is_canonical_oracle_nft(Pyth, first)
}

test s1_pyth_canonical_rejects_empty_handle() {
  !is_canonical_oracle_nft(Pyth, #"")
}

/// The observer's attested Price for `(provider, oracle_nft)`, or None when it is absent:
///   (A) the observer's credential must appear in `self.withdrawals`. Conway already admits a
///       Withdraw redeemer only when its script returned True; (A) states that dependency at the
///       read site and must stay;
///   (B) the attestation list is the observer's validated redeemer;
///   (C) the entry must match the policy's provider and handle.
/// The price is genuine because the observer proved `resolve_oracle_price(self, …) == price`.
/// Freshness is not certified here: every freshness and replay gate stays with the consumer.
///
/// A missing withdrawal or entry returns None so `fallback.settle_price` can try the primary leg
/// and fall through. A present but malformed redeemer still aborts.
pub fn attested_price_opt(
  self: Transaction,
  observer_script_hash: ByteArray,
  provider: OracleProvider,
  oracle_nft: ByteArray,
) -> Option<oracle_types.Price> {
  let obs_cred: Credential = Script(observer_script_hash)
  if !list.any(self.withdrawals, fn(w) { w.1st == obs_cred }) {
    None
  } else {
    expect Some(raw) = pairs.get_first(self.redeemers, Withdraw(obs_cred))
    expect attestations: List<Attestation> = raw
    when
      list.find(
        attestations,
        fn(a) { a.provider == provider && a.oracle_nft == oracle_nft },
      )
    is {
      Some(a) -> Some(a.price)
      None -> None
    }
  }
}

fn s1_observer_tx(observer_hash: ByteArray, att_nft: ByteArray) -> Transaction {
  let base = pyth_fixtures.pyth_tx()
  let obs_cred: Credential = Script(observer_hash)
  let genuine = resolve_oracle_price(base, base.reference_inputs, Pyth, att_nft)
  let att: Data =
    [Attestation { provider: Pyth, oracle_nft: att_nft, price: genuine }]
  Transaction {
    ..base,
    withdrawals: [
      Pair(Script(pyth_fixtures.pyth_test_withdraw_hash), 0),
      Pair(obs_cred, 0),
    ],
    redeemers: list.concat(base.redeemers, [Pair(Withdraw(obs_cred), att)]),
  }
}

test s1_attested_price_opt_present() {
  let tx = s1_observer_tx(#"92c3", #"02")
  when attested_price_opt(tx, #"92c3", Pyth, #"02") is {
    Some(p) -> p.value == pyth_fixtures.feed2_value_1e6
    None -> False
  }
}

test s1_attested_price_opt_none_without_observer_withdrawal() {
  // The raw Pyth tx carries no observer withdrawal, so the read returns None without aborting.
  attested_price_opt(pyth_fixtures.pyth_tx(), #"92c3", Pyth, #"02") == None
}

test s1_attested_price_opt_none_for_unattested_feed() {
  let tx = s1_observer_tx(#"92c3", #"02")
  attested_price_opt(tx, #"92c3", Pyth, #"70") == None
}
