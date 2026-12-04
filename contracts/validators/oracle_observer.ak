//// A withdraw-only leaf validator that resolves each oracle price once per transaction, including
//// the ~7.5 KB Pyth Ed25519 branch, and attests it in its redeemer. The pool and policy validators
//// read the attested price through `oracle.attested_price`, which keeps the pool validator under
//// the 16 KB maximum transaction size it is deployed in.
////
//// Every attested price must equal `resolve_oracle_price` over this transaction's own reference
//// inputs, so a fabricated price cannot pass. The observer certifies genuineness only: every
//// freshness and replay gate stays with the pool and policy, and must stay there.
////
//// `network_tag` only salts the script hash per network and feed set. The observer takes no pool
//// or policy parameter, so the dependency runs one way and the deployed hashes form no cycle.

use aegis/oracle.{Attestation, resolve_oracle_price}
use aegis/oracle/types as oracle_types
use aegis/test_helpers/fixtures
use aegis/test_helpers/pyth_fixtures
use aegis/types.{AegisSelf, Pyth}
use aiken/collection/list
use cardano/address.{Credential, Script}
use cardano/transaction.{Transaction}

validator oracle_observer(_network_tag: ByteArray) {
  // `account` is this observer's own stake credential.
  withdraw(redeemer: Data, account: Credential, self: Transaction) {
    expect attestations: List<Attestation> = redeemer

    // Exactly one withdrawal from this credential, counted among all of them: a
    // Pyth-backed transaction also carries the Pyth withdraw script's 0-ADA
    // withdrawal, and a premium_stake harvest may carry one, so requiring a single
    // withdrawal in the whole transaction would refuse both.
    let single_own = list.length(
      list.filter(self.withdrawals, fn(w) { w.1st == account }),
    ) == 1

    let nonempty = attestations != []

    // The trust hinge: every price equals a fresh resolution on this transaction's
    // reference inputs and Pyth withdrawal. resolve_oracle_price fails on a missing,
    // forged, wrong-NFT or stale reference, and the five-Int Price compares whole.
    let all_genuine = list.all(
      attestations,
      fn(a) {
        resolve_oracle_price(
          self,
          self.reference_inputs,
          a.provider,
          a.oracle_nft,
        ) == a.price
      },
    )

    // Defense in depth: all_genuine already gives two entries for one feed the
    // same price, since the resolution is a pure function of the transaction.
    let no_dup_feeds = list.all(
      attestations,
      fn(a) {
        list.count(
          attestations,
          fn(b) { b.provider == a.provider && b.oracle_nft == a.oracle_nft },
        ) == 1
      },
    )

    single_own && nonempty && all_genuine && no_dup_feeds
  }

  else(_) {
    fail @"Unsupported purpose for oracle_observer"
  }
}

// These tests resolve over a real Pyth transaction: the State NFT reference input and
// a Pyth withdraw redeemer carrying a genuine signed Lazer message (pyth_fixtures).

const s0_observer_cred: Credential = Script(#"92c3")

const s0_net_tag: ByteArray = #"00"

fn s0_pyth_attested_tx() -> Transaction {
  let base = pyth_fixtures.pyth_tx()
  Transaction {
    ..base,
    withdrawals: [
      // A Pyth-fallback claim carries the Pyth script's 0-ADA withdrawal
      // beside the observer's, and the observer counts only its own.
      Pair(Script(pyth_fixtures.pyth_test_withdraw_hash), 0),
      Pair(s0_observer_cred, 0),
    ],
  }
}

test s0_observer_attests_genuine_pyth_price() {
  let tx = s0_pyth_attested_tx()
  let genuine = resolve_oracle_price(tx, tx.reference_inputs, Pyth, #"02")
  let redeemer: Data = [
    Attestation { provider: Pyth, oracle_nft: #"02", price: genuine },
  ]
  oracle_observer.withdraw(s0_net_tag, redeemer, s0_observer_cred, tx)
}

test s0_observer_rejects_fabricated_pyth_price() fail {
  let tx = s0_pyth_attested_tx()
  let genuine = resolve_oracle_price(tx, tx.reference_inputs, Pyth, #"02")
  let forged = oracle_types.Price { ..genuine, value: genuine.value + 1 }
  let redeemer: Data = [
    Attestation { provider: Pyth, oracle_nft: #"02", price: forged },
  ]
  oracle_observer.withdraw(s0_net_tag, redeemer, s0_observer_cred, tx)
}

test s0_observer_rejects_wrong_feed_handle() fail {
  // Feed 99 (#"63") is absent from the Pyth update, so the resolution fails.
  let tx = s0_pyth_attested_tx()
  let genuine = resolve_oracle_price(tx, tx.reference_inputs, Pyth, #"02")
  let redeemer: Data = [
    Attestation { provider: Pyth, oracle_nft: #"63", price: genuine },
  ]
  oracle_observer.withdraw(s0_net_tag, redeemer, s0_observer_cred, tx)
}

fn s0_attestation(tx: Transaction, provider, feed: ByteArray) -> Attestation {
  Attestation {
    provider,
    oracle_nft: feed,
    price: resolve_oracle_price(tx, tx.reference_inputs, provider, feed),
  }
}

fn s0_observes(tx: Transaction, attestations: List<Attestation>) -> Bool {
  let redeemer: Data = attestations
  oracle_observer.withdraw(s0_net_tag, redeemer, s0_observer_cred, tx)
}

/// The Pyth transaction beside an AegisSelf feed held under the policy whose
/// id is the same bytes as Pyth feed 2's handle.
fn s0_pyth_and_self_tx() -> Transaction {
  let tx = s0_pyth_attested_tx()
  Transaction {
    ..tx,
    reference_inputs: [
      fixtures.aegis_self_feed_input(#"02", 420_000, 1, 2),
      ..tx.reference_inputs
    ],
  }
}

test s0_observer_without_its_own_withdrawal_refused() fail {
  let tx = s0_pyth_attested_tx()
  let unwithdrawn = Transaction {
    ..tx,
    withdrawals: [Pair(Script(pyth_fixtures.pyth_test_withdraw_hash), 0)],
  }
  s0_observes(unwithdrawn, [s0_attestation(unwithdrawn, Pyth, #"02")])
}

test s0_observer_attesting_nothing_refused() fail {
  s0_observes(s0_pyth_attested_tx(), [])
}

test s0_observer_attesting_one_feed_twice_refused() fail {
  let tx = s0_pyth_attested_tx()
  let a = s0_attestation(tx, Pyth, #"02")
  s0_observes(tx, [a, a])
}

test s0_observer_attests_two_pyth_feeds_admitted() {
  let tx = s0_pyth_attested_tx()
  s0_observes(
    tx,
    [s0_attestation(tx, Pyth, #"02"), s0_attestation(tx, Pyth, #"70")],
  )
}

test s0_observer_attests_one_handle_under_two_providers_admitted() {
  let tx = s0_pyth_and_self_tx()
  s0_observes(
    tx,
    [s0_attestation(tx, Pyth, #"02"), s0_attestation(tx, AegisSelf, #"02")],
  )
}
