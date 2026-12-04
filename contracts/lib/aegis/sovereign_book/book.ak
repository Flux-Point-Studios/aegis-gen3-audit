//// What the generation-2 and the generation-3 Book share: their arguments
//// and the rules that read no offer.

use aegis/types.{VerificationKeyHash}
use aiken/collection/list
use cardano/address.{Script, VerificationKey}
use cardano/address
use cardano/assets
use cardano/transaction.{Transaction}

pub type BookParams {
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  quorum: List<VerificationKeyHash>,
  quorum_m: Int,
  evac_allowance: Int,
}

pub fn is_key(c: address.PaymentCredential) -> Bool {
  when c is {
    VerificationKey(_) -> True
    Script(_) -> False
  }
}

/// The body rule for a quorum-signed Withdraw: nothing but returns, so the
/// quorum's signatures cannot carry a mint, a withdrawal, a certificate, a
/// governance action, a donation or a signer outside the quorum.
pub fn quorum_body_ok(tx: Transaction, quorum: List<VerificationKeyHash>) -> Bool {
  and {
    assets.is_zero(tx.mint),
    tx.withdrawals == [],
    tx.certificates == [],
    tx.votes == [],
    tx.proposal_procedures == [],
    tx.treasury_donation == None,
    list.all(tx.extra_signatories, fn(s) { list.has(quorum, s) }),
  }
}

/// Every bit of n is set in o (n & ~o == 0), for n >= 0.
pub fn bits_within(n: Int, o: Int) -> Bool {
  n == 0 || n % 2 <= o % 2 && bits_within(n / 2, o / 2)
}
