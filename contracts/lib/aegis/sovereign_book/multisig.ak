use aegis/types.{VerificationKeyHash}
use aiken/collection/list

/// At least m of the quorum's key hashes sign.
pub fn quorum_signs(
  quorum: List<VerificationKeyHash>,
  m: Int,
  signers: List<VerificationKeyHash>,
) -> Bool {
  list.count(quorum, fn(k) { list.has(signers, k) }) >= m
}
