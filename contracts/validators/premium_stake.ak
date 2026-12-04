// Yield-funded premium stake: a per-enrollee, non-custodial stake-credential script. The
// enrollee's funds sit at Address { payment: VerificationKey(user_vkh), stake: Script(this) },
// so the ledger keeps the principal spendable by the enrollee alone; this script governs only
// delegation (publish) and reward withdrawal (withdraw).
//
// Parameterizing by `user_vkh` gives every enrollee a distinct script hash and so a distinct
// reward account: a de-registration or re-delegation touches only that enrollee. No pool UTxO
// is spent, so harvests are mutually independent and survive pool ceremonies.

use aegis/types.{VerificationKeyHash}
use aegis/validation.{must_be_signed_by, sum_lovelace_to_enterprise_pkh}
use aiken/collection/list
use cardano/address.{Address, Credential, Inline, Script, VerificationKey}
use cardano/assets
use cardano/certificate.{
  AlwaysAbstain, Certificate, Delegate, DelegateBoth, DelegateCredential,
  DelegateVote, RegisterAndDelegateCredential, RegisterCredential,
  RegisterStakePool, Registered, StakePoolId, UnregisterCredential,
}
use cardano/transaction.{InlineDatum, NoDatum, Output, Transaction}

/// The off-chain harvest keeper byte-mirrors this. Python `//` equals Aiken `/` here because
/// reward and split_bps are never negative.
pub fn premium_from_reward(reward: Int, split_bps: Int) -> Int {
  reward * split_bps / 10_000
}

/// The keeper split's floor: the escrow output clears its min-UTxO with margin. Below it a
/// harvest defers, the rewards compounding, until the balance grows or the enrollee exits.
pub const min_escrow_premium: Int = 1_500_000

/// The only delegation this credential authorizes: stake to the canonical SPO, vote to
/// AlwaysAbstain. Matched by pattern to avoid the sum-type `==` pitfall on Windows.
fn delegate_is_canonical(delegate: Delegate, target_stake_pool: StakePoolId) -> Bool {
  when delegate is {
    DelegateBoth { stake_pool, delegate_representative } -> {
      let abstain =
        when delegate_representative is {
          AlwaysAbstain -> True
          _ -> False
        }
      stake_pool == target_stake_pool && abstain
    }
    _ -> False
  }
}

validator premium_stake(
  escrow_script_hash: ByteArray,
  cover_terms: Data,
  target_stake_pool: StakePoolId,
  split_bps: Int,
  user_vkh: VerificationKeyHash,
) {
  // The ledger withdraws the full reward balance W of `account`, this script's own stake
  // credential.
  withdraw(_redeemer: Data, account: Credential, self: Transaction) {
    // Exactly one withdrawal, and it is this account's: two premium_stake withdrawals in one
    // transaction could share one escrow credit or one remainder output.
    when self.withdrawals is {
      [Pair(wacct, w)] -> {
        let to_user = sum_lovelace_to_enterprise_pkh(self.outputs, user_vkh)

        // User exit: the enrollee signs and the full balance reaches their enterprise address,
        // with no escrow and no floor. It is the liveness escape for dust balances, SPO retirement
        // and unenrollment: the ledger refuses to deregister a credential with a nonzero reward
        // balance, so a balance whose premium sits under the floor would strand the 2-ADA
        // deposit. Skipping the split only skips funding the enrollee's own cover.
        let exit_ok =
          must_be_signed_by(self.extra_signatories, user_vkh) && to_user >= w

        // Keeper split, open to anyone: the premium lands in exactly one escrow output, enterprise
        // form, its inline datum byte-equal to the enrollee's cover_terms, and the remainder
        // reaches the enrollee's enterprise address. A keeper can neither divert the remainder,
        // nor stake-graft it or the escrow output, nor split the premium across escrow outputs.
        let premium = premium_from_reward(w, split_bps)
        let split_ok =
          when
            list.filter(
              self.outputs,
              fn(o) { o.address.payment_credential == Script(escrow_script_hash) },
            )
          is {
            [escrow_out] -> and {
                premium >= min_escrow_premium,
                escrow_out.address.stake_credential == None,
                when escrow_out.datum is {
                  InlineDatum(raw) -> raw == cover_terms
                  _ -> False
                },
                assets.lovelace_of(escrow_out.value) >= premium,
                to_user >= w - premium,
              }
            _ -> False
          }

        wacct == account && (exit_ok || split_ok)
      }
      _ -> False
    }
  }

  // Only the enrollee may register, delegate or unregister this credential, and a delegation is
  // pinned to DelegateBoth { target_stake_pool, AlwaysAbstain }: no party can re-point the stake
  // or capture the vote, and under Conway rewards strand without the vote delegation. The
  // deprecated witness-free `stake_registration` certificate (code 0) registers this credential
  // without running this handler. Nothing of value is at risk, since delegation, withdrawal and
  // deregistration still need the script witness, but enroll builders must check the registered
  // flag first and fall back to a delegation-only certificate.
  publish(_redeemer: Data, certificate: Certificate, self: Transaction) {
    let signed = list.has(self.extra_signatories, user_vkh)
    when certificate is {
      RegisterCredential { .. } -> signed
      RegisterAndDelegateCredential { delegate, .. } ->
        signed && delegate_is_canonical(delegate, target_stake_pool)
      DelegateCredential { delegate, .. } ->
        signed && delegate_is_canonical(delegate, target_stake_pool)
      UnregisterCredential { .. } -> signed
      _ -> False
    }
  }

  else(_) {
    fail @"Unsupported purpose for premium_stake"
  }
}

// --- tests -----------------------------------------------------------------

const ps_escrow_hash: ByteArray =
  #"e5c60e5c60e5c60e5c60e5c60e5c60e5c60e5c60e5c60e5c60e5c60e"

const ps_user_vkh: ByteArray =
  #"00112233445566778899aabbccddeeff00112233445566778899aabb"

const ps_stake_vkh: ByteArray =
  #"aabbccddeeff00112233445566778899aabbccddeeff001122334455"

const ps_target_pool: ByteArray =
  #"0011223344556677889900112233445566778899001122334455667788"

const ps_other_pool: ByteArray =
  #"9999999999999999999999999999999999999999999999999999999999"

const ps_split_bps: Int = 2_500

// Reward 100 ADA -> premium = 100 * 2500 / 10000 = 25 ADA, remainder 75 ADA.
const ps_reward: Int = 100_000_000

const ps_premium: Int = 25_000_000

fn ps_account() -> Credential {
  Script(ps_stake_vkh)
}

fn ps_cover_terms() -> Data {
  let d: Data = "AEGIS_COVER_TERMS_FIXTURE"
  d
}

fn ps_wrong_terms() -> Data {
  let d: Data = "SOMEONE_ELSES_TERMS"
  d
}

// The enrollee remainder output: enterprise VK(user)/None, or stake-grafted when `enterprise`
// is False, which must not count.
fn ps_user_output(value: Int, enterprise: Bool) -> Output {
  let stake =
    if enterprise {
      None
    } else {
      Some(Inline(Script(#"a77ac6a77ac6a77ac6a77ac6a77ac6a77ac6a77ac6a77ac6a77ac6")))
    }
  Output {
    address: Address {
      payment_credential: VerificationKey(ps_user_vkh),
      stake_credential: stake,
    },
    value: assets.from_lovelace(value),
    datum: NoDatum,
    reference_script: None,
  }
}

// The escrow output. Knobs isolate each negative: stake-grafted escrow,
// wrong datum, missing datum.
fn ps_escrow_output(
  value: Int,
  script_hash: ByteArray,
  enterprise: Bool,
  datum: Data,
  inline: Bool,
) -> Output {
  let stake =
    if enterprise {
      None
    } else {
      Some(Inline(VerificationKey(#"5eaf00d5eaf00d5eaf00d5eaf00d5eaf00d5eaf00d5eaf00d5eaf00d")))
    }
  Output {
    address: Address {
      payment_credential: Script(script_hash),
      stake_credential: stake,
    },
    value: assets.from_lovelace(value),
    datum: if inline {
      InlineDatum(datum)
    } else {
      NoDatum
    },
    reference_script: None,
  }
}

fn ps_tx(
  reward: Int,
  outputs: List<Output>,
  signers: List<ByteArray>,
  second_withdrawal: Bool,
) -> Transaction {
  let withdrawals =
    if second_withdrawal {
      [Pair(ps_account(), reward), Pair(Script(#"beef"), reward)]
    } else {
      [Pair(ps_account(), reward)]
    }
  Transaction {
    ..transaction.placeholder,
    outputs: outputs,
    withdrawals: withdrawals,
    extra_signatories: signers,
  }
}

fn ps_withdraw(tx: Transaction) -> Bool {
  premium_stake.withdraw(
    ps_escrow_hash,
    ps_cover_terms(),
    ps_target_pool,
    ps_split_bps,
    ps_user_vkh,
    Void,
    ps_account(),
    tx,
  )
}

// A compliant keeper split: premium -> escrow (inline cover_terms), the
// remainder -> the enrollee's enterprise address, no signature.
fn ps_split_tx(reward: Int, premium: Int) -> Transaction {
  ps_tx(
    reward,
    [
      ps_escrow_output(premium, ps_escrow_hash, True, ps_cover_terms(), True),
      ps_user_output(reward - premium, True),
    ],
    [],
    False,
  )
}

// Golden values the off-chain keeper's truncation must match.
test split_truncation_matches_keeper() {
  premium_from_reward(333, 2_500) == 83 && premium_from_reward(100_000_000, 2_500) == 25_000_000
}

// --- withdraw: keeper split path -------------------------------------------

// Premium 25 ADA to escrow, remainder 75 ADA to the enrollee's enterprise address, unsigned.
test ps_split_compliant_settles() {
  ps_withdraw(ps_split_tx(ps_reward, ps_premium)) == True
}

// Refuses a keeper that keeps the remainder as change.
test ps_split_remainder_withheld_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [ps_escrow_output(ps_premium, ps_escrow_hash, True, ps_cover_terms(), True)],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses a remainder paid to a stake-grafted VK(user) address: the enterprise sum is 0.
test ps_split_remainder_stake_grafted_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium, ps_escrow_hash, True, ps_cover_terms(), True),
        ps_user_output(ps_reward - ps_premium, False),
      ],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses a second withdrawal in the transaction, which could share the escrow credit.
test ps_split_multi_withdrawal_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium, ps_escrow_hash, True, ps_cover_terms(), True),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [],
      True,
    )
  ps_withdraw(tx) == False
}

// Refuses an escrow output one lovelace short of the premium.
test ps_split_escrow_underfunded_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium - 1, ps_escrow_hash, True, ps_cover_terms(), True),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses a premium paid to a script other than the baked escrow hash.
test ps_split_wrong_escrow_script_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(
          ps_premium,
          #"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
          True,
          ps_cover_terms(),
          True,
        ),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses an escrow output under another enrollee's CoverTerms, which would fund their cover.
test ps_split_wrong_terms_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium, ps_escrow_hash, True, ps_wrong_terms(), True),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses an escrow output with no inline datum: unspendable at the escrow script, it burns
// the premium.
test ps_split_datumless_escrow_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium, ps_escrow_hash, True, ps_cover_terms(), False),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses a stake-grafted escrow output, which lets a keeper skim the escrow balance's
// staking rewards.
test ps_split_stake_grafted_escrow_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium, ps_escrow_hash, False, ps_cover_terms(), True),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses a premium split across two escrow outputs, the min-UTxO dust and double-count shape.
test ps_split_two_escrow_outputs_rejected() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium / 2, ps_escrow_hash, True, ps_cover_terms(), True),
        ps_escrow_output(
          ps_premium - ps_premium / 2,
          ps_escrow_hash,
          True,
          ps_cover_terms(),
          True,
        ),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [],
      False,
    )
  ps_withdraw(tx) == False
}

// Refuses a keeper split whose premium sits under the floor (W = 5 ADA gives 1.25 ADA), even
// with otherwise compliant outputs.
test ps_split_below_floor_rejected() {
  ps_withdraw(ps_split_tx(5_000_000, 1_250_000)) == False
}

// Refuses a withdrawal with no outputs.
test ps_split_no_outputs_rejected() {
  ps_withdraw(ps_tx(ps_reward, [], [], False)) == False
}

// --- withdraw: user exit path ----------------------------------------------

// The signed exit: the full balance to the enrollee's enterprise address, no escrow output.
test ps_exit_signed_full_balance_settles() {
  let tx = ps_tx(ps_reward, [ps_user_output(ps_reward, True)], [ps_user_vkh], False)
  ps_withdraw(tx) == True
}

// The case the exit exists for: W = 3 ADA puts the premium under the floor, and the signed
// exit zeroes the balance.
test ps_exit_dust_balance_settles() {
  let tx = ps_tx(3_000_000, [ps_user_output(3_000_000, True)], [ps_user_vkh], False)
  ps_withdraw(tx) == True
}

// A signature never forbids the split: a signed compliant split settles via the keeper path.
test ps_exit_signed_split_settles() {
  let tx =
    ps_tx(
      ps_reward,
      [
        ps_escrow_output(ps_premium, ps_escrow_hash, True, ps_cover_terms(), True),
        ps_user_output(ps_reward - ps_premium, True),
      ],
      [ps_user_vkh],
      False,
    )
  ps_withdraw(tx) == True
}

// Refuses the full balance to the enrollee unsigned: with no escrow output it is no split
// either, so a keeper cannot take the exit path.
test ps_exit_unsigned_rejected() {
  let tx = ps_tx(ps_reward, [ps_user_output(ps_reward, True)], [], False)
  ps_withdraw(tx) == False
}

// Refuses a signed exit that pays the enrollee less than W.
test ps_exit_diverted_rejected() {
  let tx =
    ps_tx(ps_reward, [ps_user_output(ps_reward - 1, True)], [ps_user_vkh], False)
  ps_withdraw(tx) == False
}

// Refuses a signed exit paid to a stake-grafted VK(user) address.
test ps_exit_stake_grafted_rejected() {
  let tx = ps_tx(ps_reward, [ps_user_output(ps_reward, False)], [ps_user_vkh], False)
  ps_withdraw(tx) == False
}

// Refuses a signed exit beside a second withdrawal.
test ps_exit_multi_withdrawal_rejected() {
  let tx = ps_tx(ps_reward, [ps_user_output(ps_reward, True)], [ps_user_vkh], True)
  ps_withdraw(tx) == False
}

// --- publish: the constructible certificate arms ---------------------------

fn ps_publish(cert: Certificate, signed: Bool) -> Bool {
  let signers =
    if signed {
      [ps_user_vkh]
    } else {
      []
    }
  premium_stake.publish(
    ps_escrow_hash,
    ps_cover_terms(),
    ps_target_pool,
    ps_split_bps,
    ps_user_vkh,
    Void,
    cert,
    Transaction { ..transaction.placeholder, extra_signatories: signers },
  )
}

fn ps_enroll_cert(stake_pool: ByteArray, abstain: Bool) -> Certificate {
  let drep =
    if abstain {
      AlwaysAbstain
    } else {
      Registered(Script(#"deadbeef"))
    }
  RegisterAndDelegateCredential {
    credential: ps_account(),
    delegate: DelegateBoth {
      stake_pool: stake_pool,
      delegate_representative: drep,
    },
    deposit: 2_000_000,
  }
}

// The canonical enroll, target SPO and AlwaysAbstain, signed by the enrollee.
test ps_enroll_canonical_signed_authorized() {
  ps_publish(ps_enroll_cert(ps_target_pool, True), True) == True
}

// Refuses the canonical enroll without the enrollee's signature.
test ps_enroll_unsigned_rejected() {
  ps_publish(ps_enroll_cert(ps_target_pool, True), False) == False
}

// Refuses a signed delegation to another SPO, which re-points the stake.
test ps_enroll_wrong_pool_rejected() {
  ps_publish(ps_enroll_cert(ps_other_pool, True), True) == False
}

// Refuses a signed delegation whose DRep is not AlwaysAbstain, which captures the vote.
test ps_enroll_non_abstain_drep_rejected() {
  ps_publish(ps_enroll_cert(ps_target_pool, False), True) == False
}

// Refuses a vote-only re-delegation: only the pinned DelegateBoth form is authorized.
test ps_delegate_vote_only_rejected() {
  let cert =
    DelegateCredential {
      credential: ps_account(),
      delegate: DelegateVote { delegate_representative: AlwaysAbstain },
    }
  ps_publish(cert, True) == False
}

// A signed re-delegation to the canonical form.
test ps_redelegate_canonical_signed_authorized() {
  let cert =
    DelegateCredential {
      credential: ps_account(),
      delegate: DelegateBoth {
        stake_pool: ps_target_pool,
        delegate_representative: AlwaysAbstain,
      },
    }
  ps_publish(cert, True) == True
}

// Refuses an unrelated certificate kind, here a stake-pool registration.
test ps_register_stake_pool_rejected() {
  let cert =
    RegisterStakePool {
      stake_pool: ps_target_pool,
      vrf: #"99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa",
    }
  ps_publish(cert, True) == False
}
