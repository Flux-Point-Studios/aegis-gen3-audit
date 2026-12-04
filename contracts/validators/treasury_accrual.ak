//// Holds the Treasury donation of a sale that cannot pay it through
//// `treasury_donation`, one composed with a PlutusV1 or V2 script. Its only
//// spend donates every accrued lovelace; tokens sent here go to the sweeper.
//// A sweep carries no other script input, mint, withdrawal, certificate, vote
//// or proposal, so no other script's donation rule can count its donation.
//// `_network_tag` only separates each network's script hash.

use aegis/test_helpers/fixtures as tf
use aiken/collection/list
use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets.{Value}
use cardano/certificate.{UpdateDelegateRepresentative}
use cardano/governance.{
  DelegateRepresentative, GovernanceAction, GovernanceActionId, NicePoll,
  ProposalProcedure, TreasuryWithdrawal, Vote, Voter, Yes,
}
use cardano/script_context.{Minting, ScriptContext}
use cardano/transaction.{InlineDatum, Input, Output, OutputReference, Transaction}

validator treasury_accrual(_network_tag: ByteArray) {
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(own) = transaction.find_input(self.inputs, own_ref)
    let accrual = own.output.address.payment_credential
    let held =
      list.foldl(
        self.inputs,
        0,
        fn(i, acc) {
          when i.output.address.payment_credential is {
            VerificationKey(_) -> acc
            c ->
              if c == accrual {
                acc + assets.lovelace_of(i.output.value)
              } else {
                fail
              }
          }
        },
      )
    and {
      assets.is_zero(self.mint),
      self.withdrawals == [],
      self.certificates == [],
      self.votes == [],
      self.proposal_procedures == [],
      when self.treasury_donation is {
        Some(x) -> x >= held
        None -> False
      },
    }
  }

  else(_) {
    fail
  }
}

// --- tests ----------------------------------------------------------------------------------

const ta_script: ByteArray =
  #"acacacacacacacacacacacacacacacacacacacacacacacacacacacac"

const ta_other_script: ByteArray =
  #"adadadadadadadadadadadadadadadadadadadadadadadadadadadad"

const ta_tag: ByteArray = "preview"

const ta_digest: ByteArray =
  #"0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d"

fn accrual_at(i: Int, address: Address, value: Value) -> Input {
  Input {
    output_reference: tf.out_ref(#"ac", i),
    output: Output {
      address,
      value,
      datum: InlineDatum(ta_digest),
      reference_script: None,
    },
  }
}

fn accrual(i: Int, lovelace: Int) -> Input {
  accrual_at(
    i,
    Address { payment_credential: Script(ta_script), stake_credential: None },
    assets.from_lovelace(lovelace),
  )
}

fn payer() -> Input {
  Input {
    output_reference: tf.out_ref(#"fe", 0),
    output: tf.pkh_output(tf.insured_pkh, 10_000_000),
  }
}

fn sweep(inputs: List<Input>, donation: Option<Int>) -> Transaction {
  Transaction { ..tf.base_tx(), inputs: inputs, treasury_donation: donation }
}

fn sweeps(tx: Transaction) -> Bool {
  let r: Data = 0
  treasury_accrual.spend(ta_tag, None, r, tf.out_ref(#"ac", 0), tx)
}

test ta_sweep_admitted() {
  sweeps(sweep([accrual(0, 1_200_000), payer()], Some(1_200_000)))
}

test ta_own_ref_outside_the_inputs_rejected() fail {
  let r: Data = 0
  treasury_accrual.spend(
    ta_tag,
    None,
    r,
    tf.out_ref(#"ac", 1),
    sweep([accrual(0, 1_200_000), payer()], Some(1_200_000)),
  )
}

test ta_sweep_donating_more_admitted() {
  sweeps(sweep([accrual(0, 1_200_000), payer()], Some(1_200_001)))
}

test ta_sweep_one_lovelace_short_rejected() fail {
  sweeps(sweep([accrual(0, 1_200_000), payer()], Some(1_199_999)))
}

test ta_sweep_without_a_donation_rejected() fail {
  sweeps(sweep([accrual(0, 1_200_000), payer()], None))
}

test ta_sweep_of_two_accruals_admitted() {
  sweeps(
    sweep([accrual(0, 1_200_000), accrual(1, 1_500_000), payer()], Some(2_700_000)),
  )
}

test ta_sweep_of_two_accruals_one_lovelace_short_rejected() fail {
  sweeps(
    sweep([accrual(0, 1_200_000), accrual(1, 1_500_000), payer()], Some(2_699_999)),
  )
}

test ta_sweep_of_a_staked_accrual_admitted() {
  let staked =
    accrual_at(
      1,
      Address {
        payment_credential: Script(ta_script),
        stake_credential: Some(Inline(VerificationKey(tf.attacker_pkh))),
      },
      assets.from_lovelace(1_500_000),
    )
  sweeps(sweep([accrual(0, 1_200_000), staked, payer()], Some(2_700_000)))
}

test ta_sweep_leaving_a_staked_accrual_undonated_rejected() fail {
  let staked =
    accrual_at(
      1,
      Address {
        payment_credential: Script(ta_script),
        stake_credential: Some(Inline(VerificationKey(tf.attacker_pkh))),
      },
      assets.from_lovelace(1_500_000),
    )
  sweeps(sweep([accrual(0, 1_200_000), staked, payer()], Some(1_200_000)))
}

test ta_sweep_leaving_a_stray_token_to_the_sweeper_admitted() {
  let tokened =
    accrual_at(
      0,
      Address { payment_credential: Script(ta_script), stake_credential: None },
      assets.from_lovelace(1_200_000) |> assets.add(ta_other_script, "x", 1),
    )
  sweeps(sweep([tokened, payer()], Some(1_200_000)))
}

test ta_sweep_with_a_mint_rejected() fail {
  sweeps(
    Transaction {
      ..sweep([accrual(0, 1_200_000), payer()], Some(1_200_000)),
      mint: assets.from_asset(ta_other_script, "x", 1),
    },
  )
}

test ta_sweep_with_a_withdrawal_rejected() fail {
  sweeps(
    Transaction {
      ..sweep([accrual(0, 1_200_000), payer()], Some(1_200_000)),
      withdrawals: [Pair(Script(ta_other_script), 0)],
    },
  )
}

fn swept() -> Transaction {
  sweep([accrual(0, 1_200_000), payer()], Some(1_200_000))
}

test ta_sweep_with_nothing_else_admitted() {
  sweeps(
    Transaction {
      ..swept(),
      certificates: [],
      votes: [],
      proposal_procedures: [],
    },
  )
}

test ta_sweep_with_a_script_certificate_rejected() fail {
  sweeps(
    Transaction {
      ..swept(),
      certificates: [
        UpdateDelegateRepresentative {
          delegate_representative: Script(ta_other_script),
        },
      ],
    },
  )
}

test ta_sweep_with_a_key_certificate_rejected() fail {
  sweeps(
    Transaction {
      ..swept(),
      certificates: [
        UpdateDelegateRepresentative {
          delegate_representative: VerificationKey(tf.insured_pkh),
        },
      ],
    },
  )
}

fn vote_by(voter: Voter) -> Pairs<Voter, Pairs<GovernanceActionId, Vote>> {
  [
    Pair(
      voter,
      [
        Pair(
          GovernanceActionId {
            transaction: tf.tx_id_one,
            proposal_procedure: 0,
          },
          Yes,
        ),
      ],
    ),
  ]
}

test ta_sweep_with_a_script_vote_rejected() fail {
  sweeps(
    Transaction {
      ..swept(),
      votes: vote_by(DelegateRepresentative(Script(ta_other_script))),
    },
  )
}

test ta_sweep_with_a_key_vote_rejected() fail {
  sweeps(
    Transaction {
      ..swept(),
      votes: vote_by(DelegateRepresentative(VerificationKey(tf.insured_pkh))),
    },
  )
}

fn proposal(action: GovernanceAction) -> ProposalProcedure {
  ProposalProcedure {
    deposit: 100_000_000_000,
    return_address: VerificationKey(tf.insured_pkh),
    governance_action: action,
  }
}

test ta_sweep_with_a_guarded_proposal_rejected() fail {
  sweeps(
    Transaction {
      ..swept(),
      proposal_procedures: [
        proposal(
          TreasuryWithdrawal {
            beneficiaries: [Pair(VerificationKey(tf.insured_pkh), 1_000_000)],
            guardrails: Some(ta_other_script),
          },
        ),
      ],
    },
  )
}

test ta_sweep_with_an_info_proposal_rejected() fail {
  sweeps(Transaction { ..swept(), proposal_procedures: [proposal(NicePoll)] })
}

test ta_sweep_beside_another_script_input_rejected() fail {
  let foreign =
    accrual_at(
      2,
      Address {
        payment_credential: Script(ta_other_script),
        stake_credential: None,
      },
      assets.from_lovelace(2_000_000),
    )
  sweeps(sweep([accrual(0, 1_200_000), foreign, payer()], Some(3_200_000)))
}

test ta_under_another_purpose_rejected() fail {
  let r: Data = 0
  treasury_accrual.else(
    ta_tag,
    ScriptContext {
      transaction: sweep([accrual(0, 1_200_000), payer()], Some(1_200_000)),
      redeemer: r,
      info: Minting(ta_script),
    },
  )
}
