// Holds a FluidTokens V4 borrower bond so a keeper can add ADA collateral to that one loan before
// it can be liquidated, as an advance the bond secures.
//
// FluidTokens' loan_change_collateral_action asks only that the borrower bond sit in some output
// of the transaction, so whoever spends the bond can move the loan's collateral either way. Here
// the keeper may spend it only to raise the collateral of a loan collateralised in ADA, adding the
// raise to `advanced`, with the bond back here and nothing else changed. Inputs are limited to
// guardians, loans at the loan's address and the keeper's key outputs, because FluidTokens
// releases outputs to any transaction that spends the bond's holder. The owner takes the bond back
// by paying the reserve the advance plus fee_bps of it, in an output tagged with this guardian's
// output reference. Every heal moves that reference, so max_advance over min_heal bounds how often
// heals can void a settlement.

use aiken/builtin
use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use aiken/option
use cardano/address.{Address, VerificationKey}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction,
}

pub type GuardianDatum {
  owner: VerificationKeyHash,
  loan_id: AssetName,
  advanced: Int,
}

pub type GuardianRedeemer {
  Heal
  Withdraw
}

// FluidTokens' types/general.ak CollateralAsset.
type Collateral {
  policy_id: PolicyId,
  maybe_asset_name: Option<AssetName>,
  oracle_token_asset: Data,
}

// Whether a FluidTokens loan is collateralised in ADA, by field 16 of its LoanDatum. FluidTokens
// counts only the collateral asset, so lovelace a heal adds to any other loan raises nothing.
fn ada_collateral(loan: Output) -> Bool {
  expect InlineDatum(raw) = loan.datum
  expect Some(field) = list.at(builtin.unconstr_fields(raw), 16)
  expect collateral: Collateral = field
  and {
    collateral.policy_id == assets.ada_policy_id,
    option.or_else(collateral.maybe_asset_name, assets.ada_asset_name) == assets.ada_asset_name,
  }
}

validator fluid_guardian(
  loan_policy: PolicyId,
  bond_policy: PolicyId,
  keeper: VerificationKeyHash,
  reserve: Address,
  fee_bps: Int,
  min_heal: Int,
  max_heal: Int,
  max_advance: Int,
) {
  spend(
    datum: Option<GuardianDatum>,
    redeemer: GuardianRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(d) = datum
    expect Some(own) = transaction.find_input(self.inputs, own_ref)
    when redeemer is {
      Withdraw -> {
        let due = d.advanced + ( d.advanced * fee_bps + 9_999 ) / 10_000
        and {
          list.has(self.extra_signatories, d.owner),
          or {
            due <= 0,
            list.any(
              self.outputs,
              fn(o) {
                and {
                  o.address == reserve,
                  o.datum == InlineDatum(own_ref),
                  assets.lovelace_of(o.value) >= due,
                }
              },
            ),
          },
        }
      }
      Heal -> {
        expect Some(loan_in) = list.find(
          self.inputs,
          fn(i) {
            assets.quantity_of(i.output.value, loan_policy, d.loan_id) == 1
          },
        )
        expect Some(loan_out) = list.find(
          self.outputs,
          fn(o) { assets.quantity_of(o.value, loan_policy, d.loan_id) == 1 },
        )
        let added = assets.lovelace_of(loan_out.value) - assets.lovelace_of(
          loan_in.output.value,
        )
        let healed = GuardianDatum { ..d, advanced: d.advanced + added }
        let own_payment = own.output.address.payment_credential
        and {
          list.has(self.extra_signatories, keeper),
          d.advanced >= 0,
          added > 0,
          added >= min_heal,
          added <= max_heal,
          healed.advanced <= max_advance,
          ada_collateral(loan_in.output),
          assets.without_lovelace(own.output.value) == assets.from_asset(
            bond_policy,
            d.loan_id,
            1,
          ),
          list.any(
            self.outputs,
            fn(o) {
              and {
                o.address == own.output.address,
                o.datum == InlineDatum(healed),
                o.value == own.output.value,
                o.reference_script == None,
              }
            },
          ),
          loan_out.address == loan_in.output.address,
          loan_out.datum == loan_in.output.datum,
          loan_out.reference_script == None,
          loan_out.value == assets.add(loan_in.output.value, "", "", added),
          list.all(
            self.inputs,
            fn(i) {
              or {
                i.output.address.payment_credential == own_payment,
                i.output.address.payment_credential == VerificationKey(keeper),
                i.output.address == loan_in.output.address,
              }
            },
          ),
        }
      }
    }
  }

  else(_) {
    fail
  }
}
