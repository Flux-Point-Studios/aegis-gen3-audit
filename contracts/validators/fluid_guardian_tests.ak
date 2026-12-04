use aiken/builtin
use aiken/collection/list
use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{
  DatumHash, InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use fluid_guardian.{GuardianDatum, Heal, Withdraw}

const loan_policy = #"10101010101010101010101010101010101010101010101010101010"

const bond_policy = #"20202020202020202020202020202020202020202020202020202020"

const guardian_hash =
  #"30303030303030303030303030303030303030303030303030303030"

const loan_script = #"40404040404040404040404040404040404040404040404040404040"

const am_script = #"45454545454545454545454545454545454545454545454545454545"

// FluidTokens' smart-tokens spend script, which holds every smart account, and the withdraw
// script that names an asset manager's.
const smart_spend = #"47474747474747474747474747474747474747474747474747474747"

const am_withdraw = #"48484848484848484848484848484848484848484848484848484848"

const tok_policy = #"49494949494949494949494949494949494949494949494949494949"

const owner = #"50505050505050505050505050505050505050505050505050505050"

const keeper = #"60606060606060606060606060606060606060606060606060606060"

const stranger = #"70707070707070707070707070707070707070707070707070707070"

const loan_id =
  #"8080808080808080808080808080808080808080808080808080808080808080"

const other_loan_id =
  #"9090909090909090909090909090909090909090909090909090909090909090"

// 1.5% on every lovelace advanced.
const fee_bps = 150

// A heal adds 5 to 100 ADA, and a guardian's advance stays within 250 ADA.
const min_heal = 5_000_000

const max_heal = 100_000_000

const max_advance = 250_000_000

const keeper_funds = 2_000_000_000_000

fn reserve() -> Address {
  Address {
    payment_credential: VerificationKey(keeper),
    stake_credential: Some(Inline(VerificationKey(keeper))),
  }
}

fn datum_for(id: ByteArray, advanced: Int) -> GuardianDatum {
  GuardianDatum { owner, loan_id: id, advanced }
}

fn guardian_address() -> Address {
  Address { payment_credential: Script(guardian_hash), stake_credential: None }
}

fn loan_address() -> Address {
  Address {
    payment_credential: Script(loan_script),
    stake_credential: Some(Inline(Script(loan_policy))),
  }
}

fn keeper_address() -> Address {
  Address {
    payment_credential: VerificationKey(keeper),
    stake_credential: None,
  }
}

fn owner_address() -> Address {
  Address { payment_credential: VerificationKey(owner), stake_credential: None }
}

fn own_ref() -> OutputReference {
  OutputReference { transaction_id: #"aa", output_index: 0 }
}

fn bond_value(id: ByteArray) {
  assets.from_lovelace(2_000_000) |> assets.add(bond_policy, id, 1)
}

fn guardian_output(id: ByteArray, advanced: Int) -> Output {
  Output {
    address: guardian_address(),
    value: bond_value(id),
    datum: InlineDatum(datum_for(id, advanced)),
    reference_script: None,
  }
}

fn guardian_input(id: ByteArray, advanced: Int, ref: OutputReference) -> Input {
  Input { output_reference: ref, output: guardian_output(id, advanced) }
}

// FluidTokens' types/general.ak Asset and CollateralAsset.
type FtAsset {
  policy_id: ByteArray,
  asset_name: ByteArray,
}

type FtCollateral {
  policy_id: ByteArray,
  maybe_asset_name: Option<ByteArray>,
  oracle: FtAsset,
}

// A FluidTokens LoanDatum: sixteen loan terms, then the collateral asset.
fn loan_datum_of(policy_id: ByteArray, maybe_asset_name: Option<ByteArray>) -> Data {
  let term: Data = 0
  let collateral: Data =
    FtCollateral {
      policy_id,
      maybe_asset_name,
      oracle: FtAsset { policy_id: "NONE", asset_name: "NONE" },
    }
  builtin.constr_data(0, list.concat(list.repeat(term, 16), [collateral]))
}

fn loan_datum() -> Data {
  loan_datum_of("", Some(""))
}

fn loan_output(id: ByteArray, lovelace: Int) -> Output {
  Output {
    address: loan_address(),
    value: assets.from_lovelace(lovelace) |> assets.add(loan_policy, id, 1),
    datum: InlineDatum(loan_datum()),
    reference_script: None,
  }
}

fn loan_input(id: ByteArray) -> Input {
  Input {
    output_reference: OutputReference { transaction_id: #"bb", output_index: 1 },
    output: loan_output(id, 400_000_000),
  }
}

fn keeper_input() -> Input {
  Input {
    output_reference: OutputReference { transaction_id: #"cc", output_index: 0 },
    output: Output {
      address: keeper_address(),
      value: assets.from_lovelace(keeper_funds),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

fn to(address: Address, lovelace: Int) -> Output {
  Output {
    address,
    value: assets.from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

fn heal_of(before: Int, loan: Output, added: Int) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [
      guardian_input(loan_id, before, own_ref()),
      Input {
        output_reference: OutputReference { transaction_id: #"bb", output_index: 1 },
        output: loan,
      },
      keeper_input(),
    ],
    outputs: [
      Output { ..loan, value: assets.add(loan.value, "", "", added) },
      guardian_output(loan_id, before + added),
      to(keeper_address(), keeper_funds - added - 1_000_000),
    ],
    extra_signatories: [keeper],
  }
}

fn heal_from(before: Int, added: Int) -> Transaction {
  heal_of(before, loan_output(loan_id, 400_000_000), added)
}

fn heal_tx(added: Int) -> Transaction {
  heal_from(0, added)
}

fn spend_as(datum: GuardianDatum, tx: Transaction, redeemer) -> Bool {
  fluid_guardian.fluid_guardian.spend(
    loan_policy,
    bond_policy,
    keeper,
    reserve(),
    fee_bps,
    min_heal,
    max_heal,
    max_advance,
    Some(datum),
    redeemer,
    own_ref(),
    tx,
  )
}

fn spend(tx: Transaction, redeemer) -> Bool {
  spend_as(datum_for(loan_id, 0), tx, redeemer)
}

// A heal under a guardian applied to `least` as its minimum heal.
fn heal_under(least: Int, tx: Transaction) -> Bool {
  fluid_guardian.fluid_guardian.spend(
    loan_policy,
    bond_policy,
    keeper,
    reserve(),
    fee_bps,
    least,
    max_heal,
    max_advance,
    Some(datum_for(loan_id, 0)),
    Heal,
    own_ref(),
    tx,
  )
}

fn with_outputs(tx: Transaction, outputs: List<Output>) -> Transaction {
  Transaction { ..tx, outputs }
}

fn with_inputs(tx: Transaction, inputs: List<Input>) -> Transaction {
  Transaction { ..tx, inputs }
}

fn replace_at(xs: List<a>, at: Int, x: a) -> List<a> {
  list.indexed_map(
    xs,
    fn(i, y) {
      if i == at {
        x
      } else {
        y
      }
    },
  )
}

// ---- Heal: what it adds -----------------------------------------------------

test fg_heal_adds_collateral_admitted() {
  spend(heal_tx(30_000_000), Heal)
}

test fg_heal_on_an_earlier_advance_admitted() {
  spend_as(
    datum_for(loan_id, 20_000_000),
    heal_from(20_000_000, 30_000_000),
    Heal,
  )
}

test fg_heal_adding_nothing_refused() {
  !spend(heal_tx(0), Heal)
}

test fg_heal_withdrawing_collateral_refused() {
  !spend(heal_tx(-30_000_000), Heal)
}

// The script refuses a heal that adds nothing or takes collateral whatever it is applied to.
test fg_heal_adding_nothing_under_a_zero_minimum_refused() {
  !heal_under(0, heal_tx(0))
}

test fg_heal_withdrawing_collateral_under_a_negative_minimum_refused() {
  !heal_under(-30_000_000, heal_tx(-30_000_000))
}

test fg_heal_of_one_lovelace_under_a_one_lovelace_minimum_admitted() {
  heal_under(1, heal_tx(1))
}

test fg_heal_of_a_negative_advance_refused() {
  !spend_as(
    datum_for(loan_id, -100_000_000),
    heal_from(-100_000_000, 30_000_000),
    Heal,
  )
}

// ---- Heal: how much it may add ----------------------------------------------

test fg_heal_of_the_minimum_admitted() {
  spend(heal_tx(min_heal), Heal)
}

test fg_heal_under_the_minimum_refused() {
  !spend(heal_tx(min_heal - 1), Heal)
}

// Each heal moves the guardian to a new output reference, which the owner's settlement is
// tagged with, so a heal of a lovelace would void the owner's Withdraw at the cost of a fee.
test fg_heal_of_one_lovelace_refused() {
  !spend(heal_tx(1), Heal)
}

test fg_heal_of_the_per_heal_cap_admitted() {
  spend(heal_tx(max_heal), Heal)
}

test fg_heal_over_the_per_heal_cap_refused() {
  !spend(heal_tx(max_heal + 1), Heal)
}

// An unneeded heal still earns its fee when the owner settles, so its size is what the cap bounds.
test fg_heal_of_a_million_ada_refused() {
  !spend(heal_tx(1_000_000_000_000), Heal)
}

test fg_heal_to_the_lifetime_cap_admitted() {
  spend_as(
    datum_for(loan_id, max_advance - max_heal),
    heal_from(max_advance - max_heal, max_heal),
    Heal,
  )
}

test fg_heal_past_the_lifetime_cap_refused() {
  !spend_as(
    datum_for(loan_id, max_advance - min_heal + 1),
    heal_from(max_advance - min_heal + 1, min_heal),
    Heal,
  )
}

// ---- Heal: the loan's collateral --------------------------------------------

fn token_loan(lovelace: Int) -> Output {
  Output {
    ..loan_output(loan_id, lovelace),
    value: assets.from_lovelace(lovelace)
      |> assets.add(loan_policy, loan_id, 1)
      |> assets.add(tok_policy, "USDCx", 1_000_000_000),
    datum: InlineDatum(loan_datum_of(tok_policy, Some("USDCx"))),
  }
}

// FluidTokens counts only the collateral asset, so lovelace added to a USDCx-collateral loan
// raises nothing and would still be booked as an advance.
test fg_heal_of_a_token_collateral_loan_refused() {
  !spend(heal_of(0, token_loan(2_000_000), 50_000_000), Heal)
}

// A collateral that names only a policy counts every token under it: an NFT collection.
test fg_heal_of_a_loan_collateralised_by_a_whole_policy_refused() {
  let collection = Output {
    ..token_loan(2_000_000),
    datum: InlineDatum(loan_datum_of(tok_policy, None)),
  }
  !spend(heal_of(0, collection, 50_000_000), Heal)
}

test fg_heal_of_a_loan_whose_ada_collateral_names_an_asset_refused() {
  let named = Output {
    ..loan_output(loan_id, 400_000_000),
    datum: InlineDatum(loan_datum_of("", Some("x"))),
  }
  !spend(heal_of(0, named, 30_000_000), Heal)
}

test fg_heal_of_a_loan_with_unnamed_ada_collateral_admitted() {
  let unnamed = Output {
    ..loan_output(loan_id, 400_000_000),
    datum: InlineDatum(loan_datum_of("", None)),
  }
  spend(heal_of(0, unnamed, 30_000_000), Heal)
}

fn heal_of_loan_with_datum(datum) -> Bool {
  let loan = Output { ..loan_output(loan_id, 400_000_000), datum }
  spend(heal_of(0, loan, 30_000_000), Heal)
}

test fg_heal_of_a_loan_with_a_hashed_datum_refused() fail {
  heal_of_loan_with_datum(DatumHash(#"00"))
}

test fg_heal_of_a_loan_datum_without_a_collateral_field_refused() fail {
  let term: Data = 0
  heal_of_loan_with_datum(InlineDatum(builtin.constr_data(0, list.repeat(term, 16))))
}

test fg_heal_of_a_loan_whose_collateral_field_is_no_collateral_refused() fail {
  let term: Data = 0
  heal_of_loan_with_datum(InlineDatum(builtin.constr_data(0, list.repeat(term, 17))))
}

// ---- Heal: who signs --------------------------------------------------------

test fg_heal_without_keeper_signature_refused() {
  !spend(
    Transaction { ..heal_tx(30_000_000), extra_signatories: [stranger] },
    Heal,
  )
}

test fg_heal_signed_by_owner_alone_refused() {
  !spend(
    Transaction { ..heal_tx(30_000_000), extra_signatories: [owner] },
    Heal,
  )
}

// ---- Heal: the guardian's continuation --------------------------------------

test fg_heal_bond_not_returned_refused() {
  let tx = heal_tx(30_000_000)
  let stolen = Output {
    ..guardian_output(loan_id, 30_000_000),
    address: keeper_address(),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 1, stolen)), Heal)
}

test fg_heal_advance_not_recorded_refused() {
  let tx = heal_tx(30_000_000)
  !spend(
    with_outputs(tx, replace_at(tx.outputs, 1, guardian_output(loan_id, 0))),
    Heal,
  )
}

test fg_heal_advance_over_recorded_refused() {
  let tx = heal_tx(30_000_000)
  !spend(
    with_outputs(
      tx,
      replace_at(tx.outputs, 1, guardian_output(loan_id, 30_000_001)),
    ),
    Heal,
  )
}

test fg_heal_continuation_with_another_owner_refused() {
  let tx = heal_tx(30_000_000)
  let moved = Output {
    ..guardian_output(loan_id, 30_000_000),
    datum: InlineDatum(
      GuardianDatum { ..datum_for(loan_id, 30_000_000), owner: stranger },
    ),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 1, moved)), Heal)
}

test fg_heal_bond_returned_with_less_value_refused() {
  let tx = heal_tx(30_000_000)
  let thinner = Output {
    ..guardian_output(loan_id, 30_000_000),
    value: assets.from_lovelace(1_000_000)
      |> assets.add(bond_policy, loan_id, 1),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 1, thinner)), Heal)
}

test fg_heal_continuation_with_attacker_stake_refused() {
  let tx = heal_tx(30_000_000)
  let staked = Output {
    ..guardian_output(loan_id, 30_000_000),
    address: Address {
      payment_credential: Script(guardian_hash),
      stake_credential: Some(Inline(VerificationKey(stranger))),
    },
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 1, staked)), Heal)
}

test fg_heal_continuation_with_a_reference_script_refused() {
  let tx = heal_tx(30_000_000)
  let carrying = Output {
    ..guardian_output(loan_id, 30_000_000),
    reference_script: Some(am_script),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 1, carrying)), Heal)
}

// ---- Heal: the loan ---------------------------------------------------------

// A script on the loan output would raise the cost of every later spend of the loan.
test fg_heal_loan_returned_with_a_reference_script_refused() {
  let tx = heal_tx(30_000_000)
  let carrying = Output {
    ..loan_output(loan_id, 430_000_000),
    reference_script: Some(am_script),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 0, carrying)), Heal)
}

test fg_heal_loan_moved_to_another_address_refused() {
  let tx = heal_tx(30_000_000)
  let elsewhere = Output {
    ..loan_output(loan_id, 430_000_000),
    address: keeper_address(),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 0, elsewhere)), Heal)
}

test fg_heal_loan_returned_with_attacker_stake_refused() {
  let tx = heal_tx(30_000_000)
  let staked = Output {
    ..loan_output(loan_id, 430_000_000),
    address: Address {
      payment_credential: Script(loan_script),
      stake_credential: Some(Inline(VerificationKey(stranger))),
    },
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 0, staked)), Heal)
}

// A "loan" holding the loan id under another policy is no loan the guardian heals.
test fg_heal_of_a_fake_loan_under_another_policy_refused() fail {
  let fake = Output {
    ..loan_output(loan_id, 400_000_000),
    value: assets.from_lovelace(400_000_000) |> assets.add(stranger, loan_id, 1),
  }
  let tx = heal_tx(30_000_000)
  spend(
    Transaction {
      ..tx,
      inputs: replace_at(
        tx.inputs,
        1,
        Input {
          output_reference: OutputReference {
            transaction_id: #"bb",
            output_index: 1,
          },
          output: fake,
        },
      ),
      outputs: replace_at(
        tx.outputs,
        0,
        Output { ..fake, value: assets.add(fake.value, "", "", 30_000_000) },
      ),
    },
    Heal,
  )
}

test fg_heal_loan_datum_changed_refused() {
  let tx = heal_tx(30_000_000)
  let recast = Output {
    ..loan_output(loan_id, 430_000_000),
    datum: InlineDatum(#"beef"),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 0, recast)), Heal)
}

test fg_heal_loan_gains_a_foreign_token_refused() {
  let tx = heal_tx(30_000_000)
  let stuffed = Output {
    ..loan_output(loan_id, 430_000_000),
    value: assets.from_lovelace(430_000_000)
      |> assets.add(loan_policy, loan_id, 1)
      |> assets.add(stranger, "x", 1),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 0, stuffed)), Heal)
}

test fg_heal_loan_closed_refused() fail {
  let tx = heal_tx(30_000_000)
  let gone = list.delete(tx.outputs, loan_output(loan_id, 430_000_000))
  spend(with_outputs(tx, gone), Heal)
}

test fg_heal_without_the_loan_input_refused() fail {
  let tx = heal_tx(30_000_000)
  spend(
    with_inputs(tx, [guardian_input(loan_id, 0, own_ref()), keeper_input()]),
    Heal,
  )
}

test fg_heal_of_another_loan_refused() fail {
  let tx = Transaction {
    ..transaction.placeholder,
    inputs: [
      guardian_input(loan_id, 0, own_ref()),
      loan_input(other_loan_id),
      keeper_input(),
    ],
    outputs: [
      loan_output(other_loan_id, 430_000_000),
      guardian_output(loan_id, 30_000_000),
    ],
    extra_signatories: [keeper],
  }
  spend(tx, Heal)
}

// ---- Heal: what the guardian holds ------------------------------------------

test fg_heal_of_a_guardian_without_its_bond_refused() {
  let bare = Output {
    ..guardian_output(loan_id, 0),
    value: assets.from_lovelace(2_000_000),
  }
  let tx = heal_tx(30_000_000)
  !spend(
    Transaction {
      ..tx,
      inputs: replace_at(
        tx.inputs,
        0,
        Input { output_reference: own_ref(), output: bare },
      ),
      outputs: replace_at(
        tx.outputs,
        1,
        Output { ..bare, datum: InlineDatum(datum_for(loan_id, 30_000_000)) },
      ),
    },
    Heal,
  )
}

test fg_heal_bond_swapped_for_another_bond_refused() {
  let tx = heal_tx(30_000_000)
  let swapped = Output {
    ..guardian_output(loan_id, 30_000_000),
    value: bond_value(other_loan_id),
  }
  !spend(with_outputs(tx, replace_at(tx.outputs, 1, swapped)), Heal)
}

// A guardian holding a second loan's bond would let a heal of the first move the second loan's
// collateral to the keeper.
test fg_heal_of_a_guardian_holding_a_second_bond_refused() {
  let two = bond_value(loan_id) |> assets.add(bond_policy, other_loan_id, 1)
  let held = Output { ..guardian_output(loan_id, 0), value: two }
  !spend(
    Transaction {
      ..transaction.placeholder,
      inputs: [
        Input { output_reference: own_ref(), output: held },
        loan_input(loan_id),
        Input {
          output_reference: OutputReference {
            transaction_id: #"bd",
            output_index: 1,
          },
          output: loan_output(other_loan_id, 400_000_000),
        },
        keeper_input(),
      ],
      outputs: [
        loan_output(loan_id, 430_000_000),
        loan_output(other_loan_id, 100_000_000),
        Output { ..held, datum: InlineDatum(datum_for(loan_id, 30_000_000)) },
        to(keeper_address(), keeper_funds - 31_000_000 + 300_000_000),
      ],
      extra_signatories: [keeper],
    },
    Heal,
  )
}

test fg_heal_of_a_guardian_holding_another_token_refused() {
  let stuffed = bond_value(loan_id) |> assets.add(stranger, "x", 1)
  let held = Output { ..guardian_output(loan_id, 0), value: stuffed }
  let tx = heal_tx(30_000_000)
  !spend(
    Transaction {
      ..tx,
      inputs: replace_at(
        tx.inputs,
        0,
        Input { output_reference: own_ref(), output: held },
      ),
      outputs: replace_at(
        tx.outputs,
        1,
        Output { ..held, datum: InlineDatum(datum_for(loan_id, 30_000_000)) },
      ),
    },
    Heal,
  )
}

// ---- Heal: the inputs it may spend ------------------------------------------

// FluidTokens' asset manager releases an AssetManagerDatumWithToken to any transaction that
// spends the borrower bond's holder, so a heal must spend nothing it does not name.
test fg_heal_sweeping_a_script_input_refused() {
  let am = Input {
    output_reference: OutputReference { transaction_id: #"ab", output_index: 0 },
    output: Output {
      address: Address {
        payment_credential: Script(am_script),
        stake_credential: None,
      },
      value: assets.from_lovelace(250_000_000),
      datum: InlineDatum(#"00"),
      reference_script: None,
    },
  }
  let tx = heal_tx(30_000_000)
  !spend(
    Transaction {
      ..with_inputs(tx, list.concat(tx.inputs, [am])),
      outputs: replace_at(
        tx.outputs,
        2,
        to(keeper_address(), keeper_funds - 31_000_000 + 250_000_000),
      ),
    },
    Heal,
  )
}

fn smart_account(withdraw: ByteArray) -> Address {
  Address {
    payment_credential: Script(smart_spend),
    stake_credential: Some(Inline(Script(withdraw))),
  }
}

fn smart_loan() -> Output {
  Output { ..loan_output(loan_id, 400_000_000), address: smart_account(loan_policy) }
}

test fg_heal_of_a_smart_account_loan_admitted() {
  spend(heal_of(0, smart_loan(), 30_000_000), Heal)
}

// A smart-account loan shares its payment credential with every FluidTokens smart account, the
// borrower's asset-manager outputs among them, which FluidTokens releases to the bond's holder.
test fg_heal_sweeping_another_smart_account_refused() {
  let am = Input {
    output_reference: OutputReference { transaction_id: #"ab", output_index: 0 },
    output: Output {
      address: smart_account(am_withdraw),
      value: assets.from_lovelace(250_000_000),
      datum: InlineDatum(#"00"),
      reference_script: None,
    },
  }
  let tx = heal_of(0, smart_loan(), 30_000_000)
  !spend(
    Transaction {
      ..with_inputs(tx, list.concat(tx.inputs, [am])),
      outputs: replace_at(
        tx.outputs,
        2,
        to(keeper_address(), keeper_funds - 31_000_000 + 250_000_000),
      ),
    },
    Heal,
  )
}

test fg_heal_spending_a_strangers_key_input_refused() {
  let theirs = Input {
    output_reference: OutputReference { transaction_id: #"ac", output_index: 0 },
    output: to(
      Address {
        payment_credential: VerificationKey(stranger),
        stake_credential: None,
      },
      9_000_000,
    ),
  }
  let tx = heal_tx(30_000_000)
  !spend(with_inputs(tx, list.concat(tx.inputs, [theirs])), Heal)
}

// ---- Heal: two guardians in one transaction ---------------------------------

fn two_guardian_tx(outputs: List<Output>) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [
      guardian_input(loan_id, 0, own_ref()),
      guardian_input(
        other_loan_id,
        0,
        OutputReference { transaction_id: #"dd", output_index: 0 },
      ),
      loan_input(loan_id),
      Input {
        output_reference: OutputReference {
          transaction_id: #"ee",
          output_index: 1,
        },
        output: loan_output(other_loan_id, 400_000_000),
      },
      keeper_input(),
    ],
    outputs,
    extra_signatories: [keeper],
  }
}

test fg_two_guardians_each_returned_admitted() {
  spend(
    two_guardian_tx(
      [
        loan_output(loan_id, 430_000_000),
        loan_output(other_loan_id, 430_000_000),
        guardian_output(loan_id, 30_000_000),
        guardian_output(other_loan_id, 30_000_000),
      ],
    ),
    Heal,
  )
}

test fg_two_guardians_one_continuation_holding_both_bonds_refused() {
  let both = Output {
    ..guardian_output(loan_id, 30_000_000),
    value: bond_value(loan_id) |> assets.add(bond_policy, other_loan_id, 1),
  }
  !spend(
    two_guardian_tx(
      [
        loan_output(loan_id, 430_000_000),
        loan_output(other_loan_id, 430_000_000),
        both,
      ],
    ),
    Heal,
  )
}

test fg_two_guardians_only_the_other_returned_refused() {
  !spend(
    two_guardian_tx(
      [
        loan_output(loan_id, 430_000_000),
        loan_output(other_loan_id, 430_000_000),
        guardian_output(other_loan_id, 30_000_000),
      ],
    ),
    Heal,
  )
}

// ---- Withdraw: the owner settles the advance --------------------------------

fn settlement(lovelace: Int, ref: OutputReference) -> Output {
  Output {
    address: reserve(),
    value: assets.from_lovelace(lovelace),
    datum: InlineDatum(ref),
    reference_script: None,
  }
}

fn withdraw_tx(outputs: List<Output>, signers: List<ByteArray>) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [guardian_input(loan_id, 100_000_000, own_ref())],
    outputs,
    extra_signatories: signers,
  }
}

fn withdraw(tx: Transaction) -> Bool {
  spend_as(datum_for(loan_id, 100_000_000), tx, Withdraw)
}

// 100 ADA advanced at 150 bps owes 101.5 ADA.
test fg_withdraw_settled_in_full_admitted() {
  withdraw(withdraw_tx([settlement(101_500_000, own_ref())], [owner]))
}

test fg_withdraw_settled_over_admitted() {
  withdraw(withdraw_tx([settlement(150_000_000, own_ref())], [owner]))
}

test fg_withdraw_short_of_the_fee_refused() {
  !withdraw(withdraw_tx([settlement(101_499_999, own_ref())], [owner]))
}

test fg_withdraw_unsettled_refused() {
  !withdraw(withdraw_tx([to(owner_address(), 2_000_000)], [owner]))
}

test fg_withdraw_settled_to_another_address_refused() {
  !withdraw(
    withdraw_tx(
      [
        Output {
          ..settlement(101_500_000, own_ref()),
          address: owner_address(),
        },
      ],
      [owner],
    ),
  )
}

test fg_withdraw_settlement_untagged_refused() {
  !withdraw(
    withdraw_tx(
      [Output { ..settlement(101_500_000, own_ref()), datum: NoDatum }],
      [owner],
    ),
  )
}

// One settlement cannot pay two guardians: each wants its own tag.
test fg_withdraw_settlement_tagged_for_another_guardian_refused() {
  !withdraw(
    withdraw_tx(
      [
        settlement(
          101_500_000,
          OutputReference { transaction_id: #"dd", output_index: 0 },
        ),
      ],
      [owner],
    ),
  )
}

test fg_withdraw_settled_by_the_keeper_refused() {
  !withdraw(withdraw_tx([settlement(101_500_000, own_ref())], [keeper]))
}

test fg_withdraw_settled_unsigned_refused() {
  !withdraw(withdraw_tx([settlement(101_500_000, own_ref())], []))
}

test fg_withdraw_with_nothing_advanced_admitted() {
  spend(
    Transaction {
      ..transaction.placeholder,
      inputs: [guardian_input(loan_id, 0, own_ref())],
      outputs: [],
      extra_signatories: [owner],
    },
    Withdraw,
  )
}

test fg_withdraw_with_nothing_advanced_unsigned_refused() {
  !spend(
    Transaction {
      ..transaction.placeholder,
      inputs: [guardian_input(loan_id, 0, own_ref())],
      outputs: [],
      extra_signatories: [],
    },
    Withdraw,
  )
}

test fg_no_datum_refused() fail {
  fluid_guardian.fluid_guardian.spend(
    loan_policy,
    bond_policy,
    keeper,
    reserve(),
    fee_bps,
    min_heal,
    max_heal,
    max_advance,
    None,
    Withdraw,
    own_ref(),
    withdraw_tx([], [owner]),
  )
}
