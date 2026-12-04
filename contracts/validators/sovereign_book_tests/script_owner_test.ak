//// Generation 3: a script owns an offer. It approves a Cancel or a Reprice by
//// its own withdrawal, whatever else the transaction withdraws; a sale fills
//// its offer without it; and every return to it, the Book's and the
//// position's, is tagged with the offer the return answers. Every transaction
//// here reaches the validators as built, so an owner is exactly the Data a
//// test writes.

use aegis/sovereign_book/datums.{BookRedeemer, Cancel, Reprice, Withdraw}
use aegis/sovereign_book/g3.{G3LegDatum, G3OfferDatum}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/sovereign_book.{
  LegSpec, agent, barrier_sale, book_tx, c_leg_input, cancel_redeemer, cancel_tx,
  expire_redeemer, expire_tx, foreign_script, input_at, leg_datum, legs_of,
  offer, offer_output, offer_ref, output_at, owner_of, refund_of, return_output,
  sale_tx, set_input, set_output, slice, slice_premium, stake_of, underwrite,
  withdrawal,
} as sb
use aegis/test_helpers/sovereign_book_g3 as tg
use aiken/builtin
use aiken/cbor
use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Address, Credential, Inline, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{
  Datum, InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use sovereign_book.{book_params, quorum_signers}
use sovereign_book_g3.{book_spend}
use sovereign_position_g3.{params, spend_as_built}

const vault: ByteArray =
  #"5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c"

/// Offer 0 of the generation-2 fixture, held by `owner`.
fn offer_of(owner: Credential) -> G3OfferDatum {
  let fixture: Data = offer(0)
  expect o: G3OfferDatum = tg.owned_datum(fixture)
  G3OfferDatum { ..o, owner }
}

fn leg_of(l: LegSpec, owner: Credential) -> G3LegDatum {
  let fixture: Data = leg_datum(l)
  expect leg: G3LegDatum = tg.owned_datum(fixture)
  G3LegDatum { ..leg, owner }
}

fn vault_offer() -> Data {
  let d: Data = offer_of(Script(vault))
  d
}

fn key_offer() -> Data {
  let d: Data = offer_of(VerificationKey(owner_of(0)))
  d
}

/// Where a return to the vault lands: the vault's payment credential under
/// the stake credential of the UTxO it answers.
fn vault_home(k: Int) -> Address {
  Address(Script(vault), Some(Inline(VerificationKey(stake_of(k)))))
}

fn withdrawing(tx: Transaction, by: List<Credential>) -> Transaction {
  Transaction { ..tx, withdrawals: list.map(by, fn(c) { Pair(c, 0) }) }
}

fn run_book(
  tx: Transaction,
  datum: Data,
  r: BookRedeemer,
  own_ref: OutputReference,
) -> Bool {
  book_spend(book_params(), Some(datum), r, own_ref, tx)
}

// --- Cancel ----------------------------------------------------------------

fn cancels(datum: Data, by: List<Credential>, signers: List<ByteArray>) -> Bool {
  run_book(
    withdrawing(book_tx(0, datum, [], signers), by),
    datum,
    Cancel,
    offer_ref(0),
  )
}

fn vault_cancels(by: List<Credential>, signers: List<ByteArray>) -> Bool {
  cancels(vault_offer(), by, signers)
}

test sv_book_cancel_script_owner_with_its_withdrawal_admitted() {
  vault_cancels([Script(vault)], [])
}

test sv_book_cancel_script_owner_without_its_withdrawal_rejected() {
  !vault_cancels([], [agent(), tf.attacker_pkh])
}

test sv_book_cancel_script_owner_signed_by_its_hash_as_a_key_rejected() {
  !vault_cancels([], [vault])
}

test sv_book_cancel_script_owner_with_a_foreign_withdrawal_alone_rejected() {
  !vault_cancels([Script(foreign_script)], [])
}

test sv_book_cancel_script_owner_with_a_key_withdrawal_of_its_hash_rejected() {
  !vault_cancels([VerificationKey(vault)], [])
}

test sv_book_cancel_script_owner_with_a_foreign_withdrawal_after_its_own_admitted() {
  vault_cancels([Script(vault), Script(foreign_script)], [])
}

test sv_book_cancel_script_owner_with_a_foreign_withdrawal_before_its_own_admitted() {
  vault_cancels([Script(foreign_script), Script(vault)], [])
}

test sv_book_cancel_script_owner_with_a_key_withdrawal_beside_its_own_admitted() {
  vault_cancels([VerificationKey(tf.attacker_pkh), Script(vault)], [])
}

/// The owner's withdrawal approves whatever else the transaction withdraws,
/// and nothing else the transaction withdraws approves for it.
test sv_book_cancel_script_owner_beside_unrelated_withdrawals_needs_its_own() {
  let unrelated = [
    Script(foreign_script),
    VerificationKey(tf.attacker_pkh),
    Script(tg.liqwid_hash),
  ]
  and {
    vault_cancels(list.concat(unrelated, [Script(vault)]), []),
    vault_cancels([Script(vault), ..unrelated], []),
    !vault_cancels(unrelated, []),
    !vault_cancels(unrelated, [vault, agent()]),
  }
}

test sv_book_cancel_script_owner_with_another_script_owner_s_withdrawal_rejected() {
  !vault_cancels(
    [Script(bytearray.drop(bytearray.concat(vault, #"5d"), 1))],
    [],
  )
}

test sv_book_cancel_key_owner_by_its_signature_admitted() {
  cancels(key_offer(), [], [owner_of(0)])
}

/// A key owner's Cancel is the owner's signature, whatever the transaction
/// withdraws.
test sv_book_cancel_key_owner_beside_a_foreign_withdrawal_admitted() {
  cancels(key_offer(), [Script(foreign_script)], [owner_of(0)])
}

test sv_book_cancel_key_owner_by_a_withdrawal_of_its_hash_rejected() {
  !cancels(key_offer(), [VerificationKey(owner_of(0))], [])
}

// --- Reprice ---------------------------------------------------------------

fn priced(load_bps: Int, owner: Credential) -> G3OfferDatum {
  G3OfferDatum { ..offer_of(owner), load_bps }
}

fn vault_reprices_to(
  new: G3OfferDatum,
  by: List<Credential>,
  signers: List<ByteArray>,
) -> Bool {
  let old: Data = priced(100, Script(vault))
  let parked = Output { ..offer_output(0, offer(0)), datum: InlineDatum(new) }
  run_book(
    withdrawing(book_tx(0, old, [parked], signers), by),
    old,
    Reprice { at: 0 },
    offer_ref(0),
  )
}

fn dearer() -> G3OfferDatum {
  priced(150, Script(vault))
}

test sv_book_reprice_script_owner_with_its_withdrawal_admitted() {
  vault_reprices_to(dearer(), [Script(vault)], [])
}

test sv_book_reprice_script_owner_without_its_withdrawal_rejected() {
  !vault_reprices_to(dearer(), [], [tf.attacker_pkh])
}

test sv_book_reprice_script_owner_with_a_second_foreign_withdrawal_admitted() {
  vault_reprices_to(dearer(), [Script(foreign_script), Script(vault)], [])
}

test sv_book_reprice_script_owner_with_a_foreign_withdrawal_alone_rejected() {
  !vault_reprices_to(dearer(), [Script(foreign_script)], [])
}

test sv_book_reprice_script_owner_by_its_agent_admitted() {
  vault_reprices_to(dearer(), [], [agent()])
}

test sv_book_reprice_script_owner_to_the_key_of_its_hash_rejected() {
  !vault_reprices_to(priced(150, VerificationKey(vault)), [Script(vault)], [])
}

// --- Withdraw --------------------------------------------------------------

fn vault_withdrawal(tag: Datum) -> Output {
  Output { ..withdrawal(0), address: vault_home(0), datum: tag }
}

fn sends_home(tx: Transaction) -> Bool {
  run_book(tx, vault_offer(), Withdraw { return_at: 0 }, offer_ref(0))
}

fn agent_sends_home(back: Output) -> Bool {
  sends_home(book_tx(0, vault_offer(), [back], [agent()]))
}

test sv_book_withdraw_script_owner_home_tagged_admitted() {
  agent_sends_home(vault_withdrawal(InlineDatum(offer_ref(0))))
}

test sv_book_withdraw_script_owner_home_untagged_rejected() {
  !agent_sends_home(vault_withdrawal(NoDatum))
}

test sv_book_withdraw_script_owner_home_tagged_with_another_offer_rejected() {
  !agent_sends_home(vault_withdrawal(InlineDatum(offer_ref(1))))
}

test sv_book_withdraw_script_owner_to_the_key_of_its_hash_rejected() {
  !agent_sends_home(withdrawal(0))
}

test sv_book_withdraw_script_owner_to_the_key_address_of_its_hash_rejected() {
  !agent_sends_home(
    Output {
      ..withdrawal(0),
      address: Address(
        VerificationKey(vault),
        Some(Inline(VerificationKey(stake_of(0)))),
      ),
    },
  )
}

fn quorum_sends_home(by: List<Credential>) -> Bool {
  sends_home(
    withdrawing(
      book_tx(
        0,
        vault_offer(),
        [vault_withdrawal(InlineDatum(offer_ref(0)))],
        quorum_signers(),
      ),
      by,
    ),
  )
}

test sv_book_quorum_withdraw_script_owner_home_admitted() {
  quorum_sends_home([])
}

/// The quorum's body carries no withdrawal, the owner's included: the owner
/// does not act in an evacuation.
test sv_book_quorum_withdraw_script_owner_beside_its_withdrawal_rejected() {
  !quorum_sends_home([Script(vault)])
}

// --- a sale ----------------------------------------------------------------

fn with_owner(datum: Data, owner: Data) -> Data {
  let record = builtin.un_constr_data(datum)
  builtin.constr_data(record.1st, [owner, ..builtin.tail_list(record.2nd)])
}

/// The one-leg Barrier sale as generation 3 reads it, the owner of its offer
/// and its continuation rewritten as `owner` and its leg re-written as `leg`;
/// inputs are Head 0 and the offer 1, outputs Head 0, P-leg 1, leg 2,
/// continuation 3.
fn sale_with(owner: Data, leg: Data) -> Bool {
  let s = barrier_sale(1)
  let r = underwrite(s)
  let tx = tg.owned(sale_tx(s))
  let offer_in = input_at(tx, 1)
  let offer_datum = InlineDatum(with_owner(key_offer(), owner))
  let tx = set_input(
    tx,
    1,
    Input {
      ..offer_in,
      output: Output { ..offer_in.output, datum: offer_datum },
    },
  )
  let tx = set_output(
    tx,
    2,
    Output { ..output_at(tx, 2), datum: InlineDatum(leg) },
  )
  let tx = set_output(tx, 3, Output { ..output_at(tx, 3), datum: offer_datum })
  spend_as_built(params(), r, sb.head_ref(), tg.lift(tx, r))
}

fn default_leg() -> Data {
  let d: Data = leg_of(
    LegSpec(0, slice, slice_premium),
    VerificationKey(owner_of(0)),
  )
  d
}

fn sale_owned_by(owner: Credential, leg_owner: Credential) -> Bool {
  sale_with(owner, leg_of(LegSpec(0, slice, slice_premium), leg_owner))
}

/// The offer's owner and the leg's owner both rewritten as `owner`, whatever
/// Data that is.
fn sale_owned_by_data(owner: Data) -> Bool {
  sale_with(owner, with_owner(default_leg(), owner))
}

/// A sale never runs the owner: an offer naming a script fills with no
/// withdrawal of that script in the transaction.
test sv_sale_script_owner_fills_without_its_approval_admitted() {
  sale_owned_by(Script(vault), Script(vault))
}

test sv_sale_key_owner_fills_admitted() {
  sale_owned_by(VerificationKey(owner_of(0)), VerificationKey(owner_of(0)))
}

test sv_sale_script_owner_leg_naming_the_key_of_its_hash_rejected() {
  !sale_owned_by(Script(vault), VerificationKey(vault))
}

test sv_sale_key_owner_leg_naming_the_script_of_its_hash_rejected() {
  !sale_owned_by(VerificationKey(owner_of(0)), Script(owner_of(0)))
}

/// The leg's source is the tag its return will carry, so it is the offer
/// filled and no other.
test sv_sale_script_owner_leg_naming_another_source_rejected() {
  !sale_with(
    Script(vault),
    G3LegDatum {
      ..leg_of(LegSpec(0, slice, slice_premium), Script(vault)),
      source: offer_ref(1),
    },
  )
}

test sv_sale_script_owner_hash_of_29_bytes_rejected() {
  let long = Script(bytearray.concat(vault, #"5c"))
  !sale_owned_by(long, long)
}

test sv_sale_script_owner_hash_of_27_bytes_rejected() {
  let short = Script(bytearray.drop(vault, 1))
  !sale_owned_by(short, short)
}

test sv_sale_key_owner_hash_of_29_bytes_rejected() {
  let long = VerificationKey(bytearray.concat(vault, #"5c"))
  !sale_owned_by(long, long)
}

test sv_sale_owner_rewritten_as_itself_admitted() {
  sale_owned_by_data(VerificationKey(owner_of(0)))
}

test sv_sale_owner_rewritten_as_a_script_admitted() {
  sale_owned_by_data(Script(vault))
}

test sv_sale_owner_of_a_third_kind_rejected() fail {
  sale_owned_by_data(builtin.constr_data(2, [builtin.b_data(vault)]))
}

/// Generation 2's owner, a bare key hash, is no owner here.
test sv_sale_owner_a_bare_hash_rejected() fail {
  sale_owned_by_data(builtin.b_data(vault))
}

test sv_sale_owner_with_two_fields_rejected() fail {
  sale_owned_by_data(
    builtin.constr_data(0, [builtin.b_data(vault), builtin.b_data(#"")]),
  )
}

/// 27 bytes and an integer serialise as long as one 28-byte hash.
test sv_sale_owner_with_a_short_hash_and_a_second_field_rejected() fail {
  sale_owned_by_data(
    builtin.constr_data(
      1,
      [builtin.b_data(bytearray.drop(vault, 1)), builtin.i_data(1)],
    ),
  )
}

test sv_sale_owner_with_no_field_rejected() fail {
  sale_owned_by_data(builtin.constr_data(0, []))
}

test sv_sale_owner_holding_an_integer_rejected() fail {
  sale_owned_by_data(builtin.constr_data(1, [builtin.i_data(28)]))
}

test sv_sale_owner_serialises_to_34_bytes_only_at_28() {
  let sized = fn(c: Credential) {
    builtin.length_of_bytearray(cbor.serialise(c))
  }
  and {
    sized(Script(vault)) == 34,
    sized(VerificationKey(vault)) == 34,
    sized(Script(bytearray.drop(vault, 1))) == 33,
    sized(Script(bytearray.concat(vault, #"5c"))) == 35,
    sized(VerificationKey(#"")) == 5,
  }
}

// --- the position's returns ------------------------------------------------

fn settles(tx: Transaction, r) -> Bool {
  spend_as_built(params(), r, sb.p_leg_ref(), tx)
}

fn vault_leg(l: LegSpec) -> Input {
  let i = c_leg_input(l)
  Input {
    ..i,
    output: Output { ..i.output, datum: InlineDatum(leg_of(l, Script(vault))) },
  }
}

fn vault_return(k: Int, lovelace: Int, tag: Datum) -> Output {
  Output {
    address: vault_home(k),
    value: assets.from_lovelace(lovelace),
    datum: tag,
    reference_script: None,
  }
}

/// Two legs the vault owns, expired, each returned by `outputs`.
fn vault_expires(outputs: List<Output>) -> Bool {
  let legs = legs_of(2)
  let tx = expire_tx(legs)
  settles(
    Transaction {
      ..tx,
      inputs: [input_at(tx, 0), ..list.map(legs, vault_leg)],
      outputs,
    },
    expire_redeemer(),
  )
}

fn tagged(k: Int) -> Datum {
  InlineDatum(offer_ref(k))
}

test sv_settle_expire_script_owner_returns_tagged_admitted() {
  vault_expires(
    [vault_return(0, slice, tagged(0)), vault_return(1, slice, tagged(1))],
  )
}

test sv_settle_expire_script_owner_return_untagged_rejected() {
  !vault_expires(
    [vault_return(0, slice, tagged(0)), vault_return(1, slice, NoDatum)],
  )
}

test sv_settle_expire_script_owner_first_return_untagged_rejected() {
  !vault_expires(
    [vault_return(0, slice, NoDatum), vault_return(1, slice, tagged(1))],
  )
}

test sv_settle_expire_script_owner_return_tagged_with_another_offer_rejected() {
  !vault_expires(
    [vault_return(0, slice, tagged(0)), vault_return(1, slice, tagged(7))],
  )
}

test sv_settle_expire_script_owner_return_tagged_with_the_leg_rejected() {
  !vault_expires(
    [
      vault_return(0, slice, tagged(0)),
      vault_return(1, slice, InlineDatum(sb.c_leg_ref(1))),
    ],
  )
}

/// Both returns carry one offer's tag: the second names an offer it does not
/// answer.
test sv_settle_expire_script_owner_two_returns_one_tag_rejected() {
  !vault_expires(
    [vault_return(0, slice, tagged(0)), vault_return(1, slice, tagged(0))],
  )
}

test sv_settle_expire_script_owner_returns_with_tags_swapped_rejected() {
  !vault_expires(
    [vault_return(0, slice, tagged(1)), vault_return(1, slice, tagged(0))],
  )
}

test sv_settle_expire_script_owner_return_to_the_key_of_its_hash_rejected() {
  !vault_expires(
    [
      vault_return(0, slice, tagged(0)),
      Output {
        ..vault_return(1, slice, tagged(1)),
        address: Address(
          VerificationKey(vault),
          Some(Inline(VerificationKey(stake_of(1)))),
        ),
      },
    ],
  )
}

test sv_settle_expire_script_owner_return_under_another_stake_rejected() {
  !vault_expires(
    [
      vault_return(0, slice, tagged(0)),
      Output { ..vault_return(1, slice, tagged(1)), address: vault_home(0) },
    ],
  )
}

test sv_settle_expire_script_owner_return_unstaked_rejected() {
  !vault_expires(
    [
      vault_return(0, slice, tagged(0)),
      Output {
        ..vault_return(1, slice, tagged(1)),
        address: Address(Script(vault), None),
      },
    ],
  )
}

/// A key owner's return is held to no datum.
test sv_settle_expire_key_owner_returns_untagged_admitted() {
  settles(tg.owned(expire_tx(legs_of(2))), expire_redeemer())
}

test sv_settle_expire_key_owner_return_carrying_a_datum_admitted() {
  let tx = tg.owned(expire_tx(legs_of(2)))
  settles(
    set_output(tx, 1, Output { ..return_output(1, slice), datum: tagged(7) }),
    expire_redeemer(),
  )
}

/// The insured's cancel of two legs the vault owns: the refund at output 0,
/// each leg's rest returned by `returns`.
fn vault_cancel_returns(returns: List<Output>) -> Bool {
  let legs = legs_of(2)
  let tx = cancel_tx(legs)
  settles(
    Transaction {
      ..tx,
      inputs: [input_at(tx, 0), ..list.map(legs, vault_leg)],
      outputs: [output_at(tx, 0), ..returns],
    },
    cancel_redeemer(),
  )
}

const rest: Int = slice - refund_of(slice_premium)

test sv_settle_cancel_script_owner_returns_tagged_admitted() {
  vault_cancel_returns(
    [vault_return(0, rest, tagged(0)), vault_return(1, rest, tagged(1))],
  )
}

test sv_settle_cancel_script_owner_return_untagged_rejected() {
  !vault_cancel_returns(
    [vault_return(0, rest, tagged(0)), vault_return(1, rest, NoDatum)],
  )
}

test sv_settle_cancel_script_owner_return_tagged_with_another_offer_rejected() {
  !vault_cancel_returns(
    [vault_return(0, rest, tagged(1)), vault_return(1, rest, tagged(1))],
  )
}
