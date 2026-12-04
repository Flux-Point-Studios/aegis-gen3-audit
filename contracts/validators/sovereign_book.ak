//// Generation-2 sovereign book: standing offers. Its protection against a buyer
//// is the Head's walk, which judges every offer a sale spends; spending an offer
//// under Fill proves only that a Head is spent beside it.

use aegis/sovereign_book/datums.{
  BookRedeemer, Cancel, Fill, OfferDatum, OfferView, Reprice, Withdraw,
}
use aegis/sovereign_book/book.{BookParams, bits_within, is_key, quorum_body_ok}
use aegis/sovereign_book/multisig.{quorum_signs}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/sovereign_book.{
  Sale, ada, agent, barrier_sale, book_hash, book_tx, btc, capital,
  evac_allowance, foreign_script, head_input, head_output, offer, offer_input,
  offer_output, offer_ref, owner_of, quorum_key, repriced, sale_tx, set_input,
  withdrawal,
} as sb
use aegis/types.{VerificationKeyHash}
use aiken/builtin
use aiken/cbor
use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{blake2b_256}
use cardano/address.{Address, Inline, Pointer, Script, VerificationKey}
use cardano/assets
use cardano/certificate.{DelegateBlockProduction, DelegateCredential}
use cardano/governance.{
  ConstitutionalCommitteeMember, GovernanceActionId, NicePoll, ProposalProcedure,
  Yes,
}
use cardano/script_context.{ScriptContext, Withdrawing}
use cardano/transaction.{
  DatumHash, InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}

validator sovereign_book(
  beacon_policy: ByteArray,
  beacon_name: ByteArray,
  quorum: List<VerificationKeyHash>,
  quorum_m: Int,
  evac_allowance: Int,
) {
  spend(
    datum: Option<Data>,
    redeemer: BookRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    book_spend(
      BookParams {
        beacon_policy,
        beacon_name,
        quorum,
        quorum_m,
        evac_allowance,
      },
      datum,
      redeemer,
      own_ref,
      self,
    )
  }

  else(_) {
    fail
  }
}

pub fn book_spend(
  p: BookParams,
  datum: Option<Data>,
  redeemer: BookRedeemer,
  own_ref: OutputReference,
  self: Transaction,
) -> Bool {
  let beacon_policy = p.beacon_policy
  let beacon_name = p.beacon_name
  let quorum = p.quorum
  let quorum_m = p.quorum_m
  let evac_allowance = p.evac_allowance
  when redeemer is {
    Fill { head_at } -> {
      expect Some(head) = list.at(self.inputs, head_at)
      expect Some(raw) = datum
      let rest = builtin.tail_list(builtin.un_constr_data(raw).2nd)
      let approval = builtin.un_constr_data(
        builtin.head_list(builtin.tail_list(rest)),
      ).1st == 1
      let approved = if approval {
        expect agent: Option<VerificationKeyHash> = builtin.head_list(rest)
        when agent is {
          Some(a) -> list.has(self.extra_signatories, a)
          None -> False
        }
      } else {
        True
      }
      and {
        assets.quantity_of(head.output.value, beacon_policy, beacon_name) == 1,
        when head.output.address.payment_credential is {
          Script(_) -> True
          VerificationKey(_) -> False
        },
        head.output.datum == NoDatum,
        approved,
      }
    }
    // Cancel and Withdraw read the offer as the walk does, feeds left as
    // Data, so no offer the walk admits is one they cannot decode.
    Cancel -> {
      expect Some(raw) = datum
      expect offer: OfferView = raw
      list.has(self.extra_signatories, offer.owner)
    }
    // The agent's and the quorum's only power: send the offer home. Both arms
    // share this return, tagged with the offer's out-ref, so one output
    // answers one offer. The agent returns the whole value; the quorum's
    // return may be short by the evacuation allowance, which pays the
    // batch's fee, and never by a token. A body the agent signs is held to
    // the agent's rule whoever else signs it.
    Withdraw { return_at } -> {
      expect Some(raw) = datum
      expect offer: OfferView = raw
      expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
      expect Some(back) = list.at(self.outputs, return_at)
      let own_cred = own_input.output.address.payment_credential
      let by_agent = when offer.manager is {
        Some(manager) -> list.has(self.extra_signatories, manager)
        None -> False
      }
      let allowance = if by_agent {
        0
      } else {
        evac_allowance
      }
      and {
        // A foreign script beside the return could count it as its own
        // payment: the deployed pooled vault's Claim sums a key address's
        // outputs whatever their datum. Every script input is the book's.
        list.all(
          self.inputs,
          fn(i) {
            or {
              i.output.address.payment_credential == own_cred,
              is_key(i.output.address.payment_credential),
            }
          },
        ),
        by_agent || and {
          quorum_signs(quorum, quorum_m, self.extra_signatories),
          quorum_body_ok(self, quorum),
        },
        back.address == Address(
          VerificationKey(offer.owner),
          own_input.output.address.stake_credential,
        ),
        back.datum == InlineDatum(own_ref),
        assets.lovelace_of(back.value) + allowance >= assets.lovelace_of(
          own_input.output.value,
        ),
        assets.without_lovelace(back.value) == assets.without_lovelace(
          own_input.output.value,
        ),
      }
    }
    // The owner or the agent re-parks the whole offer at its own address
    // under a datum that only narrows what the offer sells.
    Reprice { at } -> {
      expect Some(raw) = datum
      expect old: OfferView = raw
      expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
      expect Some(next) = list.at(self.outputs, at)
      expect InlineDatum(next_raw) = next.datum
      expect new: OfferDatum = next_raw
      let own_addr = own_input.output.address
      let old_feeds = builtin.un_list_data(old.feeds)
      and {
        or {
          list.has(self.extra_signatories, old.owner),
          when old.manager is {
            Some(m) -> list.has(self.extra_signatories, m)
            None -> False
          },
        },
        list.count(
          self.inputs,
          fn(i) {
            i.output.address.payment_credential == own_addr.payment_credential
          },
        ) == 1,
        next.address == own_addr,
        when own_addr.stake_credential is {
          Some(Inline(_)) -> True
          _ -> False
        },
        assets.lovelace_of(next.value) >= assets.lovelace_of(
          own_input.output.value,
        ),
        assets.without_lovelace(next.value) == assets.without_lovelace(
          own_input.output.value,
        ),
        next.reference_script == None,
        new.owner == old.owner,
        new.manager == old.manager,
        new.approval == old.approval,
        new.sheet == old.sheet,
        new.load_bps >= old.load_bps,
        new.expires_at <= old.expires_at,
        new.min_depth_bps >= old.min_depth_bps,
        new.max_depth_bps <= old.max_depth_bps,
        new.min_term_ms >= old.min_term_ms,
        new.max_term_ms <= old.max_term_ms,
        new.min_fill >= old.min_fill,
        new.max_fill <= old.max_fill,
        new.feeds != [],
        list.all(new.feeds, fn(f) { list.has(old_feeds, builtin.b_data(f)) }),
        new.classes > 0,
        bits_within(new.classes, old.classes),
      }
    }
  }
}

test sv_book_fill_through_the_validator_admitted() {
  let d: Data = sb.offer(0)
  sovereign_book.spend(
    sb.beacon_policy,
    sb.beacon_name,
    sb.quorum(),
    sb.quorum_m,
    sb.evac_allowance,
    Some(d),
    Fill { head_at: 0 },
    sb.offer_ref(0),
    sb.sale_tx(sb.barrier_sale(1)),
  )
}

/// The book run for any purpose but spend, here as a withdraw script.
test sv_book_under_another_purpose_rejected() fail {
  let r: Data = 0
  sovereign_book.else(
    sb.beacon_policy,
    sb.beacon_name,
    sb.quorum(),
    sb.quorum_m,
    sb.evac_allowance,
    ScriptContext {
      transaction: sb.sale_tx(sb.barrier_sale(1)),
      redeemer: r,
      info: Withdrawing(Script(sb.book_hash)),
    },
  )
}

pub fn book_params() -> BookParams {
  BookParams {
    beacon_policy: sb.beacon_policy,
    beacon_name: sb.beacon_name,
    quorum: sb.quorum(),
    quorum_m: sb.quorum_m,
    evac_allowance: sb.evac_allowance,
  }
}

pub fn run_book(
  tx: Transaction,
  datum: Data,
  r: BookRedeemer,
  own_ref: OutputReference,
) -> Bool {
  book_spend(book_params(), Some(datum), r, own_ref, tx)
}

/// A Book generation's verdict on a generation-2 offer, redeemer and transaction.
pub type Book =
  fn(Transaction, Data, BookRedeemer, OutputReference) -> Bool

/// The sale's Fill of offer k.
pub fn fills(book: Book, tx: Transaction, k: Int, o: OfferDatum) -> Bool {
  book(tx, o, Fill { head_at: 0 }, sb.offer_ref(k))
}

// --- Fill ------------------------------------------------------------------------

fn approval_offer() -> OfferDatum {
  OfferDatum { ..offer(0), approval: True }
}

fn approval_sale_tx(signers: List<ByteArray>) -> Transaction {
  let s = barrier_sale(1)
  Transaction {
    ..sale_tx(Sale { ..s, offers: [approval_offer()] }),
    extra_signatories: signers,
  }
}

pub fn case_approval_fill_with_the_agent_admitted(book: Book) -> Bool {
  fills(book, approval_sale_tx([tf.insured_pkh, agent()]), 0, approval_offer())
}

test sv_book_approval_fill_with_the_agent_admitted() {
  case_approval_fill_with_the_agent_admitted(run_book)
}

pub fn case_approval_fill_without_the_agent_rejected(book: Book) -> Bool {
  fills(book, approval_sale_tx([tf.insured_pkh]), 0, approval_offer())
}

test sv_book_approval_fill_without_the_agent_rejected() {
  !case_approval_fill_without_the_agent_rejected(run_book)
}

pub fn case_fill_beside_the_head_admitted(book: Book) -> Bool {
  let tx = sale_tx(barrier_sale(1))
  fills(book, set_input(tx, 0, head_input()), 0, offer(0))
}

test sv_book_fill_beside_the_head_admitted() {
  case_fill_beside_the_head_admitted(run_book)
}

pub fn case_fill_without_the_head_rejected(book: Book) -> Bool {
  let tx = sale_tx(barrier_sale(1))
  let plain = tf.make_input(
    tf.tx_id_one,
    0,
    tf.script_addr(sb.position_hash),
    assets.from_lovelace(2_000_000),
    NoDatum,
  )
  fills(book, set_input(tx, 0, plain), 0, offer(0))
}

test sv_book_fill_without_the_head_rejected() {
  !case_fill_without_the_head_rejected(run_book)
}

pub fn case_fill_with_a_head_at_a_key_address_rejected(book: Book) -> Bool {
  let tx = sale_tx(barrier_sale(1))
  let keyed = Input {
    ..head_input(),
    output: Output { ..head_output(), address: tf.pkh_addr(tf.attacker_pkh) },
  }
  fills(book, set_input(tx, 0, keyed), 0, offer(0))
}

test sv_book_fill_with_a_head_at_a_key_address_rejected() {
  !case_fill_with_a_head_at_a_key_address_rejected(run_book)
}

pub fn case_fill_with_a_head_carrying_a_datum_rejected(book: Book) -> Bool {
  let tx = sale_tx(barrier_sale(1))
  let dated = Input {
    ..head_input(),
    output: Output { ..head_output(), datum: InlineDatum(0) },
  }
  fills(book, set_input(tx, 0, dated), 0, offer(0))
}

test sv_book_fill_with_a_head_carrying_a_datum_rejected() {
  !case_fill_with_a_head_carrying_a_datum_rejected(run_book)
}

// --- Cancel ---------------------------------------------------------------------------

/// Offer 0 with feeds [ADA, 5]: the walk admits it, and the second entry is
/// no feed's bytes.
pub fn non_bytes_offer() -> Data {
  let feeds: Data = [builtin.b_data(ada()), builtin.i_data(5)]
  let view: Data = OfferView {
    owner: owner_of(0),
    manager: Some(agent()),
    approval: False,
    feeds,
    classes: 1,
    sheet: blake2b_256(sb.sheet()),
    load_bps: 0,
    min_depth_bps: 1500,
    max_depth_bps: 6000,
    min_term_ms: 7 * 86_400_000,
    max_term_ms: 45 * 86_400_000,
    min_fill: 10_000_000,
    max_fill: 50_000_000,
    expires_at: 1_700_200_000_000,
  }
  view
}

fn default_offer() -> Data {
  let d: Data = offer(0)
  d
}

pub fn cancels(book: Book, datum: Data, signers: List<ByteArray>) -> Bool {
  book(book_tx(0, datum, [], signers), datum, Cancel, offer_ref(0))
}

pub fn case_cancel_by_the_owner_admitted(book: Book) -> Bool {
  cancels(book, default_offer(), [owner_of(0)])
}

test sv_book_cancel_by_the_owner_admitted() {
  case_cancel_by_the_owner_admitted(run_book)
}

pub fn case_cancel_without_the_owner_rejected(book: Book) -> Bool {
  cancels(book, default_offer(), [agent(), tf.attacker_pkh])
}

test sv_book_cancel_without_the_owner_rejected() {
  !case_cancel_without_the_owner_rejected(run_book)
}

pub fn case_cancel_offer_with_a_non_bytes_feed_admitted(book: Book) -> Bool {
  cancels(book, non_bytes_offer(), [owner_of(0)])
}

test sv_book_cancel_offer_with_a_non_bytes_feed_admitted() {
  case_cancel_offer_with_a_non_bytes_feed_admitted(run_book)
}

// --- Withdraw -------------------------------------------------------------------------

pub fn withdraws(
  book: Book,
  tx: Transaction,
  datum: Data,
  k: Int,
  return_at: Int,
) -> Bool {
  book(tx, datum, Withdraw { return_at }, offer_ref(k))
}

fn agent_withdraw(book: Book, outputs: List<Output>) -> Bool {
  withdraws(
    book,
    book_tx(0, default_offer(), outputs, [agent()]),
    default_offer(),
    0,
    0,
  )
}

pub fn case_withdraw_whole_value_admitted(book: Book) -> Bool {
  let tokens = assets.from_asset(foreign_script, #"01", 7)
  let tx = book_tx(
    0,
    default_offer(),
    [
      Output {
        ..withdrawal(0),
        value: assets.merge(withdrawal(0).value, tokens),
      },
    ],
    [agent()],
  )
  let offer_in = sb.input_at(tx, 0)
  let tx = set_input(
    tx,
    0,
    Input {
      ..offer_in,
      output: Output {
        ..offer_in.output,
        value: assets.merge(offer_in.output.value, tokens),
      },
    },
  )
  withdraws(book, tx, default_offer(), 0, 0)
}

test sv_book_withdraw_whole_value_admitted() {
  case_withdraw_whole_value_admitted(run_book)
}

pub fn case_withdraw_diverting_tokens_rejected(book: Book) -> Bool {
  let tokens = assets.from_asset(foreign_script, #"01", 7)
  let tx = book_tx(
    0,
    default_offer(),
    [withdrawal(0), tf.pkh_output(agent(), 2_000_000)],
    [agent()],
  )
  let offer_in = sb.input_at(tx, 0)
  let tx = set_input(
    tx,
    0,
    Input {
      ..offer_in,
      output: Output {
        ..offer_in.output,
        value: assets.merge(offer_in.output.value, tokens),
      },
    },
  )
  withdraws(book, tx, default_offer(), 0, 0)
}

test sv_book_withdraw_diverting_tokens_rejected() {
  !case_withdraw_diverting_tokens_rejected(run_book)
}

pub fn case_withdraw_elsewhere_rejected(book: Book) -> Bool {
  agent_withdraw(
    book,
    [Output { ..withdrawal(0), address: tf.pkh_addr(agent()) }],
  )
}

test sv_book_withdraw_elsewhere_rejected() {
  !case_withdraw_elsewhere_rejected(run_book)
}

pub fn case_withdraw_value_reduced_rejected(book: Book) -> Bool {
  agent_withdraw(
    book,
    [Output { ..withdrawal(0), value: assets.from_lovelace(capital - 1) }],
  )
}

test sv_book_withdraw_value_reduced_rejected() {
  !case_withdraw_value_reduced_rejected(run_book)
}

pub fn case_withdraw_offer_with_a_non_bytes_feed_admitted(book: Book) -> Bool {
  withdraws(
    book,
    book_tx(0, non_bytes_offer(), [withdrawal(0)], [agent()]),
    non_bytes_offer(),
    0,
    0,
  )
}

test sv_book_withdraw_offer_with_a_non_bytes_feed_admitted() {
  case_withdraw_offer_with_a_non_bytes_feed_admitted(run_book)
}

pub fn case_withdraw_without_the_agent_or_quorum_rejected(book: Book) -> Bool {
  withdraws(
    book,
    book_tx(
      0,
      default_offer(),
      [withdrawal(0)],
      [tf.attacker_pkh, quorum_key(0)],
    ),
    default_offer(),
    0,
    0,
  )
}

test sv_book_withdraw_without_the_agent_or_quorum_rejected() {
  !case_withdraw_without_the_agent_or_quorum_rejected(run_book)
}

/// Offers 0 and 1 of one owner and one stake, spent together.
fn pair_tx(outputs: List<Output>, signers: List<ByteArray>) -> Transaction {
  let second: Data = OfferDatum { ..offer(1), owner: owner_of(0) }
  let tx = book_tx(0, default_offer(), outputs, signers)
  Transaction {
    ..tx,
    inputs: [
      sb.input_at(tx, 0),
      Input {
        output_reference: offer_ref(1),
        output: Output {
          ..offer_output(0, offer(0)),
          datum: InlineDatum(second),
        },
      },
    ],
  }
}

fn second_offer() -> Data {
  let d: Data = OfferDatum { ..offer(1), owner: owner_of(0) }
  d
}

pub fn case_withdraw_two_offers_one_return_rejected(book: Book) -> Bool {
  let tx = pair_tx(
    [Output { ..withdrawal(0), value: assets.from_lovelace(2 * capital) }],
    [agent()],
  )
  withdraws(book, tx, second_offer(), 1, 0)
}

test sv_book_withdraw_two_offers_one_return_rejected() {
  !case_withdraw_two_offers_one_return_rejected(run_book)
}

pub fn case_withdraw_each_offer_its_own_return_admitted(book: Book) -> Bool {
  let tx = pair_tx(
    [
      withdrawal(0),
      Output { ..withdrawal(0), datum: InlineDatum(offer_ref(1)) },
    ],
    [agent()],
  )
  and {
    withdraws(book, tx, default_offer(), 0, 0),
    withdraws(book, tx, second_offer(), 1, 1),
  }
}

test sv_book_withdraw_each_offer_its_own_return_admitted() {
  case_withdraw_each_offer_its_own_return_admitted(run_book)
}

// --- the quorum's Withdraw ---------------------------------------------------------------

pub fn quorum_signers() -> List<ByteArray> {
  [quorum_key(0), quorum_key(1)]
}

fn quorum_tx() -> Transaction {
  book_tx(0, default_offer(), [withdrawal(0)], quorum_signers())
}

fn quorum_withdraws(book: Book, tx: Transaction) -> Bool {
  withdraws(book, tx, default_offer(), 0, 0)
}

pub fn case_quorum_withdraw_agent_named_offer_admitted(book: Book) -> Bool {
  quorum_withdraws(book, quorum_tx())
}

test sv_book_quorum_withdraw_agent_named_offer_admitted() {
  case_quorum_withdraw_agent_named_offer_admitted(run_book)
}

pub fn case_quorum_withdraw_m_minus_one_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction { ..quorum_tx(), extra_signatories: [quorum_key(0)] },
  )
}

test sv_book_quorum_withdraw_m_minus_one_rejected() {
  !case_quorum_withdraw_m_minus_one_rejected(run_book)
}

pub fn case_quorum_withdraw_elsewhere_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      outputs: [Output { ..withdrawal(0), address: tf.pkh_addr(quorum_key(0)) }],
    },
  )
}

test sv_book_quorum_withdraw_elsewhere_rejected() {
  !case_quorum_withdraw_elsewhere_rejected(run_book)
}

/// Two ADA home and the rest to the builder's change.
pub fn case_quorum_withdraw_lovelace_reduced_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      outputs: [
        Output { ..withdrawal(0), value: assets.from_lovelace(2_000_000) },
        tf.pkh_output(tf.attacker_pkh, capital - 2_000_000),
      ],
    },
  )
}

test sv_book_quorum_withdraw_lovelace_reduced_rejected() {
  !case_quorum_withdraw_lovelace_reduced_rejected(run_book)
}

pub fn case_quorum_withdraw_offer_with_a_non_bytes_feed_admitted(
  book: Book,
) -> Bool {
  withdraws(
    book,
    book_tx(0, non_bytes_offer(), [withdrawal(0)], quorum_signers()),
    non_bytes_offer(),
    0,
    0,
  )
}

test sv_book_quorum_withdraw_offer_with_a_non_bytes_feed_admitted() {
  case_quorum_withdraw_offer_with_a_non_bytes_feed_admitted(run_book)
}

pub fn case_quorum_withdraw_two_offers_one_return_rejected(book: Book) -> Bool {
  let tx = pair_tx(
    [Output { ..withdrawal(0), value: assets.from_lovelace(2 * capital) }],
    quorum_signers(),
  )
  withdraws(book, tx, second_offer(), 1, 0)
}

test sv_book_quorum_withdraw_two_offers_one_return_rejected() {
  !case_quorum_withdraw_two_offers_one_return_rejected(run_book)
}

pub fn case_quorum_withdraw_each_offer_its_own_return_admitted(
  book: Book,
) -> Bool {
  let tx = pair_tx(
    [
      withdrawal(0),
      Output { ..withdrawal(0), datum: InlineDatum(offer_ref(1)) },
    ],
    quorum_signers(),
  )
  and {
    withdraws(book, tx, default_offer(), 0, 0),
    withdraws(book, tx, second_offer(), 1, 1),
  }
}

test sv_book_quorum_withdraw_each_offer_its_own_return_admitted() {
  case_quorum_withdraw_each_offer_its_own_return_admitted(run_book)
}

/// Five offers of five owners, each answered by its own return.
pub fn case_quorum_withdraw_batch_admitted(book: Book) -> Bool {
  let ks = list.range(0, 4)
  let tx = Transaction {
    ..tf.base_tx(),
    inputs: list.map(ks, fn(k) { offer_input(k, offer(k)) }),
    outputs: list.map(ks, withdrawal),
    extra_signatories: quorum_signers(),
  }
  list.all(
    ks,
    fn(k) {
      let d: Data = offer(k)
      withdraws(book, tx, d, k, k)
    },
  )
}

test sv_book_quorum_withdraw_batch_admitted() {
  case_quorum_withdraw_batch_admitted(run_book)
}

pub fn case_quorum_withdraw_with_a_foreign_script_input_rejected(
  book: Book,
) -> Bool {
  let tx = quorum_tx()
  let treasury = tf.make_input(
    tf.tx_id_one,
    3,
    tf.script_addr(foreign_script),
    assets.from_lovelace(900_000_000),
    NoDatum,
  )
  quorum_withdraws(
    book,
    Transaction { ..tx, inputs: list.concat(tx.inputs, [treasury]) },
  )
}

test sv_book_quorum_withdraw_with_a_foreign_script_input_rejected() {
  !case_quorum_withdraw_with_a_foreign_script_input_rejected(run_book)
}

pub fn case_quorum_withdraw_with_a_mint_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      mint: assets.from_asset(foreign_script, #"01", 1),
    },
  )
}

test sv_book_quorum_withdraw_with_a_mint_rejected() {
  !case_quorum_withdraw_with_a_mint_rejected(run_book)
}

pub fn case_quorum_withdraw_with_a_withdrawal_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      withdrawals: [Pair(Script(foreign_script), 0)],
    },
  )
}

test sv_book_quorum_withdraw_with_a_withdrawal_rejected() {
  !case_quorum_withdraw_with_a_withdrawal_rejected(run_book)
}

pub fn case_quorum_withdraw_with_a_foreign_signer_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      extra_signatories: [quorum_key(0), quorum_key(1), tf.attacker_pkh],
    },
  )
}

test sv_book_quorum_withdraw_with_a_foreign_signer_rejected() {
  !case_quorum_withdraw_with_a_foreign_signer_rejected(run_book)
}

pub fn case_quorum_withdraw_with_a_certificate_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      certificates: [
        DelegateCredential {
          credential: Script(foreign_script),
          delegate: DelegateBlockProduction { stake_pool: tf.attacker_pkh },
        },
      ],
    },
  )
}

test sv_book_quorum_withdraw_with_a_certificate_rejected() {
  !case_quorum_withdraw_with_a_certificate_rejected(run_book)
}

pub fn case_quorum_withdraw_with_a_vote_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      votes: [
        Pair(
          ConstitutionalCommitteeMember(Script(foreign_script)),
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
      ],
    },
  )
}

test sv_book_quorum_withdraw_with_a_vote_rejected() {
  !case_quorum_withdraw_with_a_vote_rejected(run_book)
}

pub fn case_quorum_withdraw_with_a_proposal_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction {
      ..quorum_tx(),
      proposal_procedures: [
        ProposalProcedure {
          deposit: 100_000_000_000,
          return_address: Script(foreign_script),
          governance_action: NicePoll,
        },
      ],
    },
  )
}

test sv_book_quorum_withdraw_with_a_proposal_rejected() {
  !case_quorum_withdraw_with_a_proposal_rejected(run_book)
}

pub fn case_quorum_withdraw_with_a_treasury_donation_rejected(
  book: Book,
) -> Bool {
  quorum_withdraws(
    book,
    Transaction { ..quorum_tx(), treasury_donation: Some(1_000_000) },
  )
}

test sv_book_quorum_withdraw_with_a_treasury_donation_rejected() {
  !case_quorum_withdraw_with_a_treasury_donation_rejected(run_book)
}

// --- Reprice --------------------------------------------------------------------------------

/// The offer a reprice starts from: loaded, with room to narrow every bound.
fn priced() -> OfferDatum {
  OfferDatum { ..offer(0), load_bps: 100, feeds: [ada(), btc()], classes: 3 }
}

fn reprices_to(book: Book, out: Output, signers: List<ByteArray>) -> Bool {
  let old: Data = priced()
  let tx = book_tx(0, old, [out], signers)
  book(tx, old, Reprice { at: 0 }, offer_ref(0))
}

fn reprice(book: Book, new: OfferDatum) -> Bool {
  reprices_to(book, repriced(0, new), [agent()])
}

pub fn case_reprice_raising_load_admitted(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), load_bps: 150 })
}

test sv_book_reprice_raising_load_admitted() {
  case_reprice_raising_load_admitted(run_book)
}

pub fn case_reprice_by_the_agent_admitted(book: Book) -> Bool {
  reprices_to(
    book,
    repriced(0, OfferDatum { ..priced(), load_bps: 150 }),
    [agent()],
  )
}

test sv_book_reprice_by_the_agent_admitted() {
  case_reprice_by_the_agent_admitted(run_book)
}

pub fn case_reprice_by_the_owner_admitted(book: Book) -> Bool {
  reprices_to(
    book,
    repriced(0, OfferDatum { ..priced(), load_bps: 150 }),
    [owner_of(0)],
  )
}

test sv_book_reprice_by_the_owner_admitted() {
  case_reprice_by_the_owner_admitted(run_book)
}

pub fn case_reprice_by_a_third_party_rejected(book: Book) -> Bool {
  reprices_to(
    book,
    repriced(0, OfferDatum { ..priced(), load_bps: 150 }),
    [tf.attacker_pkh],
  )
}

test sv_book_reprice_by_a_third_party_rejected() {
  !case_reprice_by_a_third_party_rejected(run_book)
}

pub fn case_reprice_narrowing_every_bound_admitted(book: Book) -> Bool {
  reprice(
    book,
    OfferDatum {
      ..priced(),
      load_bps: 200,
      expires_at: 1_700_150_000_000,
      min_depth_bps: 2000,
      max_depth_bps: 5500,
      min_term_ms: 10 * 86_400_000,
      max_term_ms: 40 * 86_400_000,
      min_fill: 15_000_000,
      max_fill: 45_000_000,
      feeds: [ada()],
      classes: 1,
    },
  )
}

test sv_book_reprice_narrowing_every_bound_admitted() {
  case_reprice_narrowing_every_bound_admitted(run_book)
}

pub fn case_reprice_lowering_load_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), load_bps: 50 })
}

test sv_book_reprice_lowering_load_rejected() {
  !case_reprice_lowering_load_rejected(run_book)
}

pub fn case_reprice_expiry_extended_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), expires_at: 1_700_200_000_001 })
}

test sv_book_reprice_expiry_extended_rejected() {
  !case_reprice_expiry_extended_rejected(run_book)
}

pub fn case_reprice_min_depth_widened_rejected(book: Book) -> Bool {
  let o = priced()
  reprice(book, OfferDatum { ..o, min_depth_bps: o.min_depth_bps - 1 })
}

test sv_book_reprice_min_depth_widened_rejected() {
  !case_reprice_min_depth_widened_rejected(run_book)
}

pub fn case_reprice_max_depth_widened_rejected(book: Book) -> Bool {
  let o = priced()
  reprice(book, OfferDatum { ..o, max_depth_bps: o.max_depth_bps + 1 })
}

test sv_book_reprice_max_depth_widened_rejected() {
  !case_reprice_max_depth_widened_rejected(run_book)
}

pub fn case_reprice_min_term_widened_rejected(book: Book) -> Bool {
  let o = priced()
  reprice(book, OfferDatum { ..o, min_term_ms: o.min_term_ms - 1 })
}

test sv_book_reprice_min_term_widened_rejected() {
  !case_reprice_min_term_widened_rejected(run_book)
}

pub fn case_reprice_max_term_widened_rejected(book: Book) -> Bool {
  let o = priced()
  reprice(book, OfferDatum { ..o, max_term_ms: o.max_term_ms + 1 })
}

test sv_book_reprice_max_term_widened_rejected() {
  !case_reprice_max_term_widened_rejected(run_book)
}

pub fn case_reprice_min_fill_widened_rejected(book: Book) -> Bool {
  let o = priced()
  reprice(book, OfferDatum { ..o, min_fill: o.min_fill - 1 })
}

test sv_book_reprice_min_fill_widened_rejected() {
  !case_reprice_min_fill_widened_rejected(run_book)
}

pub fn case_reprice_max_fill_widened_rejected(book: Book) -> Bool {
  let o = priced()
  reprice(book, OfferDatum { ..o, max_fill: o.max_fill + 1 })
}

test sv_book_reprice_max_fill_widened_rejected() {
  !case_reprice_max_fill_widened_rejected(run_book)
}

pub fn case_reprice_feeds_to_empty_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), feeds: [] })
}

test sv_book_reprice_feeds_to_empty_rejected() {
  !case_reprice_feeds_to_empty_rejected(run_book)
}

pub fn case_reprice_feeds_widened_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), feeds: [ada(), btc(), sb.eth()] })
}

test sv_book_reprice_feeds_widened_rejected() {
  !case_reprice_feeds_widened_rejected(run_book)
}

pub fn case_reprice_classes_to_zero_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), classes: 0 })
}

test sv_book_reprice_classes_to_zero_rejected() {
  !case_reprice_classes_to_zero_rejected(run_book)
}

pub fn case_reprice_classes_widened_rejected(book: Book) -> Bool {
  let old: Data = OfferDatum { ..priced(), classes: 1 }
  let tx = book_tx(
    0,
    old,
    [repriced(0, OfferDatum { ..priced(), classes: 3 })],
    [agent()],
  )
  book(tx, old, Reprice { at: 0 }, offer_ref(0))
}

test sv_book_reprice_classes_widened_rejected() {
  !case_reprice_classes_widened_rejected(run_book)
}

pub fn case_reprice_owner_changed_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), owner: agent() })
}

test sv_book_reprice_owner_changed_rejected() {
  !case_reprice_owner_changed_rejected(run_book)
}

pub fn case_reprice_agent_changed_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), manager: Some(tf.attacker_pkh) })
}

test sv_book_reprice_agent_changed_rejected() {
  !case_reprice_agent_changed_rejected(run_book)
}

pub fn case_reprice_approval_changed_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), approval: True })
}

test sv_book_reprice_approval_changed_rejected() {
  !case_reprice_approval_changed_rejected(run_book)
}

pub fn case_reprice_sheet_changed_rejected(book: Book) -> Bool {
  reprice(book, OfferDatum { ..priced(), sheet: blake2b_256(#"00") })
}

test sv_book_reprice_sheet_changed_rejected() {
  !case_reprice_sheet_changed_rejected(run_book)
}

pub fn case_reprice_to_another_address_rejected(book: Book) -> Bool {
  reprices_to(
    book,
    Output { ..repriced(0, priced()), address: tf.pkh_addr(agent()) },
    [agent()],
  )
}

test sv_book_reprice_to_another_address_rejected() {
  !case_reprice_to_another_address_rejected(run_book)
}

pub fn case_reprice_value_reduced_rejected(book: Book) -> Bool {
  reprices_to(
    book,
    Output { ..repriced(0, priced()), value: assets.from_lovelace(capital - 1) },
    [agent()],
  )
}

test sv_book_reprice_value_reduced_rejected() {
  !case_reprice_value_reduced_rejected(run_book)
}

pub fn case_reprice_to_a_datum_hash_rejected(book: Book) -> Bool {
  reprices_to(
    book,
    Output { ..repriced(0, priced()), datum: DatumHash(#"00") },
    [agent()],
  )
}

test sv_book_reprice_to_a_datum_hash_rejected() fail {
  case_reprice_to_a_datum_hash_rejected(run_book)
}

/// Two identical offers repriced onto one continuation: the signer would keep
/// the second's value.
pub fn case_reprice_two_inputs_rejected(book: Book) -> Bool {
  let old: Data = priced()
  let tx = book_tx(0, old, [repriced(0, priced())], [agent()])
  let offer_in = sb.input_at(tx, 0)
  let twin = Input { ..offer_in, output_reference: offer_ref(1) }
  book(
    Transaction { ..tx, inputs: [offer_in, twin] },
    old,
    Reprice { at: 0 },
    offer_ref(0),
  )
}

test sv_book_reprice_two_inputs_rejected() {
  !case_reprice_two_inputs_rejected(run_book)
}

/// The offer sits at a Pointer-staked book address: re-parked there, it is
/// refused, so it can only be cancelled.
pub fn case_offer_at_a_pointer_address_rejected(book: Book) -> Bool {
  let old: Data = priced()
  let pointer = Address(Script(book_hash), Some(Pointer(1, 2, 3)))
  let tx = book_tx(
    0,
    old,
    [Output { ..repriced(0, priced()), address: pointer }],
    [agent()],
  )
  let offer_in = sb.input_at(tx, 0)
  let tx = set_input(
    tx,
    0,
    Input { ..offer_in, output: Output { ..offer_in.output, address: pointer } },
  )
  book(tx, old, Reprice { at: 0 }, offer_ref(0))
}

test sv_book_offer_at_a_pointer_address_rejected() {
  !case_offer_at_a_pointer_address_rejected(run_book)
}

/// An offer at a Pointer stake is withdrawn to its owner's key under that same
/// stake: a return keeps its offer's stake credential, whatever its kind.
pub fn case_withdraw_offer_at_a_pointer_address_admitted(book: Book) -> Bool {
  let pointer = Some(Pointer(1, 2, 3))
  let tx = book_tx(
    0,
    default_offer(),
    [
      Output {
        ..withdrawal(0),
        address: Address(VerificationKey(owner_of(0)), pointer),
      },
    ],
    [agent()],
  )
  let offer_in = sb.input_at(tx, 0)
  let tx = set_input(
    tx,
    0,
    Input {
      ..offer_in,
      output: Output {
        ..offer_in.output,
        address: Address(Script(book_hash), pointer),
      },
    },
  )
  withdraws(book, tx, default_offer(), 0, 0)
}

test sv_book_withdraw_offer_at_a_pointer_address_admitted() {
  case_withdraw_offer_at_a_pointer_address_admitted(run_book)
}

/// An offer the walk admits with a feed entry that is not bytes is repriced
/// with that entry dropped.
pub fn case_reprice_offer_with_a_non_bytes_feed_admitted(book: Book) -> Bool {
  let tx = book_tx(0, non_bytes_offer(), [repriced(0, offer(0))], [agent()])
  book(tx, non_bytes_offer(), Reprice { at: 0 }, offer_ref(0))
}

test sv_book_reprice_offer_with_a_non_bytes_feed_admitted() {
  case_reprice_offer_with_a_non_bytes_feed_admitted(run_book)
}

// --- the evacuation allowance E ---------------------------------------------------------------

fn short_by(lovelace: Int) -> Output {
  Output { ..withdrawal(0), value: assets.from_lovelace(capital - lovelace) }
}

pub fn case_quorum_withdraw_short_by_the_allowance_admitted(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction { ..quorum_tx(), outputs: [short_by(evac_allowance)] },
  )
}

test sv_book_quorum_withdraw_short_by_the_allowance_admitted() {
  case_quorum_withdraw_short_by_the_allowance_admitted(run_book)
}

pub fn case_quorum_withdraw_short_by_more_than_the_allowance_rejected(
  book: Book,
) -> Bool {
  quorum_withdraws(
    book,
    Transaction { ..quorum_tx(), outputs: [short_by(evac_allowance + 1)] },
  )
}

test sv_book_quorum_withdraw_short_by_more_than_the_allowance_rejected() {
  !case_quorum_withdraw_short_by_more_than_the_allowance_rejected(run_book)
}

/// The offer holds 7 units of a foreign token beside its lovelace.
fn tokened(tx: Transaction) -> Transaction {
  let offer_in = sb.input_at(tx, 0)
  set_input(
    tx,
    0,
    Input {
      ..offer_in,
      output: Output {
        ..offer_in.output,
        value: assets.add(offer_in.output.value, foreign_script, #"01", 7),
      },
    },
  )
}

fn back_with(lovelace: Int, units: Int) -> Output {
  Output {
    ..withdrawal(0),
    value: assets.add(
      assets.from_lovelace(lovelace),
      foreign_script,
      #"01",
      units,
    ),
  }
}

/// The lovelace home and the offer's token to the builder's change.
pub fn case_quorum_withdraw_token_left_behind_rejected(book: Book) -> Bool {
  quorum_withdraws(book, tokened(quorum_tx()))
}

test sv_book_quorum_withdraw_token_left_behind_rejected() {
  !case_quorum_withdraw_token_left_behind_rejected(run_book)
}

pub fn case_quorum_withdraw_token_short_by_one_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    tokened(Transaction { ..quorum_tx(), outputs: [back_with(capital, 6)] }),
  )
}

test sv_book_quorum_withdraw_token_short_by_one_rejected() {
  !case_quorum_withdraw_token_short_by_one_rejected(run_book)
}

pub fn case_quorum_withdraw_tokens_whole_short_by_the_allowance_admitted(
  book: Book,
) -> Bool {
  quorum_withdraws(
    book,
    tokened(
      Transaction {
        ..quorum_tx(),
        outputs: [back_with(capital - evac_allowance, 7)],
      },
    ),
  )
}

test sv_book_quorum_withdraw_tokens_whole_short_by_the_allowance_admitted() {
  case_quorum_withdraw_tokens_whole_short_by_the_allowance_admitted(run_book)
}

/// The agent arm keeps the whole-value return: not one lovelace short.
pub fn case_withdraw_agent_short_by_one_lovelace_rejected(book: Book) -> Bool {
  agent_withdraw(book, [short_by(1)])
}

test sv_book_withdraw_agent_short_by_one_lovelace_rejected() {
  !case_withdraw_agent_short_by_one_lovelace_rejected(run_book)
}

/// The agent arm deducts no evacuation allowance: that is the quorum's alone.
pub fn case_withdraw_agent_short_by_the_allowance_rejected(book: Book) -> Bool {
  agent_withdraw(book, [short_by(evac_allowance)])
}

test sv_book_withdraw_agent_short_by_the_allowance_rejected() {
  !case_withdraw_agent_short_by_the_allowance_rejected(run_book)
}

/// Both keys sign: the agent's rule holds, so no allowance.
fn agent_and_quorum(book: Book, back: Output) -> Bool {
  withdraws(
    book,
    book_tx(0, default_offer(), [back], [agent(), ..quorum_signers()]),
    default_offer(),
    0,
    0,
  )
}

pub fn case_withdraw_agent_and_quorum_short_by_the_allowance_rejected(
  book: Book,
) -> Bool {
  agent_and_quorum(book, short_by(evac_allowance))
}

test sv_book_withdraw_agent_and_quorum_short_by_the_allowance_rejected() {
  !case_withdraw_agent_and_quorum_short_by_the_allowance_rejected(run_book)
}

pub fn case_withdraw_agent_and_quorum_whole_value_admitted(book: Book) -> Bool {
  agent_and_quorum(book, withdrawal(0))
}

test sv_book_withdraw_agent_and_quorum_whole_value_admitted() {
  case_withdraw_agent_and_quorum_whole_value_admitted(run_book)
}

// --- a Withdraw spends book inputs and keys only ----------------------------------------------

/// A pooled policy input beside the agent's Withdraw: its Claim could count
/// the return, paid at the owner's key, as its own payout.
pub fn case_withdraw_beside_a_pooled_claim_rejected(book: Book) -> Bool {
  let tx = book_tx(0, default_offer(), [withdrawal(0)], [agent()])
  let pooled = tf.make_input(
    tf.tx_id_one,
    3,
    tf.script_addr(#"9999999999999999999999999999999999999999999999999999999a"),
    assets.from_lovelace(40_000_000),
    NoDatum,
  )
  withdraws(
    book,
    Transaction { ..tx, inputs: list.concat(tx.inputs, [pooled]) },
    default_offer(),
    0,
    0,
  )
}

test sv_book_withdraw_beside_a_pooled_claim_rejected() {
  !case_withdraw_beside_a_pooled_claim_rejected(run_book)
}

/// Two offers and a key input under the agent: every script input is the
/// book's.
pub fn case_withdraw_agent_body_of_book_inputs_admitted(book: Book) -> Bool {
  let tx = Transaction {
    ..tf.base_tx(),
    inputs: [
      offer_input(0, offer(0)),
      offer_input(1, offer(1)),
      tf.make_input(
        tf.tx_id_one,
        9,
        tf.pkh_addr(agent()),
        assets.from_lovelace(5_000_000),
        NoDatum,
      ),
    ],
    outputs: [withdrawal(0), withdrawal(1)],
    extra_signatories: [agent()],
  }
  let d0: Data = offer(0)
  let d1: Data = offer(1)
  withdraws(book, tx, d0, 0, 0) && withdraws(book, tx, d1, 1, 1)
}

test sv_book_withdraw_agent_body_of_book_inputs_admitted() {
  case_withdraw_agent_body_of_book_inputs_admitted(run_book)
}

pub fn case_quorum_withdraw_body_of_returns_admitted(book: Book) -> Bool {
  quorum_withdraws(book, quorum_tx())
}

test sv_book_quorum_withdraw_body_of_returns_admitted() {
  case_quorum_withdraw_body_of_returns_admitted(run_book)
}

// --- the return and the re-park keep their stake ----------------------------------------------

fn grafted(o: Output) -> Output {
  Output {
    ..o,
    address: Address {
      ..o.address,
      stake_credential: Some(Inline(VerificationKey(sb.stake_of(9)))),
    },
  }
}

pub fn case_withdraw_return_grafted_stake_rejected(book: Book) -> Bool {
  agent_withdraw(book, [grafted(withdrawal(0))])
}

test sv_book_withdraw_return_grafted_stake_rejected() {
  !case_withdraw_return_grafted_stake_rejected(run_book)
}

pub fn case_quorum_withdraw_return_grafted_stake_rejected(book: Book) -> Bool {
  quorum_withdraws(
    book,
    Transaction { ..quorum_tx(), outputs: [grafted(withdrawal(0))] },
  )
}

test sv_book_quorum_withdraw_return_grafted_stake_rejected() {
  !case_quorum_withdraw_return_grafted_stake_rejected(run_book)
}

pub fn case_reprice_restaked_rejected(book: Book) -> Bool {
  reprices_to(book, grafted(repriced(0, priced())), [agent()])
}

test sv_book_reprice_restaked_rejected() {
  !case_reprice_restaked_rejected(run_book)
}

pub fn case_reprice_diverting_tokens_rejected(book: Book) -> Bool {
  let old: Data = priced()
  let tx = tokened(book_tx(0, old, [repriced(0, priced())], [agent()]))
  book(tx, old, Reprice { at: 0 }, offer_ref(0))
}

test sv_book_reprice_diverting_tokens_rejected() {
  !case_reprice_diverting_tokens_rejected(run_book)
}

pub fn case_reprice_with_a_reference_script_rejected(book: Book) -> Bool {
  reprices_to(
    book,
    Output { ..repriced(0, priced()), reference_script: Some(foreign_script) },
    [agent()],
  )
}

test sv_book_reprice_with_a_reference_script_rejected() {
  !case_reprice_with_a_reference_script_rejected(run_book)
}

// --- each pattern-held rule refused alone ----------------------------------------------

/// An approval-mode offer that names no agent: nobody can approve its fill.
pub fn case_approval_fill_of_an_agentless_offer_rejected(book: Book) -> Bool {
  fills(
    book,
    approval_sale_tx([tf.insured_pkh]),
    0,
    OfferDatum { ..approval_offer(), manager: None },
  )
}

test sv_book_approval_fill_of_an_agentless_offer_rejected() {
  !case_approval_fill_of_an_agentless_offer_rejected(run_book)
}

/// A Fill whose head_at names no input, in a body with no Head: no walk runs.
pub fn case_fill_naming_no_head_input_rejected(book: Book) -> Bool {
  let tx = sale_tx(barrier_sale(1))
  book(
    Transaction { ..tx, inputs: list.drop(tx.inputs, 1) },
    default_offer(),
    Fill { head_at: 99 },
    offer_ref(0),
  )
}

test sv_book_fill_naming_no_head_input_rejected() fail {
  case_fill_naming_no_head_input_rejected(run_book)
}

/// The agent's Withdraw with return_at naming no output: the offer's capital
/// goes wherever the body sends it.
pub fn case_withdraw_naming_no_return_output_rejected(book: Book) -> Bool {
  withdraws(
    book,
    book_tx(
      0,
      default_offer(),
      [tf.pkh_output(tf.attacker_pkh, capital)],
      [agent()],
    ),
    default_offer(),
    0,
    9,
  )
}

test sv_book_withdraw_naming_no_return_output_rejected() fail {
  case_withdraw_naming_no_return_output_rejected(run_book)
}

fn agentless() -> OfferDatum {
  OfferDatum { ..offer(0), manager: None }
}

/// The agentless offer repriced by `signers`, its load raised to 100 bps.
fn agentless_reprice(book: Book, signers: List<ByteArray>) -> Bool {
  let old: Data = agentless()
  book(
    book_tx(
      0,
      old,
      [repriced(0, OfferDatum { ..agentless(), load_bps: 100 })],
      signers,
    ),
    old,
    Reprice { at: 0 },
    offer_ref(0),
  )
}

pub fn case_reprice_agentless_offer_by_the_owner_admitted(book: Book) -> Bool {
  agentless_reprice(book, [owner_of(0)])
}

test sv_book_reprice_agentless_offer_by_the_owner_admitted() {
  case_reprice_agentless_offer_by_the_owner_admitted(run_book)
}

pub fn case_reprice_agentless_offer_by_a_third_party_rejected(
  book: Book,
) -> Bool {
  agentless_reprice(book, [tf.attacker_pkh])
}

test sv_book_reprice_agentless_offer_by_a_third_party_rejected() {
  !case_reprice_agentless_offer_by_a_third_party_rejected(run_book)
}

fn load_raised() -> Data {
  let new: Data = OfferDatum { ..offer(0), load_bps: 100 }
  new
}

/// The agent re-parks offer 0 under the inline datum `new`.
fn reparks_under(book: Book, new: Data) -> Bool {
  book(
    book_tx(
      0,
      default_offer(),
      [Output { ..repriced(0, offer(0)), datum: InlineDatum(new) }],
      [agent()],
    ),
    default_offer(),
    Reprice { at: 0 },
    offer_ref(0),
  )
}

/// The agent re-parks the offer under a datum with a fifteenth field, which
/// the walk, Cancel and Withdraw all refuse to decode: the owner's capital
/// would stay at the book for the generation.
pub fn case_reprice_to_a_datum_with_an_extra_field_rejected(book: Book) -> Bool {
  reparks_under(book, sb.with_field(load_raised()))
}

test sv_book_reprice_to_a_datum_with_an_extra_field_rejected() fail {
  case_reprice_to_a_datum_with_an_extra_field_rejected(run_book)
}

/// The re-parked offer under a datum hash whose datum the body witnesses:
/// the walk reads only an inline datum, so the offer could never fill again.
pub fn case_reprice_to_a_witnessed_datum_hash_rejected(book: Book) -> Bool {
  let new: Data = OfferDatum { ..offer(0), load_bps: 100 }
  let hash = blake2b_256(cbor.serialise(new))
  let tx = book_tx(
    0,
    default_offer(),
    [Output { ..repriced(0, offer(0)), datum: DatumHash(hash) }],
    [agent()],
  )
  book(
    Transaction { ..tx, datums: dict.from_pairs([Pair(hash, new)]) },
    default_offer(),
    Reprice { at: 0 },
    offer_ref(0),
  )
}

test sv_book_reprice_to_a_witnessed_datum_hash_rejected() fail {
  case_reprice_to_a_witnessed_datum_hash_rejected(run_book)
}

/// An agentless offer at the book's enterprise address, evacuated by the
/// quorum to its owner's key with no stake part, short by E.
pub fn case_quorum_withdraw_offer_at_no_stake_admitted(book: Book) -> Bool {
  let raw: Data = agentless()
  withdraws(
    book,
    Transaction {
      ..tf.base_tx(),
      inputs: [
        Input {
          output_reference: offer_ref(0),
          output: Output {
            address: Address(Script(book_hash), None),
            value: assets.from_lovelace(capital),
            datum: InlineDatum(raw),
            reference_script: None,
          },
        },
      ],
      outputs: [
        Output {
          address: Address(VerificationKey(owner_of(0)), None),
          value: assets.from_lovelace(capital - evac_allowance),
          datum: InlineDatum(offer_ref(0)),
          reference_script: None,
        },
      ],
      extra_signatories: quorum_signers(),
    },
    raw,
    0,
    0,
  )
}

test sv_book_quorum_withdraw_offer_at_no_stake_admitted() {
  case_quorum_withdraw_offer_at_no_stake_admitted(run_book)
}

// --- each refusal that is a failed read, beside the body that differs in that one field ---------

fn fill_at(book: Book, head_at: Int) -> Bool {
  book(
    sale_tx(barrier_sale(1)),
    default_offer(),
    Fill { head_at },
    offer_ref(0),
  )
}

/// A Fill of a whole sale whose head_at names no input.
pub fn case_fill_naming_an_absent_input_rejected(book: Book) -> Bool {
  fill_at(book, 99)
}

test sv_book_fill_naming_an_absent_input_rejected() fail {
  case_fill_naming_an_absent_input_rejected(run_book)
}

pub fn case_fill_naming_the_head_admitted(book: Book) -> Bool {
  fill_at(book, 0)
}

test sv_book_fill_naming_the_head_admitted() {
  case_fill_naming_the_head_admitted(run_book)
}

/// The agent's Withdraw of offer 0 under `datum`, its whole value home at
/// output 0, the redeemer naming output `return_at`.
fn agent_returns(book: Book, datum: Data, return_at: Int) -> Bool {
  withdraws(
    book,
    book_tx(0, datum, [withdrawal(0)], [agent()]),
    datum,
    0,
    return_at,
  )
}

pub fn case_withdraw_naming_its_return_admitted(book: Book) -> Bool {
  agent_returns(book, default_offer(), 0)
}

test sv_book_withdraw_naming_its_return_admitted() {
  case_withdraw_naming_its_return_admitted(run_book)
}

pub fn case_withdraw_naming_an_absent_output_rejected(book: Book) -> Bool {
  agent_returns(book, default_offer(), 9)
}

test sv_book_withdraw_naming_an_absent_output_rejected() fail {
  case_withdraw_naming_an_absent_output_rejected(run_book)
}

/// An offer whose datum carries a fifteenth field is none the Book reads: the
/// agent's Withdraw of it is refused, as its return under the same body with
/// the field absent is admitted.
pub fn case_withdraw_offer_with_an_extra_field_rejected(book: Book) -> Bool {
  agent_returns(book, sb.with_field(default_offer()), 0)
}

test sv_book_withdraw_offer_with_an_extra_field_rejected() fail {
  case_withdraw_offer_with_an_extra_field_rejected(run_book)
}

/// The owner's Cancel of that offer is refused; with the field absent it is
/// sv_book_cancel_by_the_owner_admitted.
pub fn case_cancel_offer_with_an_extra_field_rejected(book: Book) -> Bool {
  cancels(book, sb.with_field(default_offer()), [owner_of(0)])
}

test sv_book_cancel_offer_with_an_extra_field_rejected() fail {
  case_cancel_offer_with_an_extra_field_rejected(run_book)
}

/// The re-park the extra-field and the witnessed-hash refusals start from,
/// its datum inline and whole.
pub fn case_reprice_to_the_inline_datum_admitted(book: Book) -> Bool {
  reparks_under(book, load_raised())
}

test sv_book_reprice_to_the_inline_datum_admitted() {
  case_reprice_to_the_inline_datum_admitted(run_book)
}

/// The re-park sv_book_reprice_to_a_datum_hash_rejected starts from, its
/// datum inline.
pub fn case_reprice_to_the_same_terms_admitted(book: Book) -> Bool {
  reprices_to(book, repriced(0, priced()), [agent()])
}

test sv_book_reprice_to_the_same_terms_admitted() {
  case_reprice_to_the_same_terms_admitted(run_book)
}
