//// Generation-3 sovereign book: generation 2's Book with an offer's owner a
//// credential. A key owner approves by signing, a script owner by its own
//// withdrawal, and Withdraw sends the offer home to either. Fill, the quorum's
//// body rule and every narrowing rule of Reprice are generation 2's.

use aegis/sovereign_book/book.{BookParams, bits_within, is_key, quorum_body_ok}
use aegis/sovereign_book/datums.{BookRedeemer, Cancel, Fill, Reprice, Withdraw}
use aegis/sovereign_book/g3.{G3OfferDatum, G3OfferView}
use aegis/sovereign_book/multisig.{quorum_signs}
use aegis/types.{VerificationKeyHash}
use aiken/builtin
use aiken/collection/list
use aiken/collection/pairs
use cardano/address.{Address, Credential, Inline, Script, VerificationKey}
use cardano/assets
use cardano/transaction.{
  InlineDatum, NoDatum, OutputReference, Transaction,
}

validator sovereign_book_g3(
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
      expect offer: G3OfferView = raw
      owner_approves(offer.owner, self)
    }
    // The agent's and the quorum's only power: send the offer home. Both arms
    // share this return, tagged with the offer's out-ref, so one output
    // answers one offer. The agent returns the whole value; the quorum's
    // return may be short by the evacuation allowance, which pays the
    // batch's fee, and never by a token. A body the agent signs is held to
    // the agent's rule whoever else signs it.
    Withdraw { return_at } -> {
      expect Some(raw) = datum
      expect offer: G3OfferView = raw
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
          offer.owner,
          own_input.output.address.stake_credential,
        ),
        back.datum == InlineDatum(own_ref),
        // No withdrawal beside a return: premium_stake counts an output at
        // its enrollee's enterprise key as the enrollee's share of a reward,
        // whatever its datum, and an offer may sit under no stake credential.
        self.withdrawals == [],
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
      expect old: G3OfferView = raw
      expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
      expect Some(next) = list.at(self.outputs, at)
      expect InlineDatum(next_raw) = next.datum
      expect new: G3OfferDatum = next_raw
      let own_addr = own_input.output.address
      let old_feeds = builtin.un_list_data(old.feeds)
      and {
        or {
          owner_approves(old.owner, self),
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

/// A key owner signs. A script owner approves by its own withdrawal, whatever
/// else the transaction withdraws: what may run beside it is the owner
/// script's to rule.
fn owner_approves(owner: Credential, tx: Transaction) -> Bool {
  when owner is {
    VerificationKey(key) -> list.has(tx.extra_signatories, key)
    Script(_) -> pairs.has_key(tx.withdrawals, owner)
  }
}
