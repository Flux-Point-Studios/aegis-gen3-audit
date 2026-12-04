//// Generation 3: a Book Withdraw runs beside no withdrawal. premium_stake
//// counts every output at its enrollee's enterprise key address as the
//// enrollee's share of a reward, whatever the output's datum, so the return of
//// an offer that sits under no stake credential would be counted twice: as the
//// owner's capital home and as the owner's share of a reward the builder kept.

use aegis/test_helpers/sovereign_book as sb
use aegis/test_helpers/sovereign_book_g3 as tg
use aegis/sovereign_book/datums.{Withdraw}
use aiken/builtin
use aiken/collection/list
use cardano/address.{
  Address, Credential, Script, StakeCredential, VerificationKey,
}
use cardano/assets
use cardano/transaction.{InlineDatum, Input, Output, Transaction}
use premium_stake
use sovereign_book.{book_params}
use sovereign_book_g3.{book_spend}

const stake_script: ByteArray =
  #"57a4e57a4e57a4e57a4e57a4e57a4e57a4e57a4e57a4e57a4e57a4e5"

const escrow: ByteArray =
  #"e5c0e5c0e5c0e5c0e5c0e5c0e5c0e5c0e5c0e5c0e5c0e5c0e5c0e5c0"

const stake_pool: ByteArray =
  #"4242424242424242424242424242424242424242424242424242424242"

const split_bps: Int = 2_500

const reward: Int = 80_000_000

fn cover_terms() -> Data {
  let d: Data = "COVER_TERMS"
  d
}

/// Offer 0 of `owner` at the book under `stake`, withdrawn by its agent to
/// the owner under that stake. The body pays a premium_stake split's premium
/// to its escrow and nothing but the return to the owner.
fn agent_return(owner: Credential, stake: Option<StakeCredential>) -> Transaction {
  let offer: Data = tg.owned_datum(sb.offer(0))
  expect [_, ..rest] = builtin.un_constr_data(offer).2nd
  let owned_by: Data = owner
  let datum = builtin.constr_data(0, [owned_by, ..rest])
  let tx = sb.book_tx(0, datum, [], [sb.agent()])
  let offer_in = sb.input_at(tx, 0)
  Transaction {
    ..tx,
    inputs: [
      Input {
        ..offer_in,
        output: Output {
          ..offer_in.output,
          address: Address(Script(sb.book_hash), stake),
        },
      },
    ],
    outputs: [
      Output {
        address: Address(owner, stake),
        value: assets.from_lovelace(sb.capital),
        datum: InlineDatum(sb.offer_ref(0)),
        reference_script: None,
      },
      Output {
        address: Address(Script(escrow), None),
        value: assets.from_lovelace(
          premium_stake.premium_from_reward(reward, split_bps),
        ),
        datum: InlineDatum(cover_terms()),
        reference_script: None,
      },
    ],
  }
}

/// `tx` withdrawing `reward` from the owner's premium_stake account.
fn beside_the_split(tx: Transaction) -> Transaction {
  Transaction { ..tx, withdrawals: [Pair(Script(stake_script), reward)] }
}

fn book_returns(tx: Transaction) -> Bool {
  expect Some(offer_in) = list.head(tx.inputs)
  expect InlineDatum(datum) = offer_in.output.datum
  book_spend(
    book_params(),
    Some(datum),
    Withdraw { return_at: 0 },
    sb.offer_ref(0),
    tx,
  )
}

fn split_settles(tx: Transaction) -> Bool {
  premium_stake.premium_stake.withdraw(
    escrow,
    cover_terms(),
    stake_pool,
    split_bps,
    sb.owner_of(0),
    Void,
    Script(stake_script),
    tx,
  )
}

fn key_owner() -> Credential {
  VerificationKey(sb.owner_of(0))
}

fn staked() -> Option<StakeCredential> {
  sb.home(0).stake_credential
}

/// What the Book refuses: premium_stake takes the return as the enrollee's
/// remainder, so the builder would keep reward - premium, 60 of 80 ADA.
test sv_book_g3_premium_stake_counts_an_unstaked_return_as_its_remainder() {
  and {
    split_settles(beside_the_split(agent_return(key_owner(), None))),
    reward - premium_stake.premium_from_reward(reward, split_bps) == 60_000_000,
  }
}

test sv_book_g3_agent_withdraw_of_an_unstaked_offer_admitted() {
  book_returns(agent_return(key_owner(), None))
}

test sv_book_g3_agent_withdraw_of_an_unstaked_offer_beside_a_withdrawal_rejected() {
  !book_returns(beside_the_split(agent_return(key_owner(), None)))
}

test sv_book_g3_agent_withdraw_of_a_staked_offer_admitted() {
  book_returns(agent_return(key_owner(), staked()))
}

test sv_book_g3_agent_withdraw_of_a_staked_offer_beside_a_withdrawal_rejected() {
  !book_returns(beside_the_split(agent_return(key_owner(), staked())))
}

test sv_book_g3_agent_withdraw_to_a_script_owner_admitted() {
  book_returns(agent_return(Script(sb.owner_of(0)), None))
}

test sv_book_g3_agent_withdraw_to_a_script_owner_beside_a_withdrawal_rejected() {
  !book_returns(beside_the_split(agent_return(Script(sb.owner_of(0)), None)))
}
