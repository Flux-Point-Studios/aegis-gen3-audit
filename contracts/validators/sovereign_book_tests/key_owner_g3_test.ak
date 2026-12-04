//// Generation 2's Book tests run through the generation-3 Book, each offer
//// held by its owner's key credential: every case sovereign_book.ak and
//// cooc_test.ak build for generation 2 is built once more here, with the
//// verdict generation 3 must return.

use aegis/sovereign_book/datums.{BookRedeemer}
use aegis/test_helpers/sovereign_book_g3 as tg
use cardano/transaction.{OutputReference, Transaction}
use sovereign_book.{book_params}
use sovereign_book_g3.{book_spend}
use sovereign_book_tests/cooc_test

/// The generation-3 Book's verdict on a generation-2 offer and transaction,
/// the owner a key credential.
fn run_book_g3(
  tx: Transaction,
  datum: Data,
  r: BookRedeemer,
  own_ref: OutputReference,
) -> Bool {
  book_spend(
    book_params(),
    Some(tg.owned_datum(datum)),
    r,
    own_ref,
    tg.owned(tx),
  )
}

test sv_book_g3_approval_fill_with_the_agent_admitted() {
  sovereign_book.case_approval_fill_with_the_agent_admitted(run_book_g3)
}

test sv_book_g3_approval_fill_without_the_agent_rejected() {
  !sovereign_book.case_approval_fill_without_the_agent_rejected(run_book_g3)
}

test sv_book_g3_fill_beside_the_head_admitted() {
  sovereign_book.case_fill_beside_the_head_admitted(run_book_g3)
}

test sv_book_g3_fill_without_the_head_rejected() {
  !sovereign_book.case_fill_without_the_head_rejected(run_book_g3)
}

test sv_book_g3_fill_with_a_head_at_a_key_address_rejected() {
  !sovereign_book.case_fill_with_a_head_at_a_key_address_rejected(run_book_g3)
}

test sv_book_g3_fill_with_a_head_carrying_a_datum_rejected() {
  !sovereign_book.case_fill_with_a_head_carrying_a_datum_rejected(run_book_g3)
}

test sv_book_g3_cancel_by_the_owner_admitted() {
  sovereign_book.case_cancel_by_the_owner_admitted(run_book_g3)
}

test sv_book_g3_cancel_without_the_owner_rejected() {
  !sovereign_book.case_cancel_without_the_owner_rejected(run_book_g3)
}

test sv_book_g3_cancel_offer_with_a_non_bytes_feed_admitted() {
  sovereign_book.case_cancel_offer_with_a_non_bytes_feed_admitted(run_book_g3)
}

test sv_book_g3_withdraw_whole_value_admitted() {
  sovereign_book.case_withdraw_whole_value_admitted(run_book_g3)
}

test sv_book_g3_withdraw_diverting_tokens_rejected() {
  !sovereign_book.case_withdraw_diverting_tokens_rejected(run_book_g3)
}

test sv_book_g3_withdraw_elsewhere_rejected() {
  !sovereign_book.case_withdraw_elsewhere_rejected(run_book_g3)
}

test sv_book_g3_withdraw_value_reduced_rejected() {
  !sovereign_book.case_withdraw_value_reduced_rejected(run_book_g3)
}

test sv_book_g3_withdraw_offer_with_a_non_bytes_feed_admitted() {
  sovereign_book.case_withdraw_offer_with_a_non_bytes_feed_admitted(run_book_g3)
}

test sv_book_g3_withdraw_without_the_agent_or_quorum_rejected() {
  !sovereign_book.case_withdraw_without_the_agent_or_quorum_rejected(
    run_book_g3,
  )
}

test sv_book_g3_withdraw_two_offers_one_return_rejected() {
  !sovereign_book.case_withdraw_two_offers_one_return_rejected(run_book_g3)
}

test sv_book_g3_withdraw_each_offer_its_own_return_admitted() {
  sovereign_book.case_withdraw_each_offer_its_own_return_admitted(run_book_g3)
}

test sv_book_g3_quorum_withdraw_agent_named_offer_admitted() {
  sovereign_book.case_quorum_withdraw_agent_named_offer_admitted(run_book_g3)
}

test sv_book_g3_quorum_withdraw_m_minus_one_rejected() {
  !sovereign_book.case_quorum_withdraw_m_minus_one_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_elsewhere_rejected() {
  !sovereign_book.case_quorum_withdraw_elsewhere_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_lovelace_reduced_rejected() {
  !sovereign_book.case_quorum_withdraw_lovelace_reduced_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_offer_with_a_non_bytes_feed_admitted() {
  sovereign_book.case_quorum_withdraw_offer_with_a_non_bytes_feed_admitted(
    run_book_g3,
  )
}

test sv_book_g3_quorum_withdraw_two_offers_one_return_rejected() {
  !sovereign_book.case_quorum_withdraw_two_offers_one_return_rejected(
    run_book_g3,
  )
}

test sv_book_g3_quorum_withdraw_each_offer_its_own_return_admitted() {
  sovereign_book.case_quorum_withdraw_each_offer_its_own_return_admitted(
    run_book_g3,
  )
}

test sv_book_g3_quorum_withdraw_batch_admitted() {
  sovereign_book.case_quorum_withdraw_batch_admitted(run_book_g3)
}

test sv_book_g3_quorum_withdraw_with_a_foreign_script_input_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_foreign_script_input_rejected(
    run_book_g3,
  )
}

test sv_book_g3_quorum_withdraw_with_a_mint_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_mint_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_with_a_withdrawal_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_withdrawal_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_with_a_foreign_signer_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_foreign_signer_rejected(
    run_book_g3,
  )
}

test sv_book_g3_quorum_withdraw_with_a_certificate_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_certificate_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_with_a_vote_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_vote_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_with_a_proposal_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_proposal_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_with_a_treasury_donation_rejected() {
  !sovereign_book.case_quorum_withdraw_with_a_treasury_donation_rejected(
    run_book_g3,
  )
}

test sv_book_g3_reprice_raising_load_admitted() {
  sovereign_book.case_reprice_raising_load_admitted(run_book_g3)
}

test sv_book_g3_reprice_by_the_agent_admitted() {
  sovereign_book.case_reprice_by_the_agent_admitted(run_book_g3)
}

test sv_book_g3_reprice_by_the_owner_admitted() {
  sovereign_book.case_reprice_by_the_owner_admitted(run_book_g3)
}

test sv_book_g3_reprice_by_a_third_party_rejected() {
  !sovereign_book.case_reprice_by_a_third_party_rejected(run_book_g3)
}

test sv_book_g3_reprice_narrowing_every_bound_admitted() {
  sovereign_book.case_reprice_narrowing_every_bound_admitted(run_book_g3)
}

test sv_book_g3_reprice_lowering_load_rejected() {
  !sovereign_book.case_reprice_lowering_load_rejected(run_book_g3)
}

test sv_book_g3_reprice_expiry_extended_rejected() {
  !sovereign_book.case_reprice_expiry_extended_rejected(run_book_g3)
}

test sv_book_g3_reprice_min_depth_widened_rejected() {
  !sovereign_book.case_reprice_min_depth_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_max_depth_widened_rejected() {
  !sovereign_book.case_reprice_max_depth_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_min_term_widened_rejected() {
  !sovereign_book.case_reprice_min_term_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_max_term_widened_rejected() {
  !sovereign_book.case_reprice_max_term_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_min_fill_widened_rejected() {
  !sovereign_book.case_reprice_min_fill_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_max_fill_widened_rejected() {
  !sovereign_book.case_reprice_max_fill_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_feeds_to_empty_rejected() {
  !sovereign_book.case_reprice_feeds_to_empty_rejected(run_book_g3)
}

test sv_book_g3_reprice_feeds_widened_rejected() {
  !sovereign_book.case_reprice_feeds_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_classes_to_zero_rejected() {
  !sovereign_book.case_reprice_classes_to_zero_rejected(run_book_g3)
}

test sv_book_g3_reprice_classes_widened_rejected() {
  !sovereign_book.case_reprice_classes_widened_rejected(run_book_g3)
}

test sv_book_g3_reprice_owner_changed_rejected() {
  !sovereign_book.case_reprice_owner_changed_rejected(run_book_g3)
}

test sv_book_g3_reprice_agent_changed_rejected() {
  !sovereign_book.case_reprice_agent_changed_rejected(run_book_g3)
}

test sv_book_g3_reprice_approval_changed_rejected() {
  !sovereign_book.case_reprice_approval_changed_rejected(run_book_g3)
}

test sv_book_g3_reprice_sheet_changed_rejected() {
  !sovereign_book.case_reprice_sheet_changed_rejected(run_book_g3)
}

test sv_book_g3_reprice_to_another_address_rejected() {
  !sovereign_book.case_reprice_to_another_address_rejected(run_book_g3)
}

test sv_book_g3_reprice_value_reduced_rejected() {
  !sovereign_book.case_reprice_value_reduced_rejected(run_book_g3)
}

test sv_book_g3_reprice_to_a_datum_hash_rejected() fail {
  sovereign_book.case_reprice_to_a_datum_hash_rejected(run_book_g3)
}

test sv_book_g3_reprice_two_inputs_rejected() {
  !sovereign_book.case_reprice_two_inputs_rejected(run_book_g3)
}

test sv_book_g3_offer_at_a_pointer_address_rejected() {
  !sovereign_book.case_offer_at_a_pointer_address_rejected(run_book_g3)
}

test sv_book_g3_withdraw_offer_at_a_pointer_address_admitted() {
  sovereign_book.case_withdraw_offer_at_a_pointer_address_admitted(run_book_g3)
}

test sv_book_g3_reprice_offer_with_a_non_bytes_feed_admitted() {
  sovereign_book.case_reprice_offer_with_a_non_bytes_feed_admitted(run_book_g3)
}

test sv_book_g3_quorum_withdraw_short_by_the_allowance_admitted() {
  sovereign_book.case_quorum_withdraw_short_by_the_allowance_admitted(
    run_book_g3,
  )
}

test sv_book_g3_quorum_withdraw_short_by_more_than_the_allowance_rejected() {
  !sovereign_book.case_quorum_withdraw_short_by_more_than_the_allowance_rejected(
    run_book_g3,
  )
}

test sv_book_g3_quorum_withdraw_token_left_behind_rejected() {
  !sovereign_book.case_quorum_withdraw_token_left_behind_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_token_short_by_one_rejected() {
  !sovereign_book.case_quorum_withdraw_token_short_by_one_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_tokens_whole_short_by_the_allowance_admitted() {
  sovereign_book.case_quorum_withdraw_tokens_whole_short_by_the_allowance_admitted(
    run_book_g3,
  )
}

test sv_book_g3_withdraw_agent_short_by_one_lovelace_rejected() {
  !sovereign_book.case_withdraw_agent_short_by_one_lovelace_rejected(
    run_book_g3,
  )
}

test sv_book_g3_withdraw_agent_short_by_the_allowance_rejected() {
  !sovereign_book.case_withdraw_agent_short_by_the_allowance_rejected(
    run_book_g3,
  )
}

test sv_book_g3_withdraw_agent_and_quorum_short_by_the_allowance_rejected() {
  !sovereign_book.case_withdraw_agent_and_quorum_short_by_the_allowance_rejected(
    run_book_g3,
  )
}

test sv_book_g3_withdraw_agent_and_quorum_whole_value_admitted() {
  sovereign_book.case_withdraw_agent_and_quorum_whole_value_admitted(
    run_book_g3,
  )
}

test sv_book_g3_withdraw_beside_a_pooled_claim_rejected() {
  !sovereign_book.case_withdraw_beside_a_pooled_claim_rejected(run_book_g3)
}

test sv_book_g3_withdraw_agent_body_of_book_inputs_admitted() {
  sovereign_book.case_withdraw_agent_body_of_book_inputs_admitted(run_book_g3)
}

test sv_book_g3_quorum_withdraw_body_of_returns_admitted() {
  sovereign_book.case_quorum_withdraw_body_of_returns_admitted(run_book_g3)
}

test sv_book_g3_withdraw_return_grafted_stake_rejected() {
  !sovereign_book.case_withdraw_return_grafted_stake_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_return_grafted_stake_rejected() {
  !sovereign_book.case_quorum_withdraw_return_grafted_stake_rejected(
    run_book_g3,
  )
}

test sv_book_g3_reprice_restaked_rejected() {
  !sovereign_book.case_reprice_restaked_rejected(run_book_g3)
}

test sv_book_g3_reprice_diverting_tokens_rejected() {
  !sovereign_book.case_reprice_diverting_tokens_rejected(run_book_g3)
}

test sv_book_g3_reprice_with_a_reference_script_rejected() {
  !sovereign_book.case_reprice_with_a_reference_script_rejected(run_book_g3)
}

test sv_book_g3_approval_fill_of_an_agentless_offer_rejected() {
  !sovereign_book.case_approval_fill_of_an_agentless_offer_rejected(run_book_g3)
}

test sv_book_g3_fill_naming_no_head_input_rejected() fail {
  sovereign_book.case_fill_naming_no_head_input_rejected(run_book_g3)
}

test sv_book_g3_withdraw_naming_no_return_output_rejected() fail {
  sovereign_book.case_withdraw_naming_no_return_output_rejected(run_book_g3)
}

test sv_book_g3_reprice_agentless_offer_by_the_owner_admitted() {
  sovereign_book.case_reprice_agentless_offer_by_the_owner_admitted(run_book_g3)
}

test sv_book_g3_reprice_agentless_offer_by_a_third_party_rejected() {
  !sovereign_book.case_reprice_agentless_offer_by_a_third_party_rejected(
    run_book_g3,
  )
}

test sv_book_g3_reprice_to_a_datum_with_an_extra_field_rejected() fail {
  sovereign_book.case_reprice_to_a_datum_with_an_extra_field_rejected(
    run_book_g3,
  )
}

test sv_book_g3_reprice_to_a_witnessed_datum_hash_rejected() fail {
  sovereign_book.case_reprice_to_a_witnessed_datum_hash_rejected(run_book_g3)
}

test sv_book_g3_quorum_withdraw_offer_at_no_stake_admitted() {
  sovereign_book.case_quorum_withdraw_offer_at_no_stake_admitted(run_book_g3)
}

test sv_book_g3_every_offer_the_walk_admits_is_evacuable() {
  cooc_test.case_every_offer_the_walk_admits_is_evacuable(run_book_g3)
}

test sv_book_g3_fill_naming_an_absent_input_rejected() fail {
  sovereign_book.case_fill_naming_an_absent_input_rejected(run_book_g3)
}

test sv_book_g3_fill_naming_the_head_admitted() {
  sovereign_book.case_fill_naming_the_head_admitted(run_book_g3)
}

test sv_book_g3_withdraw_naming_its_return_admitted() {
  sovereign_book.case_withdraw_naming_its_return_admitted(run_book_g3)
}

test sv_book_g3_withdraw_naming_an_absent_output_rejected() fail {
  sovereign_book.case_withdraw_naming_an_absent_output_rejected(run_book_g3)
}

test sv_book_g3_withdraw_offer_with_an_extra_field_rejected() fail {
  sovereign_book.case_withdraw_offer_with_an_extra_field_rejected(run_book_g3)
}

test sv_book_g3_cancel_offer_with_an_extra_field_rejected() fail {
  sovereign_book.case_cancel_offer_with_an_extra_field_rejected(run_book_g3)
}

test sv_book_g3_reprice_to_the_inline_datum_admitted() {
  sovereign_book.case_reprice_to_the_inline_datum_admitted(run_book_g3)
}

test sv_book_g3_reprice_to_the_same_terms_admitted() {
  sovereign_book.case_reprice_to_the_same_terms_admitted(run_book_g3)
}
