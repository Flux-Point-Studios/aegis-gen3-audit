//// Generation-3 Book table: the governed rows a sale reads, held as one UTxO
//// with the one-shot table token. The token's policy is this script: it mints
//// once, in the transaction that spends `seed`, placing a table here whose rows
//// are within the rails. The quorum proposes rows within the rails, the
//// timelock gives notice, and anyone enacts them.

use aegis/registry.{
  Admin, CancelUpdate, EnactUpdate, ProposeUpdate, RegistryRedeemer, admin_valid,
}
use aegis/sovereign_book/g3.{BookTable, PendingRows, TableRow}
use aegis/sovereign_book/multisig.{quorum_signs}
use aegis/sovereign_book/rails.{rows_within_rails}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/g3_table.{
  ada_row, armed, bt_addr, bt_effective, bt_lo, bt_lovelace, bt_m, bt_name,
  bt_script, bt_seed, bt_span, bt_timelock, bt_up, bt_value, event_row,
  genesis, genesis_rows, k0, k1, k2, next_out, next_rows, pending_rows, usdt_row,
}
use aegis/types.{VerificationKeyHash}
use aegis/validation.{get_lower_bound, get_upper_bound}
use aiken/collection/dict
use aiken/collection/list
use aiken/interval
use cardano/address.{Address, Inline, Script, VerificationKey}
use cardano/assets.{PolicyId, Value}
use cardano/script_context.{ScriptContext, Withdrawing}
use cardano/transaction.{
  DatumHash, InlineDatum, Input, Output, OutputReference, Transaction,
}

validator book_table(
  seed: OutputReference,
  table_name: ByteArray,
  quorum: List<VerificationKeyHash>,
  quorum_m: Int,
  registry_timelock_ms: Int,
  max_registry_span_ms: Int,
) {
  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    expect [placed] =
      list.filter(
        self.outputs,
        fn(o) { assets.quantity_of(o.value, policy_id, table_name) > 0 },
      )
    let born = table_of(placed)
    and {
      list.any(self.inputs, fn(i) { i.output_reference == seed }),
      dict.to_pairs(assets.tokens(self.mint, policy_id)) == [
        Pair(table_name, 1),
      ],
      placed.address.payment_credential == Script(policy_id),
      born.pending == None,
      rows_within_rails(born.rows),
    }
  }

  spend(
    datum: Option<BookTable>,
    redeemer: RegistryRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(old) = datum
    expect Some(own) = transaction.find_input(self.inputs, own_ref)
    expect Script(table_policy) = own.output.address.payment_credential
    expect [cont] =
      list.filter(self.outputs, fn(o) { o.address == own.output.address })
    let new = table_of(cont)
    and {
      assets.quantity_of(own.output.value, table_policy, table_name) == 1,
      assets.without_lovelace(cont.value) == assets.without_lovelace(
        own.output.value,
      ),
      assets.lovelace_of(cont.value) >= assets.lovelace_of(own.output.value),
      cont.reference_script == None,
      dict.is_empty(assets.tokens(self.mint, table_policy)),
      when redeemer is {
        ProposeUpdate -> {
          expect Some(p) = new.pending
          let upper = get_upper_bound(self.validity_range)
          and {
            quorum_agrees(quorum, quorum_m, self.extra_signatories),
            old.pending == None,
            upper - get_lower_bound(self.validity_range) <= max_registry_span_ms,
            p.effective_after >= upper + registry_timelock_ms,
            rows_within_rails(p.rows),
            new.rows == old.rows,
            new.epoch == old.epoch,
          }
        }
        EnactUpdate -> {
          expect Some(p) = old.pending
          and {
            get_lower_bound(self.validity_range) >= p.effective_after,
            new.rows == p.rows,
            new.pending == None,
            new.epoch == old.epoch + 1,
            rows_within_rails(new.rows),
          }
        }
        CancelUpdate -> and {
            quorum_agrees(quorum, quorum_m, self.extra_signatories),
            old.pending != None,
            new.pending == None,
            new.rows == old.rows,
            new.epoch == old.epoch,
          }
      },
    }
  }

  else(_) {
    fail
  }
}

fn table_of(o: Output) -> BookTable {
  expect InlineDatum(raw) = o.datum
  expect table: BookTable = raw
  table
}

/// The quorum names each key once and asks for 1 to all of them, and that many sign.
fn quorum_agrees(
  quorum: List<VerificationKeyHash>,
  m: Int,
  signers: List<VerificationKeyHash>,
) -> Bool {
  and {
    admin_valid(Admin { keys: quorum, threshold: m }),
    quorum_signs(quorum, m, signers),
  }
}

// --- tests ----------------------------------------------------------------------------------

const bt_other_script: ByteArray =
  #"d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"

const bt_other_policy: ByteArray =
  #"d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"

fn bt_ref() -> OutputReference {
  tf.out_ref(#"de", 0)
}

fn enacted() -> BookTable {
  BookTable { epoch: 1, rows: next_rows(), pending: None }
}

fn table_input(old: BookTable, value: Value) -> Input {
  Input {
    output_reference: bt_ref(),
    output: Output {
      address: bt_addr(),
      value,
      datum: InlineDatum(old),
      reference_script: None,
    },
  }
}

fn table_tx(
  old: BookTable,
  outputs: List<Output>,
  signers: List<ByteArray>,
  lower: Int,
  upper: Int,
) -> Transaction {
  Transaction {
    ..tf.base_tx(),
    inputs: [table_input(old, bt_value(bt_lovelace))],
    outputs,
    extra_signatories: signers,
    validity_range: tf.finite_range(lower, upper),
  }
}

fn run_under(
  quorum: List<ByteArray>,
  m: Int,
  old: BookTable,
  r: RegistryRedeemer,
  tx: Transaction,
) -> Bool {
  book_table.spend(
    bt_seed(),
    bt_name,
    quorum,
    m,
    bt_timelock,
    bt_span,
    Some(old),
    r,
    bt_ref(),
    tx,
  )
}

fn run(old: BookTable, r: RegistryRedeemer, tx: Transaction) -> Bool {
  run_under([k0, k1, k2], bt_m, old, r, tx)
}

fn propose_tx(new: BookTable) -> Transaction {
  table_tx(genesis(), [next_out(new)], [k0, k1], bt_lo, bt_up)
}

fn proposes(tx: Transaction) -> Bool {
  run(genesis(), ProposeUpdate, tx)
}

fn enact_tx(outputs: List<Output>) -> Transaction {
  table_tx(armed(), outputs, [], bt_effective, bt_effective + 60_000)
}

fn enacts(tx: Transaction) -> Bool {
  run(armed(), EnactUpdate, tx)
}

fn cancel_tx(new: BookTable) -> Transaction {
  table_tx(armed(), [next_out(new)], [k0, k2], bt_lo, bt_up)
}

fn cancels(tx: Transaction) -> Bool {
  run(armed(), CancelUpdate, tx)
}

fn out_of_rails() -> List<TableRow> {
  [TableRow { ..ada_row(), triggers: [] }, usdt_row(), event_row()]
}

// The singleton and its continuation, on the permissionless arm.

test bt_enact_unsigned_at_the_effective_time_admitted() {
  enacts(enact_tx([next_out(enacted())]))
}

test bt_decoy_without_the_token_rejected() fail {
  let decoy = assets.from_lovelace(bt_lovelace)
  run(
    armed(),
    EnactUpdate,
    Transaction {
      ..enact_tx([Output { ..next_out(enacted()), value: decoy }]),
      inputs: [table_input(armed(), decoy)],
    },
  )
}

test bt_continuation_dropping_the_token_rejected() fail {
  enacts(
    enact_tx(
      [
        Output { ..next_out(enacted()), value: assets.from_lovelace(bt_lovelace) },
        Output {
          ..tf.pkh_output(tf.attacker_pkh, 2_000_000),
          value: assets.from_lovelace(2_000_000)
            |> assets.add(bt_script, bt_name, 1),
        },
      ],
    ),
  )
}

test bt_continuation_at_another_script_rejected() fail {
  enacts(
    enact_tx(
      [
        Output {
          ..next_out(enacted()),
          address: Address {
            payment_credential: Script(bt_other_script),
            stake_credential: None,
          },
        },
      ],
    ),
  )
}

test bt_continuation_with_a_grafted_stake_rejected() fail {
  enacts(
    enact_tx(
      [
        Output {
          ..next_out(enacted()),
          address: Address {
            payment_credential: Script(bt_script),
            stake_credential: Some(Inline(VerificationKey(tf.attacker_pkh))),
          },
        },
      ],
    ),
  )
}

test bt_two_continuations_rejected() fail {
  enacts(
    enact_tx(
      [
        next_out(enacted()),
        Output { ..next_out(enacted()), value: assets.from_lovelace(2_000_000) },
      ],
    ),
  )
}

test bt_continuation_with_a_reference_script_rejected() fail {
  enacts(
    enact_tx([Output { ..next_out(enacted()), reference_script: Some(bt_script) }]),
  )
}

test bt_continuation_with_an_injected_token_rejected() fail {
  enacts(
    enact_tx(
      [
        Output {
          ..next_out(enacted()),
          value: bt_value(bt_lovelace) |> assets.add(bt_other_policy, "x", 1),
        },
      ],
    ),
  )
}

test bt_continuation_one_lovelace_short_rejected() fail {
  enacts(
    enact_tx([Output { ..next_out(enacted()), value: bt_value(bt_lovelace - 1) }]),
  )
}

test bt_continuation_with_more_lovelace_admitted() {
  enacts(
    enact_tx([Output { ..next_out(enacted()), value: bt_value(bt_lovelace + 1) }]),
  )
}

test bt_mint_under_the_table_policy_rejected() fail {
  enacts(
    Transaction {
      ..enact_tx([next_out(enacted())]),
      mint: assets.from_asset(bt_script, "AEGIS_BOOK_TABLE_2", 1),
    },
  )
}

test bt_burn_under_the_table_policy_rejected() fail {
  enacts(
    Transaction {
      ..enact_tx([next_out(enacted())]),
      mint: assets.from_asset(bt_script, bt_name, -1),
    },
  )
}

test bt_mint_under_another_policy_admitted() {
  enacts(
    Transaction {
      ..enact_tx([next_out(enacted())]),
      mint: assets.from_asset(bt_other_policy, bt_name, 1),
    },
  )
}

test bt_continuation_with_a_datum_hash_rejected() fail {
  enacts(enact_tx([Output { ..next_out(enacted()), datum: DatumHash(#"00") }]))
}

test bt_continuation_with_a_malformed_datum_rejected() fail {
  let junk: Data = 42
  enacts(enact_tx([Output { ..next_out(enacted()), datum: InlineDatum(junk) }]))
}

test bt_spend_without_a_datum_rejected() fail {
  book_table.spend(
    bt_seed(),
    bt_name,
    [k0, k1, k2],
    bt_m,
    bt_timelock,
    bt_span,
    None,
    EnactUpdate,
    bt_ref(),
    enact_tx([next_out(enacted())]),
  )
}

test bt_spend_of_a_table_token_at_a_key_address_rejected() fail {
  let held =
    Input {
      ..table_input(armed(), bt_value(bt_lovelace)),
      output: Output {
        ..table_input(armed(), bt_value(bt_lovelace)).output,
        address: Address {
          payment_credential: VerificationKey(tf.attacker_pkh),
          stake_credential: None,
        },
      },
    }
  enacts(Transaction { ..enact_tx([next_out(enacted())]), inputs: [held] })
}

test bt_spend_of_a_table_token_at_a_key_address_continued_there_rejected() fail {
  let at_key =
    Address {
      payment_credential: VerificationKey(bt_script),
      stake_credential: None,
    }
  let held =
    Input {
      ..table_input(armed(), bt_value(bt_lovelace)),
      output: Output {
        ..table_input(armed(), bt_value(bt_lovelace)).output,
        address: at_key,
      },
    }
  enacts(
    Transaction {
      ..enact_tx([Output { ..next_out(enacted()), address: at_key }]),
      inputs: [held],
    },
  )
}

test bt_own_ref_outside_the_inputs_rejected() fail {
  book_table.spend(
    bt_seed(),
    bt_name,
    [k0, k1, k2],
    bt_m,
    bt_timelock,
    bt_span,
    Some(armed()),
    EnactUpdate,
    tf.out_ref(#"df", 0),
    enact_tx([next_out(enacted())]),
  )
}

test bt_under_another_purpose_rejected() fail {
  let r: Data = EnactUpdate
  book_table.else(
    bt_seed(),
    bt_name,
    [k0, k1, k2],
    bt_m,
    bt_timelock,
    bt_span,
    ScriptContext {
      transaction: enact_tx([next_out(enacted())]),
      redeemer: r,
      info: Withdrawing(Script(bt_script)),
    },
  )
}

test bt_propose_admitted() {
  proposes(propose_tx(armed()))
}

test bt_propose_by_the_whole_quorum_admitted() {
  proposes(Transaction { ..propose_tx(armed()), extra_signatories: [k0, k1, k2] })
}

test bt_propose_by_one_key_rejected() fail {
  proposes(Transaction { ..propose_tx(armed()), extra_signatories: [k1] })
}

test bt_propose_with_a_foreign_second_key_rejected() fail {
  proposes(
    Transaction { ..propose_tx(armed()), extra_signatories: [k0, tf.attacker_pkh] },
  )
}

fn proposes_under(quorum: List<ByteArray>, m: Int, signers: List<ByteArray>) -> Bool {
  run_under(
    quorum,
    m,
    genesis(),
    ProposeUpdate,
    Transaction { ..propose_tx(armed()), extra_signatories: signers },
  )
}

test bt_propose_by_a_key_twice_in_the_quorum_rejected() fail {
  proposes_under([k0, k0, k1], 2, [k0])
}

test bt_propose_under_a_quorum_with_a_repeated_key_rejected() fail {
  proposes_under([k0, k1, k1], 2, [k0, k1])
}

test bt_propose_under_a_reordered_distinct_quorum_admitted() {
  proposes_under([k2, k0, k1], 2, [k0, k1])
}

test bt_propose_under_a_quorum_of_two_distinct_keys_admitted() {
  proposes_under([k0, k1], 2, [k0, k1])
}

test bt_propose_with_m_zero_and_no_signer_rejected() fail {
  proposes_under([k0, k1, k2], 0, [])
}

test bt_propose_with_m_zero_and_two_signers_rejected() fail {
  proposes_under([k0, k1, k2], 0, [k0, k1])
}

test bt_propose_with_a_negative_m_rejected() fail {
  proposes_under([k0, k1, k2], -1, [k0, k1])
}

test bt_propose_with_m_one_admitted() {
  proposes_under([k0, k1, k2], 1, [k0])
}

test bt_propose_with_m_over_the_quorum_rejected() fail {
  proposes_under([k0, k1, k2], 4, [k0, k1, k2])
}

test bt_propose_with_m_the_whole_quorum_admitted() {
  proposes_under([k0, k1, k2], 3, [k0, k1, k2])
}

test bt_propose_over_a_pending_rejected() fail {
  run(
    armed(),
    ProposeUpdate,
    table_tx(armed(), [next_out(armed())], [k0, k1], bt_lo, bt_up),
  )
}

test bt_propose_range_at_the_span_admitted() {
  proposes(
    Transaction {
      ..propose_tx(armed()),
      validity_range: tf.finite_range(bt_up - bt_span, bt_up),
    },
  )
}

test bt_propose_range_over_the_span_rejected() fail {
  proposes(
    Transaction {
      ..propose_tx(armed()),
      validity_range: tf.finite_range(bt_up - bt_span - 1, bt_up),
    },
  )
}

test bt_propose_effective_after_the_timelock_admitted() {
  proposes(
    propose_tx(
      BookTable {
        ..genesis(),
        pending: Some(PendingRows { ..pending_rows(), effective_after: bt_effective + 1 }),
      },
    ),
  )
}

test bt_propose_effective_one_ms_early_rejected() fail {
  proposes(
    propose_tx(
      BookTable {
        ..genesis(),
        pending: Some(PendingRows { ..pending_rows(), effective_after: bt_effective - 1 }),
      },
    ),
  )
}

test bt_propose_rows_out_of_rails_rejected() fail {
  proposes(
    propose_tx(
      BookTable {
        ..genesis(),
        pending: Some(PendingRows { ..pending_rows(), rows: out_of_rails() }),
      },
    ),
  )
}

test bt_propose_moving_the_active_rows_rejected() fail {
  proposes(propose_tx(BookTable { ..armed(), rows: next_rows() }))
}

test bt_propose_moving_the_epoch_rejected() fail {
  proposes(propose_tx(BookTable { ..armed(), epoch: 1 }))
}

test bt_propose_without_a_pending_rejected() fail {
  proposes(propose_tx(genesis()))
}

test bt_propose_with_an_open_upper_bound_rejected() fail {
  proposes(
    Transaction {
      ..propose_tx(armed()),
      validity_range: interval.after(bt_lo),
    },
  )
}

test bt_enact_one_ms_early_rejected() fail {
  enacts(
    Transaction {
      ..enact_tx([next_out(enacted())]),
      validity_range: tf.finite_range(bt_effective - 1, bt_effective + 60_000),
    },
  )
}

test bt_enact_with_an_open_lower_bound_rejected() fail {
  enacts(
    Transaction {
      ..enact_tx([next_out(enacted())]),
      validity_range: interval.before(bt_effective + 60_000),
    },
  )
}

test bt_enact_rows_other_than_the_pending_rejected() fail {
  enacts(enact_tx([next_out(BookTable { ..enacted(), rows: genesis_rows() })]))
}

test bt_enact_keeping_the_pending_rejected() fail {
  enacts(enact_tx([next_out(BookTable { ..enacted(), pending: Some(pending_rows()) })]))
}

test bt_enact_keeping_the_epoch_rejected() fail {
  enacts(enact_tx([next_out(BookTable { ..enacted(), epoch: 0 })]))
}

test bt_enact_skipping_an_epoch_rejected() fail {
  enacts(enact_tx([next_out(BookTable { ..enacted(), epoch: 2 })]))
}

test bt_enact_pending_out_of_rails_rejected() fail {
  let born = BookTable {
    ..genesis(),
    pending: Some(PendingRows { ..pending_rows(), rows: out_of_rails() }),
  }
  run(
    born,
    EnactUpdate,
    table_tx(
      born,
      [next_out(BookTable { ..enacted(), rows: out_of_rails() })],
      [],
      bt_effective,
      bt_effective + 60_000,
    ),
  )
}

test bt_enact_with_nothing_pending_rejected() fail {
  run(
    genesis(),
    EnactUpdate,
    table_tx(
      genesis(),
      [next_out(BookTable { ..genesis(), epoch: 1 })],
      [],
      bt_effective,
      bt_effective + 60_000,
    ),
  )
}

test bt_cancel_admitted() {
  cancels(cancel_tx(genesis()))
}

test bt_cancel_by_one_key_rejected() fail {
  cancels(Transaction { ..cancel_tx(genesis()), extra_signatories: [k2] })
}

fn cancels_under(quorum: List<ByteArray>, m: Int, signers: List<ByteArray>) -> Bool {
  run_under(
    quorum,
    m,
    armed(),
    CancelUpdate,
    Transaction { ..cancel_tx(genesis()), extra_signatories: signers },
  )
}

test bt_cancel_by_a_key_twice_in_the_quorum_rejected() fail {
  cancels_under([k0, k0, k1], 2, [k0])
}

test bt_cancel_under_a_quorum_with_a_repeated_key_rejected() fail {
  cancels_under([k0, k1, k1], 2, [k0, k1])
}

test bt_cancel_under_a_reordered_distinct_quorum_admitted() {
  cancels_under([k2, k0, k1], 2, [k0, k1])
}

test bt_cancel_with_m_zero_and_no_signer_rejected() fail {
  cancels_under([k0, k1, k2], 0, [])
}

test bt_cancel_with_m_one_admitted() {
  cancels_under([k0, k1, k2], 1, [k2])
}

test bt_cancel_with_m_over_the_quorum_rejected() fail {
  cancels_under([k0, k1, k2], 4, [k0, k1, k2])
}

test bt_cancel_with_nothing_pending_rejected() fail {
  run(
    genesis(),
    CancelUpdate,
    table_tx(genesis(), [next_out(genesis())], [k0, k2], bt_lo, bt_up),
  )
}

test bt_cancel_keeping_the_pending_rejected() fail {
  cancels(cancel_tx(armed()))
}

test bt_cancel_moving_the_rows_rejected() fail {
  cancels(cancel_tx(BookTable { ..genesis(), rows: next_rows() }))
}

test bt_cancel_moving_the_epoch_rejected() fail {
  cancels(cancel_tx(BookTable { ..genesis(), epoch: 1 }))
}
