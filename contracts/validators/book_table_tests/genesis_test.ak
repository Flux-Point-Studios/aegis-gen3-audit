//// The Book table's genesis as whole transactions: the table token minted
//// with its seed and placed at the table script with rows within the rails,
//// then the quorum's first spend of it. The genesis mint refuses a table off
//// the rails, a burn, and a second mint beside its seed.

use aegis/registry.{ProposeUpdate}
use aegis/sovereign_book/g3.{BookTable, Receipt, TableRow}
use aegis/sovereign_book/rails.{rows_within_rails}
use aegis/sovereign_book/rails_vectors.{decoded}
use aegis/test_helpers/fixtures as tf
use aegis/test_helpers/g3_table.{
  ada_row, armed, bt_addr, bt_lo, bt_lovelace, bt_m, bt_name, bt_script,
  bt_seed, bt_span, bt_timelock, bt_up, bt_value, event_row, genesis, k0, k1,
  k2, next_out, receipt, usdt_row,
}
use book_table
use cardano/address.{Address, VerificationKey}
use cardano/assets.{Value}
use cardano/transaction.{DatumHash, InlineDatum, Input, Output, Transaction}

/// The two preview genesis tables of configs/sovereign-g3-table-vectors.preview.json
/// as Plutus Data; offchain/tests/test_g3_table_vectors.py holds each to the
/// committed record.
const preview_ada_genesis: ByteArray =
  #"84d87985581c4bba53d510bf2af7d08e8edf57c3a49ccdb6b0406c8470eea03081ef000082434144414643525950544f80d87985581c344a79ba3e109002b6e5c362e922963dc9ef8d5b4f91590cb0731c1701008246535441424c45445553444380d87985581c89e30ef6634ef796c26bf51c31fec4c0eb6893f5ecce3f2f7dd5da050100834643525950544f46535441424c45445553445480d87985581ce78e97ccaa0b795eb7ca00a7b2f514e3419db33d5e8bed4af0054c82000185434144414643525950544f44464c445445464c554944474c454e44494e4780"

const preview_usdcx_genesis: ByteArray =
  #"82d87985581c4bba53d510bf2af7d08e8edf57c3a49ccdb6b0406c8470eea03081ef000082434144414643525950544f81d87985581c4c7cebfb861d35028b3e592d40d7b8de4edc4f7ffe6998f1cf46f529401909c41905dc8246535441424c45455553445246d87985581c89e30ef6634ef796c26bf51c31fec4c0eb6893f5ecce3f2f7dd5da050100834643525950544f46535441424c45445553445480"

const genesis_tx_id: ByteArray =
  #"6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e"

const other_script: ByteArray =
  #"d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"

fn seed_input() -> Input {
  Input {
    output_reference: bt_seed(),
    output: tf.pkh_output(tf.insured_pkh, 10_000_000),
  }
}

fn table_out(table: Data) -> Output {
  Output {
    address: bt_addr(),
    value: bt_value(bt_lovelace),
    datum: InlineDatum(table),
    reference_script: None,
  }
}

fn genesis_of(outputs: List<Output>) -> Transaction {
  Transaction {
    ..tf.base_tx(),
    id: genesis_tx_id,
    inputs: [seed_input()],
    mint: assets.from_asset(bt_script, bt_name, 1),
    outputs,
  }
}

fn genesis_tx() -> Transaction {
  genesis_of([table_out(genesis())])
}

fn genesis_with(rows: List<TableRow>) -> Transaction {
  genesis_of([table_out(BookTable { ..genesis(), rows: rows })])
}

fn mints(tx: Transaction) -> Bool {
  let redeemer: Data = 0
  book_table.book_table.mint(
    bt_seed(),
    bt_name,
    [k0, k1, k2],
    bt_m,
    bt_timelock,
    bt_span,
    redeemer,
    bt_script,
    tx,
  )
}

fn placed() -> Input {
  expect [table] = genesis_tx().outputs
  Input { output_reference: tf.out_ref(genesis_tx_id, 0), output: table }
}

fn born() -> BookTable {
  expect InlineDatum(raw) = placed().output.datum
  expect table: BookTable = raw
  table
}

fn after_genesis(
  inputs: List<Input>,
  mint: Value,
  outputs: List<Output>,
) -> Transaction {
  Transaction {
    ..tf.base_tx(),
    inputs,
    mint,
    outputs,
    extra_signatories: [k0, k1],
    validity_range: tf.finite_range(bt_lo, bt_up),
  }
}

fn proposes(tx: Transaction) -> Bool {
  book_table.book_table.spend(
    bt_seed(),
    bt_name,
    [k0, k1, k2],
    bt_m,
    bt_timelock,
    bt_span,
    Some(born()),
    ProposeUpdate,
    placed().output_reference,
    tx,
  )
}

fn second_token_out() -> Output {
  Output {
    ..tf.pkh_output(tf.attacker_pkh, 2_000_000),
    value: assets.from_lovelace(2_000_000)
      |> assets.add(bt_script, bt_name, 1),
  }
}

test bt_genesis_then_a_propose_admitted() {
  and {
    mints(genesis_tx()),
    born().pending == None,
    rows_within_rails(born().rows),
    proposes(after_genesis([placed()], assets.zero, [next_out(armed())])),
  }
}

test bt_genesis_of_the_ada_preview_table_admitted() {
  mints(genesis_with(decoded(preview_ada_genesis)))
}

test bt_genesis_of_the_usdcx_preview_table_admitted() {
  mints(genesis_with(decoded(preview_usdcx_genesis)))
}

test bt_genesis_listing_a_receipt_twice_refused() fail {
  mints(
    genesis_with(
      [
        TableRow { ..ada_row(), receipts: [receipt(), receipt()] },
        usdt_row(),
        event_row(),
      ],
    ),
  )
}

test bt_genesis_with_triggers_out_of_order_refused() fail {
  mints(
    genesis_with(
      [
        TableRow { ..ada_row(), triggers: ["CRYPTO", "ADA"] },
        usdt_row(),
        event_row(),
      ],
    ),
  )
}

test bt_genesis_with_a_haircut_of_499_refused() fail {
  mints(
    genesis_with(
      [
        TableRow {
          ..ada_row(),
          receipts: [Receipt { ..receipt(), haircut_bps: 499 }],
        },
        usdt_row(),
        event_row(),
      ],
    ),
  )
}

test bt_genesis_with_a_pending_update_refused() fail {
  mints(genesis_of([table_out(armed())]))
}

test bt_genesis_without_its_seed_refused() fail {
  mints(Transaction { ..genesis_tx(), inputs: [] })
}

test bt_genesis_spending_another_input_than_its_seed_refused() fail {
  mints(
    Transaction {
      ..genesis_tx(),
      inputs: [
        Input { ..seed_input(), output_reference: tf.out_ref(genesis_tx_id, 1) },
      ],
    },
  )
}

test bt_genesis_with_a_change_output_admitted() {
  mints(
    genesis_of([table_out(genesis()), tf.pkh_output(tf.insured_pkh, 5_000_000)]),
  )
}

test bt_genesis_minting_two_tokens_refused() fail {
  mints(
    Transaction {
      ..genesis_of(
        [
          Output {
            ..table_out(genesis()),
            value: assets.from_lovelace(bt_lovelace)
              |> assets.add(bt_script, bt_name, 2),
          },
        ],
      ),
      mint: assets.from_asset(bt_script, bt_name, 2),
    },
  )
}

test bt_genesis_minting_another_name_beside_the_token_refused() fail {
  mints(
    Transaction {
      ..genesis_tx(),
      mint: assets.from_asset(bt_script, bt_name, 1)
        |> assets.add(bt_script, "AEGIS_BOOK_TABLE_2", 1),
    },
  )
}

test bt_genesis_placing_two_tables_refused() fail {
  let earlier =
    Input {
      output_reference: tf.out_ref(genesis_tx_id, 1),
      output: table_out(genesis()),
    }
  mints(
    Transaction {
      ..genesis_of([table_out(genesis()), table_out(genesis())]),
      inputs: [seed_input(), earlier],
    },
  )
}

test bt_genesis_at_another_script_refused() fail {
  mints(
    genesis_of(
      [Output { ..table_out(genesis()), address: tf.script_addr(other_script) }],
    ),
  )
}

test bt_genesis_at_a_key_address_refused() fail {
  mints(
    genesis_of(
      [
        Output {
          ..table_out(genesis()),
          address: Address {
            payment_credential: VerificationKey(tf.attacker_pkh),
            stake_credential: None,
          },
        },
      ],
    ),
  )
}

test bt_genesis_with_a_datum_hash_refused() fail {
  mints(genesis_of([Output { ..table_out(genesis()), datum: DatumHash(#"00") }]))
}

test bt_genesis_with_a_malformed_datum_refused() fail {
  let junk: Data = 42
  mints(genesis_of([table_out(junk)]))
}

fn burn_tx() -> Transaction {
  after_genesis(
    [placed()],
    assets.from_asset(bt_script, bt_name, -1),
    [Output { ..next_out(armed()), value: assets.from_lovelace(bt_lovelace) }],
  )
}

fn second_mint_tx() -> Transaction {
  after_genesis(
    [placed()],
    assets.from_asset(bt_script, bt_name, 1),
    [next_out(armed()), second_token_out()],
  )
}

fn beside_the_seed_tx() -> Transaction {
  after_genesis(
    [seed_input(), placed()],
    assets.from_asset(bt_script, bt_name, 1),
    [next_out(armed()), second_token_out()],
  )
}

test bt_genesis_table_token_burn_refused() fail {
  mints(burn_tx())
}

test bt_genesis_table_spend_burning_the_token_refused() {
  !proposes(burn_tx())
}

test bt_genesis_table_token_second_mint_refused() fail {
  mints(second_mint_tx())
}

test bt_genesis_table_spend_minting_a_second_token_refused() {
  !proposes(second_mint_tx())
}

test bt_genesis_table_token_mint_beside_the_seed_refused() fail {
  mints(beside_the_seed_tx())
}

test bt_genesis_table_spend_minting_beside_the_seed_refused() {
  !proposes(beside_the_seed_tx())
}
