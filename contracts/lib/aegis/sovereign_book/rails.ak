//// The compiled rails around the governed table: the bounds every row keeps for
//// the table to enact it and for a sale to read it.

use aegis/sovereign_book/g3.{Receipt, TableRow}
use aegis/test_helpers/g3_table.{
  ada_row, event_row, genesis_rows, qusdcx, receipt, usdt_row,
}
use aiken/builtin
use aiken/collection/list
use aiken/primitive/bytearray

/// A row's feed is a 28-byte policy id, its class and kind are 0 or 1, and no
/// two rows share a (feed, class). A row names its triggers in strictly
/// ascending order, and `EXO` stands alone among a row's triggers and in no
/// exposure. A row lists a (policy, name) receipt once. A receipt names its
/// exposure in strictly ascending order, caps its share at 1 to 5,000 bps,
/// haircuts at 500 to 5,000 bps, and carries one exposure on every row that
/// lists it.
pub fn rows_within_rails(rows: List<TableRow>) -> Bool {
  let receipts = list.flat_map(rows, fn(row) { row.receipts })
  and {
    distinct_by(
      rows,
      fn(a, b) { a.feed == b.feed && a.class_tag == b.class_tag },
    ),
    list.all(rows, row_within_rails),
    list.all(
      receipts,
      fn(a) {
        list.all(
          receipts,
          fn(b) {
            a.policy != b.policy || a.name != b.name || a.exposure == b.exposure
          },
        )
      },
    ),
  }
}

const exo: ByteArray = "EXO"

fn row_within_rails(row: TableRow) -> Bool {
  and {
    bytearray.length(row.feed) == 28,
    binary(row.class_tag),
    binary(row.kind),
    row.triggers != [],
    ascending(row.triggers),
    !list.has(row.triggers, exo) || row.triggers == [exo],
    distinct_by(
      row.receipts,
      fn(a, b) { a.policy == b.policy && a.name == b.name },
    ),
    list.all(row.receipts, receipt_within_rails),
  }
}

fn receipt_within_rails(r: Receipt) -> Bool {
  and {
    r.exposure != [],
    ascending(r.exposure),
    !list.has(r.exposure, exo),
    receipt_bps_within_rails(r),
  }
}

/// A receipt's cap is 1 to 5,000 bps and its haircut 500 to 5,000 bps, at
/// enactment and again at sale.
pub fn receipt_bps_within_rails(r: Receipt) -> Bool {
  and {
    1 <= r.max_receipt_bps,
    r.max_receipt_bps <= 5_000,
    500 <= r.haircut_bps,
    r.haircut_bps <= 5_000,
  }
}

fn distinct_by(xs: List<a>, same: fn(a, a) -> Bool) -> Bool {
  when xs is {
    [] -> True
    [x, ..rest] -> and {
        !list.any(rest, fn(y) { same(x, y) }),
        distinct_by(rest, same),
      }
  }
}

/// Strictly ascending, so a tag list has one form: no tag twice, no reordering.
fn ascending(tags: List<ByteArray>) -> Bool {
  when tags is {
    [first, ..rest] ->
      when rest is {
        [second, ..] -> and {
            builtin.less_than_bytearray(first, second),
            ascending(rest),
          }
        [] -> True
      }
    [] -> True
  }
}

fn binary(n: Int) -> Bool {
  n == 0 || n == 1
}

// --- tests ----------------------------------------------------------------------------------

fn with_ada_row(f: fn(TableRow) -> TableRow) -> List<TableRow> {
  [f(ada_row()), usdt_row(), event_row()]
}

fn with_receipt(f: fn(Receipt) -> Receipt) -> List<TableRow> {
  list.map(
    genesis_rows(),
    fn(row) { TableRow { ..row, receipts: list.map(row.receipts, f) } },
  )
}

test rails_genesis_admitted() {
  rows_within_rails(genesis_rows())
}

test rails_empty_table_admitted() {
  rows_within_rails([])
}

test rails_feed_of_27_bytes_refused() {
  !rows_within_rails(
    with_ada_row(fn(r) { TableRow { ..r, feed: bytearray.drop(r.feed, 1) } }),
  )
}

test rails_feed_of_29_bytes_refused() {
  !rows_within_rails(
    with_ada_row(fn(r) { TableRow { ..r, feed: bytearray.push(r.feed, 0) } }),
  )
}

test rails_class_tag_two_refused() {
  !rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, class_tag: 2 } }))
}

test rails_class_tag_negative_refused() {
  !rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, class_tag: -1 } }))
}

test rails_class_tag_one_admitted() {
  rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, class_tag: 1 } }))
}

test rails_kind_two_refused() {
  !rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, kind: 2 } }))
}

test rails_kind_negative_refused() {
  !rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, kind: -1 } }))
}

test rails_kind_one_admitted() {
  rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, kind: 1 } }))
}

test rails_last_row_out_of_rails_refused() {
  !rows_within_rails(
    [ada_row(), usdt_row(), TableRow { ..event_row(), kind: 2 }],
  )
}

test rails_duplicate_feed_and_class_refused() {
  !rows_within_rails(
    list.concat(genesis_rows(), [TableRow { ..usdt_row(), triggers: ["USDT"] }]),
  )
}

test rails_same_feed_other_class_admitted() {
  rows_within_rails(
    list.concat(
      genesis_rows(),
      [TableRow { ..usdt_row(), class_tag: 0, triggers: ["USDT"] }],
    ),
  )
}

test rails_empty_triggers_refused() {
  !rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, triggers: [] } }))
}

test rails_one_trigger_admitted() {
  rows_within_rails(with_ada_row(fn(r) { TableRow { ..r, triggers: ["ADA"] } }))
}

test rails_triggers_out_of_order_refused() {
  !rows_within_rails(
    with_ada_row(fn(r) { TableRow { ..r, triggers: ["CRYPTO", "ADA"] } }),
  )
}

test rails_a_trigger_twice_refused() {
  !rows_within_rails(
    with_ada_row(fn(r) { TableRow { ..r, triggers: ["ADA", "ADA", "CRYPTO"] } }),
  )
}

test rails_the_last_trigger_out_of_order_refused() {
  !rows_within_rails(
    [
      ada_row(),
      TableRow { ..usdt_row(), triggers: ["CRYPTO", "USDT", "STABLE"] },
      event_row(),
    ],
  )
}

test rails_three_triggers_ascending_admitted() {
  rows_within_rails(
    with_ada_row(
      fn(r) { TableRow { ..r, triggers: ["ADA", "CRYPTO", "USDC"] } },
    ),
  )
}

test rails_exposure_out_of_order_refused() {
  !rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, exposure: ["USDRF", "STABLE"] } }),
  )
}

test rails_an_exposure_tag_twice_refused() {
  !rows_within_rails(
    with_receipt(
      fn(x) { Receipt { ..x, exposure: ["STABLE", "STABLE", "USDRF"] } },
    ),
  )
}

test rails_the_last_exposure_tag_out_of_order_refused() {
  !rows_within_rails(
    with_receipt(
      fn(x) { Receipt { ..x, exposure: ["ADA", "USDRF", "STABLE"] } },
    ),
  )
}

test rails_three_exposure_tags_ascending_admitted() {
  rows_within_rails(
    with_receipt(
      fn(x) { Receipt { ..x, exposure: ["ADA", "STABLE", "USDRF"] } },
    ),
  )
}

test rails_a_wider_exposure_on_another_row_refused() {
  !rows_within_rails(
    [
      ada_row(),
      usdt_row(),
      TableRow {
        ..event_row(),
        receipts: [
          Receipt { ..receipt(), exposure: ["ADA", "STABLE", "USDRF"] },
        ],
      },
    ],
  )
}

test rails_the_same_receipt_twice_in_a_row_refused() {
  !rows_within_rails(
    with_ada_row(fn(r) { TableRow { ..r, receipts: [receipt(), receipt()] } }),
  )
}

test rails_the_same_receipt_twice_in_a_row_at_other_caps_refused() {
  !rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [
            receipt(),
            Receipt { ..receipt(), max_receipt_bps: 1_000, haircut_bps: 2_000 },
          ],
        }
      },
    ),
  )
}

test rails_the_first_receipt_again_third_in_a_row_refused() {
  !rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [
            receipt(),
            Receipt { ..receipt(), name: "x" },
            Receipt { ..receipt(), max_receipt_bps: 1_000 },
          ],
        }
      },
    ),
  )
}

test rails_the_second_receipt_again_third_in_a_row_refused() {
  !rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [
            receipt(),
            Receipt { ..receipt(), name: "x" },
            Receipt { ..receipt(), name: "x", haircut_bps: 2_000 },
          ],
        }
      },
    ),
  )
}

test rails_two_names_under_one_policy_in_a_row_admitted() {
  rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [receipt(), Receipt { ..receipt(), name: "x" }],
        }
      },
    ),
  )
}

test rails_one_name_under_two_policies_in_a_row_admitted() {
  rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [receipt(), Receipt { ..receipt(), policy: qusdcx }],
        }
      },
    ),
  )
}

test rails_empty_exposure_refused() {
  !rows_within_rails(with_receipt(fn(x) { Receipt { ..x, exposure: [] } }))
}

test rails_one_exposure_tag_admitted() {
  rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, exposure: ["USDRF"] } }),
  )
}

test rails_cap_zero_refused() {
  !rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, max_receipt_bps: 0 } }),
  )
}

test rails_cap_one_admitted() {
  rows_within_rails(with_receipt(fn(x) { Receipt { ..x, max_receipt_bps: 1 } }))
}

test rails_cap_over_5000_refused() {
  !rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, max_receipt_bps: 5_001 } }),
  )
}

test rails_cap_5000_admitted() {
  rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, max_receipt_bps: 5_000 } }),
  )
}

test rails_haircut_499_refused() {
  !rows_within_rails(with_receipt(fn(x) { Receipt { ..x, haircut_bps: 499 } }))
}

test rails_haircut_500_admitted() {
  rows_within_rails(with_receipt(fn(x) { Receipt { ..x, haircut_bps: 500 } }))
}

test rails_haircut_over_5000_refused() {
  !rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, haircut_bps: 5_001 } }),
  )
}

test rails_haircut_5000_admitted() {
  rows_within_rails(with_receipt(fn(x) { Receipt { ..x, haircut_bps: 5_000 } }))
}

test rails_receipt_exposure_differs_across_rows_refused() {
  !rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [Receipt { ..receipt(), exposure: ["USDRF"] }],
        }
      },
    ),
  )
}

test rails_receipt_cap_and_haircut_differ_across_rows_admitted() {
  rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [
            Receipt { ..receipt(), max_receipt_bps: 2_000, haircut_bps: 2_000 },
          ],
        }
      },
    ),
  )
}

test rails_other_receipt_name_other_exposure_admitted() {
  rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [
            receipt(),
            Receipt { ..receipt(), name: "x", exposure: ["ADA", "CRYPTO"] },
          ],
        }
      },
    ),
  )
}

test rails_other_receipt_policy_other_exposure_admitted() {
  rows_within_rails(
    with_ada_row(
      fn(r) {
        TableRow {
          ..r,
          receipts: [
            receipt(),
            Receipt { ..receipt(), policy: qusdcx, exposure: ["ADA", "CRYPTO"] },
          ],
        }
      },
    ),
  )
}

test rails_exo_beside_another_trigger_refused() {
  !rows_within_rails(
    [
      ada_row(),
      usdt_row(),
      TableRow { ..event_row(), triggers: ["CRYPTO", "EXO"] },
    ],
  )
}

test rails_exo_after_another_trigger_refused() {
  !rows_within_rails(
    with_ada_row(fn(r) { TableRow { ..r, triggers: ["ADA", "EXO"] } }),
  )
}

test rails_exo_before_another_trigger_refused() {
  !rows_within_rails(
    [
      ada_row(),
      usdt_row(),
      TableRow { ..event_row(), triggers: ["EXO", "USDT"] },
    ],
  )
}

test rails_exo_alone_admitted() {
  rows_within_rails([event_row()])
}

test rails_exo_in_an_exposure_refused() {
  !rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, exposure: ["EXO", "USDRF"] } }),
  )
}

test rails_tag_with_exo_prefix_in_an_exposure_admitted() {
  rows_within_rails(
    with_receipt(fn(x) { Receipt { ..x, exposure: ["EXOTIC", "USDRF"] } }),
  )
}
