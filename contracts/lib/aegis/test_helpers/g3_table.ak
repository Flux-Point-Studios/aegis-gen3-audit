//// Generation-3 table fixtures: the preview USDCx instance's genesis rows, a
//// recalibration of them, and the table instance the book_table tests run.

use aegis/sovereign_book/g3.{BookTable, PendingRows, Receipt, TableRow}
use cardano/address.{Address, Script}
use cardano/assets.{Value}
use cardano/transaction.{InlineDatum, Output, OutputReference}

/// qUSDCx-i, the isolated sUSDr-USDCx market's receipt.
pub const qusdcx_i: ByteArray =
  #"4c7cebfb861d35028b3e592d40d7b8de4edc4f7ffe6998f1cf46f529"

/// qUSDCx, the USDCx market's receipt, whose sole collateral is qADA.
pub const qusdcx: ByteArray =
  #"4304a141e8c0754da70dc7f7fa238039335903415005d87a2ed67586"

pub const ada_feed: ByteArray =
  #"a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0"

pub const usdt_feed: ByteArray =
  #"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"

pub const event_feed: ByteArray =
  #"c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"

/// qUSDCx-i at the genesis cap and haircut.
pub fn receipt() -> Receipt {
  Receipt {
    policy: qusdcx_i,
    name: "",
    max_receipt_bps: 2_500,
    haircut_bps: 1_500,
    exposure: ["STABLE", "USDRF"],
  }
}

pub fn ada_row() -> TableRow {
  TableRow {
    feed: ada_feed,
    class_tag: 0,
    kind: 0,
    triggers: ["ADA", "CRYPTO"],
    receipts: [receipt()],
  }
}

pub fn usdt_row() -> TableRow {
  TableRow {
    feed: usdt_feed,
    class_tag: 1,
    kind: 0,
    triggers: ["CRYPTO", "STABLE", "USDT"],
    receipts: [],
  }
}

pub fn event_row() -> TableRow {
  TableRow {
    feed: event_feed,
    class_tag: 0,
    kind: 1,
    triggers: ["EXO"],
    receipts: [receipt()],
  }
}

/// ADA/USD Barrier backed by qUSDCx-i, USDT/USD Depeg plain, and a non-crypto
/// event slot backed by qUSDCx-i.
pub fn genesis_rows() -> List<TableRow> {
  [ada_row(), usdt_row(), event_row()]
}

/// The genesis rows with the ADA row's receipt cap lowered to 2,000.
pub fn next_rows() -> List<TableRow> {
  [
    TableRow {
      ..ada_row(),
      receipts: [Receipt { ..receipt(), max_receipt_bps: 2_000 }],
    },
    usdt_row(),
    event_row(),
  ]
}

pub const bt_name: ByteArray = "AEGIS_BOOK_TABLE"

/// The table script's hash, which is also its token's policy.
pub const bt_script: ByteArray =
  #"d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2"

pub const bt_seed_tx: ByteArray =
  #"5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed"

/// The output the table instance's genesis spends.
pub fn bt_seed() -> OutputReference {
  OutputReference { transaction_id: bt_seed_tx, output_index: 0 }
}

pub const k0: ByteArray =
  #"e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0"

pub const k1: ByteArray =
  #"e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"

pub const k2: ByteArray =
  #"e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"

pub const bt_m: Int = 2

pub const bt_timelock: Int = 300_000

pub const bt_span: Int = 3_600_000

pub const bt_lo: Int = 1_700_100_000_000

pub const bt_up: Int = 1_700_100_060_000

pub const bt_lovelace: Int = 5_000_000

pub const bt_effective: Int = bt_up + bt_timelock

pub fn bt_addr() -> Address {
  Address { payment_credential: Script(bt_script), stake_credential: None }
}

pub fn bt_value(lovelace: Int) -> Value {
  assets.from_lovelace(lovelace) |> assets.add(bt_script, bt_name, 1)
}

pub fn genesis() -> BookTable {
  BookTable { epoch: 0, rows: genesis_rows(), pending: None }
}

pub fn pending_rows() -> PendingRows {
  PendingRows { rows: next_rows(), effective_after: bt_effective }
}

pub fn armed() -> BookTable {
  BookTable { ..genesis(), pending: Some(pending_rows()) }
}

pub fn next_out(new: BookTable) -> Output {
  Output {
    address: bt_addr(),
    value: bt_value(bt_lovelace),
    datum: InlineDatum(new),
    reference_script: None,
  }
}
