//// The Sovereign Book's datums: a standing offer at the book, and a C-leg at
//// the position script. The position's P-leg carries the PolicyDatum of
//// aegis/types.

use aegis/types.{
  VerificationKeyHash, max_reading_validity_ms, trailing_low_window_ms,
}
use cardano/transaction.{OutputReference}

pub const claim_grace_ms: Int = trailing_low_window_ms + max_reading_validity_ms

/// One contributor's slice of one position. `position` is the position's
/// digest; settlement reads the digest from the C marker the leg holds, never
/// from this field.
pub type LegDatum {
  owner: VerificationKeyHash,
  coverage: Int,
  premium: Int,
  source: OutputReference,
  position: ByteArray,
}

/// A standing offer. `sheet` pins a price sheet by content: blake2b_256 of a
/// packed table of 11-byte cells (a u8 class tag, 0 Barrier and 1 Depeg, then
/// five big-endian u16: min depth bps, max depth bps, min term days, max term
/// days, rate bps), carried as the inline datum of a reference input. The ask
/// is the cell's rate scaled by `load_bps`. `classes` is a bitmask of the
/// classes the offer sells (1 Barrier, 2 Depeg). `manager` is the offer's
/// agent: it may Withdraw and Reprice, and it witnesses every Fill of an
/// approval-mode offer.
pub type OfferDatum {
  owner: VerificationKeyHash,
  manager: Option<VerificationKeyHash>,
  approval: Bool,
  feeds: List<ByteArray>,
  classes: Int,
  sheet: ByteArray,
  load_bps: Int,
  min_depth_bps: Int,
  max_depth_bps: Int,
  min_term_ms: Int,
  max_term_ms: Int,
  min_fill: Int,
  max_fill: Int,
  expires_at: Int,
}

/// An OfferDatum read with its feeds left as Data: decoding costs nothing per
/// feed, and an entry that is not bytes neither aborts the read nor matches a
/// sale's feed. Every book arm and the walk read an offer this way, so an offer
/// the walk admits is one each arm can move.
pub type OfferView {
  owner: VerificationKeyHash,
  manager: Option<VerificationKeyHash>,
  approval: Bool,
  feeds: Data,
  classes: Int,
  sheet: ByteArray,
  load_bps: Int,
  min_depth_bps: Int,
  max_depth_bps: Int,
  min_term_ms: Int,
  max_term_ms: Int,
  min_fill: Int,
  max_fill: Int,
  expires_at: Int,
}

/// One admitted (feed, class) pair of a position's applied table.
pub type FeedEntry {
  feed: ByteArray,
  class_tag: Int,
}

pub const p_prefix: ByteArray = #"50"

pub const c_prefix: ByteArray = #"43"

pub const max_legs: Int = 20

pub const min_leg_premium: Int = 1_000_000

pub const day_ms: Int = 86_400_000

pub const key_hash_bytes: Int = 28

pub type PositionRedeemer {
  /// `cells` names, for each offer the sale spends in input order, the sheet
  /// (a reference input index) and the cell it prices against. Offer k funds
  /// leg k of the block at `legs_at`; each offer left with a remainder
  /// re-parks in the next output of the block at `conts_at`.
  Underwrite {
    coverage: Int,
    premium: Int,
    head_at: Int,
    p_at: Int,
    legs_at: Int,
    conts_at: Int,
    fee_at: Int,
    cells: List<(Int, Int)>,
  }
  Claim { own_at: Int, payout_at: Int }
  Expire { own_at: Int, returns_at: Int }
  /// The insured's cancel, named apart from the book's owner Cancel: the
  /// summed refund at `refund_at`, each leg's rest in the block at `returns_at`.
  BuyerCancel { own_at: Int, refund_at: Int, returns_at: Int }
  SettleLeg
}

pub type PositionMintRedeemer {
  MintPair
  Burn
}

pub type BookRedeemer {
  Fill { head_at: Int }
  Cancel
  Withdraw { return_at: Int }
  Reprice { at: Int }
}
