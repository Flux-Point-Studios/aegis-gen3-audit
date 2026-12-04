//// Governance registry transition logic. The registry is the only fast-swap
//// surface: one NFT-carrying UTxO whose datum names the current eligibility
//// RuleSet. The vault's Underwrite arm reads it as a reference input;
//// settlement never does (Invariant S), and LP principal is unreachable from
//// here.
////
//// The admin starts as the 2-of-3 team multisig. The cMATRA handover is the
//// `new_admin` field of a PendingUpdate and is timelocked like a rules change,
//// so every governance change gives LPs a 72h exit window.
////
//// `validators/registry.ak` binds these pure functions to UTxO continuity,
//// signatures and validity bounds.

use aegis/types.{cancel_cooldown_ms, registry_timelock_ms}
use aiken/collection/list

// registry_timelock_ms (72h on mainnet) and cancel_cooldown_ms (24h on
// mainnet) are network-scoped in aegis/types and shorter on preprod.

/// The vault's Underwrite arm reads only `logic_hash`, the sole
/// governance-swappable pointer.
///
/// `policy_hash` and `marker_policy` are custody roots that the vault takes
/// from its own compile parameters. Settlement must resolve a policy it already
/// sold with no registry read, so a hostile or bricked registry can shape only
/// business that does not exist yet. Rotating a root would redirect future
/// coverage to an attacker script or strand every outstanding policy.
///
/// In the registry the roots are mirrors: `check_propose` and `check_enact`
/// pin them unchanged and `offchain/scripts/v8_genesis.py` writes the derived
/// hashes into the epoch-0 datum. The pins are defence in depth; the vault's
/// compile parameters bind custody, and no settlement path reads these fields.
/// The oracle trust root, mandate, resolver hash and value movement are baked
/// into the vault and absent from the registry.
pub type RuleSet {
  /// eligibility-rules withdraw-0 validator (barrier/depeg dispatch and floors)
  logic_hash: ByteArray,
  /// policy validator new policy outputs must land at; genesis-fixed custody
  /// root mirrored from the vault's compile parameter
  policy_hash: ByteArray,
  /// marker mint policy for policy outputs; genesis-fixed custody root
  /// mirrored from the vault's compile parameter
  marker_policy: ByteArray,
}

pub type Admin {
  /// payment VKHs eligible to sign governance actions
  keys: List<ByteArray>,
  /// M-of-N threshold
  threshold: Int,
}

pub type PendingUpdate {
  rule_set: RuleSet,
  /// Some = governance handover (the team-multisig -> cMATRA rail)
  new_admin: Option<Admin>,
  /// POSIX ms; EnactUpdate requires tx.lower >= this
  effective_after: Int,
}

pub type RegistryDatum {
  /// strictly increments on every EnactUpdate; the vault stamps policies with it
  epoch: Int,
  current: RuleSet,
  pending: Option<PendingUpdate>,
  admin: Admin,
  /// ProposeUpdate requires tx.lower >= this (set by CancelUpdate)
  cooldown_until: Int,
}

pub type RegistryRedeemer {
  ProposeUpdate
  EnactUpdate
  CancelUpdate
}

// ---------------------------------------------------------------------------
// Field-by-field equality over ByteArray and Int: derived equality on sum
// types has silently miscompiled under aiken on Windows.
// ---------------------------------------------------------------------------

pub fn ruleset_eq(a: RuleSet, b: RuleSet) -> Bool {
  and {
    a.logic_hash == b.logic_hash,
    a.policy_hash == b.policy_hash,
    a.marker_policy == b.marker_policy,
  }
}

pub fn admin_eq(a: Admin, b: Admin) -> Bool {
  and {
    a.threshold == b.threshold,
    a.keys == b.keys,
  }
}

/// A usable admin: nonempty distinct keys, 1 <= threshold <= |keys|. Refuses a
/// handover that bricks governance: threshold 0 admits anyone and threshold
/// above |keys| freezes the rules forever.
pub fn admin_valid(a: Admin) -> Bool {
  let n = list.length(a.keys)
  and {
    n > 0,
    a.threshold >= 1,
    a.threshold <= n,
    list.length(list.unique(a.keys)) == n,
  }
}

/// M-of-N: at least `threshold` distinct admin keys among the tx signatories.
pub fn admin_signed(admin: Admin, signatories: List<ByteArray>) -> Bool {
  let signers =
    list.count(list.unique(admin.keys), fn(k) { list.has(signatories, k) })
  and {
    admin.threshold >= 1,
    signers >= admin.threshold,
  }
}

// ---------------------------------------------------------------------------
// Transitions over the old and new datums and the tx facts the validator
// extracts. Default-deny: every field an arm does not change is pinned equal.
// ---------------------------------------------------------------------------

/// ProposeUpdate: admin-signed, no pending, past any cancel cooldown, and a
/// handover admin must be valid. The timelock runs from the tx upper bound, the
/// latest possible propose time.
pub fn check_propose(
  old: RegistryDatum,
  new: RegistryDatum,
  tx_lower_ms: Int,
  tx_upper_ms: Int,
  signed: Bool,
) -> Bool {
  expect Some(p) = new.pending
  let handover_ok =
    when p.new_admin is {
      Some(a) -> admin_valid(a)
      None -> True
    }
  and {
    signed,
    old.pending == None,
    tx_lower_ms >= old.cooldown_until,
    p.effective_after >= tx_upper_ms + registry_timelock_ms,
    handover_ok,
    // Custody roots are pinned: an upgrade may swap only logic_hash. A proposed
    // rotation of policy_hash or marker_policy fails fast here; check_enact
    // re-pins them as the load-bearing guard.
    p.rule_set.policy_hash == old.current.policy_hash,
    p.rule_set.marker_policy == old.current.marker_policy,
    new.epoch == old.epoch,
    ruleset_eq(new.current, old.current),
    admin_eq(new.admin, old.admin),
    new.cooldown_until == old.cooldown_until,
  }
}

/// EnactUpdate: permissionless once the timelock elapses. Applies the pending
/// rules and any handover admin, and increments the epoch by exactly one.
pub fn check_enact(
  old: RegistryDatum,
  new: RegistryDatum,
  tx_lower_ms: Int,
) -> Bool {
  expect Some(p) = old.pending
  let want_admin =
    when p.new_admin is {
      Some(a) -> a
      None -> old.admin
    }
  and {
    tx_lower_ms >= p.effective_after,
    ruleset_eq(new.current, p.rule_set),
    // The load-bearing pin: custody roots are immutable across an enact, so a
    // rotation that slipped into `pending` never takes effect. Future coverage
    // lands at the genesis policy_hash and outstanding policies stay locatable.
    new.current.policy_hash == old.current.policy_hash,
    new.current.marker_policy == old.current.marker_policy,
    admin_eq(new.admin, want_admin),
    new.epoch == old.epoch + 1,
    new.pending == None,
    new.cooldown_until == old.cooldown_until,
  }
}

/// CancelUpdate: admin-signed; clears the pending and arms the re-propose
/// cooldown from the tx upper bound.
pub fn check_cancel(
  old: RegistryDatum,
  new: RegistryDatum,
  tx_upper_ms: Int,
  signed: Bool,
) -> Bool {
  expect Some(_) = old.pending
  and {
    signed,
    new.pending == None,
    // An exact window. With an open `>=` bound one Cancel could set
    // cooldown_until to 2^63-1: Propose's `tx_lower >= cooldown_until` would
    // never hold again, Propose and Enact pin cooldown_until unchanged, and
    // Cancel needs a pending that could never be created. That would brick the
    // sole upgrade rail, since only logic_hash is swappable.
    new.cooldown_until == tx_upper_ms + cancel_cooldown_ms,
    new.epoch == old.epoch,
    ruleset_eq(new.current, old.current),
    admin_eq(new.admin, old.admin),
  }
}

// ---------------------------------------------------------------------------
// Tests. The timelock, epoch monotonicity, unsigned paths and the
// handover-brick guard are the load-bearing ones.
// ---------------------------------------------------------------------------

fn t_rules(tag: ByteArray) -> RuleSet {
  RuleSet { logic_hash: tag, policy_hash: tag, marker_policy: tag }
}

/// A legitimate upgrade changes only logic_hash; the custody roots stay at
/// t_datum()'s #"01".
fn t_rules_logic(logic: ByteArray) -> RuleSet {
  RuleSet { logic_hash: logic, policy_hash: #"01", marker_policy: #"01" }
}

fn t_admin() -> Admin {
  Admin { keys: [#"aa", #"bb", #"cc"], threshold: 2 }
}

fn t_datum() -> RegistryDatum {
  RegistryDatum {
    epoch: 7,
    current: t_rules(#"01"),
    pending: None,
    admin: t_admin(),
    cooldown_until: 0,
  }
}

fn t_pending(eff: Int) -> PendingUpdate {
  PendingUpdate {
    rule_set: t_rules_logic(#"02"),
    new_admin: None,
    effective_after: eff,
  }
}

test registry_admin_signed_meets_threshold() {
  admin_signed(t_admin(), [#"bb", #"aa"])
}

test registry_admin_signed_below_threshold_rejected() {
  !admin_signed(t_admin(), [#"aa"])
}

test registry_admin_signed_duplicate_admin_keys_dont_double_count() {
  // A key listed twice must not let one signer meet M=2.
  let dup = Admin { keys: [#"aa", #"aa", #"bb"], threshold: 2 }
  !admin_signed(dup, [#"aa"])
}

test registry_admin_valid_rejects_brick_configs() {
  and {
    admin_valid(t_admin()),
    !admin_valid(Admin { keys: [], threshold: 1 }),
    !admin_valid(Admin { keys: [#"aa"], threshold: 0 }),
    !admin_valid(Admin { keys: [#"aa"], threshold: 2 }),
    !admin_valid(Admin { keys: [#"aa", #"aa"], threshold: 1 }),
  }
}

test registry_propose_happy_path() {
  let old = t_datum()
  let up = 1_000_000
  let new =
    RegistryDatum {
      ..old,
      pending: Some(t_pending(up + registry_timelock_ms)),
    }
  check_propose(old, new, 500_000, up, True)
}

test registry_propose_unsigned_rejected() {
  let old = t_datum()
  let up = 1_000_000
  let new =
    RegistryDatum { ..old, pending: Some(t_pending(up + registry_timelock_ms)) }
  !check_propose(old, new, 500_000, up, False)
}

test registry_propose_short_timelock_rejected() {
  let old = t_datum()
  let up = 1_000_000
  // one ms short of the timelock
  let new =
    RegistryDatum {
      ..old,
      pending: Some(t_pending(up + registry_timelock_ms - 1)),
    }
  !check_propose(old, new, 500_000, up, True)
}

test registry_propose_second_pending_rejected() {
  let up = 1_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(9)) }
  let new =
    RegistryDatum { ..old, pending: Some(t_pending(up + registry_timelock_ms)) }
  !check_propose(old, new, 500_000, up, True)
}

test registry_propose_during_cooldown_rejected() {
  let up = 1_000_000
  let old = RegistryDatum { ..t_datum(), cooldown_until: 600_000 }
  let new =
    RegistryDatum { ..old, pending: Some(t_pending(up + registry_timelock_ms)) }
  // tx.lower 500k < cooldown 600k
  !check_propose(old, new, 500_000, up, True)
}

test registry_propose_cannot_mutate_current_or_epoch_or_admin() {
  let old = t_datum()
  let up = 1_000_000
  let base =
    RegistryDatum { ..old, pending: Some(t_pending(up + registry_timelock_ms)) }
  and {
    !check_propose(
      old,
      RegistryDatum { ..base, current: t_rules(#"ff") },
      500_000,
      up,
      True,
    ),
    !check_propose(old, RegistryDatum { ..base, epoch: 8 }, 500_000, up, True),
    !check_propose(
      old,
      RegistryDatum {
        ..base,
        admin: Admin { keys: [#"ee"], threshold: 1 },
      },
      500_000,
      up,
      True,
    ),
  }
}

test registry_propose_invalid_handover_admin_rejected() {
  let old = t_datum()
  let up = 1_000_000
  let bricked = Admin { keys: [#"aa"], threshold: 2 }
  let p =
    PendingUpdate {
      rule_set: t_rules_logic(#"02"),
      new_admin: Some(bricked),
      effective_after: up + registry_timelock_ms,
    }
  !check_propose(
    old,
    RegistryDatum { ..old, pending: Some(p) },
    500_000,
    up,
    True,
  )
}

test registry_enact_happy_path_permissionless() {
  let eff = 5_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(eff)) }
  let new =
    RegistryDatum {
      ..old,
      epoch: old.epoch + 1,
      current: t_rules_logic(#"02"),
      pending: None,
    }
  // check_enact takes no signature: enactment is permissionless.
  check_enact(old, new, eff)
}

test registry_enact_before_timelock_rejected() {
  let eff = 5_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(eff)) }
  let new =
    RegistryDatum {
      ..old,
      epoch: old.epoch + 1,
      current: t_rules_logic(#"02"),
      pending: None,
    }
  !check_enact(old, new, eff - 1)
}

test registry_enact_wrong_rules_rejected() {
  let eff = 5_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(eff)) }
  let new =
    RegistryDatum {
      ..old,
      epoch: old.epoch + 1,
      current: t_rules_logic(#"99"),
      pending: None,
    }
  !check_enact(old, new, eff)
}

test registry_enact_epoch_must_strictly_increment() {
  let eff = 5_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(eff)) }
  let same_epoch =
    RegistryDatum { ..old, current: t_rules_logic(#"02"), pending: None }
  let jump =
    RegistryDatum {
      ..old,
      epoch: old.epoch + 2,
      current: t_rules_logic(#"02"),
      pending: None,
    }
  and {
    !check_enact(old, same_epoch, eff),
    !check_enact(old, jump, eff),
  }
}

test registry_enact_applies_admin_handover() {
  let eff = 5_000_000
  let cmatra = Admin { keys: [#"11", #"22", #"33", #"44", #"55"], threshold: 3 }
  let p =
    PendingUpdate {
      rule_set: t_rules_logic(#"02"),
      new_admin: Some(cmatra),
      effective_after: eff,
    }
  let old = RegistryDatum { ..t_datum(), pending: Some(p) }
  let new =
    RegistryDatum {
      ..old,
      epoch: old.epoch + 1,
      current: t_rules_logic(#"02"),
      admin: cmatra,
      pending: None,
    }
  let keep_old_admin =
    RegistryDatum {
      ..old,
      epoch: old.epoch + 1,
      current: t_rules_logic(#"02"),
      pending: None,
    }
  and {
    check_enact(old, new, eff),
    // refusing the handover (keeping the old admin) must be rejected
    !check_enact(old, keep_old_admin, eff),
  }
}

// A propose or enact that rotates either custody root is refused; only
// logic_hash may be swapped.
test registry_propose_rotating_policy_hash_rejected() {
  let old = t_datum()
  let up = 1_000_000
  let bad =
    PendingUpdate {
      rule_set: RuleSet {
        logic_hash: #"02",
        policy_hash: #"ff",
        marker_policy: #"01",
      },
      new_admin: None,
      effective_after: up + registry_timelock_ms,
    }
  !check_propose(old, RegistryDatum { ..old, pending: Some(bad) }, 500_000, up, True)
}

test registry_propose_rotating_marker_policy_rejected() {
  let old = t_datum()
  let up = 1_000_000
  let bad =
    PendingUpdate {
      rule_set: RuleSet {
        logic_hash: #"02",
        policy_hash: #"01",
        marker_policy: #"ff",
      },
      new_admin: None,
      effective_after: up + registry_timelock_ms,
    }
  !check_propose(old, RegistryDatum { ..old, pending: Some(bad) }, 500_000, up, True)
}

test registry_enact_rotating_policy_hash_rejected() {
  // Even if a rotation slipped into `pending`, enact never applies it.
  let eff = 5_000_000
  let bad = RuleSet { logic_hash: #"02", policy_hash: #"ff", marker_policy: #"01" }
  let old =
    RegistryDatum {
      ..t_datum(),
      pending: Some(
        PendingUpdate { rule_set: bad, new_admin: None, effective_after: eff },
      ),
    }
  let new =
    RegistryDatum { ..old, epoch: old.epoch + 1, current: bad, pending: None }
  !check_enact(old, new, eff)
}

test registry_enact_rotating_marker_policy_rejected() {
  let eff = 5_000_000
  let bad = RuleSet { logic_hash: #"02", policy_hash: #"01", marker_policy: #"ff" }
  let old =
    RegistryDatum {
      ..t_datum(),
      pending: Some(
        PendingUpdate { rule_set: bad, new_admin: None, effective_after: eff },
      ),
    }
  let new =
    RegistryDatum { ..old, epoch: old.epoch + 1, current: bad, pending: None }
  !check_enact(old, new, eff)
}

test registry_cancel_happy_arms_cooldown() {
  let up = 2_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(9_000_000)) }
  let new =
    RegistryDatum {
      ..old,
      pending: None,
      cooldown_until: up + cancel_cooldown_ms,
    }
  check_cancel(old, new, up, True)
}

test registry_cancel_unsigned_rejected() {
  let up = 2_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(9_000_000)) }
  let new =
    RegistryDatum {
      ..old,
      pending: None,
      cooldown_until: up + cancel_cooldown_ms,
    }
  !check_cancel(old, new, up, False)
}

// Refuses a Cancel that sets cooldown_until to 2^63-1, which would brick
// governance for good (see check_cancel). Reachable by a compromised admin
// quorum or an off-chain units bug.
test registry_cancel_oversized_cooldown_rejected() {
  let up = 2_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(9_000_000)) }
  let bricked =
    RegistryDatum {
      ..old,
      pending: None,
      cooldown_until: 9_223_372_036_854_775_807,
    }
  !check_cancel(old, bricked, up, True)
}

test registry_cancel_without_cooldown_rejected() {
  let up = 2_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(9_000_000)) }
  let new = RegistryDatum { ..old, pending: None }
  // cooldown_until left at 0
  !check_cancel(old, new, up, True)
}

test registry_cancel_cannot_mutate_rules_or_epoch() {
  let up = 2_000_000
  let old = RegistryDatum { ..t_datum(), pending: Some(t_pending(9_000_000)) }
  let base =
    RegistryDatum {
      ..old,
      pending: None,
      cooldown_until: up + cancel_cooldown_ms,
    }
  and {
    !check_cancel(
      old,
      RegistryDatum { ..base, current: t_rules(#"ff") },
      up,
      True,
    ),
    !check_cancel(old, RegistryDatum { ..base, epoch: 8 }, up, True),
  }
}
