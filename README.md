# Aegis generation-3 validators: audit snapshot

The `contracts/` tree of Aegis's development repository at commit
`e301a1be799ce1d066cb0b981b5048948827cec1` (tag `g3-freeze-2026-12-04`), the
generation-3 code freeze. The development repository is private. Every file
under `contracts/` here is byte-identical to the same path at that commit.

It is reduced to the modules the in-scope validators and their tests depend
on. Paths and line numbers match that commit, so `contracts/x.ak:N` here is
the same line there.

## Build and test

Aiken v1.1.22, Plutus V3. Dependencies are pinned in `contracts/aiken.lock`:
stdlib v3.0.0, fuzz v2.1.1, and pyth-lazer-cardano at commit `217b5917`.

```sh
cd contracts
aiken build   # writes plutus.json
aiken check   # 2,118 tests
```

## In scope

| Validator | Purposes | Script hash, unapplied (`aiken build`) |
|---|---|---|
| `validators/sovereign_position_g3.ak` | mint, spend | `0f747d55c1ae2f9a31324bd4ca0542f146fe6bfeb0a779739a6c2cfa` |
| `validators/sovereign_book_g3.ak` | spend | `bf6de2d030ffbc7dba5afb2cc7ac0d8efd06c5446002a87415a64e8d` |
| `validators/book_table.ak` | mint, spend | `a4a38ecd147fbc8fa7763ded4950e687bd5c565fa9dbdfbec95815ea` |
| `validators/oracle_observer.ak` | withdraw | `a7050ac51ce6db2f3b3bed673f00beee7c5b9cdb73eeb626187ed956` |
| `validators/liqwid_observer.ak` | withdraw, publish | `aba7e1a9774cbe463b0c7791064d46c16506a228f958413353619d32` |
| `validators/fluid_guardian.ak` | spend | `fc5c72955e77a814ca0887e6f9a522acbaae419c67e4984f273182a9` |
| `validators/treasury_accrual.ak` | spend | `c0290725b223677f39a38c645909e9a41a7f5a53febf9539fdb378a1` |

Each module opens with a description of its role. Also in scope is every
module under `contracts/lib/aegis/` that these validators import, except
`test_helpers/`.

Deployed instances apply parameters to these scripts, so their on-chain hashes
differ from the unapplied hashes above.

## Present for the tests only

In-scope tests import these modules, so they are included. They are not part
of the review.

- `validators/sovereign_position_g2.ak`, `validators/sovereign_book.ak`:
  generation 2. Generation 3 reuses its Book rules through
  `lib/aegis/sovereign_book/book.ak`, which is in scope.
- `validators/premium_stake.ak`
- `validators/sovereign_book_tests/units_test.ak`
- `lib/aegis/test_helpers/`

## On-chain runs

These public pages link every transaction with its explorer entry:

- Preview: https://docs.fluxpointstudios.com/aegis/preview-proof
- Preprod: https://docs.fluxpointstudios.com/aegis/preprod-proof

The `fluid_guardian` run on preview is not on those pages yet. Its contract
source is unchanged since that deploy.

| Step | Transaction | Time (UTC) |
|---|---|---|
| Deploy reference script | `ef54a74086da2bd0daa3b037863a53e9368e7444ee4c5d59a2ec29691f4c8d99` | 2026-12-03 20:03:43 |
| Enroll a FluidTokens V4 loan | `f5ee8b0c1b084579eb2b462e04c884e46c229d08f67884d884e6f43fb1078e89` | 2026-12-03 20:05:39 |
| Heal: add collateral, 100 to 260 ADA | `3ac16732850929aac207afe6f25412a29d9c778cc97c876ee28935685c0022bd` | 2026-12-03 20:09:03 |
| Settle: advance to the reserve, bond returned | `5af2139bd478b127e566b02969d8c54801a381c5ead945e1ae338c26259c7ea8` | 2026-12-03 20:11:49 |

Architecture: https://docs.fluxpointstudios.com/aegis/architecture
