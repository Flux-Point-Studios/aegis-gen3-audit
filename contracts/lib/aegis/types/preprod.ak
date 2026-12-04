use cardano/address.{
  Address, from_verification_key, with_delegation_key,
}

pub const min_premium: Int = 2_000_000

/// Governance timelock between ProposeUpdate and EnactUpdate, in POSIX ms.
/// Five minutes on preprod so the full cycle can be exercised on chain.
pub const registry_timelock_ms: Int = 300_000

/// Cooldown after CancelUpdate before a new ProposeUpdate, in ms (two minutes).
pub const cancel_cooldown_ms: Int = 120_000

pub const charli3_oracle_script_hash: ByteArray =
  #"221ee21e9607f766e1e1223248f67320014825169a1d98eb34c6f658"

pub const charli3_ada_usd_nft_policy: ByteArray =
  #"886dcb2363e160c944e63cf544ce6f6265b22ef7c4e2478dd975078e"

pub const orcfax_fsp_script_hash: ByteArray =
  #"0690081bc113f74e04640ea78a87d88abbd2f18831c44c4064524230"

// AegisSelf publisher payment key hash. Compiled into the oracle readers, so
// rotating it is a new vault generation.
pub const aegis_self_publisher_vkh: ByteArray =
  #"e105062171cc9e40a007c4c1ed3707381cbdfbbb7d5b755083dd740f"

// AegisSelf feed allowlist, by policy id. Slot order: ADA/USD, USDC, USDT,
// BTC, ETH. Each is a one-shot feed NFT minted under a closed policy by the
// publisher key; configs/feed-slot-mints.preprod.json records each mint.
pub const aegis_self_canonical_nfts: List<ByteArray> =
  [
    #"e9470982835ad4b077c615a3b32710a44a14b8f1af3e5ad106401362",
    // USDC and USDT are the depeg-eligible feeds and must stay in this list
    // (`depeg_feeds_are_canonical`).
    #"7902d589349c3fa80c0868d3e908179072225e7fe3a58531b28e0f02",
    #"ae8ea5c439c022f0d6fd15f3fa3117a0e73c21377ea0d213bc2f64fb",
    // Entries are only ever appended: `pyth_fallback_feed_ids_by_slot` and
    // `ceremony_role_by_slot` are positional with this list, so an insertion
    // would re-aim every later slot's fallback at the wrong Pyth id. Genesis
    // authors the registry's mandate list from it, so an edit here costs a
    // ceremony and no vault generation: membership is decided at the sale from
    // the governed `cfg.mandates`.
    #"1b1a6de944240a9f95e6cf80fe77266d91c7034a8e34009c112dc08e",
    #"8ceb33011ce19fdc4e743a1bb9e5b42180ed706c263fcb0ea7fa0347",
  ]

/// Drift guard for the allowlist above, declared beside it so an allowlist
/// edit must update this count too.
pub const canonical_nft_count: Int = 5

// Pyth fallback feed id per allowlist slot, positionally: ADA 10, USDC 07,
// USDT 08, BTC 01, ETH 02. Each asset's id matches mainnet and the slot order
// does not, because preprod appended BTC and ETH to keep the earlier pairings.
// Unlike the NFTs these ids survive re-parameterisation, so
// network_parity_tests pins them literally.
pub const pyth_fallback_feed_ids_by_slot: List<ByteArray> =
  [
    #"10",
    #"07",
    #"08",
    #"01",
    #"02",
  ]

// The ceremony identity role that owns each allowlist slot, positional with
// `aegis_self_canonical_nfts`; #"" marks a slot the ceremony mints no identity
// for. A feed role's policy must be the allowlist entry at its own index. This
// binds the assignment itself: rotating the oracle trust roots around a cycle
// keeps every role distinct and every witness valid. It is declared here
// because `AEGIS_ANCHORS_JSON` can replace the anchors wholesale.
pub const ceremony_role_by_slot: List<ByteArray> =
  [
    #"666565642e6164615f757364",
    // feed.ada_usd
    #"666565642e757364635f757364",
    // feed.usdc_usd
    #"666565642e757364745f757364",
    // feed.usdt_usd
    #"666565642e6274635f757364",
    // feed.btc_usd
    #"666565642e6574685f757364",
    // feed.eth_usd
  ]

// Flat (role, asset name) pairs for every ceremony identity role, feed or not.
// Names are `<PURPOSE>_<GENERATION>` and both halves live in this one map. A
// native feed policy id is blake2b-224 over the key alone, so a role carrying
// the right purpose from a previous generation keeps a valid witness; only
// this declared name refuses the stale label.
pub const ceremony_role_names: List<ByteArray> =
  [
    #"706f6f6c", #"41454749535f504f4f4c5f56383251",
    // pool -> AEGIS_POOL_V82Q
    #"7265676973747279", #"41454749535f52454749535452595f56383251",
    // registry -> AEGIS_REGISTRY_V82Q
    #"666565642e6164615f757364", #"41454749535f50524943455f464545445f4144415f5553445f5631",
    // feed.ada_usd -> AEGIS_PRICE_FEED_ADA_USD_V1
    #"666565642e757364635f757364",
    #"41454749535f50524943455f464545445f555344435f5553445f5631",
    // feed.usdc_usd -> AEGIS_PRICE_FEED_USDC_USD_V1
    #"666565642e757364745f757364",
    #"41454749535f50524943455f464545445f555344545f5553445f5631",
    // feed.usdt_usd -> AEGIS_PRICE_FEED_USDT_USD_V1
    #"666565642e6274635f757364",
    #"41454749535f50524943455f464545445f4254435f5553445f5631",
    // feed.btc_usd -> AEGIS_PRICE_FEED_BTC_USD_V1
    #"666565642e6574685f757364",
    #"41454749535f50524943455f464545445f4554485f5553445f5631",
    // feed.eth_usd -> AEGIS_PRICE_FEED_ETH_USD_V1
  ]

// Feeds eligible for the duration-only Depeg premium floor: USDC and USDT,
// allowlist slots 1 and 2. Restricting Depeg to genuine $1-pegged feeds keeps
// its cheap floor off a price barrier such as ADA or BTC, which would bypass
// the barrier floor, and off fatter-tailed Cardano-native stablecoins, which
// the λ=0.08 established floor under-prices.
pub const depeg_eligible_nfts: List<ByteArray> =
  [
    #"7902d589349c3fa80c0868d3e908179072225e7fe3a58531b28e0f02",
    #"ae8ea5c439c022f0d6fd15f3fa3117a0e73c21377ea0d213bc2f64fb",
  ]

// Self-provisioned Pyth State NFT policy: Pyth has no preprod deployment, and
// its withdraw script compiles the mainnet State policy into its body, so no
// byte-identical preprod re-host exists. The State datum copies mainnet's
// (same governance, same production trusted signer, valid to about 2027-05)
// with `withdraw_script` swapped to `pyth_withdraw_preprod`, whose non-withdraw
// purposes always fail so its reward account can never be deregistered. The
// mint policy is operator-signed, so the operator can burn and re-mint the
// State under this same id.
pub const pyth_state_nft_policy: ByteArray =
  #"ce5b19147723c07887bac24c1c8f0fd06d4164ea7e7751d045b02ecf"

// Pyth Lazer feed ids accepted as a policy's oracle handle, as big-endian
// bytes: BTC 1, ETH 2, USDC 7, USDT 8, ADA 16, every AegisSelf spot feed with
// a Pyth equivalent. Mirrored off-chain by api/policies.py PYTH_SPOT_FEED_IDS.
// An unlisted id fails `is_canonical_oracle_nft` closed.
pub const pyth_canonical_feed_ids: List<ByteArray> =
  [#"01", #"02", #"07", #"08", #"10"]

pub const team_address: Address =
  from_verification_key(
    #"c373e429e9da8d3a4edfe07f450f37fe494feb8deef3cd85b606e2fe",
  )
    |> with_delegation_key(
        #"757f0678d8b83f9a1373a38cb9800d0f862951305b4d221e69bccab2",
      )
