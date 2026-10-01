---
layout: layouts/docs.njk
title: Architecture
description: Code-level architecture of the Validating Lightning Signer for contributors and maintainers - crates, core types, request dispatch, the policy engine, persistence, and chain tracking.
eleventyNavigation:
  key: Architecture
  parent: __VERSION__
  order: 3
---

# VLS Architecture

A code-level architecture guide for contributors and maintainers working across subsystems.

**Prerequisite:** Read [`docs/overview/intro.md`](../overview/intro.md) for the high-level system overview before diving in here.

> **About this document.** It was written by reading the code and cross-checking each
> claim against the current source. File and type names are the durable references; line
> numbers drift, so they are mostly omitted.

---

## 1. System Overview

### What VLS Does

VLS (Validating Lightning Signer) separates Lightning Network private keys from the node and validates every signing request against a policy engine before producing a signature.

In a standard Lightning setup, the node holds keys and signs whatever it computes. If the node is compromised, all funds are at risk. VLS moves keys to a separate process (or hardware device) that independently verifies each request is protocol-correct and policy-compliant before signing.

VLS is not just a remote signer. It is a *validating* signer: it understands the Lightning protocol well enough to reject requests that would lose funds.

### What VLS Is Responsible For

- Holding all private key material (node key, channel keys, wallet keys)
- Deriving per-channel keys via configurable key derivation styles (`Native`, `Ldk`, `Lnd`)
- Validating every signing request against the named `policy-*` rules
- Tracking channel state (commitment numbers, revocation secrets, enforcement state)
- Tracking blockchain state (headers, funding confirmations, closes)
- Persisting all signer state with anti-rollback guarantees (KVV versioning)

### What VLS Is NOT Responsible For

- Networking, peer connections, or gossip
- Routing decisions or pathfinding
- Channel negotiation logic (the node drives this; VLS validates the result)
- Broadcasting transactions
- HTLC forwarding or payment orchestration
- Who to open channels with, or whose incoming channel open requests to reject

```text
┌─────────────┐     VLS protocol      ┌──────────────────┐
│  Lightning  │ ◄───────────────────► │   VLS Signer     │
│    Node     │   (gRPC / serial /    │                  │
│  (CLN/LDK)  │    in-process)        │  Keys live here. │
└─────────────┘                       │  Policy checked  │
      │                               │  before signing. │
      │                               └──────────────────┘
┌─────────────┐                             │
│  UTXO Oracle│ ──── proofs ───────────────►│
│  (txoo)     │                             │
└─────────────┘                             │
                                     ┌──────────────────┐
┌─────────────┐                      │  Persistence     │
│  Cloud Store│ ◄── mutations ────── │  (KVV / redb)    │
│  (LSS)      │                      └──────────────────┘
└─────────────┘
```

---

## 2. Crate and Component Map

VLS is a Cargo workspace (`Cargo.toml`); some crates are excluded from the default build.

### Workspace Members

| Layer | Crate | Lib Name | Role |
|-------|-------|----------|------|
| Foundation | `vls-common` | `vls_common` | Shared helpers: hex encoding, derivation paths, logging macros |
| Foundation | `bolt-derive` | — | Proc-macro: BOLT wire serialization (`SerBolt`/`DeBolt`) |
| Foundation | `vls-policy-derive` | — | Proc-macro: generates `Optionized` variants for policy config merging |
| **Core** | **`vls-core`** | **`lightning_signer`** | **The signer: `Node`, `Channel`, policy, chain, persistence traits** |
| Protocol | `vls-protocol` | `vls_protocol` | Wire protocol message definitions (`no_std`-capable; `std` by default) |
| Protocol | `vls-protocol-signer` | — | Server-side handler: dispatches messages to `Node`/`Channel` |
| Protocol | `vls-protocol-client` | — | Client-side: implements LDK signer traits over a transport |
| Storage | `vls-persist` | — | KVV persistence with redb backend + cloud sync |
| Services | `vls-frontend` | — | Chain following, heartbeat monitoring, cloud persistence |
| Integration | `vls-proxy` | — | CLN hsmd replacement (socket build bridges CLN to vlsd via gRPC; serial build talks to an embedded signer) |
| Deployment | `vlsd` | — | Standalone signer daemon |
| Deployment | `vls-cli` | — | Admin CLI for vlsd |
| Utility | `vls-util` | — | Logging, tracing, version info |

### Excluded Crates (not built by a plain `cargo build`)

`vls-signer-stm32`, `embedded`, `wasm`, `lnrod`, `lightning-storage-server` (a sub-workspace: `lib`, `lssd`, `tests`), `vls-core-test`

`./scripts/build-all` builds `lightning-storage-server`, `vls-signer-stm32`, `embedded`, and `wasm`. `lnrod` is built separately (see CI), and `vls-core-test` is run directly with `--manifest-path vls-core-test/Cargo.toml` (see the README); `./scripts/run-llvm-cov` excludes it from coverage.

### Dependency Flow

```text
vls-common / bolt-derive / vls-policy-derive
            ↓
         vls-core  ←── the center of the system
       ↙    ↓    ↘
vls-protocol  vls-persist  vls-frontend
      ↓
vls-protocol-signer
    ↙          ↘
vls-protocol-client   vlsd
         ↘          ↙
          vls-proxy
              ↓
            lnrod
```

Note the direction of the bottom edges: `vls-proxy` depends on `vlsd` (and re-exports the protocol-client crates), and `lnrod` consumes those crates through `vls-proxy`, not directly. `vls-cli` (not shown) depends on `vlsd`. `vls-protocol-signer` also lists `vls-persist` as a dependency, currently used only by its test helpers.

`vls-core` holds the policy, state, and chain logic, and is the heart of the system. But behaviour-critical code also lives outside it: protocol dispatch and lifecycle in `vls-protocol-signer`, the daemon's request/commit ordering in `vlsd`, and the CLN bridge in `vls-proxy`. Treat `vls-core` as the center, not the whole.

### vls-core Module Map

| Module | Purpose | Key Types |
|--------|---------|-----------|
| `node` | Top-level signer entry point | `Node`, `NodeConfig`, `NodeState`, `NodeServices` |
| `channel` | Per-channel state machine | `Channel`, `ChannelStub`, `ChannelSlot`, `ChannelSetup`, `CommitmentType` |
| `policy` | Policy engine | `Policy`/`Validator` (traits), `SimpleValidator`, `OnchainValidator`, `EnforcementState` |
| `signer` | Key derivation | `KeyDerivationStyle`, `MyKeysManager`, `MultiSigner`, `VlsChannelSigner` |
| `chain` | Chain state tracking | `ChainTracker`, `ChainListener` (trait), `ListenSlot` |
| `monitor` | On-chain event detection | `ChainMonitor`, `ChainMonitorBase` |
| `tx` | Transaction construction | `CommitmentInfo2`, `HTLCInfo2`, commitment/HTLC builders |
| `wallet` | L1 wallet | `Wallet` (trait) |
| `persist` | Persistence traits | `Persist` (trait), `SeedPersist`, `Mutations` |
| `invoice` | Invoice handling | `Invoice`, `InvoiceAttributes` |
| `util` | Utilities | `VelocityControl`, `Clock` (trait), crypto helpers, logging macros |

---

## 3. Core Types and Relationships

All core types live in `vls-core` (crate name `lightning_signer`). The `lib.rs` doc comment points to `node::Node` as the entry point.

### Node (`vls-core/src/node.rs`)

`Node` is the top-level signer. One `Node` instance manages all channels for a single Lightning identity.

**Key fields:**

| Field | Type | Purpose |
|-------|------|---------|
| `channels` | `Mutex<OrderedMap<ChannelId, Arc<Mutex<ChannelSlot>>>>` | All channels, keyed by `ChannelId` |
| `tracker` | `Mutex<ChainTracker<ChainMonitor>>` | Blockchain state, with per-channel monitors |
| `validator_factory` | `Mutex<Arc<dyn ValidatorFactory>>` | Creates per-channel validators for policy checks |
| `persister` | `Arc<dyn Persist>` | Storage backend |
| `keys_manager` | `MyKeysManager` | Key derivation (node key, channel keys, wallet keys) |
| `state` | `Mutex<NodeState>` | Invoices, payments, velocity controls, allowlist |
| `clock` | `Arc<dyn Clock>` | Time source (swappable for testing) |
| `node_id` | `PublicKey` | This node's identity |

**Key methods:**
- `new_channel(...)` — allocates a `ChannelStub` and inserts it into the channels map
- `setup_channel(...)` — transitions a `ChannelStub` to a full `Channel` after negotiation
- `get_channel(channel_id)` — retrieves a `ChannelSlot` by ID
- Various signing methods: `sign_node_announcement`, `sign_bolt11_invoice`, `sign_bolt12`, `sign_gossip_message`, etc.

> There is no `ready_channel` method; the stub-to-ready transition is `setup_channel`.

**`NodeServices`** is the dependency-injection struct passed to `Node::new()`:

```rust
pub struct NodeServices {
    pub validator_factory: Arc<dyn ValidatorFactory>,
    pub starting_time_factory: Arc<dyn StartingTimeFactory>,
    pub persister: Arc<dyn Persist>,
    pub clock: Arc<dyn Clock>,
    pub trusted_oracle_pubkeys: Vec<PublicKey>,
}
```

**`NodeState`** tracks cross-channel state:

```rust
pub struct NodeState {
    pub invoices: Map<PaymentHash, PaymentState>,
    pub issued_invoices: Map<PaymentHash, PaymentState>,
    pub payments: Map<PaymentHash, RoutedPayment>,
    pub excess_amount: u64,
    pub velocity_control: VelocityControl,
    pub fee_velocity_control: VelocityControl,
    pub dbid_high_water_mark: u64,
    pub allowlist: OrderedSet<Allowable>,
    // ...
}
```

### Channel and ChannelSlot (`vls-core/src/channel.rs`)

A channel has two lifecycle phases, represented by `ChannelSlot`:

```rust
pub enum ChannelSlot {
    Stub(ChannelStub),   // After new_channel(), before setup_channel()
    Ready(Channel),      // After setup_channel(), fully operational
}
```

There are exactly two variants. Channel close/closed status is tracked separately in `EnforcementState.channel_closed` and `ChainMonitor`'s state, not in the slot enum.

**`ChannelStub`** — minimal state before channel parameters are negotiated. Key fields:
- `node: Weak<Node>`, `keys: VlsChannelSigner`, `id0: ChannelId`, `blockheight: u32`

**`Channel`** — full channel after setup:

| Field | Type | Purpose |
|-------|------|---------|
| `node` | `Weak<Node>` | Back-reference to owning node |
| `keys` | `VlsChannelSigner` | Per-channel signing keys |
| `enforcement_state` | `EnforcementState` | Commitment number tracking, revocation state |
| `setup` | `ChannelSetup` | All negotiated parameters |
| `id0` | `ChannelId` | Original channel ID |
| `id` | `Option<ChannelId>` | Final channel ID (may differ from id0) |
| `monitor` | `ChainMonitorBase` | On-chain event tracking for this channel |

**`ChannelSetup`** holds the negotiated parameters: `is_outbound`, `channel_value_sat`, `push_value_msat`, `funding_outpoint`, the holder/counterparty contest delays and shutdown scripts, `counterparty_points`, and `commitment_type`.

**`CommitmentType`** variants:
- `Legacy` — deprecated, dynamic to-remote key
- `StaticRemoteKey` — static to-remote key
- `Anchors` — deprecated
- `AnchorsZeroFeeHtlc` — current standard with anchor outputs

### EnforcementState (`vls-core/src/policy/validator.rs`)

Tracks per-channel commitment state for protocol enforcement:

| Field | Type | Purpose |
|-------|------|---------|
| `next_holder_commit_num` | `u64` | Next holder commitment number |
| `next_counterparty_commit_num` | `u64` | Next counterparty commitment number we expect to sign |
| `next_counterparty_revoke_num` | `u64` | Next commitment number we expect counterparty to revoke |
| `current_counterparty_point` | `Option<PublicKey>` | Current per-commitment point |
| `current_holder_commit_info` | `Option<CommitmentInfo2>` | Current holder commitment details |
| `current_counterparty_commit_info` | `Option<CommitmentInfo2>` | Current counterparty commitment details |
| `channel_closed` | `bool` | Set once a mutual-close *or* holder-commitment (force-close) transaction has been signed (the recovery dry run, `sign_holder_commitment_tx_for_recovery_dry_run`, signs without setting it) |
| `initial_holder_value` | `u64` | Starting balance for balance enforcement |
| `counterparty_secrets` | `Option<CounterpartyCommitmentSecrets>` | Received revocation secrets |

### Type Relationship Diagram

```text
Node ──owns──► channels: Map<ChannelId, ChannelSlot>
  │                                │
  │                         ┌──────┴──────┐
  │                    Stub(ChannelStub)  Ready(Channel)
  │                                           │
  │                              ┌────────────┼────────────┐
  │                         ChannelSetup  EnforcementState  ChainMonitorBase
  │
  ├──owns──► tracker: ChainTracker<ChainMonitor>
  │                        │
  │               listeners: OrderedMap<Key, (ChainMonitor, ListenSlot)>
  │
  ├──owns──► validator_factory: Arc<dyn ValidatorFactory>
  │                   │
  │            creates ──► Validator (per validation call)
  │
  ├──owns──► persister: Arc<dyn Persist>
  │
  └──owns──► state: NodeState (invoices, payments, velocity, allowlist)
```

---

## 4. Request / Dispatch Flow

Every signing request follows the same path through the handler layer, the core signer, and persistence.

### Handler Types (`vls-protocol-signer/src/handler.rs`)

The `Handler` trait defines the dispatch interface. Its own doc comment states there are **two** implementations: `RootHandler` (node-level messages) and `ChannelHandler` (channel-level messages).

```rust
pub trait Handler {
    fn handle(&self, msg: Message) -> Result<Box<dyn SerBolt>>;   // entry point
    fn do_handle(&self, msg: Message) -> Result<Box<dyn SerBolt>>; // dispatch logic
    fn node(&self) -> &Arc<Node>;
    fn for_new_client(&self, client_id: u64, peer_id: PubKey, dbid: u64) -> ChannelHandler;
}
```

(Abridged. The trait also declares `commit()` and `client_id()` plus a default `with_persist()` helper, and `handle()` itself has a default implementation that wraps `do_handle()`.)

There are three handler structs, but only two implement the trait:

**`InitHandler`** — a pre-`Handler` negotiation object (does **not** implement `Handler`):
- Processes `HsmdInit` / `HsmdInit2` to negotiate the protocol version
- Has `protocol_version: Option<u32>` (None until negotiation completes)
- Has its own inherent `handle`/`do_handle`, and converts to `RootHandler` via `impl Into<RootHandler>` once init succeeds

**`RootHandler`** — `impl Handler`. Dispatches node-level messages:
- Has `protocol_version: u32` (always set after negotiation)
- Handles node-level messages directly (new channel, invoice signing, chain operations, gossip signing)
- Exposes `for_new_client(...)`, which constructs a `ChannelHandler` — but it is the *daemon* (or other embedder) that calls it, per request, when the request carries a channel dbid; `RootHandler::do_handle` itself never delegates to a `ChannelHandler`

**`ChannelHandler`** — `impl Handler`. Dispatches channel-specific messages:
- Holds `channel_id` and `dbid` identifying the channel
- Handles commitment signing, HTLC signing, revocation, close, etc.

### The Full Request Path

The persistence/commit ordering is owned by the daemon, not by the handler. In `vlsd` (`vlsd/src/grpc/signer.rs`), the request path wraps each `handler.handle()` call in an explicit persistence transaction:

```text
1. Message arrives at transport (gRPC stream in vlsd, UNIX fd in vls-proxy)

2. persister.enter()                       — begin transaction (daemon)

3. The daemon picks the handler from the request context: dbid 0 → RootHandler;
   dbid > 0 → a fresh ChannelHandler built via RootHandler::for_new_client()

   Handler::handle() → Handler::do_handle()
   ├── RootHandler: large match on Message variant → calls Node methods directly
   └── ChannelHandler: large match on Message variant
       └── looks up ChannelSlot, calls Channel methods

4. Node or Channel method (vls-core)
   ├── Creates Validator from ValidatorFactory
   ├── Calls validator.validate_*() — checks each policy rule
   │   ├── Ok → proceed to signing
   │   └── Err → return error, no signature produced
   ├── Signs with derived keys
   └── Updates EnforcementState

5. persister.prepare() → Mutations         — collect any memorized state diff (daemon)
6. Persist, depending on configuration (daemon):
   ├── With LSS:   store_with_client(muts) ships the diff to the cloud, then
   │               handler.commit() finalizes
   └── Local only: redb is wrapped in TransactionalKVVStore, so writes are
                   staged during the operation; handler.commit() then applies
                   them to redb in one batch (the returned Mutations are unused)
```

### Persistence Invariant (intended vs. enforced)

`vls-protocol-signer` defines a helper, `Handler::with_persist()`, that wraps an operation and **panics if it fails after producing state mutations** — the "no stranded mutations" invariant (abridged; logging and error mapping omitted):

```rust
fn with_persist(&self, f: impl FnOnce(&Node) -> Result<()>) -> Result<Mutations> {
    let node = self.node();
    let persister = node.get_persister();
    persister.enter()?;
    let result = f(&*node);
    let muts = persister.prepare();
    match result {
        Ok(()) => Ok(muts),
        Err(e) => {
            if !muts.is_empty() {
                panic!("failed operation with stranded mutations");
            }
            Err(e)
        }
    }
}
```

**Caveat:** `with_persist` is not on the live `vlsd` request path — it has no external call sites. The daemon does its own `enter` / `prepare` / `commit` (above) and only checks for stranded mutations on *temporary* errors; on a non-temporary error, mutations may still be committed. Treat the "no stranded mutations" guarantee as an *intended* invariant that is not currently enforced globally at runtime.

### Funding-Outpoint Placeholders

Two handlers in `ChannelHandler::do_handle()` are confirmed null placeholders (both logged as "null placeholder"):

- **`CheckOutpoint`** — always returns `is_buried: true` without checking anything
- **`LockOutpoint`** — returns an empty reply (no-op)

These are specific hsmd-compatibility messages that are not implemented. **This does not mean funding is unverified in general:** the default validator stack uses `OnchainValidator`, which enforces funding burial and unspent-ness (`ensure_funding_buried_and_unspent()`) during commitment validation, unless on-chain validation is explicitly disabled (`VLS_ONCHAIN_VALIDATION_DISABLE`). See [Section 6](#6-policy-engine).

---

## 5. Wire Protocol

The wire protocol lives in `vls-protocol` (`no_std`-capable). Messages are defined in `vls-protocol/src/msgs.rs` using `#[derive(SerBolt)]` and `#[message_id(N)]`; encoding is BOLT-style binary via the `SerBolt`/`DeBolt` traits, matching CLN's hsmd wire format.

We can group the protocol messages into the following vague categories; "Representative messages" are an incomplete list of a few message types belonging to that category.

| Category | Representative messages |
|----------|-------------------------|
| Init / negotiation | `HsmdInit`, `HsmdInit2` (+ replies) |
| Channel lifecycle | `NewChannel`, `SetupChannel`, `ForgetChannel` |
| Commitment signing | `SignRemoteCommitmentTx2`, `SignLocalCommitmentTx2`, `ValidateCommitmentTx2` |
| Revocation | `ValidateRevocation`, `RevokeCommitmentTx` |
| Close | `SignMutualCloseTx2` |
| HTLC | `SignLocalHtlcTx2`, `SignRemoteHtlcTx` |
| On-chain | `SignWithdrawal`, `SignDelayedPaymentToUs`, `SignPenaltyToUs` |
| Chain | `AddBlock`, `RemoveBlock`, `GetHeartbeat` |
| Payments | `PreapproveInvoice`, `PreapproveKeysend`, `SignInvoice` |
| Identity | `Ecdh`, `SignChannelAnnouncement`, `SignGossipMessage`, `SignBolt12` |
| Utility | `Ping` / `Pong`, `NodeInfo`, `TipInfo` |

Protocol versioning: `MIN_PROTOCOL_VERSION = 2`, `DEFAULT_MAX_PROTOCOL_VERSION = 6`. The node and signer negotiate a common version during init; `VLS_MAX_PROTOCOL_VERSION` overrides the signer's maximum (it can lower *or* raise it; an unparseable value panics).

> A full message catalog (IDs, fields, direction) is out of scope here and is the subject of a planned `docs/protocol-reference.md`. Treat `vls-protocol/src/msgs.rs` as the source of truth for message IDs.

---

## 6. Policy Engine

The policy engine is VLS's security core. It decides whether a signing request is safe.

### Architecture

```text
ValidatorFactory
    │
    └── make_validator(network, node_id, channel_id) → Arc<dyn Validator>
                                                            │
                                              ┌─────────────┴─────────────┐
                                         SimpleValidator          OnchainValidator
                                         (all policy rules)      (wraps SimpleValidator,
                                                                   adds funding-burial check)
```

**`ValidatorFactory`** (trait, `policy/validator.rs`) creates `Validator` instances. A fresh validator is created per validation call to ensure correct context for each channel's parameters.

**`Validator`** (trait, `policy/validator.rs`) includes methods covering channel-setup validation, commitment validation (holder and counterparty), HTLC validation, mutual-close validation, sweep validation (delayed, counterparty-HTLC, justice), revocation validation, on-chain transaction validation, block validation, payment-balance/CLTV validation, invoice validation (BOLT-11 and unsigned BOLT-12), plus commitment-state management (`set_next_holder_commit_num`, etc.) and decode helpers.

**`SimpleValidator`** (`policy/simple_validator.rs`) implements the policy rules with configurable thresholds via `SimplePolicy`.

**`OnchainValidator`** (`policy/onchain_validator.rs`) wraps a `SimpleValidator`, delegating most methods to it but adding funding burial/unspent verification (`ensure_funding_buried_and_unspent()`) to commitment validation. This is the default stack unless `VLS_ONCHAIN_VALIDATION_DISABLE` is set (see `vlsd/src/util/validation.rs`).

**`NullValidator`** (`policy/null_validator.rs`) passes all validation (testing only, gated behind the `test_utils` feature). It wraps a `SimpleValidator`, delegating the decode methods (including `decode_and_validate_htlc_tx` and `decode_and_validate_mutual_close_tx`, which still run recomposition checks) and returning `Ok(())` from the `validate_*` methods it overrides. Trait default methods it does not override, such as `validate_invoice`, `validate_bolt12_invoice_unsigned`, `validate_payment_cltv` and `validate_block`, still enforce policy.

### SimplePolicy

`SimplePolicy` (`simple_validator.rs`) configures the thresholds:

| Field | Type | Purpose |
|-------|------|---------|
| `min_delay` / `max_delay` | `u16` | Contest delay bounds (blocks) |
| `max_channel_size_sat` | `u64` | Maximum channel value |
| `max_htlcs` | `usize` | Maximum in-flight HTLCs |
| `max_htlc_value_sat` | `u64` | Maximum HTLC value |
| `min_feerate_per_kw` / `max_feerate_per_kw` | `u32` | Fee rate bounds |
| `use_chain_state` | `bool` | Enable chain-aware CLTV validation. Defaults to `false` on purpose: the feature was alpha level when added, and the default can change once it is stable |
| `enforce_balance` | `bool` | Enforce holder balance tracking (defaults to `false`) |
| `global_velocity_control` | `VelocityControlSpec` | Rate limiting for value flow |
| `fee_velocity_control` | `VelocityControlSpec` | Rate limiting for fees |
| `filter` | `PolicyFilter` | Rules to downgrade from error to warning |
| `max_channels` | `usize` | Maximum number of channels |

Six more fields are omitted from the table for brevity: `epsilon_sat`, `max_routing_fee_msat`, `max_feerate_percentage`, `cltv_delta`, `dev_flags`, `max_invoices`.

The `vls-policy-derive` proc-macro generates an `OptionizedSimplePolicy` (every field wrapped in `Option<T>`) with `merge()` / `resolve_defaults()` methods.

> **Important:** this optionized merge model exists in policy code, but it is **not wired into `vlsd`'s config ingestion.** `SignerArgs.policy` is `#[clap(skip)]` and `vlsd`'s TOML parser drops table sections, so a `[policy]` block in a config file has no effect. Policy defaults are determined by `--network`. See [`docs/operations/configuration.md`](../operations/configuration.md).

### Recomposition Pattern

A number of structural policy rules are enforced by **recomposition**: rebuilding the expected transaction from validated parameters and comparing it against the submitted transaction.

For HTLC transactions (`simple_validator.rs`):
1. Rebuild the HTLC transaction using LDK's `build_htlc_transaction()`
2. Compute the sighash of both the original and recomposed transaction
3. If sighashes don't match, reject with `policy-htlc-other`

For mutual close transactions:
1. Build a `ClosingTransaction` from channel parameters
2. Compare the recomposed transaction against the submitted one
3. If they differ, reject

This enforces correct structure (scripts, locktimes, sequences, outputs) without checking each field individually. The tradeoff: mismatches produce a generic error rather than pinpointing the offending field.

### PolicyFilter (`policy/filter.rs`)

`PolicyFilter` can downgrade specific policy violations from errors to warnings:

```rust
pub struct PolicyFilter {
    pub rules: Vec<FilterRule>,  // Processed in order, first match wins
}

pub struct FilterRule {
    pub tag: String,              // The policy error tag (e.g., "policy-commitment-fee-range")
    pub is_prefix: bool,          // Match as prefix or exact
    pub action: FilterResult,     // Error or Warn
}
```

Use case: production deployments may temporarily relax specific rules during protocol upgrades. Note that a filter tag must match the tag the code actually emits. A second caveat: not every emission site is filterable — checks that raise errors via the free `policy_error()` helper (in `simple_validator.rs`, `channel.rs` and `node.rs`) bypass the filter entirely; notably `policy-htlc-other` (the HTLC recomposition tag) and `policy-channel-original-channel-id-reuse` (DBID reuse) cannot be downgraded to a warning.

### Policy Rule Status

The canonical rule specification is [`docs/security/policy-controls.md`](../security/policy-controls.md). An independent audit found documentation drift (rule counts, and rules present in code but not documented) and a disabled check (`policy-sweep-fee-range`, since re-enabled for single-input sweeps; multi-input sweeps are still skipped, see `TODO(522)`). Rather than duplicate counts that go stale, treat `docs/security/policy-controls.md` as the source of truth.

---

## 7. Persistence Model

### The Persist Trait (`vls-core/src/persist/mod.rs`)

The `Persist` trait defines the storage interface for all signer state.

**CRUD operations:**
- `new_node()` / `update_node()` / `delete_node()` — node state
- `new_channel()` / `update_channel()` / `delete_channel()` / `get_channel()` — channel state
- `new_tracker()` / `update_tracker()` / `get_tracker()` — chain tracker state

**Transactional operations:**
- `enter()` — begin a persistence transaction
- `prepare() -> Mutations` — collect all state changes since `enter()` as `(key, (version, value))` tuples
- `commit()` — finalize the changes to storage

**Other:**
- `begin_replication() -> Result<Mutations, Error>` — full state dump for cloud replica initialization (implemented only by KVV persisters; resets all versions to 0 as a side effect)
- `recovery_required() -> bool` — whether recovery from backup is needed
- `signer_id() -> SignerId` — unique signer identifier

### KVV (Key-Version-Value) Model

State is stored as Key-Version-Value triples via the `KVVStore` trait (`vls-persist/src/kvv.rs`):

**Key format:** `node/entry/{id}`, `node/state/{id}`, `node/tracker/{id}`, `node/allowlist/{id}`, `channel/{node_id}/{chan_id}` — the ids are hex-encoded. The cloud path additionally writes a `_WRITER` last-writer key into every non-empty transaction.

**Versions** are `u64` values that must monotonically increase. `put_with_version()` enforces this — writing a version lower than the current one fails, and re-writing the current version succeeds only when the value is byte-identical (idempotent replay); a differing value fails. This enables conflict detection (cloud sync detects divergence), anti-rollback (versions must increase, preventing state replay), and incremental sync (only changed keys are transmitted via `Mutations`).

**Values** are serialized structs (JSON via `JsonFormat` in production).

### `Mutations` Type

```rust
pub struct Mutations(Vec<(String, (u64, Vec<u8>))>);
```

A list of `(key, (version, value))` tuples. HMACs over a mutation set (for secure transmission to cloud storage) are computed by the separate `ExternalPersistHelper` in the same module, not by `Mutations` itself.

### Persistence Stack (as wired in `vlsd`)

`vlsd` builds its persister in `make_persister` (`vlsd/src/grpc/signer.rs`):

```text
Without --lss:                           With --lss:
┌──────────────────────────────┐        ┌───────────────────────────────┐
│ KVVPersister(                │        │ KVVPersister(                 │
│   TransactionalKVVStore(     │        │   CloudKVVStore(RedbKVVStore),│
│     RedbKVVStore), Json)     │        │   Json)                       │
└──────────────────────────────┘        └───────────────────────────────┘
   local redb, one batch per request
                                       local redb + LSS cloud sync
```

- **`KVVPersister<S, F>`** adapts any `KVVStore` to the `Persist` trait, handling serialization via a `ValueFormat`.
- **`RedbKVVStore`** (`vls-persist/src/kvv/redb.rs`) is the local backend using the `redb` embedded database; it keeps an in-memory version map alongside the store.
- **`TransactionalKVVStore`** (`vls-persist/src/kvv/transactional.rs`) wraps the local store in the non-LSS path. Between `enter()` and `commit()` it stages writes in an in-memory commit log, and `commit()` applies them with one `put_batch`, which in `RedbKVVStore` is a single redb write transaction. Outside a transaction it passes writes straight through.
- **`CloudKVVStore`** wraps the local store and buffers each transaction's mutations in a commit log; the *daemon* ships that diff to LSS (`store_with_client`) for anti-rollback backup when `--lss` is configured.
- **`BackupPersister`** (`vls-persist/src/backup_persister.rs`) is an available main+backup persister pattern, but it is **not currently wired into any daemon** (vlsd/vls-proxy/lnrod) — only its own tests use it.

### Transactional Flow

`enter()` begins a transaction scope; node/channel operations stage their writes; `prepare()` returns the staged `Mutations`. With LSS configured, the daemon ships that diff to the cloud and then calls `commit()` to apply it to local redb. In the local-only path, the daemon ignores the `prepare()` result and calls `commit()` after each request, so each request's writes reach redb as one batch. The daemon owns this ordering around each request (see [Section 4](#4-request--dispatch-flow)).

---

## 8. Chain Tracking and Monitoring

### ChainTracker (`vls-core/src/chain/tracker.rs`)

`ChainTracker<L: ChainListener>` maintains the signer's view of the blockchain.

| Field | Type | Purpose |
|-------|------|---------|
| `tip` | `Headers` | Current tip (block header + filter header) |
| `height` | `u32` | Current blockchain height |
| `headers` | `VecDeque<Headers>` | Recent ancestor headers *below* the tip, kept for reorg handling |
| `listeners` | `OrderedMap<L::Key, (L, ListenSlot)>` | Per-channel monitors watching specific outpoints |
| `trusted_oracle_pubkeys` | `Vec<PublicKey>` | TXO oracle keys for proof verification |

**Key methods:** `add_block()` (process a new block with its TXO proof; notify listeners), `remove_block()` (handle a reorg), `add_listener()` / `restore_listener()`.

### ChainListener Trait

```rust
pub trait ChainListener: SendSync {
    type Key: Ord + Clone;
    fn key(&self) -> &Self::Key;
    fn on_add_block(&self, txs: &[Transaction], block_hash: &BlockHash) -> (Vec<OutPoint>, Vec<OutPoint>);
    fn on_remove_block(&self, txs: &[Transaction], block_hash: &BlockHash) -> (Vec<OutPoint>, Vec<OutPoint>);
    // ... streaming variants
}
```

Each callback returns `(watches_to_add, watches_to_remove)`. **`ListenSlot`** tracks per-listener watch state (`txid_watches`, `watches`, `seen`).

### ChainMonitor (`vls-core/src/monitor.rs`)

`ChainMonitor` implements `ChainListener` for a single channel, detecting funding confirmations, unilateral and mutual closes, and sweeps. On a unilateral close it tracks only the HTLC outputs we can spend: HTLCs we offered, and HTLCs we received whose preimage the node knows. It records these as on-chain events; it does not itself classify a close as a revoked-state breach.

Its internal `State` tracks: `funding_height`, `funding_outpoint`, `funding_double_spent_height`, `mutual_closing_height`, `unilateral_closing_height`, `closing_outpoints`, `closing_swept_height`, `our_output_swept_height`.

State transitions are driven by `StateChange` events: `FundingConfirmed`, `FundingInputSpent` (double-spend detection), `UnilateralCloseConfirmed`, `MutualCloseConfirmed`, `OurOutputSpent`, `HTLCOutputSpent`, `SecondLevelHTLCOutputSpent`.

**`is_done()`** returns true when the channel lifecycle is complete: funding double-spent, mutual close, or unilateral close with all tracked outputs swept (our output, the spendable HTLC outputs, and their second-level outputs), each buried `MIN_DEPTH` blocks, and in every branch a `forget_channel` must also have been seen. There is no timeout fallback, so a tracked output that is never swept keeps the channel from being pruned.

**`ChainMonitorBase`** is a variant of the monitor state constructible without a `CommitmentPointProvider`, used as a field in `Channel`.

### Channel Pruning

Channels are garbage-collected on the heartbeat: `Node::get_heartbeat()` calls `prune_channels()`, which deletes completed (`Ready`) channels where `monitor.is_done()` and also prunes stale `Stub` channels after `CHANNEL_STUB_PRUNE_BLOCKS`.

> A stale `FIXME(3)` comment in `find_or_create_channel` (`node.rs`, reached from `new_channel`) says channels are not garbage-collected; it is out of date relative to the pruning above. The real remaining gap is that `new_channel` is *rejected* once `max_channels` is reached, rather than pruning to free a slot.

### What Is Solid vs. Rough

**Solid:** block processing and reorg handling in `ChainTracker`; funding confirmation and double-spend detection; mutual- and unilateral-close detection; heartbeat-driven pruning of completed channels and stale stubs.

**Rough / Incomplete:** the remote LDK client (`vls-protocol-client`) cannot produce justice/sweep signatures (`todo!()`, see [Section 9](#9-integration-paths)) — the in-process loopback adapter used for testing does implement them; `CheckOutpoint`/`LockOutpoint` are null placeholders (though `OnchainValidator` still verifies funding burial during commitment validation).

---

## 9. Integration Paths

### CLN Path (vls-proxy)

VLS replaces CLN's `hsmd` binary. The `vls-proxy` crate builds these binaries:

- **`remote_hsmd_socket`** — for network-connected signers. CLN spawns it as its hsmd replacement; it runs a gRPC server (default port 7701) that `vlsd` connects to as a gRPC client (so `vlsd` dials *out* to the proxy). `SignerLoop`/`GrpcSignerPort` forward raw hsmd frames between CLN's UNIX fd and the gRPC stream (the gRPC protocol is a thin wrapper over the hsmd wire format, not a translation layer), while `SignerPortFront` gives the `Frontend` chain-data access to the remote signer. It runs `Frontend` services (chain follower, heartbeat) alongside.
- **`remote_hsmd_serial`** — same pattern but talks to an embedded VLS device over serial/USB via `SerialSignerPort`.
- **`decode-vls`** — utility to decode/inspect VLS protocol messages.

```text
CLN Node
  ↓ (UNIX fd, inherited from parent)
remote_hsmd_socket (gRPC server)
  ↕ (gRPC bidirectional stream, plaintext)
vlsd (gRPC client, dials the proxy)
  ↓
VLS Handler → Node/Channel → Policy → Persistence
```

### LDK Path (vls-protocol-client)

For LDK-based nodes, VLS integrates as a library implementing LDK's signer traits:

- **`KeysManagerClient`** implements `SignerProvider`, `NodeSigner`, `EntropySource`, `OutputSpender`.
- **`SignerClient`** implements `EcdsaChannelSigner`, `ChannelSigner`.

Each signing operation becomes a VLS protocol message sent over a `Transport` (gRPC, in-process, etc.).

**Significant gaps** (confirmed `todo!()` in code):

| Method | Status | Impact |
|--------|--------|--------|
| `sign_justice_revoked_output` | `todo!()` | Cannot punish breaches |
| `sign_justice_revoked_htlc` | `todo!()` | Cannot sweep revoked HTLCs |
| `sign_counterparty_htlc_transaction` | `todo!()` | Cannot sweep counterparty HTLCs |
| `sign_holder_keyed_anchor_input` | `todo!()` | Cannot spend anchor outputs |
| `sign_splice_shared_input` | `todo!()` (#538) | No splicing support |
| `new_funding_pubkey` (`ChannelSigner`) | `todo!()` (#538) | No splicing support |

`unsafe_sign_holder_commitment` delegates to `sign_holder_commitment`, and `sign_bolt12_invoice` is implemented through the `SignBolt12Invoice` message. The remaining `unimplemented!()` calls reject phantom-node recipients and tweaked ECDH.

The on-chain justice/sweep path is unexercised. This is the most significant gap for production LDK deployments.

### Reference Node (lnrod)

`lnrod` is a complete LDK-based Lightning node that integrates VLS. It serves as an integration-test vehicle (used with `SIGNER=vls-grpc`) and a reference implementation for LDK integrators. It has its own admin gRPC API (`lnrod/src/admin/admin.proto`) and a `NullTransport` mode that runs VLS in-process without persistence (for testing).

> **Maturity:** the CLN path is considered almost production-ready, outside of splicing. The LDK path is largely beta level.

---

## 10. Deployment Layer

### vlsd (Signer Daemon)

`vlsd` (`vlsd/src/main.rs`, `vlsd/src/grpc/signer.rs`) is the main production binary. On startup it:

1. Parses config from CLI args + an optional TOML file (`--config`); a handful of environment variables are read ad hoc elsewhere, not as part of config parsing
2. Creates or restores the signer from persisted state (redb)
3. If `--lss` is configured, connects to the Lightning Storage Server first and syncs state (including restoring local state from the cloud when local storage is empty)
4. Optionally starts a JSON-RPC admin server **only if RPC credentials are configured** (`--rpc-user`/`--rpc-pass` or `--rpc-cookie`); otherwise it logs a warning and skips it
5. Connects out as a gRPC client to the node's proxy (`remote_hsmd_socket`) and serves the bidirectional signing stream

`vlsd` also supports recovery mode (`--recover-to`) for sweeping funds; see [`docs/operations/configuration.md`](../operations/configuration.md).

**Multi-node support.** In this document, *multi-node* means one `vlsd` signing for several Lightning nodes. `vlsd` does not do this today: it loads a single seed (stored under the key `node`) and runs exactly one `Node`, and `HandlerBuilder::build` asserts that persisted state holds at most one node. To sign for several Lightning nodes, run one `vlsd` per node. They can share one LSS server, which keys stored data by client.

The only multi-node code is `vls-core`'s `MultiSigner` (`vls-core/src/signer/multi_signer.rs`), which holds several `Node`s, each derived from its own seed. It is used by `lnrod`'s local signer and by tests, not by `vlsd`, and the multi-node functional tests in `vls-core-test/tests/functional_test.rs` are currently `#[ignore]`d. It is alpha level, and it is not clear there is any case where multi-node is useful, so it may be removed at some point.

### Frontend Services (vls-frontend)

`vls-frontend` provides the services that feed chain data to the signer and back its state up. Note that **`vlsd` does not run the `Frontend` itself.** In the CLN deployment it is the proxy (`remote_hsmd_socket`) that constructs and starts the `Frontend` (`vls-proxy/src/socket_main.rs`); `vlsd` only uses the `external_persist` module (the LSS client) for cloud sync.

The `vls-frontend` modules:

1. **Chain follower** (`chain_follower`) — polls the txoo oracle for new blocks and feeds `TxoProof`s to the `ChainTracker`. Started by `Frontend::start()` (i.e. in the proxy); the heartbeat is driven from here.
2. **External persist** (`external_persist`) — ships state mutations to LSS cloud storage for anti-rollback. Used directly by `vlsd` when `--lss` is set.
3. **Heartbeat** (`heartbeat`) — signed heartbeats proving the signer is alive and sees the correct chain.

Key traits: `ChainTrackDirectory` (provides `ChainTrack` instances for nodes) and `ChainTrack` (add/remove block, tip info, watches, heartbeat).

### Payment Approval

The `Approve` trait (`vls-protocol-signer/src/approver.rs`) provides external approval for `PreapproveInvoice` / `PreapproveKeysend` and for on-chain payments to unknown destinations (`approve_onchain`). `WarningPositiveApprover` auto-approves. When `VLS_AUTOAPPROVE=1` (handled in `vls-util`; `VLS_PERMISSIVE=1` implies the same), all payments are auto-approved — intended for integration testing, not production.

---

## 11. Security Model

### What VLS Protects Against

1. **Compromised node** — even with full node control, the attacker cannot produce signatures for invalid transactions
2. **State rollback** — KVV versioning plus cloud backup prevents replaying old state to re-sign revoked commitments
3. **Protocol violations** — the policy engine rejects non-compliant requests
4. **Value theft** — commitment transactions are validated for correct values and fees
5. **Routing abuse** — HTLC values and balances are checked

### What VLS Does NOT Fully Protect Against (current limitations)

1. **Breach response in the LDK path** — justice (penalty) signing is `todo!()` in `vls-protocol-client`, so LDK + VLS cannot currently punish a breach. (The on-chain monitor tracks closes and sweeps but does not itself classify a close as a revoked-state breach.)
2. **Sweep fee siphoning (multi-input sweeps)** — `policy-sweep-fee-range` is enforced for single-input sweep transactions. For multi-input sweeps it is skipped with a warning, because only one input's value is known (`TODO(522)`).
3. **Settled-HTLC preimage handling** — there is no explicit `policy-commitment-payment-settled-preimage` tag in code (it exists only in docs). It is likely covered by the existing preimage/balance accounting under another tag, but that has not been confirmed.
4. **`CheckOutpoint`/`LockOutpoint` placeholders** — these specific hsmd-compat messages are unimplemented (always return success). Funding burial/unspent is still verified by `OnchainValidator` during commitment validation (default-on unless `VLS_ONCHAIN_VALIDATION_DISABLE`).
5. **Loss of signer state** — loss of the seed is unrecoverable. Loss of *local* state is recoverable only when LSS is configured (`vlsd` restores it from the cloud at startup); without `--lss` there is no state-loss recovery.
6. **Liveness attacks** — if the node never forwards signing requests, funds are locked (the heartbeat helps detect this).

### Security-Critical Code Paths

`vls-core/src/policy/simple_validator.rs` (every policy check), `vls-core/src/channel.rs` (enforcement state, signing), `vls-core/src/chain/tracker.rs` (chain state), `vls-core/src/monitor.rs` (close/sweep detection), `vls-core/src/persist/` (state integrity).

---

## 12. Key Design Decisions

### Why Separate Keys from the Node?

A compromised Lightning node with key access can sign a transaction that sends all funds to an attacker. By separating keys into a validating signer, even a fully compromised node cannot steal funds — the signer independently verifies every request.

### Why `no_std` Support?

VLS can run on bare-metal embedded hardware (STM32 microcontrollers). `vls-core` and `vls-protocol` support `no_std` via feature flags, using `alloc` instead of the standard library. This enables hardware security module deployments.

### Why a Custom Wire Protocol?

VLS's protocol is derived from CLN's hsmd protocol, ensuring drop-in compatibility with CLN. The `SerBolt`/`DeBolt` traits provide BOLT-style binary serialization matching CLN's wire format.

### Why KVV (Key-Version-Value)?

Monotonically increasing versions enable anti-rollback. If a signer's local state is rolled back (e.g., from a backup), the cloud store detects the version regression and rejects it, preventing an attacker from replaying old state to re-sign revoked commitments.

### Why Separate ValidatorFactory, PolicyFilter, and Handlers?

- **ValidatorFactory** creates per-channel validators because each channel has different parameters (commitment type, delays, keys). A fresh validator per call ensures correct context.
- **PolicyFilter** lets production deployments temporarily relax specific rules without modifying validator code — useful during protocol upgrades or known-benign violations.
- **Handler separation** (Init → Root → Channel) mirrors the protocol lifecycle: negotiate first, then dispatch node-level or channel-level messages.

---

## 13. Current Limitations and Contributor Warnings

Security-impact gaps are listed in [Section 11](#11-security-model). This section covers newcomer pitfalls and operational gaps.

### Common Newcomer Misunderstandings

1. **`ChannelSlot` does not track channel closure.** It only has `Stub` and `Ready`. Closure state is in `EnforcementState.channel_closed` and the `ChainMonitor` state.
2. **`vlsd` is a gRPC *client*, not a server** (for the signer connection). It dials *out* to `remote_hsmd_socket`, which is the gRPC server. This is the opposite of what most people expect.
3. **Recomposition errors are generic.** A `policy-commitment` or `policy-htlc-other` error means you need to compare the recomposed and submitted transactions to find the offending field.
4. **Seeds are unencrypted on disk.** `FileSeedPersister` stores the seed as unencrypted hex text in a read-only `.seed` file. If this is an issue, consider encrypting your persistent storage; whether the persistent storage itself is encrypted, or VLS itself implements encryption, you would need to decrypt the seed when starting up the machine that runs `vlsd`. This can impact automation that restarts the machine and/or `vlsd` automatically to ensure uptime.
5. **gRPC between vls-proxy and vlsd has no TLS.** The connection is plaintext. This is a privacy gap and not a security gap; as `vlsd` maintains its own view of the channel state, fake nodes that manage to connect to the `vlsd` will still remain unable to steal funds, and no data is ever sent over this protocol that allows exfiltration of keys.

### Operational Gaps

- No metrics endpoint. OTLP *trace* export exists but is feature-gated behind the `otlp` feature; there is no structured metrics/alerting.
- Completed channels and stale stubs are pruned on the heartbeat (`prune_channels`); the remaining gap is that `new_channel` is rejected when `max_channels` is reached rather than pruning to free a slot (`FIXME(3)`).
- `--log-level` is parsed but not wired up; logging is controlled by `RUST_LOG`.
- Recovery (`--recover-to`) force-closes `StaticRemoteKey` and `AnchorsZeroFeeHtlc` channels from the holder side and skips other commitment types. It broadcasts the second-level HTLC transactions that are currently claimable (anchor channels need `--fee-rate` and `--input-utxo` to fund them), sweeps the `to_local` and second-level HTLC delayed outputs once the CSV delay has matured, and can sweep L1 wallet addresses (`--recover-l1-range`). `--dry-run` signs and logs without broadcasting. It does not handle a counterparty-initiated close.
- Fee accumulation tracking grows without bounds (`TODO(519)`).

---

## 14. Where to Start Reading

| Order | File | What You Learn |
|-------|------|----------------|
| 1 | `docs/overview/intro.md` | Big picture: system architecture, validation flow diagrams |
| 2 | `docs/security/policy-controls.md` | The policy rule specification — VLS's security contract |
| 3 | `vls-core/src/lib.rs` | Module layout; doc comment points to `node::Node` as entry point |
| 4 | `vls-core/src/node.rs` | `Node` struct and its API: `new_channel()`, `setup_channel()`, signing methods |
| 5 | `vls-core/src/channel.rs` | `Channel`, `ChannelSlot`, `ChannelSetup`, `CommitmentType`; `sign_counterparty_commitment_tx_phase2()` is the most important signing flow |
| 6 | `vls-core/src/policy/validator.rs` | `Validator` trait, `EnforcementState` |
| 7 | `vls-core/src/policy/simple_validator.rs` | Where all `policy-*` rules are implemented; `SimplePolicy` configuration |
| 8 | `vls-protocol-signer/src/handler.rs` | Handler dispatch: how protocol messages reach `Node`/`Channel` methods |
| 9 | `vls-protocol/src/msgs.rs` | All wire protocol message definitions |
| 10 | `vls-core/src/chain/tracker.rs` | `ChainTracker`, `ChainListener` — blockchain state management |

### For Specific Tasks

- **Adding a policy rule:** `docs/security/policy-controls.md` → `simple_validator.rs` → test files in `vls-core/src/`
- **CLN integration work:** `vls-proxy/src/socket_main.rs` → `grpc/signer_loop.rs`
- **LDK integration work:** `vls-protocol-client/src/lib.rs` (implements `EcdsaChannelSigner`, `SignerProvider`)
- **Persistence work:** `vls-core/src/persist/mod.rs` (trait) → `vls-persist/src/kvv.rs` (implementation)
- **Chain monitoring:** `vls-core/src/monitor.rs` → `vls-core/src/chain/tracker.rs`
