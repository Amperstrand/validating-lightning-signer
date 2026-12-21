---
layout: layouts/docs.njk
title: Starter Pack
description: A practical starter pack for new Validating Lightning Signer contributors - mental model, crate map, the main runtime flow, where to start reading, and good first issues.
eleventyNavigation:
  key: Starter Pack
  parent: Contributing
  order: 1
---

# VLS Contributor Starter Pack

A practical guide for new contributors to the Validating Lightning Signer codebase. This is the condensed onboarding view; for the full code-level architecture (core types, dispatch, persistence, chain tracking), see the [Architecture guide](../architecture/index.md).

---

## What Is VLS?

VLS is a Rust library and daemon that **separates Lightning Network private keys from the node** and **validates every signing request** against a policy engine before producing a signature.

If your Lightning node gets hacked, the attacker can't steal funds — they don't have the keys, and the signer rejects any request that violates the Lightning protocol rules and any policies, such as payment velocity or onchain address destinations, that you impose.

---

## Mental Model

```
┌─────────────┐     VLS protocol     ┌──────────────────┐
│  Lightning  │ ◄──────────────────► │   VLS Signer     │
│    Node     │    (sign requests    │                  │
│  (CLN/LDK)  │     + responses)     │  Keys live here. │
└─────────────┘                      │  Policy checked  │
                                     │  before signing. │
                                     └──────────────────┘
```

Three things to understand:

1. **The split.** The node handles networking, routing, channels. The signer handles all cryptography. They communicate via a binary protocol.

2. **The policy engine.** Before signing anything, VLS checks dozens of named `policy-*` rules (`policy-commitment-fee-range`, `policy-mutual-destination-allowlisted`, etc.). If any rule fails, no signature is produced.

3. **The handler dispatch.** Protocol messages arrive, get deserialized, and routed to `Node` or `Channel` methods via a `Handler`. Each method calls the `Validator`, then signs if validation passes, then persists state.

---

## Crate Map

VLS is a Cargo workspace; some crates are excluded from the default build.

| Layer | Crate | What It Does |
|-------|-------|-------------|
| Foundation | `vls-common` | Shared helpers: hex encoding, derivation paths, logging macros |
| Foundation | `bolt-derive` | Proc-macro for BOLT wire serialization |
| Foundation | `vls-policy-derive` | Proc-macro for policy config optionization/merging |
| **Core** | **`vls-core`** | **The signer: Node, Channel, Policy, Chain, Persist traits** |
| Protocol | `vls-protocol` | Wire protocol message definitions |
| Protocol | `vls-protocol-signer` | Server-side handler: dispatches messages to Node/Channel |
| Protocol | `vls-protocol-client` | Client-side: implements LDK signer traits over transport |
| Storage | `vls-persist` | KVV persistence with redb backend + cloud sync |
| Services | `vls-frontend` | Chain following, heartbeat monitoring, cloud persistence |
| Integration | `vls-proxy` | CLN hsmd replacement (bridges CLN to vlsd via gRPC) |
| Deployment | `vlsd` | Standalone signer daemon (reference implementation) |
| Deployment | `vls-cli` | Admin CLI for vlsd (reference implementation) |
| Utility | `vls-util` | Logging, tracing, version info |

`vlsd` and `vls-cli` are reference implementations; downstream projects can build their own daemon and CLI on top of `vls-core` and the protocol crates.

Excluded crates are not built by a plain `cargo build`. `./scripts/build-all` builds `lightning-storage-server`, `vls-signer-stm32`, `embedded`, and `wasm`; `lnrod` is built separately, and `vls-core-test` is run directly with `--manifest-path vls-core-test/Cargo.toml` (see the README).

| Crate | Status | What it does |
|-------|--------|--------------|
| `vls-signer-stm32` | Hardware target | Bare-metal STM32 firmware for running the signer on a dedicated device |
| `embedded` | Example/test | Minimal `no_std` embedded signer, built with the pinned `nightly-2026-02-26` toolchain |
| `wasm` | Example/test | WebAssembly build of the signer (`wasm32-unknown-unknown`), exercised via `wasm-pack` in the browser |
| `lnrod` | Reference node | Standalone LDK-based Lightning node used to integration-test VLS end to end |
| `lightning-storage-server` | Service | Cloud storage service (`lightning-storage-server` library in `lib/` + `lssd`) giving clients rollback-resistant state storage |
| `vls-core-test` | Benchmarks/tests | Criterion benchmarks and functional tests for `vls-core` |

### Related repositories

Some components live in their own repos rather than this workspace:

| Repo | What it does |
|------|--------------|
| [`txoo`](https://gitlab.com/lightning-signer/txoo) | UTXO oracle for Bitcoin; provides chain proofs to the signer via `vls-frontend` |
| [`serde-bolt`](https://gitlab.com/lightning-signer/serde-bolt) | BOLT-style serialization/deserialization used by the protocol crates |
| [`vls-hsmd`](https://gitlab.com/lightning-signer/vls-hsmd) | System test for the CLN `hsmd` replacement that connects to VLS |
| [`vls-container`](https://gitlab.com/lightning-signer/vls-container) | Docker and container images for the VLS project |

### Dependency flow

`vls-core` is the center of everything.

```mermaid
flowchart TD
    Foundation["vls-common / bolt-derive / vls-policy-derive"]
    Foundation --> Core["vls-core"]
    Core --> Protocol["vls-protocol"]
    Core --> Persist["vls-persist"]
    Core --> Frontend["vls-frontend"]
    Protocol --> Signer["vls-protocol-signer"]
    Signer --> Client["vls-protocol-client"]
    Signer --> Daemon["vlsd"]
    Client --> Proxy["vls-proxy"]
    Daemon --> Proxy
    Proxy --> lnrod["lnrod"]
```

Note the direction of the bottom edges: `vls-proxy` depends on `vlsd` (and re-exports the protocol-client crates), and `lnrod` consumes those crates through `vls-proxy`, not directly.

---

## The Most Important Runtime Flow

Every signing request follows this path:

```
1. Message arrives at the daemon (gRPC in vlsd / serial / in-process)

2. The daemon (vlsd) deserializes the message and calls persister.enter()
   (begin transaction), then invokes the handler:

3. The daemon picks the handler from the request's dbid (0 → RootHandler,
   otherwise a fresh ChannelHandler via for_new_client), then calls
   Handler::handle() → do_handle()         [vls-protocol-signer/src/handler.rs]
       ├── RootHandler  → Node methods     (node-level: new channel, on-chain, invoice)
       └── ChannelHandler → Channel methods (channel-level: commitment, HTLC, close)

4. Node/Channel method                     [vls-core/src/node.rs, channel.rs]
   ├── Creates Validator from factory
   ├── Calls validator.validate_*()        [vls-core/src/policy/simple_validator.rs]
   │   └── Checks each policy-* rule
   │       ├── Ok → proceed
   │       └── Err → return error, no signature
   ├── Signs with channel keys
   └── Updates enforcement state

5. The daemon calls persister.prepare() → Mutations (writes staged since enter()), then:
   ├── With LSS:   ships mutations to the cloud, then handler.commit()
   └── Local only: handler.commit() writes the staged mutations to redb in one batch

6. Response serialized and returned
```

**Key invariant:** If a temporary error occurs and any mutations were produced, the daemon panics (the check lives in vlsd's request loop, not in the handler). State must never change on a transient failure.

---

## Where to Start Reading

### In this order:

1. **`docs/overview/intro.md`** — System overview and architecture diagrams. Read this first for the big picture.
2. **`docs/security/policy-controls.md`** — The policy rule specification. This is VLS's security contract.
3. **`vls-core/src/lib.rs`** — Module declarations; the doc comment points to `node::Node` as the entry point.
4. **`vls-core/src/node.rs`** — `Node` is the top-level entry point. Start with `new_channel()`, `setup_channel()`, follow the public API.
5. **`vls-core/src/channel.rs`** — `Channel` manages per-channel state. `sign_counterparty_commitment_tx_phase2()` is the most important method.
6. **`vls-core/src/policy/simple_validator.rs`** — Where most policy checks live. A handful of `policy-*` tags are emitted elsewhere (`policy/validator.rs`, `channel.rs`, `node.rs`, `policy/onchain_validator.rs`).
7. **`vls-protocol-signer/src/handler.rs`** — The dispatcher. Maps protocol messages to Node/Channel calls.
8. **`vls-protocol/src/msgs.rs`** — All wire protocol message definitions.

### The 5 most security-critical files:

1. `vls-core/src/policy/simple_validator.rs` — all policy enforcement
2. `vls-core/src/channel.rs` — channel state machine and signing
3. `vls-core/src/node.rs` — node state and key management
4. `vls-protocol-signer/src/handler.rs` — message dispatch
5. `vls-core/src/chain/tracker.rs` — chain state tracking

### For integration work:

- **CLN path:** `vls-proxy/src/socket_main.rs` → `grpc/signer_loop.rs`
- **LDK path:** `vls-protocol-client/src/lib.rs` (implements LDK's `EcdsaChannelSigner`, `SignerProvider`)
- **Daemon:** `vlsd/src/main.rs` → `vlsd/src/grpc/signer.rs`

### For testing:

- Unit tests: co-located in `vls-core/src/` (e.g., `sign_counterparty_commitment_tests.rs`)
- System tests: `vls-proxy/tests/frontend_system_test.rs` (requires `--features system-test`)
- Integration: `lnrod/tests/integration-test.py`
- Fuzz: `fuzz/` directory (see `fuzz/README.md`)
- Coverage: `./scripts/run-llvm-cov`

---

## Common Contributor Tasks

### Add a policy rule

1. Find the rule name in `docs/security/policy-controls.md` (many have "ACTION: implement")
2. Add the check in `simple_validator.rs` in the appropriate `validate_*` method
3. Tag the error with the `policy-*` string: `policy_err!(validator, "policy-my-rule", "reason")`
4. Add tests following existing patterns in `vls-core/src/` test files
5. Update `docs/security/policy-controls.md` to remove the ACTION marker

### Add a protocol message

1. Define the request (and reply) structs in `vls-protocol/src/msgs.rs` with `#[message_id(N)]` and `#[derive(SerBolt)]`, add matching variants to the `Message` enum, and add the entries to `vls-protocol/types.csv`, keeping both sorted by message ID (see `vls-protocol/README.md`)
2. Add dispatch in `handler.rs` (`RootHandler::do_handle` or `ChannelHandler::do_handle`)
3. Implement the core logic in `node.rs` or `channel.rs`
4. If needed, add client-side in `vls-protocol-client/src/lib.rs`

### Improve test coverage

1. Run `./scripts/run-llvm-cov` for baseline
2. Find untested paths (some policy rules lack tests, and several tests are `#[ignore]`d)
3. Follow existing test patterns — shared `make_test_*` helpers live in `vls-core/src/util/test_utils/`; a few test modules define their own
4. Use `test_utils` feature for test helpers

### Add persistence for new state

1. Add the new field to `NodeState` or `Channel` in `vls-core`
2. Update the serialization model: `NodeStateEntry` in `vls-persist/src/model.rs` for node state, or `ChannelEntry` in `vls-core/src/persist/model.rs` for channel state
3. Ensure the `Persist` trait methods (`update_node` / `update_channel`) capture the change
4. Add migration handling if the storage schema changes

### Fix a TODO/FIXME

- ~19 numbered `TODO(NNN)` markers (as of October 2026) track known issues (e.g., `TODO(519)`: fee accumulation, `TODO(522)`: sweep fee check skipped for multi-input txs)
- ~22 `FIXME` comments (as of October 2026) mark known problems (e.g., `FIXME(3)`: `new_channel` is rejected when `max_channels` is reached instead of pruning to free a slot)
- Find them with `rg "TODO\(|FIXME"`

---

## Glossary

| Term | Meaning |
|------|---------|
| **VLS** | Validating Lightning Signer — the project |
| **vlsd** | The standalone signer daemon binary |
| **hsmd** | CLN's "Hardware Security Module Daemon" — VLS replaces this |
| **Node** | `lightning_signer::node::Node` — top-level signer, manages all channels |
| **Channel** | `lightning_signer::channel::Channel` — per-channel state, signing |
| **ChannelSlot** | Enum: `Stub` (allocated, not setup) or `Ready` (operational) |
| **Handler** | Protocol message dispatcher: `InitHandler` → `RootHandler` + `ChannelHandler` |
| **Validator** | Trait for policy checks; `SimpleValidator` is the production implementation |
| **SimplePolicy** | Configurable thresholds (fee limits, HTLC limits, etc.) |
| **Commitment tx** | Transaction each side holds representing current channel state |
| **Revocation** | Revealing a secret that allows punishment if an old commitment is broadcast |
| **HTLC** | Hash Time-Locked Contract — conditional payment routed through channels |
| **EnforcementState** | Per-channel tracking of commitment numbers and revocations |
| **KVV** | Key-Version-Value — VLS's persistence abstraction |
| **LSS** | Lightning Storage Server — cloud backup with anti-rollback |
| **txoo** | UTXO oracle — provides chain proofs to the signer |
| **ChainTracker** | Tracks blockchain state (headers, height) within the signer |
| **ChainMonitor** | Per-channel: watches for funding confirms, closes, and sweeps (on-chain events; does not classify breaches) |
| **Frontend** | Services alongside signer: chain follower, heartbeat, cloud sync |
| **Heartbeat** | Periodic signed proof the signer is alive and sees the correct chain |
| **Allowlist** | Approved destinations for on-chain transactions |
| **dbid** | Database ID — numeric identifier for each channel |
| **lnrod** | Reference LDK-based Lightning node for testing VLS |
| **BOLT** | Basis of Lightning Technology — Lightning Network protocol specifications |
| **no_std** | Rust mode for bare-metal/embedded environments (no standard library) |
| **oid** | LDK's name for the per-channel `u64` that CLN calls `dbid`; stored in the last 8 bytes of the `ChannelId` |
| **Recomposition** | Rebuilding the expected tx from parameters and comparing byte-for-byte — how the structural rules for commitment, HTLC and mutual close transactions are enforced |
| **PolicyFilter** | Mechanism to downgrade specific policy violations from errors to warnings |
| **OnchainValidator** | Wraps SimpleValidator, adds chain-state checks (funding depth, close depth) |
| **CommitmentType** | `Legacy` (deprecated), `StaticRemoteKey`, `Anchors` (deprecated), or `AnchorsZeroFeeHtlc` (current) |

---

## Known Sharp Edges

1. **`CheckOutpoint` / `LockOutpoint` are null placeholders.** These specific hsmd-compat messages always return success (`vls-protocol-signer/src/handler.rs`). This does *not* mean funding is unverified in general: `OnchainValidator` still checks funding burial/unspent during commitment validation (default-on unless `VLS_ONCHAIN_VALIDATION_DISABLE`).

2. **`use_chain_state` defaults to `false`.** Chain-aware HTLC CLTV validation is implemented but disabled by default for both mainnet and testnet. This is intentional: the feature was alpha level when added, and the default can change once it is stable.

3. **Recomposition errors are generic.** Structural policy rules are enforced by rebuilding the expected tx and comparing. If they fail, you get "recomposed tx mismatch" (commitment / mutual close) or "sighash mismatch" (HTLC) — not which specific field was wrong.

4. **Seeds are unencrypted on disk.** `FileSeedPersister` stores the seed as hex text in a read-only `.seed` file. No encryption at rest. If this is an issue, consider encrypting your persistent storage; whether the persistent storage itself is encrypted, or VLS itself implements encryption, you would need to decrypt the seed when starting up the machine that runs `vlsd`. This can impact automation that restarts the machine and/or `vlsd` automatically to ensure uptime.

5. **gRPC has no TLS.** Communication between vls-proxy and vlsd is unencrypted. This is a privacy gap and not a security gap; as `vlsd` maintains its own view of the channel state, fake nodes that manage to connect to the `vlsd` will still remain unable to steal funds, and no data is ever sent over this protocol that allows exfiltration of keys.

6. **WASM build has debug seed logging.** `wasm/src/lib.rs` logs the seed (around line 326). Not production-ready.

---

## Suggested First Issues

Browse open starter issues on the tracker, curated by the maintainers:

[**Open `Starter Issue` work items →**](https://gitlab.com/groups/lightning-signer/-/work_items?sort=created_date&state=opened&label_name[]=Starter%20Issue&first_page_size=100)

Pick one that matches your interests, comment to claim it, and reach out on the `#vls-dev:matrix.org` channel if you have questions.

---

## Building and Testing

```bash
# Build workspace
cargo build

# Run unit tests
cargo test

# Run with test utilities
cargo test --features test_utils

# Build everything including excluded crates
./scripts/build-all

# Format (requires nightly; formats all crates with the pinned toolchain)
./scripts/fmt-all

# Code coverage
./scripts/run-llvm-cov

# Enable git hooks
./scripts/enable-githooks
```

### Development workflow

1. **Enable git hooks**: `./scripts/enable-githooks` (the pre-commit hook runs `./scripts/fmt-all --check`, which needs the pinned `nightly-2026-02-26` toolchain)
2. **Commit message format**: Present tense, imperative mood, module prefix
   - Example: `core: Add velocity control for fee rate`
3. **Changelog**: For user-facing changes, add a `Changelog-Added:`, `Changelog-Changed:`, `Changelog-Fixed:`, `Changelog-Deprecated:`, or `Changelog-Removed:` trailer to the commit body, in the form `Changelog-Added: <module>: description`
4. **Feature flags**: Use `test_utils` for testing; never enable `log-secrets` in production
5. **Communication**: Matrix channel `#vls-dev:matrix.org` for questions
6. **Starter issues**: Browse the [open `Starter Issue` work items](https://gitlab.com/groups/lightning-signer/-/work_items?sort=created_date&state=opened&label_name[]=Starter%20Issue&first_page_size=100)
