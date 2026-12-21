# Fuzzing

## Setup

`cargo fuzz` requires a **nightly** Rust toolchain. The latest stable toolchain is fine for
building the `vls-fuzz` library and running unit tests.

We are not currently using address sanitization because we don't have unsafe code. We should
however also fuzz with address sanitization from time to time in case one of our dependencies
introduces a bug. That would require a nightly toolchain.

Install the fuzzing tools:

* `cargo install cargo-fuzz`

Optional, if you want support for afl:

* `cargo install cargo-afl`

See also https://www.wzdftpd.net/blog/rust-fuzzers.html

## Targets

| Target | Policy | Description |
|--------|--------|-------------|
| `channel` | permissive | Explores the channel state machine; policy violations are logged, not fatal |
| `channel_enforcing` | enforcing | Same harness with production-style policy; expected rejections are non-crashing |
| `node_channel_enforcing` | enforcing | Bare node: create, setup, forget, stub prune, mutual close, then commitment actions |
| `node_payments_enforcing` | enforcing + balance | Node-wide authorization, routing, settlement, velocity and pruning across three channels |

`channel` and `channel_enforcing` take a `Vec<Action>` (see `fuzz/src/channel.rs`).
`node_channel_enforcing` takes a `Vec<LifecycleAction>` (see `fuzz/src/node_channel.rs`).

`channel_enforcing` covers holder commitments and revocations, counterparty commitments
and revocations (with per-commitment secrets that chain), and received and offered HTLCs.
Each offered HTLC is registered as a keysend payment first, because enforcing policy rejects
outgoing funds that are neither invoiced nor routed. Any policy rejection ends the run; only a
non-policy error, or a deliberately bad action being accepted, is a crash.

`node_channel_enforcing` starts from `init_node` with no channel. It calls `new_channel`,
`setup_channel`, `forget_channel`, and `get_heartbeat` after a few empty blocks. A successful
setup attaches the commitment harness. Mutual close uses that harness's balances. Chain-monitor
completion (funding transactions, sweeps, `MIN_DEPTH`) is not part of this target.

Lifecycle preconditions (`channel does not exist`, `channel not ready`, `channel already ready
with different setup`, `too many channels`) and rejected setups or channel opens leave node
state unchanged, so the run skips them and continues. A policy rejection from mutual close or a
commitment action ends the run. Each permanent channel id must resolve back to its own channel,
and the heartbeat tip must match the chain tracker. An internal error, an unrecognized status, a
broken check, or a tagged-bad action that is accepted is a crash.

### Node payments

`node_payments_enforcing` takes a `Vec<PaymentAction>` (see `src/node_payments.rs`).
It starts with three ready, outbound `StaticRemoteKey` channels, empty initial commitments,
a shared pool of sixteen deterministic payment hashes/preimages, and a manual clock.
The enforcing `SimpleValidator` additionally enables balance accounting, limits invoice
capacity to four, and limits authorization velocity to 80,000 sat per hour. The policy is
installed when constructing the node so the velocity controller uses these limits too.

Actions independently register keysends/BOLT-11/BOLT-12 invoices, issue invoices, query
authorizations, edit draft HTLCs, validate holder commitments, revoke previous holder
commitments separately, sign counterparty commitments, reveal preimages, fail or
settle HTLCs, advance time, and trigger heartbeat cleanup. Amount and CLTV selectors exercise
fee, sub-satoshi authorization and routing boundaries; time selectors reach expiry, five-minute velocity buckets,
hourly recovery and the invoice pruning grace period. At most eight HTLCs per direction per
channel keep generated commitments and arithmetic bounded.

For BOLT-12, bit 7 of an authorization or issuance action's `variant` selects an offer
with no advertised amount. The payer supplies the selected amount in the invoice request;
the resulting unsigned/signed invoice still contains that amount. Other variants retain
the advertised-amount offer path. Checked-in seeds cover outgoing settlement, incoming
invoice fulfillment, and rejection of overpayment for amountless offers. The action byte
encoding is unchanged.

The reference ledger checks each channel's incoming minimum and outgoing maximum across
both commitment views, node-wide aggregation, authorization identity/amount, preimages and
issued-invoice markers, excess balance, velocity buckets and cleanup. Known-valid scenarios
must succeed, and predicted invalid commitments must return a policy error without changing
signer state. Registration capacity/conflict/validity errors, velocity `Ok(false)`, and unbalanced preimage
reveal rejections are checked per API and allow the sequence to continue. A predicted commitment
or holder-revocation rejection ends the sequence, preserving any earlier successful side updates. `BadBalance` probes an atomic
rejection using a temporary candidate and can continue. Unknown/duplicate preimages are
checked as legitimate no-ops where appropriate.

The model respects current API behavior: repeated keysends keep the original amount; invoice
capacity is checked before duplicate lookup; BOLT-11 issuance does not perform the BOLT-12
validity checks; issued invoices can use an internal fulfillment marker instead of a real
preimage. It also recognizes the existing `TODO(331)` workaround for temporary imbalance in
uninvoiced routed payments when total outgoing does not grow (`#589`), verifies policy
rejection when revealing a preimage on an unbalanced routed payment (`excess + incoming < outgoing`),
and verifies policy rejection when a deferred holder revocation fails re-validation. CLTV extrema are
accumulated and checked on subsequent validation.
These are documented behaviors, not claims that every intended security property is enforced.

This target exercises core payment APIs, not protocol decoding, on-chain funding/sweeps,
persistence recovery or real commitment signature verification. Invoice signatures and
BOLT-12 blinded paths are valid and deterministic. No production policy defaults are changed.

### `RUSTFLAGS`

Enforcing-mode tests and all enforcing targets require:

```bash
export RUSTFLAGS="-Zallow-features=proc_macro_span --cfg=fuzzing"
```

The `--cfg=fuzzing` flag skips real signature verification in `vls-core` so the harness can
run without full cryptographic fixtures.

## Run

Permissive channel fuzzing (default):

* `./scripts/fuzz`

Enforcing channel fuzzing:

* `./scripts/fuzz-enforcing`

Enforcing node-channel lifecycle fuzzing:

* `./scripts/fuzz-node-channel`

Enforcing node-payment fuzzing:

* `./scripts/fuzz-node-payments`

Or directly:

```bash
cd fuzz
export RUSTFLAGS="-Zallow-features=proc_macro_span --cfg=fuzzing"
cargo +nightly fuzz run channel_enforcing
cargo +nightly fuzz run node_channel_enforcing
cargo +nightly fuzz run node_payments_enforcing
```

Unit tests for the harness (including enforcing-mode cases):

```bash
cd fuzz
RUSTFLAGS="--cfg=fuzzing" cargo test -p vls-fuzz
```

AFL (permissive only):

* `./scripts/fuzz-afl`

## Seed corpus

Checked-in seeds live under `seeds/channel_enforcing/`, `seeds/node_channel_enforcing/`,
and `seeds/node_payments_enforcing/`.
The `corpus/` directory is
gitignored because libFuzzer writes there during local runs; copy seeds before fuzzing:

```bash
cd fuzz
cargo run --bin gen_corpus
```

`gen_corpus` writes seeds and copies them into each target's `corpus/<target>/` for local runs.
CI does the same copy before `cargo fuzz run`.

## Reproduce a crash

When a fuzzer produces a crash file, the file will include the input that caused the crash.
You can reproduce the crash with:

* `cargo fuzz run channel ARTIFACT`
* `cargo fuzz run channel_enforcing ARTIFACT`
* `cargo fuzz run node_channel_enforcing ARTIFACT`
* `cargo fuzz run node_payments_enforcing ARTIFACT`

or for AFL:

* `cargo run --features debug,repro --bin channel-afl < ARTIFACT`

## Running the seed/regression tests (2026-09-01, earned by a false-alarm issue)

`cargo test` in this crate MUST carry the fuzzing cfg — the tests use
dummy signatures and the sig checks are `#[cfg(fuzzing)]`-skipped:

    RUSTFLAGS="--cfg=fuzzing" cargo test

Without it, channel.rs tests fail "commit sig verify failed" — that is
the invocation, not a regression (issue #102's false alarm).

For a bounded payment smoke run, from `fuzz/` after generating seeds:

```bash
RUSTFLAGS="-Zallow-features=proc_macro_span --cfg=fuzzing" \
  cargo +nightly fuzz run -s none node_payments_enforcing -- -runs=10000 -timeout=10
```

Add `--features debug` before the target to print decoded actions when reproducing a payment
artifact. Harness unit tests assert the expected outcome of each seed, including rejection
cases; a libFuzzer replay alone only establishes that the seed does not crash.

To inspect core payment coverage using the deterministic harness tests (requires
`cargo-llvm-cov` and the toolchain's `llvm-tools-preview` component):

```bash
RUSTFLAGS="--cfg=fuzzing" cargo +nightly llvm-cov test \
  --no-rustc-wrapper --manifest-path fuzz/Cargo.toml --lib node_payments
```

Run that command from the repository root. Disabling the wrapper instruments the local
`vls-core` dependency as well as the standalone fuzz workspace.

