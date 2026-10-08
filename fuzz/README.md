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

### `RUSTFLAGS`

Enforcing-mode tests and the `channel_enforcing` and `node_channel_enforcing` targets require:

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

Or directly:

```bash
cd fuzz
export RUSTFLAGS="-Zallow-features=proc_macro_span --cfg=fuzzing"
cargo +nightly fuzz run channel_enforcing
cargo +nightly fuzz run node_channel_enforcing
```

Unit tests for the harness (including enforcing-mode cases):

```bash
cd fuzz
RUSTFLAGS="--cfg=fuzzing" cargo test -p vls-fuzz
```

AFL (permissive only):

* `./scripts/fuzz-afl`

## Seed corpus

Checked-in seeds live under `seeds/channel_enforcing/` and `seeds/node_channel_enforcing/`.
The `corpus/` directory is
gitignored because libFuzzer writes there during local runs; copy seeds before fuzzing:

```bash
cd fuzz
cargo run --bin gen_corpus
```

`gen_corpus` writes seeds and copies them into `corpus/channel_enforcing/` for local runs.
CI does the same copy before `cargo fuzz run`.

## Reproduce a crash

When a fuzzer produces a crash file, the file will include the input that caused the crash.
You can reproduce the crash with:

* `cargo fuzz run channel ARTIFACT`
* `cargo fuzz run channel_enforcing ARTIFACT`
* `cargo fuzz run node_channel_enforcing ARTIFACT`

or for AFL:

* `cargo run --features debug,repro --bin channel-afl < ARTIFACT`
