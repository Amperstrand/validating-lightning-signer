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

Both targets take a `Vec<Action>` as input (see `fuzz/src/channel.rs`).

`channel_enforcing` covers holder commitments and revocations, counterparty commitments
and revocations (with per-commitment secrets that chain), and received and offered HTLCs.
Each offered HTLC is registered as a keysend payment first, because enforcing policy rejects
outgoing funds that are neither invoiced nor routed. Any policy rejection ends the run; only a
non-policy error, or a deliberately bad action being accepted, is a crash.

### `RUSTFLAGS`

Enforcing-mode tests and the `channel_enforcing` target require:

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

Or directly:

```bash
cd fuzz
export RUSTFLAGS="-Zallow-features=proc_macro_span --cfg=fuzzing"
cargo +nightly fuzz run channel_enforcing
```

Unit tests for the harness (including enforcing-mode cases):

```bash
cd fuzz
RUSTFLAGS="--cfg=fuzzing" cargo test -p vls-fuzz
```

AFL (permissive only):

* `./scripts/fuzz-afl`

## Seed corpus

Checked-in seeds live under `seeds/channel_enforcing/`. The `corpus/` directory is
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

or for AFL:

* `cargo run --features debug,repro --bin channel-afl < ARTIFACT`
