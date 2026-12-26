# Testing notes (fork-local)

Earned in the qualification window of 2026-12-25 (Amperstrand/amperstrand-ops#180,
Amperstrand/lightning-playground#261). Each line cost time once.

## Run the suites so that a hang is reported

- `cargo test` has no per-test timeout. A hung test prints nothing and never
  fails; one deadlock cost most of an hour of a session. `cargo-nextest` is
  installed on the development box:

  ```sh
  CARGO_TARGET_DIR=/storage/vls-target cargo nextest run -p vls-core --features test_utils --lib
  ```

  Without it: `timeout 600 cargo test …`.
- On a hang: take a thread backtrace first
  (`gdb -p <pid> -batch -ex 'thread apply all bt'`), then stop the process by
  that pid. Never `pkill -f`.
- The pinned suite commands are in `docs/splice-status.md` (`[vls]` block):
  unit, scenario (`splice_trace`), restore (`vls-core-test`), fuzz
  (`RUSTFLAGS=--cfg=fuzzing`).
- The fuzz seeds are checked in. After changing a seed or the harness model:
  `cd fuzz && RUSTFLAGS=--cfg=fuzzing cargo run --bin gen_corpus`, then expect
  only the files you meant to change.
- The worktrees share one target directory: always set `CARGO_TARGET_DIR`
  (`/storage/vls-target`). The incremental cache under `debug/incremental`
  grows by gigabytes per session on a nearly full partition — remove yours at
  the end.

## Pitfalls

- **Lock guards.** `ChannelMonitor::get_state()` returns a `MutexGuard` over a
  non-reentrant mutex. Keep it alive across one more call on the monitor and
  the thread waits on itself. Scope it (`{ let s = m.get_state(); … }`) or
  clone it (`State` is `Clone`).
- **Rails: RED first.** Write the rail, run it on the unfixed code and watch it
  fail at the library line, then fix. A source mutation applied afterwards can
  disable the faulty path instead of restoring it — and then it passes and
  proves nothing.
- **Policy constants before a must-refuse.** `epsilon_sat` is 10 000, so a
  difference of exactly 10 000 is inside tolerance. `TestSimpleValidatorBuilder`
  builds a `SimpleValidator`; pass `.filter(PolicyFilter::new_permissive())` to
  model `VLS_PERMISSIVE`. The test-utils holder is the opener
  (`is_outbound: true`), so a mutual close is checked on the counterparty's
  output, not the holder's.
- **Permissive mode is not "anything goes".** `policy_err!` returns only while
  its tag is enforced; demoted, the code continues, so every site whose guard
  protects later arithmetic or indexing must stay total
  (`vls-core/src/policy_fallthrough_tests.rs`). And what is not a policy error
  — a signature over anything but a validated commitment — is not demotable.
- **Cherry-picking upstream MRs.** After an MR that changes a signature, grep
  every call site: git patches only the lines the MR knew about. Expect oracle
  tests (the fuzz ledger model, seeds) to encode the old behaviour; read the
  oracle's stated intent before updating it.
- **Formatting.** `rustfmt.toml` uses nightly options: `cargo +nightly fmt`.
  The crate carries pre-existing fmt diffs; format your own hunks and leave the
  rest.
- **Live runs against CLN** are driven from the lightning-playground harness
  (`splice-dev/upstream-cln/run.sh`, one gate at a time). Record the CLN tree,
  its patch set and the binaries' `BUILD_STAMP` with every result.
