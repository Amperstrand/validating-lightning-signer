# Testing notes (fork-local)

Earned in the qualification window of 2026-12-25 (Amperstrand/amperstrand-ops#180,
Amperstrand/lightning-playground#261). Each line cost time once.

## Run the suites so that a hang is reported

- `cargo test` has no per-test timeout. A hung test prints nothing and never
  fails; one deadlock cost most of an hour of a session (2026-12-25). Run the
  pinned suites with **cargo-nextest** instead: one process per test and a hard
  per-test timeout from `.config/nextest.toml` (60 s × 5 = **5 minutes**). A
  hung test is **terminated and named** — `SLOW`, `TERMINATING`, then
  `TIMEOUT` on its own line — and the run exits 100. `cargo-nextest` is
  installed on the development box (0.9.143); the timeout was proven to fire on
  2026-12-26 with a throwaway test that sleeps forever.

  ```sh
  export CARGO_TARGET_DIR=/storage/vls-target CARGO_INCREMENTAL=0
  cargo nextest run -p vls-core --features test_utils --lib                       # unit (727, the splice rails included)
  cargo nextest run -p vls-core --features test_utils,splice_trace splice_scenario   # scenario (12)
  (cd vls-core-test && cargo nextest run --test splice_restore_test)             # restore (1)
  (cd fuzz && RUSTFLAGS=--cfg=fuzzing cargo nextest run)                         # fuzz (73)
  cargo test --doc                                                               # doctests — nextest does not run them
  ```

- The bound comes from the suites themselves: the slowest of the 813 tests took
  3.5 s on 2026-12-26 (`chain::tracker::tests::test_retarget`), the next 1.2 s.
  A test that legitimately needs longer gets a **named override** in
  `.config/nextest.toml` with its reason — never a higher default. To debug a
  hung test, run that one test under `cargo test <name>` inside `timeout N`,
  take the backtrace (below) while it hangs, and read it before stopping it.
- Plain `cargo test` keeps working and stays what `docs/splice-status.md`'s
  `[vls]` block names (the status authority). When you use it, bound it:
  `timeout 900 cargo test …`.
- On a hang: take a thread backtrace first
  (`gdb -p <pid> -batch -ex 'thread apply all bt'`), then stop the process by
  that pid. Never `pkill -f`.
- The same four selections as the `[vls]` block above, in nextest form, are
  what the qualification sessions run
  (`lightning-playground:test-artifacts/vls-qualification-20261226-q2/scripts/nextest-suite.sh`).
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
