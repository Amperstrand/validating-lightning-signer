# Toolchain policy

A decision record. It says which Rust compiler this fork builds with, why that one, and how to
change it — so that the next change is made the same way, on purpose, and not by drift.

## The decision (2026-12-26)

**The fork pins one Rust compiler, exactly: `1.99.0`.** It is written in `rust-toolchain.toml` and,
because a workflow's toolchain action overrides that file, again in both GitHub workflows
(`.github/workflows/splice-ci.yml`, `splice-fuzz.yml`). The three must always say the same version.

**It moves when the fleet's core build image moves, and at no other time.**

## Why this version

1. **It is the fleet's Rust.** The `ci-jobvm` core image every fleet job VM is built on pins
   `1.99.0` (`tools/ci-jobvm-profiles/core.sh`, kali-live-headless — *"the fleet's Rust: stable,
   exact-pinned"*). conwrt, tollgate-rs and the router test automation pin the same. A job image for
   this repository then needs no compiler of its own: the core's is the right one.
2. **It is what this file was added for.** `rust-toolchain.toml` came into the fork on 2026-10-11
   with `channel = "1.98"` — the current stable of that week — for *fleet reproducibility*: unpinned
   toolchains had produced "the 11-toolchain zoo" on the shared build host (amperstrand-ops#8, #3).
   A pin that belongs to this fork alone defeats that purpose; the fleet's does not.
3. **Nothing in the code asks for another version.** The workspace's minimum supported Rust version
   is `1.85.0` — upstream's declaration, unchanged. Of the 427 registry crates in the lock file, 297
   declare a minimum; the highest is 1.87, declared by four crates of the wasm tooling that a
   native build never compiles. Any compiler from 1.85 up builds this tree; the question is only
   which *one*.
4. **It was verified before it was chosen.** With `rustc 1.99.0` the tree at `a6e8867c` builds from
   nothing in 48 s (16 threads, `-j 10`) and the four pinned suites pass with exactly the counts
   they have under 1.98.1:

   | suite | under 1.98.1 | under 1.99.0 |
   |---|---|---|
   | unit (`vls-core` lib) | 727 passed, 2 ignored | 727 passed, 2 skipped |
   | scenario | 12 passed | 12 passed |
   | restore | 1 passed | 1 passed |
   | fuzz corpus replay | 73 passed | 73 passed |
   | doctests | ok | ok |

   The live half of the verification — the strict splice battery on binaries built with 1.99.0 —
   is recorded below.

## Why exact, and why neither `1.98` nor `stable`

- `1.98` names whatever the newest `1.98.x` is on the day a toolchain is installed or updated.
  It resolved to 1.98.1 throughout the qualification campaign — and a further patch release would
  have moved every later build, and every binary stamp, with no commit to show for it.
- `stable` moves every six weeks. A pin must mean the same thing on two machines and on two days.
- An exact version is the only form a build image can take from the repository unattended
  (`ci-jobvm`'s `PROFILE_RUST_TOOLCHAIN=repo` refuses anything else — it wants one pin, in one
  place).

## Why not the newest stable

Upstream VLS and Core Lightning do the right thing for themselves: neither pins a toolchain, both
build their CI on the current stable (and nightly), and both promise a minimum —
`rust-version = "1.85.0"` — that they test. That is how a project tests the frontier.

This fork pins for a different reason — the fleet — and so follows the fleet. When the fleet's
core image moves, this pin moves with it: one decision, every fleet image rebuilt once, every fleet
project on the same compiler again. On 2026-12-26 the core was two minor versions behind the
newest stable (1.99.0 against 1.101.0, released 2026-12-22). Whether the core should move is the
fleet's decision, made in kali-live-headless, not here.

Upstream VLS has no `rust-toolchain.toml`, so this file is a fork-only addition and will not
conflict with an upstream sync.

## To change the pin

In this order; the record is not complete until all five are done.

1. **Build from nothing with the new compiler** — in a scratch target directory on a filesystem
   with room (a full build is about 7 GB with the test suites), never in the shared one:
   `RUSTUP_TOOLCHAIN=<new> CARGO_TARGET_DIR=<scratch> cargo build --bins --features developer,splice_trace`.
2. **The four pinned suites** (the commands are in `docs/testing-notes.md`), under
   `RUSTUP_TOOLCHAIN=<new>`. Compare the counts with the table above.
3. **Rebuild the binaries the live tests use** and write their `BUILD_STAMP` with the compiler's
   own version and commit hash (`rustc --version`; `readelf -p .comment <binary> | grep rustc`
   reads it back from a built binary).
4. **The strict splice battery on those binaries**, through the harness in lightning-playground
   (`splice-dev/upstream-cln/run.sh`, one gate at a time, arm-verified).
5. **One commit**: `rust-toolchain.toml`, both GitHub workflows, the comment at the top of
   `.gitlab-ci.yml` that names the pin, and the table in this record.

On a development box, rustup keeps each pin as its own toolchain directory. After a bump the
previous one is removed by hand (`rustup toolchain uninstall <old>`) once no other checkout
uses it — that is the "zoo" this policy exists to prevent, one directory at a time.

## Live qualification of 1.99.0

Run of 2026-12-26, 16:46–17:04Z, through the qualification harness (lightning-playground,
`splice-dev/upstream-cln/run.sh`; one gate at a time): the strict splice battery — Core Lightning's
`tests/test_splice.py`, `test_splicing.py`, `test_splicing_disconnect.py`, `test_splicing_insane.py` — with
`VLS_MODE=cln:socket VLS_PERMISSIVE=0 TIMEOUT_BOUND=2400`, against Core Lightning v26.12.1 (`5022ec69f` plus
the harness's patch `0001`; a patched tree, as is every live result of this campaign).

The binaries were built from this tree at `a6e8867c` with `rustc 1.99.0 (b940084d7 2026-09-28)`:
`vlsd` sha256 `0ba992777a1725c9dbc4edc905b687338c3a0defce18de406790edb339469ab2`, `remote_hsmd_socket`
sha256 `797aec711e597bb0f150d5a4e6df0cf612fa8c1ed4ab59a3caffc4f98a8c8501`.

| | on the 1.98.1-built binaries | on the 1.99.0-built binaries |
|---|---|---|
| passed | 68 | **68** |
| skipped — the strict skiplist, unpassable by design | 6 | **6** |
| xfailed | 1 | 1 |
| failed | 0 | **0** |

pytest exit status 0, in 17 min 37 s; the harness's own check of the arm: `ARM OK: cln:socket (189
remote_hsmd_socket starts)`.

In the repository (lightning-playground, `test-artifacts/vls-qualification-20261226-toolchain/`): the
driver's output, every line pytest printed about a test, and the tail of the node log. The full node log
(36.5 MB) is kept beside the binaries it qualifies, not in the repository:
`/storage/vls-q9-bins/qualification/strict-battery-cln-v26.12.1-run3096596.log.gz`, uncompressed sha256
`219c7c594e02971fdf52fc4f21d5f5f2ebd4a51adbaaf77eac60e210324c33b4`.

One correction, on the record: the trial script first reported the exit status of the restore and fuzz
suites from the wrong place — the status of a pipeline's last command, `tail`, which is always 0. Their pass
counts came from nextest's own summary lines and were right; the statuses were then taken from nextest itself
(`trial-rustc-1.99.0-exit-status-recheck.log`: restore 0, fuzz 0).

