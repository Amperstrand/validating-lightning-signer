# Upstream synchronization record — `upstream-sync` vs upstream `main`

Campaign 2026-12-21 (`lightning-playground` #261 lane `vls-upstream-sync`).
This branch is the integration of our splice lineage onto current upstream
VLS `main`:

```
inr2-splice-dev (ad7b8827, canonical fork line)
  ∪ d1-integration (342683a3, the EC-7/policy line)   -> merge 733357a5
  ∪ upstream/main (33dfdbbd, 2026-12-21)              -> merge d36d79b2
  + era-binding fixups                                 -> a06bf1d7
```

Merge base vs upstream: `adc1b333` (unchanged since the 2026-09-27
upstream-map). Upstream advanced 89 commits; our fork carried 129.
Upstream still has **no splice support**: `SignSpliceTx` exists as a
protocol message, the handler arm is `unimplemented!()`, and the open
MRs !907 (funding candidates) / !922 (candidate policy cap) / !876
(ChannelSlot removal) are groundwork only.

## Verified state of this branch (deterministic layers)

| Suite | Result |
|---|---|
| `cargo test -p vls-core --features test_utils,splice_trace` | 701 passed / 0 failed / 2 ignored |
| `cargo test -p vls-core … splice_scenario` | 11 passed / 0 failed |
| `cd vls-core-test && cargo test --test splice_restore_test` | 1 passed / 0 failed |
| `cd fuzz && RUSTFLAGS=--cfg=fuzzing cargo test` | 73 passed / 0 failed |
| vls-protocol-signer / vls-proxy / vlsd / vls-persist / vls-protocol / vls-protocol-client / vls-util / vls-common | 18/0, 6+3/0, 46/0, 53/0, 23/0, 8/0, 3/0, 1/0 |

Pre-merge baselines on `inr2-splice-dev` @ `ad7b8827`: unit (splice
filter) 38/0, scenario 11/0, restore 1/0.

## Conflict resolutions that changed behavior (each justified)

1. **`policy-commitment-initial-funding-value`** resolved to the
   d1-generation form: the fundee allowance for a funding era's first
   commitment is **exactly the reported `push_value`**. Upstream CLN
   landed `4d659752d` ("channeld: tell hsmd the non-opener's balance
   after a splice", first released in **v26.12**) — the full
   post-splice fundee balance, selected by channel-opener role, is now
   the unmodified-upstream report. The inr2 carried-balance term would
   double-count it (over-allowance of exactly the carried amount).
   Rails: `splice_era_totals_rails_tests.rs` (d1 generation, including
   the double-count-refusal rail) + the re-pinned #18 straggler rail.
2. **`revoke_previous_holder_commitment`**: upstream `66d5c56f`'s
   revalidate-before-revocation adopted intact (payment validation
   re-runs before any state change or secret release), with our
   era-aware `claimable_balances` (the `prev_setup` argument) inside
   it.
3. **monitor.rs**: upstream `ef931679`'s graceful
   spendable-HTLC-indices fallback (warn + track all decoded outputs)
   replaces the fork's `.expect()` panic inside our splice-aware
   closing-tx discrimination.
4. **fuzz/src/channel.rs**: upstream's rewritten harness taken
   wholesale; our funding-outpoint-first `*_phase2` twin signatures
   threaded through its call sites (and `node_payments.rs`, `node.rs`
   revoke tests). "incompatible splice setup" classified as the
   expected-lifecycle twin of upstream's "channel already ready with
   different setup" in `node_channel.rs`.

## Remaining downstream delta vs upstream `main` (33dfdbbd)

Still ~15.5k insertions over 110 files. Composition follows
`docs/upstream-map.md` groups A–H (that map's commit SHAs remain
valid against the fork line; this branch is those groups rebased onto
the merge):

- **E. Core splice engine / state model** — the main series: the
  same-number commitment model, per-funding slots, funding-view
  snapshots & stragglers, RBF two-deep `prev_prev_setup` window,
  lockin lifecycle, monitor multi-input discrimination, fundee
  conventions. *Why necessary: upstream has no splice support at all;
  this is the feature.*
- **A. Policy** — splice-aware onchain policy (`splice_pending`
  burial window), era-aware valuation, graceful claimable underflow,
  `VLS_POLICY_BACKTRACE` gate, era-blind remote-key fix, funding-era
  token on the `_phase2` twins (the wire-visible part), the
  reported-entitlement initial-funding check.
- **B. Persistence** — additive serde-defaulted `prev_setup` /
  `prev_prev_setup` on `ChannelEntry`, tracker-listener retirement at
  the splice swap.
- **C. Transport robustness** — proxy/vlsd/handler hardening (failed
  oneshot reply demotion, request-ID dedup, empty-reply →
  `TransportTransient`, stream-establishment retries, `expect`
  sweeps, `HsmdDevPreinit` v1 + replay handling). *Independent of
  splice semantics; best-first upstream candidates.*
- **D. Trace tooling** (`splice_trace` feature) + scenario rails.
- **F/G. Tests & fuzz harness** (splice_channel target + corpus,
  strict-mode rails, scenario infra).
- **H. Fork-local build config**: `[patch.crates-io] txoo` sibling
  pin, `[profile.mutants]`, `vls-core-test` lockfile.

Adopted from upstream during this merge (no longer downstream):
`66d5c56f` (revoke revalidation), `ef931679` (monitor fallback +
point off-by-two), `c14d50b7` (htlc_fulfilled policy error), the
fuzz-harness rework, deps refresh.

## Compatibility notes driving the design

- Upstream CLN `hsmd_wire.csv` is byte-identical v26.06.6 → v26.12.1 →
  master (checked 2026-12-21): no hsmd protocol drift.
- Upstream CLN v26.12 `4d659752d` makes the EC-2 fundee-balance
  convention (full post-splice balance in `push_value`) the
  unmodified-upstream semantics this signer validates against. Our
  Elements PR #9591 was closed, superseded by that commit.
- `--enable-developer` no longer exists at CLN configure time
  (3d3bf87b3, 2023): developer mode is the runtime `--developer`
  option, passed by pyln-testing automatically for `cln_version >=
  v23.11`; `hsmd_dev_preinit` (type 99) still flows to hsmd.

## 2026-12-25 — `vlsq8/compat-fallthrough`, on top of `5063a841`

Upstream `main` is still `33dfdbbd` (nothing merged since the sync), so
nothing was merged or rebased. Open upstream MRs were adopted by
cherry-pick (`-x`), each with its tests, and the fork delta shrank:

| upstream | commits here | note |
|---|---|---|
| !944 handler panics → `InvalidArgument` | `e4b51c03`, `ca088e28` | our equivalent ECDH refusal (group C) replaced by upstream's form |
| !946 `OnchainValidator` forwards defaulted methods | `7b1566cd` | one forward adapted to our 6-argument `set_next_counterparty_commit_num` |
| !948 #590 CLTV delta of the commitment being signed | `69f63a38`, `ad6977d7`, `6f5f2e81`, `d3ea16ed` | the MR predates `66d5c56f`; the revoke-time call site and the era-aware phase-2 signatures are the adaptation the MR itself needs on rebase |
| !933 shutdown wallet index | `2fd064de` | about the upfront shutdown script at setup - not mutual-close hints |
| !953 !954 !952 | `64f9c26f`, `3c0b7eb8`, `33272f6d` | wire hardening, channel cap |

Not adopted: !907 / !922 / !876 (a competing splice state model - re-`SetupChannel`
as the splice signal; do not merge), !945 (conflicts with our `vlsd` loop; its
num-0 guard is already covered).

Fixes forward, each with RED→GREEN rails: `50fa764d` (a demoted `policy_err!`
must not fall through - the live `validate_payment_cltv` underflow, an
unwrap-on-None on the splice-era close path, two host-triggerable panics in the
mutual-close decoder), `db3f354a` (upstream #600: reorg replay order and HTLC
watch-set inversion in `monitor.rs`), `67a8b726` (the counterparty commitment
we sign on a new funding is recorded at sign time; the lock-time baseline fills
only an empty slot).

The F-5 checked close (`78ec7007`, `10412ae2`) was re-verified independently:
not a weakening - every signature is over the signer's own validated
commitment; the residual path is pre-F-5 behaviour plus a typed warning, and a
refusal is node-fatal in CLN (`lightningd/peer_control.c`, `sign_last_tx`).
