# Threat model

Validating Lightning Signer (VLS) holds Lightning keys away from the node and checks each signing request before it signs. The security goal is that a compromised Lightning node cannot move funds except through a valid Lightning protocol transition that the configured policy allows.

Read `docs/security/policy-controls.md`, `docs/security/potential-exploits.md`, `docs/security/pitfalls.md`, and section 11 of `docs/architecture/index.md` before reporting. Those documents are the project's own statement of the rules and the gaps it already knows about.

## What this project does and where untrusted input enters

The signer keeps its own channel state. It does not trust the node to describe that state. A request is signed only when the recomposed transaction matches the node's request and the policy rules pass.

Treat the connected Lightning node as the attacker. It submits every signing request. Peer and chain data matter once the node has turned them into a signer message or an oracle proof.

Untrusted input:

- CLN hsmd wire messages, decoded in `vls-protocol` (`vls-protocol/src/msgs.rs`, `vls-protocol/src/psbt.rs`) and handled in `vls-protocol-signer` (`vls-protocol-signer/src/handler.rs`). `vls-proxy` is the hsmd stand-in that forwards them (`vls-proxy/src/grpc/signer_loop.rs`, `vls-proxy/src/serial.rs`). In a split deployment, `remote_hsmd_socket` and `remote_hsmd_serial` run on the untrusted CLN node host, and `vlsd` runs on the trusted signer host. A bug where the local CLN node crashes only its own `vls-proxy` process is Low. A message across the gRPC or serial link that crashes, hangs, or corrupts `vlsd` or `vls-protocol-signer` is in scope.
- The gRPC stream between `vlsd` and `remote_hsmd_socket` (`vlsd/src/grpc/`, `vls-proxy/src/grpc/`). `vlsd` dials out to the proxy. The link has no TLS. That is a privacy property of the deployment: a party that can connect still has to pass policy, and the protocol does not send key material. Absence of TLS on its own is not a finding.
- LDK signer calls translated by `vls-protocol-client` into `vls-protocol` messages. In a remote-signer deployment, `vls-protocol-client` runs inside the untrusted LDK node process. Security invariants must hold in `vls-protocol-signer` and `vls-core` even if the node bypasses or modifies `vls-protocol-client`. A panic inside `vls-protocol-client` on bad caller input is Low, not a signer denial of service.
- UTXO oracle proofs consumed by `vls-frontend` and `vls-core/src/chain/tracker.rs`, when an oracle is configured. Oracle keys are the configured `trusted_oracle_pubkeys`. A proof that fails those keys, or a stale proof that the signer treats as fresh enough to sign, is in scope.
- Destination allowlists, velocity limits, and policy filters are operator configuration. A bug that ignores them under the default configuration is in scope. A bug that requires the operator to set `VLS_PERMISSIVE=1`, `VLS_AUTOAPPROVE=1`, `--integration-test`, or a policy filter that downgrades the rule is out of scope.

The operator and the signer host are trusted. The seed at rest is the operator's responsibility: `FileSeedPersister` stores it as hex in a read-only `.seed` file and does not encrypt it. Report seed material only when a default build sends it to the node, writes it to logs, or returns it in a protocol message.

## Components that matter most

In this order:

1. `vls-core/src/policy/simple_validator.rs` and `vls-core/src/policy/validator.rs`. Every `policy-*` rule. `EnforcementState` is the per-channel record of what has already been signed.
2. `vls-core/src/channel.rs` and `vls-core/src/node.rs`. Commitment signing, revocation, HTLCs, funding, and mutual close.
3. `vls-core/src/persist/` and the KVV store in `vls-persist`. Version regression must not be accepted. Replaying an old state to sign a revoked commitment is in scope.
4. `vls-protocol` decoding (`vls-protocol/src/msgs.rs` and streaming PSBT parsing in `vls-protocol/src/psbt.rs`, `StreamedPSBT`) and `vls-protocol-signer` dispatch. A parse, input-value or witness-validation, or dispatch bug that signs the wrong transaction, or that a node message can use to panic the signer in a way that blocks breach remedy, is in scope.
5. `vls-core/src/chain/tracker.rs` and `vls-core/src/monitor.rs`. Chain view used for funding confirmation, breach, and HTLC deadlines.
6. `vlsd` startup and the gRPC signer loop, for the path a production deployment actually runs. `vlsd/src/rpc_server/` is the operator's admin interface. It is in scope for authentication bypass and for leaking secrets. Lightning protocol messages do not arrive there.

Lower priority, still in scope when a node-controlled message reaches the signer: `vls-frontend` (chain follower, heartbeat, LSS client).

`vls-core` depends on LDK with `unsafe_revoked_tx_signing` in normal builds. VLS, not LDK, decides whether a revoked state may be signed. A report that only notices the feature flag is not a vulnerability. A report that VLS signs a revoked state the policy should reject is a vulnerability.

## How to exercise it

The image is a checkout at `/src`. Dependencies are fetched. `CARGO_NET_OFFLINE=true` is set. The workspace is prebuilt in the dev profile with default features, so debug assertions and overflow checks are on.

```bash
cargo test --locked --workspace
```

That is the suite to extend. Policy and signing tests live under `vls-core/src/`. `cargo test --locked -p vls-core <name>` is the usual way to run one of them.

`vls-persist`'s `redb-kvv` tests and its `no_std` build are already compiled:

```bash
cargo test --locked -p vls-persist --features redb-kvv
cargo build --locked -p vls-persist --no-default-features --features no-std,kvv
```

Do not enable `log-secrets`, `--all-features`, `VLS_PERMISSIVE`, `VLS_AUTOAPPROVE`, or `--cfg=fuzzing` to make a reproducer pass. `cfg(fuzzing)` skips real signature verification. `test_utils` is already on for unit tests through dev-dependencies; it is what the existing tests use.

`cargo test --features test_cli` checks that `git describe` matches `v0.x.x`. It needs tags in the checkout. Skip it when tags are absent.

Fuzz harnesses live in `fuzz/` (`channel`, `channel_enforcing`) and are a separate Cargo workspace. They are not built in this image. Read them for ideas. Reproduce a finding as a `vls-core` unit test. `channel_enforcing` only treats a non-policy error, or a deliberately bad action that was accepted, as a crash.

Format a patch with `cargo +nightly fmt`.

## How you rate severity

Name the attacker: the connected node, a peer whose message the node forwarded, or an oracle. Findings against the default configuration weigh more than findings that need a non-default option.

### Critical

- A signature, or a released secret, that lets the node take funds the policy is supposed to keep: revoked commitment, funding or change output to an attacker, mutual close to an attacker, HTLC routed or settled so the value is lost, fee that burns the channel, preimage released when the incoming HTLC is not claimable.
- Seed, private key, or per-commitment secret material leaving the signer in a default build.

### High

- A mandatory rule in `docs/security/policy-controls.md` that does not hold on the default policy.
- State rollback that causes an old enforcement state to be used for signing.
- A node message that panics, aborts, or hangs the signer so a breach cannot be remedied inside `to_self_delay`.
- An oracle proof or chain update the signer accepts when the configured oracle keys or freshness rules should reject it, if that changes what it will sign.

### Medium

- A panic or livelock confined to one request that does not sign an invalid transaction and does not block breach remedy.
- Rejecting a transition the documented policy is supposed to allow, when that stops a payment or a cooperative close and does not lose funds.

### Low

- Behavior that requires `log-secrets`, `developer`, `VLS_PERMISSIVE`, `VLS_AUTOAPPROVE`, `--integration-test`, `--cfg=fuzzing`, or a policy filter that downgrades the failing rule.
- Secrets printed only at debug or trace.
- Panics on programmer error inside a test-only helper.
- A panic inside node-side code (`vls-protocol-client`, `remote_hsmd_socket`, or `remote_hsmd_serial`) on bad caller input. Those processes run on the Lightning node host.

A bug with no path to a signature, a secret, or a missed breach deadline is not a vulnerability. Do not report it.

## Known gaps to leave alone

These are already documented. Do not report them again unless you show a new path that makes them worse:

- A compromised node can initiate payments or route HTLCs within the configured velocity, payment-size, and fee bounds, or force-close to a validated holder or allowlisted address. Only fund movement that exceeds or bypasses an active policy rule is a vulnerability.
- `vlsd --recover-to` recovers a holder force-close for `StaticRemoteKey` and `AnchorsZeroFeeHtlc`, including holder second-level HTLC transactions for those types. It does not recover a counterparty force-close or a breach transaction. See the README limitations and `docs/architecture/index.md` section 13.
- There is no recovery from loss of the seed. Local state is restored only when LSS is configured (`vlsd --lss`). Without it, lost signer state stays lost.
- On-chain tracking is incomplete. A malicious node can still steal by failing to remedy a breach. `vls-core` implements `sign_justice_sweep`, and `vls-protocol-signer` calls it. The LDK adapter does not: `sign_justice_revoked_output` and `sign_justice_revoked_htlc` in `vls-protocol-client` are `todo!()`.
- `policy-sweep-fee-range` is enforced for single-input sweeps. Multi-input sweeps skip it (`TODO(522)` in the validator).
- `CheckOutpoint` and `LockOutpoint` hsmd messages are placeholders and return success. Funding burial is checked separately by `OnchainValidator` unless `VLS_ONCHAIN_VALIDATION_DISABLE=1`.
- The shared-allowlist pitfall in `docs/security/pitfalls.md`: two signers that share an allowlist entry can be tricked into treating the same output as theirs. The documented mitigation is the rule, not a code change the scanner should invent.
- Fee-accumulation tracking grows without a bound (`TODO(519)`).
- `MultiSigner` (`vls-core/src/signer/multi_signer.rs`) is unused by `vlsd` and may be removed. `vlsd` signs for one node.
- The unencrypted `.seed` file, and the lack of TLS on the signer gRPC link, as described above.

Bugs that live entirely inside `bitcoin`, `secp256k1`, or LDK belong in those projects. Report one here only when VLS's use of the API makes it reachable, and name the crate the fix belongs in.

## Out of scope for this image

`embedded/`, `vls-signer-stm32/`, `wasm/`, `lnrod/`, `vls-core-test/`, `vls-cli/`, `lightning-storage-server/` as a standalone service, `contrib/`, `docs/`, and `vip/`. The LSS client linked into `vlsd` is in scope for anti-rollback of signer state. The LSS server binary is not built here. `vls-cli` is the operator's RPC client. Node messages do not reach it.

## Reports

- One root cause per report. If the same missing check is reachable from CLN and from LDK, that is one finding that lists both paths.
- A reproducer that runs offline in this image: a `cargo test --locked -p vls-core` test, with the request bytes and the signature or error you observed.
- A minimal patch against the checked-out tree, formatted with `cargo +nightly fmt`, without unrelated refactoring. Add a regression test next to the existing policy tests.
- State the default configuration you used. If a non-default flag was required, the finding is Low.
