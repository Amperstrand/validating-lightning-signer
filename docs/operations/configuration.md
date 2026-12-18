---
layout: layouts/docs.njk
title: Configuration
description: Configuration reference for the vlsd daemon - CLI arguments, TOML config files, environment variables, and per-network policy defaults.
eleventyNavigation:
  key: Configuration
  parent: Operations
  order: 1
---

# VLS Configuration Reference

This document describes how to configure `vlsd`, the Validating Lightning Signer daemon.
It covers CLI arguments, TOML configuration files, environment variables, and policy settings.

**Audience:** Node operators deploying or running `vlsd`, and contributors helping others configure deployments.

## Configuration Sources

`vlsd` accepts configuration from three sources, applied in this order:

1. **CLI arguments** -- passed directly on the command line
2. **TOML configuration file** -- specified with `--config` / `-f`
3. **Environment variables** -- read at startup for operational controls

The TOML file is converted to CLI arguments internally. This means **argument order matters**: the last value seen wins. If `--config` appears before a CLI argument, the CLI argument overrides the file. If `--config` appears after, the file overrides the CLI argument.

One exception: repeatable arguments (`--policy-filter`, `--input-utxo`, `-t`) **accumulate** across file and command line rather than overriding each other.

## CLI Arguments Reference

### Connection

| Argument | Type | Default | Required | Description |
|----------|------|---------|----------|-------------|
| `--connect` / `-c` | URL | — | Yes (unless recovering or `--git-desc`) | Node RPC endpoint. The gRPC URI of the node (e.g., `http://127.0.0.1:17701`). |

### Network

| Argument | Type | Default | Required | Description |
|----------|------|---------|----------|-------------|
| `--network` / `-n` | String | `testnet` | No | Bitcoin network. One of: `testnet`, `regtest`, `signet`, `bitcoin`. |

### Data and Storage

| Argument | Type | Default | Required | Description |
|----------|------|---------|----------|-------------|
| `--datadir` / `-d` | Path | `~/.lightning-signer` | No | Data directory. The network name is appended as a subdirectory (e.g., `~/.lightning-signer/testnet`). |
| `--lss` | URL | — | No | Lightning Storage Server (LSS) RPC endpoint for cloud-backed persistence. If the URL omits a port, `55551` is assumed. |
| `--dump-lss` | Flag | — | No | Dump LSS contents and exit. Diagnostic tool. Silently ignored unless `--lss` is also given. |
| `--init-lss` | Flag | — | No | Initialize LSS from local storage and exit. LSS must be empty. Requires `--lss`. |
| `--dump-storage` | Flag | — | No | Dump local storage contents and exit. Diagnostic tool. |

### RPC Server

The vlsd daemon can run a built-in RPC server for administrative commands. **It starts only when RPC credentials are configured** -- either `--rpc-user` together with `--rpc-pass`, or `--rpc-cookie`. If none are provided, the RPC server is not started and `vlsd` logs a warning (`rpc server not started as no password provided`).

| Argument | Type | Default | Required | Description |
|----------|------|---------|----------|-------------|
| `--rpc-server-address` | IP | `127.0.0.1` | No | RPC server bind address. |
| `--rpc-server-port` | u16 | `8011` | No | RPC server port. |
| `--rpc-user` | String | — | No | RPC server admin username. |
| `--rpc-pass` | String | — | No | RPC server admin password. |
| `--rpc-cookie` | Path | — | No | RPC server admin cookie file path. Alternative to user/pass. |

### Policy Controls

| Argument | Type | Default | Required | Description |
|----------|------|---------|----------|-------------|
| `--velocity-control` | String | Unlimited | No | Global velocity control. |
| `--fee-velocity-control` | String | `day:1000000000` (1B msat/day) | No | Fee velocity control. |
| `--policy-filter` | String | — | No | Policy filter rule. May be repeated. |
| `-t` | Hex pubkey | — | No | Public key of a trusted TXO oracle (short flag only; there is no `--trusted-oracle-pubkey` long form). May be repeated for multiple oracles. |

**Formats:**

- `--velocity-control` and `--fee-velocity-control`: `INTERVAL:LIMIT_MSAT`, where `INTERVAL` is `hour`, `day`, or `unlimited` (e.g. `hour:10000`, `day:1000000000`).
- `--policy-filter`: `TAG:ACTION` where `ACTION` is `error` or `warn`. Supports a trailing-glob, e.g. `policy-channel-*:warn`.

### Recovery

These arguments are used for fund recovery. When `--recover-to` is specified, `vlsd` enters recovery mode instead of starting the signer. L2 recovery handles `StaticRemoteKey` and `AnchorsZeroFeeHtlc` channels and skips other commitment types. It does not handle a counterparty-initiated close.

| Argument | Type | Default | Required | Description |
|----------|------|---------|----------|-------------|
| `--recover-to` | Bitcoin address | — | No | Recover funds to this address. `--recover-to=none` is no longer accepted and exits with an error; use `--dry-run` instead. |
| `--dry-run` | Flag | — | No | Build, sign, and log recovery transactions (including raw hex) without broadcasting them. Works for both L1 and L2 recovery, and channels are not marked closed in signer state. Requires a real `--recover-to` address. |
| `--recover-l1-range` | u32 | — | No | Recover L1 (on-chain) funds by sweeping BIP32 addresses up to this derivation index. If omitted, L2 (force-close) recovery is performed instead. |
| `--recover-rpc` | URL | Per-network default | No | Block explorer or bitcoind RPC endpoint, used to check funding and HTLC output status and to broadcast recovery transactions. Defaults: `http://user:pass@127.0.0.1:8332` (bitcoin), `:18332` (testnet), `:18443` (regtest/signet). |
| `--recover-type` | String | `bitcoind` | No | Block explorer type. One of: `bitcoind`, `esplora`. L1 recovery (`--recover-l1-range`) supports only `esplora` and panics with the `bitcoind` default. |
| `--fee-rate` | u32 | — | For anchor channels | Fee rate in satoshis per kw for the fee inputs added to second-level HTLC transactions of `AnchorsZeroFeeHtlc` channels. Must be greater than zero; if it is missing, those channels are skipped with an error. Not used for `StaticRemoteKey` channels or for delayed-output sweeps, which use a fixed 1000 sat/kw. |
| `--input-utxo` | String | — | For anchor channels | Wallet UTXO used to pay fees for `AnchorsZeroFeeHtlc` HTLC recovery transactions. May be repeated. If none is given, those channels are skipped with an error. |

**Formats:**

- `--input-utxo`: `txid:vout:value_sat:derivation_path` (e.g. `abcd...90ab:0:50000:m/0/1/2`).

### Other

| Argument | Type | Default | Required | Description |
|----------|------|---------|----------|-------------|
| `--config` / `-f` | Path | — | No | TOML configuration file. Can appear anywhere; its position sets precedence (see [Configuration Sources](#configuration-sources)). |
| `--git-desc` | Flag | — | No | Print git version description and exit. |
| `--log-level` | String | `info` | No | Parsed but currently unused — control logging with `RUST_LOG` instead. |
| `--integration-test` | Flag | — | No | Integration test mode. Reads/writes `hsm_secret` from `<datadir>/../<network>/` (the binary's own help text saying CWD is stale). **Panics on mainnet** (except in recovery mode, which returns before the check). |

## TOML File Format

The config file uses TOML syntax. Top-level keys map directly to CLI argument names (using the long form, without `--`).

Example `vlsd.toml`:

```toml
datadir = "/home/vls/.lightning-signer"
network = "testnet"
connect = "http://127.0.0.1:17701"
```

Repeated arguments (like `--policy-filter`) can use TOML arrays:

```toml
policy-filter = ["policy-channel-safe-type:warn", "policy-commitment-fee-range:warn"]
```

Flags (like `--dry-run`) take a boolean. `true` passes the flag and `false` leaves it out, so `false` can't turn off a flag already given on the command line:

```toml
dry-run = true
```

### TOML Limitations

**TOML tables (nested sections) are silently ignored.** The parser flattens only top-level scalar values and arrays into CLI arguments. Any `[section]` or `[section.subsection]` blocks are dropped.

> **Warning:** The example file `contrib/howto/assets/vlsd2.toml` includes a `[policy]` section with fields like `min_delay`, `max_channel_size_sat`, etc. **This section has no effect at runtime.** The `policy` field on `SignerArgs` uses `#[clap(skip)]`, so it is never populated from CLI arguments or TOML. Policy defaults are determined by the `--network` setting and cannot currently be overridden via the config file.

## Environment Variables

### Approval and Policy

| Variable | Values | Default | Description |
|----------|--------|---------|-------------|
| `VLS_AUTOAPPROVE` | `1` or unset | Unset | Auto-approve invoices, keysends, and payments. Intended for integration testing. |
| `VLS_PERMISSIVE` | `1` or unset | Unset | Warn on all policy violations instead of failing. Overrides all policy filters. Also auto-approves payments. **Do not use in production.** |
| `VLS_ONCHAIN_VALIDATION_DISABLE` | `1` or unset | Unset | Disable on-chain validation (e.g., funding tx confirmation checks). When set, uses `SimpleValidatorFactory` instead of `OnchainValidatorFactory`. |
| `REMOTE_SIGNER_ALLOWLIST` | File path | Unset | Path to a file of allowlisted addresses (one per line, `#` comments supported). If unset, the allowlist is empty. |

### Protocol

| Variable | Values | Default | Description |
|----------|--------|---------|-------------|
| `VLS_MAX_PROTOCOL_VERSION` | Integer | Negotiated with node | Override the maximum wire protocol version. The node may still negotiate a lower version. |

### Logging and Observability

| Variable | Values | Default | Description |
|----------|--------|---------|-------------|
| `RUST_LOG` | `trace`, `debug`, `info`, `warn`, `error` | `info` | The actual log-level control for `vlsd` (a `tracing` env filter). When unset, the default directive is `info`. Supports per-module filtering, e.g. `info,vls_protocol_signer=debug`. The `--log-level` CLI flag is currently not wired up. |
| `RUST_BACKTRACE` | `1` or unset | Unset | Enable backtraces on panics. |
| `DEPLOYMENT_ENV` | String | `DEVELOPMENT` | Deployment environment label for telemetry. |
| `OLTP_ENDPOINT` | URL | Unset | OpenTelemetry collector endpoint. OTLP trace export is gated on the `otlp` cargo feature of `vls-util`; when that feature is compiled in, the OTLP layer is installed and this variable sets the collector endpoint. There is no metrics export -- traces only. |
| `OLTP_TIMEOUT` | Integer (seconds) | `3` | OTLP exporter timeout. |

> **Note:** The environment variable names `OLTP_ENDPOINT` and `OLTP_TIMEOUT` appear to be typos for `OTLP` (OpenTelemetry Protocol). This is what the code uses (`vls-util/src/env_var.rs:8,12`).

### Frontend / Proxy (vls-proxy)

These variables are used by the proxy binaries (`remote_hsmd_socket`, `remote_hsmd_serial`), not by `vlsd` directly.

| Variable | Values | Default | Description |
|----------|--------|---------|-------------|
| `BITCOIND_RPC_URL` | URL | — | **Required.** Bitcoind RPC endpoint for the frontend chain follower. |
| `VLS_NETWORK` | Network name | — | **Required.** Network name (`testnet`, `regtest`, `signet`, `bitcoin`). |
| `VLS_CLN_VERSION` | String | — | CLN version string to advertise. Read by `remote_hsmd_socket` only when invoked with `--version` (CLN's version-discovery handshake), and by `remote_hsmd_serial` at startup. Not read during the socket proxy's normal serving startup. |
| `VLS_PORT` | Integer | `7701` | Listen port for the socket proxy server. |
| `VLS_BIND` | IP address | `127.0.0.1` | Bind address for the socket proxy server. Set to `0.0.0.0` for remote access. |
| `VLS_SERIAL_PORT` | Device path | `/dev/ttyACM1` | Serial port device for the serial proxy. |
| `VLS_FRONTEND_DISABLE` | Non-zero | Unset | Disable frontend services (chain follower, heartbeats). |
| `BITCOIND_CLIENT_TIMEOUT_SECS` | Integer | `15` | Timeout for bitcoind RPC calls. Documented in `contrib/howto/env-vars.md`; handled at the bitcoind-client transport level (no direct reference in the in-repo Rust sources). |
| `TXOO_SOURCE_URL` | URL or file path | Unset | TXO oracle source for the frontend: an HTTP(S) URL, or a local file path. If unset, a dummy source is used. |
| `VLS_CHAINFOLLOWER_TEST_STREAMING` | `1` or `true` | Unset | Treat all blocks as false positives, streaming entire blocks. Testing only. |

## Policy Defaults

Policy values are determined by the network and cannot currently be overridden via config file (see [TOML Limitations](#toml-limitations)). The `--velocity-control`, `--fee-velocity-control`, and `--policy-filter` CLI arguments can adjust specific aspects.

### Mainnet Defaults (`--network=bitcoin`)

| Field | Default | Description |
|-------|---------|-------------|
| `min_delay` | 144 | Minimum `to_self_delay` (blocks) |
| `max_delay` | 2016 | Maximum `to_self_delay` (blocks) |
| `max_channel_size_sat` | 1,000,000,001 | Maximum channel funding (satoshi) |
| `epsilon_sat` | 10,000 | Amounts below this are not considered important (satoshi) |
| `max_htlcs` | 1000 | Maximum in-flight HTLCs per channel |
| `max_htlc_value_sat` | 16,777,216 | Maximum total in-flight HTLC value (satoshi) |
| `use_chain_state` | false | Use chain height for CLTV validation |
| `min_feerate_per_kw` | 253 | Minimum feerate (sat/kw) |
| `max_feerate_per_kw` | 25,000 | Maximum feerate (sat/kw, ~100 sat/vB) |
| `enforce_balance` | false | Enforce holder balance checks |
| `max_routing_fee_msat` | 10,000 | Maximum L2 routing fee (msat) |
| `max_feerate_percentage` | 10 | Maximum fee as percentage of payment |
| `cltv_delta` | 34 | Minimum CLTV delta for routed payments (blocks). Follows BOLT-2: 3R+2G+2S. |
| `global_velocity_control` | Unlimited | Global payment velocity limit |
| `fee_velocity_control` | day:1,000,000,000 | Fee velocity limit (1B msat/day) |
| `max_channels` | 1000 | Maximum number of channels |
| `max_invoices` | 1000 | Maximum number of invoices |

Two further fields are not listed: `dev_flags` (default `None`) and `filter` (default: no rules, i.e. every violation is an error).

### Testnet / Regtest / Signet Defaults

Key differences from mainnet:

| Field | Testnet Default | Mainnet Default | Notes |
|-------|----------------|-----------------|-------|
| `min_delay` | 4 | 144 | Lower for test environments (no code comment states the rationale) |
| `max_feerate_per_kw` | 333,333 | 25,000 | Code comment: "301_096 observed in testnet" |
| `max_routing_fee_msat` | 222,000 | 10,000 | Code comment cites a CLN test (`test_pay_avoid_low_fee_chan_1`) |
| `cltv_delta` | 6 | 34 | Lower for test environments (no code comment states the rationale) |

All other fields use the same defaults as mainnet. These defaults apply to *any* non-mainnet network — the code branches on Bitcoin vs. everything else.

## Minimal Example Configuration

### TOML File (`vlsd.toml`)

```toml
datadir = "/home/vls/.lightning-signer"
network = "testnet"
connect = "http://127.0.0.1:17701"
```

### Systemd Service (`vls.service`)

Based on `contrib/howto/assets/vls-testnet.service`:

```ini
[Unit]
Description=Validating Lightning Signer

[Service]
WorkingDirectory=/home/vls
EnvironmentFile=/home/vls/.lightning-signer/testnet-env
ExecStart=/usr/local/bin/vlsd --config=/home/vls/.lightning-signer/vlsd.toml
User=vls
Group=vls
Type=simple
KillMode=process
TimeoutSec=180
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
```

### Environment File (`testnet-env`)

```bash
RUST_LOG=info
```

## Common Configuration Patterns

### Local Development

```bash
RUST_LOG=debug vlsd \
     --connect=http://127.0.0.1:17701 \
     --network=regtest \
     --datadir=/tmp/vls-dev \
     --integration-test
```

For permissive testing:

```bash
VLS_PERMISSIVE=1 VLS_AUTOAPPROVE=1 vlsd \
    --connect=http://127.0.0.1:17701 \
    --network=regtest \
    --integration-test
```

### Production-Style Deployment

```bash
vlsd --config=/etc/vls/vlsd.toml
```

With `vlsd.toml`:

```toml
datadir = "/var/lib/vls"
network = "bitcoin"
connect = "http://10.0.0.2:17701"
rpc-server-address = "127.0.0.1"
rpc-server-port = "8011"
velocity-control = "day:50000000"
fee-velocity-control = "day:1000000000"
```

With environment file:

```bash
RUST_LOG=info
REMOTE_SIGNER_ALLOWLIST=/etc/vls/allowlist.txt
DEPLOYMENT_ENV=production
```

### Hardened Deployment Considerations

- **Bind to localhost only**: `--rpc-server-address=127.0.0.1` (the default). Do not bind to `0.0.0.0` without additional network controls.
- **Never use `VLS_PERMISSIVE` or `VLS_AUTOAPPROVE` in production.** These disable security checks.
- **Never use `--integration-test` on mainnet.** The binary panics if this is attempted.
- **Use `--velocity-control`** to limit total payment volume. The default is unlimited.
- **Use `--policy-filter`** to downgrade specific non-critical policy violations to warnings if needed, rather than using `VLS_PERMISSIVE` which disables everything.
- **Use LSS** (`--lss`) for cloud-backed persistence to guard against local storage loss.
- **Set `REMOTE_SIGNER_ALLOWLIST`** to restrict destination addresses for on-chain transactions.
- **Seed storage**: `FileSeedPersister` stores the seed as unencrypted hex text in a `.seed` file (the file is set read-only, but not encrypted). Restrict file permissions on the data directory (`chmod 700`). For encryption at rest, encrypt the persistent storage; the seed then has to be decrypted each time the machine running `vlsd` starts, which can get in the way of automated restarts.
- **No TLS**: The gRPC connection between `vlsd` and the node proxy is currently unencrypted. Run on a trusted network or use a VPN/tunnel. This is a privacy gap, not a security gap: `vlsd` keeps its own view of channel state, so a fake node that connects still cannot steal funds, and no key material is sent over this connection.

## Cross-References

| Topic | Location |
|-------|----------|
| Config source code | `vlsd/src/config.rs` |
| Policy defaults source | `vls-core/src/policy/simple_validator.rs:2007-2054` |
| Validation factory setup | `vlsd/src/util/validation.rs` |
| Handler/signer initialization | `vlsd/src/grpc/signer.rs:112-184` |
| Environment variables guide | `contrib/howto/env-vars.md` |
| Example TOML config | `contrib/howto/assets/vlsd2.toml` |
| Example systemd service | `contrib/howto/assets/vls-testnet.service` |
| CLN integration setup | `docs/get-started/cln-vls/setup-cln.md` |
| Policy controls reference | `docs/security/policy-controls.md` |
| Recovery implementation | `vlsd/src/recovery/mod.rs` |
