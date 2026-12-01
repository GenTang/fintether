# Developing locally (maintainers)

This guide is for **maintainers**: Rust builds, integration tests, and the **legacy token-mode** three-terminal demo. **Self-host on a VPS:** [getting-started.md](getting-started.md). **Local Standard test CA:** [standard-quickstart.md](standard-quickstart.md).

This guide also covers prerequisites, building binaries, and tests and test-harness prerequisites. For HTTP/MCP details see [http-api.md](http-api.md). For production hardening see [production-deployment.md](production-deployment.md).

## Prerequisites

- **Rust** stable with `rustfmt` and `clippy` (see `rust-toolchain.toml`; workspace minimum **1.76** in `Cargo.toml`).
- A trust store **rustls** can use (system roots) for outbound `wss` in real deployments.
- **jq** for the shell examples below.
- **Docker** only for Compose-based E2E (optional).

FinTether is under **Apache-2.0**; see the repository [LICENSE](../LICENSE) and [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md).

## Install and build

From the repository root:

```bash
cargo build --release --locked -p fintether-server -p fintetherd -p fintether-cli --bins
```

Binaries: `target/release/fintether-gateway`, `fintetherd`, `fintether-cli`. Do not add `--bin fintether-gateway` to this multi-package command: Cargo applies `--bin` to all selected packages and silently skips `fintetherd`/`fintether-cli`.

## Standard native test harnesses: helper binaries

`scripts/test-standard-pair-local.py --gateway G --daemon D <mode>` runs real gateway+daemon journeys. It needs these built first, using the same `CARGO_TARGET_DIR` and profile:

```bash
cargo build --locked -p fintether-server --bin fintether-gateway --example owner-bootstrap-proof
cargo build --locked -p fintetherd --bin fintetherd
```

- `--default-grant-journey` and other bootstrap/default modes expect `examples/owner-bootstrap-proof` **next to the gateway binary**, at `<dir of G>/examples/owner-bootstrap-proof`. The `cargo build` above puts it there. If you copy binaries elsewhere, copy `examples/` too.
- `--terminal-recovery-only` needs `--fault-daemon F`. Build it with `cargo build --locked -p fintetherd --bin fintetherd --features test-terminal-ack-loss`, copy the result to a new name such as `fintetherd-gateway-recovery-fixture`, then rebuild the default `fintetherd`. Never ship a `test-hooks` build.
- The server `wss_tests` lib tests need `$CARGO_TARGET_DIR/debug/fintetherd`. The two `wss_tests::read_faults::cancellation` tests also need `$CARGO_TARGET_DIR/debug/fintetherd-cancel-fixture`, an instrumented daemon that is not built by default.
- Known limitation: `--device-lifecycle-journey` currently writes evidence to a hard-coded macOS path, so it fails elsewhere.

Optional workspace checks:

```bash
cargo build --workspace
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
```

## Automated E2E script (verify before relying on it)

```bash
./scripts/e2e-roundtrip.sh
```

The script intends to build release binaries, start a gateway on ephemeral ports, enroll a device, run `fintetherd`, and exercise `surface_info` and `delegate_task`. As of current `main`, it has known wiring issues (for example an undefined `DATA` path on `--device-token-file`, missing `FINTETHER_ALLOW_INSECURE_PLAINTEXT` for the CLI’s `http://` base, and `call-tool` / `delegate-task` without required `--user-id`). Treat integration tests and the manual flow below as the supported dev path until the script is repaired.

## Manual quickstart (three terminals)

Local-only settings below are **not** safe on a network. Production guidance: [production-deployment.md](production-deployment.md).

### Terminal 1 — gateway

```bash
export FINTETHER_DATA_DIR=./gateway-data
export FINTETHER_INSECURE_HTTP=1
mkdir -p "$FINTETHER_DATA_DIR"
cargo run -p fintether-server --bin fintether-gateway
```

Defaults: WebSocket `127.0.0.1:8787`, HTTP `127.0.0.1:8788`, MCP `127.0.0.1:8789` (`/mcp`).

For HTTP auth instead of insecure mode, set `FINTETHER_ADMIN_TOKEN` and **omit** `FINTETHER_INSECURE_HTTP`.

### Terminal 2 — device daemon (`fintetherd`)

```bash
mkdir -p ./device-data
export FINTETHER_HTTP=http://127.0.0.1:8788
export FINTETHER_INSECURE_HTTP=1
export FINTETHER_ALLOW_INSECURE_PLAINTEXT=1

cargo run -p fintether-cli -- gen-key --key-file ./device-data/device.key
PUB=$(cargo run -p fintether-cli -- pubkey-from-key --key-file ./device-data/device.key)
CODE=$(cargo run -p fintether-cli -- mint-code --user-id dev-user | jq -r .one_time_code)
ENROLL=$(cargo run -p fintether-cli -- enroll --code "$CODE" --public-key-hex "$PUB" --user-id dev-user)
export FINTETHER_DEVICE_TOKEN=$(echo "$ENROLL" | jq -r .device_token)

cargo run -p fintetherd -- \
  --device-token "$FINTETHER_DEVICE_TOKEN" \
  --key-file ./device-data/device.key \
  --read-root ./device-data/read_root \
  --sandbox-root ./device-data/sandbox \
  --approval-mode demo-always-approve
```

The daemon's **default** is `--approval-mode policy` (also `FINTETHER_APPROVAL_MODE`). If `policy.json` is missing, it writes a default: `read` is allowed, `write` / `destructive` / `human` prompt, and anything else is denied. The prompt is a terminal `[y/N]`; when `fintetherd` runs without a TTY (a background service), those calls are denied immediately. The getting-started command above uses `--approval-mode demo-always-approve` only so the demo can run unattended; do not use that mode in production.

For an explicit full-access opt-in (auto-approve the tools the device already exposes — built-in file tools and any `tools.toml` entries), pass `--full-access` or set `FINTETHER_FULL_ACCESS=1`, or `--approval-mode full-access`. This does **not** widen `read_root` / `sandbox_root` or add a shell. The daemon logs a startup warning and recommends the FinSafe execution backend; it does not require FinSafe. Off by default, including in debug builds.

Use `--demo` on `fintetherd` for testkit echo tools instead of host FS tools.

`FINTETHER_ALLOW_INSECURE_PLAINTEXT=1` is required for **device** plain `ws://` when the gateway has no TLS (see `fintetherd` startup checks). It is **separate** from gateway `FINTETHER_INSECURE_HTTP`.

### Terminal 3 — operator CLI

```bash
export FINTETHER_HTTP=http://127.0.0.1:8788
export FINTETHER_ALLOW_INSECURE_PLAINTEXT=1

DEVICE_ID=$(cargo run -p fintether-cli -- list-online --user-id dev-user | jq -r '.devices[0]')
cargo run -p fintether-cli -- call-tool --device-id "$DEVICE_ID" --user-id dev-user --tool surface_info
```

`delegate_task` defaults to bot name `local-bot` and only works when that name is a **declared long-running** tool in the device `tools.toml` (or use `--demo` with a suitable test setup). Example:

```bash
cargo run -p fintether-cli -- delegate-task \
  --device-id "$DEVICE_ID" --user-id dev-user --bot local-bot --goal "summarize desktop"
```

Point an MCP client at `http://127.0.0.1:8789/mcp` with a configured bearer (`FINTETHER_MCP_ACCESS_TOKEN` or `FINTETHER_MCP_TOKENS_JSON`). Prefer MCP for **user-scoped** device access in real deployments.

## Key environment variables (dev summary)

| Component | Variables |
|-----------|-----------|
| Gateway | `FINTETHER_BIND`, `FINTETHER_HTTP_BIND`, `FINTETHER_MCP_BIND`, `FINTETHER_DATA_DIR`, `FINTETHER_ADMIN_TOKEN`, `FINTETHER_INSECURE_HTTP`, `FINTETHER_MCP_ACCESS_TOKEN` / `FINTETHER_MCP_TOKENS_JSON`, `FINTETHER_INSECURE_MCP` |
| Device | `FINTETHER_GATEWAY_WS`, `FINTETHER_DEVICE_TOKEN`, `FINTETHER_KEY_FILE`, `FINTETHER_READ_ROOT`, `FINTETHER_SANDBOX_ROOT`, `FINTETHER_POLICY_FILE`, `FINTETHER_AUDIT_LOG`, `FINTETHER_GATEWAY_PUBKEY_HEX`, `FINTETHER_ALLOW_INSECURE_PLAINTEXT`, `FINTETHER_APPROVAL_MODE`, `FINTETHER_FULL_ACCESS` |
| CLI | `FINTETHER_HTTP`, `FINTETHER_ADMIN_TOKEN`, `FINTETHER_ALLOW_INSECURE_PLAINTEXT` (required for `http://` admin base) |

Full tables and TLS variables: [production-deployment.md](production-deployment.md) and [developer-guide.md](developer-guide.md).

## Running tests

```bash
make test-ci
```

Or: `cargo test --workspace --exclude fintether-integration`, build the three binaries, then `cargo test -p fintether-integration`. Docker Compose E2E: `./scripts/docker-compose-e2e.sh` (test-only stack—see `docker-compose.yml`).

More detail: [developer-guide.md#running-tests](developer-guide.md#running-tests).