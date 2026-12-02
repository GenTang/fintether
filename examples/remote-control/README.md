# Remote control demo (gateway + FinShield-backed device)

Example stack for **FinClaw** (reference MCP client), plus sample configs for **DSH** and **Hermes**, talking to one `fintether-gateway` and a **native** `fintetherd` using the **`finsafe` execution backend** (FinShield). Other MCP harnesses can use the same URL and bearer pattern — see [docs/agent-harnesses.md](../../docs/agent-harnesses.md).

```mermaid
flowchart LR
  FinClaw[FinClaw]
  DSH[DSH]
  Hermes[Hermes]
  MCP[MCP / gateway :8789]
  GW[fintether-gateway]
  FD[fintetherd]
  FS[FinShield finsafe CLI]

  FinClaw --> MCP
  DSH --> MCP
  Hermes --> MCP
  MCP --> GW
  GW --> FD
  FD --> FS
```

FinShield does not ship in this repository and is **not** run inside the gateway container. Run `fintetherd` on the host (Windows or macOS preferred) with `FINTETHER_EXECUTION_BACKEND=finsafe`.

## Quick start

1. Start the gateway (Docker):

   ```bash
   cd examples/remote-control
   export FINTETHER_ADMIN_TOKEN="$(openssl rand -hex 24)"
   export FINTETHER_MCP_TOKENS_JSON='{"demo-mcp-token-for-remote-control-stack":"demo-user"}'
   docker compose up -d gateway
   ```

2. Install [FinShield](https://github.com/finogeeks/finsafe) ([releases](https://github.com/finogeeks/finsafe/releases), v0.11.19+) and enroll a device (see `device/tools.toml`).

3. Run `fintetherd` on the host:

   ```bash
   export FINTETHER_EXECUTION_BACKEND=finsafe
   export FINSAFE_BIN=/path/to/finsafe
   export FINTETHER_GATEWAY_WS=ws://127.0.0.1:8787
   # … enroll token + key …
   fintetherd --execution-backend finsafe --finsafe-bin "$FINSAFE_BIN"
   ```

4. Point an MCP client at `http://127.0.0.1:8789/mcp` with bearer `demo-mcp-token-for-remote-control-stack` (**demo-only** legacy stack; tokens must be ≥32 bytes). Do not reuse this token outside the compose example.

5. Run `./demo.sh` (uses FinClaw CLI when `FINCLAW_BIN` is set, otherwise curls HTTP APIs).

## CI

- **`docker-compose-e2e`**: main compose harness (repo root).
- **`remote-control-finclaw-e2e`**: real FinShield + FinClaw `mcp outbound-test`, then **gateway MCP** `tools/call` (`list_devices`, `call_device_tool`, `get_task`) through `fintetherd` into FinSafe — the same path agents use at `/mcp`. FinClaw v0.15.0 still has no non-LLM remote `tools/call` CLI; tool scenarios use `scripts/mcp-legacy-jsonrpc.sh`. DSH and Hermes remain **config only** under `mcp-clients/`.

## Policy

Default device policy in `device/policy.json` uses tier rules (`write` / `destructive` → `prompt`). Unattended demos need TTY approval or `demo-always-approve` on the daemon (never in default compose). CI’s `remote-control-finclaw-e2e` uses non-interactive policy and asserts `approval_denied` on `fs_write`.

The declared tool **`probe_host`** (`cat /etc/passwd`) is documented to expect **FinShield deny** in `remote-control-finclaw-e2e.sh`. On **macOS Seatbelt with FinShield 0.11.12**, direct contract probes have shown **`/etc/passwd` may still be readable** even with narrow `read_only_paths` — the e2e deny step can fail for that reason. That is an honest limitation pending product/contract decision; do not weaken the script assertion without an explicit go.