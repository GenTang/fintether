# Agent harnesses and FinTether

FinTether is **not** a chat UI or model host. It exposes a **gateway** that authenticated agents use to list enrolled devices and invoke **on-device tools** (`fs_read`, declared commands, and similar) over an outbound `fintetherd` session. Any harness that can speak **MCP over HTTP** (legacy bearer mode) or complete **OAuth 2.1 + PKCE** and call **Standard MCP** (owner mode) can integrate; FinTether does not ship harness-specific plugins.

Pick a **gateway mode** first. The binary is always `fintether-gateway`; behavior is selected with `--owner-origin` / `FINTETHER_OWNER_ORIGIN` ([`fintether-server/src/bin/fintether-gateway.rs`](../fintether-server/src/bin/fintether-gateway.rs) lines 115–128 vs 130–234).

| Mode | Start gateway | Agent entry | Device enrollment |
|------|----------------|-------------|-------------------|
| **Standard (recommended for production)** | `--owner-origin https://…` plus `--data-dir`, TLS cert/key | HTTPS `POST /mcp` with **OAuth bearer** on the owner origin | `fintetherd pair` / `fintetherd connect` |
| **Legacy token (dev / integration)** | No `--owner-origin` | Streamable HTTP MCP on `FINTETHER_MCP_BIND` (default `127.0.0.1:8789`, path `/mcp`) + **static bearer** | `POST /v1/enroll` + `fintetherd` with `FINTETHER_DEVICE_TOKEN` |

Full route and auth detail: [`docs/http-api.md`](http-api.md). Operator journey: [`docs/getting-started.md`](getting-started.md) (VPS) and [`docs/standard-quickstart.md`](standard-quickstart.md) (localhost test CA).

---

## MCP tools agents actually get

### Legacy gateway (`run_mcp_http`)

Listens on `mcp_bind`, nests Streamable HTTP at `/mcp`, and runs `mcp_bearer_middleware` ([`fintether-server/src/mcp.rs`](../fintether-server/src/mcp.rs) lines 38–44, [`fintether-server/src/mcp_auth.rs`](../fintether-server/src/mcp_auth.rs)).

Implemented tools ([`fintether-server/src/mcp_server.rs`](../fintether-server/src/mcp_server.rs)):

| MCP tool | Role |
|----------|------|
| `list_devices` | Devices for the bearer’s `user_id`, with `online` / `callable` |
| `call_device_tool` | `device_id`, `tool`, `args`, `intent` → device execution |
| `delegate_task` | Async bot delegation on device |
| `get_task` / `cancel_task` | Poll or cancel delegated work |

Server protocol version: MCP **2024-11-05** (legacy `mcp_server.rs`).

**Auth (legacy):** `Authorization: Bearer <token>` verified via `Authority::verify_mcp_access_token`. Configure tokens with `FINTETHER_MCP_TOKENS_JSON` or `FINTETHER_MCP_ACCESS_TOKEN` + `FINTETHER_MCP_USER_ID` (documented in [`docs/http-api.md`](http-api.md)); dev-only bypass `FINTETHER_INSECURE_MCP=1` ([`mcp_auth.rs`](../fintether-server/src/mcp_auth.rs) lines 28–45).

### Standard owner gateway (OAuth MCP)

With `--owner-origin`, legacy admin/MCP listeners on 8787–8789 are **not** started ([`docs/standard-quickstart.md`](standard-quickstart.md) ~line 105; gateway branches in [`fintether-gateway.rs`](../fintether-server/src/bin/fintether-gateway.rs)).

Agents use HTTPS **`POST /mcp`** (and OAuth discovery under `/.well-known/…`) on the owner origin ([`fintether-server/src/owner_web/oauth.rs`](../fintether-server/src/owner_web/oauth.rs)). JSON-RPC methods include `initialize`, `tools/list`, `tools/call` ([`fintether-server/src/owner_web/mcp_adapter.rs`](../fintether-server/src/owner_web/mcp_adapter.rs)). **Wire protocol:** `initialize` negotiates **2025-06-18**, **2025-03-26**, or **2024-11-05**. OAuth registration is **owner-only** (`POST /v1/oauth/clients` with session cookie + CSRF); loopback redirect URIs include `http://localhost:<port>/…` per RFC 8252. Advertised tools include `list_devices`, `call_device_tool`, `get_task`, `cancel_task` (declared device tools are **not** listed individually—consent uses explicit tool names).

End-to-end Standard flow (register OAuth client → authorize → MCP with bearer): [`docs/standard-quickstart.md`](standard-quickstart.md) §10–11.

---

## FinClaw (recommended reference harness, BYO)

**FinClaw is not required** to use FinTether. The repository uses FinClaw as a **concrete example** of an MCP-capable agent CLI and maintains:

| Artifact | Purpose |
|----------|---------|
| [`examples/remote-control/mcp-clients/finclaw/mcp.json`](../examples/remote-control/mcp-clients/finclaw/mcp.json) | Sample **legacy** MCP HTTP config (`url` + bearer); token must be **≥32 bytes** and URL must include **`/mcp`** — see example README |
| [`scripts/install-finclaw.sh`](../scripts/install-finclaw.sh) | Downloads a **pinned** FinClaw release (BYO; separate license) |
| [`scripts/remote-control-finclaw-e2e.sh`](../scripts/remote-control-finclaw-e2e.sh) | CI/local e2e: FinClaw `mcp outbound-test` + MCP `tools/call` through gateway to FinSafe-backed device |
| [`scripts/mcp-legacy-jsonrpc.sh`](../scripts/mcp-legacy-jsonrpc.sh) | Shared legacy-bearer MCP JSON-RPC helpers for e2e |
| [`examples/remote-control/README.md`](../examples/remote-control/README.md) | Stack diagram and demo steps |

FinClaw v0.15.0 is documented in that README as having **no non-LLM remote `tools/call` client**; e2e uses `mcp outbound-test` for handshake and **`scripts/mcp-legacy-jsonrpc.sh`** for tool scenarios over MCP `/mcp`.

To try FinClaw against the **legacy** remote-control stack:

1. Start gateway from [`examples/remote-control/docker-compose.yml`](../examples/remote-control/docker-compose.yml) (MCP on host port **8789**).
2. Run `fintetherd` on the host with env from the example README (`FINTETHER_MCP_TOKENS_JSON` must map `demo-mcp-token-for-remote-control-stack` → your enrolled `user_id`, e.g. `demo-user`).
3. Point FinClaw at the sample `mcp.json` path above (adjust URL if not on localhost).

Install (optional): `FINCLAW_BIN="$(bash scripts/install-finclaw.sh)"` — you accept FinClaw’s own terms ([`docs/finsafe-backend.md`](finsafe-backend.md) FinClaw section).

---

## Any other MCP-capable harness (Cursor, Claude Desktop, Codex, pi-agent, …)

The repo has **no dedicated integration** for Cursor, Claude Desktop, Codex, pi-agent, or similar products beyond what their **generic MCP-over-HTTP** or **OAuth MCP client** support already provides.

| Harness (examples only) | In-repo support |
|-------------------------|-----------------|
| **FinClaw** | Example config + e2e script (above) |
| **DSH** | Example YAML only — [`examples/remote-control/mcp-clients/dsh/mcp.yaml`](../examples/remote-control/mcp-clients/dsh/mcp.yaml) |
| **Hermes** | Example JSON only — [`examples/remote-control/mcp-clients/hermes/mcp.json`](../examples/remote-control/mcp-clients/hermes/mcp.json) |
| **Cursor** | Named in [`docs/developer-guide.md`](developer-guide.md) as an example MCP client to `/mcp` — no Cursor-specific config file |
| **Codex / pi-agent / Claude Desktop** | Not mentioned in code or examples |

### Legacy mode: generic HTTP MCP client

Copy the pattern from the committed examples: MCP listener base URL **including `/mcp`**, **`Authorization: Bearer …`** matching `FINTETHER_MCP_TOKENS_JSON` (each token **≥32 bytes**). FinClaw-shaped JSON:

```json
{
  "mcpServers": {
    "fintether-remote": {
      "url": "http://127.0.0.1:8789/mcp",
      "headers": {
        "Authorization": "Bearer <your-mcp-token-at-least-32-bytes>"
      }
    }
  }
}
```

(Source: [`examples/remote-control/mcp-clients/finclaw/mcp.json`](../examples/remote-control/mcp-clients/finclaw/mcp.json).)

**VPS self-host:** [getting-started.md](getting-started.md).

DSH and Hermes use the same URL and bearer with different config shapes ([`dsh/mcp.yaml`](../examples/remote-control/mcp-clients/dsh/mcp.yaml), [`hermes/mcp.json`](../examples/remote-control/mcp-clients/hermes/mcp.json)). Map fields to **your** harness’s MCP HTTP settings; do not invent FinTether-specific flags beyond gateway env vars documented in [`docs/http-api.md`](http-api.md) and [`docs/developing.md`](developing.md) (legacy bearer).

Integration tests exercise legacy MCP clients against a real gateway: [`fintether-integration/tests/mcp_e2e.rs`](../fintether-integration/tests/mcp_e2e.rs).

### Standard mode: OAuth MCP client

Implement (or use a library for) **OAuth 2.1 + PKCE** against your owner origin, then call **`POST /mcp`** with the access token. Registration, authorization, and first `list_devices` / `call_device_tool` calls are spelled out in [`docs/standard-quickstart.md`](standard-quickstart.md) §10, using helpers in [`scripts/standard-quickstart-helpers.sh`](../scripts/standard-quickstart-helpers.sh) as a **reference**, not a harness product.

---

## HTTP admin API (not a substitute for MCP agents)

Legacy mode also exposes **`POST /v1/tools/call`** on `FINTETHER_HTTP_BIND` (default `127.0.0.1:8788`) for operators and scripts, authenticated with `FINTETHER_ADMIN_TOKEN` ([`fintether-server/src/gateway.rs`](../fintether-server/src/gateway.rs), [`docs/http-api.md`](http-api.md)). The [`fintether-cli`](../fintether-cli/src/main.rs) uses this surface.

This path is for **admin/CLI automation**, not the owner OAuth MCP model. Prefer MCP for agent harnesses unless you are explicitly scripting the legacy operator API in [`docs/developing.md`](developing.md).

The [`examples/remote-control/demo.sh`](../examples/remote-control/demo.sh) script mixes FinClaw MCP calls with HTTP helpers; maintained e2e uses correct `/v1/tools/call` paths via [`scripts/remote-control-finclaw-e2e.sh`](../scripts/remote-control-finclaw-e2e.sh).

---

## Approvals: what the harness sees

| Mode | Who approves | Harness behavior |
|------|----------------|------------------|
| **Legacy** | Device (`fintetherd` policy / TTY / `demo-always-approve`) | Tool errors such as `needs_approval` from device policy (`fintether-protocol` error codes in [`docs/http-api.md`](http-api.md)) |
| **Standard** | **Owner** in browser (or owner session APIs) — **not** the agent | `call_device_tool` for writes can return MCP content with `error_code: needs_approval`, `request_id`, and `approval_url` ([`mcp_adapter.rs`](../fintether-server/src/owner_web/mcp_adapter.rs) line 256). Agent polls **`get_task`** with `request_id` after owner decision ([`standard-quickstart.md`](standard-quickstart.md) §11) |

On the **open-source** gateway, Approve is a single click when the owner session is password-fresh (≤15 minutes); there is **no** separate password re-entry step.

Declared tools with `intent = "read"` run **without** owner approval when device policy allows read tier.

Agents must not use owner password session cookies to approve; that is intentional (design discussion in [`docs/design/2026-11-21_remote-approval-and-finshield-governance.md`](design/2026-11-21_remote-approval-and-finshield-governance.md)).

---

## Device side (`fintetherd`) recap

| Legacy | Standard |
|--------|----------|
| `FINTETHER_GATEWAY_WS`, device token, `--read-root`, policy, optional `--tools-file` | `fintetherd pair` then `fintetherd connect` with `--read-root` / `--policy-file` / optional `--write-root` ([`fintetherd/src/pairing_cli/mod.rs`](../fintetherd/src/pairing_cli/mod.rs)) |

Pairing subcommands are dispatched from [`fintetherd/src/main.rs`](../fintetherd/src/main.rs) before the legacy daemon path.

Optional **FinSafe** execution backend is independent of harness choice; see [`docs/finsafe-backend.md`](finsafe-backend.md).

---

## Quick decision guide

1. **Production / owner approvals / OAuth** → Standard quickstart + OAuth MCP client on your harness (or custom client).
2. **Local dev / integration tests** → Legacy MCP bearer on port 8789 + enrollment flow in [developing.md](developing.md).
3. **Try a real MCP CLI** → FinClaw + [`examples/remote-control`](../examples/remote-control/README.md) (BYO binary).
4. **Hermes, DSH, Cursor, etc.** → Same MCP URL and bearer (legacy) or same OAuth + `/mcp` (Standard); copy field names from the closest example config.

For crate-level embedding (Rust `fintether-agent`), see [`docs/developer-guide.md`](developer-guide.md) — that is a separate integration path from third-party agent products.