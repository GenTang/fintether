# MCP dynamic workspace execution verification — 2026-11-26

This report extends the preparation-only [2026-11-24 report](2026-11-24_mcp-environment-preparation.md). The tested workflow now transfers newly generated task source through MCP, executes immutable revisions, returns real language errors, revises programs, retrieves binary artifacts and exercises task lifecycle/authority. It is a deterministic reference client, not a real cloud-agent interoperability claim.

## Final reference runs

| Native device | Result | Reference run |
| --- | --- | --- |
| macOS ARM64 | **145 checks passed**, including rendering | `mcp-environment-20261126-125416` |
| Linux ARM64 | **127 checks passed**, without rendering | `mcp-environment-20261126-045612` (UTC directory name) |

macOS was 26.6.1 (Darwin 25.6.0), using Apple clang 21.0.0 (`clang-2100.1.1.101`). The Linux reference image is Ubuntu 24.04 / glibc 2.39 with Ubuntu clang 18.1.3. Managed interpreter versions are CPython 3.13.18 and Node.js 24.22.3. Native builds use Rust 1.98.0 on macOS and 1.99.1 in the Linux build image.

Both reference environments use real owner setup/login, private-CA HTTPS, interactive device pairing, OAuth/PKCE, signed WSS and MCP initialization/tool calls. Device execution uses normal debug binaries without test-hooks and one Tokio worker. Native toolchain resolution/hashing runs off the short-request executor. Environment preparation uses MCP, never the local env CLI.

The Linux daemon runs natively on the ARM64 Linux Docker VM kernel in a controller container, with a separate gateway container. Its private state uses a Linux-native Docker volume so the Python archive's case-distinct paths retain Linux filesystem semantics. This is not evidence for a Windows device or Linux on a different architecture.

The first Linux development run downloaded/prepared both runtimes and project dependency sets from empty storage, and reached both presentation workflows. Subsequent final runs reuse only verified runtime caches, preparing fresh Python/Node project dependencies through MCP in a new binding/workspace. The macOS final run also uses a verified runtime cache with fresh project dependencies. Cold development evidence is distinguished from final full-journey success.

The final macOS report is retained under ignored `target/run-check/mcp-environment-20261126-125416/result.json`; the Linux report and exported audit logs are under ignored `target/run-check/workspace-linux-evidence/`. Both device environment and owner-channel audit chains were independently verified for each platform. Test credentials and private state are excluded from version control.

## Exercised behavior

- Generated and uploaded Python and JavaScript source at run time; no preregistered task script or local execution shortcut.
- Genuine syntax errors, then real runtime exceptions with stderr beyond 4 KiB; fixed source revisions generating actual PPTX files.
- Source above 2 KiB, Unicode/space-containing names and structured arguments, stdout above 4 KiB, paged binary content with complete size/SHA-256 verification.
- Repeated publication and execution identities, rejection of changed requests under the same execution key, immutable source versions and retained execution/artifact state.
- Managed Node dependency resolution for CommonJS and ESM.
- Locally registered C build/run profile using the same shared request schema: actual compiler error, corrected program, two native steps, retrieved output bytes.
- macOS: real LibreOffice PPTX-to-PDF conversion and pdftoppm slide rasterization through registered MCP actions, downloaded PNG feedback, further code revision, regenerated and downloaded final PPTX files. Rendered slide images were also visually inspected during development.
- Timeout preserving prior output, cancellation, terminal result replay after daemon restart, genuine foreign-grant denial, expired/changed local task consent cancelling active work and refusing new execution.
- Existing preparation cancellation, restart recovery and live OAuth grant revocation, with revoked-token refusal and device-side termination checks.

Explicit task consent binds the full owner/device/client/grant, workspace, environment IDs, expiry and timeout. This permits changing code within the authorized task. It is separate from package-install consent and legacy exact-operation file approvals. The tests use builtin OS-account permissions and do not establish FinShield isolation.

## Focused checks

| Check | Observed result |
| --- | --- |
| `cargo test --locked -p fintether-protocol` | Passed: unit and conformance/vector/schema suites |
| `cargo test --locked -p fintetherd environment_service` | 22 passed |
| `cargo test --locked -p fintether-server --lib environment` | 27 passed |
| `cargo test --locked -p fintether-server --lib grants` | 5 passed |
| `cargo test --locked -p fintether-server --lib mcp_adapter` | 1 passed, including old-grant execution denial |
| `cargo test --locked -p fintetherd declared_tools::process::tests` | 6 passed |
| `cargo clippy --locked -p fintetherd --all-targets -- -D warnings` | Passed |
| Scoped Rust formatting, Python syntax, diff whitespace | Passed |

The process regressions include timeout/cancellation/drop cleanup and a successful parent that would otherwise leave a child writing artifacts. Unix exit observation uses `waitid(WNOWAIT)` so the leader's PID remains allocated while its owned group is stopped. Source/artifact files refuse hard links; explicitly pinned native executables allow legitimate system-toolchain hard links.

The protocol regression verifies bounded two-second device request-clock allowance, preserving strict gateway-clock deadlines and rejecting longer/skewed stale calls. Large native executable hashing is done in the background job instead of delaying the signed RPC response.

The full daemon suite is **122 passed, 2 failed, 2 ignored**. The failures have the same names as the pre-existing failures documented before this change:

- `canonical_continuation_is_exact_single_use_current_policy_root_and_pause_bound`
- `canonical_write_exact_content_context_and_durable_reopen_fence`

They remain unresolved. This is not a wholly green repository claim. The regular server build also retains its baseline `unused_mut` warning in `device_ws.rs`.

## Reproduction

Build the native daemon and a Linux gateway, then follow the [operator guide](../workspace-execution.md). The reference client is:

```text
FINTETHER_WORKSPACE_SMOKE=1 python3 scripts/mcp-environment-smoke.py
```

Set `FINTETHER_WORKSPACE_SMOKE_COMPILER` to a real installed C compiler if needed. For actual rendering set both `FINTETHER_WORKSPACE_SMOKE_RENDERER` and `FINTETHER_WORKSPACE_SMOKE_RASTERIZER`; use native executables or owner-configured wrapper prerequisites. Local macOS verification used the bundled native LibreOffice and Poppler distributions, with explicit private renderer HOME/cache and PATH in the registered profile.

The smoke harness supports `FINTETHER_ENV_SMOKE_GATEWAY_BIN`, `FINTETHER_ENV_SMOKE_GATEWAY_IMAGE`, `FINTETHER_ENV_SMOKE_DAEMON_BIN` and an optional verified `FINTETHER_ENV_SMOKE_WARM_RUNTIME_SOURCE`. `FINTETHER_ENV_SMOKE_RUN_ROOT` changes the evidence directory. A nested Linux controller may use `FINTETHER_ENV_SMOKE_RUN_VOLUME` mounted at `/runcheck` in both controller and gateway, with Docker host networking/socket access. This is local test infrastructure, not product authentication or a deployment recommendation. Private credentials stay in ignored test state, and the harness removes its own gateway/container state on exit.

The checked-in workflow adds portable workspace regressions on Windows/macOS/Linux and a Linux full MCP/rendering journey. Observing a workflow definition is not observing a successful run. Existing [Actions run 45597590469](https://github.com/finogeeks/fintether/actions/runs/45597590469) never started its jobs; GitHub's annotation states that an Actions budget prevents further use. Native Windows CI acceptance therefore cannot be inferred from those failures.

## Outstanding #59 gates

Keep #59 open. Standard Windows pairing/private-storage/connection implementation and six native OS/language combinations are not complete. A real external agent client has not completed the loop. Linux rendering was not run locally (the macOS renderer path was observed); the CI Linux renderer route awaits an actual successful run.

General dependency manifests/providers, automatic provisioning of additional compilers/renderers, live log streaming, log bytes beyond the declared capture limit, full eviction/cleanup and hard OS execution/resource isolation remain outside this slice. Registered native profiles require installed, owner-verified prerequisites. FinShield integration is separate; the environment-policy/finsafe combination must continue to be refused until this execution path is wired to the selected backend. Nothing in this report establishes arbitrary source portability, identical rendering across hosts or exactly-once external side effects.
