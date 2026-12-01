# MCP environment preparation verification — 24 November 2026

The initial environment-preparation slice of #59 is implemented through the real MCP/OAuth/signed-device path. It is not limited to a local CLI. This report covers the working tree based on `a3cfd7156e3689bbf8e42330fdb404ec307155ed`; changes have not been published as a release.

## End-to-end results

| Run | Result | Runtime storage and topology |
| --- | --- | --- |
| Development cold run, `mcp-environment-20261124-141927` | 57 checks passed | Empty device runtime storage; MCP downloaded/installed both runtimes and prepared both presentation dependency environments. Linux ARM64 Docker gateway → native macOS ARM64 daemon |
| Final permission-isolation/stress run, `mcp-environment-20261124-143833` | 60 checks passed | Verified runtime cache copied for the repeat run; fresh project environments were prepared through MCP. Same topology, daemon restricted to one Tokio worker thread |

The final run uses the reserved `environment:read` and `environment:prepare` permissions and the versioned, recipe-checked plan contract. Its additional checks include MCP initialization/notification and explicit warm-cache setup. The earlier cold run predates the final reserved permission spelling; it demonstrates the cold runtime download/install path, not a separate released protocol version.

Both runs use normal debug binaries, a real private-CA HTTPS gateway, owner setup/login, hidden terminal device pairing, registered public OAuth client, PKCE consent/code exchange, signed WSS and actual MCP tool calls. No test-hook authentication bypass, local environment CLI, system Python/Node fallback or local model is used to prepare device environments. Python on the test controller only drives the HTTP/terminal reference client.

Verified behavior includes:

- An environment-only device connects and is callable without file roots or `fs_read`/`fs_write` authority.
- MCP discovers installable providers before runtime installation.
- A read-only environment grant cannot create/prepare; another OAuth grant cannot inspect a preparation.
- Workspace creation and preparation are idempotent. A changed plan digest is refused before installation, and an idempotency key cannot be rebound to another plan.
- `python-pptx` preparation installs managed CPython 3.13.18, creates its private venv, installs frozen wheels and generates a valid one-slide PPTX.
- `node-pptx` preparation installs managed Node.js 24.22.3, verifies npm package integrity, installs from the private offline cache with package hooks disabled and generates a valid one-slide PPTX.
- Both probes validate ZIP presentation/content-type entries and report the actual artifact size/digest. This proves readiness; it does not deliver a user-authored presentation.
- Status polling and signed heartbeats continue through installation; the final run also exercises executable hashing with a single async worker.
- Cancellation terminates preparation without publishing a ready environment. Completed status remains available after daemon restart.
- Revoking the real owner grant invalidates the bearer token and stops the corresponding device preparation through signed authority-lease revocation.
- Test-owned gateway containers/state volumes are removed and owned daemons stop. Unrelated user containers remain untouched.

## Focused checks

| Check | Observed result |
| --- | --- |
| Daemon environment-policy/plan/binding/lease tests | 6 passed |
| Server environment authorization/hello/service tests | 8 passed |
| Existing MCP adapter tests, updated for additive tools | 3 passed |
| Existing grant tests | 4 passed |
| Existing signed-read hostile-result/queue/replay tests | 4 passed, with required explicit `CARGO_TARGET_DIR` |
| Existing revoke-during-running-process test | 1 passed |
| New dropped-runner process-tree regression | Passed with the real owned parent/child helper |
| Protocol and runtime tests | Passed; network runtime smoke remains opt-in |
| `cargo clippy -p fintetherd --all-targets -- -D warnings` | Passed |
| Runtime-manager Windows x86-64/ARM64 cross-check | Passed with downloads disabled; not a full Windows daemon build/native run |
| Four device audit chains across both end-to-end runs | Verified using `fintether-cli audit-verify` |
| New-module formatting and `git diff --check` | Passed |

The full daemon suite reports **104 passed, 2 failed, 2 ignored**. The two failures are the previously reproduced baseline approval tests:

- `canonical_continuation_is_exact_single_use_current_policy_root_and_pause_bound`
- `canonical_write_exact_content_context_and_durable_reopen_fence`

Both failed in an unmodified baseline export before this MCP implementation. They remain unresolved. Repository-wide formatting also has existing differences; the repository must not be described as entirely green.

## Issues corrected during implementation

The old hello gate required a rooted reader for any tool-enabled device. Environment-only toolsets now use their own capability and validation, without acquiring file authority.

CPU-heavy runtime archive/executable hashing initially delayed control traffic. Hashing/extraction are dispatched off the Tokio control-message executor. The reference run then retained polling/heartbeat responsiveness, including the single-worker stress configuration.

Environment permissions use a reserved colon namespace that old declared-command scopes could not contain. Plan execution rechecks the current runtime catalog, recipe implementation version and dependency lock/integrity metadata, so a changed implementation cannot install substituted dependencies under an old plan. Unix device policy reads use a validated open file descriptor with no symlink following; semantic JSON formatting changes do not invalidate an unchanged policy.

Unfinished Unix command runners now kill their owned process group when dropped, and child processes are configured to die when their handles are dropped. The regression test confirms that an owned parent and child stop when the execution future is aborted. Windows retains its existing Job Object mechanism.

## Reproduction and evidence

See the [MCP environment guide](../environment-preparation.md) for policy, permissions, tool schemas/sequence and build/image prerequisites. The checked-in `scripts/mcp-environment-smoke.py` performs the complete reference journey. Its default is a cold runtime setup; `FINTETHER_ENV_SMOKE_WARM_RUNTIME_SOURCE` optionally supplies an existing verified runtime cache for repeat/stress runs. Project preparation still runs through MCP in that mode.

Private local evidence lives under ignored `target/run-check/`: the two run directories above contain results, device/gateway logs and per-recipe verification JSON. Additional outputs include `mcp-environment-final-smoke.log`, `mcp-environment-audit-verification.json`, `mcp-environment-server-tests.log`, `mcp-environment-daemon-tests.log`, `mcp-environment-existing-read-tests.log`, `mcp-environment-existing-cancel-tests.log`, `mcp-environment-process-drop-test.log`, `mcp-environment-protocol-runtime-tests.log` and `mcp-environment-clippy.log`. These are local artifacts, not committed credentials/fixtures.

## Limits

This slice provides four frozen environment recipes. Arbitrary dependency manifests/version ranges, owner-defined providers, remote selection of existing interpreters, renderer provisioning, general source upload/user-code execution/artifact delivery, full paginated provisioning logs and comprehensive cache eviction remain incomplete. #59 is not closed by this implementation.

The MCP device path was observed on macOS, with a Linux Docker gateway. The earlier runtime-manager phase also ran native Linux runtime tests, but this report does not claim a Linux-device MCP run. The new Linux CI job has not been dispatched/observed here. Standard Windows pairing/connection remains an existing prerequisite gap; Windows runtime-catalog coverage and cross-checks do not establish native Windows MCP support. No real cloud LLM/client compatibility or FinShield isolation was validated.
