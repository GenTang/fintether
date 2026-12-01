# Device independent execution through MCP

**Status:** Draft specification for a workspace-execution feature request. Local runtime preparation and an initial MCP environment-preparation slice are implemented, including frozen Python/Node project dependencies. General dependency resolution and the remote source/workspace/execution/artifact contract remain incomplete.

**Date:** 24 November 2026, Asia/Shanghai.

**Scope:** Existing cloud agent, FinTether MCP gateway, and device daemon. Local subagents and brokered local inference are outside the current scope; they are not planned.

**Implementation baseline:** `a3cfd7156e3689bbf8e42330fdb404ec307155ed`.

## 1. Goal and architecture

Allow an existing cloud agent to dynamically create code, execute it on an authorized device, inspect real output and errors, revise and rerun the program, and retrieve the resulting artifacts through MCP. Preparing the required runtimes, project dependencies and tools is part of that workflow. The preparation and execution contracts must be independent of programming language and host operating system.

Python and Node.js are required reference environments, not the boundaries of the design. Additional interpreters, native programs, compilers, build tools and renderers are registered through execution profiles rather than new language-specific wire protocols. Windows, macOS and Linux use the same MCP tool schemas and task lifecycle.

```mermaid
flowchart TD
    User[User] <--> Agent[Existing cloud agent and model]
    Agent <-->|MCP| Gateway[FinTether gateway]
    Gateway <-->|Authenticated outbound device connection| Supervisor[fintetherd task supervisor]
    Supervisor --> Workspace[Versioned workspace and artifacts]
    Supervisor --> Environments[Environment manager]
    Environments --> Runtimes[Platform runtime providers]
    Environments --> Dependencies[Project dependencies and toolchains]
    Environments --> Registry[Verified environment snapshots]
    Supervisor --> Registry
    Registry --> Adapter[Host platform adapter]
    Adapter --> Windows[Windows process and filesystem APIs]
    Adapter --> Mac[macOS process and filesystem APIs]
    Adapter --> Linux[Linux process and filesystem APIs]
```

The cloud agent owns planning and the development loop. The gateway authenticates and routes. The daemon manages workspaces, checks authorization, executes registered profiles and returns observations. No local model or agent framework is required.

Device independence means the caller operates on device, environment, workspace, revision, execution and artifact IDs rather than host installation paths or OS-specific process commands. It does not mean every device has every tool installed, or that arbitrary native dependencies and programs are automatically portable. Capability discovery exposes actual availability and versions; unsupported requirements fail explicitly.

## 2. Language independent execution profiles

### 2.1 Environment discovery

Each device advertises configured, verified execution environments with an opaque `environment_id`, language/toolchain identifiers, versions, OS/architecture compatibility, supported actions, installed dependency metadata, limits and actual execution protection. Installed software is not automatically exposed to an agent: local configuration and the caller's grant must permit it.

Examples of registered profile types include:

| Profile type | Examples | Actions |
| --- | --- | --- |
| Interpreter | Python, Node.js, Ruby, R | Run a newly created workspace entrypoint |
| Compiled language | Go, Rust, Java, C/C++ | Build, inspect diagnostics, run a produced executable |
| Project toolchain | Node.js package project, TypeScript project, Cargo project | Explicitly configured build, test and run actions |
| Utility or renderer | A presentation renderer, document converter, image tool | Execute a registered action with validated inputs and declared outputs |
| Shell | PowerShell, Bash or another explicitly registered shell | Optional separately authorized capability; never an implicit fallback |

The initial implementation must prove Python and Node.js use the same discovery, workspace, execution, logs and artifact contracts. A compiled-language profile must demonstrate that adding a build/run pipeline does not require a protocol change. Other environments are advertised only when configured and verified on that device.

JavaScript on Node.js and TypeScript are distinct capabilities. A TypeScript profile requires its compiler/runner configuration; exposing Node.js must not silently imply TypeScript support. Likewise, a project runtime does not implicitly authorize package installation.

### 2.2 Local profile registration

An execution profile maps logical actions to administrator-configured executable identities, argument arrays, dependency environments, working-directory rules, permitted environment variables and resource controls. The supervisor resolves installation paths locally: the cloud caller never needs to know whether Node is installed as `node.exe`, `/usr/bin/node`, or elsewhere.

Profile configuration defines both interpreter actions and ordered build/run steps. Cloud code can change freely inside the admitted workspace; executable selection and the action graph remain constrained by the configured profile. A compile step's executable output must be verified as belonging to the admitted build/revision before a run step uses it.

Arguments are structured arrays and are validated before native process creation. They are not interpolated into an OS shell command. A shell action, when intentionally exposed, has its own profile and authorization. Unknown languages, missing executables, missing compilers and unsupported actions return specific errors rather than falling back to a shell or another runtime.

Dependency installation is an explicit profile action or a separate capability with its own network and approval rules. Environment preparation is a required part of the end-to-end workflow. Its installation, build and probe authority is checked explicitly, alongside the separate authority to execute workspace code.

### 2.3 Product-managed environment preparation

Environment preparation is a first-class FinTether capability accessible through MCP. An owner installs/pairs FinTether; the cloud agent can then request the runtime, dependencies and tools needed by a workspace through the gateway. The daemon resolves and prepares them under local policy. Manual Python/Node installation or running a local CLI is not a prerequisite for the supported first-run workflow.

The implemented MCP path calls the runtime manager and native command runner directly, without wrapping the local CLI or spawning a generic remote shell. `fintetherd env` remains the administrative/offline runtime entry point. The initial remote slice prepares frozen runtime/PPT dependency recipes; general dependency manifests and additional provider registration still need implementation.

An environment has three independently verified components:

| Component | Examples | Responsibility |
| --- | --- | --- |
| Runtime/toolchain | Python, Node.js, Go, Rust compiler, JVM | Obtain a compatible version for the device OS/CPU and verify it actually runs |
| Workspace dependencies | Python packages, npm packages, compiler dependencies | Resolve, lock, install and verify a project-specific dependency snapshot |
| Additional tools | Presentation renderer, browser, native SDK, image converter | Prepare or explicitly register each required tool and verify the requested action |

For a PPT task, starting Python is insufficient: the requested presentation library must import successfully. If the task includes rendering or previewing slides, that renderer must also be available and verified. Node.js plus `pptxgenjs` follows the same environment contract. First-reference runtime providers are Python and Node.js; Go/Rust/other toolchains are extensions behind the same contract, not additional language-specific MCP endpoints.

### 2.4 Requirements, plans and environment snapshots

The cloud agent first creates a workspace and publishes source/dependency manifests through the file APIs. These operations use the Rust daemon's filesystem implementation and do not require a prepared interpreter. Environment requirements refer to an immutable workspace revision and its manifests, rather than mutable host paths or arbitrary installation commands.

`plan_workspace_environment` resolves those requirements against the device's installable providers and locally authorized existing runtimes. It returns a device-generated `plan_id` and digest, exact runtime/package versions, source registries and integrity metadata, dependency lock references, platform, installation/build/probe actions, applicable limits, effective protection and an expiry. The plan also identifies required authority and unresolved prerequisites. Bounded summaries and paged details must cover the same complete plan digest used for approval.

Dependency resolution uses metadata-only, script-disabled operations where supported. Dependency manifests are untrusted input: generating metadata can itself run a package build backend. If resolution requires code execution, the device returns a distinct authorization requirement for an exact source/build-metadata job; it must not execute a hidden install/build action during planning. After that job, the complete dependency graph must be frozen and authorized before installation. User configuration controls allowed registries, package sources, network access and any credentials; agent-provided arbitrary download URLs or checksums are not runtime trust roots.

`prepare_workspace_environment` accepts the exact plan ID/digest and an idempotency key. The daemon rechecks owner/client/grant/device/workspace binding, plan expiry, current policy and requested actions. Preparation either reuses a matching verified snapshot or starts an asynchronous job that downloads, verifies, installs, builds if authorized, and probes in staging. Only a completely verified snapshot becomes `ready` and receives a usable `environment_id`.

Runtime blobs may be cached on the device. Project dependency environments remain workspace/owner scoped and versioned: Python uses an isolated project environment; Node uses a separate project install backed by its dependency lock. The snapshot identity includes runtime digests, dependency lock/content digests, platform, provider recipe version and verified tool identities. Execution policy/backend is checked on each admission; a cache hit never transfers another client's authority or implies isolation.

The executor binds a committed source revision to an exact ready environment snapshot. Editing program source can reuse that snapshot. Changing requirements creates a new plan/snapshot and rechecks authority; it does not mutate dependencies under an already running program. A snapshot in use is protected from ordinary cleanup by leases/reference counts. Storage quotas, cache eviction and explicit owner removal are part of the manager; private dependency sources and credentials must not leak through shared cache metadata.

### 2.5 Provisioning lifecycle and authorization

Preparation uses the daemon's bounded job supervisor and correlated signed connection, with status/log retrieval and cancellation. It must not keep a synchronous signed-read request open for the lifetime of downloads or installs. A job reports stages such as `resolving`, `awaiting_approval`, `downloading`, `installing`, `building` and `verifying`, with terminal `ready`, `failed`, `cancelled` or `interrupted` outcomes. An interrupted/partial installation is never advertised as ready. Durable identity/status and explicit recovery prevent a retry from blindly repeating package hooks.

Provisioning authority covers the exact installation/build/probe actions and their network/filesystem needs. Package hooks, native builds and import-based verification can execute third-party code. Pure-wheel installs or script-disabled package installs reduce required actions but are not a sandbox or proof that importing a dependency is safe. Hooks/builds are disabled by default; a provider requiring them must expose that requirement in the plan and obtain corresponding authority. Even verification imports are authorized execution actions.

The owner may define a preparation policy for selected workspaces, runtime providers, package sources/names, version constraints, download/storage budgets and expiry. Jobs within that explicit scope can proceed automatically; new requirements outside it need approval. This is a new explicit capability, not an interpretation of an existing file-write grant. Revocation/cancellation controls the caller's owned provisioning jobs and process trees; deduplicated downloads must not let one client cancel another client's preparation.

Installations use private application-managed directories without changing global PATH, globally installing project packages or implicitly elevating privileges. Python/Node/compiled-language/renderer adapters select native packages and process APIs for Windows, macOS and Linux. A missing SDK, unavailable compatible binary, unsupported native dependency or required privilege yields an actionable structured failure. FinTether must not claim that every language/toolchain is automatically portable or silently invoke a system package manager with elevation.

Builtin installation/build/probe processes have the OS account's permissions. When a required isolation backend is unavailable, refuse the action requiring it. FinShield or another verified backend can strengthen this boundary when integrated; runtime preparation itself must still work in explicitly authorized account-permission mode. No local LLM or subagent is needed for provisioning.

### 2.6 Existing implementation and required completion

The implemented local manager selects pinned Python/Node publisher packages for Windows, macOS and glibc Linux on x86-64 and ARM64, checks the compiled catalog SHA-256 before extraction/execution, installs privately/atomically, and tests the actual interpreter. Offline imports must match the same catalog. The owner can explicitly register an existing executable; its version/path/hash are revalidated. Unsupported platforms and changed/broken binaries fail explicitly. No Rust compiler is required to run a released daemon binary; Rust is a build-time requirement when building FinTether from source.

The initial plan/provision/job contract is implemented through the authenticated MCP connection, with dedicated `environment:read` and `environment:prepare` permissions, device policy, versioned frozen recipes, workspace dependency installation/probes, signed authority leases and durable job status. The installed environment ID is not yet wired to a general user-program execution API. General dependency resolution, execution-use leases, renderer installation, full workspace source revisions and artifact retrieval remain required. Native acceptance starts from a paired device with neither Python/Node nor presentation dependencies preinstalled, using the same MCP workflow on all three operating systems. Local CLI smoke tests alone do not satisfy this acceptance criterion.

See [the runtime implementation and current verification limits](../../fintether-runtime/README.md).

## 3. Common MCP interface

The environment discovery/planning/preparation/status/cancellation tools and an initial environment-workspace namespace are implemented for frozen recipes. The full source-workspace/execution/artifact tools below remain proposed. Existing pairing, OAuth and direct tool APIs keep their current behavior. See the [implemented contract and limits](../environment-preparation.md).

| Tool | Contract |
| --- | --- |
| `get_device_environments` | Return authorized prepared environments plus installable provider capabilities/constraints; distinguish ready, missing, broken and unsupported |
| `plan_workspace_environment` | Resolve revision-bound runtime/dependency/tool requirements into a device-generated, frozen preparation plan and required authority |
| `prepare_workspace_environment` | Authorize/reuse/prepare an exact plan asynchronously; return a preparation ID and, on completion, a ready environment ID |
| `get_environment_preparation` | Return authorized preparation stage, structured errors, bounded logs/cursors and result snapshot |
| `cancel_environment_preparation` | Cancel the caller's owned preparation job/process tree without cancelling another caller's shared download |
| `create_device_workspace` | Create a private workspace bound to the device, owner, client/grant and expiry; return its opaque ID |
| `put_workspace_content` | Upload bounded content chunks addressed by digest and expected total size |
| `publish_workspace_revision` | Validate a complete file manifest and expected base revision, then atomically commit a revision |
| `read_workspace_content` | Read authorized source, logs or artifacts by ID/relative path and cursor, with size/type metadata |
| `run_workspace_action` | Execute a registered environment/action against an exact committed revision and return an execution ID |
| `get_workspace_execution` | Return status, bounded stdout/stderr previews, log cursors, step results and artifacts |
| `cancel_workspace_execution` | Cancel only the caller's authorized execution and owned process tree |
| `list_workspace_artifacts` | List outputs with names, media types, sizes, revisions and hashes |

A common run request has this shape:

```json
{
  "device_id": "selected-device-id",
  "workspace_id": "workspace-id",
  "workspace_revision": 3,
  "environment_id": "environment-from-device-discovery",
  "action": "run",
  "entrypoint": "src/main.js",
  "args": ["--output", "artifacts/report.pptx"],
  "idempotency_key": "30a5490c-d9be-4fda-b0f8-5b43c06b3bab",
  "timeout_seconds": 120
}
```

The request schema is identical on all three operating systems. Changing `environment_id`, `action` and the workspace entrypoint selects another configured language/toolchain. The caller cannot replace the registered executable with an arbitrary host path. A profile using native option conventions handles them in its local action definition; the protocol does not require the agent to construct a shell command.

Tool descriptions and input schemas must be available through normal MCP discovery. A compatible existing agent can use these tools without a new local inference integration. At least one real client's protocol and OAuth compatibility must be measured rather than inferred from the label "MCP compatible."

## 4. Cross platform device adapters

### 4.1 Filesystem behavior

Expose workspace-relative logical paths using `/`, content bytes, file metadata and opaque handles. The device adapter maps these to native paths. Reject absolute paths, `..` escapes, drive prefixes, UNC paths, Windows alternate data streams and paths crossing the admitted root through symlinks, junctions or other reparse points.

Define a portable file-name policy for new shared workspaces, including reserved Windows names, trailing dots/spaces and case-colliding names. Reject incompatible manifests explicitly rather than silently renaming source files. Preserve UTF-8 source bytes and validate text/binary encodings; do not rewrite newlines simply because the target OS differs.

Private workspace, identity and policy storage need appropriate native access controls: Unix permission/ownership checks and Windows ACL/owner checks. POSIX mode numbers are not a portable permissions implementation. Daemon identity, pins, policy and audit directories must be outside the workspace API's accessible roots.

### 4.2 Process behavior

Use native process APIs with argument vectors, explicit working directory, controlled environment inheritance and captured output. Resolve executable suffixes and configured paths on the device. Do not require `bash`, `sh`, `cmd.exe`, `chmod`, `cat`, or `python3` under those exact names for common operations.

Normalize lifecycle results while retaining native diagnostics: distinguish exit code, signal/termination reason, launch failure, timeout, cancellation and uncertain state. Use owned process groups or equivalent mechanisms on Unix and owned Job Objects or equivalent mechanisms on Windows. Cancellation must cover supported child processes and be verified natively; a kill request is not proof that every child has stopped.

Resource and network restrictions depend on the selected backend and OS. Discovery and approval must distinguish enforced limits, application admission limits, and unsupported requirements. Never claim that a field in an execution request creates OS-level confinement.

### 4.3 Availability and architecture

Advertise OS, CPU architecture, environment/toolchain versions and relevant capabilities for selection and diagnostics. Report missing dependencies or unsupported binary formats clearly. A runtime available on one CPU architecture is not evidence it exists on another.

Current Standard `pair`/`connect` dispatch and private pairing storage have Unix-only paths. Windows enrollment, identity/pin storage and owner-mode connection are prerequisite implementation work for a Windows acceptance journey. Existing Windows command helpers or CI matrix entries do not establish that journey. See [daemon dispatch](../../fintetherd/src/main.rs), [pairing state](../../fintether-agent/src/pairing_state.rs), [filesystem helpers](../../fintetherd/src/safe_fs.rs), and [Windows process ownership](../../fintetherd/src/declared_tools/windows_job.rs).

## 5. Workspace revisions and execution feedback

The same workspace persists across the cloud agent's edit/execute/inspect loop. Uploads are incomplete data until the supervisor verifies the complete manifest, content hashes and expected base revision. Publication exposes a revision atomically; execution never sees a partially uploaded source tree.

Approval/admission binds owner, client/grant, device, workspace, revision, environment/action, arguments, policy/backend and expiry. New source revisions create new execution identities. Repeated delivery of a known identity returns existing status/data; changing its content is a conflict.

Both interpreted and compiled programs return structured observations. A program error is not a permission denial:

```json
{
  "execution_id": "execution-id",
  "workspace_revision": 3,
  "environment_id": "environment-from-device-discovery",
  "action": "build",
  "status": "process_failed",
  "failed_step": "compile",
  "exit_code": 1,
  "termination_reason": null,
  "stdout": {"preview": "", "content_ref": "log:stdout", "truncated": false},
  "stderr": {"preview": "Compiler diagnostic or runtime error", "content_ref": "log:stderr", "truncated": false},
  "timed_out": false,
  "cancelled": false,
  "duration_ms": 173,
  "artifact_refs": []
}
```

Preserve Python tracebacks, JavaScript error stacks, compiler diagnostics and ordinary process output through one result envelope. Keep bounded partial output after timeout or failure, with pagination and truncation metadata. Preserve the distinction between infrastructure failure and the program's own nonzero exit. The cloud agent decides how to fix the source and submit another execution.

Long actions return an execution ID promptly and support polling. Offline submission fails immediately. After network loss or restart, recover confirmed results when possible; return `recovery_required` when side effects or ownership cannot be established. Do not blindly rerun an uncertain process or promise exactly-once effects for arbitrary programs and external systems.

The current 2 KB file-content limit, 4 KB arguments/results/body limits and 16 KB signed-frame bound require bounded transfer and a deliberately versioned protocol change where applicable. Initially, 1,024 raw bytes per chunk can fit existing message bounds; larger negotiated transfer requires explicit per-operation/frame limits and negative tests. Log/artifact storage, transfer and concurrent requests remain quota-limited.

## 6. Artifacts and the presentation workflow

Artifacts are language-independent byte sequences with an ID, workspace/revision, relative name, media type, byte size and digest. PPTX, PDFs, images, archives and text use the same authorized retrieval mechanism. The gateway must not mistake "file exists on device" for user delivery.

Registered render/inspection actions can be composed with any language's output. Agent-readable image feedback and downloadable binary artifacts need explicit client integration tests. Fonts, native libraries and renderer versions may affect output across OSes; record them instead of promising identical pixels on every device.

The presentation acceptance workflow is:

1. Start with an authorized paired device that has no preinstalled reference runtime or presentation dependencies; discover its installable providers.
2. Create a workspace and publish task-specific source/assets and dependency requirements generated by the cloud agent.
3. Resolve an exact environment plan, obtain the necessary provisioning authority, and prepare the runtime, presentation library and renderer through MCP. Observe progress and verify that the complete environment becomes ready.
4. Execute against that environment snapshot and return an intentional real error, such as a runtime exception or build failure.
5. Let the cloud agent inspect the diagnostics, modify the source and publish another revision; reuse the ready environment when requirements are unchanged.
6. Run successfully, render at least one slide, and return inspection feedback to the cloud agent.
7. Apply a further revision based on that feedback, regenerate the presentation, retrieve it and verify the final file.
8. Exercise a dependency change as a new preparation plan/snapshot with an authorization recheck, proving that it leaves an in-use snapshot unchanged.

Python and Node.js must both participate in reference development loops. The full presentation scenario can use either language, with a second artifact-producing/debugging scenario in the other. FinTether must not contain a hardcoded Python presentation generator or a language-specific repair loop.

## 7. Approval and execution protection

Preserve existing per-operation approval first. Exact-operation approval executes the approved code/workspace snapshot rather than a mutable path that can be replaced after consent.

A separately designed, explicit workspace/task authorization can later permit repeated edits and runs within displayed action/environment, lifetime and resource limits. Expanding scope requires fresh consent; deny and revocation override all agent requests. Existing `write: allow`, full-access settings or a false `read` declaration must not be silently reinterpreted as this new authorization.

Builtin execution is an explicit account-permission mode. Workspace API checks do not prevent arbitrary Python, Node.js or native code from accessing other resources available to the daemon's OS user. They do not, by themselves, protect daemon secrets or restrict direct network calls. An owner must understand the effective execution scope; requests requiring stronger protection must be refused when it is unavailable.

When an isolation backend is selected, verify its actual restrictions for the chosen language/toolchain and host OS, including compiler/build subprocesses and renderers. Failures must refuse execution without silent fallback. Current Standard owner-mode FinShield integration remains unavailable; [backend limitations](../finsafe-backend.md#paired-owner-standard-startup-and-optional-execution-protection) are an implementation gap, not a protection guarantee.

All workspace, execution, log and artifact access retains full owner Principal, client/grant and device binding. Agent requests never authorize themselves or obtain owner credentials. Audit execution IDs, revisions, profile/backend, approvals, status and content digests without copying secrets or full file content into general logs. Standard retains its trusted-gateway residual risk.

## 8. Implementation sequence

| Phase | Work | Gate |
| --- | --- | --- |
| A | Common execution-result contract preserving failures and output | Python and Node.js errors are debuggable through the same schema |
| B | MCP environment planning/provisioning, project dependencies, discovery and execution profiles | A clean paired device prepares a complete task environment through MCP; the caller needs no host installation path |
| C | Versioned workspaces, source updates, paged logs and binary artifacts | Multi-revision programs and large files transfer with integrity checks |
| D | Native platform adapters and Windows Standard prerequisites | Same MCP workflow works on Windows, macOS and Linux |
| E | Per-operation approval, lifecycle/recovery and optional explicit workspace authorization | Consent, revocation, cancellation and uncertain effects behave as specified |
| F | Real-agent presentation workflow and compatibility documentation | Dynamic error/fix/inspect/revise/deliver loop completes over MCP |

Changes belong in shared protocol DTOs/schemas, Standard routing/storage, daemon workspace/profile/platform modules, and native integration fixtures. Add capability/version negotiation before new payloads are accepted. Do not silently change current `get_task`/`cancel_task` semantics or reopen #60.

### 8.1 Module implementation

The following module names are proposed additions. Reuse the existing crates rather than introducing a separate agent application.

| Location | Implementation responsibility |
| --- | --- |
| `fintether-protocol/src/workspace.rs` | Workspace IDs, revision manifests, bounded chunk requests and artifact metadata |
| `fintether-protocol/src/environment.rs` | Requirements, frozen preparation plans, job stages/errors, environment snapshots and provider descriptors |
| `fintether-runtime/` | Implemented native runtime installation/integrity checks/probes with CPU-heavy hashing/extraction off the async control-message executor |
| `fintetherd/src/environment_service/` | Implemented frozen recipe plans, explicit local policy, scoped workspace/dependency snapshots, bounded asynchronous jobs, signed leases, native package commands, probes and durable status; general resolver/GC/execution-use leases remain extensions |
| `fintether-server/src/owner_web/environments.rs` | Implemented MCP schemas/routing with dedicated permissions and a separate signed environment RPC channel; native WS loop renews/revokes job authority |
| `fintether-protocol/src/execution.rs` | Environment descriptors, typed action requests, execution states/results, log cursors and cancellation |
| `fintetherd/src/workspace/` | Private workspace storage, safe relative paths, atomic publication, immutable admitted revisions and artifact reads |
| `fintetherd/src/execution/profiles.rs` | Resolve exact ready environment snapshots and registered actions; never install dependencies implicitly while admitting a run |
| `fintetherd/src/execution/supervisor.rs` | Admit actions, maintain bounded concurrent jobs, own cancellation handles, capture logs and persist execution status |
| `fintetherd/src/execution/platform/` | Native filesystem/private-storage/process details for Unix and Windows; no platform branches in the public MCP schema |
| `fintether-server/src/owner_web/workspace.rs` and `execution.rs` | Expose additive MCP operations and route authorized requests over signed device sessions |
| `fintether-server/src/pairing_store/executions.rs` | Persist scope binding, idempotency fences, approval references and recoverable status alongside existing Standard authority |
| `fintether-integration/tests/` | Native device journeys for workspace publication, dynamic source revisions, diagnostics, artifacts and recovery |

Extract reusable process spawning/output-draining code from the existing declared-command runner behind a common execution interface. Keep legacy tool adapters intact. The new result contract preserves nonzero process outcomes as structured observations; do not work around discarded diagnostics by forcing an interpreter wrapper to exit successfully.

The paired device session must have one network reader/writer coordination path, with correlated execution messages handled by the bounded supervisor. Do not start another competing WebSocket receive loop. Starting a process returns its execution ID before waiting for completion; heartbeats, revocation and cancellation remain serviceable while a long action runs. The existing 10-second signed-read dispatch path remains a bounded operation path, not the new process lifetime.

Advertise separate versioned capabilities such as `environment_preparation_v1` and `workspace_execution_v1` only after each corresponding operation set is implemented. Route typed workspace/execution methods through the existing signed owner connection, preserving Principal, device, sequence and replay checks. Do not broaden `ReadArguments` or pretend a process action is a rooted read merely to fit the current dispatch code. Old devices and old grants gain no execution authority automatically.

Native profile resolution turns one common request into a process invocation. For example, a Node.js environment maps an admitted relative `src/main.js` entrypoint to the locally registered Node executable, a verified workspace revision, explicit argv and a controlled environment. Windows may resolve `node.exe` while Unix resolves another configured executable path; the caller uses the same environment/action request. Python and additional toolchains use profile data or registered multi-step actions, not duplicated language-specific routing.

### 8.2 Incremental delivery gates

1. Add shared request/result schemas and the common executor. Exercise success, nonzero exits, missing executable, timeout, output pagination and cancellation with Python and Node.js. Include a compiled-program diagnostic fixture.
2. Add workspace publication, environment planning/preparation and profile discovery. Prepare runtime and project dependencies on a clean device; verify exact plans, locks, asynchronous progress, failed/cancelled/interrupted installs, cache reuse and immutable snapshot binding. Also test large content, revision conflicts, partial-upload refusal, Unicode/space-containing paths and binary artifact hashes.
3. Connect the new MCP operations to real signed gateway/device sessions with existing OAuth authority and per-operation approval. Verify that old grants, foreign clients and stale approvals cannot invoke the new capabilities.
4. Complete Windows Standard pairing/private-storage/connection prerequisites and native platform behavior. Run the same reference journey on Windows, macOS and Linux; cross-compilation is a build check, not native acceptance.
5. Run the complete presentation error/fix/render/revise/retrieve workflow with a real cloud MCP agent, plus a second-language artifact workflow. Record dependencies, environment versions and actual client compatibility.
6. If repeated approval prevents a usable iteration experience, implement the separately reviewed workspace-authorization contract. Do not silently bypass current approvals while implementing steps 1–5. Verify any claimed isolation backend independently on every supported platform.

Each gate must have reproducible behavior and failure evidence before the next gate is treated as complete. Platform adapters can be developed alongside the common modules; native support is a delivery gate rather than an assumption deferred until after a language-specific implementation.

## 9. Acceptance matrix

The following six reference combinations are required for the common create/execute/error/revise/artifact workflow. Each cell requires native device execution, not merely cross-compilation or emulation of another OS.

| Execution environment | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Python | Required | Required | Required |
| Node.js JavaScript | Required | Required | Required |

Additional acceptance requirements are:

- [ ] The six combinations use the same MCP tool schemas, relative workspace paths and lifecycle; native installation paths remain device configuration.
- [ ] At least one additional compiled-language build/run profile is registered without changing shared request/result schemas; compiler failure diagnostics are returned and a corrected revision succeeds.
- [ ] A paired device with no preinstalled Python/Node or presentation dependencies can prepare and verify the complete environment through MCP under explicit provisioning authority on Windows, macOS and Linux.
- [ ] Python and Node dependency manifests/locks produce isolated versioned project environments; source-only edits reuse them, while dependency changes create a new snapshot.
- [ ] Planning does not execute undeclared metadata/build/install hooks; any required code execution, including dependency probes, is bound to explicit authority.
- [ ] Preparation handles idempotent retries, bounded progress/logs, cancellation, revocation, interruption, unsupported prerequisites and scoped cache cleanup without publishing a partial ready environment.
- [ ] Both Python and Node.js execute newly generated task code, expose genuine errors and complete at least two revisions with persistent workspace state.
- [ ] A real cloud agent completes the presentation workflow in section 6; a deterministic reference client also exercises failure and recovery paths automatically.
- [ ] Source larger than 2 KB, logs exceeding 4 KB, UTF-8 text and binary artifacts preserve bytes, hashes, bounds and retrieval cursors.
- [ ] Native tests cover path traversal, symlinks/junctions/reparse points, Windows path prefixes/streams/reserved names, private storage and cross-owner/task access.
- [ ] Native tests cover spaces/non-ASCII in local paths, argument boundaries, missing runtime/compiler/dependency, timeouts, cancellation and child-process cleanup.
- [ ] Duplicate execution requests, reconnects and gateway/daemon restarts do not knowingly repeat completed effects; uncertainty is explicit.
- [ ] Approval binds the intended code or explicitly authorized workspace scope; deny, expiry, revocation and scope changes stop unauthorized work.
- [ ] Each platform/backend reports only verified isolation and resource controls; an unsupported required restriction refuses execution.
- [ ] Documentation states verified OS/architecture/environment versions and unsupported cases, while giving one common MCP integration flow.

Successful execution on one device is not evidence for another OS, architecture or toolchain. Extension to additional languages uses the same registry and adapter contract; it does not require claiming that every language is installed or verified everywhere.

## Implementation update: 2026-11-26

The [workspace execution guide](../workspace-execution.md) describes the additive implementation of source chunks, immutable revisions, explicit expiring workspace/environment task consent, registered asynchronous actions, retained failure diagnostics, paged log/artifact retrieval and generic native multi-step profiles. This extends the original preparation-only slice. Windows Standard transport and real external-agent interoperability remain outstanding acceptance gates; see the dated testing report before interpreting the design checklist as complete.
