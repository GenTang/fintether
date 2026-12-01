# Managed execution runtimes

This crate provides native runtime installation and verification for the workspace-execution feature. The daemon's environment service uses it directly from authenticated MCP preparation jobs; the local CLI is another entry point into the same installer.

## Product role

Environment preparation is part of FinTether's remote task workflow. The implemented MCP path creates a bound environment workspace, freezes a recipe plan, prepares runtimes/project dependencies asynchronously, verifies the result and returns an environment ID. It includes Python/Node runtime profiles and frozen Python/Node presentation dependency profiles. See the [MCP environment guide](../docs/environment-preparation.md).

General caller-supplied dependency manifests, source-upload/user-program execution, renderers and artifact delivery remain outside this initial preparation slice. Enabling the remote service requires a separate private device policy and explicit `environment:read` / `environment:prepare` OAuth permissions. Calling the local CLI alone does not grant or enable remote execution.

## Local use

Build `fintetherd`, then choose a dedicated device data directory whose parent exists. On Unix, an existing data directory must belong to the current user and have mode `0700`. The manager creates a missing data directory privately. On Windows each runtime directory and each extracted file gets an explicit owner/SYSTEM DACL. Directory entries are inheritable; files are stamped individually so privacy does not depend on inheritance. Reparse-point data directories are refused.

```text
cargo build --locked -p fintetherd --bin fintetherd
fintetherd env prepare python --data-dir /path/to/device-data
fintetherd env prepare node --data-dir /path/to/device-data
fintetherd env list --data-dir /path/to/device-data
fintetherd env check python --data-dir /path/to/device-data
fintetherd env catalog
fintetherd env register python --data-dir /path/to/device-data --executable /absolute/path/to/python3
fintetherd env check python --source existing --data-dir /path/to/device-data
```

Windows uses the same commands with `fintetherd.exe` and a native data-directory path. No Bash, system Python/Node, package manager, administrator installation, PATH modification or Windows service is required. Rust is needed to build FinTether from source; a released FinTether binary would not need Rust on the device.

JSON output distinguishes `missing`, `broken` and `ready`. `check` exits unsuccessfully unless ready. The local executable path is provided for a future device-side profile resolver, not as a required cloud-agent input.

A machine without network access can import a package obtained elsewhere:

```text
fintetherd env prepare python --data-dir /path/to/device-data --archive /path/to/package.tar.gz
```

The imported package must match the exact SHA-256 of this build's catalog entry for the host language, OS and architecture. A caller cannot authorize another package by supplying a checksum or URL.

## Package trust and publication

The compiled-in [catalog](src/catalog.json) pins Python 3.13.18 (python-build-standalone release 20261123) and Node.js 24.22.3 for macOS, Windows and glibc Linux, each on x86-64 and ARM64. Other OS/architecture combinations, including musl Linux, return unsupported. Availability in the catalog is not proof of successful native execution; the self-test decides readiness on each actual host.

Catalog digests were taken from the publisher's release metadata:

- [python-build-standalone release and asset SHA-256 digests](https://api.github.com/repos/astral-sh/python-build-standalone/releases/tags/20261123)
- [Node.js 24.22.3 official SHA-256 manifest](https://nodejs.org/dist/v24.22.3/SHASUMS256.txt)

Changing a version or platform requires reviewing and updating the built-in catalog, then rerunning the native smoke tests. Dependency changes must also update Cargo.lock. The checksum binds an archive to the reviewed catalog; this implementation does not independently verify publisher signing keys. The catalog/FinTether distribution itself remains part of the trust chain. It never fetches `latest` or trusts a checksum downloaded alongside an arbitrary requested archive.

Preparation holds a per-package OS lock, downloads via HTTPS with byte/time limits, verifies the entire archive **before extraction or execution**, extracts into a private staging directory, rejects escaping paths/links, special files, duplicate paths and case collisions on case-insensitive destination filesystems and oversized archives, then executes a bounded interpreter self-test. Installation is published by a same-filesystem directory rename and retested at its final path. Interrupted staging directories are not discovered as environments. Linux packages can require a case-sensitive destination (including terminfo entries that differ only in case); a case-insensitive Mac bind mount is not a substitute for a native Linux data volume. A final self-test failure rolls the new installation back.

`list` and `check` compare the receipt and executable hash and run the actual interpreter, checking its exact version, 64-bit support, native architecture and core library imports. Broken existing installations are reported and require an owner to move them aside explicitly; preparation never silently overwrites one. Local users with the same OS account can modify runtimes and receipts; this is not an anti-tamper boundary against that account. The executable digest does not represent a continuous integrity check of every runtime library.

Prepared environments currently contain the runtime and publisher-bundled components. Project packages such as `python-pptx`, `pptxgenjs`, TypeScript compilers or document renderers are **not installed or advertised by this step**. The MCP environment service separately prepares and validates its frozen project recipes. Runtime-only CLI preparation does not claim those project capabilities. An owner can instead explicitly register an existing Python/Node interpreter with `env register`. Registration executes the same fixed core-library/version/architecture probe and records the canonical executable path and SHA-256. `list` includes registered environments separately, and `check --source existing` revalidates them. A changed executable needs explicit registration again. This is local-owner trust in an existing binary, not publisher verification. Both initial interpreter probes require a 64-bit runtime matching the daemon architecture. There is no PATH scan, automatic fallback, or automatic MCP exposure.

Programs executed later have the account's OS permissions unless an effective execution isolation backend is separately applied. A private installation directory and Python's isolated mode are not a sandbox for generated code.

## Verification

```text
cargo test --locked -p fintether-runtime
cargo test --locked -p fintetherd runtime_cli::tests
cargo test --locked -p fintether-runtime --test prepared_environments -- --ignored --nocapture
```

The opt-in network smoke test prepares both runtimes, executes newly generated programs from paths containing spaces and Unicode, captures real errors, rewrites and reruns the source, verifies artifacts and argument boundaries, and confirms an altered executable becomes broken. It is a **local runtime-manager test**, not a cloud MCP or PowerPoint workflow test. The dedicated GitHub Actions workflow runs it on native Windows, macOS and Linux runners; those CI results must be observed before claiming those platforms have passed.

For offline-only builds of this library, disable its default `download` feature; offline imports and verification remain available. A cross-platform `cargo check --no-default-features` checks the filesystem/process code without requiring a foreign TLS C toolchain. It does not test the downloader or native execution.

Current remote preparation results are in the [MCP verification report](../docs/testing/2026-11-24_mcp-environment-preparation.md). Earlier local-only results are retained in the [runtime phase report](../docs/testing/2026-11-24_runtime-preparation.md).
