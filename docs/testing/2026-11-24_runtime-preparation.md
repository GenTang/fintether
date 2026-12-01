# Runtime preparation verification — 24 November 2026

This report covers the local environment preparation implementation for #59. It does not establish completion of the proposed remote workspace/execution/artifact MCP workflow. No local subagent or inference service was introduced.

## Implemented

- `fintetherd env prepare python|node`: select a pinned OS/architecture package, download or import it, verify SHA-256, extract safely into private storage, publish atomically and execute real self-tests.
- `env register`: explicitly trust and validate an existing Python/Node executable by absolute path. Record its canonical path, version and hash; changed executables require registration again.
- `env list` and `env check`: report actual missing/broken/ready state with diagnostics. Existing registrations and managed installations have distinct environment IDs.
- Per-package process locks, bounded downloads/extraction/probes, private Unix directories and native Windows owner/SYSTEM directory ACLs.
- A dedicated native Windows/macOS/Linux CI workflow. Archive path checks reject backslashes in the raw entry text before the operating system treats them as separators.

The compiled catalog contains Python 3.13.18 and Node.js 24.22.3 for Windows, macOS and glibc Linux on x86-64 and ARM64. Catalog coverage is distinct from native verification.

## Observed results

| Check | Result |
| --- | --- |
| macOS 26.6.1, ARM64, Rust 1.98.0: managed Python and Node | Both installed and self-tested; ready |
| macOS: explicit existing interpreter registration | Python 3.14.6 and Node.js 24.19.0 registered and revalidated; ready |
| Ubuntu 24.04.5 / glibc 2.39, Docker Linux ARM64 | Both managed runtimes installed and self-tested; ready |
| Native macOS generated-code smoke test | Passed: both languages; actual error, source rewrite, rerun, artifact contents and argument boundaries; existing registration and executable-change detection |
| Docker Linux generated-code smoke test | Passed: the same two-language workflow, including existing registration and atomic executable replacement detection |
| Runtime unit tests on macOS and Linux | 6 passed on each |
| Runtime crate clippy, all targets, warnings denied | Passed |
| Windows x86-64 and ARM64 runtime-manager cross-check | Passed with `--no-default-features`; offline filesystem/process/ACL code checked; TLS downloader, full Windows daemon build and native Windows execution are not verified |
| Daemon tests after building both testkit helper binaries | 97 passed, 2 failed, 2 ignored; includes passing runtime CLI and tools-file precedence tests |

The two daemon failures are existing approval tests:

- `canonical_continuation_is_exact_single_use_current_policy_root_and_pause_bound`
- `canonical_write_exact_content_context_and_durable_reopen_fence`

Both also failed when run serially from an unmodified export of baseline HEAD `a3cfd7156e3689bbf8e42330fdb404ec307155ed`. They remain unresolved; the repository test suite must not be described as wholly passing. The initial broad run also lacked `ftest_sleep` and `ftest_tree`; building the documented helpers resolved those additional two failures.

The scoped runtime crate and CLI source pass formatting, and `git diff --check` passes. Repository-wide formatting has existing differences outside this change; they have not been reformatted as part of environment preparation.

## Filesystem behavior found during testing

The Linux Python package includes legitimate terminfo names that differ only by case. Extraction now probes the actual destination filesystem rather than assuming case behavior from the OS name. Duplicate entries, escaping links, special files and archive size violations are rejected; case collisions are refused on case-insensitive destinations.

The Linux runtime data therefore uses a native Docker volume. A case-insensitive macOS bind mount cannot store that package faithfully. The smoke test also replaces a modified executable atomically: Linux can briefly refuse in-place writes to an executable still mapped by exiting runtime threads (`ETXTBSY`).

## Prepared local state and reproduction

Native runtime data is retained at `target/run-check/managed-device-data`. Linux runtime data is retained in Docker volume `fintether-runtime-linux-data`, using data directory `/data/device`. Test containers exit after each operation; no gateway or device daemon service was left running for this preparation step. Other pre-existing containers were left alone.

```text
cargo build --locked -p fintetherd --bin fintetherd
./target/debug/fintetherd env list --data-dir target/run-check/managed-device-data
cargo test --locked -p fintether-runtime
cargo test --locked -p fintether-runtime --test prepared_environments -- --ignored --nocapture
cargo check --locked -p fintether-runtime --no-default-features --target x86_64-pc-windows-msvc --target aarch64-pc-windows-msvc
```

Detailed local outputs are under ignored `target/run-check/`: `runtime-native-smoke.log`, `runtime-linux-smoke.log`, `runtime-tests.log`, `runtime-clippy.log`, `runtime-windows-check.log`, `runtime-daemon-tests.log`, `runtime-baseline-approval-tests.log` and runtime JSON inventory files. These files are local verification artifacts, not committed fixtures.

Project dependencies such as `python-pptx`, `pptxgenjs`, TypeScript toolchains and renderers have not been installed by this implementation. Managed runtime preparation does not grant remote execution, expose new MCP tools, complete the PPT workflow, or sandbox future generated code. See the [runtime guide](../../fintether-runtime/README.md) and [execution design](../design/2026-11-24_multilanguage-remote-execution.md).
