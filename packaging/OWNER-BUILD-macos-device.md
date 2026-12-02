# macOS arm64 device archive (owner build)

**Optional fallback.** Release CI normally builds macOS arm64 on `macos-latest`. Maintainer rebuilds on native **Apple silicon** only to **replace** that archive on an existing draft at the same commit SHA.

## Preconditions

1. Hosted preparation finished: draft release `v<version>` exists, `target_commitish` equals the commit you intend to ship, **draft** (not published).
2. Check out that **exact** SHA (clean working tree).

## Build

```bash
cd /path/to/fintether
git fetch origin
git checkout <full-40-char-sha>

VERSION="<same as Cargo.toml workspace.package.version>"
bash scripts/check-release-version.sh "$VERSION"

rustup target add aarch64-apple-darwin
# Remap cargo home, toolchain, and workspace paths so the archive omits builder metadata.
source scripts/release-rustflags.sh
cargo build --locked --release \
  -p fintetherd --bin fintetherd \
  --target aarch64-apple-darwin

mkdir -p dist/macos-attach
bash scripts/package-release.sh "$VERSION" macos-daemon dist/macos-attach \
  target/aarch64-apple-darwin/release/fintetherd
```

`dist/macos-attach/` is listed in `.gitignore`, so the macOS archive from packaging does not count as a dirty tree when you run attach `--dry-run` immediately afterward (same for `__pycache__/` from running release unit tests).

## Attach to the existing draft (default dry-run)

Dry-run is the **default**. You may pass `--dry-run` explicitly (accepted for clarity); omit `--upload`.

```bash
python3 scripts/attach-macos-draft-release.py \
  --version "$VERSION" \
  --sha <full-40-char-sha> \
  --repo finogeeks/fintether \
  --mac-archive "dist/macos-attach/fintetherd-v${VERSION}-macos-arm64.tar.gz" \
  --dry-run
```

Equivalent without the flag:

```bash
python3 scripts/attach-macos-draft-release.py \
  --version "$VERSION" \
  --sha <full-40-char-sha> \
  --repo finogeeks/fintether \
  --mac-archive "dist/macos-attach/fintetherd-v${VERSION}-macos-arm64.tar.gz"
```

To upload (explicit):

```bash
python3 scripts/attach-macos-draft-release.py \
  --version "$VERSION" \
  --sha <full-40-char-sha> \
  --repo finogeeks/fintether \
  --mac-archive "dist/macos-attach/fintetherd-v${VERSION}-macos-arm64.tar.gz" \
  --upload
```

The helper refuses wrong SHA/version, non-draft or published releases, dirty trees, and non–Apple-silicon hosts. It downloads only `SHA256SUMS` from the draft (not the hosted docker/linux payloads), validates that the sums file lists exactly the hosted payloads, preserves hosted hash lines, adds or replaces only the macOS archive line, and uploads the Mac archive plus the refreshed `SHA256SUMS`.

## Install on a Mac (optional, user-local)

To try the archive on an Apple silicon Mac without the release path, use the review installer
(user-local, no LaunchAgent, reversible). See [device/README.md](device/README.md).

```bash
bash packaging/device/macos/install.sh "dist/macos-attach/fintetherd-v${VERSION}-macos-arm64.tar.gz"
bash "$HOME/Library/Application Support/FinTether/uninstall-macos.sh"

# Isolated-HOME install/uninstall smoke:
bash scripts/packaging-install-smoke-macos.sh "dist/macos-attach/fintetherd-v${VERSION}-macos-arm64.tar.gz"
```

## Packaging hygiene (paths, tar metadata)

Release archives must not embed the builder’s home directory, username-shaped paths (`/Users/<user>/`, `/home/<user>/`), AppleDouble `._*` members, or non-root tarball ownership.

- Before **every** release `cargo build`, run `source scripts/release-rustflags.sh` (sets `--remap-path-prefix` for `$CARGO_HOME`, rustup home, workspace root, and `$HOME` without dropping existing `RUSTFLAGS`).
- `scripts/package-release.sh` sets `COPYFILE_DISABLE=1`, drops any `._*` files in the staging tree, creates `.tar.gz` with root (`0:0`) ownership (GNU tar and bsdtar), and runs `scripts/check-release-artifact.sh` on the result.
- Run the check alone when needed: `bash scripts/check-release-artifact.sh dist/macos-attach/fintetherd-v${VERSION}-macos-arm64.tar.gz`.
- Before attach, run the offline release-script suite on the Mac when you touch packaging scripts: `python3 scripts/tests/test_release_scripts.py -v`.

Hosted **Release packaging hygiene** on GitHub Actions is **Linux only**. macOS archive verification is maintainer-local as described above.

## Limitations

- **Unsigned / unnotarized** — Gatekeeper may warn on first open.
- No in-app auto-updater in this release path.
- Windows device installers ([device/windows/](device/windows/)) are **held / deferred**; review only.
