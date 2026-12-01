#!/usr/bin/env bash
# Local equivalent of the "fmt, clippy, test" job's test steps in .github/workflows/ci.yml
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Hybrid release helpers (offline; no gh upload / Docker / Cargo).
python3 scripts/tests/test_release_scripts.py -v

# Actual-daemon tests in the gateway suite locate binaries through this
# variable, and declared-tool tests need the testkit helper binaries, so
# everything is built before any test runs.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
TARGET="$CARGO_TARGET_DIR"

cargo build -p fintether-server --bin fintether-gateway
cargo build -p fintetherd --bin fintetherd
cargo build -p fintether-cli --bin fintether-cli
cargo build -p fintether-testkit --bins

ext=""
if [[ "$(uname -s)" == "MINGW"* ]] || [[ "$(uname -s)" == "MSYS"* ]] || [[ "$(uname -s)" == "CYGWIN"* ]]; then
  ext=".exe"
fi

install_bin() {
  local pkg="$1" out_name="$2" dest_name="$3"
  local dest="$TARGET/debug/${dest_name}${ext}"
  if [[ -x "$dest" ]]; then
    return 0
  fi
  local src
  src=$(find "$TARGET/debug/build/${pkg}" \( -path "*/out/${out_name}" -o -path "*/out/${out_name}.exe" \) -type f 2>/dev/null | sort | tail -1)
  if [[ -n "$src" ]]; then
    cp "$src" "$dest"
    chmod +x "$dest" 2>/dev/null || true
  fi
}

install_bin fintether-server fintether_gateway fintether-gateway
install_bin fintetherd fintetherd fintetherd
install_bin fintether-cli fintether_cli fintether-cli

for b in fintether-gateway fintetherd fintether-cli; do
  test -f "$TARGET/debug/${b}${ext}" || {
    echo "missing e2e binary: ${b}" >&2
    exit 1
  }
done

cargo test --workspace --exclude fintether-integration

# Integration tests resolve binaries from target/debug/ or target/debug/build/*/out/
# (bin_util.rs). GitHub Actions also sets CARGO_BIN_EXE_* via GITHUB_ENV; those names
# contain hyphens and cannot be exported in plain bash.

cargo test -p fintether-integration