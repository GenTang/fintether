#!/usr/bin/env bash
# AA-9 medium release-hygiene / build-boundary checks (AC-13, BD-AC-1, BD-AC-2). Local only; no network.
# Design: docs/design/2026-11-21_remote-approval-and-finshield-governance.md §9.5 AC-13 (line 1150),
# BD-AC-1 (public build boundary). Prints no environment or process command lines.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
say() { printf '%s\n' "$*"; }
# AC-13a: release artifacts are built without test-hooks.
cargo build --release --locked --offline -p fintetherd -p fintether-server -p fintether-cli >/dev/null
feats=$(cargo tree --locked --offline -e features -p fintetherd --edges features --prefix none 2>/dev/null | grep -c 'fintetherd feature "test-hooks"' || true)
if [ "$feats" != "0" ]; then say "AC-13 FAIL: default fintetherd feature graph enables test-hooks"; fail=1; else say "AC-13 release feature graph: no test-hooks"; fi
bin="${CARGO_TARGET_DIR:-target}/release/fintetherd"
if strings -a "$bin" | grep -q -- "control fd required"; then say "AC-13 FAIL: release fintetherd contains the test-hooks control path"; fail=1; fi
say "AC-13 release binary test-hook code scan done"
# AC-13b: protocol schemas regenerate and include the new messages.
out=$(mktemp -d)
cargo run --release --locked --offline -q -p fintether-protocol --bin export-schemas -- "$out" >/dev/null
for msg in needs_approval approval_decision read_call pair_enroll_request pair_confirm_request key_proof_payload; do
  grep -q "\"$msg\"" "$out/schemas.json" || { say "AC-13 FAIL: schema missing $msg"; fail=1; }
done
say "AC-13 export-schemas: $(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$out/schemas.json") top-level entries"
rm -rf "$out"
# BD-AC-1: public workspace has no dependency outside crates.io / this checkout.
python3 - <<'PY' || fail=1
import re,sys
lock=open("Cargo.lock").read(); bad=sorted({n for n,src in re.findall(r'name = "([^"]+)"\nversion = "[^"]+"\nsource = "([^"]+)"',lock) if not src.startswith("registry+https://github.com/rust-lang/crates.io-index")})
print("BD-AC-1 non-crates.io deps in Cargo.lock:", bad or "none"); sys.exit(1 if bad else 0)
PY
grep -q 'path *= *"\.\./\.\.' */Cargo.toml && { say "BD-AC-1 FAIL: path dep outside checkout"; fail=1; } || say "BD-AC-1 no out-of-tree path deps"
# BD-AC-2: floor downgrade flags are rejected (daemon unit test).
if cargo test -p fintetherd --locked --offline --quiet bd_ac2_floor_downgrade_flags_are_rejected -- --exact >/dev/null; then
  say "BD-AC-2 bd_ac2_floor_downgrade_flags_are_rejected: PASS"
else
  say "BD-AC-2 FAIL: bd_ac2_floor_downgrade_flags_are_rejected"
  fail=1
fi
exit $fail
