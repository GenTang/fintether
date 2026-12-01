#!/usr/bin/env bash
# Fail if the default compose stack enables e2e-only policy/tools or auto-approve wiring.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

set -e

if docker compose -f docker-compose.yml config 2>/dev/null | grep -q 'FINTETHER_COMPOSE_E2E'; then
  echo "docker-compose.yml must not set FINTETHER_COMPOSE_E2E (use docker-compose.e2e.yml for CI e2e)" >&2
  exit 1
fi

if ! grep -q 'FINTETHER_COMPOSE_E2E' scripts/docker-init.sh; then
  echo "scripts/docker-init.sh must gate e2e policy.json / tools.toml on FINTETHER_COMPOSE_E2E" >&2
  exit 1
fi

e2e_block="$(awk '/if \[\[ "\$\{FINTETHER_COMPOSE_E2E:-\}" == "1" \]\]/,/^[[:space:]]*fi[[:space:]]*$/ { print }' scripts/docker-init.sh)"
if ! grep -q 'policy\.json' <<<"$e2e_block"; then
  echo "scripts/docker-init.sh must write policy.json inside FINTETHER_COMPOSE_E2E block" >&2
  exit 1
fi
if ! grep -q 'tools\.toml' <<<"$e2e_block"; then
  echo "scripts/docker-init.sh must write tools.toml inside FINTETHER_COMPOSE_E2E block" >&2
  exit 1
fi
if grep -q '"write":"allow"' <<<"$e2e_block"; then
  :
else
  echo 'e2e policy block must include tier write allow for docker e2e' >&2
  exit 1
fi

outside_e2e="$(awk '
  /if \[\[ "\$\{FINTETHER_COMPOSE_E2E:-\}" == "1" \]\]/ { in_e2e=1; next }
  in_e2e && /^[[:space:]]*fi[[:space:]]*$/ { in_e2e=0; next }
  in_e2e { next }
  { print }
' scripts/docker-init.sh)"
if grep -qE 'policy\.json|tools\.toml|"write":"allow"|"destructive":"allow"' <<<"$outside_e2e"; then
  echo "scripts/docker-init.sh must not write e2e policy/tools outside FINTETHER_COMPOSE_E2E block" >&2
  exit 1
fi

if docker compose -f docker-compose.yml config 2>/dev/null | grep -qE '(--tools-file|--policy-file|demo-always-approve)'; then
  echo "docker-compose.yml must not pass e2e tools/policy files or demo-always-approve" >&2
  exit 1
fi

echo "compose default: no FINTETHER_COMPOSE_E2E; docker-init gated for e2e artifacts"