# Editions

FinTether ships a **Standard** self-hosted gateway and device stack from this repository under [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0).

**FinTether Enterprise** is the commercial edition. Product information: [finaios.ai — FinTether Enterprise](https://finaios.ai/en/products/fintether/enterprise/).

| Topic | Where |
|-------|--------|
| Shared protocol and Standard scope | [Trusted-gateway design](design/2026-11-21_remote-approval-and-finshield-governance.md) (§§0–13) |
| Standard quickstart | [standard-quickstart.md](standard-quickstart.md) |
| User-facing operator journey | [getting-started.md](getting-started.md) · [gateway-setup.md](gateway-setup.md) |
| Gateway extension hooks | `fintether-server::operator_hooks` (generic trait contracts; Standard installs none) |

This repository builds and tests without any closed crate dependency.