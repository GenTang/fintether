# Gateway Docker image (production packaging)

**Architecture:** hosted release builds produce **`linux/amd64`** on `ubuntu-latest` and **`linux/arm64`** on `ubuntu-24.04-arm`, each via native `docker build` (no QEMU). Archives are named `fintether-gateway-v<ver>-linux-amd64.docker.tar` and `fintether-gateway-v<ver>-linux-arm64.docker.tar`.

Build from the repository root:

```bash
VERSION="$(grep -E '^version = ' Cargo.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')"
docker build --platform linux/amd64 -f packaging/gateway/Dockerfile -t "fintether-gateway:${VERSION}" .
# arm64: docker build --platform linux/arm64 ...
```

The image contains **`fintether-gateway`** and **`fintether-cli`** only. It does **not** embed admin/MCP tokens or generate TLS material. Mount operator PEM files and set `FINTETHER_TLS_CERT` / `FINTETHER_TLS_KEY`.

Standalone gateway tarballs built on Actions include **`fintether-gateway` and `fintether-cli`**, linked with **musl** for portability; see [docs/releasing.md](../../docs/releasing.md).

## Binds and published ports

The image sets `FINTETHER_GATEWAY_IN_CONTAINER=1`, so the gateway listens on `0.0.0.0:8787/8788/8789` inside the container (required for `docker run -p` / Compose port maps). Prefer publishing only to loopback on the host, for example `-p 127.0.0.1:8787:8787`.

To force loopback-only inside the container, set `FINTETHER_GATEWAY_IN_CONTAINER=0` and/or explicit `FINTETHER_*_BIND` values. Listening on `0.0.0.0` without `FINTETHER_GATEWAY_CONFIRM_PUBLIC_BIND=1` is refused.

For release staging (`docker save`), use `scripts/build-release-docker-image.sh <version> <dest-dir> [platform]`.

Hybrid release flow: [docs/releasing.md](../../docs/releasing.md).

Published gateway images (same digest across registries when mirrored):

| Registry | Reference |
|----------|-----------|
| GHCR | `ghcr.io/finogeeks/fintether-gateway:<version>` |
| Docker Hub | `docker.io/<DOCKERHUB_NAMESPACE>/fintether-gateway:<version>` |
| Alibaba ACR | `<ACR_REGISTRY>/<ACR_NAMESPACE>/fintether-gateway:<version>` |

The GHCR multi-arch index for a version must exist **before** mirroring (release promotion). Mirroring is **manual** via Actions → **Publish images** after publish; it copies from GHCR read-only. Required repository configuration is documented in [releasing.md](../../docs/releasing.md#phase-4--multi-arch-ghcr-index-and-mirror-manual-post-publish) (variable and secret **names only**). Verify pulls with `crane digest <ref>` across registries.

## Standard owner mode

This image's [`docker-entrypoint.sh`](docker-entrypoint.sh) requires **legacy** env vars (`FINTETHER_ADMIN_TOKEN`, MCP bearer tokens). It does **not** configure `--owner-origin` Standard mode. For production self-host, prefer a native binary — see [docs/getting-started.md](../../docs/getting-started.md). Running Standard in Docker needs explicit `--owner-origin`, mounted TLS, and a way to reach the loopback setup port (`8790`).