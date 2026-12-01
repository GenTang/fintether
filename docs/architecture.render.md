# Architecture diagram assets

The committed diagram is produced with **[Archify](https://github.com/tt-a1i/archify)** (standalone diagram tool).

| File | Role |
|------|------|
| [`architecture.archify.json`](architecture.archify.json) | Archify source schema (edit here) |
| [`architecture.html`](architecture.html) | Finalized standalone viewer (generated) |
| [`architecture.png`](architecture.png) | Raster export for README and docs |

## Regenerate from source

1. Finalize the viewer from the JSON source (from the repository root; requires the `archify` CLI):

   ```bash
   archify finalize architecture docs/architecture.archify.json docs/architecture.html --quality showcase
   ```

2. Export the light-theme PNG for GitHub:
   - Open `docs/architecture.html?theme=light` in a browser.
   - Use the viewer’s **PNG export** and save as `docs/architecture.png`.

Commit all three artifacts together when the diagram changes.

The generated `architecture.html` embeds JetBrains Mono (SIL OFL 1.1) and a trimmed
viewer notice block. It does **not** embed Archify third-party technology brand marks;
use `architecture.png` for static docs. See [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md).