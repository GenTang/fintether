# Third-party licenses

This file lists open source components used in FinTether Rust crates and related bundled materials. FinTether itself is licensed under Apache-2.0 (see [LICENSE](LICENSE)).

Generated with [cargo-about](https://github.com/EmbarkStudios/cargo-about) from the workspace `Cargo.lock`. Regenerate with:

```bash
cargo about generate about.hbs.md -o THIRD_PARTY_LICENSES.md
```

## Additional bundled components (not in Cargo.lock)

### JetBrains Mono (SIL Open Font License 1.1)

Embedded WOFF2 subsets in `docs/architecture.html` (Archify viewer typography). Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono). Licensed under the [SIL Open Font License 1.1](https://openfontlicense.org).

### Archify viewer (`docs/architecture.html`)

The standalone architecture diagram viewer was finalized with [Archify](https://github.com/tt-a1i/archify). Archify runtime components in the generated HTML are Apache-2.0. For diagram content use `docs/architecture.png` or regenerate per `docs/architecture.render.md`. Third-party **brand mark** packs shipped with upstream Archify are **not** used in the FinTether diagram SVG; embedded viewer notices were trimmed accordingly.

### npm — `fintetherd/src/environment_service/recipes/package.json`

Development/recipe dependency only (not part of default Rust builds):

| Package | Version | License (per npm registry) |
|---------|---------|---------------------------|
| pptxgenjs | 4.0.1 | MIT |

### Bring-your-own binaries (separate distribution)

**FinSafe** (`finsafe` CLI from [finogeeks/finsafe](https://github.com/finogeeks/finsafe)) and **FinClaw** (CLI from [finogeeks/finclaw-cli](https://github.com/finogeeks/finclaw-cli)) are **not** part of this repository and are **not** licensed under FinTether's Apache-2.0. Install scripts only download pinned releases; you must accept their upstream terms.

---

## License overview (Rust dependencies)

{{#each overview}}
- **{{name}}** ({{count}} crates)
{{/each}}

## Full license texts

{{#each licenses}}
### {{name}}

Used by:

{{#each used_by}}
- {{crate.name}} {{crate.version}}
{{/each}}

```
{{text}}
```

{{/each}}