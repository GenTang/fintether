**English** · [简体中文](README.zh-Hans.md)

# Media

| File | Purpose | Used in |
|---|---|---|
| `fintether-explainer.mp4` | 47.5-second narrated explainer (English narration). The README embeds the same video through its GitHub attachment URL (`https://github.com/user-attachments/assets/10c760e0-1e1f-45a6-811d-98bb4be90afa`) so GitHub shows an inline player; this file is the versioned copy and download fallback. | `README.md`, `README.zh-Hans.md`, `README.zh-Hant.md`, `docs/getting-started*.md` |
| `fintether-explainer-poster.png` | Poster frame (title diagram) | Fallback thumbnail |
| `fintether-explainer.srt` | English captions, timed to the five narration beats | Linked from the READMEs |
| `../architecture.png` | Archify architecture diagram (source: `../architecture.archify.json`, steps in `../architecture.render.md`) | All READMEs, `docs/getting-started*.md`, `docs/developer-guide.md` |

The explainer is a motion graphic drawn in code and SVG, with English narration. It is illustrative only. It shows allowlisted tool calls crossing a bridge between separate machines. Tool **results** still return to the agent through the gateway when you allow a tool call.

**Rule for doc changes:** every README locale must keep the video embed and the architecture diagram. Remove or replace them only in the same change for all locales.
