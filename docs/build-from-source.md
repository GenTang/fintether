**English** · [简体中文](build-from-source.zh-Hans.md)

# Build from source (advanced)

**For developers and contributors only.** First-time operators and AI agents should use [agent-setup.md](agent-setup.md) with release binaries and `install.sh` / `install-gateway.sh` from [GitHub Releases](https://github.com/finogeeks/fintether/releases) — not this page.

Use this path if you want to change FinTether, or to run the scripted [standard-quickstart.md](standard-quickstart.md) contract test from a clone.

## Linux (Debian/Ubuntu)

```sh
sudo apt-get install -y build-essential pkg-config libssl-dev git curl python3 jq
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
git clone https://github.com/finogeeks/fintether.git
cd fintether
cargo build --release --locked -p fintether-server -p fintetherd -p fintether-cli --bins
```

## macOS (Apple silicon)

Install the Xcode command-line tools (`xcode-select --install`) and [rustup](https://rustup.rs/), then run the same `git clone` and `cargo build` commands.

## Windows

Install [rustup](https://rustup.rs/) and the MSVC toolchain, then clone and build `fintetherd` (release CI uses `x86_64-pc-windows-msvc`). The gateway and CLI remain **Linux-focused** for production; there is no Windows gateway release artifact yet. GitHub Actions runs fmt/clippy/tests on Linux, macOS, and Windows.

## Result

The programs are in `target/release/`:

| File | Put it on |
|---|---|
| `fintether-gateway` | The gateway server |
| `fintetherd` | Each device |
| `fintether-cli` | Wherever you check audit logs (operator/developer tool; not needed on devices) |

Copy them to `/usr/local/bin` (server) or `~/.local/bin` (device). Build on the same kind of machine you will run on (for example, build `fintetherd` for a Mac on a Mac).

Notes:

- `rust-toolchain.toml` selects the Rust version automatically.
- Keep `--locked` so you build exactly the dependency versions in `Cargo.lock`.
- Build all three packages in one command as shown; do not combine several `-p` with `--bin`.

Building, testing and the Docker test harness for contributors: [developer-guide.md](developer-guide.md), [developing.md](developing.md).
