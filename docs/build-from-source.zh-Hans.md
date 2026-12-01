[English](build-from-source.md) · **简体中文**

# 从源码构建（进阶）

**仅供开发者与贡献者。**首次部署与智能体应使用 [agent-setup.md](agent-setup.md) 与 [Releases](https://github.com/finogeeks/fintether/releases) 上的二进制安装脚本，不要走本页。

在你要修改 FinTether，或要从克隆运行 [standard-quickstart.md](standard-quickstart.md) 合约测试时使用本指南。

## Linux（Debian/Ubuntu）

```sh
sudo apt-get install -y build-essential pkg-config libssl-dev git curl python3 jq
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
git clone https://github.com/finogeeks/fintether.git
cd fintether
cargo build --release --locked -p fintether-server -p fintetherd -p fintether-cli --bins
```

## macOS（Apple 芯片）

安装 Xcode 命令行工具（`xcode-select --install`）和 [rustup](https://rustup.rs/)，然后运行同样的 `git clone` 和 `cargo build` 命令。

## 结果

程序位于 `target/release/`：

| 文件 | 放到哪里 |
|---|---|
| `fintether-gateway` | 网关服务器 |
| `fintetherd` | 每台设备 |
| `fintether-cli` | 需要校验审计日志的地方（运维 / 开发工具；设备上不需要） |

把它们复制到 `/usr/local/bin`（服务器）或 `~/.local/bin`（设备）。请在与运行环境相同类型的机器上构建（例如给 Mac 用的 `fintetherd` 在 Mac 上构建）。

说明：

- `rust-toolchain.toml` 会自动选择 Rust 版本。
- 保留 `--locked`，以便严格使用 `Cargo.lock` 中的依赖版本。
- 按上面的方式在一条命令中构建三个包；不要把多个 `-p` 与 `--bin` 混用。

面向贡献者的构建、测试和 Docker 测试环境：[developer-guide.md](developer-guide.md)、[developing.md](developing.md)（英文）。
