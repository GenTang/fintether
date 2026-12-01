[English](finshield.md) · **简体中文**

# 与 fintetherd 一起使用 FinShield

[FinShield](https://finaios.ai/zh-hans/products/finshield/) 是一个免费的 AI 工具安全护卫。它利用操作系统自带的沙箱机制（macOS 上的 Seatbelt；Linux 上的 bubblewrap、Landlock 和 cgroups），限制工具可以使用哪些文件、程序和网络连接。

**为什么要和 FinTether 一起用？**FinTether 决定智能体可以调用*哪些*工具、能看到*哪些*文件夹；FinShield 控制每个工具*如何*实际运行。开启 FinShield 后端后，`fintetherd` 运行的每个文件工具和每条声明命令都会包在 FinShield 里；如果 FinShield 缺失或损坏，`fintetherd` 会直接拒绝运行工具，而不是在没有防护的情况下运行（“失败即关闭”）。

| | 不用 FinShield（`builtin`） | 使用 FinShield（`finsafe`） |
|---|---|---|
| 文件夹限制 | 有，由 `fintetherd` 执行 | 有，并且由操作系统沙箱再执行一次 |
| 工具的网络访问 | 不限制 | 文件工具禁止联网；其他按 FinShield 策略 |
| 声明命令行为异常时 | 以你用户的普通权限运行 | 被限制在策略允许的范围内 |
| 防护缺失时 | 不适用 | 工具不运行 |

**适用于：**macOS（Apple 芯片）和 Linux x86_64 设备，使用常规的配对方式（`fintetherd pair` / `connect`）。FinShield 也有面向桌面智能体的 Windows 版本，但 FinTether 的设备守护进程目前还不支持 Windows。

## 1. 获取 FinShield

### 方式 A：FinTether 测试所用的固定版本（Linux x86_64、macOS arm64）

在本仓库副本中运行：

```sh
# 需要 curl 和 zstd（macOS：brew install zstd；Debian/Ubuntu：sudo apt-get install zstd）
FINSAFE_INSTALL_DIR="$HOME/.local/finshield" bash scripts/install-finsafe.sh
```

脚本会下载 `scripts/finsafe-release.env` 中固定的版本，校验 SHA-256，并把 `finsafe` 及其辅助程序复制到该文件夹，最后打印 `finsafe` 的路径。

### 方式 B：最新版本

1. 从 [FinShield Releases](https://github.com/finogeeks/finsafe/releases/latest) 下载 `finshield-<版本>-macos-arm64.tar.zst` 或 `finshield-<版本>-linux-x64.tar.zst`，以及 `SHA256SUMS`，并校验。
2. 用支持 Zstandard 的工具解压（`tar --zstd -xf …`，或先 `zstd -d` 再 `tar -xf`）。
3. 整个文件夹要放在一起。在 Linux 上，`finsafe-helper`、`finsafe-supervisor` 和 `finsafe-landlock-shim` 必须与 `finsafe` 放在同一目录。
4. macOS：如果 Gatekeeper 拦截 `finsafe`，按放行 `fintetherd` 的方式处理（[步骤](fintetherd.zh-Hans.md#macos允许运行未签名的程序)）。

FinShield 官方指南：[FinShield 快速开始](https://finshield.finogeeks.club/en/getting-started/install.html)。

FinTether 需要 FinShield **0.11.19 或更新版本**。

## 2. 检查 FinShield 在这台电脑上能否正常工作

```sh
FINSAFE="$HOME/.local/finshield/finsafe"
"$FINSAFE" --version
"$FINSAFE" probe
"$FINSAFE" doctor
```

`doctor` 必须报告 **0 error**，并请逐条阅读警告。在 Linux 上，FinShield 依赖 bubblewrap（`sudo apt-get install bubblewrap`）、cgroup v2 和内核支持；按 `doctor` 的建议处理。有些容器和精简虚拟机无法提供这些条件。

## 3. 在 fintetherd 中开启

可选：配对时先检查（不会保存任何设置）：

```sh
fintetherd pair --data-dir "$DATA" --execution-backend finsafe --finsafe-bin "$FINSAFE"
```

然后在你平常的 `connect` 命令（以及服务文件）中加上两个参数：

```sh
fintetherd connect --data-dir "$DATA" \
  --read-root "$DATA/read" --write-root "$DATA/write" --policy-file "$DATA/policy.json" \
  --execution-backend finsafe --finsafe-bin "$FINSAFE"
```

也可以在环境中设置 `FINTETHER_EXECUTION_BACKEND=finsafe` 和 `FINSAFE_BIN=/path/to/finsafe`。

启动时应看到：

```
Execution backend: finsafe
Owner-authenticated WSS connected; …
```

`fintetherd` 会把生成的 FinShield 策略写到 `<数据目录>/finsafe-policies/`。

## 4. 验证确实生效

设置完成后，从智能体做一次：

1. 读取只读文件夹中的文件（`fs_read hello.txt`），必须返回内容。
2. 写入一个文件（`fs_write note.txt`），批准后检查它出现在可写文件夹中。

如果第 1 步返回 `policy_denied`，而不开 FinShield 时同样的调用可以成功，说明 FinShield 无法在这台机器上启动沙箱：再次运行 `finsafe doctor` 并处理其中的警告。

## 需要了解的限制

- FinShield 是有力的加固，但不是绝对保证。在 macOS 上，对之后新建文件的拒绝规则以及长时间运行的隔离尚未完全验证。请保持文件夹范围窄、工具数量少。
- 托管环境功能（`--environment-policy`）目前不能与 FinShield 后端同时使用。

面向开发者的更多细节：[finsafe-backend.md](finsafe-backend.md)（英文）。

## 故障排查

| 你看到 | 解决 |
|---|---|
| `owner execution backend unavailable; no fallback` | `finsafe` 路径错误、不可执行、版本过旧（需要 ≥ 0.11.19）或自检失败。检查 `--finsafe-bin` 并运行 `finsafe doctor`。 |
| `install-finsafe: zstd required` | 安装 `zstd` |
| 只有开 FinShield 时 `fs_read` 返回 `policy_denied` | 沙箱无法启动；按 `finsafe doctor` 的警告处理（Linux：bubblewrap、cgroup v2、辅助程序是否齐全） |
| macOS 提示无法打开 “finsafe” | 在**系统设置 → 隐私与安全性 → 仍要打开**中放行 |
