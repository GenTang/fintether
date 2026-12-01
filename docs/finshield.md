**English** · [简体中文](finshield.zh-Hans.md)

# Use FinShield with fintetherd

[FinShield](https://finaios.ai/en/products/finshield/) is a free security guard for AI tools on your computer. It limits which files, programs and network connections a tool may use, using the operating system's own sandboxing (Seatbelt on macOS; bubblewrap, Landlock and cgroups on Linux).

**Why use it with FinTether?** FinTether decides *which* tools an agent may call and *which folders* they see. FinShield controls *how* each tool actually runs. With the FinShield backend on, every file tool and every declared command that `fintetherd` runs is wrapped by FinShield, and if FinShield is missing or broken, `fintetherd` refuses to run tools at all instead of running them unguarded ("fails closed").

| | Without FinShield (`builtin`) | With FinShield (`finsafe`) |
|---|---|---|
| Folder limits | Yes, enforced by `fintetherd` | Yes, plus enforced by the OS sandbox |
| Network for tools | Not restricted | Off for file tools; per FinShield policy |
| A declared command misbehaves | Runs with your user's normal rights | Confined to what the policy allows |
| Guard missing | n/a | Tool does not run |

**Works on:** macOS (Apple silicon) and Linux x86_64 devices, on the normal paired setup (`fintetherd pair` / `connect`). FinShield also has a Windows edition for desktop agents, but FinTether's device daemon does not support Windows yet.

## 1. Get FinShield

### Option A: the pinned version FinTether is tested with (Linux x86_64, macOS arm64)

From your copy of this repository:

```sh
# needs curl and zstd (macOS: brew install zstd; Debian/Ubuntu: sudo apt-get install zstd)
FINSAFE_INSTALL_DIR="$HOME/.local/finshield" bash scripts/install-finsafe.sh
```

The script downloads the version pinned in `scripts/finsafe-release.env`, checks its SHA-256, and copies `finsafe` and its helper programs to that folder. It prints the path to `finsafe`.

### Option B: the latest release

1. Download `finshield-<version>-macos-arm64.tar.zst` or `finshield-<version>-linux-x64.tar.zst` and `SHA256SUMS` from [FinShield releases](https://github.com/finogeeks/finsafe/releases/latest), and check the checksum.
2. Extract with a Zstandard-capable tool (`tar --zstd -xf …` or `zstd -d` then `tar -xf`).
3. Keep the whole folder together. On Linux, `finsafe-helper`, `finsafe-supervisor` and `finsafe-landlock-shim` must stay next to `finsafe`.
4. macOS: if Gatekeeper blocks `finsafe`, allow it the same way as `fintetherd` ([steps](fintetherd.md#macos-allow-an-unsigned-download)).

FinShield's own guide: [Get started with FinShield](https://finshield.finogeeks.club/en/getting-started/install.html).

FinTether needs FinShield **0.11.19 or newer**.

## 2. Check FinShield works on this computer

```sh
FINSAFE="$HOME/.local/finshield/finsafe"
"$FINSAFE" --version
"$FINSAFE" probe
"$FINSAFE" doctor
```

`doctor` must report **0 errors**. Read every warning. On Linux, FinShield depends on bubblewrap (`sudo apt-get install bubblewrap`), cgroup v2 and kernel support; follow what `doctor` suggests. Some containers and minimal VMs cannot provide this.

## 3. Turn it on in fintetherd

Optional check while pairing (nothing is saved):

```sh
fintetherd pair --data-dir "$DATA" --execution-backend finsafe --finsafe-bin "$FINSAFE"
```

Then add two options to your usual `connect` command (and to your service file):

```sh
fintetherd connect --data-dir "$DATA" \
  --read-root "$DATA/read" --write-root "$DATA/write" --policy-file "$DATA/policy.json" \
  --execution-backend finsafe --finsafe-bin "$FINSAFE"
```

Or set `FINTETHER_EXECUTION_BACKEND=finsafe` and `FINSAFE_BIN=/path/to/finsafe` in the environment.

At start you should see:

```
Execution backend: finsafe
Owner-authenticated WSS connected; …
```

`fintetherd` writes the FinShield policies it generates to `<data-dir>/finsafe-policies/`.

## 4. Prove it works

Do this once after setting it up, from your agent:

1. Read a file in your read folder (`fs_read hello.txt`). It must return the content.
2. Write a file (`fs_write note.txt`), approve it, and check it appears in your write folder.

If step 1 returns `policy_denied` while the same call works without FinShield, FinShield could not start the sandbox on this machine: run `finsafe doctor` again and fix its warnings.

## Limits to know

- FinShield is strong hardening, not a guarantee. On macOS, deny rules for files created later and long-running confinement are not fully proven. Keep your folders narrow and your tools few.
- The managed environments feature (`--environment-policy`) cannot be combined with the FinShield backend yet.

More detail for developers: [finsafe-backend.md](finsafe-backend.md).

## Troubleshooting

| You see | Fix |
|---|---|
| `owner execution backend unavailable; no fallback` | `finsafe` path wrong, not executable, too old (needs ≥ 0.11.19) or failing its self-check. Check `--finsafe-bin` and run `finsafe doctor`. |
| `install-finsafe: zstd required` | Install `zstd` |
| `fs_read` returns `policy_denied` only with FinShield | Sandbox could not start; follow `finsafe doctor` warnings (Linux: bubblewrap, cgroup v2, helper programs present) |
| macOS: "finsafe" cannot be opened | Allow it in **System Settings → Privacy & Security → Open Anyway** |
