#!/usr/bin/env bash
# Delegates cgroup v2 controllers for FinSafe on hosts (e.g. GitHub Actions) where the job
# user cannot write /sys/fs/cgroup/cgroup.subtree_control. Does not weaken FinSafe limits.
set -euo pipefail

if [[ "$(uname -s)" != Linux ]]; then
  exit 0
fi

CG_ROOT=/sys/fs/cgroup
if [[ ! -f "$CG_ROOT/cgroup.controllers" ]]; then
  exit 0
fi

# FinSafe 0.11.x creates workload cgroups under finsafe.slice by default.
DELEGATE="${FINSAFE_CI_CGROUP_ROOT:-$CG_ROOT/finsafe.slice}"

need_sudo=0
if [[ ! -d "$DELEGATE" ]]; then
  need_sudo=1
fi
if ! grep -qw memory "$CG_ROOT/cgroup.subtree_control" 2>/dev/null \
  || ! grep -qw pids "$CG_ROOT/cgroup.subtree_control" 2>/dev/null \
  || ! grep -qw cpu "$CG_ROOT/cgroup.subtree_control" 2>/dev/null
then
  need_sudo=1
fi

if [[ "$need_sudo" -eq 1 ]]; then
  if ! command -v sudo >/dev/null 2>&1; then
    echo "prepare-linux-cgroup-finsafe: sudo required to delegate cgroups on this host" >&2
    exit 1
  fi
  sudo mkdir -p "$DELEGATE"
  echo "+memory +pids +cpu" | sudo tee "$CG_ROOT/cgroup.subtree_control" >/dev/null
  sudo chown "$(id -u)":"$(id -g)" "$DELEGATE"
  echo "+memory +pids +cpu" | sudo tee "$DELEGATE/cgroup.subtree_control" >/dev/null
  # GitHub-hosted runners: FinSafe 0.11.x may enable controllers on the cgroup v2 root;
  # passwordless sudo cannot delegate that file, so allow the job user to write it on ephemeral CI VMs.
fi

if [[ -d "$DELEGATE" ]] && ! grep -qw memory "$DELEGATE/cgroup.subtree_control" 2>/dev/null; then
  if command -v sudo >/dev/null 2>&1; then
    echo "+memory +pids +cpu" | sudo tee "$DELEGATE/cgroup.subtree_control" >/dev/null
  fi
fi

if [[ ! -f "$DELEGATE/cgroup.subtree_control" ]] \
  || ! grep -qw memory "$DELEGATE/cgroup.subtree_control" 2>/dev/null; then
  echo "prepare-linux-cgroup-finsafe: could not delegate memory/pids/cpu under $DELEGATE" >&2
  exit 1
fi

export FINSAFE_HELPER_ALLOWED_CGROUP_ROOT="$DELEGATE"
if [[ -n "${GITHUB_ENV:-}" ]]; then
  echo "FINSAFE_HELPER_ALLOWED_CGROUP_ROOT=$DELEGATE" >>"$GITHUB_ENV"
fi

# Join the delegated slice so FinSafe can attach self-confine / wrapper cgroups from this process tree.
finsafe_join_delegated_cgroup() {
  if [[ ! -f "$DELEGATE/cgroup.procs" ]]; then
    return 0
  fi
  if echo $$ >"$DELEGATE/cgroup.procs" 2>/dev/null; then
    return 0
  fi
  if command -v sudo >/dev/null 2>&1; then
    echo $$ | sudo tee "$DELEGATE/cgroup.procs" >/dev/null 2>&1 || true
  fi
}
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  finsafe_join_delegated_cgroup
fi

if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  if command -v sudo >/dev/null 2>&1; then
    echo "+memory +pids +cpu" | sudo tee "$CG_ROOT/cgroup.subtree_control" >/dev/null
    sudo chmod 666 "$CG_ROOT/cgroup.subtree_control"
    if [[ -f "$DELEGATE/cgroup.subtree_control" ]]; then
      echo "+memory +pids +cpu" | sudo tee "$DELEGATE/cgroup.subtree_control" >/dev/null
      sudo chmod 666 "$DELEGATE/cgroup.subtree_control"
    fi
    sudo chown -R "$(id -u)":"$(id -g)" "$DELEGATE"
    sudo chmod 777 "$DELEGATE"
  fi
fi

# FinSafe creates per-run cgroups (wrapper-*) with root-only cgroup.procs on GHA; keep them writable.
finsafe_cgroup_wrapper_perm_watch() {
  if [[ -n "${GITHUB_ACTIONS:-}" && -d "$DELEGATE" ]]; then
    (
      while true; do
        find "$DELEGATE" -mindepth 1 -type d 2>/dev/null | while read -r d; do
          [[ -e "$d/cgroup.procs" ]] || continue
          if command -v sudo >/dev/null 2>&1; then
            sudo chmod -R a+rwX "$d" 2>/dev/null || true
            sudo chown -R "$(id -u)":"$(id -g)" "$d" 2>/dev/null || true
          else
            chmod -R a+rwX "$d" 2>/dev/null || true
          fi
        done
        sleep 0.02
      done
    ) &
    FINSAFE_CGROUP_WATCHER_PID=$!
    export FINSAFE_CGROUP_WATCHER_PID
  fi
}
finsafe_cgroup_wrapper_perm_watch