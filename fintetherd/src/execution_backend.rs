//! Where device tools run (built-in FS + hot-reloaded `tools.toml`).
//!
//! **Builtin** (default): [`CompositeToolProvider`] — host FS tools plus declared tools.
//! **Finsafe**: same tool surface, but subprocesses (and FS where practical) go through the
//! external `finsafe` CLI with per-tool wrapper policies (fail-closed; no silent fallback).

use std::path::PathBuf;
use std::sync::Arc;

use clap::ValueEnum;
use fintether_agent::hosts::{DelegateCatalog, ToolProvider};

use crate::declared_tools::{CompositeToolProvider, ReloadingDeclaredTools};
use crate::finsafe::{FinSafeFsContext, FinSafeInvoker, PolicyRoots, ShellFinSafeInvoker};
use crate::host_tools::HostToolProvider;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum ExecutionBackendKind {
    Builtin,
    #[value(alias = "finsafe")]
    Finsafe,
    External,
}

impl ExecutionBackendKind {
    pub fn from_env_or_cli(cli: ExecutionBackendKind) -> Self {
        std::env::var("FINTETHER_EXECUTION_BACKEND")
            .ok()
            .and_then(|s| match s.to_ascii_lowercase().as_str() {
                "builtin" => Some(ExecutionBackendKind::Builtin),
                "finsafe" => Some(ExecutionBackendKind::Finsafe),
                "external" => Some(ExecutionBackendKind::External),
                _ => None,
            })
            .unwrap_or(cli)
    }
}

pub struct ExecutionBackend {
    pub tools: Arc<dyn ToolProvider>,
    pub delegate: Arc<dyn DelegateCatalog>,
    pub composite: Option<Arc<CompositeToolProvider>>,
    // Retained on the public backend handle for integrators/diagnostics; the
    // daemon binary path never reads it after load.
    #[allow(dead_code)]
    pub kind: ExecutionBackendKind,
}

pub struct BackendPaths {
    pub read_root: PathBuf,
    pub sandbox_root: PathBuf,
    pub tools_file: PathBuf,
    pub data_dir: PathBuf,
}

pub struct FinsafeOptions {
    pub finsafe_bin: Option<PathBuf>,
    pub policy_dir: Option<PathBuf>,
}

/// Integrators call this from a custom `main` when linking an external sandbox.
#[allow(dead_code)]
pub fn from_custom(
    tools: Arc<dyn ToolProvider>,
    delegate: Arc<dyn DelegateCatalog>,
) -> ExecutionBackend {
    ExecutionBackend {
        tools,
        delegate,
        composite: None,
        kind: ExecutionBackendKind::External,
    }
}

pub fn load(
    kind: ExecutionBackendKind,
    paths: BackendPaths,
    demo: bool,
    finsafe: FinsafeOptions,
) -> anyhow::Result<ExecutionBackend> {
    match kind {
        ExecutionBackendKind::Builtin => load_builtin(paths, demo, None, finsafe.policy_dir),
        ExecutionBackendKind::Finsafe => load_finsafe(paths, demo, finsafe),
        ExecutionBackendKind::External => anyhow::bail!(
            "execution backend 'external' requires a custom binary that registers \
             ToolProvider + DelegateCatalog (see README: Execution backends)."
        ),
    }
}

fn load_builtin(
    paths: BackendPaths,
    demo: bool,
    invoker: Option<Arc<dyn FinSafeInvoker>>,
    explicit_policy_dir: Option<PathBuf>,
) -> anyhow::Result<ExecutionBackend> {
    if demo {
        let tools: Arc<dyn ToolProvider> =
            Arc::new(fintether_testkit::EchoToolProvider::sample_read_tools());
        struct EchoDelegate;
        #[async_trait::async_trait]
        impl DelegateCatalog for EchoDelegate {
            async fn list_delegate_targets(&self) -> anyhow::Result<Vec<String>> {
                Ok(vec![])
            }
            async fn run_delegate(
                &self,
                _call_id: &str,
                _bot: &str,
                _goal: &str,
                _deadline_unix_ms: i64,
                _cancel: tokio::sync::watch::Receiver<bool>,
            ) -> anyhow::Result<fintether_protocol::task::TaskResult> {
                anyhow::bail!("no delegate targets in demo mode")
            }
        }
        return Ok(ExecutionBackend {
            tools,
            delegate: Arc::new(EchoDelegate),
            composite: None,
            kind: ExecutionBackendKind::Builtin,
        });
    }
    let policy_dir = crate::daemon_root_layout::default_policy_dir(
        &paths.data_dir,
        explicit_policy_dir.as_deref(),
    );
    let policy_roots = policy_roots(&paths, &policy_dir);
    let fs = Arc::new(build_host_fs(&paths, invoker.as_ref(), &policy_roots)?);
    let declared = ReloadingDeclaredTools::optional(paths.tools_file)?;
    let finsafe_active = invoker.is_some();
    let composite = CompositeToolProvider::new(fs, declared, invoker, policy_roots);
    let delegate: Arc<dyn DelegateCatalog> = composite.clone();
    let tools: Arc<dyn ToolProvider> = composite.clone();
    Ok(ExecutionBackend {
        tools,
        delegate,
        composite: Some(composite),
        kind: if finsafe_active {
            ExecutionBackendKind::Finsafe
        } else {
            ExecutionBackendKind::Builtin
        },
    })
}

fn load_finsafe(
    paths: BackendPaths,
    demo: bool,
    finsafe: FinsafeOptions,
) -> anyhow::Result<ExecutionBackend> {
    let bin = ShellFinSafeInvoker::resolve_bin(finsafe.finsafe_bin)?;
    let policy_dir = crate::daemon_root_layout::default_policy_dir(
        &paths.data_dir,
        finsafe.policy_dir.as_deref(),
    );
    let invoker: Arc<dyn FinSafeInvoker> =
        Arc::new(ShellFinSafeInvoker::open(bin, policy_dir.clone())?);
    load_builtin(paths, demo, Some(invoker), Some(policy_dir))
}

fn policy_roots(paths: &BackendPaths, policy_dir: &std::path::Path) -> PolicyRoots {
    PolicyRoots::from_daemon_paths(
        paths.read_root.clone(),
        paths.sandbox_root.clone(),
        paths.data_dir.clone(),
        policy_dir.to_path_buf(),
    )
}

fn build_host_fs(
    paths: &BackendPaths,
    invoker: Option<&Arc<dyn FinSafeInvoker>>,
    roots: &PolicyRoots,
) -> anyhow::Result<HostToolProvider> {
    let mut host = HostToolProvider::new(paths.read_root.clone(), paths.sandbox_root.clone())?;
    if let Some(inv) = invoker {
        host.selected_backend = Some("finsafe".into());
        host.finsafe_fs = Some(Arc::new(FinSafeFsContext {
            invoker: inv.clone(),
            roots: roots.clone(),
            selected_backend: "finsafe".into(),
        }));
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_loads_default_host_tool_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let read_root = tmp.path().join("read");
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&read_root).expect("read_root");
        std::fs::create_dir_all(&sandbox).expect("sandbox");
        let tools_file = tmp.path().join("missing-tools.toml");
        let data_dir = tmp.path().to_path_buf();
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let backend = rt
            .block_on(async {
                load(
                    ExecutionBackendKind::Builtin,
                    BackendPaths {
                        read_root,
                        sandbox_root: sandbox,
                        tools_file,
                        data_dir,
                    },
                    false,
                    FinsafeOptions {
                        finsafe_bin: None,
                        policy_dir: None,
                    },
                )
            })
            .expect("builtin backend");
        let names: std::collections::HashSet<String> = rt.block_on(async {
            backend
                .tools
                .list_tools()
                .await
                .expect("list_tools")
                .into_iter()
                .map(|d| d.name)
                .collect()
        });
        for want in [
            "surface_info",
            "fs_list",
            "fs_read",
            "fs_write",
            "fs_delete",
        ] {
            assert!(
                names.contains(want),
                "missing builtin tool {want}: {names:?}"
            );
        }
    }

    #[test]
    fn external_is_integrator_only() {
        match load(
            ExecutionBackendKind::External,
            BackendPaths {
                read_root: std::env::temp_dir().join("ft-read"),
                sandbox_root: std::env::temp_dir().join("ft-sandbox"),
                tools_file: std::env::temp_dir().join("tools.toml"),
                data_dir: std::env::temp_dir().join("ft-data"),
            },
            false,
            FinsafeOptions {
                finsafe_bin: None,
                policy_dir: None,
            },
        ) {
            Err(e) => assert!(e.to_string().contains("external"), "unexpected: {e:#}"),
            Ok(_) => panic!("external backend must not load in stock fintetherd"),
        }
    }
}
