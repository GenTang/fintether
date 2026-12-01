use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::RwLock;
use tokio::sync::Notify;

use super::config::{load_tools_file, ToolsFile};

#[derive(Clone)]
pub(crate) struct ToolsSnapshot {
    pub(crate) file: ToolsFile,
    pub(crate) version: String,
}

#[derive(Clone)]
pub struct ReloadingDeclaredTools {
    path: PathBuf,
    current: Arc<RwLock<ToolsSnapshot>>,
    tools_changed: Arc<Notify>,
}

impl ReloadingDeclaredTools {
    pub fn load(path: PathBuf) -> anyhow::Result<Arc<Self>> {
        let snap = load_snapshot(&path)?;
        let this = Arc::new(Self {
            path,
            current: Arc::new(RwLock::new(snap)),
            tools_changed: Arc::new(Notify::new()),
        });
        this.spawn_watcher();
        Ok(this)
    }

    pub fn optional(path: PathBuf) -> anyhow::Result<Arc<Self>> {
        if path.exists() {
            Self::load(path)
        } else {
            let snap = ToolsSnapshot {
                file: ToolsFile { tools: vec![] },
                version: "tools-empty".into(),
            };
            Ok(Arc::new(Self {
                path,
                current: Arc::new(RwLock::new(snap)),
                tools_changed: Arc::new(Notify::new()),
            }))
        }
    }

    fn spawn_watcher(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let path = self.path.clone();
        let _ = fintether_audit::spawn_file_reload(
            vec![path],
            Arc::new(move || {
                let Some(this) = weak.upgrade() else {
                    return Ok(());
                };
                this.try_reload()
            }),
        );
        #[cfg(unix)]
        {
            let weak = Arc::downgrade(self);
            let reload = Arc::new(move || {
                let Some(this) = weak.upgrade() else {
                    return Ok(());
                };
                this.try_reload()
            });
            fintether_audit::spawn_sighup_reload(reload);
        }
    }

    fn try_reload(&self) -> anyhow::Result<()> {
        let old = self.current.read().version.clone();
        match load_snapshot(&self.path) {
            Ok(snap) => {
                if snap.version == old {
                    return Ok(());
                }
                *self.current.write() = snap;
                self.tools_changed.notify_waiters();
                tracing::info!("tools.toml reloaded");
                Ok(())
            }
            Err(e) => {
                tracing::warn!("tools reload rejected (keeping previous): {e:#}");
                Ok(())
            }
        }
    }

    pub fn snapshot(&self) -> ToolsSnapshot {
        self.current.read().clone()
    }

    pub fn tools_version(&self) -> String {
        self.current.read().version.clone()
    }

    pub fn change_notify(&self) -> Arc<Notify> {
        self.tools_changed.clone()
    }
}

fn load_snapshot(path: &Path) -> anyhow::Result<ToolsSnapshot> {
    let (file, version) = load_tools_file(path)?;
    Ok(ToolsSnapshot { file, version })
}
