use parking_lot::Mutex as PMutex;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;

fn file_content_hash(path: &Path) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    Some(h.finish())
}

fn path_matches_target(path: &Path, target: &Path, file_name: &OsStr) -> bool {
    path.file_name() == Some(file_name)
        || path == target
        || target.canonicalize().ok() == path.canonicalize().ok()
}

/// Watch parent dirs of every path in `paths`; debounce and invoke `reload` when any watched file changes.
pub fn spawn_file_reload(
    paths: Vec<PathBuf>,
    reload: Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync>,
) -> anyhow::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let targets: Vec<(PathBuf, std::ffi::OsString)> = paths
        .iter()
        .map(|p| {
            (
                p.clone(),
                p.file_name().unwrap_or(OsStr::new("file")).to_os_string(),
            )
        })
        .collect();
    let parents: HashSet<PathBuf> = paths
        .iter()
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .collect();

    let (tx, mut rx) = mpsc::channel(64);
    let watcher = Arc::new(std::sync::Mutex::new(RecommendedWatcher::new(
        move |res| {
            let _ = tx.blocking_send(res);
        },
        notify::Config::default().with_poll_interval(Duration::from_secs(2)),
    )?));
    let rewatch_parent = |w: &mut RecommendedWatcher, parent: &Path| {
        let _ = w.unwatch(parent);
        let _ = w.watch(parent, RecursiveMode::NonRecursive);
    };
    if let Ok(mut w) = watcher.lock() {
        for parent in &parents {
            if parent.exists() {
                let _ = w.watch(parent, RecursiveMode::NonRecursive);
            }
        }
    }
    let last_hashes = Arc::new(PMutex::new(
        targets
            .iter()
            .map(|(p, _)| (p.clone(), file_content_hash(p)))
            .collect::<HashMap<PathBuf, Option<u64>>>(),
    ));
    tokio::spawn(async move {
        let _watcher_keepalive = watcher.clone();
        while let Some(res) = rx.recv().await {
            let Ok(ev) = res else { continue };
            let relevant = ev.paths.iter().any(|p| {
                targets
                    .iter()
                    .any(|(t, name)| path_matches_target(p, t, name))
            });
            if !relevant {
                continue;
            }
            if !matches!(
                ev.kind,
                EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_) | EventKind::Any
            ) {
                continue;
            }
            if matches!(ev.kind, EventKind::Remove(_)) {
                if let Ok(mut w) = watcher.lock() {
                    for parent in &parents {
                        rewatch_parent(&mut w, parent);
                    }
                }
            }
            let debounce = Duration::from_millis(300);
            let deadline = tokio::time::Instant::now() + debounce;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => break,
                    msg = rx.recv() => {
                        match msg {
                            Some(Ok(ev2)) if ev2.paths.iter().any(|p| {
                                targets.iter().any(|(t, name)| path_matches_target(p, t, name))
                            }) => {
                                if matches!(ev2.kind, EventKind::Remove(_)) {
                                    if let Ok(mut w) = watcher.lock() {
                                        for parent in &parents {
                                            rewatch_parent(&mut w, parent);
                                        }
                                    }
                                }
                                let _ = tokio::time::sleep_until(deadline).await;
                            }
                            Some(_) => {}
                            None => break,
                        }
                    }
                }
            }
            let mut changed = false;
            {
                let mut guard = last_hashes.lock();
                for (path, _) in &targets {
                    if !path.exists() {
                        continue;
                    }
                    let new_h = file_content_hash(path);
                    let prev = guard.get(path).copied().unwrap_or(None);
                    match (new_h, prev) {
                        (Some(h), Some(p)) if h == p => {}
                        (Some(h), _) => {
                            guard.insert(path.clone(), Some(h));
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
            if changed {
                if let Ok(mut w) = watcher.lock() {
                    for parent in &parents {
                        rewatch_parent(&mut w, parent);
                    }
                }
                let _ = reload();
            }
        }
    });
    Ok(())
}

#[cfg(unix)]
pub fn spawn_sighup_reload(reload: Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync>) {
    use tokio::signal::unix::{signal, SignalKind};
    tokio::spawn(async move {
        let mut stream = signal(SignalKind::hangup()).expect("sighup");
        loop {
            stream.recv().await;
            let _ = reload();
        }
    });
}

#[cfg(not(unix))]
pub fn spawn_sighup_reload(_reload: Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    #[tokio::test(flavor = "multi_thread")]
    async fn audit_write_next_to_policy_does_not_reload() {
        let dir = TempDir::new().unwrap();
        let policy = dir.path().join("policy.json");
        std::fs::write(&policy, r#"{"default":"deny","tiers":{}}"#).unwrap();
        let audit = dir.path().join("audit.jsonl");
        let counter = Arc::new(AtomicUsize::new(0));
        let c2 = counter.clone();
        spawn_file_reload(
            vec![policy.clone()],
            Arc::new(move || {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let start = counter.load(Ordering::SeqCst);
        std::fs::write(&audit, b"{}\n").unwrap();
        std::fs::write(&audit, b"{}\n").unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        let end = counter.load(Ordering::SeqCst);
        assert_eq!(
            start, end,
            "audit writes beside policy must not trigger policy reload (had {start}, then {end})"
        );
        std::fs::write(&policy, r#"{"default":"allow","tiers":{}}"#).unwrap();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if counter.load(Ordering::SeqCst) > start {
                return;
            }
        }
        panic!("policy file change did not trigger reload");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn temp_rename_policy_triggers_repeated_reloads() {
        let dir = TempDir::new().unwrap();
        let policy = dir.path().join("policy.json");
        std::fs::write(&policy, r#"{"default":"deny","tiers":{}}"#).unwrap();
        let counter = Arc::new(AtomicUsize::new(0));
        let c2 = counter.clone();
        spawn_file_reload(
            vec![policy.clone()],
            Arc::new(move || {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let baseline = counter.load(Ordering::SeqCst);
        for i in 0..3 {
            let tmp = dir.path().join(format!("policy.json.{i}.tmp"));
            std::fs::write(
                &tmp,
                format!(r#"{{"default":"deny","i":{i},"tiers":{{}}}}"#),
            )
            .unwrap();
            std::fs::rename(&tmp, &policy).unwrap();
            for _ in 0..25 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if counter.load(Ordering::SeqCst) > baseline + i {
                    break;
                }
            }
        }
        assert!(
            counter.load(Ordering::SeqCst) >= baseline + 3,
            "expected >=3 reloads after temp+rename saves, got {}",
            counter.load(Ordering::SeqCst)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cert_change_before_key_triggers_reload_callback() {
        let dir = TempDir::new().unwrap();
        let cert = dir.path().join("server.pem");
        let key = dir.path().join("server.key");
        std::fs::write(&cert, b"cert-v1").unwrap();
        std::fs::write(&key, b"key-v1").unwrap();
        let counter = Arc::new(AtomicUsize::new(0));
        let c2 = counter.clone();
        spawn_file_reload(
            vec![cert.clone(), key.clone()],
            Arc::new(move || {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let baseline = counter.load(Ordering::SeqCst);
        std::fs::write(&cert, b"cert-v2-rotated-first").unwrap();
        for _ in 0..25 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if counter.load(Ordering::SeqCst) > baseline {
                break;
            }
        }
        assert!(
            counter.load(Ordering::SeqCst) > baseline,
            "cert change should notify watcher even before key rotation"
        );
    }
}
