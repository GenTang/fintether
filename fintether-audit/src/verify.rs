use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::redact::hash_json;

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub ok: bool,
    pub records: usize,
    pub first_error: Option<String>,
}

pub fn verify_chain(main: &Path) -> anyhow::Result<VerifyReport> {
    let parent = main.parent().unwrap_or(Path::new("."));
    let stem = main.file_stem().and_then(|s| s.to_str()).unwrap_or("audit");
    let mut files: Vec<PathBuf> = Vec::new();
    files.push(main.to_path_buf());
    if parent.is_dir() {
        for ent in fs::read_dir(parent)? {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            let prefix = format!("{stem}.");
            if name.starts_with(&prefix)
                && name.ends_with(".jsonl")
                && name != format!("{stem}.jsonl")
            {
                files.push(ent.path());
            }
        }
    }
    files.sort_by_key(|a| segment_index(a, stem));

    let mut expected_prev = "genesis".to_string();
    let mut records = 0usize;
    for path in files {
        if !path.exists() {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        for (lineno, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(line)?;
            let prev = v.get("prev_hash").and_then(|x| x.as_str()).unwrap_or("");
            if prev != expected_prev {
                return Ok(VerifyReport {
                    ok: false,
                    records,
                    first_error: Some(format!(
                        "{}:{} prev_hash mismatch (expected {expected_prev}, got {prev})",
                        path.display(),
                        lineno + 1
                    )),
                });
            }
            let payload = v.get("payload").cloned().unwrap_or(Value::Null);
            let recomputed = hash_json(&serde_json::json!({
                "ts_unix_ms": v["ts_unix_ms"].clone(),
                "kind": v["kind"].clone(),
                "prev_hash": prev,
                "payload": payload,
            }));
            let rh = v.get("record_hash").and_then(|x| x.as_str()).unwrap_or("");
            if rh != recomputed {
                return Ok(VerifyReport {
                    ok: false,
                    records,
                    first_error: Some(format!(
                        "{}:{} record_hash mismatch",
                        path.display(),
                        lineno + 1
                    )),
                });
            }
            expected_prev = rh.to_string();
            records += 1;
        }
    }
    Ok(VerifyReport {
        ok: true,
        records,
        first_error: None,
    })
}

fn segment_index(path: &Path, stem: &str) -> u64 {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name == format!("{stem}.jsonl") {
        return 0;
    }
    let prefix = format!("{stem}.");
    if name.starts_with(&prefix) && name.ends_with(".jsonl") {
        name.trim_start_matches(&prefix)
            .trim_end_matches(".jsonl")
            .parse()
            .unwrap_or(u64::MAX)
    } else {
        u64::MAX
    }
}
