use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Confined program result nested under FinSafe's wrapper JSON (FinSafe 0.11.x).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunOutputInner {
    pub exit_code: i32,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
}

/// JSON envelope emitted by `finsafe --json run` (RunOutputV1).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunOutputV1 {
    #[serde(default)]
    pub schema: Option<String>,
    pub exit_code: i32,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub termination_reason: Option<String>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub attestation: Option<Value>,
    #[serde(default)]
    pub wrapper_policy_digest: Option<String>,
    #[serde(default)]
    pub inner: Option<RunOutputInner>,
    /// FinSafe CLI exit code when it differs from the confined child (`inner.exit_code`).
    #[serde(default)]
    pub wrapper_exit_code: Option<i32>,
}

/// Parse one JSON line from `finsafe --json run` (real FinSafe uses `envelope.inner`; older shapes fall back).
pub fn parse_run_output_v1_json(line: &str) -> Result<RunOutputV1, serde_json::Error> {
    let v: Value = serde_json::from_str(line.trim())?;
    if let Some(inner_val) = v.get("envelope").and_then(|e| e.get("inner")) {
        let inner: RunOutputInner = serde_json::from_value(inner_val.clone())?;
        let wrapper_exit = v
            .get("exit_code")
            .and_then(Value::as_i64)
            .map(|n| n as i32)
            .unwrap_or(0);
        let mut out = RunOutputV1 {
            schema: v
                .get("schema")
                .or_else(|| inner_val.get("schema"))
                .and_then(|s| s.as_str())
                .map(String::from),
            exit_code: wrapper_exit,
            timed_out: inner_val
                .get("timed_out")
                .and_then(|b| b.as_bool())
                .unwrap_or(false),
            termination_reason: inner_val
                .get("termination_reason")
                .and_then(|s| s.as_str())
                .map(String::from),
            stdout: inner.stdout.clone(),
            stderr: inner.stderr.clone(),
            attestation: v.get("attestation").cloned(),
            wrapper_policy_digest: v
                .get("wrapper_policy_digest")
                .and_then(|s| s.as_str())
                .map(String::from),
            inner: Some(inner),
            wrapper_exit_code: None,
        };
        out.apply_inner_exit();
        return Ok(out);
    }
    let mut out: RunOutputV1 = serde_json::from_value(v)?;
    out.apply_inner_exit();
    Ok(out)
}

impl RunOutputV1 {
    /// FinSafe may exit 0 while the sandboxed child failed; honor `inner.exit_code` for FinTether.
    pub fn apply_inner_exit(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        if self.wrapper_exit_code.is_none() && self.exit_code != inner.exit_code {
            self.wrapper_exit_code = Some(self.exit_code);
        }
        self.exit_code = inner.exit_code;
        if self.stdout.is_empty() && !inner.stdout.is_empty() {
            self.stdout = inner.stdout;
        }
        if self.stderr.is_empty() && !inner.stderr.is_empty() {
            self.stderr = inner.stderr;
        }
    }

    pub fn into_tool_value(self, exec_extra: Value, max_bytes: usize) -> (Value, bool) {
        let mut truncated = false;
        let mut stdout = self.stdout;
        let mut stderr = self.stderr;
        if stdout.len() > max_bytes {
            stdout.truncate(max_bytes);
            truncated = true;
        }
        if stderr.len() + stdout.len() > max_bytes {
            let room = max_bytes.saturating_sub(stdout.len());
            if stderr.len() > room {
                stderr.truncate(room);
                truncated = true;
            }
        }
        let output_bytes = (stdout.len() + stderr.len()) as u64;
        let mut exec = exec_extra;
        if let Some(obj) = exec.as_object_mut() {
            obj.insert("exit_code".into(), self.exit_code.into());
            obj.insert("timed_out".into(), self.timed_out.into());
            obj.insert("output_bytes".into(), output_bytes.into());
            if let Some(d) = &self.wrapper_policy_digest {
                obj.insert("policy_digest".into(), d.clone().into());
            }
            if let Some(w) = self.wrapper_exit_code {
                obj.insert("finsafe_wrapper_exit_code".into(), w.into());
            }
        }
        let value = serde_json::json!({
            "stdout": stdout,
            "stderr": stderr,
            "truncated": truncated,
            "termination_reason": self.termination_reason,
            "__fintether_exec": exec,
        });
        (value, truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_inner_exit_honors_child_exit_code() {
        let mut out = RunOutputV1 {
            schema: Some("RunOutputV1".into()),
            exit_code: 0,
            timed_out: false,
            termination_reason: None,
            stdout: String::new(),
            stderr: String::new(),
            attestation: None,
            wrapper_policy_digest: None,
            inner: Some(RunOutputInner {
                exit_code: 1,
                stdout: "denied".into(),
                stderr: String::new(),
            }),
            wrapper_exit_code: None,
        };
        out.apply_inner_exit();
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.stdout, "denied");
        assert_eq!(out.wrapper_exit_code, Some(0));
    }

    #[test]
    fn parses_top_level_inner_from_json_line() {
        let line = r#"{"schema":"RunOutputV1","exit_code":0,"stdout":"","stderr":"","inner":{"exit_code":126,"stdout":"","stderr":"denied"}}"#;
        let out = parse_run_output_v1_json(line).unwrap();
        assert_eq!(out.exit_code, 126);
        assert_eq!(out.wrapper_exit_code, Some(0));
    }

    #[test]
    fn parses_envelope_inner_from_real_finsafe_shape() {
        let line = r#"{"envelope":{"inner":{"exit_code":1,"stdout":"","stderr":"operation not permitted"}},"mode":"run","broker_confined":true}"#;
        let out = parse_run_output_v1_json(line).unwrap();
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.wrapper_exit_code, Some(0));
        assert!(out.stderr.contains("operation not permitted"));
    }
}
