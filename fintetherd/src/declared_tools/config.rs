use std::path::Path;

use fintether_protocol::tool::ToolIntent;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Deserialize)]
pub struct ToolsFile {
    #[serde(default)]
    pub tools: Vec<ToolDecl>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    Command,
    McpStdio,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolDecl {
    pub name: String,
    pub description: String,
    pub kind: ToolKind,
    pub intent: ToolIntent,
    #[serde(default)]
    pub long_running: bool,
    pub command: String,
    #[serde(default)]
    pub args_template: Vec<String>,
    #[serde(default)]
    pub input_schema: Value,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: Vec<EnvPair>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_output")]
    pub max_output_bytes: usize,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    #[serde(default)]
    pub include_tools: Vec<String>,
    #[serde(default)]
    pub exclude_tools: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnvPair {
    pub key: String,
    pub value: String,
}

fn default_timeout_secs() -> u64 {
    120
}

fn default_max_output() -> usize {
    1_048_576
}

fn default_max_concurrency() -> usize {
    4
}

pub fn load_tools_file(path: &Path) -> anyhow::Result<(ToolsFile, String)> {
    secure_owner_read(path)?;
    let text = std::fs::read_to_string(path)?;
    let file: ToolsFile = toml::from_str(&text)?;
    validate_declarations(&file)?;
    let version = content_hash(&text);
    Ok((file, version))
}

const MCP_TOOL_NAME_MAX_LEN: usize = 128;

pub fn validate_mcp_advertised_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() {
        anyhow::bail!("mcp tool name required");
    }
    if name.len() > MCP_TOOL_NAME_MAX_LEN {
        anyhow::bail!("mcp tool name exceeds {MCP_TOOL_NAME_MAX_LEN} characters");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        anyhow::bail!("mcp tool name must match [A-Za-z0-9_.-]");
    }
    Ok(())
}

fn validate_arg_template(part: &str) -> anyhow::Result<()> {
    if part.contains("{{") && !part.contains("}}") {
        anyhow::bail!("unclosed placeholder in args_template {:?}", part);
    }
    Ok(())
}

pub fn validate_declarations(file: &ToolsFile) -> anyhow::Result<()> {
    let mut names = std::collections::HashSet::new();
    let mut command_names = std::collections::HashSet::new();
    for t in &file.tools {
        if t.name.is_empty() {
            anyhow::bail!("tool name required");
        }
        if !names.insert(t.name.clone()) {
            anyhow::bail!("duplicate tool name {}", t.name);
        }
        if t.long_running && t.kind != ToolKind::Command {
            anyhow::bail!("only command tools support long_running ({})", t.name);
        }
        for part in &t.args_template {
            validate_arg_template(part)?;
        }
        if t.kind == ToolKind::Command {
            command_names.insert(t.name.clone());
            if t.name.contains('.') {
                anyhow::bail!(
                    "command tool names must not contain '.' (reserved for mcp_stdio flattening): {}",
                    t.name
                );
            }
        }
    }
    for t in &file.tools {
        if t.kind == ToolKind::McpStdio {
            let flat_prefix = format!("{}.", t.name);
            for c in &command_names {
                if c.starts_with(&flat_prefix) || flat_prefix.starts_with(&format!("{c}.")) {
                    anyhow::bail!("tool name collision between command {c} and mcp {}", t.name);
                }
            }
        }
    }
    Ok(())
}

pub fn content_hash(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    hex::encode(h.finalize())
}

/// Same permission rules as policy.json (0600, owner-only on Unix).
pub fn secure_owner_read(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)?;
        let mode = meta.mode();
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "tools config must not be group/world accessible (mode {:o})",
                mode
            );
        }
        let uid = unsafe { libc::getuid() };
        if meta.uid() != uid {
            anyhow::bail!("tools config must be owned by the current user");
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn refuses_world_readable_tools_toml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tools.toml");
        std::fs::write(&path, "[[tools]]\nname=\"t\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_tools_file(&path).unwrap_err();
        assert!(err.to_string().contains("group/world"), "{err:#}");
    }
}
