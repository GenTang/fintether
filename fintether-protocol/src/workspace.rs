//! Language-independent, bounded workspace and execution requests.
use serde::{Deserialize, Serialize};

pub const CAPABILITY: &str = "workspace_execution_v1";
pub const READ_SCOPE: &str = "workspace:read";
pub const WRITE_SCOPE: &str = "workspace:write";
pub const EXECUTE_SCOPE: &str = "workspace:execute";
pub const CHUNK_BYTES: usize = 1024;
pub const MAX_CONTENT_BYTES: u64 = 16 * 1024 * 1024;
pub const TOOL_NAMES: &[&str] = &[
    "inspect_device_workspace",
    "put_workspace_content",
    "publish_workspace_revision",
    "read_workspace_content",
    "run_workspace_action",
    "get_workspace_execution",
    "cancel_workspace_execution",
    "list_workspace_artifacts",
];
pub fn file_schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(File)).expect("file schema")
}
pub fn run_schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(Run)).expect("run schema")
}
pub fn read_tool(name: &str) -> bool {
    matches!(
        name,
        "inspect_device_workspace"
            | "read_workspace_content"
            | "get_workspace_execution"
            | "list_workspace_artifacts"
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub workspace_id: String,
    pub revision: String,
    pub environment_id: String,
    pub action: String,
    pub entrypoint: String,
    pub args: Vec<String>,
    pub timeout_seconds: u64,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Inspect {
        workspace_id: String,
    },
    PutContent {
        workspace_id: String,
        sha256: String,
        size: u64,
        offset: u64,
        data_base64: String,
    },
    Publish {
        workspace_id: String,
        base_revision: Option<String>,
        files: Vec<File>,
    },
    ReadContent {
        workspace_id: String,
        sha256: String,
        offset: u64,
    },
    Run {
        request: Run,
    },
    GetExecution {
        workspace_id: String,
        execution_id: String,
    },
    CancelExecution {
        workspace_id: String,
        execution_id: String,
    },
    ListArtifacts {
        workspace_id: String,
        execution_id: String,
        offset: u64,
    },
}
impl Operation {
    pub fn scope(&self) -> &'static str {
        match self {
            Self::PutContent { .. } | Self::Publish { .. } => WRITE_SCOPE,
            Self::Run { .. } | Self::CancelExecution { .. } => EXECUTE_SCOPE,
            _ => READ_SCOPE,
        }
    }
    pub fn workspace_id(&self) -> &str {
        match self {
            Self::Inspect { workspace_id }
            | Self::PutContent { workspace_id, .. }
            | Self::Publish { workspace_id, .. }
            | Self::ReadContent { workspace_id, .. }
            | Self::GetExecution { workspace_id, .. }
            | Self::CancelExecution { workspace_id, .. }
            | Self::ListArtifacts { workspace_id, .. } => workspace_id,
            Self::Run { request } => &request.workspace_id,
        }
    }
    pub fn valid(&self) -> bool {
        use crate::environment::identifier as id;
        id(self.workspace_id())
            && match self {
                Self::Inspect { .. } => true,
                Self::PutContent {
                    sha256,
                    size,
                    offset,
                    data_base64,
                    ..
                } => {
                    id(sha256)
                        && *size <= MAX_CONTENT_BYTES
                        && offset <= size
                        && data_base64.len() <= 1368
                }
                Self::Publish {
                    base_revision,
                    files,
                    ..
                } => {
                    base_revision.as_ref().is_none_or(|s| id(s))
                        && !files.is_empty()
                        && files.len() <= 64
                        && files.iter().all(|f| {
                            relative_path(&f.path) && id(&f.sha256) && f.size <= MAX_CONTENT_BYTES
                        })
                        && files.iter().map(|f| f.size).sum::<u64>() <= MAX_CONTENT_BYTES
                }
                Self::ReadContent { sha256, offset, .. } => {
                    id(sha256) && *offset <= MAX_CONTENT_BYTES
                }
                Self::Run { request: r } => {
                    id(&r.revision)
                        && id(&r.environment_id)
                        && relative_path(&r.entrypoint)
                        && r.action.len() <= 64
                        && !r.action.is_empty()
                        && r.args.len() <= 64
                        && r.args.iter().map(|s| s.len()).sum::<usize>() <= 4096
                        && r.args.iter().all(|s| !s.contains('\0'))
                        && (1..=600).contains(&r.timeout_seconds)
                        && uuid::Uuid::parse_str(&r.idempotency_key).is_ok()
                }
                Self::GetExecution { execution_id, .. }
                | Self::CancelExecution { execution_id, .. }
                | Self::ListArtifacts { execution_id, .. } => id(execution_id),
            }
    }
}

/// One portable path grammar, including Windows aliases and alternate streams.
pub fn relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 240
        && path.split('/').count() <= 16
        && !path
            .chars()
            .any(|c| c.is_control() || "\\:*?\"<>|".contains(c))
        && path.split('/').all(|s| {
            let name = s.split('.').next().unwrap_or("").to_ascii_uppercase();
            !s.is_empty()
                && s != "."
                && s != ".."
                && !s.ends_with(['.', ' '])
                && !matches!(
                    name.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
                )
                && !["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"].contains(&name.as_str())
                && !(name.len() == 4
                    && (name.starts_with("COM") || name.starts_with("LPT"))
                    && matches!(name.as_bytes()[3], b'1'..=b'9'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_have_the_same_meaning_on_every_host() {
        for p in [
            "../x", "/x", "a//b", "a/./b", "C:/x", "a\\b", "x:y", "aux.txt", "COM1", "x.", "x/ ",
            "x\0",
        ] {
            assert!(!relative_path(p), "{p}");
        }
        assert!(relative_path("代码/my source.js"));
    }
}
