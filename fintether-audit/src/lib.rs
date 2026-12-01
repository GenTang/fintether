//! Tamper-evident append-only JSONL audit log (gateway + device).

mod chain;
mod redact;
mod reload_watcher;
mod verify;

pub use chain::{append_sidecar_jsonl, ChainRecord, ChainedJsonl, JsonlOptions, RotationState};
pub use redact::{hash_json, redact_value, FORBIDDEN_FIELD_KEYS};
pub use reload_watcher::{spawn_file_reload, spawn_sighup_reload};
pub use verify::{verify_chain, VerifyReport};
