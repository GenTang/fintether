//! Private durable replay fence, NOT execution authority. No mutable tool is enabled.
use super::*;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
const LIMIT: u64 = 8 * 1024 * 1024;
const CLAIMS: usize = 4096;
const MAGIC: &[u8] = b"fintether-execution-ledger-v1\n";
const HISTORY: &[u8] = b"fintether-execution-history-v1\n";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    Replay,
    Uncertain,
    Unavailable,
}
impl Refusal {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Replay => "replayed_call",
            Self::Uncertain => "execution_uncertain",
            Self::Unavailable => "execution_unavailable",
        }
    }
}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Refusal {}
type LResult<T> = std::result::Result<T, Refusal>;
fn safe<T, E>(r: std::result::Result<T, E>) -> LResult<T> {
    r.map_err(|_| Refusal::Unavailable)
}
fn ensure(ok: bool) -> LResult<()> {
    if ok {
        Ok(())
    } else {
        Err(Refusal::Unavailable)
    }
}
#[derive(Clone, Serialize)]
pub(super) struct Identity {
    pub(super) owner: fintether_protocol::Principal,
    pub(super) origin: String,
    pub(super) device_id: String,
    pub(super) device_key: String,
    pub(super) gateway_key: String,
    pub(super) session: String,
}
impl Identity {
    pub(super) fn pinned(p: &PairingPins, session: &str) -> Self {
        Self {
            owner: p.owner().clone(),
            origin: p.gateway_origin().into(),
            device_id: p.device_id().into(),
            device_key: p.device_public_key().into(),
            gateway_key: p.gateway_public_key().into(),
            session: session.into(),
        }
    }
}
fn hash<T: Serialize>(domain: &str, value: &T) -> LResult<String> {
    let bytes = safe(serde_json::to_vec(&(domain, value)))?;
    Ok(hex::encode(sha2::Sha256::digest(bytes)))
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    call: String,
    request: String,
    nonce: String,
    binding: String,
}
impl Claim {
    pub(super) fn approved_file(
        i: &Identity,
        c: &fintether_protocol::owner_read::ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        a: &fintether_protocol::owner_read::NeedsApproval,
        root: &Path,
        policy: &str,
        finsafe: bool,
    ) -> LResult<Self> {
        ensure(
            c.device_id == i.device_id
                && c.valid_file_operation()
                && a.binds(c)
                && d.binds(a)
                && d.decision == "approve",
        )?;
        let domain = if finsafe {
            "approved-finsafe-file-v1"
        } else {
            "approved-builtin-file-v1"
        };
        Ok(Self {
            call: hash("execution-call-v1", &(&i.device_key, &c.call_id))?,
            request: hash("execution-request-v1", &(&i.device_key, &a.request_id))?,
            nonce: hash("execution-nonce-v1", &(&i.device_key, &a.nonce))?,
            binding: hash(
                "execution-authorization-v1",
                &(domain, i, c, d, a, root, policy),
            )?,
        })
    }
    pub(super) fn approved_command(
        i: &Identity,
        c: &fintether_protocol::owner_read::ReadCall,
        d: &fintether_protocol::owner_read::ApprovalDecision,
        a: &fintether_protocol::owner_read::NeedsApproval,
        policy: &str,
        finsafe: bool,
    ) -> LResult<Self> {
        ensure(
            c.device_id == i.device_id
                && c.valid_declared_operation()
                && a.binds(c)
                && d.binds(a)
                && d.decision == "approve"
                && a.target.kind == "argv",
        )?;
        Ok(Self {
            call: hash("execution-call-v1", &(&i.device_key, &c.call_id))?,
            request: hash("execution-request-v1", &(&i.device_key, &a.request_id))?,
            nonce: hash("execution-nonce-v1", &(&i.device_key, &a.nonce))?,
            binding: hash(
                "execution-authorization-v1",
                &(
                    if finsafe {
                        "approved-finsafe-declared-command-v1"
                    } else {
                        "approved-declared-command-v1"
                    },
                    i,
                    c,
                    d,
                    a,
                    &a.target.value,
                    policy,
                ),
            )?,
        })
    }
    fn valid(&self) -> bool {
        [&self.call, &self.request, &self.nonce, &self.binding]
            .iter()
            .all(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u8,
    kind: String,
    claim: Claim,
    prev: String,
    outcome: Option<bool>,
    hash: String,
}
fn checksum(kind: &str, c: &Claim, prev: &str, outcome: Option<bool>) -> LResult<String> {
    hash("execution-record-v1", &(1u8, kind, c, prev, outcome))
}
fn private(f: &File, max: u64) -> LResult<()> {
    let m = safe(f.metadata())?;
    ensure(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.len() <= max,
    )
}
fn open(path: &Path, new: bool) -> LResult<File> {
    safe(
        OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(new)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path),
    )
}
fn exists(p: &Path) -> LResult<bool> {
    match std::fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Refusal::Unavailable),
    }
}
fn directory_sync(p: &Path) -> LResult<()> {
    let f = safe(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(p),
    )?;
    safe(f.sync_all())
}
fn storage(parent: &Path) -> LResult<(super::super::private_identity::PairingLock, File)> {
    let dir = parent.join("execution-ledger");
    let lock = safe(private_identity::prepare(&dir))?;
    private(&lock, 0)?;
    let path = dir.join("history.jsonl");
    let format = dir.join("format");
    let (history, marker) = (exists(&path)?, exists(&format)?);
    ensure(history == marker)?; // Missing half is never repaired or silently reset.
    if !history {
        let mut f = open(&path, true)?;
        safe(f.write_all(HISTORY))?;
        safe(f.sync_all())?;
        let mut m = open(&format, true)?;
        safe(m.write_all(MAGIC))?;
        safe(m.sync_all())?;
        directory_sync(&dir)?;
    }
    let mut m = open(&format, false)?;
    private(&m, 64)?;
    let mut content = vec![];
    safe((&mut m).take(65).read_to_end(&mut content))?;
    ensure(content == MAGIC)?;
    let f = open(&path, false)?;
    private(&f, LIMIT)?;
    Ok((lock, f))
}
type History = HashMap<String, (Claim, Option<bool>)>;
fn load(f: &mut File) -> LResult<(History, String)> {
    let mut bytes = vec![];
    safe((&mut *f).take(LIMIT + 1).read_to_end(&mut bytes))?;
    ensure(bytes.len() as u64 <= LIMIT && (bytes.is_empty() || bytes.last() == Some(&b'\n')))?;
    let bytes = bytes.strip_prefix(HISTORY).ok_or(Refusal::Unavailable)?;
    let mut calls = HashMap::<String, (Claim, Option<bool>)>::new();
    let mut requests = HashSet::new();
    let mut nonces = HashSet::new();
    let mut tip = String::from("genesis");
    for line in bytes[..bytes.len().saturating_sub(1)]
        .split(|b| *b == b'\n')
        .filter(|_| !bytes.is_empty())
    {
        ensure(!line.is_empty() && line.len() <= 2048)?;
        let r: Record = safe(serde_json::from_slice(line))?;
        ensure(
            r.v == 1
                && r.claim.valid()
                && r.prev == tip
                && r.hash == checksum(&r.kind, &r.claim, &r.prev, r.outcome)?,
        )?;
        match r.kind.as_str() {
            "started" => {
                ensure(
                    r.outcome.is_none()
                        && calls.len() < CLAIMS
                        && !calls.contains_key(&r.claim.call)
                        && requests.insert(r.claim.request.clone())
                        && nonces.insert(r.claim.nonce.clone()),
                )?;
                calls.insert(r.claim.call.clone(), (r.claim, None));
            }
            "finished" => {
                let old = calls.get_mut(&r.claim.call).ok_or(Refusal::Unavailable)?;
                ensure(old.0 == r.claim && old.1.is_none() && r.outcome.is_some())?;
                old.1 = r.outcome;
            }
            _ => return Err(Refusal::Unavailable),
        }
        tip = r.hash;
    }
    Ok((calls, tip))
}
pub(super) struct Ticket {
    _lock: super::super::private_identity::PairingLock,
    file: File,
    claim: Claim,
    tip: String,
}
impl Ticket {
    fn append(&mut self, kind: &str, outcome: Option<bool>) -> LResult<()> {
        private(&self.file, LIMIT - 2048)?;
        let hash = checksum(kind, &self.claim, &self.tip, outcome)?;
        let r = Record {
            v: 1,
            kind: kind.into(),
            claim: self.claim.clone(),
            prev: self.tip.clone(),
            outcome,
            hash: hash.clone(),
        };
        let mut bytes = safe(serde_json::to_vec(&r))?;
        ensure(bytes.len() < 2048)?;
        bytes.push(b'\n');
        safe(self.file.write_all(&bytes))?;
        safe(self.file.sync_all())?;
        self.tip = hash;
        Ok(())
    }
    pub(super) fn finish(mut self, succeeded: bool) -> LResult<()> {
        self.append("finished", Some(succeeded))
    }
}
pub(super) fn begin(parent: &Path, claim: Claim) -> LResult<Ticket> {
    let (lock, mut file) = storage(parent)?;
    let (calls, tip) = load(&mut file)?;
    if let Some((_, outcome)) = calls.get(&claim.call) {
        return Err(if outcome.is_some() {
            Refusal::Replay
        } else {
            Refusal::Uncertain
        });
    }
    if calls
        .values()
        .any(|(old, _)| old.request == claim.request || old.nonce == claim.nonce)
    {
        return Err(Refusal::Replay);
    }
    ensure(claim.valid() && calls.len() < CLAIMS && safe(file.metadata())?.len() <= LIMIT - 4096)?;
    let mut t = Ticket {
        _lock: lock,
        file,
        claim,
        tip,
    };
    t.append("started", None)?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
        sync::mpsc,
        time::Duration,
    };
    fn fixture() -> Claim {
        Claim {
            call: hash("fixture-call", &"same-call").unwrap(),
            request: hash("fixture-request", &"same-request").unwrap(),
            nonce: hash("fixture-nonce", &"same-nonce").unwrap(),
            binding: hash("fixture-binding", &"same-full-authorization").unwrap(),
        }
    }
    #[test]
    fn corrupt_insecure_missing_or_torn_state_is_never_repaired() {
        for case in [
            "torn",
            "empty",
            "missing-history",
            "missing-format",
            "symlink",
            "hardlink",
            "mode",
            "checksum",
            "oversize",
        ] {
            let root = tempfile::tempdir().unwrap();
            begin(root.path(), fixture()).unwrap().finish(true).unwrap();
            let dir = root.path().join("execution-ledger");
            let path = dir.join("history.jsonl");
            match case {
                "torn" => {
                    OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap()
                        .write_all(b"{")
                        .unwrap();
                }
                "empty" => {
                    std::fs::write(&path, b"").unwrap();
                }
                "missing-history" => {
                    std::fs::remove_file(&path).unwrap();
                }
                "missing-format" => {
                    std::fs::remove_file(dir.join("format")).unwrap();
                }
                "symlink" => {
                    std::fs::rename(&path, dir.join("saved")).unwrap();
                    std::os::unix::fs::symlink(dir.join("saved"), &path).unwrap();
                }
                "hardlink" => {
                    std::fs::hard_link(&path, dir.join("alias")).unwrap();
                }
                "mode" => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                        .unwrap();
                }
                "oversize" => {
                    OpenOptions::new()
                        .write(true)
                        .open(&path)
                        .unwrap()
                        .set_len(LIMIT + 1)
                        .unwrap();
                }
                "checksum" => {
                    let data = std::fs::read_to_string(&path)
                        .unwrap()
                        .replacen("\"v\":1", "\"v\":2", 1);
                    std::fs::write(&path, data).unwrap();
                }
                _ => unreachable!(),
            }
            let before = std::fs::read(&path).ok();
            assert!(
                matches!(begin(root.path(), fixture()), Err(Refusal::Unavailable)),
                "{case}"
            );
            assert_eq!(
                std::fs::read(&path).ok(),
                before,
                "no repair/truncation for {case}"
            );
        }
    }
    #[test]
    fn unfinished_completed_and_cross_call_nonce_are_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let t = begin(root.path(), fixture()).unwrap();
        assert!(
            matches!(begin(root.path(), fixture()), Err(Refusal::Unavailable)),
            "concurrent ledger lock"
        );
        drop(t);
        assert!(matches!(
            begin(root.path(), fixture()),
            Err(Refusal::Uncertain)
        ));
        let root = tempfile::tempdir().unwrap();
        begin(root.path(), fixture()).unwrap().finish(true).unwrap();
        assert!(matches!(
            begin(root.path(), fixture()),
            Err(Refusal::Replay)
        ));
        let mut other = fixture();
        other.call = hash("other", &"different-call").unwrap();
        other.request = hash("other", &"different-request").unwrap();
        assert!(
            matches!(begin(root.path(), other), Err(Refusal::Replay)),
            "same nonce never starts another call"
        );
    }

    #[test]
    fn full_pinned_identity_canonical_grant_root_policy_binding_cannot_reopen_call() {
        use fintether_protocol::{
            owner_read::{
                ApprovalDecision, ApprovalTarget, NeedsApproval, ReadArguments, ReadCall,
            },
            tool::ToolIntent,
        };
        let root = tempfile::tempdir().unwrap();
        let i = Identity {
            owner: fintether_protocol::Principal {
                tenant_id: "self".into(),
                issuer: "https://owner.example".into(),
                subject: "fixture".into(),
            },
            origin: "https://gateway.example".into(),
            device_id: "device".into(),
            device_key: "11".repeat(32),
            gateway_key: "22".repeat(32),
            session: "33".repeat(32),
        };
        let args = ReadArguments {
            content: None,
            path: "a.txt".into(),
            ..Default::default()
        };
        let c = ReadCall {
            call_id: "00000000-0000-0000-0000-000000000001".into(),
            client_id: "https://client.example/doc".into(),
            grant_id: "grant".into(),
            device_id: i.device_id.clone(),
            tool: "fs_read".into(),
            intent: ToolIntent::Read,
            args_digest: ReadCall::args_digest(&args).unwrap(),
            arguments: args,
            expires_at: now_ms() + 10000,
        };
        let a = NeedsApproval {
            request_id: "01J00000000000000000000000".into(),
            device_id: c.device_id.clone(),
            call_id: c.call_id.clone(),
            tool: c.tool.clone(),
            intent: c.intent,
            args_digest: c.args_digest.clone(),
            policy_version: "original-policy".into(),
            summary: "fixture read".into(),
            target: ApprovalTarget {
                kind: "path".into(),
                value: "a.txt".into(),
            },
            long_running: false,
            expires_at: now_ms() + 600000,
            nonce: "44".repeat(16),
        };
        let d = ApprovalDecision::from_needs(&a, "approve", now_ms());
        let original =
            Claim::approved_file(&i, &c, &d, &a, root.path(), "current-policy", false).unwrap();
        begin(root.path(), original.clone())
            .unwrap()
            .finish(true)
            .unwrap();
        for field in [
            "owner",
            "origin",
            "gateway-key",
            "session",
            "client",
            "grant",
            "root",
            "policy",
        ] {
            let mut i = i.clone();
            let mut c = c.clone();
            match field {
                "owner" => i.owner.subject = "different".into(),
                "origin" => i.origin = "https://other.example".into(),
                "gateway-key" => i.gateway_key = "55".repeat(32),
                "session" => i.session = "66".repeat(32),
                "client" => c.client_id = "https://other.example/doc".into(),
                "grant" => c.grant_id = "other-grant".into(),
                _ => {}
            }
            let path = if field == "root" {
                Path::new("/different-root")
            } else {
                root.path()
            };
            let policy = if field == "policy" {
                "changed-policy"
            } else {
                "current-policy"
            };
            let altered = Claim::approved_file(&i, &c, &d, &a, path, policy, false).unwrap();
            assert_eq!(altered.call, original.call);
            assert_ne!(altered.binding, original.binding);
            let got = begin(root.path(), altered);
            assert!(
                matches!(got, Err(Refusal::Replay)),
                "{field}: {:?}",
                got.err()
            );
        }
    }
    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn process(root: &Path, stage: &str, kill: bool) -> String {
        let mut p = OwnedChild(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "pairing_cli::connection::execution_ledger::tests::ledger_process_child",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        eprintln!("OWN_RESOURCE started ledger test child pid={}", p.0.id());
        writeln!(
            p.0.stdin.as_mut().unwrap(),
            "{}",
            serde_json::json!({"root":root,"stage":stage})
        )
        .unwrap();
        p.0.stdin.as_mut().unwrap().flush().unwrap();
        let stdout = p.0.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(s) => {
                        let _ = tx.send(s);
                    }
                    Err(_) => break,
                }
            }
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let marker = loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let l = rx
                .recv_timeout(left)
                .expect("bounded owned ledger child status");
            if let Some(i) = l.find("LEDGER_BOUNDARY_") {
                break l[i..].to_owned();
            }
        };
        if kill {
            assert!(marker.starts_with("LEDGER_BOUNDARY_ready"));
            p.0.kill().unwrap();
            let status = p.0.wait().unwrap();
            assert_eq!(status.signal(), Some(9));
        } else {
            assert!(p.0.wait().unwrap().success());
        }
        eprintln!("OWN_RESOURCE stopped ledger test child pid={}", p.0.id());
        marker
    }
    fn effects(root: &Path) -> usize {
        std::fs::read(root.join("effect.counter"))
            .unwrap_or_default()
            .len()
    }
    #[test]
    fn actual_process_sigkill_before_claim_after_claim_after_effect_and_completed_restart() {
        for stage in ["before-claim", "after-claim", "after-effect", "complete"] {
            let root = tempfile::tempdir().unwrap();
            process(root.path(), stage, stage != "complete");
            let before = effects(root.path());
            assert_eq!(
                before,
                usize::from(matches!(stage, "after-effect" | "complete"))
            );
            let result = process(root.path(), "probe", false);
            let expected = match stage {
                "before-claim" => "LEDGER_BOUNDARY_fresh",
                "complete" => "LEDGER_BOUNDARY_replayed_call",
                _ => "LEDGER_BOUNDARY_execution_uncertain",
            };
            assert_eq!(result, expected);
            assert_eq!(
                effects(root.path()),
                if stage == "before-claim" { 1 } else { before },
                "no replayed fixture effects after {stage}"
            );
            process(root.path(), "probe", false);
            assert_eq!(
                effects(root.path()),
                if stage == "before-claim" { 1 } else { before }
            );
        }
        eprintln!("PASS ledger actual native test-process SIGKILL/restart:4 boundaries,12 owned child processes,fixture effect counters before-claim1/after-claim0/after-effect1/complete1; no retry effects. NOT production WSS approved-write acceptance");
    }
    #[test]
    #[ignore = "Subprocess fixture only: consumes private test metadata on stdin; no production CLI entrypoint"]
    fn ledger_process_child() {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        let root = Path::new(v["root"].as_str().unwrap());
        let stage = v["stage"].as_str().unwrap();
        let barrier = || {
            println!("LEDGER_BOUNDARY_ready");
            std::io::stdout().flush().unwrap();
            loop {
                std::thread::park();
            }
        };
        if stage == "before-claim" {
            barrier();
        }
        match begin(root, fixture()) {
            Ok(t) => {
                if stage == "after-claim" {
                    barrier();
                }
                let mut f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(root.join("effect.counter"))
                    .unwrap();
                f.write_all(b"x").unwrap();
                f.sync_all().unwrap();
                if stage == "after-effect" {
                    barrier();
                }
                t.finish(true).unwrap();
                println!("LEDGER_BOUNDARY_fresh");
            }
            Err(e) => println!("LEDGER_BOUNDARY_{}", e.code()),
        }
        std::io::stdout().flush().unwrap();
    }
}
