//! Actual enrolled CLI+gateway; only synchronization is debug instrumented.
//! Owner consent/revocation uses durable store fixture (NOT fresh owner HTTP UI proof).
//!
//! Recover-path budgets were widened after `actual_daemon_active_revoke_cancel_before_and_after_real_effect`
//! failed once on macOS under a full serial `cargo test -p fintether-server --lib` at 2038fff and
//! f48e619 (`recover`/`fs_write`/`after_claim`, "deadline has elapsed", then SIGKILL). Isolated
//! reruns of the same 12 cases at those SHAs passed in ~17s, and the log showed barriers and the
//! recovery restart started before the deadline. That matches the post-restart `get_task` (5s) /
//! `terminal_data_acked` (3s) / continuation (4s) budgets being too tight under suite load, not a
//! product hang (a hang would fail isolated too).
use super::*;
use std::os::{fd::AsRawFd, unix::fs::PermissionsExt};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
async fn barrier(
    s: &mut tokio::io::BufReader<tokio::net::UnixStream>,
    expected: &str,
) -> anyhow::Result<()> {
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(8), s.read_line(&mut line)).await??;
    anyhow::ensure!(line.trim() == expected, "barrier {expected} mismatch");
    Ok(())
}
#[tokio::test]
async fn actual_daemon_active_revoke_cancel_before_and_after_real_effect() {
    let mut checks = 0;
    for mode in ["recover", "grant", "unpair", "revoke"] {
        for (tool, stage) in [
            ("fs_write", "after_claim"),
            ("fs_write", "after_effect"),
            ("fs_read", "after_effect"),
        ] {
            let f = Fixture::new().await;
            let dir = f.dir.path().join("actual-cancel");
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let root = dir.join("root");
            std::fs::create_dir(&root).unwrap();
            let oracle = format!("private-owned-oracle-{}", uuid::Uuid::new_v4());
            std::fs::write(root.join("oracle.txt"), &oracle).unwrap();
            std::fs::write(dir.join("outside.txt"), "UNCHANGED_OUTSIDE").unwrap();
            let policy = dir.join("policy.json");
            std::fs::write(
                &policy,
                br#"{"default":"deny","tiers":{"read":"prompt","write":"prompt"}}"#,
            )
            .unwrap();
            std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::write(dir.join("device.key"), f.key.to_bytes()).unwrap();
            std::fs::set_permissions(
                dir.join("device.key"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            fintether_agent::pairing_state::PairingPins::new(
                f.app.origin.clone(),
                f.id.clone(),
                hex::encode(f.key.verifying_key().as_bytes()),
                f.owner.clone(),
                f.app.signer.public_key_hex(),
                f.token.clone(),
                f.app.clock.now() * 1000,
            )
            .unwrap()
            .publish_new(dir.join("pairing.json"))
            .unwrap();
            let (control, inherited) = std::os::unix::net::UnixStream::pair().unwrap();
            control.set_nonblocking(true).unwrap();
            let mut control =
                tokio::io::BufReader::new(tokio::net::UnixStream::from_std(control).unwrap());
            let fd = inherited.as_raw_fd();
            let binary = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
                .join("debug/fintetherd-cancel-fixture");
            let mut command = tokio::process::Command::new(binary);
            command
                .arg("connect")
                .arg("--data-dir")
                .arg(&dir)
                .arg("--read-root")
                .arg(&root)
                .arg("--write-root")
                .arg(&root)
                .arg("--policy-file")
                .arg(&policy)
                .arg("--test-execution-control-fd")
                .arg(fd.to_string())
                .env("FINTETHER_TLS_CA_FILE", f.dir.path().join("cert.pem"))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = command
                .spawn()
                .expect("owned debug instrumented daemon built");
            drop(inherited);
            let pid = child.id().unwrap();
            eprintln!(
                "OWN_RESOURCE actual cancellation pid={pid} mode={mode} tool={tool} stage={stage}"
            );
            let outcome=async {
          tokio::time::timeout(Duration::from_secs(15),async {while !f.app.read_channels.lock().contains_key(&f.id) {tokio::time::sleep(Duration::from_millis(10)).await;}}).await?;
          let access=access_scope(&f,tool);
          let args=if tool=="fs_write" {serde_json::json!({"path":"effect.txt","content":oracle})} else {serde_json::json!({"path":"oracle.txt"})};
          let (status,body)=http_rpc(&f,&access,serde_json::json!({"jsonrpc":"2.0","id":"actual-cancel","method":"tools/call","params":{"name":"call_device_tool","arguments":{"device_id":f.id,"tool":tool,"intent":if tool=="fs_write" {"write"}else{"read"},"args":args}}})).await??;
          check(status==200&&!body.contains(&oracle),&mut checks)?;
          // Obtain exact device-created pause from durable owner record, not invented types/results.
          let grant=f.app.pairing_store.lock().list_grants(&f.owner)?[0].grant_id.clone();
          let value:serde_json::Value=serde_json::from_str(&body)?;
          let text=value["result"]["content"][0]["text"].as_str().ok_or_else(||anyhow::anyhow!("paused content required"))?;
          let paused:serde_json::Value=serde_json::from_str(text)?;
          let request=paused["request_id"].as_str().ok_or_else(||anyhow::anyhow!("paused request required"))?;
          let record=f.app.pairing_store.lock().approval_detail(&f.owner,request,f.app.clock.now()*1000)?;
          check(record.state=="pending"&&!root.join("effect.txt").exists(),&mut checks)?;
          let record=f.app.pairing_store.lock().decide_approval(&f.owner,request,&record.needs.args_digest,"approve",f.app.signer.signing_key_id(),f.app.clock.now()*1000)?;
          f.app.owner_audit.approval(&record)?;
          let app=f.app.clone();let continuation=tokio::spawn(async move {crate::owner_web::signed_read::continue_approval(&app,&record).await});
          barrier(&mut control,"before_claim").await?;control.get_mut().write_all(b"G").await?;
          barrier(&mut control,"after_claim").await?;
          if stage=="after_effect" {control.get_mut().write_all(b"G").await?;barrier(&mut control,"after_effect").await?;}
          check(root.join("effect.txt").exists()==(tool=="fs_write"&&stage=="after_effect"),&mut checks)?;
          if tool=="fs_write"&&stage=="after_effect" {check(std::fs::read_to_string(root.join("effect.txt"))?==oracle,&mut checks)?;}
          let now=f.app.clock.now()*1000;
          if mode=="recover" {
            if stage=="after_effect" {
              control.get_mut().write_all(b"G").await?;
              barrier(&mut control,"after_finish").await?;
              anyhow::ensure!(dir.join("terminal-results/results.json").is_file(),"durable terminal snapshot must precede send");
            }
            child.kill().await?;child.wait().await?;
            let delivered=tokio::time::timeout(Duration::from_secs(15),continuation).await??;
            check(!matches!(delivered,Ok(true)),&mut checks)?;
            let history=std::fs::read(dir.join("execution-ledger/history.jsonl"))?;
            let mut restarted=tokio::process::Command::new(std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap()).join("debug/fintetherd"))
              .arg("connect").arg("--data-dir").arg(&dir).arg("--read-root").arg(&root).arg("--write-root").arg(&root).arg("--policy-file").arg(&policy)
              .env("FINTETHER_TLS_CA_FILE",f.dir.path().join("cert.pem")).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true).spawn()?;
            let restart_pid=restarted.id().unwrap();eprintln!("OWN_RESOURCE recovery restart pid={restart_pid}");
            let recovered=async {
              let mut last=String::new();
              tokio::time::timeout(Duration::from_secs(20),async {
                loop {
                  let (status,body)=http_rpc(&f,&access,serde_json::json!({"jsonrpc":"2.0","id":"recover-result","method":"tools/call","params":{"name":"get_task","arguments":{"request_id":request}}})).await??;
                  anyhow::ensure!(status==200,"live recovery grant required");last=body;
                  if last.contains(if stage=="after_effect" {"succeeded"}else{"cancelled"}) {break;}
                  tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Ok::<_,anyhow::Error>(())
              }).await??;
              check(stage!="after_effect"||tool!="fs_read"||last.contains(&oracle),&mut checks)?;
              check(stage=="after_effect"||!last.contains(&oracle),&mut checks)?;
              check(std::fs::read(dir.join("execution-ledger/history.jsonl"))?==history,&mut checks)?;
              check(root.join("effect.txt").exists()==(tool=="fs_write"&&stage=="after_effect"),&mut checks)?;
              if tool=="fs_write"&&stage=="after_effect" {check(std::fs::read_to_string(root.join("effect.txt"))?==oracle,&mut checks)?;}
              tokio::time::timeout(Duration::from_secs(15),async {
                loop {
                  let acknowledged=std::fs::read_to_string(dir.join("owner-wss-audit/events.jsonl")).unwrap_or_default().contains("terminal_data_acked");
                  let empty=std::fs::read(dir.join("terminal-results/results.json")).ok().and_then(|b|serde_json::from_slice::<serde_json::Value>(&b).ok()).is_some_and(|v|v["entries"].as_object().is_some_and(|m|m.is_empty()));
                  if acknowledged&&empty {break;}tokio::time::sleep(Duration::from_millis(10)).await;
                }
              }).await?;
              check(!std::fs::read_to_string(dir.join("terminal-results/results.json"))?.contains(&oracle),&mut checks)?;
              f.app.pairing_store.lock().revoke_grant(&f.owner,&grant,f.app.clock.now()*1000)?;
              let (status,body)=http_rpc(&f,&access,serde_json::json!({"jsonrpc":"2.0","id":"revoked-recovery","method":"tools/call","params":{"name":"get_task","arguments":{"request_id":request}}})).await??;
              check(status==401&&!body.contains(&oracle),&mut checks)?;
              Ok::<_,anyhow::Error>(())
            }.await;
            if restarted.try_wait()?.is_none(){restarted.kill().await?;}restarted.wait().await?;
            eprintln!("OWN_RESOURCE reaped recovery restart pid={restart_pid}");recovered?;
            eprintln!("PASS actual default daemon process restart data-only recovery {tool}/{stage}, effect unchanged and old uncertain pause NOT executed");
            return Ok(());
          }
          match mode {"grant"=>{f.app.pairing_store.lock().revoke_grant(&f.owner,&grant,now)?;},"unpair"=>f.app.pairing_store.lock().unpair(&f.owner,&f.id,now)?,"revoke"=>f.app.pairing_store.lock().revoke(&f.owner,&f.id,now)?,_=>unreachable!()}
          // Do NOT release the barrier: cancellation must actively interrupt it.
          let audit=dir.join("owner-wss-audit/events.jsonl");
          tokio::time::timeout(Duration::from_secs(3),async {loop {let text=std::fs::read_to_string(&audit).unwrap_or_default();if text.contains("execution_cancelled") {break;}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.map_err(|_|anyhow::anyhow!("actual daemon active execution_cancelled missing"))?;
          let delivered=tokio::time::timeout(Duration::from_secs(3),continuation).await??;
          check(!matches!(delivered,Ok(true)),&mut checks)?;
          let row=f.app.pairing_store.lock().approval_detail(&f.owner,request,now)?;
          check(row.state=="cancelled"&&row.result.is_none(),&mut checks)?;
          let (status,body)=http_rpc(&f,&access,serde_json::json!({"jsonrpc":"2.0","id":"poll-cancel","method":"tools/call","params":{"name":"get_task","arguments":{"request_id":request}}})).await??;
          check(status==401&&!body.contains(&oracle),&mut checks)?;
          check(root.join("effect.txt").exists()==(tool=="fs_write"&&stage=="after_effect"),&mut checks)?;
          check(std::fs::read_to_string(root.join("oracle.txt"))?==oracle&&std::fs::read_to_string(dir.join("outside.txt"))?=="UNCHANGED_OUTSIDE",&mut checks)?;
          let events=std::fs::read_to_string(&audit)?;
          check(!events.contains(&oracle)&&events.contains("cancel_received")&&events.contains(if stage=="after_effect" {"after_effect"}else{"before_effect"}),&mut checks)?;
          let history=std::fs::read_to_string(dir.join("execution-ledger/history.jsonl"))?;
          let rows:Vec<serde_json::Value>=history.lines().filter(|l|l.starts_with('{')).map(serde_json::from_str).collect::<Result<_,_>>()?;
          check(rows.len()==2&&rows[0]["kind"]=="started"&&rows[1]["kind"]=="finished"&&rows[1]["outcome"]==serde_json::json!(stage=="after_effect"),&mut checks)?;
          check(!history.contains(&oracle)&&std::fs::metadata(dir.join("execution-ledger/history.jsonl"))?.permissions().mode()&0o777==0o600,&mut checks)?;
          check(fintether_audit::verify_chain(&audit)?.ok,&mut checks)?;
          check(f.app.read_jobs.available_permits()==16,&mut checks)?;
          eprintln!("PASS actual instrumented cancellation mode={mode} tool={tool} stage={stage}: effect={}, owner cancelled/no result, MCP401, scoped signed cancel and chained audit; no rollback",u8::from(tool=="fs_write"&&stage=="after_effect"));
          Ok::<_,anyhow::Error>(())
        }.await;
            if child.try_wait().unwrap().is_none() {
                child.kill().await.unwrap();
            }
            let output = child.wait_with_output().await.unwrap();
            eprintln!("OWN_RESOURCE reaped actual cancellation pid={pid}");
            f.stop().await;
            assert!(
                outcome.is_ok(),
                "actual cancellation {mode}/{tool}/{stage}: {outcome:?}; process status={}",
                output.status
            );
        }
    }
    eprintln!("PASS actual daemon12 cases (9cancel+3processrestart): {checks} checks (debug synchronization, fixture-store owner actions; not browser/full acceptance)");
}

#[tokio::test]
async fn actual_daemon_scoped_cancel_hostile_context_and_exact_old_envelope_replay() {
    use super::decisions::{decision_frame, decision_reply};
    use fintether_protocol::owner_read::{ApprovalDecision, CancelCall};
    let mut checks = 0;
    for mode in [
        "call_id",
        "client_id",
        "grant_id",
        "device_id",
        "request_digest",
        "operation",
        "session",
        "sequence",
        "signature",
        "signing-key",
        "owner",
        "valid-then-replay",
    ] {
        let f = Fixture::new().await;
        let dir = f.dir.path().join("cancel-wire");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.join("root");
        std::fs::create_dir(&root).unwrap();
        let policy = dir.join("policy.json");
        std::fs::write(
            &policy,
            br#"{"default":"deny","tiers":{"read":"prompt","write":"prompt"}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(dir.join("device.key"), f.key.to_bytes()).unwrap();
        std::fs::set_permissions(
            dir.join("device.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        fintether_agent::pairing_state::PairingPins::new(
            origin.clone(),
            f.id.clone(),
            hex::encode(f.key.verifying_key().as_bytes()),
            f.owner.clone(),
            f.app.signer.public_key_hex(),
            f.token.clone(),
            f.app.clock.now() * 1000,
        )
        .unwrap()
        .publish_new(dir.join("pairing.json"))
        .unwrap();
        let original_pins = std::fs::read(dir.join("pairing.json")).unwrap();
        let tls = crate::tls::ReloadableTls::load(
            &f.dir.path().join("cert.pem"),
            &f.dir.path().join("key.pem"),
        )
        .unwrap();
        let (control, inherited) = std::os::unix::net::UnixStream::pair().unwrap();
        control.set_nonblocking(true).unwrap();
        let fd = inherited.as_raw_fd();
        let signer = f.app.signer.clone();
        let owner = f.owner.clone();
        let key = f.key.verifying_key();
        let id = f.id.clone();
        let target = root.clone();
        let peer = tokio::spawn(async move {
            let mut control = tokio::io::BufReader::new(tokio::net::UnixStream::from_std(control)?);
            let (stream, _) = listener.accept().await?;
            let mut ws = tokio_tungstenite::accept_async(tls.accept(stream).await?).await?;
            let hello = peer_frame(&mut ws).await?;
            hello.verify(
                &key,
                Role::Device,
                &origin,
                &owner,
                &id,
                1,
                fintether_protocol::envelope::now_ms(),
            )?;
            let count = match &hello.envelope.payload {
                EnvelopePayload::Hello(v) => v.connection_count,
                _ => anyhow::bail!("hello"),
            };
            let nonce = hex::encode(rand::random::<[u8; 32]>());
            let now = fintether_protocol::envelope::now_ms();
            let mut out = copy_frame(&hello);
            out.role = Role::Gateway;
            out.signing_key_id = Some(signer.signing_key_id().into());
            out.envelope.call_id = nonce.clone();
            out.envelope.payload =
                EnvelopePayload::AuthChallenge(fintether_protocol::auth::DeviceAuthChallenge {
                    v: 1,
                    device_id: id.clone(),
                    nonce: nonce.clone(),
                    connection_count: count,
                    issued_unix_ms: now,
                    expires_unix_ms: now + 10000,
                });
            gateway_send(&mut ws, signer.as_ref(), copy_frame(&out)).await?;
            let proof = peer_frame(&mut ws).await?;
            proof.verify(
                &key,
                Role::Device,
                &origin,
                &owner,
                &id,
                2,
                fintether_protocol::envelope::now_ms(),
            )?;
            out.envelope.seq = 2;
            out.envelope.payload =
                EnvelopePayload::Welcome(fintether_protocol::hello::DeviceWelcome {
                    gateway_keys: signer.current_public_roster(&owner.tenant_id)?,
                    v: 1,
                    device_id: id.clone(),
                    gateway_public_key: signer.public_key_hex(),
                    heartbeat_interval_secs: 30,
                    server_time_unix_ms: now,
                    session_nonce: nonce.clone(),
                    enrolled_user_id: None,
                });
            gateway_send(&mut ws, signer.as_ref(), copy_frame(&out)).await?;
            let args = fintether_protocol::owner_read::ReadArguments {
                path: "effect.txt".into(),
                content: Some("FORBIDDEN_CANCEL_WIRE_EFFECT".into()),
                ..Default::default()
            };
            let call = ReadCall {
                call_id: uuid::Uuid::new_v4().to_string(),
                client_id: "https://wire-client.example/doc".into(),
                grant_id: "explicit-wire-grant".into(),
                device_id: id.clone(),
                tool: "fs_write".into(),
                args_digest: ReadCall::args_digest(&args)?,
                arguments: args,
                intent: ToolIntent::Write,
                expires_at: fintether_protocol::envelope::now_ms() + 10000,
            };
            gateway_send(
                &mut ws,
                signer.as_ref(),
                decision_frame(
                    &out,
                    3,
                    "owner/read",
                    &call.call_id,
                    serde_json::to_value(&call)?,
                ),
            )
            .await?;
            let paused = decision_reply(&mut ws, (&key, &origin, &owner, &id), 3, &call)
                .await?
                .approval
                .ok_or_else(|| anyhow::anyhow!("actual pause required"))?;
            let decision = ApprovalDecision::from_needs(
                &paused,
                "approve",
                fintether_protocol::envelope::now_ms(),
            );
            gateway_send(
                &mut ws,
                signer.as_ref(),
                decision_frame(
                    &out,
                    4,
                    "owner/approval_decision",
                    &call.call_id,
                    serde_json::json!({"call":call,"decision":decision}),
                ),
            )
            .await?;
            barrier(&mut control, "before_claim").await?;
            control.get_mut().write_all(b"G").await?;
            barrier(&mut control, "after_claim").await?;
            anyhow::ensure!(
                !target.join("effect.txt").exists(),
                "no effect before hostile cancel"
            );
            let mut params = serde_json::to_value(CancelCall::for_call(&call)?)?;
            if matches!(
                mode,
                "call_id" | "client_id" | "grant_id" | "device_id" | "request_digest"
            ) {
                params[mode] = serde_json::json!("different");
            }
            let mut cancel = decision_frame(&out, 5, "owner/cancel_call", &call.call_id, params);
            match mode {
                "operation" => {
                    if let EnvelopePayload::Mcp(m) = &mut cancel.envelope.payload {
                        m.id = Some(serde_json::json!("wrong-operation"));
                    }
                }
                "session" => cancel.envelope.call_id = "old-session".into(),
                "sequence" => cancel.envelope.seq = 4,
                "signing-key" => cancel.signing_key_id = Some("wrong-signing-key".into()),
                "owner" => cancel.owner.subject = "different-owner".into(),
                _ => {}
            }
            cancel.envelope.ts_unix_ms = fintether_protocol::envelope::now_ms();
            cancel.signature = hex::encode(
                signer
                    .sign(&cancel.signing_bytes()?, signer.signing_key_id())
                    .await?
                    .to_bytes(),
            );
            if mode == "signature" {
                cancel.signature = "00".repeat(64);
            }
            let bytes = serde_json::to_string(&cancel)?;
            ws.send(tokio_tungstenite::tungstenite::Message::Text(bytes.clone()))
                .await?;
            if mode == "valid-then-replay" {
                let result =
                    decision_reply(&mut ws, (&key, &origin, &owner, &id), 4, &call).await?;
                anyhow::ensure!(
                    result.result.is_none() && result.error_code.as_deref() == Some("cancelled"),
                    "scoped cancel terminal required"
                );
                // Exact bytes/signature/counter replay, NOT a re-signed fresh envelope.
                ws.send(tokio_tungstenite::tungstenite::Message::Text(bytes))
                    .await?;
            }
            let closed = tokio::time::timeout(Duration::from_secs(3), ws.next()).await?;
            anyhow::ensure!(
                !matches!(
                    closed,
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Text(_)))
                ),
                "hostile/replayed cancel must not produce data"
            );
            Ok::<_, anyhow::Error>(())
        });
        let binary = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
            .join("debug/fintetherd-cancel-fixture");
        let mut command = tokio::process::Command::new(binary);
        command
            .arg("connect")
            .arg("--data-dir")
            .arg(&dir)
            .arg("--read-root")
            .arg(&root)
            .arg("--write-root")
            .arg(&root)
            .arg("--policy-file")
            .arg(&policy)
            .arg("--test-execution-control-fd")
            .arg(fd.to_string())
            .env("FINTETHER_TLS_CA_FILE", f.dir.path().join("cert.pem"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        drop(inherited);
        let pid = child.id().unwrap();
        eprintln!("OWN_RESOURCE cancel hostile pid={pid} case={mode}");
        let outcome = tokio::time::timeout(Duration::from_secs(10), peer).await;
        if child.try_wait().unwrap().is_none() {
            child.kill().await.unwrap();
        }
        let output = child.wait_with_output().await.unwrap();
        eprintln!("OWN_RESOURCE reaped cancel hostile pid={pid}");
        let verified = async {
            outcome???;
            check(!root.join("effect.txt").exists(), &mut checks)?;
            let history = std::fs::read_to_string(dir.join("execution-ledger/history.jsonl"))?;
            let rows: Vec<serde_json::Value> = history
                .lines()
                .filter(|l| l.starts_with('{'))
                .map(serde_json::from_str)
                .collect::<Result<_, _>>()?;
            check(
                rows.len() == if mode == "valid-then-replay" { 2 } else { 1 },
                &mut checks,
            )?;
            check(
                rows[0]["kind"] == "started"
                    && (mode != "valid-then-replay"
                        || (rows[1]["kind"] == "finished" && rows[1]["outcome"] == false)),
                &mut checks,
            )?;
            let audit = dir.join("owner-wss-audit/events.jsonl");
            let events = std::fs::read_to_string(&audit)?;
            check(
                !events.contains("FORBIDDEN_CANCEL_WIRE_EFFECT")
                    && !events.contains("\"tool_call\"")
                    && fintether_audit::verify_chain(&audit)?.ok,
                &mut checks,
            )?;
            check(
                std::fs::read(dir.join("pairing.json"))? == original_pins,
                &mut checks,
            )?;
            check(
                !String::from_utf8_lossy(&output.stdout).contains("FORBIDDEN_CANCEL_WIRE_EFFECT")
                    && !String::from_utf8_lossy(&output.stderr)
                        .contains("FORBIDDEN_CANCEL_WIRE_EFFECT"),
                &mut checks,
            )?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        f.stop().await;
        assert!(verified.is_ok(), "cancel wire {mode}: {verified:?}");
    }
    eprintln!("PASS12 actual daemon DEBUG-held scoped-cancel binding/transport/exact replay negatives: {checks} independent file/ledger/audit/pins/output checks; zero writes, bad frames leave uncertain ledger, no retry");
}

/// R-1 executing half: revoke the grant while `ftest_sleep` is running after
/// approval. Best-effort cancel; the agent must not receive the sleep result.
#[tokio::test]
async fn r1_revoke_during_executing_ftest_sleep() -> anyhow::Result<()> {
    let f = Fixture::new().await;
    let dir = f.dir.path().join("r1-exec");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.join("root");
    std::fs::create_dir(&root).unwrap();
    let policy = dir.join("policy.json");
    std::fs::write(
        &policy,
        br#"{"default":"deny","tiers":{"read":"prompt","write":"prompt"}}"#,
    )
    .unwrap();
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(dir.join("device.key"), f.key.to_bytes()).unwrap();
    std::fs::set_permissions(
        dir.join("device.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fintether_agent::pairing_state::PairingPins::new(
        f.app.origin.clone(),
        f.id.clone(),
        hex::encode(f.key.verifying_key().as_bytes()),
        f.owner.clone(),
        f.app.signer.public_key_hex(),
        f.token.clone(),
        f.app.clock.now() * 1000,
    )
    .unwrap()
    .publish_new(dir.join("pairing.json"))
    .unwrap();
    let target = std::path::PathBuf::from(
        std::env::var_os("CARGO_TARGET_DIR").expect("explicit local target directory required"),
    );
    let sleep = target.join("debug/ftest_sleep");
    anyhow::ensure!(
        sleep.is_file(),
        "build ftest_sleep first (cargo build -p fintether-testkit --bin ftest_sleep)"
    );
    let exe = sleep.to_string_lossy().replace('\\', "\\\\");
    let tools = dir.join("tools.toml");
    std::fs::write(
        &tools,
        format!(
            r#"
[[tools]]
name = "slow-sleep"
description = "sleep"
kind = "command"
intent = "write"
long_running = true
command = "{exe}"
args_template = ["20"]
timeout_secs = 30
max_output_bytes = 65536
"#
        ),
    )
    .unwrap();
    std::fs::set_permissions(&tools, std::fs::Permissions::from_mode(0o600)).unwrap();
    let binary = target.join("debug/fintetherd");
    anyhow::ensure!(binary.is_file(), "build fintetherd first");
    let mut child = tokio::process::Command::new(&binary)
        .arg("connect")
        .arg("--data-dir")
        .arg(&dir)
        .arg("--read-root")
        .arg(&root)
        .arg("--write-root")
        .arg(&root)
        .arg("--policy-file")
        .arg(&policy)
        .arg("--tools-file")
        .arg(&tools)
        .env("FINTETHER_TLS_CA_FILE", f.dir.path().join("cert.pem"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn fintetherd");
    let pid = child.id().unwrap();
    eprintln!("OWN_RESOURCE started r1 executing-sleep daemon pid={pid}");
    let outcome = async {
        tokio::time::timeout(Duration::from_secs(15), async {
            while !f.app.read_channels.lock().contains_key(&f.id) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        let access = access_scope(&f, "slow-sleep");
        let (status, body) = http_rpc(
            &f,
            &access,
            serde_json::json!({"jsonrpc":"2.0","id":"r1-sleep","method":"tools/call","params":{"name":"call_device_tool","arguments":{"device_id":f.id,"tool":"slow-sleep","intent":"write","args":{}}}}),
        )
        .await??;
        anyhow::ensure!(status == 200 && !body.contains("slept "), "pause must not return sleep output");
        let grant = f.app.pairing_store.lock().list_grants(&f.owner)?[0]
            .grant_id
            .clone();
        let value: serde_json::Value = serde_json::from_str(&body)?;
        let text = value["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("paused content required"))?;
        let paused: serde_json::Value = serde_json::from_str(text)?;
        let request = paused["request_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("paused request required"))?
            .to_string();
        let record = f.app.pairing_store.lock().approval_detail(
            &f.owner,
            &request,
            f.app.clock.now() * 1000,
        )?;
        anyhow::ensure!(record.state == "pending", "must pause before execute");
        let record = f.app.pairing_store.lock().decide_approval(
            &f.owner,
            &request,
            &record.needs.args_digest,
            "approve",
            f.app.signer.signing_key_id(),
            f.app.clock.now() * 1000,
        )?;
        f.app.owner_audit.approval(&record)?;
        let app = f.app.clone();
        let continuation =
            tokio::spawn(async move { crate::owner_web::signed_read::continue_approval(&app, &record).await });
        // Wait until the long-running call has been accepted and the sleep is running.
        let mut accepted = String::new();
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let (status, body) = http_rpc(
                    &f,
                    &access,
                    serde_json::json!({"jsonrpc":"2.0","id":"r1-accepted","method":"tools/call","params":{"name":"get_task","arguments":{"request_id":request}}}),
                )
                .await??;
                anyhow::ensure!(status == 200, "grant must still be live while executing");
                accepted = body;
                if accepted.contains("accepted") || accepted.contains("running") {
                    break;
                }
                if accepted.contains("slept ") {
                    anyhow::bail!("sleep finished before revoke");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        anyhow::ensure!(!accepted.contains("slept "), "must revoke before completion");
        let now = f.app.clock.now() * 1000;
        f.app
            .pairing_store
            .lock()
            .revoke_grant(&f.owner, &grant, now)?;
        let audit = dir.join("owner-wss-audit/events.jsonl");
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let text = std::fs::read_to_string(&audit).unwrap_or_default();
                if text.contains("execution_cancelled") || text.contains("cancel_received") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("executing revoke did not cancel"))?;
        // continue_approval may already have returned Ok(true) for the
        // long-running `accepted` ack, which is not the sleep result.
        let _ = tokio::time::timeout(Duration::from_secs(15), continuation).await;
        let (status, body) = http_rpc(
            &f,
            &access,
            serde_json::json!({"jsonrpc":"2.0","id":"r1-revoked","method":"tools/call","params":{"name":"get_task","arguments":{"request_id":request}}}),
        )
        .await??;
        anyhow::ensure!(
            status == 401 && !body.contains("slept "),
            "revoked executing call must not return sleep output to the agent"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill().await;
    }
    let _ = child.wait().await;
    eprintln!("OWN_RESOURCE stopped r1 executing-sleep daemon pid={pid}");
    outcome?;
    eprintln!("PASS r1_revoke_during_executing_ftest_sleep");
    Ok(())
}
