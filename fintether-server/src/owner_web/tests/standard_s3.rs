//! S-3: after a real owner login and device pairing, scan the separate
//! gateway and daemon processes (Linux `/proc/<pid>/{cmdline,environ}`,
//! macOS `KERN_PROCARGS2` — never `ps` or `vmmap`) plus their logs, audit,
//! stdout and stderr for pairing codes, device tokens, session cookies,
//! passwords, and key proofs. Reports match counts only; never prints
//! secrets, command lines, or environment.
use ed25519_dalek::SigningKey;
use fintether_protocol::{
    daemon_version::DaemonBuild,
    pairing::{
        pairing_code_hash, sign_key_proof, KeyProofPayload, KeyProofPurpose, PairConfirmRequest,
        PairEnrollRequest, PairPlatform,
    },
};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn hidden(body: &str, name: &str) -> anyhow::Result<String> {
    let needle = format!("name=\"{name}\" value=\"");
    let start = body
        .find(&needle)
        .ok_or_else(|| anyhow::anyhow!("missing form field"))?;
    let rest = &body[start + needle.len()..];
    let end = rest
        .find('"')
        .ok_or_else(|| anyhow::anyhow!("unterminated form field"))?;
    Ok(rest[..end].to_string())
}

fn header_cookie(headers: &str, name: &str) -> anyhow::Result<String> {
    let prefix = format!("{name}=");
    for line in headers.lines() {
        let line = line.trim();
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("set-cookie:") {
            let v = line.split_once(':').map(|s| s.1.trim()).unwrap_or("");
            if v.starts_with(&prefix) {
                return Ok(v.split(';').next().unwrap_or(v).to_string());
            }
        }
    }
    anyhow::bail!("missing cookie")
}

fn cookie_value(cookie: &str) -> &str {
    cookie.split_once('=').map(|(_, v)| v).unwrap_or(cookie)
}

async fn raw_http(
    tls: Option<std::sync::Arc<rustls::ClientConfig>>,
    addr: std::net::SocketAddr,
    host: &str,
    request: &str,
) -> anyhow::Result<(u16, String, String)> {
    let stream = TcpStream::connect(addr).await?;
    if let Some(config) = tls {
        let connector = tokio_rustls::TlsConnector::from(config);
        let mut stream = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost")?,
                stream,
            )
            .await?;
        stream.write_all(request.as_bytes()).await?;
        let mut data = Vec::new();
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            stream.take(1 << 20).read_to_end(&mut data),
        )
        .await?;
        parse_http(&data, host)
    } else {
        let mut stream = stream;
        stream.write_all(request.as_bytes()).await?;
        let mut data = Vec::new();
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            stream.take(1 << 20).read_to_end(&mut data),
        )
        .await?;
        parse_http(&data, host)
    }
}

fn parse_http(data: &[u8], _host: &str) -> anyhow::Result<(u16, String, String)> {
    let text = String::from_utf8_lossy(data);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("http status"))?;
    Ok((status, head.to_string(), body.to_string()))
}

fn request(
    method: &str,
    _addr: std::net::SocketAddr,
    host: &str,
    path: &str,
    origin: &str,
    cookie: &str,
    body: Option<&str>,
) -> String {
    let mut h = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nConnection: close\r\n"
    );
    if !cookie.is_empty() {
        h.push_str("Cookie: ");
        h.push_str(cookie);
        h.push_str("\r\n");
    }
    if let Some(body) = body {
        h.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        h.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    } else {
        h.push_str("\r\n");
    }
    h
}

fn json_request(
    method: &str,
    _addr: std::net::SocketAddr,
    host: &str,
    path: &str,
    origin: &str,
    body: &str,
) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn match_count(blobs: &[Vec<u8>], needles: &[Vec<u8>]) -> usize {
    needles
        .iter()
        .filter(|n| n.len() >= 16)
        .map(|n| {
            blobs
                .iter()
                .map(|b| b.windows(n.len()).filter(|w| *w == n.as_slice()).count())
                .sum::<usize>()
        })
        .sum()
}

fn process_blobs(pid: u32) -> std::io::Result<Vec<Vec<u8>>> {
    #[cfg(target_os = "linux")]
    {
        Ok(vec![
            std::fs::read(format!("/proc/{pid}/cmdline"))?,
            std::fs::read(format!("/proc/{pid}/environ"))?,
        ])
    }
    #[cfg(target_os = "macos")]
    {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as i32];
        let mut size = 0usize;
        unsafe {
            if libc::sysctl(
                mib.as_mut_ptr(),
                3,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let mut buf = vec![0u8; size.max(1)];
            if libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            buf.truncate(size);
            Ok(vec![buf])
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        Ok(Vec::new())
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn target_bin(name: &str) -> std::path::PathBuf {
    let mut p = std::path::PathBuf::from(
        std::env::var_os("CARGO_TARGET_DIR").expect("explicit local target directory required"),
    );
    p.push("debug");
    p.push(name);
    p
}

#[tokio::test]
async fn s3_separate_gateway_and_daemon_process_secret_scan() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let public_port = free_port();
    let setup_port = loop {
        let p = free_port();
        if p != public_port {
            break p;
        }
    };
    let ws_port = loop {
        let p = free_port();
        if p != public_port && p != setup_port {
            break p;
        }
    };
    let mcp_port = loop {
        let p = free_port();
        if p != public_port && p != setup_port && p != ws_port {
            break p;
        }
    };
    let public_addr: std::net::SocketAddr = format!("127.0.0.1:{public_port}").parse().unwrap();
    let setup_addr: std::net::SocketAddr = format!("127.0.0.1:{setup_port}").parse().unwrap();
    let origin = format!("https://localhost:{public_port}");
    let setup_origin = format!("http://127.0.0.1:{setup_port}");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let gw_log = dir.path().join("gateway.err");
    let gw_out = dir.path().join("gateway.out");
    let audit = dir.path().join("gateway-audit.jsonl");
    let gateway = target_bin("fintether-gateway");
    anyhow::ensure!(gateway.is_file(), "build fintether-gateway first");
    let mut gw = tokio::process::Command::new(&gateway);
    gw.arg("--owner-origin")
        .arg(&origin)
        .arg("--data-dir")
        .arg(&state)
        .arg("--http-bind")
        .arg(public_addr.to_string())
        .arg("--owner-setup-bind")
        .arg(setup_addr.to_string())
        .arg("--bind")
        .arg(format!("127.0.0.1:{ws_port}"))
        .arg("--mcp-bind")
        .arg(format!("127.0.0.1:{mcp_port}"))
        .arg("--tls-cert")
        .arg(&cert_path)
        .arg("--tls-key")
        .arg(&key_path)
        .arg("--audit-log")
        .arg(&audit)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("TMPDIR", std::env::temp_dir())
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(&gw_out).unwrap())
        .stderr(std::fs::File::create(&gw_log).unwrap())
        .kill_on_drop(true);
    let mut gw = gw.spawn().expect("spawn gateway");
    let gw_pid = gw.id().unwrap();
    eprintln!("OWN_RESOURCE started s3 gateway pid={gw_pid}");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let tls = std::sync::Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let outcome = async {
        let started = tokio::time::Instant::now();
        loop {
            let req = request(
                "GET",
                setup_addr,
                &format!("127.0.0.1:{setup_port}"),
                "/setup",
                &setup_origin,
                "",
                None,
            );
            if let Ok((status, _, _)) = raw_http(None, setup_addr, "127.0.0.1", &req).await {
                if status == 200 || status == 410 {
                    break;
                }
            }
            if started.elapsed() >= Duration::from_secs(20) {
                let exited = gw.try_wait().ok().flatten();
                let err_len = std::fs::metadata(&gw_log).map(|m| m.len()).unwrap_or(0);
                let out_len = std::fs::metadata(&gw_out).map(|m| m.len()).unwrap_or(0);
                anyhow::bail!(
                    "gateway startup timeout (exited={exited:?}, stderr_bytes={err_len}, stdout_bytes={out_len})"
                );
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let req = request(
            "GET",
            setup_addr,
            &format!("127.0.0.1:{setup_port}"),
            "/setup",
            &setup_origin,
            "",
            None,
        );
        let (status, _, page) = raw_http(None, setup_addr, "127.0.0.1", &req).await?;
        anyhow::ensure!(status == 200, "setup page");
        let password = hex::encode(rand::random::<[u8; 32]>());
        let form = format!(
            "challenge={}&csrf={}&password={}&confirm={}",
            hidden(&page, "challenge")?,
            hidden(&page, "csrf")?,
            password,
            password
        );
        let req = request(
            "POST",
            setup_addr,
            &format!("127.0.0.1:{setup_port}"),
            "/setup",
            &setup_origin,
            "",
            Some(&form),
        );
        let (status, _, _) = raw_http(None, setup_addr, "127.0.0.1", &req).await?;
        anyhow::ensure!(status == 201, "provision");
        let public_host = format!("localhost:{public_port}");
        let req = request(
            "GET",
            public_addr,
            &public_host,
            "/owner/login",
            &origin,
            "",
            None,
        );
        let (status, headers, page) = raw_http(Some(tls.clone()), public_addr, "localhost", &req).await?;
        anyhow::ensure!(status == 200, "login page");
        let pre = header_cookie(&headers, "__Host-ft_login")?;
        let form = format!(
            "csrf={}&password={}",
            hidden(&page, "csrf")?,
            password
        );
        let req = request(
            "POST",
            public_addr,
            &public_host,
            "/owner/login",
            &origin,
            &pre,
            Some(&form),
        );
        let (status, headers, _) =
            raw_http(Some(tls.clone()), public_addr, "localhost", &req).await?;
        anyhow::ensure!(status == 303, "TLS login");
        let auth = header_cookie(&headers, "__Host-ft_owner")?;
        let req = request(
            "GET",
            public_addr,
            &public_host,
            "/owner",
            &origin,
            &auth,
            None,
        );
        let (status, _, page) = raw_http(Some(tls.clone()), public_addr, "localhost", &req).await?;
        anyhow::ensure!(status == 200, "owner page");
        let csrf = hidden(&page, "csrf")?;
        let form = format!("csrf={csrf}");
        let req = request(
            "POST",
            public_addr,
            &public_host,
            "/v1/enroll/mint",
            &origin,
            &auth,
            Some(&form),
        );
        let (status, _, page) =
            raw_http(Some(tls.clone()), public_addr, "localhost", &req).await?;
        anyhow::ensure!(status == 200, "mint");
        let code = page
            .split("<strong>")
            .nth(1)
            .and_then(|s| s.split("</strong>").next())
            .ok_or_else(|| anyhow::anyhow!("minted pairing code missing"))?
            .to_string();
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let now = fintether_protocol::envelope::now_ms();
        let public_key = hex::encode(key.verifying_key().as_bytes());
        let payload = KeyProofPayload {
            purpose: KeyProofPurpose::Enroll,
            gateway_origin: origin.clone(),
            public_key_hex: public_key.clone(),
            binding: BTreeMap::from([(
                "code_hash".into(),
                pairing_code_hash(&code).unwrap(),
            )]),
            iat: now,
        };
        let enroll = PairEnrollRequest {
            daemon: Some(DaemonBuild::pairing_development()),
            one_time_code: code.clone(),
            public_key_hex: public_key.clone(),
            platform: PairPlatform::Desktop,
            display_name: None,
            device_key_proof: sign_key_proof(&key, &payload).unwrap(),
        };
        let body = serde_json::to_string(&enroll)?;
        let proof = enroll.device_key_proof.clone();
        let req = json_request(
            "POST",
            public_addr,
            &public_host,
            "/v1/enroll",
            &origin,
            &body,
        );
        let (status, _, page) =
            raw_http(Some(tls.clone()), public_addr, "localhost", &req).await?;
        anyhow::ensure!(status == 200, "enroll");
        let pending: serde_json::Value = serde_json::from_str(&page)?;
        let enrollment_id = pending["enrollment_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("enrollment_id"))?
            .to_string();
        let payload = KeyProofPayload {
            purpose: KeyProofPurpose::EnrollConfirm,
            gateway_origin: origin.clone(),
            public_key_hex: public_key.clone(),
            binding: BTreeMap::from([("enrollment_id".into(), enrollment_id.clone())]),
            iat: now,
        };
        let confirm = PairConfirmRequest {
            daemon: Some(DaemonBuild::pairing_development()),
            enrollment_id,
            device_key_proof: sign_key_proof(&key, &payload).unwrap(),
        };
        let body = serde_json::to_string(&confirm)?;
        let req = json_request(
            "POST",
            public_addr,
            &public_host,
            "/v1/enroll/confirm",
            &origin,
            &body,
        );
        let (status, _, page) =
            raw_http(Some(tls.clone()), public_addr, "localhost", &req).await?;
        anyhow::ensure!(status == 200, "confirm");
        let result: serde_json::Value = serde_json::from_str(&page)?;
        let device_id = result["device_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("device_id"))?
            .to_string();
        let device_token = result["device_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("device_token"))?
            .to_string();
        let owner: fintether_protocol::Principal = serde_json::from_value(result["owner"].clone())?;
        let gateway_public_key = result
            .get("gateway_public_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let dev = dir.path().join("device");
        std::fs::create_dir(&dev).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dev, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(dev.join("device.key"), key.to_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dev.join("device.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // If confirm did not echo the gateway pin, read it from the well-known roster after connect.
        let pin = if gateway_public_key.len() == 64 {
            gateway_public_key
        } else {
            // Fallback: the daemon needs the pin; fetch /.well-known/fintether-gateway-keys
            let req = request(
                "GET",
                public_addr,
                &public_host,
                "/.well-known/fintether-gateway-keys",
                &origin,
                "",
                None,
            );
            let (_, _, keys) = raw_http(Some(tls.clone()), public_addr, "localhost", &req).await?;
            let v: serde_json::Value = serde_json::from_str(&keys).unwrap_or(serde_json::json!({}));
            v.pointer("/keys/0/public_key")
                .and_then(|x| x.as_str())
                .or_else(|| v.get("public_key").and_then(|x| x.as_str()))
                .unwrap_or("")
                .to_string()
        };
        anyhow::ensure!(pin.len() == 64, "gateway pin");
        fintether_agent::pairing_state::PairingPins::new(
            origin.clone(),
            device_id,
            public_key,
            owner,
            pin,
            device_token.clone(),
            now,
        )
        .unwrap()
        .publish_new(dev.join("pairing.json"))
        .unwrap();
        let daemon = target_bin("fintetherd");
        anyhow::ensure!(daemon.is_file(), "build fintetherd first");
        let daemon_out = dir.path().join("daemon.out");
        let daemon_err = dir.path().join("daemon.err");
        let mut child = tokio::process::Command::new(&daemon)
            .arg("connect")
            .arg("--data-dir")
            .arg(&dev)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TMPDIR", std::env::temp_dir())
            .env("FINTETHER_TLS_CA_FILE", &cert_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::create(&daemon_out).unwrap())
            .stderr(std::fs::File::create(&daemon_err).unwrap())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn daemon");
        let daemon_pid = child.id().unwrap();
        eprintln!("OWN_RESOURCE started s3 daemon pid={daemon_pid}");
        let started = tokio::time::Instant::now();
        loop {
            let out = std::fs::read(&daemon_out).unwrap_or_default();
            if out
                .windows(b"Owner-authenticated WSS connected".len())
                .any(|w| w == b"Owner-authenticated WSS connected")
            {
                break;
            }
            anyhow::ensure!(
                started.elapsed() < Duration::from_secs(15),
                "daemon connect timeout"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let mut needles: Vec<Vec<u8>> = vec![
            password.as_bytes().to_vec(),
            cookie_value(&auth).as_bytes().to_vec(),
            cookie_value(&pre).as_bytes().to_vec(),
            code.as_bytes().to_vec(),
            device_token.as_bytes().to_vec(),
            proof.as_bytes().to_vec(),
        ];
        needles.retain(|n| n.len() >= 16);
        let mut blobs = process_blobs(gw_pid)?;
        blobs.extend(process_blobs(daemon_pid)?);
        for path in [&gw_out, &gw_log, &audit, &daemon_out, &daemon_err] {
            if let Ok(b) = std::fs::read(path) {
                blobs.push(b);
            }
        }
        let matches = match_count(&blobs, &needles);
        anyhow::ensure!(matches == 0, "secret matches in process/log scan: {matches}");
        let _ = child.kill().await;
        let _ = child.wait().await;
        eprintln!("OWN_RESOURCE stopped s3 daemon pid={daemon_pid}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let _ = gw.kill().await;
    let _ = gw.wait().await;
    eprintln!("OWN_RESOURCE stopped s3 gateway pid={gw_pid}");
    outcome?;
    eprintln!("PASS s3_separate_gateway_and_daemon_process_secret_scan");
    Ok(())
}
