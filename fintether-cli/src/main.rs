mod spki;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use fintether_protocol::envelope::now_ms;
use fintether_protocol::task::TaskScope;
use fintether_protocol::tool::ToolIntent;
use fintether_protocol::EnrollRequest;
use serde_json::json;

fn http_client() -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder();
    if let Ok(path) = std::env::var("FINTETHER_TLS_CA_FILE") {
        let pem = std::fs::read(path)?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
    }
    Ok(builder.build()?)
}

fn apply_admin_auth(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    if let Ok(token) = std::env::var("FINTETHER_ADMIN_TOKEN") {
        if !token.is_empty() {
            return req.header("Authorization", format!("Bearer {}", token.trim()));
        }
    }
    req
}

#[derive(Parser)]
#[command(
    name = "fintether-cli",
    about = "Cloud-side FinTether operator CLI (dev/test)"
)]
struct Args {
    #[arg(long, env = "FINTETHER_HTTP", default_value = "http://127.0.0.1:8788")]
    http_base: String,
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum DeviceCommands {
    Rename {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        display_name: String,
    },
}

#[derive(Subcommand)]
enum Commands {
    MintCode {
        #[arg(long, default_value = "dev-user")]
        user_id: String,
    },
    Enroll {
        #[arg(long)]
        code: String,
        #[arg(long)]
        public_key_hex: String,
        #[arg(long, default_value = "dev-user")]
        user_id: String,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long, default_value = "desktop")]
        platform: String,
    },
    Device {
        #[command(subcommand)]
        cmd: DeviceCommands,
    },
    ListOnline {
        #[arg(long)]
        user_id: Option<String>,
    },
    ListDevices {
        #[arg(long)]
        user_id: Option<String>,
    },
    CallTool {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        user_id: String,
        #[arg(long, default_value = "surface_info")]
        tool: String,
        #[arg(long)]
        call_id: Option<String>,
        #[arg(long, default_value = "read")]
        intent: String,
    },
    DelegateTask {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        user_id: String,
        #[arg(long, default_value = "local-bot")]
        bot: String,
        #[arg(long)]
        goal: String,
        #[arg(long)]
        call_id: Option<String>,
    },
    GetTask {
        #[arg(long)]
        call_id: String,
        #[arg(long)]
        device_id: String,
        #[arg(long, default_value = "dev-user")]
        user_id: String,
    },
    RevokeDevice {
        #[arg(long)]
        device_id: String,
    },
    PubkeyFromKey {
        #[arg(long)]
        key_file: PathBuf,
    },
    GenKey {
        #[arg(long)]
        key_file: PathBuf,
    },
    AuditVerify {
        #[arg(long)]
        audit_log: PathBuf,
    },
    SpkiPin {
        #[arg(long)]
        cert_file: PathBuf,
    },
}

fn local_only(cmd: &Commands) -> bool {
    matches!(
        cmd,
        Commands::GenKey { .. }
            | Commands::PubkeyFromKey { .. }
            | Commands::AuditVerify { .. }
            | Commands::SpkiPin { .. }
    )
}

fn assert_secure_admin_base(http_base: &str) -> anyhow::Result<()> {
    if std::env::var("FINTETHER_ALLOW_INSECURE_PLAINTEXT").as_deref() != Ok("1")
        && http_base.starts_with("http://")
    {
        anyhow::bail!(
            "refusing http:// admin base; use https or set FINTETHER_ALLOW_INSECURE_PLAINTEXT=1"
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let client = if local_only(&args.cmd) {
        None
    } else {
        assert_secure_admin_base(&args.http_base)?;
        Some(http_client()?)
    };
    let http = || client.as_ref().expect("http client for gateway command");

    match args.cmd {
        Commands::MintCode { user_id } => {
            let resp: serde_json::Value =
                apply_admin_auth(http().post(format!("{}/v1/enroll/mint", args.http_base)))
                    .json(&json!({ "user_id": user_id }))
                    .send()
                    .await?
                    .json()
                    .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Enroll {
            code,
            public_key_hex,
            user_id,
            display_name,
            platform,
        } => {
            let req = EnrollRequest {
                one_time_code: code,
                public_key_hex,
                user_id,
                platform,
                display_name,
            };
            let resp: serde_json::Value =
                apply_admin_auth(http().post(format!("{}/v1/enroll", args.http_base)))
                    .json(&req)
                    .send()
                    .await?
                    .json()
                    .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Device { cmd } => match cmd {
            DeviceCommands::Rename {
                user_id,
                device_id,
                display_name,
            } => {
                let http_resp =
                    apply_admin_auth(http().post(format!("{}/v1/devices/rename", args.http_base)))
                        .json(&json!({
                            "user_id": user_id,
                            "device_id": device_id,
                            "display_name": display_name,
                        }))
                        .send()
                        .await?;
                if !http_resp.status().is_success() {
                    eprintln!("rename failed: {}", http_resp.status());
                    std::process::exit(1);
                }
                let resp: serde_json::Value = http_resp.json().await?;
                if resp.get("error").is_some() {
                    eprintln!("{}", serde_json::to_string_pretty(&resp)?);
                    std::process::exit(1);
                }
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::ListOnline { user_id } => {
            let u = user_id.unwrap_or_else(|| "dev-user".into());
            let url = format!("{}/v1/devices/online?user_id={}", args.http_base, u);
            let resp: serde_json::Value = apply_admin_auth(http().get(url))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::ListDevices { user_id } => {
            let u = user_id.unwrap_or_else(|| "dev-user".into());
            let url = format!("{}/v1/devices?user_id={}", args.http_base, u);
            let resp: serde_json::Value = apply_admin_auth(http().get(url))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::CallTool {
            device_id,
            user_id,
            tool,
            call_id,
            intent,
        } => {
            let call_id = call_id.unwrap_or_else(|| ulid::Ulid::new().to_string());
            let resp: serde_json::Value =
                apply_admin_auth(http().post(format!("{}/v1/tools/call", args.http_base)))
                    .json(&json!({
                        "device_id": device_id,
                        "user_id": user_id,
                        "tool": tool,
                        "call_id": call_id,
                        "intent": intent,
                        "arguments": {},
                    }))
                    .send()
                    .await?
                    .json()
                    .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::DelegateTask {
            device_id,
            user_id,
            bot,
            goal,
            call_id,
        } => {
            let call_id = call_id.unwrap_or_else(|| ulid::Ulid::new().to_string());
            let scope = TaskScope {
                mandate_id: None,
                ticket_id: None,
                intent_max: ToolIntent::Read,
                tools_allow: vec![bot.clone()],
                paths_allow: vec![],
                egress_allow: vec![],
            };
            let resp: serde_json::Value =
                apply_admin_auth(http().post(format!("{}/v1/tools/call", args.http_base)))
                    .json(&json!({
                        "device_id": device_id,
                        "user_id": user_id,
                        "tool": "delegate_task",
                        "call_id": call_id,
                        "intent": "read",
                        "arguments": {
                            "v": 1,
                            "call_id": call_id,
                            "bot": bot,
                            "goal": goal,
                            "scope": scope,
                            "deadline_unix_ms": now_ms() + 120_000,
                        }
                    }))
                    .send()
                    .await?
                    .json()
                    .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::GenKey { key_file } => {
            if let Some(parent) = key_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let signing = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
            #[cfg(unix)]
            {
                use std::fs::OpenOptions;
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&key_file)?;
                f.write_all(signing.to_bytes().as_slice())?;
            }
            #[cfg(not(unix))]
            {
                std::fs::write(&key_file, signing.to_bytes())?;
            }
            println!(
                "{}",
                serde_json::json!({
                    "key_file": key_file,
                    "public_key_hex": hex::encode(signing.verifying_key().as_bytes()),
                })
            );
        }
        Commands::PubkeyFromKey { key_file } => {
            let bytes = std::fs::read(key_file)?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("bad key"))?;
            let sk = SigningKey::from_bytes(&arr);
            println!("{}", hex::encode(sk.verifying_key().as_bytes()));
        }
        Commands::GetTask {
            call_id,
            device_id,
            user_id,
        } => {
            let url = format!(
                "{}/v1/tasks/{}?device_id={}&user_id={}",
                args.http_base, call_id, device_id, user_id
            );
            let resp: serde_json::Value = apply_admin_auth(http().get(url))
                .send()
                .await?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::RevokeDevice { device_id } => {
            let resp: serde_json::Value =
                apply_admin_auth(http().post(format!("{}/v1/devices/revoke", args.http_base)))
                    .json(&json!({ "device_id": device_id }))
                    .send()
                    .await?
                    .json()
                    .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::SpkiPin { cert_file } => {
            let pin = spki::spki_sha256_hex_from_pem_file(&cert_file)?;
            println!("{pin}");
        }
        Commands::AuditVerify { audit_log } => {
            let report = fintether_audit::verify_chain(&audit_log)?;
            if report.ok {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "records": report.records,
                        "path": audit_log,
                    })
                );
            } else {
                anyhow::bail!(
                    "audit verify failed after {} records: {}",
                    report.records,
                    report.first_error.unwrap_or_default()
                );
            }
        }
    }

    Ok(())
}
