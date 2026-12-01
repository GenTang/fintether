//! Explicit, transient unbound Bootstrap-proof prerequisite. Never persists pins.
use super::{bootstrap_ipc, private_identity, terminal, Cancellation};
use anyhow::{bail, ensure, Result};
use std::{ffi::OsString, io::IsTerminal, path::PathBuf, time::Duration};

pub(super) async fn run(values: Vec<OsString>) -> Result<()> {
    let dir: PathBuf = match values.as_slice() {
        [flag, path] if flag == "--data-dir" && !path.is_empty() => path.into(),
        _ => bail!("use bootstrap-proof --data-dir PATH; context is never accepted on argv"),
    };
    ensure!(
        std::io::stdin().is_terminal(),
        "unbound bootstrap context requires trusted local terminal confirmation"
    );
    for flag in [
        "FINTETHER_ALLOW_INSECURE_PLAINTEXT",
        "FINTETHER_ALLOW_UNPINNED_GATEWAY",
    ] {
        ensure!(
            std::env::var_os(flag).is_none(),
            "insecure escape flags are refused"
        );
    }
    bootstrap_ipc::ensure_unpaired(&dir)?;
    let cancel = Cancellation::new()?;
    println!("UNBOUND proof only: no enrollment, token or pin adoption. Verify the signed-in owner app and trusted HTTPS gateway/public pin first. This context expires in120s.");
    let raw = cancel
        .prompt("Bootstrap context JSON: ", false, 4096)
        .await?;
    let context: bootstrap_ipc::UnboundContext =
        serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("invalid bootstrap context"))?;
    context.validate()?;
    println!(
        "Gateway: {}\nPublic pin: {}\nOwner: {} / {} / {}\nMCP client: {}",
        super::inert(&context.gateway_origin),
        context.gateway_public_key,
        super::inert(&context.owner.tenant_id),
        super::inert(&context.owner.issuer),
        super::inert(&context.owner.subject),
        super::inert(&context.mcp_client_id)
    );
    if !super::yes(
        &cancel
            .prompt("Allow this exact bootstrap context? [y/N]: ", false, 8)
            .await?,
    ) {
        bail!("unbound bootstrap declined");
    }
    let _lock = private_identity::prepare(&dir)?;
    bootstrap_ipc::ensure_unpaired(&dir)?;
    let key = private_identity::load_or_generate(&dir)?;
    let _service = bootstrap_ipc::Service::start_unbound(&dir, &key.signing, context)?;
    println!(
        "Unbound public key: {}",
        hex::encode(key.signing.verifying_key().as_bytes())
    );
    println!(
        "Unbound device: {}",
        fintether_protocol::device_id_from_public(&key.signing.verifying_key())
    );
    println!("Unbound proof IPC ready");
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(120)) => {},
        _ = terminal::cancelled(cancel.receiver.clone()) => {},
    }
    Ok(())
}
