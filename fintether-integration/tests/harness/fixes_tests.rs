use std::time::Duration;

use serde_json::json;

use super::TestEnv;

/// Wait until the device is listed online (the 300ms post-spawn sleep is tight under load).
async fn wait_online(env: &TestEnv) -> anyhow::Result<()> {
    for _ in 0..50 {
        if env.list_online().await?.contains(&env.device_id) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("device {} not online after spawn", env.device_id)
}

#[tokio::test(flavor = "multi_thread")]
pub async fn intent_mismatch_rejected_and_audited() -> anyhow::Result<()> {
    let mut env = TestEnv::start().await?;
    env.spawn_agent(1).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let result = env.call_tool("fs_delete", "read", json!({}), None).await?;
    let inner = &result["result"];
    assert_eq!(inner["error_code"], "intent_mismatch");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
pub async fn abrupt_disconnect_marks_offline_fast() -> anyhow::Result<()> {
    let mut env = TestEnv::start().await?;
    env.spawn_agent(1).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(env.list_online().await?.contains(&env.device_id));

    if let Some(handle) = env.take_agent_handle() {
        handle.join.abort();
    }
    let mut offline = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !env.list_online().await?.contains(&env.device_id) {
            offline = true;
            break;
        }
    }
    assert!(
        offline,
        "device should be marked offline after abrupt disconnect"
    );

    let result = env
        .call_tool("surface_info", "read", json!({}), None)
        .await?;
    assert_eq!(
        result.get("error").and_then(|v| v.as_str()),
        Some("device_offline")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
pub async fn restart_agent_same_count_after_clean_disconnect() -> anyhow::Result<()> {
    let mut env = TestEnv::start().await?;
    env.spawn_agent(1).await?;
    wait_online(&env).await?;
    env.shutdown_agent().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    env.spawn_agent(2).await?;
    wait_online(&env).await?;
    let result = env
        .call_tool("surface_info", "read", json!({}), None)
        .await?;
    assert!(result.get("result").and_then(|r| r.get("ok")) == Some(&json!(true)));
    Ok(())
}
