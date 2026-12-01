#![allow(clippy::too_many_lines)]

use std::sync::Arc;

#[path = "harness/auth_tests.rs"]
mod auth_tests;
#[path = "harness/bin_util.rs"]
mod bin_util;
#[path = "harness/fixes_tests.rs"]
mod fixes_tests;
mod harness;

use harness::TestEnv;
use std::time::Duration;

use fintether_agent::hosts::ApprovalDecision;
use fintether_agent::policy::StaticAllowlist;
use fintether_agent::{Agent, AgentConfig, AgentHosts};
use fintether_protocol::envelope::now_ms;
use fintether_protocol::task::TaskScope;
use fintether_protocol::tool::ToolIntent;
use fintether_testkit::{EchoToolProvider, FakeBotRunner, JsonlAudit, ProgrammableApproval};
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn enroll_and_reconnect() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let online = env.list_online().await?;
        assert!(online.contains(&env.device_id));
        env.shutdown_agent().await;
        env.spawn_agent(2).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(env.list_online().await?.contains(&env.device_id));
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn read_tool_round_trip() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let result = env
            .call_tool("surface_info", "read", json!({}), None)
            .await?;
        assert!(result.get("result").is_some());
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn replayed_call_id_is_idempotent() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let call_id = ulid::Ulid::new().to_string();
        let a = env
            .call_tool("surface_info", "read", json!({}), Some(call_id.clone()))
            .await?;
        let b = env
            .call_tool("surface_info", "read", json!({}), Some(call_id.clone()))
            .await?;
        assert_eq!(a, b);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_reject() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let env = TestEnv::start().await?;
        let result = env
            .call_tool("surface_info", "read", json!({}), None)
            .await?;
        assert!(result.get("error").is_some());
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn heartbeat_timeout_marks_offline() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(env.list_online().await?.contains(&env.device_id));
        // Agent heartbeats every 30s; presence TTL is 800ms in tests.
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(!env.list_online().await?.contains(&env.device_id));
        let result = env
            .call_tool("surface_info", "read", json!({}), None)
            .await?;
        assert!(result.get("error").is_some());
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn approval_denied_for_write() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start_with_approval(ApprovalDecision::Denied).await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let result = env.call_tool("fs_write", "write", json!({}), None).await?;
        let inner = result["result"].clone();
        assert_eq!(inner["error_code"], "approval_denied");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn destructive_requires_device_confirm() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start_with_approval(ApprovalDecision::Denied).await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let result = env
            .call_tool("fs_delete", "destructive", json!({}), None)
            .await?;
        let inner = result["result"].clone();
        assert_eq!(inner["error_code"], "destructive_requires_confirm");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn out_of_allowlist_rejected() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start_with_allowlist(vec!["surface_info".into()]).await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let result = env.call_tool("fs_read", "read", json!({}), None).await?;
        let inner = result["result"].clone();
        assert_eq!(inner["error_code"], "out_of_allowlist");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_task_delegate() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let call_id = ulid::Ulid::new().to_string();
        let scope = TaskScope {
            mandate_id: None,
            ticket_id: None,
            intent_max: ToolIntent::Read,
            tools_allow: vec!["local-bot".into()],
            paths_allow: vec![],
            egress_allow: vec![],
        };
        let resp = env
            .call_tool(
                "delegate_task",
                "read",
                json!({
                    "v": 1,
                    "call_id": call_id,
                    "bot": "local-bot",
                    "goal": "test",
                    "scope": scope,
                    "deadline_unix_ms": now_ms() - 1,
                }),
                Some(call_id.clone()),
            )
            .await?;
        assert!(resp.get("result").is_some());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let task = env.get_task(&call_id).await?;
        assert_eq!(task["status"], "timed_out");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn delegate_task_async_result() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let call_id = ulid::Ulid::new().to_string();
        let scope = TaskScope {
            mandate_id: None,
            ticket_id: None,
            intent_max: ToolIntent::Read,
            tools_allow: vec!["local-bot".into()],
            paths_allow: vec![],
            egress_allow: vec![],
        };
        let accepted = env
            .call_tool(
                "delegate_task",
                "read",
                json!({
                    "v": 1,
                    "call_id": call_id,
                    "bot": "local-bot",
                    "goal": "demo",
                    "scope": scope,
                    "deadline_unix_ms": now_ms() + 60_000,
                }),
                Some(call_id.clone()),
            )
            .await?;
        assert_eq!(accepted["result"]["status"], "accepted");
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let task = env.get_task(&call_id).await?;
            if task.get("status") == Some(&json!("succeeded")) {
                return Ok(());
            }
        }
        anyhow::bail!("task did not complete");
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn copied_key_second_connection_rejected() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        // second connection with stale count should fail on server
        let key = env.device_key.clone();
        let token = env.device_token.clone();
        let tools = Arc::new(EchoToolProvider::sample_read_tools());
        let hosts = AgentHosts {
            tools,
            bots: Some(Arc::new(FakeBotRunner {
                outcome: fintether_protocol::task::TaskStatus::Succeeded,
            })),
            delegate: None,
            approval: Arc::new(ProgrammableApproval::always(ApprovalDecision::Approved)),
            keys: Arc::new(key),
            audit: Arc::new(JsonlAudit::new(env.tempdir.path().join("audit2.jsonl"))),
            policy: Some(Arc::new(StaticAllowlist {
                tools: vec!["*".into()],
                version: None,
            })),
            policy_change: None,
            approval_detail: None,
        };
        let config = AgentConfig {
            gateway_url: format!("ws://{}", env.ws_addr),
            device_token: token,
            connection_count: 0,
            gateway_public_key: None,
            heartbeat_interval: Duration::from_secs(30),
        };
        let transport = Arc::new(fintether_agent::transport::WssTransport::default());
        let handle = Agent::run_with_transport(config, hosts, transport).await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let events = env.notifier_events();
        assert!(
            events
                .iter()
                .any(|e| e.contains("duplicate_session") && e.contains("owner=test-user")),
            "expected owner duplicate_session notifier for test-user, got {events:?}"
        );
        let _ = handle.shutdown.send(true);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_after_network_drop() -> anyhow::Result<()> {
    bin_util::with_e2e_timeout(async move {
        let mut env = TestEnv::start().await?;
        env.spawn_agent(1).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        env.shutdown_agent().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        env.spawn_agent(2).await?;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let result = env
            .call_tool("surface_info", "read", json!({}), None)
            .await?;
        assert!(result.get("result").is_some());
        Ok(())
    })
    .await
}
