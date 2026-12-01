//! AC-2: ≥10k hostile signed `approval_decision` frames, 0 executions, audited rejections.
//! Per-field drop / alter / swap-from-another-pending on the real gateway→device WSS path
//! (`owner_web::a17_wire_fault`). Envelope replay remains on the finite `wss_decisions` peer.

use super::{
    assert_not_executed, in_world, random_content,
    world::{expect, Submitted, World},
};
use crate::owner_web::a17_wire_fault::{ActiveFault, DecisionField, FaultGuard, MutationKind};
use anyhow::{ensure, Context, Result};
use fintether_protocol::owner_read::{ApprovalDecision, NeedsApproval};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, path::PathBuf, time::Instant};

const CHECKPOINT_ENV: &str = "FINTETHER_AC2_CHECKPOINT";

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    seed: u64,
    completed: u64,
    target: u64,
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn read_checkpoint(seed: u64, target: u64) -> u64 {
    let Some(path) = std::env::var(CHECKPOINT_ENV).ok().map(PathBuf::from) else {
        return 0;
    };
    let Ok(bytes) = fs::read(&path) else {
        return 0;
    };
    let Ok(saved) = serde_json::from_slice::<Checkpoint>(&bytes) else {
        return 0;
    };
    if saved.seed == seed && saved.target == target {
        saved.completed
    } else {
        0
    }
}

fn write_checkpoint(seed: u64, completed: u64, target: u64) {
    let Some(path) = std::env::var(CHECKPOINT_ENV).ok().map(PathBuf::from) else {
        return;
    };
    let body = Checkpoint {
        seed,
        completed,
        target,
    };
    if let Ok(text) = serde_json::to_string(&body) {
        let _ = fs::write(path, text);
    }
}

fn needs_from_detail(detail: &Value) -> Result<NeedsApproval> {
    serde_json::from_value(detail["needs"].clone()).context("approval needs")
}

fn decision_json(needs: &NeedsApproval, at_ms: i64) -> Value {
    serde_json::to_value(ApprovalDecision::from_needs(needs, "approve", at_ms)).expect("decision")
}

async fn run_frame(
    world: &mut World,
    frame: u64,
    kind: MutationKind,
    field: DecisionField,
) -> Result<()> {
    world.ensure_daemon_session().await?;
    let content = random_content();
    let primary_name = format!("ac2-{frame}.txt");
    let call = world.submit_write(&primary_name, &content).await?;

    let swap_cleanup = if kind == MutationKind::Swap {
        let other = format!("ac2-swap-{frame}.txt");
        let second = world.submit_write(&other, &content).await?;
        let detail = world.detail(&second).await?;
        let needs = needs_from_detail(&detail)?;
        let swap_source = Some(decision_json(&needs, world.clock.now_ms()));
        (swap_source, Some(second))
    } else {
        (None, None)
    };
    let (swap_source, swap_cleanup) = swap_cleanup;

    let _guard = FaultGuard::install(ActiveFault {
        kind,
        field,
        swap_source,
    });

    expect(
        world.decide(&call, "approve").await?,
        200,
        "owner approve dispatch",
    )?;
    let detail = world
        .settled(&call, &["pending", "approved", "executing"])
        .await?;
    ensure!(
        detail["state"] == "denied" || detail["state"] == "failed",
        "AC-2 frame {frame}: expected terminal refusal, got {detail}"
    );
    assert_not_executed(world, &call)?;
    assert_audited(world, &call, frame, kind, field)?;
    if let Some(extra) = swap_cleanup {
        expect(
            world.decide(&extra, "deny").await?,
            200,
            "cleanup swap pause",
        )?;
    }
    Ok(())
}

fn assert_audited(
    world: &mut World,
    call: &Submitted,
    frame: u64,
    kind: MutationKind,
    field: DecisionField,
) -> Result<()> {
    let daemon = world.daemon_events()?;
    let gateway = world.gateway_events()?;
    let audited = daemon.iter().any(|e| {
        e["kind"] == "approval_decision"
            && e["payload"]["call_id"] == call.call
            && e["payload"]["args_digest"] == call.digest
            && e["payload"]["result"] != "approved"
    }) || daemon.iter().any(|e| e["kind"] == "approval_rejected");
    ensure!(
        audited,
        "AC-2 frame {frame} ({kind:?} {:?}): missing daemon audit for refusal",
        field
    );
    ensure!(
        gateway
            .iter()
            .any(|e| e["kind"] == "approval" && e["payload"]["request_id"] == call.request),
        "AC-2 frame {frame}: missing gateway approval audit"
    );
    Ok(())
}

mod fault {
    pub(super) use crate::owner_web::a17_wire_fault::{catalog_entry, catalog_len};
}

fn catalog_index(seed: u64, frame: u64) -> usize {
    let mix = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(frame);
    (mix as usize) % fault::catalog_len()
}

async fn run_volume(seed: u64, target: usize) -> Result<()> {
    let start = read_checkpoint(seed, target as u64);
    let began = Instant::now();
    in_world(false, move |mut world, _| async move {
        for frame in start..target as u64 {
            let index = catalog_index(seed, frame);
            let (kind, field) = fault::catalog_entry(index);
            run_frame(&mut world, frame, kind, field)
                .await
                .with_context(|| format!("AC-2 frame {frame} (catalog {index})"))?;
            write_checkpoint(seed, frame + 1, target as u64);
        }
        Ok(world)
    })
    .await?;
    eprintln!(
        "AC-2 decision fuzz: seed={seed} frames={target} resume_from={start} elapsed={}s",
        began.elapsed().as_secs()
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn ac2_decision_fuzz_smoke() -> Result<()> {
    let n = env_usize("FINTETHER_AC2_FRAMES", fault::catalog_len().max(28));
    let seed = env_u64("FINTETHER_AC2_SEED", 0xAC20BEE5);
    run_volume(seed, n).await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "AC-2 acceptance volume (#31); e.g. FINTETHER_AC2_FRAMES=10000 cargo test -p fintether-server --lib ac2_decision_fuzz_acceptance -- --ignored --exact"]
async fn ac2_decision_fuzz_acceptance() -> Result<()> {
    let n = env_usize("FINTETHER_AC2_FRAMES", 10_000);
    let seed = env_u64("FINTETHER_AC2_SEED", 0xAC20BEE5);
    run_volume(seed, n).await
}
