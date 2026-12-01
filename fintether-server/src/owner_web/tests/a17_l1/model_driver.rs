//! Seeded randomized sequences against a lightweight reference disposition.

use super::world::Submitted;
use super::{
    assert_executed_once, assert_not_executed, checkpoint, in_world, random_content, world::expect,
    World,
};
use anyhow::{bail, ensure, Context, Result};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::{
    fs,
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
enum Disposition {
    Pending,
    Succeeded,
    Denied,
    Expired,
    Cancelled,
}

#[derive(Clone, Debug)]
struct Track {
    call: Submitted,
    content: String,
    disposition: Disposition,
}

struct SequenceModel {
    tracks: Vec<Track>,
    partitioned: bool,
}

impl SequenceModel {
    fn pending(&self) -> impl Iterator<Item = &Track> {
        self.tracks
            .iter()
            .filter(|t| matches!(t.disposition, Disposition::Pending))
    }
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

fn begin_run(seed: u64, target: u64) -> Result<(u64, Option<std::path::PathBuf>)> {
    let Some(path) = checkpoint::checkpoint_path() else {
        return Ok((0, None));
    };
    let resume = checkpoint::resume_requested()?;
    if resume {
        let saved = checkpoint::load(&path, seed, target)?;
        return Ok((saved.completed, Some(path)));
    }
    if path.exists() {
        bail!(
            "refusing to overwrite A-17 checkpoint {}; set {}=1 to resume",
            path.display(),
            checkpoint::ENV_RESUME
        );
    }
    Ok((0, Some(path)))
}

#[derive(Clone)]
enum Action {
    Submit,
    Approve,
    Deny,
    ExpirePending,
    SmallTick,
    Disconnect,
    PartitionHeal,
    RestartDaemon,
}

fn pick_action(rng: &mut StdRng, model: &SequenceModel) -> Action {
    let pending = model
        .tracks
        .iter()
        .filter(|t| matches!(t.disposition, Disposition::Pending))
        .count();
    let weights: &[(Action, u32)] = if model.partitioned {
        &[(Action::PartitionHeal, 1)]
    } else if pending == 0 {
        &[
            (Action::Submit, 70),
            (Action::Disconnect, 10),
            (Action::PartitionHeal, 5),
            (Action::RestartDaemon, 10),
            (Action::SmallTick, 5),
        ]
    } else {
        &[
            (Action::Submit, 25),
            (Action::Approve, 30),
            (Action::Deny, 15),
            (Action::ExpirePending, 10),
            (Action::SmallTick, 5),
            (Action::Disconnect, 5),
            (Action::PartitionHeal, 5),
            (Action::RestartDaemon, 5),
        ]
    };
    let total: u32 = weights.iter().map(|(_, w)| w).sum();
    let mut pick = rng.gen_range(0..total);
    for (action, weight) in weights {
        if pick < *weight {
            return action.clone();
        }
        pick -= weight;
    }
    Action::Submit
}

async fn apply(
    action: Action,
    seq: u64,
    step: u32,
    world: &mut World,
    model: &mut SequenceModel,
    rng: &mut StdRng,
) -> Result<()> {
    match action {
        Action::Submit => {
            let name = format!("s{seq}-{step}.txt");
            let content = random_content();
            let call = world.submit_write(&name, &content).await?;
            model.tracks.push(Track {
                call,
                content,
                disposition: Disposition::Pending,
            });
        }
        Action::Approve => {
            let Some(idx) = model
                .tracks
                .iter()
                .position(|t| matches!(t.disposition, Disposition::Pending))
            else {
                return Ok(());
            };
            let track = &model.tracks[idx];
            expect(world.decide(&track.call, "approve").await?, 200, "approve")?;
            let detail = world
                .settled(&track.call, &["approved", "executing"])
                .await?;
            ensure!(detail["state"] == "succeeded", "approve did not succeed");
            ensure!(
                fs::read_to_string(&track.call.file)? == track.content,
                "wrong file content after approve"
            );
            assert_executed_once(world, &track.call)?;
            model.tracks[idx].disposition = Disposition::Succeeded;
        }
        Action::Deny => {
            let Some(idx) = model
                .tracks
                .iter()
                .position(|t| matches!(t.disposition, Disposition::Pending))
            else {
                return Ok(());
            };
            let call = model.tracks[idx].call.clone();
            expect(world.decide(&call, "deny").await?, 200, "deny")?;
            let detail = world.settled(&call, &["pending"]).await?;
            ensure!(detail["state"] == "denied", "deny did not settle");
            assert_not_executed(world, &call)?;
            model.tracks[idx].disposition = Disposition::Denied;
        }
        Action::ExpirePending => {
            let Some(idx) = model
                .tracks
                .iter()
                .position(|t| matches!(t.disposition, Disposition::Pending))
            else {
                return Ok(());
            };
            let call = &model.tracks[idx].call;
            let now = world.clock.now_ms();
            world.clock.advance(Duration::from_millis(
                (call.expires_at - now + 1_000).max(0) as u64,
            ));
            let detail = world.settled(call, &["pending"]).await?;
            ensure!(detail["state"] == "expired", "TTL did not expire");
            assert_not_executed(world, call)?;
            model.tracks[idx].disposition = Disposition::Expired;
        }
        Action::SmallTick => {
            world
                .clock
                .advance(Duration::from_millis(rng.gen_range(1..=30_000)));
        }
        Action::Disconnect => {
            if world.session().is_some() {
                world.disconnect().await?;
            }
        }
        Action::PartitionHeal => {
            if model.partitioned {
                world.heal().await?;
                model.partitioned = false;
            } else if world.session().is_some() {
                world.partition().await?;
                model.partitioned = true;
            }
        }
        Action::RestartDaemon => {
            let had_pending = model.pending().next().is_some();
            world.restart_daemon().await?;
            if had_pending {
                for track in model.tracks.iter_mut() {
                    if matches!(track.disposition, Disposition::Pending) {
                        let detail = world.detail(&track.call).await?;
                        ensure!(
                            detail["state"] == "cancelled",
                            "restart must cancel pending"
                        );
                        assert_not_executed(world, &track.call)?;
                        track.disposition = Disposition::Cancelled;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn reconcile(world: &World, model: &SequenceModel) -> Result<()> {
    for track in &model.tracks {
        let detail = world.detail(&track.call).await?;
        match track.disposition {
            Disposition::Pending => ensure!(
                detail["state"] == "pending",
                "model pending but detail {}",
                detail["state"]
            ),
            Disposition::Succeeded => {
                ensure!(detail["state"] == "succeeded");
                assert_executed_once(world, &track.call)?;
            }
            Disposition::Denied => {
                ensure!(detail["state"] == "denied");
                assert_not_executed(world, &track.call)?;
            }
            Disposition::Expired => {
                ensure!(detail["state"] == "expired");
                assert_not_executed(world, &track.call)?;
            }
            Disposition::Cancelled => {
                ensure!(detail["state"] == "cancelled");
                assert_not_executed(world, &track.call)?;
            }
        }
    }
    Ok(())
}

async fn run_sequence(rng: &mut StdRng, seq: u64) -> Result<()> {
    let steps = rng.gen_range(4..=10);
    in_world(false, move |mut world, _| async move {
        let mut model = SequenceModel {
            tracks: Vec::new(),
            partitioned: false,
        };
        for step in 0..steps {
            let action = pick_action(rng, &model);
            apply(action, seq, step, &mut world, &mut model, rng).await?;
        }
        if model.partitioned {
            world.heal().await?;
            model.partitioned = false;
        }
        reconcile(&world, &model).await?;
        Ok(world)
    })
    .await
}

pub(super) async fn run_volume(seed: u64, target: usize) -> Result<()> {
    run_volume_range(seed, target, None, true).await
}

pub(super) async fn run_volume_range(
    seed: u64,
    target: usize,
    through: Option<u64>,
    finalize: bool,
) -> Result<()> {
    let target = target as u64;
    let end = through.unwrap_or(target).min(target);
    let (start, checkpoint_path) = begin_run(seed, target)?;
    let mut rng = StdRng::seed_from_u64(seed);
    let began = Instant::now();
    let mut steps: u64 = 0;
    if let Some(ref path) = checkpoint_path {
        if let Ok(saved) = checkpoint::load(path, seed, target) {
            steps = saved.steps;
        }
    }
    for seq in start..end {
        run_sequence(&mut rng, seq)
            .await
            .with_context(|| format!("randomized sequence {seq} (seed {seed})"))?;
        steps += 1;
        if let Some(ref path) = checkpoint_path {
            checkpoint::save(
                path,
                &checkpoint::Checkpoint::at_progress(seed, target, seq + 1, steps),
            )?;
        }
    }
    if finalize && end == target {
        if let Some(ref path) = checkpoint_path {
            checkpoint::remove_completed(path)?;
        }
    }
    eprintln!(
        "A17 combined model: seed={seed} sequences={end}/{target} resume_from={start} elapsed={}s",
        began.elapsed().as_secs()
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn randomized_smoke_sequences() -> Result<()> {
    let _guard = super::sync::lock();
    let n = env_usize("FINTETHER_A17_SEQUENCES", 8);
    let seed = env_u64("FINTETHER_A17_SEED", 0xA17C0B1EED);
    run_volume(seed, n).await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "A-17 acceptance volume (#31); e.g. FINTETHER_A17_SEQUENCES=10000 cargo test -p fintether-server --lib randomized_acceptance_sequences -- --ignored --exact"]
async fn randomized_acceptance_sequences() -> Result<()> {
    let n = env_usize("FINTETHER_A17_SEQUENCES", 10_000);
    let seed = env_u64("FINTETHER_A17_SEED", 0xA17C0B1EED);
    run_volume(seed, n).await
}

#[tokio::test(flavor = "current_thread")]
async fn checkpoint_resume_continues_at_completed_sequence() -> Result<()> {
    let _guard = super::sync::lock();
    #[allow(clippy::unusual_byte_groupings)]
    let seed = 0xA17_C0E5_00_u64;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("a17.json");
    unsafe {
        std::env::set_var(checkpoint::ENV_PATH, &path);
    }
    run_volume_range(seed, 6, Some(3), false).await?;
    ensure!(path.is_file(), "expected checkpoint after partial run");
    unsafe {
        std::env::set_var(checkpoint::ENV_RESUME, "1");
    }
    run_volume(seed, 6).await?;
    ensure!(
        !path.is_file(),
        "checkpoint should be removed after success"
    );
    unsafe {
        std::env::remove_var(checkpoint::ENV_PATH);
        std::env::remove_var(checkpoint::ENV_RESUME);
    }
    Ok(())
}
