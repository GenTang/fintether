//! Spawns a child process tree for job/pgroup kill tests.
//! Usage: `ftest_tree parent <child_seconds>` — spawns a sleeping child, then sleeps itself.
//!        `ftest_tree child <seconds>` — sleeps (invoked as child).

use std::process::Command;
use std::thread;
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "parent".into());
    let secs: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(120);

    if mode == "parent" {
        let exe = std::env::current_exe().expect("current_exe");
        let child = Command::new(exe)
            .arg("child")
            .arg(secs.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        if let Some(pid_file) = args.next() {
            // The child is left running on purpose; tests kill the whole tree.
            #[allow(clippy::zombie_processes)]
            let child = child.expect("spawn child");
            std::fs::write(
                pid_file,
                format!("{}\n{}\n", std::process::id(), child.id()),
            )
            .expect("write process IDs");
        }
        thread::sleep(Duration::from_secs(secs));
        return;
    }

    thread::sleep(Duration::from_secs(secs));
}
