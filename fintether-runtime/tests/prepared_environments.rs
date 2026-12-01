//! Opt-in native smoke test. Downloads only the compiled-in, pinned packages.
use fintether_runtime::{Manager, Status};
use std::{fs, io::Write, process::Command};

#[tokio::test]
#[ignore = "downloads pinned Python and Node runtimes; run explicitly on each native OS"]
async fn prepare_execute_fix_and_detect_broken_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("device data 环境");
    let manager = Manager::new(&data).unwrap();
    let workspace = temp.path().join("generated code 示例");
    fs::create_dir(&workspace).unwrap();
    for language in ["python", "node"] {
        let prepared = manager.prepare(language, None).await.unwrap();
        assert!(matches!(prepared.status, Status::Ready));
        let again = manager.prepare(language, None).await.unwrap();
        assert_eq!(again.environment_id, prepared.environment_id);
        let existing = manager
            .register_existing(language, &prepared.executable)
            .await
            .unwrap();
        assert!(matches!(existing.status, Status::Ready));
        assert_eq!(existing.source, "existing");
        assert_ne!(existing.environment_id, prepared.environment_id);
        let (name, broken, fixed) = if language == "python" {
            ("program.py", "raise RuntimeError('intentional runtime error')", "import json,sys,pathlib\npathlib.Path('artifact.json').write_text(json.dumps({'message':sys.argv[1]}))")
        } else {
            ("program.js", "throw new Error('intentional runtime error')", "require('node:fs').writeFileSync('artifact.json',JSON.stringify({message:process.argv[2]}))")
        };
        let entry = workspace.join(name);
        fs::write(&entry, broken).unwrap();
        let execute = || {
            let mut cmd = Command::new(&prepared.executable);
            cmd.env_clear().current_dir(&workspace);
            #[cfg(windows)]
            {
                cmd.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
            }
            if language == "python" {
                cmd.arg("-I");
            } else {
                cmd.arg("--");
            }
            cmd.arg(&entry)
                .arg("one argument 空格 ; $literal")
                .output()
                .unwrap()
        };
        let error = execute();
        assert!(!error.status.success());
        assert!(String::from_utf8_lossy(&error.stderr).contains("intentional runtime error"));
        fs::write(&entry, fixed).unwrap();
        let success = execute();
        assert!(
            success.status.success(),
            "{}",
            String::from_utf8_lossy(&success.stderr)
        );
        let artifact: serde_json::Value =
            serde_json::from_slice(&fs::read(workspace.join("artifact.json")).unwrap()).unwrap();
        assert_eq!(artifact["message"], "one argument 空格 ; $literal");
        fs::remove_file(workspace.join("artifact.json")).unwrap();
        // The receipt cannot make a modified executable look ready.
        // Replace the executable atomically, as an updater would. Linux can
        // briefly retain executable mappings in exiting runtime threads, which
        // correctly prohibits in-place writes with ETXTBSY.
        let actual = prepared.executable.canonicalize().unwrap();
        let replacement = actual.with_extension("modified");
        fs::copy(&actual, &replacement).unwrap();
        let mut exe = fs::OpenOptions::new()
            .append(true)
            .open(&replacement)
            .unwrap();
        exe.write_all(b"modified").unwrap();
        drop(exe);
        fs::rename(replacement, actual).unwrap();
        assert!(matches!(
            manager.inspect(language).await.unwrap().status,
            Status::Broken
        ));
        assert!(matches!(
            manager
                .inspect_existing(language)
                .await
                .unwrap()
                .unwrap()
                .status,
            Status::Broken
        ));
        assert!(manager.prepare(language, None).await.is_err());
    }
}
