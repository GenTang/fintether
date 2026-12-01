//! Explicit owner-selected interpreters; no PATH scan or automatic fallback.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    schema: u32,
    language: String,
    version: String,
    executable: PathBuf,
    executable_sha256: String,
}

fn validate_language(language: &str) -> Result<()> {
    ensure!(
        matches!(language, "python" | "node"),
        "no existing-interpreter probe adapter for {language}"
    );
    Ok(())
}

impl Manager {
    /// Selecting an executable is an explicit local trust decision by the owner.
    /// The fixed probe runs that executable; it is not downloaded or publisher-verified.
    pub async fn register_existing(
        &self,
        language: &str,
        executable: &Path,
    ) -> Result<Environment> {
        validate_language(language)?;
        ensure!(
            executable.is_absolute(),
            "existing interpreter must be an explicit absolute path"
        );
        let executable = executable.canonicalize()?;
        ensure!(executable.is_file(), "existing interpreter must be a file");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(format!("existing-{language}.lock")))?;
        lock.try_lock_exclusive()
            .context("another registration is running")?;
        let executable_sha256 = hash_file(&executable)?;
        let version = probe(&executable, language).await?;
        ensure!(
            hash_file(&executable)? == executable_sha256,
            "interpreter changed during registration"
        );
        let record = Registration {
            schema: 1,
            language: language.into(),
            version,
            executable,
            executable_sha256,
        };
        let mut file = tempfile::NamedTempFile::new_in(&self.root)?;
        file.write_all(&serde_json::to_vec_pretty(&record)?)?;
        file.as_file().sync_all()?;
        file.persist(self.root.join(format!("existing-{language}.json")))?;
        let environment = self
            .inspect_existing(language)
            .await?
            .context("registration disappeared")?;
        ensure!(
            matches!(environment.status, Status::Ready),
            "registered interpreter failed validation: {:?}",
            environment.diagnostic
        );
        Ok(environment)
    }

    pub async fn inspect_existing(&self, language: &str) -> Result<Option<Environment>> {
        validate_language(language)?;
        let path = self.root.join(format!("existing-{language}.json"));
        if !path.try_exists()? {
            return Ok(None);
        }
        ensure!(
            path.metadata()?.len() <= 4096,
            "existing-runtime registration too large"
        );
        let record: Registration = serde_json::from_slice(&fs::read(path)?)?;
        ensure!(
            record.schema == 1
                && record.language == language
                && record.executable.is_absolute()
                && hex::decode(&record.executable_sha256)?.len() == 32,
            "invalid existing-runtime registration"
        );
        let checked: Result<()> = async {
            ensure!(
                hash_file(&record.executable)? == record.executable_sha256,
                "registered executable changed; register the new version explicitly"
            );
            ensure!(
                probe(&record.executable, language).await? == record.version,
                "registered interpreter version changed"
            );
            Ok(())
        }
        .await;
        let (status, diagnostic) = match checked {
            Ok(()) => (Status::Ready, None),
            Err(e) => (Status::Broken, Some(format!("{e:#}"))),
        };
        Ok(Some(Environment {
            environment_id: format!("existing-{}-{}", language, &record.executable_sha256[..12]),
            language: language.into(),
            version: record.version,
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            source: "existing",
            status,
            executable: record.executable,
            diagnostic,
            protection: "os_account_permissions",
        }))
    }
}
