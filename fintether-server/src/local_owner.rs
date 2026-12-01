//! Blocking credential persistence for the future Standard owner-auth flow.
//!
//! Not connected to HTTP, MCP, sessions or recovery. Callers must enforce setup
//! locality, CSRF, bounded login throttling and session freshness separately.
//! Run hashing/database work in a bounded blocking pool, never a Tokio worker.

use std::path::Path;
use std::time::Duration;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use fintether_protocol::Principal;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use thiserror::Error;

const MAX_PASSWORD_BYTES: usize = 1024;
const APPLICATION_ID: i64 = 0x4654_4c41; // FTLA: local-auth store, schema version 1.

/// Deliberately contains no credentials, hashes, SQL parameters or storage error
/// sources, including when formatted with Debug.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LocalOwnerError {
    #[error("password must contain at least 15 characters and at most 1024 bytes")]
    InvalidPassword,
    #[error("password confirmation does not match")]
    ConfirmationMismatch,
    #[error("owner is already provisioned")]
    AlreadyProvisioned,
    #[error("invalid HTTPS gateway origin")]
    InvalidOrigin,
    #[error("local identity authority changed; explicit identity migration required")]
    AuthorityMismatch,
    #[error("owner storage must be an owner-only directory and regular file")]
    InsecureStorage,
    #[error("local owner storage requires platform-specific owner-only permissions")]
    UnsupportedPlatform,
    #[error("local owner state is invalid")]
    InvalidState,
    #[error("owner storage operation failed")]
    Storage,
    #[error("password hashing failed")]
    PasswordHash,
}

impl From<rusqlite::Error> for LocalOwnerError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
impl From<std::io::Error> for LocalOwnerError {
    fn from(_: std::io::Error) -> Self {
        Self::Storage
    }
}

type Result<T> = std::result::Result<T, LocalOwnerError>;

/// A single SQLite connection. No Debug implementation: credential state must
/// not be formatted into a request log. This is not a token or session issuer.
pub struct LocalOwnerStore {
    connection: Connection,
    issuer: String,
}

impl LocalOwnerStore {
    /// Open a dedicated store under a private directory. Ancestor directories
    /// are trusted to the operating-system owner, as is the Standard operator.
    pub fn open(path: impl AsRef<Path>, configured_https_origin: &str) -> Result<Self> {
        let issuer = local_issuer(configured_https_origin)?;
        let mut connection = open_private_database(path.as_ref())?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = transaction.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let application: i64 =
            transaction.pragma_query_value(None, "application_id", |r| r.get(0))?;
        match (version, application) {
            (0, 0) => {
                let objects: i64 = transaction.query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                    [],
                    |r| r.get(0),
                )?;
                if objects != 0 {
                    return Err(LocalOwnerError::InvalidState);
                }
                transaction.execute_batch(
                    "CREATE TABLE local_owner (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                tenant_id TEXT NOT NULL CHECK (tenant_id = 'default'),
                issuer TEXT NOT NULL,
                subject TEXT NOT NULL,
                password_hash TEXT NOT NULL
            );",
                )?;
                transaction.pragma_update(None, "user_version", 1)?;
                transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            }
            (1, APPLICATION_ID) => (),
            _ => return Err(LocalOwnerError::InvalidState),
        }
        transaction.commit()?;
        let store = Self { connection, issuer };
        store.principal()?; // Refuse authority changes/corrupt identity, never rewrite.
        Ok(store)
    }

    /// Return only immutable ownership identity, never password hash material.
    pub fn principal(&self) -> Result<Option<Principal>> {
        let principal = self
            .connection
            .query_row(
                "SELECT tenant_id, issuer, subject FROM local_owner WHERE singleton = 1",
                [],
                |row| {
                    Ok(Principal {
                        tenant_id: row.get(0)?,
                        issuer: row.get(1)?,
                        subject: row.get(2)?,
                    })
                },
            )
            .optional()?;
        if let Some(owner) = &principal {
            if owner.issuer != self.issuer {
                return Err(LocalOwnerError::AuthorityMismatch);
            }
            let subject =
                uuid::Uuid::parse_str(&owner.subject).map_err(|_| LocalOwnerError::InvalidState)?;
            if owner.tenant_id != "default"
                || subject.get_version_num() != 4
                || subject.to_string() != owner.subject
            {
                return Err(LocalOwnerError::InvalidState);
            }
        }
        Ok(principal)
    }

    /// Provision exactly one owner across connections. No default credentials.
    /// This is a persistence primitive, not a publicly callable registration API.
    pub fn provision(&mut self, password: &str, confirmation: &str) -> Result<Principal> {
        validate_password(password)?;
        if password != confirmation {
            return Err(LocalOwnerError::ConfirmationMismatch);
        }
        if self.principal()?.is_some() {
            return Err(LocalOwnerError::AlreadyProvisioned);
        }
        let salt = SaltString::generate(&mut rand::rngs::OsRng);
        let password_hash = password_hasher()?
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| LocalOwnerError::PasswordHash)?
            .to_string();
        let principal = Principal {
            tenant_id: "default".into(),
            issuer: self.issuer.clone(),
            subject: uuid::Uuid::new_v4().to_string(),
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool =
            transaction.query_row("SELECT EXISTS(SELECT 1 FROM local_owner)", [], |r| r.get(0))?;
        if exists {
            return Err(LocalOwnerError::AlreadyProvisioned);
        }
        transaction.execute(
            "INSERT INTO local_owner (singleton, tenant_id, issuer, subject, password_hash)
            VALUES (1, ?1, ?2, ?3, ?4)",
            params![
                principal.tenant_id,
                principal.issuer,
                principal.subject,
                password_hash
            ],
        )?;
        transaction.commit()?;
        Ok(principal)
    }

    /// Offline console only: caller holds the exclusive gateway lifecycle lock.
    /// Single durable transaction preserves Principal/devices and invalidates
    /// every delegated capability before the new password becomes usable.
    pub(crate) fn recover_password(&mut self, password: &str, confirmation: &str) -> Result<()> {
        validate_password(password)?;
        if password != confirmation {
            return Err(LocalOwnerError::ConfirmationMismatch);
        }
        let owner = self.principal()?.ok_or(LocalOwnerError::InvalidState)?;
        let salt = SaltString::generate(&mut rand::rngs::OsRng);
        let hash = password_hasher()?
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| LocalOwnerError::PasswordHash)?
            .to_string();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE agent_grants SET revoked=1 WHERE revoked IS NULL",
            [],
        )?;
        tx.execute("UPDATE oauth_families SET revoked=1", [])?;
        tx.execute_batch("DELETE FROM oauth_pending; DELETE FROM oauth_codes; DELETE FROM pairing_codes; DELETE FROM pairing_pending; UPDATE standard_approvals SET state='cancelled' WHERE state IN ('pending','approved','executing');")?;
        tx.execute(
            "UPDATE local_owner SET password_hash=?1 WHERE subject=?2 AND issuer=?3",
            params![hash, owner.subject, owner.issuer],
        )?;
        tx.execute(
            "INSERT INTO oauth_events(kind,grant_id,at) VALUES('owner_console_recovery','-',?1)",
            [std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| LocalOwnerError::InvalidState)?
                .as_millis() as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Offline gateway new-authority preparation: old devices MUST already have
    /// been explicitly unpaired via the independently authenticated owner UI.
    pub(crate) fn prepare_gateway_recovery(&mut self, owner: &Principal, at: i64) -> Result<()> {
        if self.principal()?.as_ref() != Some(owner) || at <= 0 {
            return Err(LocalOwnerError::InvalidState);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count: i64 = tx.query_row("SELECT count(*) FROM pairing_devices", [], |r| r.get(0))?;
        if count != 0 {
            return Err(LocalOwnerError::InvalidState);
        }
        tx.execute("UPDATE agent_grants SET revoked=COALESCE(revoked,?1)", [at])?;
        tx.execute("UPDATE oauth_families SET revoked=1", [])?;
        tx.execute("UPDATE device_defaults SET disabled=1", [])?;
        tx.execute_batch("DELETE FROM pairing_codes; DELETE FROM pairing_pending; DELETE FROM oauth_codes; DELETE FROM oauth_pending;")?;
        tx.execute("INSERT INTO standard_approval_events(request_id,kind,at) SELECT request_id,'cancelled',?1 FROM standard_approvals WHERE state IN ('pending','approved','executing','deciding')",[at])?;
        tx.execute("UPDATE standard_approvals SET state='cancelled' WHERE state IN ('pending','approved','executing','deciding')",[])?;
        tx.execute("INSERT INTO oauth_events(kind,grant_id,at) VALUES('gateway_independent_recovery','-',?1)",[at])?;
        tx.commit()?;
        Ok(())
    }

    /// A successful password check is NOT a session, agent grant or approval.
    /// Invalid passwords return None, never echoed errors. No recovery shortcut.
    pub fn verify_password(&self, password: &str) -> Result<Option<Principal>> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Ok(None);
        }
        let Some(principal) = self.principal()? else {
            return Ok(None);
        };
        let encoded: String = self.connection.query_row(
            "SELECT password_hash FROM local_owner WHERE singleton = 1",
            [],
            |r| r.get(0),
        )?;
        let parsed = PasswordHash::new(&encoded).map_err(|_| LocalOwnerError::InvalidState)?;
        // Accept only the supported version-1 storage profile. In particular,
        // verification must not silently honor weaker or unbounded PHC costs.
        if parsed.algorithm.as_str() != "argon2id"
            || parsed.version != Some(19)
            || parsed.params.get_decimal("m") != Some(65_536)
            || parsed.params.get_decimal("t") != Some(3)
            || parsed.params.get_decimal("p") != Some(1)
            || parsed.hash.as_ref().map(|h| h.len()) != Some(32)
        {
            return Err(LocalOwnerError::InvalidState);
        }
        if password_hasher()?
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
        {
            Ok(Some(principal))
        } else {
            Ok(None)
        }
    }
}

fn local_issuer(configured_origin: &str) -> Result<String> {
    let origin = url::Url::parse(configured_origin).map_err(|_| LocalOwnerError::InvalidOrigin)?;
    if origin.scheme() != "https"
        || origin.host_str().is_none()
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Err(LocalOwnerError::InvalidOrigin);
    }
    Ok(format!(
        "{}/identity/local",
        origin.origin().ascii_serialization()
    ))
}

fn validate_password(password: &str) -> Result<()> {
    if password.len() > MAX_PASSWORD_BYTES || password.chars().count() < 15 {
        return Err(LocalOwnerError::InvalidPassword);
    }
    Ok(())
}

fn password_hasher() -> Result<Argon2<'static>> {
    let params = Params::new(65_536, 3, 1, None).map_err(|_| LocalOwnerError::PasswordHash)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

#[cfg(unix)]
pub(crate) fn open_private_database(path: &Path) -> Result<Connection> {
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(LocalOwnerError::InsecureStorage)?;
    match DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let directory = fs::symlink_metadata(parent)?;
    if !directory.is_dir() || directory.permissions().mode() & 0o077 != 0 {
        return Err(LocalOwnerError::InsecureStorage);
    }
    // macOS /var is a system symlink. Resolve the already-validated private
    // parent, not the database leaf; SQLite NOFOLLOW still protects that leaf.
    let canonical_parent = fs::canonicalize(parent)?;
    let filename = path.file_name().ok_or(LocalOwnerError::InsecureStorage)?;
    let database_path = canonical_parent.join(filename);
    let path = database_path.as_path();
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW);
    let file = match options.create_new(true).mode(0o600).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_file() {
                return Err(LocalOwnerError::InsecureStorage);
            }
            options.create_new(false).open(path)?
        }
        Err(e) => return Err(e.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(LocalOwnerError::InsecureStorage);
    }
    Ok(Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

#[cfg(not(unix))]
pub(crate) fn open_private_database(_: &Path) -> Result<Connection> {
    Err(LocalOwnerError::UnsupportedPlatform)
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn recovery_storage_failure_rolls_back_revocation_and_password_together() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = d.path().join("owner.sqlite3");
        let origin = "https://localhost:49993";
        let mut s = LocalOwnerStore::open(&path, origin).unwrap();
        let old = "old-owned-fixture-password";
        let new = "new-owned-fixture-password";
        let owner = s.provision(old, old).unwrap();
        drop(crate::pairing_store::PairingStore::open(&path, origin).unwrap());
        s.connection
            .execute(
                "INSERT INTO agent_grants VALUES('g','{}','client','device','[]',0,NULL)",
                [],
            )
            .unwrap();
        s.connection
            .execute(
                "INSERT INTO oauth_families VALUES('f','g','client',999999,0)",
                [],
            )
            .unwrap();
        s.connection
            .execute("DROP TABLE oauth_pending", [])
            .unwrap();
        assert!(s.recover_password(new, new).is_err());
        assert_eq!(s.principal().unwrap(), Some(owner.clone()));
        assert_eq!(s.verify_password(old).unwrap(), Some(owner));
        assert!(s.verify_password(new).unwrap().is_none());
        assert!(s
            .connection
            .query_row("SELECT revoked IS NULL FROM agent_grants", [], |r| r
                .get::<_, bool>(0))
            .unwrap());
        assert_eq!(
            s.connection
                .query_row("SELECT revoked FROM oauth_families", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
