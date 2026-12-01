#![cfg(unix)]

use fintether_server::local_owner::{LocalOwnerError, LocalOwnerStore};
use tempfile::TempDir;

const ORIGIN: &str = "https://bridge.example";
const PASSWORD: &str = "test-only owner password phrase";

fn database(dir: &TempDir) -> std::path::PathBuf {
    dir.path().join("auth").join("owner.sqlite3")
}

#[test]
fn provisioning_persists_stable_owner_and_verifies_password_without_sessions() {
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    let mut store = LocalOwnerStore::open(&path, ORIGIN).unwrap();
    assert!(store.principal().unwrap().is_none());
    assert!(store.verify_password(PASSWORD).unwrap().is_none());
    let principal = store.provision(PASSWORD, PASSWORD).unwrap();
    assert_eq!(principal.tenant_id, "default");
    assert_eq!(principal.issuer, "https://bridge.example/identity/local");
    let subject = uuid::Uuid::parse_str(&principal.subject).unwrap();
    assert_eq!(subject.get_version_num(), 4);
    assert_eq!(
        store.verify_password(PASSWORD).unwrap(),
        Some(principal.clone())
    );
    assert!(store
        .verify_password("not the owner password")
        .unwrap()
        .is_none());
    drop(store);
    let mut reopened = LocalOwnerStore::open(&path, ORIGIN).unwrap();
    assert_eq!(reopened.principal().unwrap(), Some(principal.clone()));
    assert!(matches!(
        reopened.provision("another owner password", "another owner password"),
        Err(LocalOwnerError::AlreadyProvisioned)
    ));
    assert_eq!(reopened.verify_password(PASSWORD).unwrap(), Some(principal));
}

#[test]
fn provisioning_validates_confirmation_and_minimum_without_creating_an_owner() {
    let dir = TempDir::new().unwrap();
    let mut store = LocalOwnerStore::open(database(&dir), ORIGIN).unwrap();
    assert!(matches!(
        store.provision("too short", "too short"),
        Err(LocalOwnerError::InvalidPassword)
    ));
    assert!(matches!(
        store.provision(PASSWORD, "different password"),
        Err(LocalOwnerError::ConfirmationMismatch)
    ));
    assert!(store.principal().unwrap().is_none());
    let long_password = "x".repeat(64);
    assert!(store.provision(&long_password, &long_password).is_ok());
}

#[test]
fn setup_rejects_non_origin_urls_before_touching_storage() {
    for origin in [
        "http://localhost",
        "https://bridge.example/path",
        "https://bridge.example?x=1",
        "https://bridge.example/#fragment",
        "https://user@bridge.example",
        "not a URL",
    ] {
        let dir = TempDir::new().unwrap();
        let path = database(&dir);
        assert!(matches!(
            LocalOwnerStore::open(&path, origin),
            Err(LocalOwnerError::InvalidOrigin)
        ));
        assert!(!path.exists());
    }
}

#[test]
fn changed_gateway_origin_requires_explicit_rebind_and_preserves_identity() {
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    let mut store = LocalOwnerStore::open(&path, ORIGIN).unwrap();
    let original = store.provision(PASSWORD, PASSWORD).unwrap();
    drop(store);
    assert!(matches!(
        LocalOwnerStore::open(&path, "https://different.example"),
        Err(LocalOwnerError::AuthorityMismatch)
    ));
    assert_eq!(
        LocalOwnerStore::open(&path, ORIGIN)
            .unwrap()
            .principal()
            .unwrap(),
        Some(original)
    );
}

#[test]
fn concurrent_provisioning_has_exactly_one_winner() {
    use std::sync::{Arc, Barrier};
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    let stores = [
        LocalOwnerStore::open(&path, ORIGIN).unwrap(),
        LocalOwnerStore::open(&path, ORIGIN).unwrap(),
    ];
    let gate = Arc::new(Barrier::new(2));
    let threads: Vec<_> = stores
        .into_iter()
        .map(|mut store| {
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.wait();
                store.provision(PASSWORD, PASSWORD)
            })
        })
        .collect();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(LocalOwnerError::AlreadyProvisioned)))
            .count(),
        1
    );
    let stored = LocalOwnerStore::open(&path, ORIGIN)
        .unwrap()
        .principal()
        .unwrap()
        .unwrap();
    assert!(results.into_iter().any(|r| r.ok() == Some(stored.clone())));
}

#[test]
fn persisted_hashes_use_unique_salts_and_required_argon2id_costs() {
    use argon2::password_hash::PasswordHash;
    let mut encoded = Vec::new();
    let mut subjects = Vec::new();
    for _ in 0..2 {
        let dir = TempDir::new().unwrap();
        let path = database(&dir);
        let mut store = LocalOwnerStore::open(&path, ORIGIN).unwrap();
        subjects.push(store.provision(PASSWORD, PASSWORD).unwrap().subject);
        let connection = rusqlite::Connection::open(&path).unwrap();
        let hash: String = connection
            .query_row("SELECT password_hash FROM local_owner", [], |r| r.get(0))
            .unwrap();
        let parsed = PasswordHash::new(&hash).unwrap();
        assert!(parsed.algorithm.as_str() == "argon2id");
        assert!(parsed.version == Some(19));
        assert!(parsed.params.get_decimal("m") == Some(65_536));
        assert!(parsed.params.get_decimal("t") == Some(3));
        assert!(parsed.params.get_decimal("p") == Some(1));
        assert!(!std::fs::read(&path)
            .unwrap()
            .windows(PASSWORD.len())
            .any(|w| w == PASSWORD.as_bytes()));
        encoded.push(hash);
    }
    assert!(encoded[0] != encoded[1]); // Never print stored hash material on failure.
    assert_ne!(subjects[0], subjects[1]);
}

#[test]
fn weak_stored_hash_is_not_accepted_as_owner_authentication() {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::{Algorithm, Argon2, Params, Version};
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    let mut store = LocalOwnerStore::open(&path, ORIGIN).unwrap();
    store.provision(PASSWORD, PASSWORD).unwrap();
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let weak = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, None).unwrap(),
    )
    .hash_password(PASSWORD.as_bytes(), &salt)
    .unwrap()
    .to_string();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE local_owner SET password_hash = ?1", [&weak])
        .unwrap();
    assert!(matches!(
        store.verify_password(PASSWORD),
        Err(LocalOwnerError::InvalidState)
    ));
}

#[test]
fn malformed_hash_and_subject_fail_closed_without_repair_or_secret_errors() {
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    let mut store = LocalOwnerStore::open(&path, ORIGIN).unwrap();
    store.provision(PASSWORD, PASSWORD).unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("UPDATE local_owner SET password_hash = 'invalid-phc'", [])
        .unwrap();
    assert!(matches!(
        store.verify_password(PASSWORD),
        Err(LocalOwnerError::InvalidState)
    ));
    connection
        .execute("UPDATE local_owner SET subject = 'not-a-random-uuid'", [])
        .unwrap();
    assert!(matches!(
        store.principal(),
        Err(LocalOwnerError::InvalidState)
    ));
}

#[test]
fn schema_version_and_unrelated_databases_are_not_silently_adopted() {
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    drop(LocalOwnerStore::open(&path, ORIGIN).unwrap());
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection.pragma_update(None, "user_version", 99).unwrap();
    drop(connection);
    assert!(matches!(
        LocalOwnerStore::open(&path, ORIGIN),
        Err(LocalOwnerError::InvalidState)
    ));

    let other = dir.path().join("auth").join("unrelated.sqlite3");
    std::fs::write(&other, []).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
    let connection = rusqlite::Connection::open(&other).unwrap();
    connection
        .execute("CREATE TABLE unrelated (value TEXT)", [])
        .unwrap();
    drop(connection);
    assert!(matches!(
        LocalOwnerStore::open(&other, ORIGIN),
        Err(LocalOwnerError::InvalidState)
    ));
}

#[test]
fn unicode_minimum_is_characters_and_oversized_passwords_are_bounded() {
    let dir = TempDir::new().unwrap();
    let mut store = LocalOwnerStore::open(database(&dir), ORIGIN).unwrap();
    let oversized = "x".repeat(1025);
    assert!(matches!(
        store.provision(&oversized, &oversized),
        Err(LocalOwnerError::InvalidPassword)
    ));
    assert!(store.verify_password(&oversized).unwrap().is_none());
    let unicode = "密".repeat(15);
    assert!(store.provision(&unicode, &unicode).is_ok());
    assert!(store.verify_password(&unicode).unwrap().is_some());
}

#[test]
fn owner_database_and_directory_are_private_and_broad_permissions_are_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    drop(LocalOwnerStore::open(&path, ORIGIN).unwrap());
    assert_eq!(
        std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        LocalOwnerStore::open(&path, ORIGIN),
        Err(LocalOwnerError::InsecureStorage)
    ));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(
        path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(matches!(
        LocalOwnerStore::open(&path, ORIGIN),
        Err(LocalOwnerError::InsecureStorage)
    ));
}

#[test]
fn database_and_immediate_parent_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new().unwrap();
    let path = database(&dir);
    drop(LocalOwnerStore::open(&path, ORIGIN).unwrap());
    std::fs::remove_file(&path).unwrap();
    let target = dir.path().join("do-not-touch");
    std::fs::write(&target, b"unchanged").unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(
        LocalOwnerStore::open(&path, ORIGIN),
        Err(LocalOwnerError::InsecureStorage)
    ));
    assert!(std::fs::read(&target).unwrap() == b"unchanged");
    let parent_link = dir.path().join("linked-auth");
    symlink(path.parent().unwrap(), &parent_link).unwrap();
    assert!(matches!(
        LocalOwnerStore::open(parent_link.join("another.sqlite3"), ORIGIN),
        Err(LocalOwnerError::InsecureStorage)
    ));
}
