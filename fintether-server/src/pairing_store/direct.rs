//! Owner-app proof-authorized direct primitive. Never issues a grant or fabricates
//! live session admission; default creation follows real WSS and a fresh proof.
use super::*;
use fintether_protocol::pairing::PairPlatform;
impl PairingStore {
    pub(crate) fn direct_enroll(
        &mut self,
        owner: &Principal,
        public: &str,
        platform: PairPlatform,
        name: &str,
        now: i64,
    ) -> Result<ConfirmedDevice> {
        validate_time(now)?;
        let owner = owner_json(owner)?;
        let raw: [u8; 32] = hex::decode(public)
            .map_err(|_| PairingError::Invalid)?
            .try_into()
            .map_err(|_| PairingError::Invalid)?;
        let key = VerifyingKey::from_bytes(&raw).map_err(|_| PairingError::Invalid)?;
        if key.is_weak()
            || hex::encode(raw) != public
            || name.is_empty()
            || name.len() > 64
            || name.chars().any(char::is_control)
        {
            return Err(PairingError::Invalid);
        }
        let id = fintether_protocol::device_id_from_public(&key);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_key_binding(&tx, public, &owner)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pairing_devices WHERE public_key=?1)",
            [public],
            |r| r.get(0),
        )?;
        if exists {
            return Err(PairingError::Conflict);
        } // Never rotate a live/uncertain credential.
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM pairing_devices WHERE owner=?1",
            [&owner],
            |r| r.get(0),
        )?;
        if count >= 1000 {
            return Err(PairingError::Limited);
        }
        let mut random = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let token = hex::encode(random);
        let hash = hex::encode(Sha256::digest(token.as_bytes()));
        let platform = match platform {
            PairPlatform::Desktop => "desktop",
            PairPlatform::Server => "server",
            PairPlatform::App => "app",
        };
        tx.execute("INSERT INTO pairing_devices(device_id,public_key,owner,platform,display_name,enrolled,connection_count,token_hash) VALUES(?1,?2,?3,?4,?5,?6,0,?7)",params![id,public,owner,platform,name,now,hash])?;
        tx.execute(
            "INSERT INTO pairing_token_leases VALUES(?1,?2)",
            params![id, token_expiry(now)?],
        )?;
        tx.execute("DELETE FROM pairing_terminal WHERE device_id=?1", [&id])?;
        tx.execute(
            "INSERT INTO pairing_events(kind,owner,device_id,at) VALUES('device_paired',?1,?2,?3)",
            params![owner, id, now],
        )?;
        tx.execute("INSERT INTO pairing_events(kind,owner,device_id,at) VALUES('device_enrolled_direct',?1,?2,?3)",params![owner,id,now])?;
        let device = read_device(&tx, &id)?.ok_or(PairingError::Storage)?;
        tx.commit()?;
        Ok(ConfirmedDevice {
            device,
            device_token: token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    #[test]
    fn direct_enrollment_is_atomic_never_replaces_owner_or_session_and_honors_revoke() {
        let temp = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut store =
            PairingStore::open(temp.path().join("owner.sqlite3"), "https://gateway.invalid")
                .unwrap();
        let owner = Principal {
            tenant_id: "default".into(),
            issuer: "https://gateway.invalid/identity/local".into(),
            subject: "owner".into(),
        };
        let mut foreign = owner.clone();
        foreign.subject = "other".into();
        let key = hex::encode(SigningKey::from_bytes(&[83; 32]).verifying_key().as_bytes());
        let d = store
            .direct_enroll(&owner, &key, PairPlatform::Server, "Direct", 1_000_000)
            .unwrap();
        assert!(matches!(
            store.direct_enroll(&owner, &key, PairPlatform::Server, "Direct", 1_000_001),
            Err(PairingError::Conflict)
        ));
        assert!(matches!(
            store.direct_enroll(&foreign, &key, PairPlatform::Server, "Direct", 1_000_001),
            Err(PairingError::Conflict)
        ));
        assert!(store
            .session_device(&d.device.device_id, &key, &d.device_token, &owner)
            .is_ok());
        let fresh = hex::encode(SigningKey::from_bytes(&[84; 32]).verifying_key().as_bytes());
        store.connection.execute_batch("CREATE TRIGGER owned_direct_fault BEFORE INSERT ON pairing_token_leases BEGIN SELECT RAISE(ABORT,'owned direct rollback'); END;").unwrap();
        assert!(store
            .direct_enroll(&owner, &fresh, PairPlatform::Server, "Direct", 1_000_002)
            .is_err());
        let count: i64 = store
            .connection
            .query_row(
                "SELECT count(*) FROM pairing_devices WHERE public_key=?1",
                [&fresh],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        let events: i64 = store
            .connection
            .query_row(
                "SELECT count(*) FROM pairing_events WHERE kind='device_enrolled_direct'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(events, 1);
        store
            .connection
            .execute_batch("DROP TRIGGER owned_direct_fault;")
            .unwrap();
        store
            .revoke(&owner, &d.device.device_id, 1_000_003)
            .unwrap();
        assert!(matches!(
            store.direct_enroll(&owner, &key, PairPlatform::Server, "Direct", 1_000_004),
            Err(PairingError::Denied)
        ));
        assert!(matches!(
            store.direct_enroll(&foreign, &key, PairPlatform::Server, "Direct", 1_000_004),
            Err(PairingError::Denied)
        ));
    }
}
