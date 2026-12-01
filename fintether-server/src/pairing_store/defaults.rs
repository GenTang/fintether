//! Atomic current-device defaults. This is grant intent, never tool execution.
use super::*;
#[derive(Clone)]
pub(crate) struct DefaultAdmission {
    pub owner: Principal,
    pub device_id: String,
    pub public_key_hex: String,
    pub gateway_signing_key_id: String,
    pub connection_count: u64,
    pub build: fintether_protocol::daemon_version::DaemonBuild,
    pub tools: Vec<String>,
}
pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("CREATE TABLE IF NOT EXISTS device_defaults(owner TEXT NOT NULL,client_id TEXT NOT NULL,device_id TEXT NOT NULL,grant_id TEXT NOT NULL,scope TEXT NOT NULL,disabled INTEGER NOT NULL,PRIMARY KEY(owner,client_id,device_id));
 CREATE TABLE IF NOT EXISTS default_grant_ids(grant_id TEXT PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS default_grant_events(sequence INTEGER PRIMARY KEY,kind TEXT NOT NULL,grant_id TEXT NOT NULL,at INTEGER NOT NULL);")?;
    Ok(())
}
fn invalidate(tx: &Transaction<'_>, id: &str, now: i64) -> Result<()> {
    tx.execute(
        "UPDATE oauth_families SET revoked=1 WHERE grant_id=?1",
        [id],
    )?;
    approvals::cancel_grant(tx, id, now)
}
pub(super) fn disable(tx: &Transaction<'_>, id: &str, now: i64) -> Result<()> {
    if tx.execute(
        "UPDATE device_defaults SET disabled=1 WHERE grant_id=?1 AND disabled=0",
        [id],
    )? != 0
    {
        invalidate(tx, id, now)?;
        tx.execute(
            "INSERT INTO default_grant_events(kind,grant_id,at) VALUES('default_disabled',?1,?2)",
            params![id, now],
        )?;
    }
    Ok(())
}
impl PairingStore {
    pub(crate) fn bootstrap_default(
        &mut self,
        owner: &Principal,
        client: &str,
        admission: &DefaultAdmission,
        scope: Vec<String>,
        now: i64,
    ) -> Result<AgentGrant> {
        self.default_transaction(owner, client, admission, scope, None, now)
    }
    /// Only the fresh-owner/CSRF/explicit-confirm route may call this, and only
    /// after consuming a NEW exact-context device proof. Never unrevokes an ID.
    pub(crate) fn reenable_default(
        &mut self,
        owner: &Principal,
        client: &str,
        admission: &DefaultAdmission,
        scope: Vec<String>,
        previous: &str,
        now: i64,
    ) -> Result<AgentGrant> {
        self.default_transaction(owner, client, admission, scope, Some(previous), now)
    }
    fn default_transaction(
        &mut self,
        owner: &Principal,
        client: &str,
        a: &DefaultAdmission,
        requested: Vec<String>,
        previous: Option<&str>,
        now: i64,
    ) -> Result<AgentGrant> {
        validate_time(now)?;
        let owner_key = owner_json(owner)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let d = read_device(&tx, &a.device_id)?.ok_or(PairingError::Denied)?;
        if &a.owner != owner
            || &d.owner != owner
            || d.public_key_hex != a.public_key_hex
            || d.connection_count
                != i64::try_from(a.connection_count).map_err(|_| PairingError::Denied)?
            || a.connection_count == 0
        {
            return Err(PairingError::Denied);
        }
        grants::owned_device(&tx, owner, &a.device_id)?;
        let build: String = tx
            .query_row(
                "SELECT build FROM pairing_session_builds WHERE device_id=?1",
                [&a.device_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(PairingError::Denied)?;
        if build != serde_json::to_string(&a.build).map_err(|_| PairingError::Storage)? {
            return Err(PairingError::Denied);
        }
        let registered: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE owner=?1 AND client_id=?2)",
            params![owner_key, client],
            |r| r.get(0),
        )?;
        if !registered {
            return Err(PairingError::Denied);
        }
        let safe = [
            "surface_info",
            "fs_list",
            "fs_read",
            "fs_write",
            "fs_delete",
        ];
        let mut scope: Vec<String> = requested
            .into_iter()
            .filter(|v| safe.contains(&v.as_str()) && a.tools.contains(v))
            .collect();
        scope.sort();
        scope.dedup();
        if scope.is_empty() {
            return Err(PairingError::Denied);
        }
        let old:Option<(String,String,bool)>=tx.query_row("SELECT grant_id,scope,disabled FROM device_defaults WHERE owner=?1 AND client_id=?2 AND device_id=?3",params![owner_key,client,a.device_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if let Some((id, ceiling, disabled)) = &old {
            let prior = grants::read(&tx, id, owner)?;
            let ceiling: Vec<String> =
                serde_json::from_str(ceiling).map_err(|_| PairingError::Storage)?;
            scope.retain(|v| ceiling.contains(v) && prior.scope.contains(v));
            if scope.is_empty() {
                return Err(PairingError::Denied);
            }
            match previous {
                None if *disabled || prior.revoked_at.is_some() => {
                    return Err(PairingError::DefaultDisabled)
                }
                Some(p) if p != id || (!disabled && prior.revoked_at.is_none()) => {
                    return Err(PairingError::Denied)
                }
                _ => {}
            }
            if previous.is_none() {
                if prior.scope != scope {
                    invalidate(&tx, id, now)?;
                    tx.execute(
                        "UPDATE agent_grants SET scope=?2 WHERE grant_id=?1",
                        params![
                            id,
                            serde_json::to_string(&scope).map_err(|_| PairingError::Storage)?
                        ],
                    )?;
                    tx.execute("UPDATE device_defaults SET scope=?4 WHERE owner=?1 AND client_id=?2 AND device_id=?3",params![owner_key,client,a.device_id,serde_json::to_string(&scope).map_err(|_|PairingError::Storage)?])?;
                    tx.execute("INSERT INTO default_grant_events(kind,grant_id,at) VALUES('default_narrowed',?1,?2)",params![id,now])?;
                }
                let result = grants::read(&tx, id, owner)?;
                tx.commit()?;
                return Ok(result);
            }
            // Re-enable is new authority, not rollback of revocation or old credentials.
            invalidate(&tx, id, now)?;
            tx.execute(
                "UPDATE agent_grants SET revoked=COALESCE(revoked,?2) WHERE grant_id=?1",
                params![id, now],
            )?;
        } else if previous.is_some() {
            return Err(PairingError::Denied);
        }
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM agent_grants WHERE owner=?1",
            [&owner_key],
            |r| r.get(0),
        )?;
        if count >= 1000 {
            return Err(PairingError::Limited);
        }
        let id = ulid::Ulid::new().to_string();
        let encoded = serde_json::to_string(&scope).map_err(|_| PairingError::Storage)?;
        tx.execute(
            "INSERT INTO agent_grants VALUES(?1,?2,?3,?4,?5,?6,NULL)",
            params![id, owner_key, client, a.device_id, encoded, now],
        )?;
        tx.execute("INSERT INTO default_grant_ids VALUES(?1)", [&id])?;
        tx.execute("INSERT INTO device_defaults VALUES(?1,?2,?3,?4,?5,0) ON CONFLICT(owner,client_id,device_id) DO UPDATE SET grant_id=excluded.grant_id,scope=excluded.scope,disabled=0",params![owner_key,client,a.device_id,id,encoded])?;
        tx.execute(
            "INSERT INTO agent_grant_events(kind,grant_id,at) VALUES('grant_created',?1,?2)",
            params![id, now],
        )?;
        tx.execute(
            "INSERT INTO default_grant_events(kind,grant_id,at) VALUES(?1,?2,?3)",
            params![
                if previous.is_some() {
                    "default_reenabled"
                } else {
                    "default_created"
                },
                id,
                now
            ],
        )?;
        let result = grants::read(&tx, &id, owner)?;
        tx.commit()?;
        Ok(result)
    }
}
