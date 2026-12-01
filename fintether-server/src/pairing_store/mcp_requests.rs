//! Durable scoped MCP request fence. Never execution/approval authority.
use super::*;
use fintether_protocol::owner_read::{ReadCall, ReadResult};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    owner: Principal,
    device_key: String,
    gateway_signing_key_id: String,
    call: ReadCall,
}
pub(crate) enum McpRequestClaim {
    Dispatch,
    Existing(Box<ReadResult>),
}
pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("CREATE TABLE IF NOT EXISTS standard_mcp_requests(owner TEXT NOT NULL,client_id TEXT NOT NULL,grant_id TEXT NOT NULL,call_id TEXT NOT NULL,record TEXT NOT NULL,terminal TEXT,expires INTEGER NOT NULL,PRIMARY KEY(owner,client_id,grant_id,call_id)); CREATE INDEX IF NOT EXISTS standard_mcp_requests_expiry ON standard_mcp_requests(expires);")?;
    Ok(())
}
fn live(c: &Connection, r: &Record) -> Result<bool> {
    let g = grants::read(c, &r.call.grant_id, &r.owner)?;
    Ok(g.revoked_at.is_none()
        && g.client_id == r.call.client_id
        && g.device_ids == [r.call.device_id.as_str()]
        && g.scope.iter().any(|s| s == &r.call.tool)
        && read_device(c, &r.call.device_id)?
            .is_some_and(|d| d.owner == r.owner && d.public_key_hex == r.device_key)
        && grants::owned_device(c, &r.owner, &r.call.device_id).is_ok())
}
fn same(r: &Record, c: &ReadCall, owner: &Principal, keys: &ApprovalKeys) -> bool {
    r.owner == *owner
        && r.device_key == keys.device_key
        && r.gateway_signing_key_id == keys.gateway_signing_key_id
        && r.call.call_id == c.call_id
        && r.call.client_id == c.client_id
        && r.call.grant_id == c.grant_id
        && r.call.device_id == c.device_id
        && r.call.tool == c.tool
        && r.call.intent == c.intent
        && r.call.args_digest == c.args_digest
        && (r.call.valid_file_operation() || r.call.valid_declared_operation())
}
fn failure(c: &ReadCall, code: &str) -> Result<McpRequestClaim> {
    Ok(McpRequestClaim::Existing(Box::new(ReadResult {
        call_id: c.call_id.clone(),
        request_digest: c.digest().map_err(|_| PairingError::Invalid)?,
        result: None,
        error_code: Some(code.into()),
        approval: None,
    })))
}
impl PairingStore {
    pub(crate) fn claim_mcp_request(
        &mut self,
        owner: &Principal,
        access: &str,
        call: &ReadCall,
        keys: ApprovalKeys,
        now: i64,
    ) -> Result<McpRequestClaim> {
        let context = self.authorize_mcp(owner, access, now)?;
        if !context.authorizes_file(call)
            || !call.valid(&call.device_id, now)
            || context.device().public_key_hex != keys.device_key
        {
            return Err(PairingError::Denied);
        }
        let record = Record {
            owner: owner.clone(),
            device_key: keys.device_key.clone(),
            gateway_signing_key_id: keys.gateway_signing_key_id.clone(),
            call: call.clone(),
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !live(&tx, &record)? {
            return Err(PairingError::Denied);
        }
        // Prune DATA only. Never erase a fence and make an uncertain identity new.
        tx.execute("UPDATE standard_mcp_requests SET terminal=NULL WHERE expires<?1 AND terminal IS NOT NULL",[now])?;
        let mut existing:Option<(String,Option<String>)>=tx.query_row("SELECT record,terminal FROM standard_mcp_requests WHERE owner=?1 AND client_id=?2 AND grant_id=?3 AND call_id=?4",params![owner_json(owner)?,call.client_id,call.grant_id,call.call_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if existing.is_none() {
            let total: i64 =
                tx.query_row("SELECT count(*) FROM standard_mcp_requests", [], |r| {
                    r.get(0)
                })?;
            if total >= 10000 {
                return Err(PairingError::Limited);
            }
            // Upgrade/adoption: an existing canonical call is NEVER new work,
            // even if it predates the MCP fence table or its daemon pause is lost.
            let previous: Option<String> = tx
                .query_row(
                    "SELECT request_id FROM standard_approvals WHERE grant_id=?1 AND call_id=?2",
                    params![call.grant_id, call.call_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = previous {
                let r = approvals::load(&tx, &id, owner)?;
                let old = Record {
                    owner: r.owner,
                    device_key: r.device_key,
                    gateway_signing_key_id: r.gateway_signing_key_id,
                    call: r.call,
                };
                if !same(&old, call, owner, &keys) {
                    return Err(PairingError::Conflict);
                }
                let encoded = serde_json::to_string(&old).map_err(|_| PairingError::Storage)?;
                if encoded.len() > 16384 {
                    return Err(PairingError::Limited);
                }
                tx.execute(
                    "INSERT INTO standard_mcp_requests VALUES(?1,?2,?3,?4,?5,NULL,?6)",
                    params![
                        owner_json(owner)?,
                        call.client_id,
                        call.grant_id,
                        call.call_id,
                        encoded,
                        old.call.expires_at
                    ],
                )?;
                existing = Some((encoded, None));
            }
        }
        if let Some((saved, terminal)) = existing {
            let saved: Record = serde_json::from_str(&saved).map_err(|_| PairingError::Storage)?;
            if !same(&saved, call, owner, &keys) || !context.authorizes_file(&saved.call) {
                return Err(PairingError::Conflict);
            }
            let approval: Option<String> = tx
                .query_row(
                    "SELECT request_id FROM standard_approvals WHERE grant_id=?1 AND call_id=?2",
                    params![call.grant_id, call.call_id],
                    |r| r.get(0),
                )
                .optional()?;
            let outcome = if let Some(id) = approval {
                let r = approvals::refreshed(&tx, approvals::load(&tx, &id, owner)?, now)?;
                if !approvals::live(&tx, &r)?
                    || now > r.needs.expires_at
                    || r.call.digest().map_err(|_| PairingError::Invalid)?
                        != saved.call.digest().map_err(|_| PairingError::Invalid)?
                {
                    return Err(PairingError::Denied);
                }
                if let Some(result) = r.result {
                    if !result.matches(&saved.call) || result.approval.is_some() {
                        return Err(PairingError::Storage);
                    }
                    McpRequestClaim::Existing(Box::new(result))
                } else if r.state == "pending" {
                    McpRequestClaim::Existing(Box::new(ReadResult {
                        call_id: saved.call.call_id.clone(),
                        request_digest: saved.call.digest().map_err(|_| PairingError::Invalid)?,
                        result: None,
                        error_code: None,
                        approval: Some(r.needs),
                    }))
                } else {
                    failure(
                        &saved.call,
                        match r.state.as_str() {
                            "cancelled" => "cancelled",
                            "expired" => "timed_out",
                            "denied" => "approval_denied",
                            _ => "request_in_progress",
                        },
                    )?
                }
            } else if now > saved.call.expires_at {
                failure(&saved.call, "request_uncertain")?
            } else if let Some(terminal) = terminal {
                let result: ReadResult =
                    serde_json::from_str(&terminal).map_err(|_| PairingError::Storage)?;
                if !result.matches(&saved.call) || result.approval.is_some() {
                    return Err(PairingError::Storage);
                }
                McpRequestClaim::Existing(Box::new(result))
            } else {
                failure(&saved.call, "request_in_progress")?
            };
            tx.commit()?;
            return Ok(outcome);
        }
        let total: i64 = tx.query_row("SELECT count(*) FROM standard_mcp_requests", [], |r| {
            r.get(0)
        })?;
        if total >= 10000 {
            return Err(PairingError::Limited);
        }
        let encoded = serde_json::to_string(&record).map_err(|_| PairingError::Storage)?;
        if encoded.len() > 16384 {
            return Err(PairingError::Limited);
        }
        tx.execute(
            "INSERT INTO standard_mcp_requests VALUES(?1,?2,?3,?4,?5,NULL,?6)",
            params![
                owner_json(owner)?,
                call.client_id,
                call.grant_id,
                call.call_id,
                encoded,
                call.expires_at
            ],
        )?;
        tx.commit()?;
        Ok(McpRequestClaim::Dispatch)
    }
    pub(crate) fn complete_mcp_request(
        &mut self,
        owner: &Principal,
        access: &str,
        call: &ReadCall,
        result: &ReadResult,
        now: i64,
    ) -> Result<()> {
        let context = self.authorize_mcp(owner, access, now)?;
        if !context.authorizes_file(call) || !result.matches(call) {
            return Err(PairingError::Denied);
        }
        // A pause remains canonical live approval state, NOT terminal cache data.
        if result.approval.is_some() {
            return Ok(());
        }
        if now > call.expires_at {
            return Err(PairingError::Expired);
        }
        let encoded = serde_json::to_string(result).map_err(|_| PairingError::Storage)?;
        if encoded.len() > 8192 {
            return Err(PairingError::Limited);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let saved:String=tx.query_row("SELECT record FROM standard_mcp_requests WHERE owner=?1 AND client_id=?2 AND grant_id=?3 AND call_id=?4",params![owner_json(owner)?,call.client_id,call.grant_id,call.call_id],|r|r.get(0))?;
        let saved: Record = serde_json::from_str(&saved).map_err(|_| PairingError::Storage)?;
        if saved.owner != *owner
            || saved.call.digest().map_err(|_| PairingError::Invalid)?
                != call.digest().map_err(|_| PairingError::Invalid)?
            || !live(&tx, &saved)?
        {
            return Err(PairingError::Denied);
        }
        tx.execute("UPDATE standard_mcp_requests SET terminal=?5 WHERE owner=?1 AND client_id=?2 AND grant_id=?3 AND call_id=?4",params![owner_json(owner)?,call.client_id,call.grant_id,call.call_id,encoded])?;
        tx.commit()?;
        Ok(())
    }
}
