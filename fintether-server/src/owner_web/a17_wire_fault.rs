//! Combined A-17 / AC-2: hostile `approval_decision` mutations on the real gateway send path.

use serde_json::Value;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecisionField {
    RequestId,
    DeviceId,
    CallId,
    Tool,
    Intent,
    ArgsDigest,
    Nonce,
    Decision,
    ExpiresAt,
}

impl DecisionField {
    pub(crate) const ALL: [Self; 9] = [
        Self::RequestId,
        Self::DeviceId,
        Self::CallId,
        Self::Tool,
        Self::Intent,
        Self::ArgsDigest,
        Self::Nonce,
        Self::Decision,
        Self::ExpiresAt,
    ];

    fn wire_key(self) -> &'static str {
        match self {
            Self::RequestId => "request_id",
            Self::DeviceId => "device_id",
            Self::CallId => "call_id",
            Self::Tool => "tool",
            Self::Intent => "intent",
            Self::ArgsDigest => "args_digest",
            Self::Nonce => "nonce",
            Self::Decision => "decision",
            Self::ExpiresAt => "expires_at",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MutationKind {
    Drop,
    Alter,
    Swap,
}

#[derive(Clone, Debug)]
pub(crate) struct ActiveFault {
    pub(crate) kind: MutationKind,
    pub(crate) field: DecisionField,
    /// Another pending call's canonical `decision` object for swap mutations.
    pub(crate) swap_source: Option<Value>,
}

static ACTIVE: Mutex<Option<ActiveFault>> = Mutex::new(None);

pub(crate) struct FaultGuard;

impl FaultGuard {
    pub(crate) fn install(fault: ActiveFault) -> Self {
        *ACTIVE.lock().expect("wire fault lock") = Some(fault);
        Self
    }
}

impl Drop for FaultGuard {
    fn drop(&mut self) {
        *ACTIVE.lock().expect("wire fault lock") = None;
    }
}

pub(crate) fn apply_approval_dispatch(params: &mut Value) {
    let Some(fault) = ACTIVE.lock().expect("wire fault lock").clone() else {
        return;
    };
    let decision = params
        .as_object_mut()
        .and_then(|o| o.get_mut("decision"))
        .and_then(Value::as_object_mut);
    let Some(decision) = decision else {
        return;
    };
    let key = fault.field.wire_key();
    match fault.kind {
        MutationKind::Drop => {
            decision.remove(key);
        }
        MutationKind::Alter => {
            decision.insert(
                key.to_string(),
                match fault.field {
                    DecisionField::ExpiresAt => Value::from(0),
                    DecisionField::Intent => Value::from("read"),
                    DecisionField::Decision => Value::from("deny"),
                    _ => Value::from("altered"),
                },
            );
        }
        MutationKind::Swap => {
            if let Some(source) = fault.swap_source.as_ref().and_then(Value::as_object) {
                if let Some(v) = source.get(key) {
                    decision.insert(key.to_string(), v.clone());
                }
            }
        }
    }
}

pub(crate) fn catalog_len() -> usize {
    DecisionField::ALL.len() * 2 + SWAP_FIELDS.len()
}

const SWAP_FIELDS: [DecisionField; 4] = [
    DecisionField::RequestId,
    DecisionField::CallId,
    DecisionField::ArgsDigest,
    DecisionField::Nonce,
];

pub(crate) fn catalog_entry(index: usize) -> (MutationKind, DecisionField) {
    let n = DecisionField::ALL.len();
    let size = n * 2 + SWAP_FIELDS.len();
    let base = index % size;
    if base < n {
        (MutationKind::Drop, DecisionField::ALL[base])
    } else if base < n * 2 {
        (MutationKind::Alter, DecisionField::ALL[base - n])
    } else {
        (MutationKind::Swap, SWAP_FIELDS[base - n * 2])
    }
}
