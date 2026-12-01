use fintether_protocol::Principal;
use serde_json::json;

fn owner() -> Principal {
    Principal {
        tenant_id: "default".into(),
        issuer: "https://bridge.example/identity/local".into(),
        subject: "c89111ce-910b-4f42-a1c0-41c27efe3bb0".into(),
    }
}

#[test]
fn ownership_requires_every_principal_component() {
    let original = owner();
    for changed in [
        Principal {
            tenant_id: "other".into(),
            ..owner()
        },
        Principal {
            issuer: "https://other.example/identity/local".into(),
            ..owner()
        },
        Principal {
            subject: "other".into(),
            ..owner()
        },
    ] {
        assert_ne!(original, changed);
    }
    assert_eq!(original, owner());
}

#[test]
fn principal_roundtrip_keeps_exact_identity_not_display_aliases() {
    let principal = owner();
    let value = serde_json::to_value(&principal).unwrap();
    assert_eq!(
        value,
        json!({
            "tenant_id": "default",
            "issuer": "https://bridge.example/identity/local",
            "subject": "c89111ce-910b-4f42-a1c0-41c27efe3bb0"
        })
    );
    assert_eq!(
        serde_json::from_value::<Principal>(value).unwrap(),
        principal
    );
    assert!(serde_json::from_value::<Principal>(json!({
        "tenant_id": "default", "issuer": principal.issuer, "email": "owner@example.test"
    }))
    .is_err());
    assert!(serde_json::from_value::<Principal>(json!({
        "tenant_id": "default", "issuer": principal.issuer,
        "subject": principal.subject, "email": "owner@example.test"
    }))
    .is_err());
}
