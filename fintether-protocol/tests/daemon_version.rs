use fintether_protocol::daemon_version::{DaemonBuild, DaemonPolicy};
fn build(version: &str) -> DaemonBuild {
    DaemonBuild {
        daemon_security_version: version.into(),
        daemon_build_id: "unit-local-source".into(),
        capabilities: vec!["pairing_key_proof_v1".into()],
    }
}
#[test]
fn admission_uses_semver_precedence_not_strings_or_remote_attestation() {
    let p = DaemonPolicy::new("1.9.0", vec!["1.10.0".into()], vec![]).unwrap();
    assert!(p.admit(&build("1.10.0+local")).is_ok());
    for v in [
        "1.8.9",
        "1.9.0",
        "1.10.0-rc.1",
        "2.0.0",
        "garbage",
        "01.10.0",
        "1.10",
    ] {
        assert!(p.admit(&build(v)).is_err());
    }
}
#[test]
fn future_supported_version_is_admitted_but_required_capability_cannot_be_missing() {
    let p = DaemonPolicy::new(
        "0.1.0",
        vec!["0.1.0".into(), "7.0.0".into()],
        vec!["pairing_key_proof_v1".into()],
    )
    .unwrap();
    assert!(p.admit(&build("7.0.0")).is_ok());
    let mut b = build("0.1.0");
    b.capabilities.clear();
    assert!(p.admit(&b).is_err());
    b.capabilities = vec!["pairing_key_proof_v1".into(), "pairing_key_proof_v1".into()];
    assert!(p.admit(&b).is_err());
}
#[test]
fn metadata_and_policy_are_bounded_and_fail_closed() {
    let p = DaemonPolicy::standard();
    let mut b = build("0.1.0");
    for id in [String::new(), "x".repeat(129), "line\nbreak".into()] {
        b.daemon_build_id = id;
        assert!(p.admit(&b).is_err());
    }
    b = build("0.1.0");
    b.capabilities = vec!["x".repeat(65)];
    assert!(p.admit(&b).is_err());
    b.capabilities = vec!["x".into(); 33];
    assert!(p.admit(&b).is_err());
    assert!(DaemonPolicy::new("bad", vec!["0.1.0".into()], vec![]).is_err());
    assert!(DaemonPolicy::new("0.1.0", vec![], vec![]).is_err());
    assert!(DaemonPolicy::new("0.1.0", vec!["0.0.1".into()], vec![]).is_err());
    assert!(p.admit(&DaemonBuild::pairing_development()).is_ok());
    assert!(!DaemonBuild::pairing_development()
        .capabilities
        .iter()
        .any(|c| c == "paused_caps" || c == "gateway_key_rotation"));
}
