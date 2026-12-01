use fintether_protocol::schema::{export_schemas_json, test_vectors};

#[test]
fn schemas_and_vectors_are_stable() {
    let schemas = export_schemas_json();
    assert!(schemas.get("envelope").is_some());
    let vectors = test_vectors();
    assert_eq!(vectors["protocol_version"], 1);
    assert!(vectors["error_codes"].as_array().unwrap().len() >= 5);
}
