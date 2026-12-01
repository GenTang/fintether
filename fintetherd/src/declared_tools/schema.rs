use jsonschema::Validator;
use serde_json::Value;

pub fn validate_arguments(schema: &Value, arguments: &Value) -> anyhow::Result<()> {
    if schema.is_null() || schema.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        return Ok(());
    }
    let validator =
        Validator::new(schema).map_err(|e| anyhow::anyhow!("invalid tool schema: {e}"))?;
    if let Err(e) = validator.validate(arguments) {
        anyhow::bail!("arguments failed schema validation: {e}");
    }
    Ok(())
}
