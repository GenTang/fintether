use std::fs;
use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let out = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "schemas".into()));
    fs::create_dir_all(&out)?;
    let schemas = fintether_protocol::schema::export_schemas_json();
    let vectors = fintether_protocol::schema::test_vectors();
    fs::write(
        out.join("schemas.json"),
        serde_json::to_string_pretty(&schemas)?,
    )?;
    fs::write(
        out.join("test_vectors.json"),
        serde_json::to_string_pretty(&vectors)?,
    )?;
    println!(
        "wrote {} and {}",
        out.join("schemas.json").display(),
        out.join("test_vectors.json").display()
    );
    Ok(())
}
