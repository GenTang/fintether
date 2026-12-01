use anyhow::{ensure, Result};
use fintether_protocol::environment::digest;
use serde_json::{json, Value};

pub const VERSION: &str = "managed-environment-recipes-v1";
pub const PY_REQUIREMENTS: &str = include_str!("recipes/python-pptx.requirements.txt");
pub const NODE_PACKAGE: &str = include_str!("recipes/package.json");
pub const NODE_LOCK: &str = include_str!("recipes/package-lock.json");

pub fn language(recipe: &str) -> Result<&'static str> {
    match recipe {
        "python" | "python-pptx" => Ok("python"),
        "node" | "node-pptx" => Ok("node"),
        _ => anyhow::bail!("unsupported_recipe"),
    }
}
pub fn lock_digest(recipe: &str) -> String {
    match recipe {
        "python-pptx" => digest(&(PY_REQUIREMENTS, include_str!("recipes/python-wheels.json"))),
        "node-pptx" => digest(&(NODE_PACKAGE, NODE_LOCK)),
        _ => digest(&"runtime-only-v1"),
    }
}
pub fn wheels() -> Result<Vec<Value>> {
    let files: Vec<Value> = serde_json::from_str(include_str!("recipes/python-wheels.json"))?;
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let files: Vec<_> = files
        .into_iter()
        .filter(|f| {
            let n = f["filename"].as_str().unwrap_or("");
            n.ends_with("none-any.whl")
                || match (os, arch) {
                    ("macos", "aarch64") => {
                        n.contains("macosx") && (n.contains("arm64") || n.contains("universal2"))
                    }
                    ("macos", "x86_64") => {
                        n.contains("macosx") && (n.contains("x86_64") || n.contains("universal2"))
                    }
                    ("linux", "aarch64") => n.contains("manylinux") && n.contains("aarch64"),
                    ("linux", "x86_64") => n.contains("manylinux") && n.contains("x86_64"),
                    ("windows", "aarch64") => n.contains("win_arm64"),
                    ("windows", "x86_64") => n.contains("win_amd64"),
                    _ => false,
                }
        })
        .collect();
    for name in [
        "python-pptx",
        "lxml",
        "Pillow",
        "XlsxWriter",
        "typing_extensions",
    ] {
        ensure!(
            files.iter().any(|v| v["package"] == name),
            "unsupported_dependency_platform: {name}"
        );
    }
    Ok(files)
}
pub fn packages(recipe: &str) -> Result<Value> {
    Ok(match recipe {
        "python-pptx" => Value::Array(wheels()?),
        "node-pptx" => {
            let lock: Value = serde_json::from_str(NODE_LOCK)?;
            Value::Array(lock["packages"].as_object().unwrap().iter().filter(|(p,_)| !p.is_empty()).map(|(p,v)| json!({"path":p,"version":v["version"],"url":v["resolved"],"integrity":v["integrity"]})).collect())
        }
        _ => json!([]),
    })
}
