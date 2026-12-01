//! Local owner operations, independent of gateway authentication and grants.
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use fintether_runtime::{Manager, Status};
use std::path::PathBuf;

#[derive(Clone, Copy, ValueEnum)]
enum Language {
    Python,
    Node,
}

#[derive(Clone, Copy, ValueEnum)]
enum Source {
    Managed,
    Existing,
}
impl Language {
    fn name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Node => "node",
        }
    }
}

#[derive(Parser)]
#[command(
    name = "fintetherd env",
    about = "Prepare and verify private device execution runtimes. Does not grant remote access."
)]
struct Args {
    /// Existing parent required. Unix directories must be owner-only (0700).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Install the pinned runtime for this OS/CPU, then execute its self-test.
    Prepare {
        #[arg(value_enum)]
        language: Language,
        /// Offline archive; must match the built-in catalog's SHA-256.
        #[arg(long)]
        archive: Option<PathBuf>,
    },
    /// Return real readiness (JSON). Missing/broken is reported explicitly.
    List,
    /// Verify an installed runtime. Exit with an error if unavailable.
    Check {
        #[arg(value_enum)]
        language: Language,
        #[arg(long, value_enum, default_value = "managed")]
        source: Source,
    },
    /// Trust an explicit existing interpreter after executing a fixed self-test.
    Register {
        #[arg(value_enum)]
        language: Language,
        #[arg(long)]
        executable: PathBuf,
    },
    /// Print the compiled-in package catalog. No downloads or execution.
    Catalog,
}

pub async fn run() -> Result<()> {
    let args = Args::parse_from(
        std::iter::once(std::ffi::OsString::from("fintetherd env"))
            .chain(std::env::args_os().skip(2)),
    );
    if matches!(args.command, Action::Catalog) {
        println!(
            "{}",
            serde_json::to_string_pretty(&fintether_runtime::catalog::catalog())?
        );
        return Ok(());
    }
    let manager = Manager::new(
        args.data_dir
            .as_deref()
            .context("--data-dir is required for prepare, register, list and check")?,
    )?;
    match args.command {
        Action::Prepare { language, archive } => {
            eprintln!(
                "Preparing {} for {}/{}; verifying pinned archive and executing self-test…",
                language.name(),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            let env = manager.prepare(language.name(), archive.as_deref()).await?;
            println!("{}", serde_json::to_string_pretty(&env)?);
        }
        Action::List => {
            let mut result = Vec::new();
            for language in [Language::Python, Language::Node] {
                result.push(manager.inspect(language.name()).await?);
                if let Some(existing) = manager.inspect_existing(language.name()).await? {
                    result.push(existing);
                }
            }
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Action::Check { language, source } => {
            let env = match source {
                Source::Managed => manager.inspect(language.name()).await?,
                Source::Existing => manager
                    .inspect_existing(language.name())
                    .await?
                    .context("no existing interpreter registered")?,
            };
            let ready = matches!(env.status, Status::Ready);
            println!("{}", serde_json::to_string_pretty(&env)?);
            ensure!(ready, "runtime is not ready");
        }
        Action::Register {
            language,
            executable,
        } => {
            let env = manager
                .register_existing(language.name(), &executable)
                .await?;
            println!("{}", serde_json::to_string_pretty(&env)?);
        }
        Action::Catalog => unreachable!(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    #[test]
    fn environment_cli_accepts_global_option_on_either_side_of_subcommand() {
        Args::command().debug_assert();
        for values in [
            vec!["env", "--data-dir", "private data", "prepare", "python"],
            vec!["env", "prepare", "node", "--data-dir", "private data"],
            vec!["env", "catalog"],
        ] {
            assert!(Args::try_parse_from(values).is_ok());
        }
    }
}
