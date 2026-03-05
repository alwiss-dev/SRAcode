//! `sra explain` — generate natural-language narratives for attack paths.
//!
//! Reads a saved SRA JSON report and invokes the Python explanation generator
//! to produce human-readable descriptions of the enumerated attack paths.
//!
//! Workflow:
//! 1. Validate the report file exists.
//! 2. Spawn `ai/explanation_gen.py` with the report path and optional path key.
//! 3. Stream the generator's output directly to stdout.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use clap::Args;

// ---------------------------------------------------------------------------
// Args
// ---------------------------------------------------------------------------

#[derive(Args, Debug)]
pub struct ExplainArgs {
    /// Path to a saved SRA JSON report (from `sra analyze --format json`).
    #[arg(short, long)]
    pub report: PathBuf,

    /// Specific path key to explain (e.g. "attacker→secrets").
    /// If omitted, all attack paths in the report are explained.
    #[arg(long)]
    pub path: Option<String>,

    /// Ollama model name.
    #[arg(long, default_value = "llama3.2", env = "SRA_MODEL")]
    pub model: String,

    /// Ollama server base URL.
    #[arg(long, default_value = "http://localhost:11434", env = "SRA_OLLAMA_URL")]
    pub ollama_url: String,

    /// Path to the Python explanation generator script.
    #[arg(long, default_value = "ai/explanation_gen.py")]
    pub ai_script: PathBuf,

    /// Python interpreter to use.
    #[arg(long, default_value = "python")]
    pub python: String,

    /// Output language: "auto" (detect from LANG env), "tr", "en", or any BCP-47 two-letter code.
    #[arg(long, default_value = "auto")]
    pub language: String,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub fn run(args: ExplainArgs) -> Result<()> {
    if !args.report.exists() {
        anyhow::bail!(
            "Report file not found: {}\n\
             Tip: generate one with `sra analyze --input <topology> --format json --output report.json`",
            args.report.display()
        );
    }

    if !args.ai_script.exists() {
        anyhow::bail!(
            "Python script not found: {}\n\
             Tip: run `pip install -r ai/requirements.txt` and ensure the file path is correct.",
            args.ai_script.display()
        );
    }

    let mut cmd = Command::new(&args.python);
    cmd.arg(&args.ai_script)
        .arg("--report")
        .arg(&args.report)
        .arg("--model")
        .arg(&args.model)
        .arg("--ollama-url")
        .arg(&args.ollama_url)
        .arg("--language")
        .arg(&args.language)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    if let Some(ref path_key) = args.path {
        cmd.arg("--path").arg(path_key);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| {
            format!(
                "Failed to spawn Python interpreter '{}'. Is Python installed?",
                args.python
            )
        })?;

    let status = child.wait().context("Python explanation generator process did not finish")?;
    if !status.success() {
        anyhow::bail!("Python explanation generator exited with status: {}", status);
    }

    Ok(())
}
