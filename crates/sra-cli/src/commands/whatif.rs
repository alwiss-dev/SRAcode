//! `sra what-if` — simulate a hypothetical security scenario against a saved report.
//!
//! Workflow:
//! 1. Read an SRA JSON report (produced by `sra analyze --format json`).
//! 2. Spawn the Python what-if engine with the report and scenario description.
//! 3. Stream the engine's output directly to stdout.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use clap::Args;

// ---------------------------------------------------------------------------
// Args
// ---------------------------------------------------------------------------

#[derive(Args, Debug)]
pub struct WhatIfArgs {
    /// Path to a saved SRA JSON report (from `sra analyze --format json`).
    #[arg(short, long)]
    pub report: PathBuf,

    /// Hypothetical scenario to simulate, in natural language.
    ///
    /// Examples:
    ///   "What if the API Gateway is compromised directly?"
    ///   "What if we add MFA to the Auth Service?"
    #[arg(short, long)]
    pub scenario: String,

    /// Ollama model name.
    #[arg(long, default_value = "llama3.2", env = "SRA_MODEL")]
    pub model: String,

    /// Ollama server base URL.
    #[arg(long, default_value = "http://localhost:11434", env = "SRA_OLLAMA_URL")]
    pub ollama_url: String,

    /// Path to the Python what-if engine script.
    #[arg(long, default_value = "ai/whatif_engine.py")]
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

pub fn run(args: WhatIfArgs) -> Result<()> {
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

    // Read report from file and pass it into the Python process via stdin.
    let report_json = std::fs::read_to_string(&args.report)
        .with_context(|| format!("Cannot read report file: {}", args.report.display()))?;

    let mut cmd = Command::new(&args.python);
    cmd.arg(&args.ai_script)
        .arg("--report")
        .arg(&args.report)
        .arg("--scenario")
        .arg(&args.scenario)
        .arg("--model")
        .arg(&args.model)
        .arg("--ollama-url")
        .arg(&args.ollama_url)
        .arg("--language")
        .arg(&args.language)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // whatif_engine.py can also accept the report via stdin for piping.
    // We use the --report file path approach here (simpler, avoids large stdin).
    let _ = report_json; // kept to verify readability above

    let mut child = cmd
        .spawn()
        .with_context(|| {
            format!(
                "Failed to spawn Python interpreter '{}'. Is Python installed?",
                args.python
            )
        })?;

    let status = child.wait().context("Python what-if engine process did not finish")?;
    if !status.success() {
        anyhow::bail!("Python what-if engine exited with status: {}", status);
    }

    Ok(())
}
