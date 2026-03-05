//! `sra policy-audit` — audit an IAM / trust policy file.
//!
//! Passes the policy document to the Python policy auditor which performs:
//! - Deterministic pre-screening (wildcard actions, privilege escalation patterns).
//! - AI-powered deep audit via Ollama.
//!
//! Workflow:
//! 1. Validate the policy file exists.
//! 2. Spawn `ai/policy_auditor.py` with the policy path.
//! 3. Stream the auditor's output directly to stdout.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use clap::Args;

// ---------------------------------------------------------------------------
// Args
// ---------------------------------------------------------------------------

#[derive(Args, Debug)]
pub struct PolicyAuditArgs {
    /// Path to the IAM / trust policy JSON or YAML file.
    #[arg(short, long)]
    pub policy: PathBuf,

    /// Ollama model name.
    #[arg(long, default_value = "llama3.2", env = "SRA_MODEL")]
    pub model: String,

    /// Ollama server base URL.
    #[arg(long, default_value = "http://localhost:11434", env = "SRA_OLLAMA_URL")]
    pub ollama_url: String,

    /// Path to the Python policy auditor script.
    #[arg(long, default_value = "ai/policy_auditor.py")]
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

pub fn run(args: PolicyAuditArgs) -> Result<()> {
    if !args.policy.exists() {
        anyhow::bail!(
            "Policy file not found: {}",
            args.policy.display()
        );
    }

    if !args.ai_script.exists() {
        anyhow::bail!(
            "Python script not found: {}\n\
             Tip: run `pip install -r ai/requirements.txt` and ensure the file path is correct.",
            args.ai_script.display()
        );
    }

    let mut child = Command::new(&args.python)
        .arg(&args.ai_script)
        .arg("--policy")
        .arg(&args.policy)
        .arg("--model")
        .arg(&args.model)
        .arg("--ollama-url")
        .arg(&args.ollama_url)
        .arg("--language")
        .arg(&args.language)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| {
            format!(
                "Failed to spawn Python interpreter '{}'. Is Python installed?",
                args.python
            )
        })?;

    let status = child.wait().context("Python policy auditor process did not finish")?;
    if !status.success() {
        anyhow::bail!("Python policy auditor exited with status: {}", status);
    }

    Ok(())
}
