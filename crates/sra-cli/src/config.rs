//! SRA CLI configuration loader.
//!
//! Reads `config/default.toml` (or a path supplied via `--config` / `SRA_CONFIG`)
//! and exposes a strongly-typed [`SraConfig`] struct.  Missing fields fall back
//! to their hardcoded defaults, so the config file is entirely optional.
//!
//! # Override priority
//! ```
//! CLI flags  >  SRA_* env vars  >  config file  >  hardcoded defaults
//! ```
//!
//! The [`SraConfig::apply_to_env`] method bridges the config-file values into
//! env vars **only when those env vars have not already been set by the user**.
//! This ensures that an explicit `SRA_MODEL=mistral` env var is never silently
//! overridden by the config file.

use std::path::Path;

use serde::Deserialize;

// ---------------------------------------------------------------------------
// Structs
// ---------------------------------------------------------------------------

/// Top-level SRA configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SraConfig {
    pub ollama: OllamaConfig,
    pub analysis: AnalysisConfig,
    pub scoring: ScoringConfig,
    pub output: OutputConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OllamaConfig {
    pub base_url: String,
    pub model: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AnalysisConfig {
    pub max_paths_per_pair: usize,
    pub auto_entry_threshold: f64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScoringConfig {
    pub high_value_threshold: f64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OutputConfig {
    pub default_format: String,
}

// ---------------------------------------------------------------------------
// Defaults — mirror config/default.toml
// ---------------------------------------------------------------------------

impl Default for SraConfig {
    fn default() -> Self {
        Self {
            ollama: OllamaConfig::default(),
            analysis: AnalysisConfig::default(),
            scoring: ScoringConfig::default(),
            output: OutputConfig::default(),
        }
    }
}

impl Default for OllamaConfig {
    fn default() -> Self {
        Self {
            base_url: "http://localhost:11434".to_string(),
            model: "llama3.2".to_string(),
            timeout_secs: 120,
        }
    }
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            max_paths_per_pair: 20,
            auto_entry_threshold: 0.0,
        }
    }
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            high_value_threshold: 0.8,
        }
    }
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            default_format: "pretty".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Loader
// ---------------------------------------------------------------------------

/// Load configuration from `path`.
///
/// If the file does not exist or cannot be parsed, a default config is
/// returned silently (the config file is always optional).
pub fn load_config(path: &Path) -> SraConfig {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return SraConfig::default(),
    };
    toml::from_str(&content).unwrap_or_default()
}

/// Scan raw CLI args for `--config <path>` or `--config=<path>`.
/// Falls back to the `SRA_CONFIG` env var, then `config/default.toml`.
pub fn pre_scan_config_path() -> std::path::PathBuf {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if args[i] == "--config" {
            if let Some(val) = args.get(i + 1) {
                return std::path::PathBuf::from(val);
            }
        }
        if let Some(val) = args[i].strip_prefix("--config=") {
            return std::path::PathBuf::from(val);
        }
    }
    if let Ok(path) = std::env::var("SRA_CONFIG") {
        return std::path::PathBuf::from(path);
    }
    std::path::PathBuf::from("config/default.toml")
}

// ---------------------------------------------------------------------------
// Env-var bridge
// ---------------------------------------------------------------------------

impl SraConfig {
    /// Write config values into env vars **only if not already set**.
    ///
    /// This bridges the config file into the env-var layer so that Clap's
    /// `#[arg(env = "...")]` attributes pick up config-file defaults while
    /// still respecting explicit user env var overrides.
    pub fn apply_to_env(&self) {
        set_env_if_missing("SRA_MODEL", &self.ollama.model);
        set_env_if_missing("SRA_OLLAMA_URL", &self.ollama.base_url);
        set_env_if_missing("SRA_MAX_PATHS", &self.analysis.max_paths_per_pair.to_string());
        set_env_if_missing("SRA_OLLAMA_TIMEOUT", &self.ollama.timeout_secs.to_string());
    }
}

fn set_env_if_missing(key: &str, value: &str) {
    if std::env::var(key).is_err() {
        // SAFETY: single-threaded at this point (before any spawned threads).
        #[allow(deprecated)]
        std::env::set_var(key, value);
    }
}
