use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const OLLAMA_LOCAL_URL: &str = "http://127.0.0.1:11434";
const OLLAMA_LIBRARY_URL: &str = "https://ollama.com";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnalysisRequest {
    project_path: String,
    model: String,
    language: String,
    no_ai: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AnalysisResponse {
    exit_code: i32,
    transcript: String,
    duration_ms: u128,
    command: Vec<String>,
    working_directory: String,
}

#[derive(Debug, Deserialize)]
struct OllamaTagsResponse {
    models: Vec<OllamaTagModel>,
}

#[derive(Debug, Deserialize)]
struct OllamaTagModel {
    name: String,
    size: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OllamaModelEntry {
    name: String,
    installed: bool,
    size: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OllamaModelsPayload {
    models: Vec<OllamaModelEntry>,
    local_available: bool,
    library_available: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct OllamaPullResponse {
    status: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OllamaPullRequest<'a> {
    name: &'a str,
    stream: bool,
}

#[tauri::command]
async fn run_project_analysis(request: AnalysisRequest) -> Result<AnalysisResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = repo_root()?;
        let (program, mut args) = resolve_sra_invocation(&root);

        args.push("project-analyze".to_string());
        args.push("--project-path".to_string());
        args.push(request.project_path.clone());
        args.push("--model".to_string());
        args.push(request.model.clone());
        args.push("--python".to_string());
        args.push("auto".to_string());
        if request.no_ai {
            args.push("--no-ai".to_string());
        }

        let started = Instant::now();
        let output = Command::new(&program)
            .args(&args)
            .current_dir(&root)
            .env("SRA_LANGUAGE", &request.language)
            .env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .output()
            .map_err(|err| format!("Failed to start analysis process: {err}"))?;

        let mut transcript = String::from_utf8_lossy(&output.stdout).to_string();
        if !output.stderr.is_empty() {
            if !transcript.ends_with('\n') {
                transcript.push('\n');
            }
            transcript.push_str(&String::from_utf8_lossy(&output.stderr));
        }

        Ok(AnalysisResponse {
            exit_code: output.status.code().unwrap_or(-1),
            transcript,
            duration_ms: started.elapsed().as_millis(),
            command: std::iter::once(program.to_string_lossy().to_string())
                .chain(args.iter().cloned())
                .collect(),
            working_directory: root.display().to_string(),
        })
    })
    .await
    .map_err(|err| format!("Analysis task failed: {err}"))?
}

#[tauri::command]
fn list_ollama_models() -> Result<OllamaModelsPayload, String> {
    let local_result = fetch_ollama_tags(OLLAMA_LOCAL_URL);
    let library_result = fetch_ollama_tags(OLLAMA_LIBRARY_URL);

    let local_available = local_result.is_ok();
    let library_available = library_result.is_ok();

    let mut merged: BTreeMap<String, OllamaModelEntry> = BTreeMap::new();

    if let Ok(models) = library_result {
        for model in models {
            merged.entry(model.name.clone()).or_insert(OllamaModelEntry {
                name: model.name,
                installed: false,
                size: model.size,
            });
        }
    }

    if let Ok(models) = local_result {
        for model in models {
            let entry = merged.entry(model.name.clone()).or_insert(OllamaModelEntry {
                name: model.name.clone(),
                installed: true,
                size: model.size,
            });
            entry.installed = true;
            if entry.size.is_none() {
                entry.size = model.size;
            }
        }
    }

    if merged.is_empty() {
        return Err("Ollama model list could not be loaded. Check the local Ollama service or internet access for the library list.".to_string());
    }

    let mut models: Vec<_> = merged.into_values().collect();
    models.sort_by(|left, right| {
        right
            .installed
            .cmp(&left.installed)
            .then_with(|| left.name.cmp(&right.name))
    });

    Ok(OllamaModelsPayload {
        models,
        local_available,
        library_available,
    })
}

#[tauri::command]
fn pull_ollama_model(model: String) -> Result<String, String> {
    let body = serde_json::to_string(&OllamaPullRequest {
        name: &model,
        stream: false,
    })
    .map_err(|err| format!("Failed to build Ollama request: {err}"))?;

    let raw = run_curl(&[
        "-fsSL",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-d",
        &body,
        &format!("{OLLAMA_LOCAL_URL}/api/pull"),
    ])
    .map_err(|err| format!("Failed to reach the local Ollama service: {err}"))?;

    if raw.trim().is_empty() {
        return Ok("success".to_string());
    }

    serde_json::from_str::<OllamaPullResponse>(&raw)
        .map(|payload| payload.status)
        .or_else(|_| serde_json::from_str::<serde_json::Value>(&raw).map(|_| "success".to_string()))
        .map_err(|err| format!("Failed to parse Ollama download response: {err}"))
}

fn fetch_ollama_tags(base_url: &str) -> Result<Vec<OllamaTagModel>, String> {
    let raw = run_curl(&["-fsSL", &format!("{base_url}/api/tags")])?;
    serde_json::from_str::<OllamaTagsResponse>(&raw)
        .map(|payload| payload.models)
        .map_err(|err| format!("Invalid Ollama response: {err}"))
}

fn run_curl(args: &[&str]) -> Result<String, String> {
    let output = Command::new("curl")
        .args(args)
        .output()
        .map_err(|err| format!("curl is unavailable: {err}"))?;

    if output.status.success() {
        return String::from_utf8(output.stdout)
            .map_err(|err| format!("curl returned non-UTF8 output: {err}"));
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stderr.is_empty() {
        Err(stderr)
    } else if !stdout.is_empty() {
        Err(stdout)
    } else {
        Err(format!("curl exited with status {}", output.status))
    }
}

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .ok_or_else(|| "Failed to resolve repository root".to_string())
}

fn resolve_sra_invocation(root: &Path) -> (PathBuf, Vec<String>) {
    let binary_name = if cfg!(target_os = "windows") { "sra.exe" } else { "sra" };
    let debug_bin = root.join("target").join("debug").join(binary_name);
    let release_bin = root.join("target").join("release").join(binary_name);

    if cfg!(debug_assertions) && debug_bin.exists() {
        return (debug_bin, Vec::new());
    }

    if release_bin.exists() {
        return (release_bin, Vec::new());
    }

    if debug_bin.exists() {
        return (debug_bin, Vec::new());
    }

    (
        PathBuf::from("cargo"),
        vec!["run".into(), "-p".into(), "sra-cli".into(), "--release".into(), "--".into()],
    )
}

pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            run_project_analysis,
            list_ollama_models,
            pull_ollama_model
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
