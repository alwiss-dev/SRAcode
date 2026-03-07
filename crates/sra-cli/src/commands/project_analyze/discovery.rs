use std::collections::BTreeSet;
use std::path::Path;
use walkdir::WalkDir;
use anyhow::Result;
use super::utils::{is_ignored_dir, should_content_scan};

#[derive(Debug, Default)]
pub struct Discovery {
    pub files_scanned: usize,
    pub has_frontend: bool,
    pub has_node_backend: bool,
    pub has_python_backend: bool,
    pub has_rust_backend: bool,
    pub has_go_backend: bool,
    pub has_java_backend: bool,
    pub has_csharp_backend: bool,
    pub has_php_backend: bool,
    pub has_ruby_backend: bool,
    pub has_api_gateway_hint: bool,
    pub has_cloud_hint: bool,
    pub has_secret_hint: bool,
    pub has_cicd_hint: bool,
    pub has_k8s_hint: bool,
    pub has_terraform_hint: bool,
    pub has_message_broker: bool,
    pub db_kinds: BTreeSet<String>,
    pub cache_kinds: BTreeSet<String>,
    pub policy_files: Vec<String>,
}

pub fn discover_project(root: &Path) -> Result<Discovery> {
    let mut d = Discovery::default();

    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e.path()))
    {
        let entry = match entry {
            Ok(v) => v,
            Err(_) => continue,
        };

        if !entry.file_type().is_file() {
            continue;
        }

        d.files_scanned += 1;
        let path = entry.path();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();

        match file_name.as_str() {
            "package.json" => {
                d.has_node_backend = true;
                if let Ok(content) = std::fs::read_to_string(path) {
                    let lc = content.to_lowercase();
                    if lc.contains("react") || lc.contains("next") || lc.contains("vue") {
                        d.has_frontend = true;
                    }
                    if lc.contains("express")
                        || lc.contains("nest")
                        || lc.contains("koa")
                        || lc.contains("fastify")
                    {
                        d.has_node_backend = true;
                    }
                }
            }
            "requirements.txt" | "pyproject.toml" | "poetry.lock" | "pipfile" | "setup.py" => {
                d.has_python_backend = true;
            }
            "cargo.toml" => {
                d.has_rust_backend = true;
            }
            "go.mod" => {
                d.has_go_backend = true;
            }
            "pom.xml" | "build.gradle" | "build.gradle.kts" => {
                d.has_java_backend = true;
            }
            "composer.json" => {
                d.has_php_backend = true;
            }
            "gemfile" => {
                d.has_ruby_backend = true;
            }
            "dockerfile" => {
                d.has_k8s_hint = true;
            }
            "docker-compose.yml"
            | "docker-compose.yaml"
            | "nginx.conf"
            | "traefik.yml"
            | "traefik.yaml"
            | "caddyfile" => {
                d.has_api_gateway_hint = true;
            }
            _ => {
                if file_name.ends_with(".csproj") || file_name.ends_with(".fsproj") {
                    d.has_csharp_backend = true;
                }
                if file_name.ends_with(".tf") {
                    d.has_terraform_hint = true;
                }
            }
        }

        if (file_name.contains("policy")
            || file_name.contains("iam")
            || file_name.contains("rbac")
            || file_name.contains("trust")
            || file_name.contains("permissions"))
            && (file_name.ends_with(".json")
                || file_name.ends_with(".yaml")
                || file_name.ends_with(".yml"))
        {
            d.policy_files.push(
                path.strip_prefix(root)
                    .unwrap_or(path)
                    .display()
                    .to_string(),
            );
        }

        if path.components().any(|c| {
            let s = c.as_os_str().to_string_lossy().to_lowercase();
            s == ".github" || s == ".gitlab" || s == ".circleci" || s == "jenkinsfile"
        }) {
            d.has_cicd_hint = true;
        }

        if should_content_scan(path) {
            if let Ok(content) = std::fs::read_to_string(path) {
                let lc = content.to_lowercase();

                if lc.contains("api gateway") || lc.contains("apigateway") || lc.contains("ingress")
                {
                    d.has_api_gateway_hint = true;
                }
                if lc.contains("aws_lambda")
                    || lc.contains("cloud function")
                    || lc.contains("serverless")
                {
                    d.has_cloud_hint = true;
                }
                if lc.contains("secretsmanager")
                    || lc.contains("vault")
                    || lc.contains("jwt_secret")
                    || lc.contains("api_key")
                    || lc.contains("dotenv")
                {
                    d.has_secret_hint = true;
                }
                if lc.contains("kafka")
                    || lc.contains("rabbitmq")
                    || lc.contains("sqs")
                    || lc.contains("nats")
                    || lc.contains("amqp")
                {
                    d.has_message_broker = true;
                }
                if lc.contains("kubernetes") || lc.contains("k8s") || lc.contains("helm") {
                    d.has_k8s_hint = true;
                }

                for db in [
                    "postgres",
                    "mysql",
                    "mongodb",
                    "dynamodb",
                    "sqlite",
                    "mariadb",
                    "oracle",
                    "sqlserver",
                ] {
                    if lc.contains(db) {
                        d.db_kinds.insert(db.to_string());
                    }
                }

                for cache in ["redis", "memcached"] {
                    if lc.contains(cache) {
                        d.cache_kinds.insert(cache.to_string());
                    }
                }
            }
        }
    }

    Ok(d)
}
