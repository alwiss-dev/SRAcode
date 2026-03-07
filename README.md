# Security Resilience Analyzer (SRA)

English | [Türkçe](README.tr.md)

SRA is a CLI tool for attack-path and resilience analysis on system topologies.

Given a JSON/YAML topology, it builds an attack graph, propagates compromise probabilities, computes a resilience score, and can optionally run local AI post-analysis.

## Core Features

- Attack graph generation from JSON/YAML topology files
- Probabilistic risk propagation per node
- Attack path discovery and path scoring
- Lateral movement and blast radius insights
- Security Resilience Score (0-100)
- Optional local AI explanations and what-if simulation

## How It Works

```text
topology.json / .yaml
        |
        v
  sra-core (Rust)
  |-- graph builder      - petgraph-backed attack graph
  |-- risk propagation   - Bayesian P(compromise) per node
  |-- path finder        - DFS all paths + Dijkstra max-probability
  |-- lateral movement   - blast radius and pivot scores
  `-- scorer             - Security Resilience Score [0-100]
        |
        v JSON pipe
  Python AI Layer
  |-- agent.py           - 4-section structured analysis (Ollama)
  |-- explanation_gen.py - narrative attack path explanations
  |-- policy_auditor.py  - IAM / trust policy audit
  `-- whatif_engine.py   - what-if scenario simulation
```

## Requirements

| Tool | Version | Why |
|------|---------|-----|
| Rust | >= 1.78 | Core engine |
| Python | >= 3.11 | AI layer utilities |
| Ollama | >= 0.3 | Local LLM inference (optional AI features) |

```bash
# Install Ollama (optional, needed for AI commands): https://ollama.com
ollama pull llama3.2

# Install Python dependencies
pip install -r ai/requirements.txt
```

## Quick Start

### 1. Build

```bash
cargo build --release
# Binary path: target/release/sra
```

### 2. Run an Analysis

```bash
# Human-readable summary
cargo run -p sra-cli -- analyze --input schemas/examples/web_app_topology.json

# JSON report output
cargo run -p sra-cli -- analyze \
  --input schemas/examples/web_app_topology.json \
  --format json \
  --output report.json

# Cloud infrastructure example
cargo run -p sra-cli -- analyze \
  --input schemas/examples/cloud_infra_topology.yaml
```

### 3. Focused Commands

```bash
# Resilience score only
cargo run -p sra-cli -- score --input schemas/examples/web_app_topology.json

# Enumerate attack paths
cargo run -p sra-cli -- paths \
  --input schemas/examples/web_app_topology.json \
  --from attacker --to secrets
```

## AI Features (Optional)

```bash
# Full analysis + AI interpretation
cargo run -p sra-cli -- ai-analyze \
  --input schemas/examples/web_app_topology.json \
  --model llama3.2

# IAM/trust policy audit
python ai/policy_auditor.py --policy my_iam_policy.json

# What-if simulation (uses a generated JSON report)
cargo run -p sra-cli -- analyze \
  --input schemas/examples/web_app_topology.json \
  --format json --output report.json

python ai/whatif_engine.py \
  --report report.json \
  --scenario "What if the API Gateway is compromised directly by an SSRF attack?"
```

## Defining a Topology

SRA accepts topology input as JSON or YAML. Full schema: [schemas/topology.schema.json](schemas/topology.schema.json).

```json
{
  "metadata": { "name": "My System", "env": "production" },
  "nodes": [
    {
      "id": "attacker",
      "name": "External Attacker",
      "node_type": "user_role",
      "criticality": 0.1,
      "compromise_probability": 1.0
    },
    {
      "id": "api",
      "name": "API Server",
      "node_type": "backend",
      "criticality": 0.8
    },
    {
      "id": "db",
      "name": "Database",
      "node_type": "database",
      "criticality": 0.95
    }
  ],
  "edges": [
    { "source": "attacker", "target": "api", "edge_type": "access", "weight": 0.7 },
    { "source": "api", "target": "db", "edge_type": "read_write", "weight": 0.8 }
  ]
}
```

### Node Types

`service`, `database`, `frontend`, `backend`, `user_role`, `secret_store`, `iot_device`, `api_gateway`, `cloud_function`, `custom`

### Edge Types

`access`, `communicate`, `control`, `read_write`, `trust`, `dependency`, `custom`

### Edge Weight Guidelines

| Weight | Meaning |
|--------|---------|
| 0.9-1.0 | Trivially exploitable (unauthenticated, public) |
| 0.6-0.8 | Moderate difficulty (requires credentials or CVE) |
| 0.3-0.5 | High difficulty (MFA, restricted network) |
| 0.0-0.2 | Near-impossible (air-gapped, hardware security) |

## Running Tests

```bash
# Rust unit + integration tests
cargo test --workspace

# sra-core tests with output
cargo test -p sra-core -- --nocapture

# Python AI tests (mocked, no Ollama required)
cd ai && python -m pytest tests/ -v
```

## Desktop App

SRA now includes a desktop application scaffold built with Tauri and React under `app/desktop`.

```bash
# Install desktop app dependencies
cd app/desktop
npm install

# Start the desktop app in development mode
npm run tauri dev

# Build the frontend only
npm run build
```

The desktop app currently acts as a clearer operator interface on top of the existing Rust CLI pipeline:

- Runs `sra project-analyze` from a desktop UI
- Passes language preference through `SRA_LANGUAGE`
- Shows overview, pipeline, report, and full transcript views
- Reuses the existing `sra-cli` backend instead of duplicating analysis logic

## Project Structure

```text
SRA/
|-- Cargo.toml
|-- crates/
|   |-- sra-core/
|   `-- sra-cli/
|-- ai/
|-- app/desktop/
|-- schemas/
|-- config/default.toml
`-- docs/architecture.md
```

## Extending SRA

### Add a New Node Type
1. Add a variant to `NodeType` in `crates/sra-core/src/graph/node.rs`.
2. Update `Display` and `schemas/topology.schema.json`.

### Add a New Edge Type
1. Add a variant to `EdgeType` in `crates/sra-core/src/graph/edge.rs`.
2. Update the schema.

### Add a New Analysis Pass
1. Create a module under `crates/sra-core/src/engine/`.
2. Export it from `engine/mod.rs`.
3. Add results to `AnalysisReport` in `output/report.rs`.
4. Wire it into `analyze`.

### Switch the AI Provider
Replace `OllamaClient` in `ai/agent.py` with an OpenAI-compatible client.
`SRAAgent.analyze()` can stay unchanged.

## License

MIT
