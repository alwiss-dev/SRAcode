# SRA Architecture

## System Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    Security Resilience Analyzer (SRA)                   │
├────────────────────────────┬────────────────────────────────────────────┤
│      INPUT LAYER           │            OUTPUT LAYER                    │
│  ─────────────────         │  ──────────────────────────────            │
│  topology.json / .yaml     │  Pretty-printed CLI summary                │
│  IAM policy files          │  JSON / YAML report                        │
│  CLI flags                 │  AI narrative (4-section structured)       │
└────────────┬───────────────┴──────────────────────┬─────────────────────┘
             │                                      │
             ▼                                      ▲
┌────────────────────────────────────────────────────────────────────────┐
│                        sra-cli (Binary Crate)                          │
│   Commands: analyze | score | paths | ai-analyze                       │
│   - Loads topology files                                               │
│   - Orchestrates the core pipeline                                     │
│   - Spawns Python AI agent (stdin/stdout JSON pipe)                    │
└────────────────────────────┬───────────────────────────────────────────┘
                             │
                             ▼
┌────────────────────────────────────────────────────────────────────────┐
│                       sra-core (Library Crate)                         │
│                                                                        │
│  ┌─────────────────────────────────────────────────────────────┐       │
│  │ graph::builder — TopologyGraph                              │       │
│  │   • DiGraph<NodeData, EdgeData> (petgraph)                  │       │
│  │   • Deserialise from JSON / YAML                            │       │
│  │   • node_index_map: HashMap<String, NodeIndex>              │       │
│  └──────────────────────────┬──────────────────────────────────┘       │
│                             │                                          │
│                             ▼                                          │
│  ┌─────────────────────────────────────────────────────────────┐       │
│  │ engine::propagation — propagate_risk()                      │       │
│  │   • Topological BFS relaxation                              │       │
│  │   • P(v) = 1 − ∏(1 − P(u) · w(u→v)) for all predecessors  │       │
│  │   • Returns: PropagationResult { node_risks[] }             │       │
│  └──────────────────────────┬──────────────────────────────────┘       │
│                             │                                          │
│  ┌───────────────────────── ▼ ──────────────────────────────────┐       │
│  │ engine::path_finder — find_all_paths() / find_shortest_path()│       │
│  │   • DFS enumeration of all simple paths                      │       │
│  │   • Dijkstra with edge cost = –ln(w) for max-probability     │       │
│  │   • Returns: Vec<AttackPath { nodes, path_probability }>     │       │
│  └──────────────────────────┬──────────────────────────────────┘       │
│                             │                                          │
│  ┌────────────────────────── ▼ ─────────────────────────────────┐       │
│  │ engine::lateral_movement — analyze_lateral_movement()        │       │
│  │   • BFS from every node to compute blast radius              │       │
│  │   • pivot_score = blast_radius / (total_nodes − 1)           │       │
│  │   • Returns: LateralMovementReport { pivots[] }              │       │
│  └──────────────────────────┬──────────────────────────────────┘       │
│                             │                                          │
│  ┌────────────────────────── ▼ ─────────────────────────────────┐       │
│  │ scoring::resilience — calculate()                            │       │
│  │   • SRS = 100 × (1 − weighted_exposure)                     │       │
│  │   • weighted_exposure = Σ(crit_i · P_i) / Σ(crit_i)        │       │
│  │   • Sub-scores: attack_surface, critical_asset, lateral      │       │
│  │   • Risk tier: CRITICAL | HIGH | MEDIUM | LOW                │       │
│  └──────────────────────────┬──────────────────────────────────┘       │
│                             │                                          │
│  ┌────────────────────────── ▼ ─────────────────────────────────┐       │
│  │ output::report — AnalysisReport                              │       │
│  │   • Aggregates all results                                   │       │
│  │   • to_json_pretty() / to_yaml() / print_summary()          │       │
│  └─────────────────────────────────────────────────────────────┘       │
└────────────────────────────────────────────────────────────────────────┘
                             │
                        JSON pipe
                             │
                             ▼
┌────────────────────────────────────────────────────────────────────────┐
│                      Python AI Layer (ai/)                             │
│                                                                        │
│  agent.py           — SRAAgent: reads JSON report, queries Ollama,    │
│                        produces 4-section structured analysis          │
│                                                                        │
│  explanation_gen.py — ExplanationGenerator: per-path narrative         │
│                                                                        │
│  policy_auditor.py  — PolicyAuditor: deterministic pre-screener +      │
│                        LLM-powered IAM policy audit                   │
│                                                                        │
│  whatif_engine.py   — WhatIfEngine: simulate hypothetical scenarios    │
│                                                                        │
│  LLM Backend: Ollama (local) — default model: llama3.2                │
└────────────────────────────────────────────────────────────────────────┘
```

---

## Data Flow

```
topology.json
     │
     ▼
TopologyGraph
  (petgraph DiGraph)
     │
     ├──► propagate_risk(entry_nodes)
     │         └── PropagationResult
     │               { node_id → compromise_prob }
     │
     ├──► find_all_paths(src, tgt) × N
     │         └── Vec<AttackPath>
     │               { nodes, path_probability }
     │
     ├──► analyze_lateral_movement()
     │         └── LateralMovementReport
     │               { node_id, blast_radius, pivot_score }
     │
     └──► calculate(propagation, lateral)
               └── SecurityResilienceScore
                     { overall, risk_tier, sub_scores }

All results → AnalysisReport (JSON) → Python AI Agent (Ollama)
```

---

## Key Design Decisions

### Risk Propagation Model

The propagation rule:

```
P(compromise v) = 1 − ∏_{u ∈ predecessors(v)} (1 − P(u) × w(u→v))
```

- **Independence assumption**: Each incoming attack path is treated as an independent Bernoulli trial. This is a standard simplification for tractable analysis.
- **Edge weight** `w(u→v)` ∈ [0, 1]: the per-hop attack transition probability. Set based on exploitation difficulty, CVE severity, exposed authentication surface.
- Propagation is initialised from entry nodes (P = 1.0) and relaxed in topological order. Graphs with cycles use Bellman-Ford-style multi-round relaxation.

### Security Resilience Score

```
SRS = 100 × (1 − Σ(crit_i × P_i) / Σ(crit_i))
```

- Higher score = more resilient. Score of 100 means no node is at risk.
- Criticality weights ensure that high-value assets (databases, secret stores) dominate the score.
- Sub-scores provide diagnostic breakdowns without modifying the overall ranking.

### Attack Path Cost Function (Dijkstra)

```
cost(u→v) = −ln(w(u→v) + ε)
```

Higher-probability edges are "shorter", so Dijkstra finds the most-likely attack route.

### Bayesian Assumption Limitations

- The model assumes hop independence (no correlated failures).
- Edge weights must be set by the user and reflect the analyst's judgement.
- Very large topologies (> 10,000 nodes) may require depth limits on DFS path enumeration.

---

## Module Reference

### sra-core

| Module | Key Types | Purpose |
|--------|-----------|---------|
| `graph::node` | `NodeType`, `NodeData` | Asset representation |
| `graph::edge` | `EdgeType`, `EdgeData` | Relationship representation |
| `graph::builder` | `TopologyGraph`, `TopologyInput` | Graph construction & deserialization |
| `engine::propagation` | `PropagationResult`, `NodeRisk` | Bayesian risk propagation |
| `engine::path_finder` | `AttackPath` | DFS / Dijkstra path enumeration |
| `engine::lateral_movement` | `LateralMovementReport`, `LateralMovementInfo` | Pivot analysis |
| `scoring::resilience` | `SecurityResilienceScore`, `RiskTier` | Score calculation |
| `output::report` | `AnalysisReport`, `AttackPathSummary` | Structured reporting |

### sra-cli

| Command | Description |
|---------|-------------|
| `sra analyze` | Full pipeline analysis |
| `sra score` | Resilience score only |
| `sra paths` | Attack path enumeration |
| `sra ai-analyze` | Full analysis + AI interpretation |

### ai/

| Module | Class | Purpose |
|--------|-------|---------|
| `agent.py` | `SRAAgent` | Main AI analysis agent |
| `explanation_gen.py` | `ExplanationGenerator` | Per-path narrative generation |
| `policy_auditor.py` | `PolicyAuditor` | IAM/policy security audit |
| `whatif_engine.py` | `WhatIfEngine` | Hypothetical scenario simulation |
