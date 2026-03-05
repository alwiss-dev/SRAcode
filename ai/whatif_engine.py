"""
whatif_engine.py — What-If Scenario Simulator
==============================================
Simulates the security impact of hypothetical changes or attack scenarios
against a base SRA report.

Example scenarios:
  - "What if the API Gateway is compromised directly?"
  - "What if we add MFA to the Auth Service?"
  - "What if the database is moved to a private subnet with no direct access?"
  - "What if the secret store is compromised?"

Standalone usage:
    python ai/whatif_engine.py \
        --report report.json \
        --scenario "What if the API Gateway is compromised directly?"
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from agent import OllamaClient, DEFAULT_MODEL, OLLAMA_BASE_URL, resolve_language


WHATIF_SECTION_HEADERS: dict[str, dict[str, str]] = {
    "tr": {
        "scenario_eval": "SENARYO DEĞERLENDİRMESİ",
        "risk_delta": "RİSK DEĞİŞİMİ",
        "new_paths": "YENİ SALDIRI YOLLARI",
        "context_recs": "BAĞLAM BAĞIMLI ÖNERİLER",
    },
    "en": {
        "scenario_eval": "SCENARIO EVALUATION",
        "risk_delta": "RISK DELTA",
        "new_paths": "NEW ATTACK PATHS",
        "context_recs": "CONTEXT-SPECIFIC RECOMMENDATIONS",
    },
}


def build_whatif_system_prompt(language: str) -> str:
    """Build a language-aware system prompt for the what-if engine."""
    h = WHATIF_SECTION_HEADERS.get(language, WHATIF_SECTION_HEADERS["en"])
    lang_instruction = (
        "Respond in Turkish. Use English for technical terms (node ids, CVEs, protocols)."
        if language == "tr"
        else "Respond in English."
    )
    pad = "─" * 46
    return (
        "You are a security architect running what-if scenario analysis.\n\n"
        f"{lang_instruction}\n\n"
        "You are given:\n"
        "1. A base SRA (Security Resilience Analyzer) report with current risk scores.\n"
        "2. A hypothetical scenario to evaluate.\n\n"
        "Your task is to analyse the scenario and produce output in this EXACT format:\n\n"
        f"── {h['scenario_eval']} {pad[:max(0, 46-len(h['scenario_eval']))]}\n"
        "Describe exactly what changes in the topology when the scenario occurs.\n"
        "Which nodes and edges are affected? How does the attack surface change?\n\n"
        f"── {h['risk_delta']} {pad[:max(0, 46-len(h['risk_delta']))]}\n"
        "Estimate how the Security Resilience Score changes (increase/decrease/unchanged).\n"
        "Which nodes see the biggest change in compromise probability?\n"
        "Provide a qualitative before/after comparison.\n\n"
        f"── {h['new_paths']} {pad[:max(0, 46-len(h['new_paths']))]}\n"
        "Does the scenario open new attack paths or close existing ones?\n"
        "List any new pivot opportunities or newly exposed high-value assets.\n\n"
        f"── {h['context_recs']} {pad[:max(0, 46-len(h['context_recs']))]}\n"
        "What specific security controls should be implemented in response to this scenario?\n"
        "Reference the affected nodes by their exact ids from the report.\n\n"
        "Rules:\n"
        "- Base your reasoning on the actual report data provided.\n"
        "- Do NOT invent node or edge data not present in the report.\n"
        "- If the scenario implies an impossible change, state it.\n"
        "- Be specific about which numeric scores would change and in which direction.\n"
    )


class WhatIfEngine:
    """
    Simulates the security impact of hypothetical topology changes.

    Parameters
    ----------
    model : str
        Ollama model name.
    ollama_base_url : str
        Ollama server URL.
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        ollama_base_url: str = OLLAMA_BASE_URL,
        language: str = "auto",
    ) -> None:
        self.model = model
        self.language = resolve_language(language)
        self.client = OllamaClient(base_url=ollama_base_url)

    def simulate(self, base_report: dict[str, Any], scenario: str) -> str:
        """
        Simulate the impact of a hypothetical scenario against a base report.

        Parameters
        ----------
        base_report : dict
            Parsed SRA AnalysisReport.
        scenario : str
            Natural language description of the scenario to evaluate.

        Returns
        -------
        str
            Structured what-if analysis.
        """
        prompt = self._build_prompt(base_report, scenario)
        return self.client.generate(
            model=self.model,
            prompt=prompt,
            system=build_whatif_system_prompt(self.language),
        )

    def _build_prompt(self, report: dict[str, Any], scenario: str) -> str:
        score = report.get("score", {})
        propagation = report.get("propagation", {})
        entry_nodes = report.get("entry_nodes", [])

        # Build a concise but complete summary for the LLM context.
        node_risks = sorted(
            propagation.get("node_risks", []),
            key=lambda n: n.get("compromise_prob", 0),
            reverse=True,
        )

        node_summary = "\n".join(
            f"  {n.get('node_id','?')} ({n.get('node_name','?')}): "
            f"compromise_prob={n.get('compromise_prob', 0):.3f}"
            for n in node_risks
        )

        attack_paths = report.get("attack_paths", {})
        paths_summary = ""
        for key, paths in list(attack_paths.items())[:5]:
            paths_summary += f"\n  {key}:\n"
            for p in paths[:2]:
                paths_summary += (
                    f"    {' → '.join(p.get('nodes', []))}  "
                    f"p={p.get('path_probability', 0):.3f}\n"
                )

        return (
            "=== BASE SRA REPORT SUMMARY ===\n"
            f"Entry nodes: {', '.join(entry_nodes)}\n"
            f"Overall resilience score: {score.get('overall', 'N/A'):.2f} / 100\n"
            f"Risk tier: {score.get('risk_tier', 'N/A')}\n\n"
            "Node risk profile:\n"
            f"{node_summary}\n"
            + (f"\nAttack paths:\n{paths_summary}" if paths_summary else "")
            + f"\n=== WHAT-IF SCENARIO ===\n{scenario}\n\n"
            "Analyse the impact of this scenario now."
        )


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="SRA What-If Engine — simulate hypothetical security scenarios."
    )
    parser.add_argument("--report", required=True, help="Path to SRA JSON report.")
    parser.add_argument(
        "--scenario",
        required=True,
        help="Hypothetical scenario description (in natural language).",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--ollama-url", default=OLLAMA_BASE_URL, dest="ollama_url")
    parser.add_argument(
        "--language",
        default="auto",
        help="Output language: 'auto', 'tr', 'en' (default: %(default)s)",
    )
    args = parser.parse_args()

    with open(args.report) as f:
        report = json.load(f)

    engine = WhatIfEngine(model=args.model, ollama_base_url=args.ollama_url, language=args.language)

    if not engine.client.is_available():
        print(f"[ERROR] Ollama not reachable at {args.ollama_url}.", file=sys.stderr)
        sys.exit(1)

    # Model availability check
    ok, available_models = engine.client.check_model_available(args.model)
    if not ok:
        model_list = ", ".join(available_models) if available_models else "(none)"
        print(
            f"[ERROR] Model '{args.model}' not available.\n"
            f"        Available: {model_list}\n"
            f"        Pull it with: ollama pull {args.model}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[INFO] Simulating scenario: {args.scenario!r} (language: {engine.language})", file=sys.stderr)
    result = engine.simulate(report, args.scenario)

    h = WHATIF_SECTION_HEADERS.get(engine.language, WHATIF_SECTION_HEADERS["en"])
    print(f"\n══ {h['scenario_eval']} " + "═" * 42)
    print(f"Scenario: {args.scenario}")
    print("─" * 70)
    print(result)
    print()


if __name__ == "__main__":
    main()
