"""
explanation_gen.py — Attack Path Explanation Generator
=======================================================
Converts raw SRA attack-path data into human-readable narrative explanations
using an Ollama-hosted LLM.

Standalone usage:
    python ai/explanation_gen.py --report report.json --path "attacker→secrets"
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from agent import OllamaClient, DEFAULT_MODEL, OLLAMA_BASE_URL, resolve_language


EXPLANATION_SYSTEM_PROMPTS: dict[str, str] = {
    "en": """You are a senior penetration tester explaining attack paths to a 
mixed technical/non-technical audience. For each attack path provided, write:

1. A concise narrative (2-4 sentences) explaining HOW the attacker moves along the path.
2. The key risk factors at each hop.
3. The most impactful mitigation for this specific path.

Be concrete: reference node names and edge types. Do NOT use generic advice.
Write in clear English. Technical terms are OK.""",
    "tr": """Sen deneyimli bir sızma test uzmanısın ve saldırı yollarını teknik ve teknik-olmayan 
kitleye açıklayacaksın. Verilen her saldırı yolu için yaz:

1. Saldırganın yol boyunca nasıl ilerlediğini açıklayan öz bir anlatı (2-4 cümle).
2. Her hop'taki temel risk faktörleri.
3. Bu yola özgü en etkili körelticö önlem.

Node isimleri ve edge tiplerini referans ver. Genel tavsiyeler verme.
Teknik terimler (node id, CVE, protokol isimleri) İngilizce olabilir.""",
}


def get_explanation_system_prompt(language: str) -> str:
    return EXPLANATION_SYSTEM_PROMPTS.get(language, EXPLANATION_SYSTEM_PROMPTS["en"])

class ExplanationGenerator:
    """
    Generates human-readable explanations for attack paths found by the SRA engine.

    Parameters
    ----------
    model : str
        Ollama model name.
    ollama_base_url : str
        Ollama server base URL.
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

    def explain_path(self, path_key: str, path_data: dict[str, Any]) -> str:
        """
        Generate a narrative explanation for a single attack path.

        Parameters
        ----------
        path_key : str
            The path identifier, e.g. "attacker→secrets".
        path_data : dict
            A single entry from AnalysisReport.attack_paths[path_key], containing
            a list of AttackPathSummary objects with 'nodes', 'path_probability',
            'hop_count'.

        Returns
        -------
        str
            Plain-text narrative explanation.
        """
        paths_text = []
        for i, p in enumerate(path_data):
            route = " → ".join(p.get("nodes", []))
            paths_text.append(
                f"  Path {i + 1}: {route}  "
                f"(probability={p.get('path_probability', 0):.3f}, "
                f"hops={p.get('hop_count', 0)})"
            )

        prompt = (
            f"Attack path analysis for: {path_key}\n\n"
            "Paths found (sorted by probability, highest first):\n"
            + "\n".join(paths_text)
            + "\n\nProvide your explanation now."
        )

        return self.client.generate(
            model=self.model,
            prompt=prompt,
            system=get_explanation_system_prompt(self.language),
        )

    def explain_all_paths(
        self, attack_paths: dict[str, list[dict[str, Any]]]
    ) -> dict[str, str]:
        """
        Generate explanations for all attack paths in a report.

        Returns
        -------
        dict
            Maps path_key → explanation string.
        """
        explanations: dict[str, str] = {}
        for key, paths in attack_paths.items():
            explanations[key] = self.explain_path(key, paths)
        return explanations


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate narrative explanations for SRA attack paths."
    )
    parser.add_argument("--report", required=True, help="Path to SRA JSON report.")
    parser.add_argument(
        "--path",
        default=None,
        help="Specific path key to explain (e.g. 'attacker→secrets'). "
             "If omitted, explains all paths.",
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

    attack_paths = report.get("attack_paths", {})
    if not attack_paths:
        print("[INFO] No attack paths found in report.")
        return

    gen = ExplanationGenerator(model=args.model, ollama_base_url=args.ollama_url, language=args.language)

    if not gen.client.is_available():
        print(f"[ERROR] Ollama not reachable at {args.ollama_url}.", file=sys.stderr)
        sys.exit(1)

    # Model availability check
    ok, available_models = gen.client.check_model_available(args.model)
    if not ok:
        model_list = ", ".join(available_models) if available_models else "(none)"
        print(
            f"[ERROR] Model '{args.model}' not available.\n"
            f"        Available: {model_list}\n"
            f"        Pull it with: ollama pull {args.model}",
            file=sys.stderr,
        )
        sys.exit(1)

    if args.path:
        if args.path not in attack_paths:
            print(f"[ERROR] Path '{args.path}' not found in report.", file=sys.stderr)
            sys.exit(1)
        print(f"\n── Explanation: {args.path} ────────────────────────────────")
        print(gen.explain_path(args.path, attack_paths[args.path]))
    else:
        for key, explanation in gen.explain_all_paths(attack_paths).items():
            print(f"\n── Explanation: {key} ────────────────────────────────")
            print(explanation)


if __name__ == "__main__":
    main()
