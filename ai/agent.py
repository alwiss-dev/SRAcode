"""
Security Resilience Analyzer — AI Agent (agent.py)
====================================================
Entry point for the Python AI layer.

Reads a JSON AnalysisReport from stdin (produced by `sra analyze` or
`sra ai-analyze`), sends it to an Ollama-hosted LLM, and prints a
structured security analysis to stdout.

Usage (standalone):
    cat report.json | python ai/agent.py --model llama3.2

Usage (via CLI):
    sra ai-analyze --input topology.json --model llama3.2

Output structure
----------------
Each AI response is structured into four sections:

    ══ TEKNİK ANALİZ ══════════════════════════════════════════════
    Detailed technical narrative about the attack graph findings.

    ══ ZAYIFLIK KATEGORİLERİ ═══════════════════════════════════════
    Categorised list of weaknesses found in the topology.

    ══ ETKİ DEĞERLENDİRMESİ ═══════════════════════════════════════
    Business and operational impact assessment.

    ══ ÖNERİLEN AKSİYONLAR ════════════════════════════════════════
    Actionable remediation steps, prioritised by risk.
"""

import argparse
import json
import os
import sys
from dataclasses import dataclass
from typing import Any

import httpx

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

OLLAMA_BASE_URL: str = "http://localhost:11434"
DEFAULT_MODEL: str = "llama3.2"

# ---------------------------------------------------------------------------
# Multi-language support
# ---------------------------------------------------------------------------

SUPPORTED_LANGUAGES: set[str] = {"tr", "en"}

# Section headers per language (used for both prompt instructions and output parsing).
SECTION_HEADERS: dict[str, dict[str, str]] = {
    "tr": {
        "technical_analysis": "TEKNİK ANALİZ",
        "weakness_categories": "ZAYIFLIK KATEGORİLERİ",
        "impact_assessment": "ETKİ DEĞERLENDİRMESİ",
        "recommended_actions": "ÖNERİLEN AKSİYONLAR",
    },
    "en": {
        "technical_analysis": "TECHNICAL ANALYSIS",
        "weakness_categories": "WEAKNESS CATEGORIES",
        "impact_assessment": "IMPACT ASSESSMENT",
        "recommended_actions": "RECOMMENDED ACTIONS",
    },
}


def detect_language() -> str:
    """Detect the user's preferred language from environment variables.

    Checks LANGUAGE, LANG, LC_ALL, LC_MESSAGES in order.
    Returns a supported two-letter language code, falling back to "en".
    """
    for var in ("LANGUAGE", "LANG", "LC_ALL", "LC_MESSAGES"):
        val = os.environ.get(var, "")
        if val:
            code = val[:2].lower()
            if code in SUPPORTED_LANGUAGES:
                return code
    return "en"


def resolve_language(language_arg: str) -> str:
    """Resolve a language argument ("auto", "tr", "en", …) to a supported code."""
    if language_arg == "auto":
        return detect_language()
    code = language_arg[:2].lower()
    return code if code in SUPPORTED_LANGUAGES else "en"


def build_system_prompt(language: str) -> str:
    """Build a language-aware system prompt for the SRA agent."""
    h = SECTION_HEADERS.get(language, SECTION_HEADERS["en"])
    s1, s2, s3, s4 = (
        h["technical_analysis"],
        h["weakness_categories"],
        h["impact_assessment"],
        h["recommended_actions"],
    )
    lang_instruction = (
        "Respond in Turkish. Use standard English for technical terms (node ids, "
        "protocol names, CVEs, etc.)."
        if language == "tr"
        else "Respond in English."
    )
    return f"""You are an expert offensive security engineer and red-team analyst.
You have been given the structured output of the Security Resilience Analyzer (SRA) — an
attack-graph analysis engine.

{lang_instruction}

Your task is to interpret the findings and produce a structured security analysis in the
following EXACT format:

\u2550\u2550 {s1} \u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550
<Technical narrative: explain the most significant attack paths, the propagation chain,
 and which nodes are most at risk. Reference specific node ids and probabilities.>

\u2550\u2550 {s2} \u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550
<Bullet list of weakness categories found. Examples: lateral movement exposure,
 over-privileged trust paths, high-value asset exposure, single points of failure.>

\u2550\u2550 {s3} \u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550
<Business and operational impact: data breach risk, service disruption,
 credential exposure, regulatory implications. Tie impacts to specific nodes.>

\u2550\u2550 {s4} \u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550
<Numbered, prioritised list of concrete remediation steps. Each action must reference
 the specific node(s) or edge(s) it addresses. Focus on network segmentation,
 privilege reduction, secrets management, monitoring.>

Rules:
- Do NOT make up data not present in the report.
- Be specific and reference node ids, probabilities, and scores.
- Do NOT give generic security advice; tie every recommendation to the provided topology.
- If data is insufficient to draw a conclusion, state it explicitly.
"""


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass
class AgentOutput:
    technical_analysis: str
    weakness_categories: str
    impact_assessment: str
    recommended_actions: str
    raw_response: str


# ---------------------------------------------------------------------------
# Ollama client
# ---------------------------------------------------------------------------

class OllamaClient:
    """Thin synchronous wrapper around the Ollama /api/generate endpoint."""

    def __init__(self, base_url: str = OLLAMA_BASE_URL, timeout: float = 120.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def generate(self, model: str, prompt: str, system: str = "") -> str:
        """
        Call /api/generate (non-streaming) and return the full response text.
        Raises httpx.HTTPError on network/HTTP failures.
        """
        payload: dict[str, Any] = {
            "model": model,
            "prompt": prompt,
            "system": system,
            "stream": False,
            "options": {
                "temperature": 0.2,   # Lower temperature for deterministic analysis
                "top_p": 0.9,
            },
        }
        with httpx.Client(timeout=self.timeout) as client:
            response = client.post(f"{self.base_url}/api/generate", json=payload)
            response.raise_for_status()
            data = response.json()
            return data.get("response", "")

    def is_available(self) -> bool:
        """Return True if the Ollama server is reachable."""
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.get(f"{self.base_url}/api/tags")
                return r.status_code == 200
        except Exception:
            return False

    def list_models(self) -> list[str]:
        """Return a list of model names available on the Ollama server.

        Returns an empty list if the server is unreachable or the response
        cannot be parsed.
        """
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.get(f"{self.base_url}/api/tags")
                r.raise_for_status()
                data = r.json()
                return [m.get("name", "") for m in data.get("models", [])]
        except Exception:
            return []

    def check_model_available(self, model: str) -> tuple[bool, list[str]]:
        """Check whether *model* is available.

        Returns ``(True, [])`` when available, or ``(False, available_models)``
        when not found so the caller can show a helpful error.
        """
        models = self.list_models()
        # Ollama model names may include a tag suffix, e.g. "llama3.2:latest".
        # Accept a match on the base name (before the colon) or exact match.
        for m in models:
            if m == model or m.split(":")[0] == model.split(":")[0]:
                return True, []
        return False, models


# ---------------------------------------------------------------------------
# SRA Agent
# ---------------------------------------------------------------------------

class SRAAgent:
    """
    Main AI agent that interprets SRA engine output using a local Ollama model.

    Parameters
    ----------
    model : str
        Ollama model name (e.g. "llama3.2", "mistral", "deepseek-r1").
    ollama_base_url : str
        Base URL of the Ollama HTTP server.
    language : str
        Output language code or "auto". Supported: "tr", "en".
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

    def analyze(self, report: dict[str, Any]) -> "AgentOutput":
        """
        Analyse an SRA AnalysisReport dict and return structured AI output.

        Parameters
        ----------
        report : dict
            Parsed JSON of an sra_core::output::AnalysisReport.

        Returns
        -------
        AgentOutput

        Raises
        ------
        SystemExit
            If the requested Ollama model is not available on the server.
        """
        # --- Model availability check ---
        available, models = self.client.check_model_available(self.model)
        if not available:
            model_list = ", ".join(models) if models else "(none — server may be empty)"
            print(
                f"[ERROR] Model '{self.model}' is not available on the Ollama server.\n"
                f"        Available models: {model_list}\n"
                f"        Pull it with: ollama pull {self.model}",
                file=sys.stderr,
            )
            sys.exit(1)

        prompt = self._build_prompt(report)
        system_prompt = build_system_prompt(self.language)
        raw = self.client.generate(
            model=self.model,
            prompt=prompt,
            system=system_prompt,
        )
        return self._parse_output(raw)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _build_prompt(self, report: dict[str, Any]) -> str:
        """
        Construct the user-facing prompt from the report.
        Key information is summarised to fit within typical context limits.
        """
        score = report.get("score", {})
        propagation = report.get("propagation", {})
        lateral = report.get("lateral_movement", {})
        paths = report.get("attack_paths", {})
        entry_nodes = report.get("entry_nodes", [])

        # Top 10 most-at-risk nodes
        top_risks = sorted(
            propagation.get("node_risks", []),
            key=lambda n: n.get("compromise_prob", 0),
            reverse=True,
        )[:10]

        # Top 5 pivot nodes
        top_pivots = lateral.get("pivots", [])[:5]

        prompt_parts = [
            "=== SRA ANALYSIS REPORT ===\n",
            f"Entry nodes: {', '.join(entry_nodes) if entry_nodes else 'auto-detected'}\n",
            "\n--- SECURITY RESILIENCE SCORE ---",
            f"  Overall score        : {score.get('overall', 'N/A'):.2f} / 100",
            f"  Risk tier            : {score.get('risk_tier', 'N/A')}",
            f"  Attack surface       : {score.get('attack_surface_score', 0):.1f}%",
            f"  Critical asset exp.  : {score.get('critical_asset_exposure', 0):.1f}%",
            f"  Lateral movement     : {score.get('lateral_movement_score', 0):.1f}%",
            "\n--- TOP AT-RISK NODES ---",
        ]

        for node in top_risks:
            prompt_parts.append(
                f"  {node.get('node_id','?')} ({node.get('node_name','?')}): "
                f"compromise_prob={node.get('compromise_prob', 0):.3f}  "
                f"entry={node.get('is_entry', False)}"
            )

        prompt_parts.append("\n--- TOP PIVOT NODES (lateral movement) ---")
        for pivot in top_pivots:
            prompt_parts.append(
                f"  {pivot.get('node_id','?')} ({pivot.get('node_name','?')}): "
                f"blast_radius={pivot.get('blast_radius', 0)}  "
                f"pivot_score={pivot.get('pivot_score', 0):.3f}"
            )

        if paths:
            prompt_parts.append("\n--- ATTACK PATHS (highest probability first) ---")
            for key, path_list in list(paths.items())[:5]:
                prompt_parts.append(f"  Path set: {key}")
                for p in path_list[:3]:
                    route = " → ".join(p.get("nodes", []))
                    prompt_parts.append(
                        f"    hops={p.get('hop_count',0)}  "
                        f"p={p.get('path_probability',0):.3f}  {route}"
                    )

        prompt_parts.append(
            "\nBased on this data, produce your structured security analysis now."
        )

        return "\n".join(prompt_parts)

    def _parse_output(self, raw: str) -> "AgentOutput":
        """
        Extract the four structured sections from the LLM response.
        Uses language-aware section headers for marker detection.
        Falls back to placing the full response in `technical_analysis` if
        parsing fails (e.g. model did not follow the format).
        """
        headers = SECTION_HEADERS.get(self.language, SECTION_HEADERS["en"])
        markers = {
            "technical_analysis": headers["technical_analysis"],
            "weakness_categories": headers["weakness_categories"],
            "impact_assessment": headers["impact_assessment"],
            "recommended_actions": headers["recommended_actions"],
        }

        sections = {k: "" for k in markers}
        positions: dict[str, int] = {}

        for key, marker in markers.items():
            idx = raw.find(marker)
            if idx != -1:
                positions[key] = idx

        # If no sections found, dump everything into technical_analysis.
        if not positions:
            sections["technical_analysis"] = raw.strip()
            return AgentOutput(**sections, raw_response=raw)

        sorted_keys = sorted(positions.keys(), key=lambda k: positions[k])

        for i, key in enumerate(sorted_keys):
            start = positions[key]
            newline = raw.find("\n", start)
            content_start = newline + 1 if newline != -1 else start

            if i + 1 < len(sorted_keys):
                next_key = sorted_keys[i + 1]
                content_end = positions[next_key]
                content_end = raw.rfind("\n", content_start, content_end)
            else:
                content_end = len(raw)

            sections[key] = raw[content_start:content_end].strip()

        return AgentOutput(**sections, raw_response=raw)


# ---------------------------------------------------------------------------
# Formatted output printer
# ---------------------------------------------------------------------------

def print_agent_output(output: "AgentOutput", language: str = "tr") -> None:
    """Print the four-section AI output to stdout with decorative borders."""
    lang = resolve_language(language)
    headers = SECTION_HEADERS.get(lang, SECTION_HEADERS["en"])
    width = 70
    border = "═" * width

    sections = [
        (headers["technical_analysis"], output.technical_analysis),
        (headers["weakness_categories"], output.weakness_categories),
        (headers["impact_assessment"], output.impact_assessment),
        (headers["recommended_actions"], output.recommended_actions),
    ]

    print()
    print("╔" + border + "╗")
    print("║" + " SRA — AI AGENT ANALYSIS REPORT ".center(width) + "║")
    print("╚" + border + "╝")

    for title, content in sections:
        print()
        print(f"══ {title} " + "═" * (width - len(title) - 4))
        print(content if content else "(no content returned)")

    print()
    print("─" * (width + 2))
    print("  AI analysis complete.")
    print()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="SRA AI Agent — interprets Security Resilience Analyzer reports.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help="Ollama model name (default: %(default)s)",
    )
    parser.add_argument(
        "--ollama-url",
        default=OLLAMA_BASE_URL,
        dest="ollama_url",
        help="Ollama server base URL (default: %(default)s)",
    )
    parser.add_argument(
        "--language",
        default="auto",
        help="Output language: 'auto' (detect from LANG env), 'tr', 'en' (default: %(default)s)",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        default=True,
        help="Read JSON report from stdin (default)",
    )
    args = parser.parse_args()

    # Read JSON report from stdin.
    raw_input = sys.stdin.read().strip()
    if not raw_input:
        print("[ERROR] No input received on stdin. Pipe an SRA JSON report.", file=sys.stderr)
        sys.exit(1)

    try:
        report = json.loads(raw_input)
    except json.JSONDecodeError as exc:
        print(f"[ERROR] Failed to parse JSON input: {exc}", file=sys.stderr)
        sys.exit(1)

    # Initialise agent.
    agent = SRAAgent(model=args.model, ollama_base_url=args.ollama_url, language=args.language)

    # Check Ollama availability.
    if not agent.client.is_available():
        print(
            f"[ERROR] Ollama server not reachable at {args.ollama_url}.\n"
            "        Make sure Ollama is running: https://ollama.com",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[INFO] Running AI analysis with model '{args.model}' (language: {agent.language})...", file=sys.stderr)

    try:
        output = agent.analyze(report)
    except httpx.HTTPError as exc:
        print(f"[ERROR] Ollama request failed: {exc}", file=sys.stderr)
        sys.exit(1)

    print_agent_output(output, language=args.language)


if __name__ == "__main__":
    main()
