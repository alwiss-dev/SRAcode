"""
policy_auditor.py — IAM / Policy Auditor
=========================================
Analyses IAM policy documents (JSON or YAML) for security misconfigurations:

  - Over-permissive statements (Action: "*" or Resource: "*")
  - Shadow trust paths (unexpected cross-account sts:AssumeRole)
  - Privilege escalation opportunities (iam:PassRole, iam:AttachRolePolicy, etc.)
  - Missing condition keys (lack of MFA conditions, IP restrictions)

Standalone usage:
    python ai/policy_auditor.py --policy iam_policy.json
    python ai/policy_auditor.py --policy trust_policy.yaml
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

from agent import OllamaClient, DEFAULT_MODEL, OLLAMA_BASE_URL, resolve_language


POLICY_AUDIT_SECTION_HEADERS: dict[str, dict[str, str]] = {
    "tr": {
        "over_permission": "AŞIRI YETKİ BULGULARI",
        "shadow_trust": "GÖLGE GÜVEN YOLU BULGULARI",
        "priv_esc": "YETKİ YÜKSELTMESİ RİSKLERİ",
        "missing_cond": "EKSİK KOŞULLAR",
        "severity": "ÖNEMLİLİK ÖZETİ",
    },
    "en": {
        "over_permission": "OVER-PERMISSION FINDINGS",
        "shadow_trust": "SHADOW TRUST PATH FINDINGS",
        "priv_esc": "PRIVILEGE ESCALATION RISKS",
        "missing_cond": "MISSING CONDITIONS",
        "severity": "SEVERITY SUMMARY",
    },
}


def build_policy_audit_system_prompt(language: str) -> str:
    """Return a language-aware system prompt for the policy auditor."""
    h = POLICY_AUDIT_SECTION_HEADERS.get(language, POLICY_AUDIT_SECTION_HEADERS["en"])
    pad = "─" * 46
    lang_instruction = (
        "Respond in Turkish. Use English for technical terms (action names, resource ARNs, SIDs)."
        if language == "tr"
        else "Respond in English."
    )
    return (
        "You are an AWS IAM security specialist.\n"
        "You are given an IAM policy or trust policy document.\n\n"
        f"{lang_instruction}\n\n"
        "Audit it for the following issue categories and report findings in this EXACT format:\n\n"
        f"── {h['over_permission']} {pad[:max(0,46-len(h['over_permission']))]}\n"
        "List any statements that grant overly broad permissions (Action: \"*\", Resource: \"*\",\n"
        " wildcard actions, unscoped principals).\n\n"
        f"── {h['shadow_trust']} {pad[:max(0,46-len(h['shadow_trust']))]}\n"
        "List any cross-account trust relationships, unexpected principals, or\n"
        " sts:AssumeRole grants that could be used as a lateral movement path.\n\n"
        f"── {h['priv_esc']} {pad[:max(0,46-len(h['priv_esc']))]}\n"
        "List any combinations of permissions that allow privilege escalation\n"
        " (iam:CreateRole, iam:AttachRolePolicy, iam:PassRole, lambda:CreateFunction +\n"
        "  iam:PassRole to a high-privilege role, etc.)\n\n"
        f"── {h['missing_cond']} {pad[:max(0,46-len(h['missing_cond']))]}\n"
        "List any statements missing MFA conditions, source IP restrictions,\n"
        " aws:PrincipalOrgID constraints, or external-id for AssumeRole.\n\n"
        f"── {h['severity']} {pad[:max(0,46-len(h['severity']))]}\n"
        "Overall risk assessment: CRITICAL / HIGH / MEDIUM / LOW\n\n"
        "Rules:\n"
        "- Reference exact Statement Ids or Action/Resource values from the document.\n"
        "- Do NOT report findings that are not supported by the document.\n"
        "- State \"None found\" for categories with no issues.\n"
    )

# Known privilege escalation action combinations.
PRIV_ESC_INDICATORS = [
    "iam:PassRole",
    "iam:CreateRole",
    "iam:AttachRolePolicy",
    "iam:PutRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreatePolicyVersion",
    "sts:AssumeRole",
    "lambda:CreateFunction",
    "lambda:UpdateFunctionCode",
    "ec2:RunInstances",
]

WILDCARD_ACTIONS = {"*", "iam:*", "s3:*", "ec2:*", "lambda:*", "sts:*"}


class PolicyAuditor:
    """
    Sends an IAM policy document to Ollama for AI-powered security auditing,
    supplemented by deterministic pre-screening.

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

    def audit(self, policy_path: str | Path) -> str:
        """
        Audit an IAM policy file and return the full AI analysis string.

        Parameters
        ----------
        policy_path : str or Path
            Path to a JSON or YAML policy file.

        Returns
        -------
        str
            Structured audit report.
        """
        policy = self._load_policy(policy_path)
        deterministic_flags = self._prescreen(policy)
        prompt = self._build_prompt(policy, deterministic_flags)

        return self.client.generate(
            model=self.model,
            prompt=prompt,
            system=build_policy_audit_system_prompt(self.language),
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _load_policy(path: str | Path) -> dict[str, Any]:
        path = Path(path)
        content = path.read_text(encoding="utf-8")
        ext = path.suffix.lower()
        if ext in (".yaml", ".yml"):
            if not HAS_YAML:
                raise ImportError(
                    "PyYAML is not installed.  Run: pip install pyyaml"
                )
            return yaml.safe_load(content)
        return json.loads(content)

    @staticmethod
    def _prescreen(policy: dict[str, Any]) -> list[str]:
        """
        Deterministic rule-based pre-screening before LLM call.
        Returns a list of human-readable flag strings.
        """
        flags: list[str] = []
        statements = policy.get("Statement", [])
        if not isinstance(statements, list):
            statements = [statements]

        for stmt in statements:
            sid = stmt.get("Sid", "<no-Sid>")
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            effect = stmt.get("Effect", "Allow")
            conditions = stmt.get("Condition", {})
            principal = stmt.get("Principal", None)

            if effect != "Allow":
                continue

            # Over-permissive actions
            for action in actions:
                if action in WILDCARD_ACTIONS or action == "*":
                    flags.append(f"[OVER-PERMISSION] {sid}: Action '{action}' is a wildcard.")

            # Wildcard resource
            if "*" in resources:
                flags.append(f"[OVER-PERMISSION] {sid}: Resource '*' — all resources in scope.")

            # Privilege escalation indicators
            for action in actions:
                if action in PRIV_ESC_INDICATORS:
                    flags.append(
                        f"[PRIV-ESC] {sid}: Action '{action}' can enable privilege escalation."
                    )

            # Missing MFA condition for sensitive operations
            sensitive_actions = ["iam:*", "sts:AssumeRole", "iam:PassRole"]
            for action in actions:
                if action in sensitive_actions and not conditions:
                    flags.append(
                        f"[MISSING-CONDITION] {sid}: Action '{action}' has no conditions "
                        "(no MFA, no source IP, no external-id)."
                    )

            # Cross-account trust (principal is an account root or *)
            if principal:
                if isinstance(principal, str) and principal == "*":
                    flags.append(f"[SHADOW-TRUST] {sid}: Principal '*' allows ANY entity.")
                elif isinstance(principal, dict):
                    for p_type, p_val in principal.items():
                        p_vals = [p_val] if isinstance(p_val, str) else p_val
                        for pv in p_vals:
                            if ":root" in pv:
                                flags.append(
                                    f"[SHADOW-TRUST] {sid}: Cross-account root principal: {pv}"
                                )

        return flags

    def _build_prompt(
        self, policy: dict[str, Any], flags: list[str]
    ) -> str:
        policy_json = json.dumps(policy, indent=2)
        flag_section = (
            "\n".join(f"  {f}" for f in flags)
            if flags
            else "  None detected by pre-screener."
        )
        return (
            "=== IAM POLICY DOCUMENT ===\n"
            f"{policy_json}\n\n"
            "=== PRE-SCREENER FLAGS (deterministic) ===\n"
            f"{flag_section}\n\n"
            "Now perform your full audit."
        )


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="SRA Policy Auditor — audit IAM / trust policy files."
    )
    parser.add_argument("--policy", required=True, help="Path to the policy JSON/YAML file.")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--ollama-url", default=OLLAMA_BASE_URL, dest="ollama_url")
    parser.add_argument(
        "--language",
        default="auto",
        help="Output language: 'auto', 'tr', 'en' (default: %(default)s)",
    )
    args = parser.parse_args()

    auditor = PolicyAuditor(model=args.model, ollama_base_url=args.ollama_url, language=args.language)

    if not auditor.client.is_available():
        print(
            f"[ERROR] Ollama not reachable at {args.ollama_url}.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Model availability check
    ok, available_models = auditor.client.check_model_available(args.model)
    if not ok:
        model_list = ", ".join(available_models) if available_models else "(none)"
        print(
            f"[ERROR] Model '{args.model}' not available.\n"
            f"        Available: {model_list}\n"
            f"        Pull it with: ollama pull {args.model}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[INFO] Auditing policy: {args.policy} (model: {args.model}, language: {auditor.language})", file=sys.stderr)
    result = auditor.audit(args.policy)

    print("\n══ POLICY AUDIT REPORT " + "═" * 48)
    print(result)
    print()


if __name__ == "__main__":
    main()
