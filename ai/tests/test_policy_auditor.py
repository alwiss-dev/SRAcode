"""
Tests for the PolicyAuditor (policy_auditor.py).

Deterministic pre-screener tests do not require a live Ollama server.
AI call tests are mocked.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from policy_auditor import PolicyAuditor


# ---------------------------------------------------------------------------
# Sample policy fixtures
# ---------------------------------------------------------------------------

OVER_PERMISSIVE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AdminAccess",
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*",
        }
    ],
}

PRIVILEGE_ESC_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PassRole",
            "Effect": "Allow",
            "Action": ["iam:PassRole", "lambda:CreateFunction"],
            "Resource": "*",
        }
    ],
}

SHADOW_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CrossAccountAllow",
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::987654321:root"},
            "Action": "sts:AssumeRole",
            "Resource": "*",
        }
    ],
}

MISSING_CONDITION_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AssumeWithoutMFA",
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": "*",
        }
    ],
}

CLEAN_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadOnly",
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": "arn:aws:s3:::my-bucket/*",
            "Condition": {
                "Bool": {"aws:MultiFactorAuthPresent": "true"}
            },
        }
    ],
}

DENY_STATEMENT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DenyAll",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        }
    ],
}


# ---------------------------------------------------------------------------
# Tests for the deterministic pre-screener
# ---------------------------------------------------------------------------

class TestPolicyPreScreener(unittest.TestCase):

    def _flags(self, policy: dict) -> list[str]:
        return PolicyAuditor._prescreen(policy)

    def test_wildcard_action_flagged(self):
        flags = self._flags(OVER_PERMISSIVE_POLICY)
        self.assertTrue(any("OVER-PERMISSION" in f for f in flags))

    def test_wildcard_resource_flagged(self):
        flags = self._flags(OVER_PERMISSIVE_POLICY)
        self.assertTrue(any("Resource '*'" in f for f in flags))

    def test_privilege_escalation_passrole_flagged(self):
        flags = self._flags(PRIVILEGE_ESC_POLICY)
        self.assertTrue(any("PRIV-ESC" in f and "PassRole" in f for f in flags))

    def test_privilege_escalation_create_function_flagged(self):
        flags = self._flags(PRIVILEGE_ESC_POLICY)
        self.assertTrue(any("PRIV-ESC" in f and "CreateFunction" in f for f in flags))

    def test_cross_account_root_principal_flagged(self):
        flags = self._flags(SHADOW_TRUST_POLICY)
        self.assertTrue(any("SHADOW-TRUST" in f and ":root" in f for f in flags))

    def test_missing_condition_on_assume_role_flagged(self):
        flags = self._flags(MISSING_CONDITION_POLICY)
        self.assertTrue(any("MISSING-CONDITION" in f for f in flags))

    def test_clean_policy_produces_no_flags(self):
        flags = self._flags(CLEAN_POLICY)
        self.assertEqual(flags, [])

    def test_deny_statement_not_flagged(self):
        # Deny statements should not produce false positives
        flags = self._flags(DENY_STATEMENT_POLICY)
        self.assertEqual(flags, [])


# ---------------------------------------------------------------------------
# Tests for prompt building
# ---------------------------------------------------------------------------

class TestPolicyPromptBuilding(unittest.TestCase):

    def setUp(self):
        self.auditor = PolicyAuditor.__new__(PolicyAuditor)
        self.auditor.model = "llama3.2"
        self.auditor.client = MagicMock()

    def test_prompt_contains_policy_json(self):
        flags = PolicyAuditor._prescreen(OVER_PERMISSIVE_POLICY)
        prompt = self.auditor._build_prompt(OVER_PERMISSIVE_POLICY, flags)
        self.assertIn("AdminAccess", prompt)

    def test_prompt_contains_flags(self):
        flags = ["[OVER-PERMISSION] AdminAccess: Action '*' is a wildcard."]
        prompt = self.auditor._build_prompt(OVER_PERMISSIVE_POLICY, flags)
        self.assertIn("OVER-PERMISSION", prompt)

    def test_prompt_with_no_flags_says_none_detected(self):
        prompt = self.auditor._build_prompt(CLEAN_POLICY, [])
        self.assertIn("None detected", prompt)


# ---------------------------------------------------------------------------
# Integration test (mocked Ollama)
# ---------------------------------------------------------------------------

class TestPolicyAuditorAuditMocked(unittest.TestCase):

    def _make_auditor_with_mock(self, response: str) -> PolicyAuditor:
        auditor = PolicyAuditor.__new__(PolicyAuditor)
        auditor.model = "llama3.2"
        auditor.language = "en"
        auditor.client = MagicMock()
        auditor.client.generate.return_value = response
        return auditor

    def test_audit_calls_generate(self):
        import tempfile
        auditor = self._make_auditor_with_mock("── OVER-PERMISSION FINDINGS ──\nFound wildcard.")

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump(OVER_PERMISSIVE_POLICY, f)
            tmp_path = f.name

        result = auditor.audit(tmp_path)
        auditor.client.generate.assert_called_once()
        self.assertIn("wildcard", result)

        import os
        os.unlink(tmp_path)

    def test_audit_returns_string(self):
        import tempfile
        auditor = self._make_auditor_with_mock("Some audit result.")

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            json.dump(CLEAN_POLICY, f)
            tmp_path = f.name

        result = auditor.audit(tmp_path)
        self.assertIsInstance(result, str)

        import os
        os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main()
