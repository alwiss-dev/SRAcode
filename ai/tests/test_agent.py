"""
Tests for the SRA AI Agent (agent.py).

All Ollama HTTP calls are mocked via unittest.mock so these tests run
without a live Ollama server.
"""

import json
import sys
import unittest
from unittest.mock import MagicMock, patch

# Add parent directory to path so we can import ai modules directly.
sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent.parent))

from agent import AgentOutput, OllamaClient, SRAAgent, print_agent_output


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_SCORE = {
    "overall": 42.5,
    "risk_tier": "HIGH",
    "attack_surface_score": 70.0,
    "critical_asset_exposure": 65.0,
    "lateral_movement_score": 55.0,
}

SAMPLE_PROPAGATION = {
    "entry_count": 1,
    "node_risks": [
        {"node_id": "attacker", "node_name": "External Attacker", "compromise_prob": 1.0, "is_entry": True},
        {"node_id": "secrets", "node_name": "AWS Secrets Manager", "compromise_prob": 0.72, "is_entry": False},
        {"node_id": "db", "node_name": "User DB", "compromise_prob": 0.64, "is_entry": False},
    ],
}

SAMPLE_LATERAL = {
    "pivots": [
        {"node_id": "api", "node_name": "API", "blast_radius": 3, "pivot_score": 0.75},
    ]
}

SAMPLE_REPORT = {
    "generated_at": "2026-03-02T00:00:00Z",
    "topology_metadata": {"name": "test-topology"},
    "entry_nodes": ["attacker"],
    "score": SAMPLE_SCORE,
    "propagation": SAMPLE_PROPAGATION,
    "lateral_movement": SAMPLE_LATERAL,
    "attack_paths": {
        "attacker→secrets": [
            {"nodes": ["attacker", "apigw", "api", "secrets"], "path_probability": 0.28, "hop_count": 3}
        ]
    },
}

MOCK_LLM_RESPONSE = """
══ TEKNİK ANALİZ ══════════════════════════════════════════════════════
The attacker can reach secrets via apigw→api→secrets with p=0.28.

══ ZAYIFLIK KATEGORİLERİ ══════════════════════════════════════════════
- Over-privileged API service account

══ ETKİ DEĞERLENDİRMESİ ════════════════════════════════════════════════
Credential exposure risk is high.

══ ÖNERİLEN AKSİYONLAR ════════════════════════════════════════════════
1. Rotate secrets immediately.
"""


# ---------------------------------------------------------------------------
# OllamaClient tests
# ---------------------------------------------------------------------------

class TestOllamaClient(unittest.TestCase):

    @patch("httpx.Client")
    def test_generate_returns_response_text(self, mock_client_class):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"response": "test output"}
        mock_response.raise_for_status = MagicMock()

        mock_client = MagicMock()
        mock_client.__enter__ = MagicMock(return_value=mock_client)
        mock_client.__exit__ = MagicMock(return_value=False)
        mock_client.post.return_value = mock_response
        mock_client_class.return_value = mock_client

        client = OllamaClient()
        result = client.generate(model="llama3.2", prompt="test")
        self.assertEqual(result, "test output")

    @patch("httpx.Client")
    def test_is_available_returns_true_on_200(self, mock_client_class):
        mock_response = MagicMock()
        mock_response.status_code = 200

        mock_client = MagicMock()
        mock_client.__enter__ = MagicMock(return_value=mock_client)
        mock_client.__exit__ = MagicMock(return_value=False)
        mock_client.get.return_value = mock_response
        mock_client_class.return_value = mock_client

        client = OllamaClient()
        self.assertTrue(client.is_available())

    @patch("httpx.Client")
    def test_is_available_returns_false_on_connection_error(self, mock_client_class):
        mock_client_class.side_effect = Exception("connection refused")
        client = OllamaClient()
        self.assertFalse(client.is_available())


# ---------------------------------------------------------------------------
# SRAAgent prompt building
# ---------------------------------------------------------------------------

class TestSRAAgentPromptBuilding(unittest.TestCase):

    def setUp(self):
        self.agent = SRAAgent.__new__(SRAAgent)
        self.agent.model = "llama3.2"
        self.agent.language = "en"
        self.agent.client = MagicMock()

    def test_prompt_contains_entry_nodes(self):
        prompt = self.agent._build_prompt(SAMPLE_REPORT)
        self.assertIn("attacker", prompt)

    def test_prompt_contains_score(self):
        prompt = self.agent._build_prompt(SAMPLE_REPORT)
        self.assertIn("42.5", prompt)

    def test_prompt_contains_high_risk_nodes(self):
        prompt = self.agent._build_prompt(SAMPLE_REPORT)
        self.assertIn("secrets", prompt)

    def test_prompt_contains_attack_path(self):
        prompt = self.agent._build_prompt(SAMPLE_REPORT)
        self.assertIn("attacker→secrets", prompt)


# ---------------------------------------------------------------------------
# SRAAgent output parsing
# ---------------------------------------------------------------------------

class TestSRAAgentOutputParsing(unittest.TestCase):

    def setUp(self):
        self.agent = SRAAgent.__new__(SRAAgent)
        self.agent.model = "llama3.2"
        self.agent.language = "tr"
        self.agent.client = MagicMock()

    def test_parse_four_sections(self):
        output = self.agent._parse_output(MOCK_LLM_RESPONSE)
        self.assertIn("attacker", output.technical_analysis)
        self.assertIn("Over-privileged", output.weakness_categories)
        self.assertIn("Credential", output.impact_assessment)
        self.assertIn("Rotate", output.recommended_actions)

    def test_parse_no_sections_fallback(self):
        raw = "Some unstructured response without section markers."
        output = self.agent._parse_output(raw)
        self.assertEqual(output.technical_analysis, raw.strip())
        self.assertEqual(output.weakness_categories, "")

    def test_raw_response_preserved(self):
        output = self.agent._parse_output(MOCK_LLM_RESPONSE)
        self.assertEqual(output.raw_response, MOCK_LLM_RESPONSE)


# ---------------------------------------------------------------------------
# SRAAgent.analyze integration (mocked Ollama)
# ---------------------------------------------------------------------------

class TestSRAAgentAnalyze(unittest.TestCase):

    def test_analyze_calls_generate_and_returns_output(self):
        mock_client = MagicMock()
        mock_client.generate.return_value = MOCK_LLM_RESPONSE

        agent = SRAAgent.__new__(SRAAgent)
        agent.model = "llama3.2"
        agent.language = "en"
        agent.client = mock_client
        mock_client.check_model_available.return_value = (True, [])

        result = agent.analyze(SAMPLE_REPORT)

        mock_client.generate.assert_called_once()
        self.assertIsInstance(result, AgentOutput)
        self.assertTrue(len(result.technical_analysis) > 0)


# ---------------------------------------------------------------------------
# print_agent_output (smoke test — no assertion, just no exception)
# ---------------------------------------------------------------------------

class TestPrintAgentOutput(unittest.TestCase):

    def test_print_does_not_raise(self):
        output = AgentOutput(
            technical_analysis="Tech analysis text.",
            weakness_categories="- Weakness 1",
            impact_assessment="Impact text.",
            recommended_actions="1. Do X",
            raw_response="",
        )
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            print_agent_output(output)
        self.assertIn("TEKNİK ANALİZ", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
