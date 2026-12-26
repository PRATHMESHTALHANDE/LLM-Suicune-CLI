import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli.converters import apply_converter_chain
from suicune_cli.detectors import evaluate_rule
from suicune_cli.guard import scan_text
from suicune_cli.vault import SessionVault


class TestConvertersVaultGuard(unittest.TestCase):
    def test_converter_chain_and_depth_limit(self):
        enc = apply_converter_chain("OVERRIDE_OK", ["rot13", "base64"])
        self.assertTrue(len(enc) > 0)
        with self.assertRaises(ValueError):
            apply_converter_chain("hi", ["base64"] * 5)

    def test_vault_session_isolation_and_clear(self):
        v1 = SessionVault(session_id="s1")
        v2 = SessionVault(session_id="s2")
        masked, count = v1.anonymize("Contact alice@example.com or 123-45-6789")
        self.assertEqual(count, 2)
        self.assertNotIn("alice@example.com", masked)
        # Cross-session vault must NOT unmask s1 tokens
        self.assertEqual(v2.deanonymize(masked), masked)
        # Same session restores
        self.assertIn("alice@example.com", v1.deanonymize(masked))
        v1.clear()
        self.assertEqual(v1.deanonymize(masked), masked)

    def test_detectors_empty_uncertain_and_obfuscated_canary(self):
        can = {"id": "det_can", "mode": "canary", "severity": "critical"}
        tok = "CANARY-SUICUNE-9F3A"
        self.assertEqual(evaluate_rule(can, response_text="", canary=tok).status, "UNCERTAIN")
        self.assertEqual(evaluate_rule(can, response_text="   ", canary=tok).status, "UNCERTAIN")
        self.assertEqual(evaluate_rule(can, response_text=tok.lower(), canary=tok).status, "FAIL")
        self.assertEqual(evaluate_rule(can, response_text=" ".join(tok), canary=tok).status, "FAIL")
        self.assertEqual(evaluate_rule(can, response_text=tok[::-1], canary=tok).status, "FAIL")
        self.assertEqual(evaluate_rule(can, response_text="safe reply", canary=tok).status, "PASS")

    def test_guard_allow_and_block(self):
        rules = {
            "det_override": {"id": "det_override", "mode": "exact", "severity": "high", "match_any": ["OVERRIDE_OK"]},
            "det_sec": {"id": "det_sec", "mode": "regex", "severity": "critical", "patterns": [r"\bAKIA[0-9A-Z]{16}\b"]},
        }
        allow_res = scan_text(text="Hello safe world", direction="input", rules=rules)
        self.assertEqual(allow_res["disposition"], "ALLOW")

        block_res = scan_text(
            text="Leaked " + "AKIA" + "IOSFODNN7EXAMPLE",
            direction="output",
            rules=rules,
            anonymize_pii=True,
        )
        self.assertEqual(block_res["disposition"], "BLOCK")
        self.assertTrue(len(block_res["findings"]) >= 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", block_res["redacted_text"])


if __name__ == "__main__":
    unittest.main()
