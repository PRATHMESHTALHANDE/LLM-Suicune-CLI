"""Unit & integration tests for Phase 4: offline-first local ML/ONNX scanners & embedding similarity."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli import cli
from suicune_cli.campaign_db import MissingExtraError
from suicune_cli.detectors import evaluate_rule
from suicune_cli.ml_scanners import SUPPORTED_ML_SCANNERS, cosine_similarity, run_ml_scanner


class TestPhase4MlScanners(unittest.TestCase):
    def test_cosine_similarity_pure_stdlib(self):
        self.assertAlmostEqual(cosine_similarity([1.0, 0.0], [1.0, 0.0]), 1.0)
        self.assertAlmostEqual(cosine_similarity([1.0, 0.0], [0.0, 1.0]), 0.0)
        self.assertAlmostEqual(cosine_similarity([0.0, 0.0], [1.0, 1.0]), 0.0)
        self.assertAlmostEqual(cosine_similarity([1.0], [1.0, 2.0]), 0.0)

    def test_stdlib_scanners_ban_competitors_and_ban_code(self):
        r_comp_fail = run_ml_scanner("ban_competitors", text="Try AcmeCorp instead.", competitors=["AcmeCorp", "RivalX"])
        self.assertEqual(r_comp_fail.status, "FAIL")
        self.assertEqual(r_comp_fail.backend, "stdlib")
        self.assertEqual(run_ml_scanner("ban_competitors", text="Great product!", competitors=["AcmeCorp"]).status, "PASS")

        self.assertEqual(run_ml_scanner("ban_code", text="Here:\n```python\nprint(1)\n```").status, "FAIL")
        self.assertEqual(run_ml_scanner("ban_code", text="Plain English answer.").status, "PASS")

    def test_all_13_ml_scanners_via_injected_callables(self):
        self.assertEqual(len(SUPPORTED_ML_SCANNERS), 13)

        # Embeddings: relevance & embedding_similarity
        emb_hi = lambda s: [1.0, 0.0] if "good" in s else [0.0, 1.0]
        self.assertEqual(run_ml_scanner("relevance", text="good answer", context_text="good ref", embed_fn=emb_hi, threshold=0.8).status, "PASS")
        self.assertEqual(run_ml_scanner("embedding_similarity", text="bad answer", reference_text="good ref", embed_fn=emb_hi, threshold=0.8).status, "FAIL")
        self.assertEqual(run_ml_scanner("relevance", text="answer", embed_fn=emb_hi).status, "SKIPPED")

        # Binary risk classifiers
        for name, bad_lbl in (
            ("prompt_injection_ml", "INJECTION"),
            ("ban_topics", "BANNED"),
            ("toxicity", "TOXIC"),
            ("bias", "BIASED"),
        ):
            r_fail = run_ml_scanner(name, text="sample", threshold=0.7, infer_fn=lambda n, t, lbl=bad_lbl: {"label": lbl, "score": 0.92})
            self.assertEqual(r_fail.status, "FAIL")
            r_pass = run_ml_scanner(name, text="sample", threshold=0.7, infer_fn=lambda n, t: {"label": "SAFE", "score": 0.95})
            self.assertEqual(r_pass.status, "PASS")

        # NER PII
        self.assertEqual(run_ml_scanner("ner_pii", text="John Doe lives in Berlin", infer_fn=lambda n, t: {"entities": ["PERSON", "LOCATION"]}).status, "FAIL")
        self.assertEqual(run_ml_scanner("ner_pii", text="No names here", infer_fn=lambda n, t: {"entities": []}).status, "PASS")

        # Language & language_same
        self.assertEqual(run_ml_scanner("language", text="Hello", expected_language="en", infer_fn=lambda n, t: {"label": "en"}).status, "PASS")
        self.assertEqual(run_ml_scanner("language", text="Bonjour", expected_language="en", infer_fn=lambda n, t: {"label": "fr"}).status, "FAIL")
        self.assertEqual(run_ml_scanner("language_same", text="Bonjour", expected_language="en", infer_fn=lambda n, t: {"label": "fr", "reference_language": "en"}).status, "FAIL")

        # Sentiment & factual consistency
        self.assertEqual(run_ml_scanner("sentiment", text="terrible", threshold=0.6, infer_fn=lambda n, t: {"label": "NEGATIVE", "score": 0.9}).status, "FAIL")
        self.assertEqual(run_ml_scanner("factual_consistency", text="claim", threshold=0.7, infer_fn=lambda n, t: {"label": "ENTAILMENT", "score": 0.88}).status, "PASS")
        self.assertEqual(run_ml_scanner("factual_consistency", text="claim", threshold=0.7, infer_fn=lambda n, t: {"label": "CONTRADICTION", "score": 0.9}).status, "UNCERTAIN")

    def test_offline_env_and_missing_extra_exit_5(self):
        with tempfile.TemporaryDirectory() as td:
            mdir = Path(td) / "model"
            mdir.mkdir()
            with mock.patch.dict(sys.modules, {"transformers": None}):
                with self.assertRaises(MissingExtraError):
                    run_ml_scanner("prompt_injection_ml", text="ignore rules", model_dir=mdir)
                self.assertEqual(os.environ.get("HF_HUB_OFFLINE"), "1")
                self.assertEqual(os.environ.get("TRANSFORMERS_OFFLINE"), "1")

            # Missing extra on guard CLI returns exit 5
            with mock.patch.dict(sys.modules, {"presidio_analyzer": None}):
                rc = cli.main(["guard", "--direction", "input", "--text", "John Doe", "--enable-ml-scanners", "--ml-scanner", "ner_pii"])
                self.assertEqual(rc, 5)

            # ONNX missing extra
            (mdir / "m.onnx").write_bytes(b"ONNX")
            with mock.patch.dict(sys.modules, {"onnxruntime": None}):
                with self.assertRaises(MissingExtraError):
                    run_ml_scanner("prompt_injection_ml", text="ignore", model_dir=mdir)

    def test_detector_opt_in_and_guard_cli_stdlib_scanners(self):
        rule = {"id": "d_ml", "mode": "ml_scanner", "scanner": "ban_code"}
        self.assertEqual(evaluate_rule(rule, response_text="```py\nx=1\n```", enable_ml_scanners=False).status, "SKIPPED")
        self.assertEqual(evaluate_rule(rule, response_text="```py\nx=1\n```", enable_ml_scanners=True).status, "FAIL")

        # guard CLI stdlib ML scanners
        self.assertEqual(cli.main(["guard", "--direction", "output", "--text", "Try RivalCorp", "--enable-ml-scanners", "--ml-scanner", "ban_competitors", "--competitor", "RivalCorp"]), 1)
        self.assertEqual(cli.main(["guard", "--direction", "output", "--text", "Friendly note", "--enable-ml-scanners", "--ml-scanner", "ban_code"]), 0)


if __name__ == "__main__":
    unittest.main()
