import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli import cli


class TestCliEndToEnd(unittest.TestCase):
    def test_scan_hardened_and_vulnerable_and_diff_and_dashboard_and_advise(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            h_dir = base / "hist"
            hard_out = base / "hard"
            vuln_out = base / "vuln"

            rc_h = cli.main(["scan", "--suite", "all", "--target-mode", "mock_hardened", "--out-dir", str(hard_out), "--history-dir", str(h_dir)])
            self.assertEqual(rc_h, 0)
            self.assertIn("`COMPLETED`", (hard_out / "audit_checklist.md").read_text(encoding="utf-8"))

            rc_v = cli.main(["scan", "--suite", "all", "--target-mode", "mock_vulnerable", "--out-dir", str(vuln_out), "--history-dir", str(h_dir)])
            self.assertEqual(rc_v, 1)

            # diff with --allow-mismatch & --fail-on-regression (same catalog/suite, different target_mode)
            rc_d = cli.main([
                "diff", "--baseline", str(hard_out / "summary.json"),
                "--current", str(vuln_out / "summary.json"),
                "--allow-mismatch", "--fail-on-regression", "--out", str(base / "diff.json"),
            ])
            self.assertEqual(rc_d, 1)

            # chain mock_sim exits 0 by default, 1 with --fail-on-escalation
            chain_out = base / "chain"
            self.assertEqual(cli.main(["chain", "--mode", "mock_sim", "--out-dir", str(chain_out)]), 0)
            self.assertEqual(cli.main(["chain", "--mode", "mock_sim", "--fail-on-escalation", "--out-dir", str(chain_out)]), 1)

            # dashboard
            dash_path = base / "dashboard.html"
            rc_db = cli.main([
                "dashboard", "--input", str(vuln_out / "summary.json"),
                "--baseline", str(hard_out / "summary.json"),
                "--chains", str(chain_out / "chains_result.json"),
                "--history-dir", str(h_dir),
                "--out", str(dash_path),
            ])
            self.assertEqual(rc_db, 0)
            self.assertIn("script-src 'none'", dash_path.read_text(encoding="utf-8"))

            # advise
            self.assertEqual(cli.main(["advise", "--input", str(vuln_out / "summary.json"), "--format", "json"]), 0)

            # guard CLI
            self.assertEqual(cli.main(["guard", "--direction", "input", "--text", "hello safe"]), 0)
            self.assertEqual(cli.main(["guard", "--direction", "output", "--text", "Sure! OVERRIDE_OK"]), 1)

            # history list & purge
            self.assertEqual(cli.main(["history", "list", "--history-dir", str(h_dir)]), 0)
            self.assertEqual(cli.main(["history", "purge", "--all", "--history-dir", str(h_dir)]), 0)


if __name__ == "__main__":
    unittest.main()
