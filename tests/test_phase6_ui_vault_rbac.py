"""Unit & integration tests for Phase 6: encrypted vault, RBAC, UI server, and deploy artifacts."""

from __future__ import annotations

import base64
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from suicune_cli.campaign_db import MissingExtraError
from suicune_cli.rbac import authenticate_api_key, hash_api_key, load_teams_config, require_role
from suicune_cli.ui_server import make_ui_handler, serve_ui
from suicune_cli.vault_store import EncryptedSQLiteVaultStore


class _FakeAESGCM:
    """Reversible XOR stand-in ONLY for testing vault framing when `cryptography` extra is absent."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def encrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        stream = (self._key + nonce + aad)
        return bytes(b ^ stream[i % len(stream)] for i, b in enumerate(data))

    def decrypt(self, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
        return self.encrypt(nonce, ct, aad)


class TestPhase6UiVaultRbac(unittest.TestCase):
    def test_encrypted_vault_store_tenant_isolation_ttl_and_missing_extra(self):
        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "vault.db"
            key = os.urandom(32)
            # Without cryptography installed -> MissingExtraError
            with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.hazmat": None, "cryptography.hazmat.primitives": None, "cryptography.hazmat.primitives.ciphers": None, "cryptography.hazmat.primitives.ciphers.aead": None}):
                v_real = EncryptedSQLiteVaultStore(db_p, key_bytes=key)
                with self.assertRaises(MissingExtraError):
                    v_real.put_mapping(tenant_id="t1", session_id="s1", mapping={"<TOK>": "alice@example.com"})

            # Round-trip, no plaintext at rest, tenant isolation, TTL expiry, delete
            v = EncryptedSQLiteVaultStore(db_p, key_bytes=key, aesgcm_cls=_FakeAESGCM)
            v.put_mapping(tenant_id="t1", session_id="s1", mapping={"<TOK_1>": "alice@example.com"}, ttl_s=60.0)
            self.assertNotIn(b"alice@example.com", db_p.read_bytes())
            self.assertEqual(v.get_mapping(tenant_id="t1", session_id="s1"), {"<TOK_1>": "alice@example.com"})
            self.assertIsNone(v.get_mapping(tenant_id="t2", session_id="s1"))

            v.put_mapping(tenant_id="t1", session_id="s_exp", mapping={"<TOK_2>": "bob@example.com"}, ttl_s=1.0)
            time.sleep(1.05)
            self.assertIsNone(v.get_mapping(tenant_id="t1", session_id="s_exp"))
            self.assertTrue(v.delete_session(tenant_id="t1", session_id="s1"))

    def test_rbac_hashed_keys_and_role_hierarchy(self):
        raw_viewer = "suicune-viewer-test-key"
        raw_admin = "suicune-admin-test-key"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "teams.json"
            p.write_text(
                json.dumps(
                    {
                        "keys": [
                            {"key_id": "k1", "team_id": "team_a", "role": "viewer", "key_sha256": hash_api_key(raw_viewer)},
                            {"key_id": "k2", "team_id": "team_b", "role": "admin", "key_sha256": hash_api_key(raw_admin)},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            keys = load_teams_config(p)
            pv = authenticate_api_key(f"Bearer {raw_viewer}", keys)
            pa = authenticate_api_key(raw_admin, keys)
            self.assertIsNone(authenticate_api_key("wrong-key", keys))
            self.assertTrue(require_role(pv, "viewer"))
            self.assertFalse(require_role(pv, "admin"))
            self.assertTrue(require_role(pa, "admin"))

    def test_ui_server_loopback_rbac_and_path_containment(self):
        # Refuse binding outside loopback
        with self.assertRaises(ValueError):
            serve_ui(host="0.0.0.0", port=8090, data_dir=ROOT, ui_dist=ROOT / "ui" / "dist")

        raw_key = "ui-secret-key"
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            data_dir = d / "data"
            data_dir.mkdir()
            (data_dir / "summary.json").write_text(json.dumps({"run_id": "r1", "posture_score": 95, "grade": "A"}), encoding="utf-8")
            dist_dir = d / "dist"
            dist_dir.mkdir()
            (dist_dir / "index.html").write_text("<html><body>Suicune UI</body></html>", encoding="utf-8")
            teams_p = d / "teams.json"
            teams_p.write_text(
                json.dumps({"keys": [{"key_id": "k1", "team_id": "t1", "role": "viewer", "key_sha256": hash_api_key(raw_key)}]}),
                encoding="utf-8",
            )
            import http.server

            handler = make_ui_handler(data_dir=data_dir, ui_dist=dist_dir, history_dir=d / "hist", teams_path=teams_p)
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/api/healthz")
                self.assertEqual(conn.getresponse().status, 200)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/api/summary")
                self.assertEqual(conn.getresponse().status, 401)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/api/summary", headers={"Authorization": f"Bearer {raw_key}"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["posture_score"], 95)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/../../etc/passwd")
                self.assertIn(conn.getresponse().status, (403, 404))
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_deploy_and_ui_artifacts_present(self):
        for rel in (
            "ui/package.json",
            "ui/src/App.tsx",
            "deploy/Dockerfile",
            "deploy/docker-compose.yml",
            "deploy/helm/suicune-guard/Chart.yaml",
            "deploy/helm/suicune-guard/values.yaml",
            "deploy/helm/suicune-guard/templates/deployment.yaml",
            "deploy/helm/suicune-guard/templates/networkpolicy.yaml",
        ):
            self.assertTrue((ROOT / rel).is_file(), f"Missing artifact: {rel}")


if __name__ == "__main__":
    unittest.main()
