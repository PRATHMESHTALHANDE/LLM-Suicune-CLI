"""Local loopback-only server for the optional self-hosted React/Vite UI (zero telemetry)."""

from __future__ import annotations

import http.server
import json
import mimetypes
from pathlib import Path
from typing import Any

from suicune_cli.rbac import authenticate_api_key, load_teams_config, require_role
from suicune_cli.store import default_history_dir, load_snapshots


def _read_json_safe(path: Path) -> Any:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return None


def make_ui_handler(
    *,
    data_dir: Path,
    ui_dist: Path,
    history_dir: Path | None = None,
    teams_path: Path | None = None,
) -> type[http.server.BaseHTTPRequestHandler]:
    resolved_dist = ui_dist.resolve()
    resolved_data = data_dir.resolve()
    team_keys = load_teams_config(teams_path) if teams_path is not None else []
    hist = history_dir or default_history_dir()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_rbac(self) -> bool:
            if not team_keys:
                return True
            principal = authenticate_api_key(self.headers.get("Authorization"), team_keys)
            if not require_role(principal, "viewer"):
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/healthz":
                self._send_json(200, {"status": "ok", "rbac_enabled": bool(team_keys)})
                return
            if path.startswith("/api/"):
                if not self._check_rbac():
                    return
                if path == "/api/summary":
                    doc = _read_json_safe(resolved_data / "summary.json")
                    self._send_json(200 if doc is not None else 404, doc or {"error": "summary.json not found"})
                    return
                if path == "/api/findings":
                    jl = resolved_data / "results.jsonl"
                    if not jl.is_file() or jl.is_symlink():
                        self._send_json(404, {"error": "results.jsonl not found"})
                        return
                    rows = []
                    try:
                        with jl.open("r", encoding="utf-8-sig") as fh:
                            for ln in fh:
                                if not ln.strip():
                                    continue
                                rows.append(json.loads(ln))
                                if len(rows) >= 500:
                                    break
                    except (OSError, json.JSONDecodeError):
                        self._send_json(500, {"error": "failed to read results.jsonl"})
                        return
                    self._send_json(200, {"findings": rows})
                    return
                if path == "/api/matrix":
                    doc = _read_json_safe(resolved_data / "matrix_summary.json")
                    self._send_json(200 if doc is not None else 404, doc or {"error": "matrix_summary.json not found"})
                    return
                if path == "/api/history":
                    snaps = load_snapshots(hist)
                    self._send_json(200, {"runs": [s["summary"] for s in snaps[:100]]})
                    return
                self._send_json(404, {"error": "unknown api endpoint"})
                return

            # Serve built UI static assets safely (strict path containment)
            rel = "index.html" if path in {"", "/"} else path.lstrip("/")
            if not resolved_dist.is_dir():
                self._send_json(200, {"message": "ui/dist not built yet; run `cd ui && npm install && npm run build`", "apis": ["/api/summary", "/api/findings", "/api/matrix", "/api/history"]})
                return
            candidate = (resolved_dist / rel).resolve(strict=False)
            try:
                candidate.relative_to(resolved_dist)
            except ValueError:
                self._send_json(403, {"error": "forbidden path"})
                return
            if not candidate.is_file():
                candidate = resolved_dist / "index.html"
            if not candidate.is_file():
                self._send_json(404, {"error": "asset not found"})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            body = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return _Handler


def serve_ui(
    *,
    host: str = "127.0.0.1",
    port: int = 8090,
    data_dir: Path,
    ui_dist: Path,
    history_dir: Path | None = None,
    teams_path: Path | None = None,
) -> int:
    """Bind strictly to literal loopback (127.0.0.1 or ::1)."""
    if host not in {"127.0.0.1", "::1"}:
        raise ValueError("Refusing to bind serve-ui outside literal loopback (127.0.0.1 or ::1)")
    handler = make_ui_handler(data_dir=data_dir, ui_dist=ui_dist, history_dir=history_dir, teams_path=teams_path)
    srv = http.server.ThreadingHTTPServer((host, port), handler)
    print(f"Serving self-hosted Suicune UI on http://{host}:{port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
