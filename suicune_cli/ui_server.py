"""Local loopback-only server for the optional self-hosted React/Vite UI (zero telemetry)."""

from __future__ import annotations

import http.server
import json
import mimetypes
import urllib.parse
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
    _history_cache: dict[str, Any] = {"sig": None, "runs": []}
    _csp_header = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", _csp_header)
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

        def _is_safe_host_and_origin(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if not host:
                return False
            try:
                hp = urllib.parse.urlsplit(f"//{host}")
                host_only = (hp.hostname or "").lower()
                host_port = hp.port if hp.port is not None else 80
            except ValueError:
                return False
            if host_only not in {"127.0.0.1", "localhost", "::1"}:
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin:
                try:
                    op = urllib.parse.urlsplit(origin)
                    o_host = (op.hostname or "").lower()
                    o_port = op.port if op.port is not None else (443 if op.scheme == "https" else 80)
                except ValueError:
                    return False
                if o_host not in {"127.0.0.1", "localhost", "::1"}:
                    return False
                if o_port != host_port:
                    return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._is_safe_host_and_origin():
                self._send_json(403, {"error": "forbidden host or cross-origin request"})
                return
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path
            qs = urllib.parse.parse_qs(parts.query)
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
                    try:
                        offset = max(0, int((qs.get("offset") or ["0"])[0]))
                        limit = max(1, min(500, int((qs.get("limit") or ["500"])[0])))
                    except ValueError:
                        offset, limit = 0, 500
                    rows = []
                    seen = 0
                    try:
                        with jl.open("r", encoding="utf-8-sig") as fh:
                            for ln in fh:
                                if not ln.strip():
                                    continue
                                if seen < offset:
                                    seen += 1
                                    continue
                                rows.append(json.loads(ln))
                                seen += 1
                                if len(rows) >= limit:
                                    break
                    except (OSError, json.JSONDecodeError):
                        self._send_json(500, {"error": "failed to read results.jsonl"})
                        return
                    self._send_json(200, {"findings": rows, "offset": offset, "limit": limit})
                    return
                if path == "/api/matrix":
                    doc = _read_json_safe(resolved_data / "matrix_summary.json")
                    self._send_json(200 if doc is not None else 404, doc or {"error": "matrix_summary.json not found"})
                    return
                if path == "/api/history":
                    try:
                        entries = sorted(p.name for p in hist.iterdir()) if hist.is_dir() else []
                        dir_mtime = hist.stat().st_mtime_ns if hist.is_dir() else 0
                        sig = (dir_mtime, tuple(entries))
                    except OSError:
                        sig = (0, ())
                    if _history_cache["sig"] != sig:
                        snaps = load_snapshots(hist)
                        _history_cache["sig"] = sig
                        _history_cache["runs"] = [s["summary"] for s in snaps[:100]]
                    self._send_json(200, {"runs": _history_cache["runs"]})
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
            if not candidate.is_file() or candidate.is_symlink():
                candidate = resolved_dist / "index.html"
            if not candidate.is_file() or candidate.is_symlink():
                self._send_json(404, {"error": "asset not found"})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            body = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", _csp_header)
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
