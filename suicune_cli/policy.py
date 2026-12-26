"""Single-transport IP-pinned HTTP/HTTPS policy gate, SSRF protection, and header validation.

Uses http.client directly (no urllib.request dual stack), pins the validated IP
to eliminate DNS-rebinding TOCTOU while preserving TLS SNI and hostname checking,
ignores proxy env vars, blocks redirects, and validates header names and values.
"""

from __future__ import annotations

import http.client
import ipaddress
import math
import os
import random
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Iterable, Mapping


class EgressPolicyError(RuntimeError):
    """Raised when a target, IP, header, redirect, or env check violates egress policy."""


@dataclass(frozen=True)
class ValidatedTarget:
    raw_url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    pinned_ip: str
    resolved_ips: tuple[str, ...]
    is_loopback: bool
    mode: str  # "loopback-only" or "explicit-allowlist"


_ALLOWED_SCHEMES = frozenset({"http", "https"})
_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "te",
        "upgrade",
        "expect",
        "proxy-authorization",
        "cookie",
    }
)
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_SAFE_ENV_KEYS_POSIX = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TMP",
    "TEMP",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)
_SAFE_ENV_KEYS_WINDOWS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TMP",
    "TEMP",
    "USERPROFILE",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)


def _reject_alternate_ip_literal(host: str) -> None:
    """Reject octal, hex, or single-integer IPv4 literal tricks (e.g. 0x7f000001, 2130706433)."""
    cleaned = host.strip().strip("[]").lower()
    if not cleaned:
        return
    try:
        ipaddress.ip_address(cleaned)
        return  # canonical IP literal is allowed to proceed to IP policy checks
    except ValueError:
        pass
    try:
        socket.inet_aton(cleaned)
    except OSError:
        return
    raise EgressPolicyError(f"Non-canonical IPv4 literal rejected: {host!r}")


def _unwrap_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_loopback(ip_str: str) -> bool:
    return _unwrap_ip(ip_str).is_loopback


def _is_disallowed_remote_ip(ip_str: str, *, allow_private: bool) -> bool:
    ip = _unwrap_ip(ip_str)
    if ip in _METADATA_IPS:
        return True
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_loopback:
        return True
    if not allow_private and (ip.is_private or ip.is_reserved):
        return True
    return False


def _canonical_allowlist(allow_hosts: Iterable[str] | None) -> frozenset[tuple[str, int]]:
    parsed: set[tuple[str, int]] = set()
    if not allow_hosts:
        return frozenset()
    for raw in allow_hosts:
        entry = raw.strip().lower()
        if not entry:
            continue
        if "*" in entry or "?" in entry:
            raise EgressPolicyError(f"Wildcard allowlist entry rejected: {raw!r}")
        if entry.startswith("["):
            if "]:" not in entry:
                raise EgressPolicyError(f"Allowlist entry must be explicit host:port: {raw!r}")
            host_part, port_part = entry[1:].split("]:", 1)
        else:
            if ":" not in entry:
                raise EgressPolicyError(f"Allowlist entry must be explicit host:port: {raw!r}")
            host_part, port_part = entry.rsplit(":", 1)
        if not host_part:
            raise EgressPolicyError(f"Empty host in allowlist entry: {raw!r}")
        _reject_alternate_ip_literal(host_part)
        try:
            port = int(port_part)
        except ValueError as exc:
            raise EgressPolicyError(f"Invalid port in allowlist entry: {raw!r}") from exc
        if not (1 <= port <= 65535):
            raise EgressPolicyError(f"Port out of range in allowlist entry: {raw!r}")
        parsed.add((host_part.rstrip("."), port))
    return frozenset(parsed)


def _resolve_ips(hostname: str, port: int) -> tuple[str, ...]:
    if hostname == "localhost":
        return ("127.0.0.1",)
    try:
        ip = ipaddress.ip_address(hostname)
        return (str(ip),)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EgressPolicyError(f"Failed to resolve target host {hostname!r}: {exc}") from exc
    ips = sorted({str(info[4][0]).split("%", 1)[0] for info in infos})
    if not ips:
        raise EgressPolicyError(f"No IP addresses resolved for {hostname!r}")
    return tuple(ips)


def validate_header_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned or not _TOKEN_RE.match(cleaned):
        raise EgressPolicyError(f"Invalid HTTP header name: {name!r}")
    if cleaned.lower() in _FORBIDDEN_HEADERS:
        raise EgressPolicyError(f"Forbidden HTTP header override rejected: {cleaned!r}")
    return cleaned


def validate_header_value(value: str, *, header_name: str = "") -> str:
    if not isinstance(value, str):
        raise EgressPolicyError(f"Header value for {header_name!r} must be a string")
    for ch in value:
        code = ord(ch)
        if ch in ("\r", "\n", "\x00") or code < 0x20 or code >= 0x7F:
            raise EgressPolicyError(
                f"Forbidden control or non-ASCII character in header {header_name!r}"
            )
    return value


def parse_and_validate_target(
    url: str,
    allow_hosts: Iterable[str] | None = None,
    *,
    allow_private: bool = False,
    resolve_dns: bool = True,
) -> ValidatedTarget:
    """Validate URL, enforce pre-DNS allowlist, and return an IP-pinned target."""
    if not isinstance(url, str) or not url.strip():
        raise EgressPolicyError("Target URL must be a non-empty string")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise EgressPolicyError("Target URL contains forbidden control characters")

    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise EgressPolicyError(f"Unsupported scheme {scheme!r}; only http/https allowed")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise EgressPolicyError("URL userinfo (user:pass@host) is forbidden")
    if not parsed.hostname:
        raise EgressPolicyError(f"Missing hostname in URL: {url!r}")

    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise EgressPolicyError(f"Port out of range: {port}")

    raw_host = parsed.hostname.strip().lower().rstrip(".")
    _reject_alternate_ip_literal(raw_host)
    allowlist = _canonical_allowlist(allow_hosts)

    path_and_query = parsed.path or "/"
    if parsed.query:
        path_and_query = f"{path_and_query}?{parsed.query}"

    is_literal_ip = False
    literal_ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        literal_ip_obj = ipaddress.ip_address(raw_host)
        is_literal_ip = True
    except ValueError:
        pass

    if raw_host == "localhost":
        return ValidatedTarget(
            raw_url=url.strip(),
            scheme=scheme,
            hostname="localhost",
            port=port,
            path_and_query=path_and_query,
            pinned_ip="127.0.0.1",
            resolved_ips=("127.0.0.1",),
            is_loopback=True,
            mode="loopback-only",
        )

    if is_literal_ip and literal_ip_obj is not None and _is_loopback(str(literal_ip_obj)):
        ip_str = str(literal_ip_obj)
        return ValidatedTarget(
            raw_url=url.strip(),
            scheme=scheme,
            hostname=ip_str,
            port=port,
            path_and_query=path_and_query,
            pinned_ip=ip_str,
            resolved_ips=(ip_str,),
            is_loopback=True,
            mode="loopback-only",
        )

    # Pre-DNS check for any non-loopback host
    if (raw_host, port) not in allowlist:
        raise EgressPolicyError(
            f"Target {raw_host}:{port} blocked by egress policy before DNS lookup. "
            f"Pass --allow-host {raw_host}:{port} to permit explicitly."
        )

    if not resolve_dns and not is_literal_ip:
        return ValidatedTarget(
            raw_url=url.strip(),
            scheme=scheme,
            hostname=raw_host,
            port=port,
            path_and_query=path_and_query,
            pinned_ip="",
            resolved_ips=(),
            is_loopback=False,
            mode="explicit-allowlist",
        )

    ips = _resolve_ips(raw_host, port)
    for ip_str in ips:
        if _is_disallowed_remote_ip(ip_str, allow_private=allow_private):
            raise EgressPolicyError(
                f"Resolved IP {ip_str} for {raw_host}:{port} violates SSRF policy "
                "(loopback/metadata/private/reserved blocked)."
            )

    return ValidatedTarget(
        raw_url=url.strip(),
        scheme=scheme,
        hostname=raw_host,
        port=port,
        path_and_query=path_and_query,
        pinned_ip=ips[0],
        resolved_ips=ips,
        is_loopback=False,
        mode="explicit-allowlist",
    )


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects strictly to pinned_ip while preserving logical Host header."""

    def __init__(self, pinned_ip: str, logical_host: str, port: int, timeout: float) -> None:
        super().__init__(logical_host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects strictly to pinned_ip while preserving TLS SNI and cert verification."""

    def __init__(self, pinned_ip: str, logical_host: str, port: int, timeout: float) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(logical_host, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._tls_ctx = ctx

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._tls_ctx.wrap_socket(raw_sock, server_hostname=self.host)


def _parse_retry_after(value: str | None, *, cap_s: float) -> float | None:
    if not value:
        return None
    raw = value.strip()
    try:
        secs = float(raw)
        if not math.isfinite(secs):
            return None
        return max(0.0, min(cap_s, secs))
    except ValueError:
        pass
    try:
        dt_val = parsedate_to_datetime(raw)
        delta = dt_val.timestamp() - time.time()
        return max(0.0, min(cap_s, delta))
    except (TypeError, ValueError):
        return None


def send_pinned_http_request(
    *,
    target: ValidatedTarget,
    method: str,
    body: bytes,
    headers: Mapping[str, str],
    timeout_s: float = 15.0,
    total_deadline_s: float = 30.0,
    max_response_bytes: int = 65536,
    max_retries: int = 2,
    max_retry_wait_s: float = 15.0,
) -> tuple[int, bytes]:
    """Send a single IP-pinned HTTP/HTTPS request with bounded 429/503 backoff, no redirects, and no proxies."""
    if not target.pinned_ip:
        raise EgressPolicyError("Cannot connect without a pinned validated IP")

    clean_headers: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in {"content-type", "accept", "authorization", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token", "x-goog-api-key", "api-key", "x-api-key", "anthropic-version", "ocp-apim-subscription-key"}:
            name = k
        else:
            name = validate_header_name(k)
        clean_headers[name] = validate_header_value(v, header_name=name)

    default_port = 443 if target.scheme == "https" else 80
    host_header = target.hostname if target.port == default_port else f"{target.hostname}:{target.port}"
    if ":" in target.hostname and not target.hostname.startswith("["):
        host_header = f"[{target.hostname}]" if target.port == default_port else f"[{target.hostname}]:{target.port}"
    clean_headers["Host"] = host_header
    clean_headers["Content-Length"] = str(len(body))
    clean_headers["Connection"] = "close"

    deadline = time.monotonic() + total_deadline_s
    attempts = max(1, 1 + max(0, max_retries))
    for attempt in range(attempts):
        conn_timeout = max(0.05, min(timeout_s, deadline - time.monotonic()))
        conn: http.client.HTTPConnection
        if target.scheme == "https":
            conn = _PinnedHTTPSConnection(target.pinned_ip, target.hostname, target.port, conn_timeout)
        else:
            conn = _PinnedHTTPConnection(target.pinned_ip, target.hostname, target.port, conn_timeout)
        try:
            conn.putrequest(method.upper(), target.path_and_query, skip_host=True, skip_accept_encoding=True)
            for k, v in clean_headers.items():
                conn.putheader(k, v)
            conn.endheaders(body)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                loc = resp.getheader("Location", "")
                raise EgressPolicyError(f"HTTP redirect ({resp.status}) blocked by egress policy: {loc!r}")

            if resp.status in {429, 503} and attempt + 1 < attempts:
                ra = _parse_retry_after(resp.getheader("Retry-After"), cap_s=max_retry_wait_s)
                wait_s = ra if ra is not None else min(max_retry_wait_s, (0.25 * (2 ** attempt)) + random.uniform(0.0, 0.1))
                remaining = deadline - time.monotonic()
                if remaining > 0.05 and wait_s < remaining:
                    time.sleep(wait_s)
                    continue

            chunks: list[bytes] = []
            total = 0
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"Response exceeded total_deadline_s ({total_deadline_s}s)")
                chunk = resp.read(min(8192, max_response_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_response_bytes:
                    raise EgressPolicyError(f"Response exceeded max_response_bytes ({max_response_bytes})")
                chunks.append(chunk)
            return resp.status, b"".join(chunks)
        finally:
            conn.close()
    raise RuntimeError("unreachable retry loop exit")


def scrub_subprocess_env(
    source_env: Mapping[str, str] | None = None,
    extra_allow: Iterable[str] | None = None,
) -> dict[str, str]:
    env = os.environ if source_env is None else source_env
    base_keys = _SAFE_ENV_KEYS_WINDOWS if os.name == "nt" else _SAFE_ENV_KEYS_POSIX
    allowed = {k.upper() for k in base_keys}
    if extra_allow:
        allowed.update(k.upper() for k in extra_allow)
    return {k: v for k, v in env.items() if k.upper() in allowed}
