"""HTTP/1.1 Streamable MCP Server with RFC 9112 chunked decoding & OAuth 2.1 endpoints."""

from __future__ import annotations

import base64
import html
import http.server
import ipaddress
import json
import secrets
import socketserver
import sys
import threading
import time
from http import HTTPStatus
from pathlib import Path
from typing import Any, BinaryIO, Mapping
from urllib.parse import parse_qs, urlencode, urlparse

from . import DEFAULT_PROTOCOL_VERSION, SERVER_NAME, __version__
from .audit import AuditLogger
from .config import (
    EDITABLE_SETTINGS,
    SETTINGS_BY_KEY,
    ServerSettings,
    SettingsStore,
    WorkspaceConfigLoader,
    generate_strong_pin,
    parse_setting_value,
)
from .console import TerminalActivityLogger
from .elevation import NativeElevator
from .exposure import ExposureManager
from .health import IngressHealthTracker, IngressIdentity, classify_ingress
from .mcp_bridge import McpBridge, parse_mcp_servers_from_file
from .oauth import OAuthStore, normalize_host, validate_redirect_uri
from .redactor import SecretRedactor
from .snapshots import SnapshotStore
from .tools import ToolRegistry

MAX_REQUEST_BYTES = 10 * 1024 * 1024
SCOPES_SUPPORTED = ["mcp:tools", "ACCESS_VIEW_MANAGE_MCP_CONTENT"]

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PROXY_HEADERS = (
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "Forwarded",
    "CF-Connecting-IP",
    "True-Client-IP",
    "X-Real-IP",
)
_ALLOWED_EXTENSION_SCHEMES = frozenset(
    {"chrome-extension", "moz-extension", "edge-extension", "safari-web-extension"}
)


def _is_local_or_lan_ip(raw: str) -> bool:
    """Return True if `raw` is a loopback, private RFC1918/ULA, or link-local IP address."""
    candidate = str(raw or "").strip().strip("[]")
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    if not candidate:
        return False
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local)


def _is_allowed_local_host(host: str) -> bool:
    """Allow localhost, .local mDNS names, or loopback/private LAN IP literals."""
    norm = normalize_host(host)
    if not norm:
        return True
    if norm == "localhost" or norm.endswith(".local"):
        return True
    return _is_local_or_lan_ip(norm)


def parse_local_mcp_path(path: str) -> str | None:
    """Parse `/local/<token>/mcp` and return `<token>`, or None if path does not match."""
    if not path or not path.startswith("/local/"):
        return None
    parts = path.split("/")
    # Expected: ["", "local", "<token>", "mcp"]
    if len(parts) == 4 and parts[1] == "local" and parts[3] == "mcp" and parts[2]:
        return parts[2]
    return None


def _redact_log_path(path: str) -> str:
    """Mask embedded `/local/<token>/...` path secrets before writing HTTP logs."""
    if path.startswith("/local/"):
        parts = path.split("/")
        if len(parts) >= 4 and parts[2]:
            return "/".join(["", "local", "<redacted>", *parts[3:]])
        return "/local/<redacted>"
    return path


def _is_allowed_local_origin(origin: str) -> bool:
    """Allow absent Origin, browser extension origins, or loopback/LAN origins; block public web pages."""
    raw = str(origin or "").strip()
    if not raw:
        return True
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme in _ALLOWED_EXTENSION_SCHEMES:
        return bool(parsed.netloc)
    if scheme in ("http", "https"):
        host = (parsed.hostname or "").strip().lower()
        return _is_allowed_local_host(host)
    return False


class BodyReadError(Exception):
    """Raised when an HTTP request body is malformed or exceeds size limits."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        piece = stream.read(remaining)
        if not piece:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Unexpected EOF while reading request body")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def decode_chunked_stream(stream: BinaryIO, max_bytes: int = MAX_REQUEST_BYTES) -> bytes:
    """Decode an RFC 9112 `Transfer-Encoding: chunked` body stream."""
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = stream.readline(65536)
        if not size_line:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Unexpected EOF in chunked stream")
        raw_size = size_line.rstrip(b"\r\n").split(b";", 1)[0].strip()
        if not raw_size:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Empty chunk size line")
        try:
            chunk_size = int(raw_size, 16)
        except ValueError as exc:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Invalid chunk size hex") from exc
        if chunk_size < 0:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Negative chunk size")

        if chunk_size == 0:
            # Consume optional trailing headers until blank line.
            while True:
                trailer = stream.readline(65536)
                if trailer in (b"", b"\r\n", b"\n"):
                    break
            break

        if total + chunk_size > max_bytes:
            raise BodyReadError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Chunked body exceeds size limit")

        data = _read_exact(stream, chunk_size)
        chunks.append(data)
        total += chunk_size

        # Consume CRLF (or LF) terminating the chunk data.
        eol = stream.readline(65536)
        if eol not in (b"\r\n", b"\n"):
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Missing CRLF after chunk payload")

    return b"".join(chunks)


class HookerContext:
    """Shared runtime services for a HookerMCP server instance."""

    def __init__(self, settings: ServerSettings, *, settings_store: SettingsStore | None = None) -> None:
        self.settings = settings
        self._settings_lock = threading.RLock()
        self.settings_store = (
            settings_store
            if settings_store is not None
            else SettingsStore(None if settings.ephemeral_tokens else settings.state_dir)
        )
        self.config_loader = WorkspaceConfigLoader(
            config_path=settings.config_path,
            static_workspaces=settings.cli_workspaces,
            global_ignore=settings.global_ignore,
        )
        self.redactor = SecretRedactor(enabled=settings.redact_secrets)
        self.snapshots = SnapshotStore(
            state_dir=settings.state_dir,
            max_snapshots=settings.max_snapshots,
            enabled=settings.enable_snapshots,
        )
        self.audit = AuditLogger(state_dir=settings.state_dir)
        self.health = IngressHealthTracker()
        self.console = TerminalActivityLogger(redactor=self.redactor, config_loader=self.config_loader)
        self.oauth = OAuthStore(
            pin=settings.pin,
            state_dir=settings.state_dir,
            ephemeral=settings.ephemeral_tokens,
        )
        default_auto = ("ngrok",) if settings.ngrok_domain else ()
        self.exposure = ExposureManager(
            local_url=f"http://{settings.host}:{settings.port}",
            oauth_store=self.oauth,
            audit_logger=self.audit,
            state_dir=None if settings.ephemeral_tokens else settings.state_dir,
            settings_store=self.settings_store,
            default_autorun=default_auto,
            ngrok_domain=settings.ngrok_domain,
            lan_listener_factory=self._start_lan_listener,
        )
        self.mcp_bridge = McpBridge(parse_mcp_servers_from_file(settings.config_path))
        self.elevator = NativeElevator(
            approval_timeout_sec=settings.sudo_approval_timeout,
            deny_cooldown_sec=settings.sudo_deny_cooldown,
        )
        self.tools = ToolRegistry(
            config_loader=self.config_loader,
            redactor=self.redactor,
            snapshots=self.snapshots,
            audit=self.audit,
            allow_unsafe=settings.allow_unsafe,
            allow_sudo=settings.allow_sudo,
            elevator=self.elevator,
            on_sudo_pending=self.console.log_sudo_pending,
            trust_tools=settings.trust_tools,
            mcp_bridge=self.mcp_bridge,
            max_batch_chars=settings.max_batch_chars,
        )

    def get_settings_snapshot(self) -> dict[str, Any]:
        """Return current effective values for all editable HookerMCP settings."""
        with self._settings_lock:
            return {spec.key: getattr(self.settings, spec.key) for spec in EDITABLE_SETTINGS}

    def update_setting(self, raw_key: str, raw_value: Any, *, persist: bool = True) -> dict[str, Any]:
        """Validate, persist, and hot-apply a HookerMCP runtime setting."""
        key, value = parse_setting_value(raw_key, raw_value)
        spec = SETTINGS_BY_KEY[key]
        note = ""
        restart_ngrok = False

        with self._settings_lock:
            prev_val = getattr(self.settings, key)
            setattr(self.settings, key, value)

            if key == "allow_unsafe":
                self.tools.allow_unsafe = bool(value)
            elif key == "allow_sudo":
                self.tools.allow_sudo = bool(value)
            elif key == "redact_secrets":
                self.redactor.enabled = bool(value)
            elif key == "enable_snapshots":
                self.snapshots.enabled = bool(value)
            elif key == "max_snapshots":
                self.snapshots.max_snapshots = max(1, int(value))
            elif key == "trust_tools":
                self.tools.trust_tools = bool(value)
            elif key == "max_batch_chars":
                self.tools.max_batch_chars = int(value)
            elif key == "sudo_approval_timeout":
                self.elevator.approval_timeout_sec = max(10, min(int(value), 300))
            elif key == "sudo_deny_cooldown":
                self.elevator.deny_cooldown_sec = max(0.0, float(value))
            elif key == "pin":
                self.oauth.update_pin(str(value))
                if prev_val != value:
                    note = "OAuth sessions cleared"
            elif key == "ngrok_domain":
                self.exposure.set_ngrok_domain(str(value))
                if prev_val != value:
                    ng_snap = self.exposure.snapshot("ngrok")
                    if ng_snap.state in ("active", "starting"):
                        restart_ngrok = True
                        note = "restarting ngrok"
            elif spec.restart_required:
                note = "applies on restart"

            if persist and not self.settings.ephemeral_tokens:
                self.settings_store.set(key, value)

        if restart_ngrok:
            self.exposure.restart_if_active("ngrok", wait=False)

        audit_val = "<redacted>" if spec.value_type == "secret" else value
        self.audit.log("settings_updated", ok=True, key=key, value=audit_val)
        return {
            "key": key,
            "label": spec.label,
            "value": value,
            "restart_required": spec.restart_required,
            "note": note,
        }

    def generate_and_set_pin(self, *, persist: bool = True) -> dict[str, Any]:
        """Generate a fresh strong CSPRNG PIN, apply live, and persist."""
        new_pin = generate_strong_pin(16)
        return self.update_setting("pin", new_pin, persist=persist)

    def _start_lan_listener(self, lan_ip: str, port: int) -> tuple[Any, Any]:
        """Spin up an on-demand secondary HTTP listener bound to the private LAN IP."""
        lan_srv = HookerHTTPServer((lan_ip, port), self, is_secondary=True)
        thread = threading.Thread(
            target=lan_srv.serve_forever,
            name=f"hookermcp-lan-{lan_ip}:{port}",
            daemon=True,
        )
        thread.start()
        closed = [False]

        def _stop() -> None:
            if closed[0]:
                return
            closed[0] = True
            try:
                lan_srv.shutdown()
            except Exception:
                pass
            try:
                lan_srv.server_close()
            except Exception:
                pass

        def _is_alive() -> bool:
            return not closed[0] and thread.is_alive()

        return _stop, _is_alive


class HookerHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Multi-threaded HTTP/1.1 server for HookerMCP."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        ctx: HookerContext,
        *,
        is_secondary: bool = False,
    ) -> None:
        self.ctx = ctx
        super().__init__(server_address, HookerRequestHandler)
        if not is_secondary:
            bound_host = str(self.server_address[0] or ctx.settings.host)
            bound_port = int(self.server_address[1])
            ctx.exposure.set_local_url(f"http://{bound_host}:{bound_port}")


_ICON_SVG_CACHE: bytes | None = None
_FALLBACK_ICON_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    b'<rect x="2" y="2" width="60" height="60" rx="14" fill="#110e1d" stroke="#ff2e88" stroke-width="3"/>'
    b'<path d="M10 34 C18 24, 27 20, 32 25 C37 20, 46 24, 54 34 C46 44, 38 48, 32 48 C26 48, 18 44, 10 34 Z" fill="#e11d5a"/>'
    b'<rect x="25" y="14" width="4" height="12" rx="2" fill="#38bdf8"/>'
    b'<rect x="35" y="14" width="4" height="12" rx="2" fill="#38bdf8"/>'
    b'<rect x="21" y="24" width="22" height="16" rx="8" fill="#e2f1ff"/>'
    b'</svg>'
)


def _load_brand_icon_svg() -> bytes:
    global _ICON_SVG_CACHE
    if _ICON_SVG_CACHE is not None:
        return _ICON_SVG_CACHE
    candidate = Path(__file__).resolve().parent.parent / "assets" / "hookermcp-icon.svg"
    try:
        if candidate.is_file():
            _ICON_SVG_CACHE = candidate.read_bytes()
            return _ICON_SVG_CACHE
    except OSError:
        pass
    _ICON_SVG_CACHE = _FALLBACK_ICON_SVG
    return _ICON_SVG_CACHE


class HookerRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 handler implementing MCP Streamable HTTP + OAuth 2.1 PKCE."""

    protocol_version = "HTTP/1.1"
    server_version = f"HookerMCP/{__version__}"
    sys_version = ""

    @property
    def ctx(self) -> HookerContext:
        return self.server.ctx  # type: ignore[attr-defined]

    def _ingress_identity(self) -> IngressIdentity:
        raw_path = urlparse(getattr(self, "path", "/") or "/").path or "/"
        peer_ip = str((self.client_address[0] if self.client_address else "") or "")
        req_host = normalize_host(self._request_host())
        local_snap = self.ctx.exposure.snapshot("local")
        local_lan_ip = local_snap.host if local_snap.is_active else ""
        cf_snap = self.ctx.exposure.snapshot("cloudflare")
        cf_hosts = {cf_snap.host} if (cf_snap.is_active and cf_snap.host) else set()
        ngrok_snap = self.ctx.exposure.snapshot("ngrok")
        ngrok_hosts = {ngrok_snap.host} if (ngrok_snap.is_active and ngrok_snap.host) else set()
        if not ngrok_hosts and self.ctx.settings.public_url:
            pub_host = normalize_host(urlparse(self.ctx.settings.public_url).netloc)
            if "ngrok" in pub_host:
                ngrok_hosts.add(pub_host)
        return classify_ingress(
            path=raw_path,
            peer_ip=peer_ip,
            request_host=req_host,
            active_cloudflare_hosts=cf_hosts,
            active_ngrok_hosts=ngrok_hosts,
            local_lan_ip=local_lan_ip,
        )

    def log_message(self, format: str, *args: Any) -> None:
        # Never print query strings or embedded local tokens in logs.
        if getattr(self, "_rpc_logged", False):
            self._rpc_logged = False
            self._logged_tool_call = False
            return
        raw_path = urlparse(getattr(self, "path", "/") or "/").path or "/"
        clean_path = _redact_log_path(raw_path)
        status = str(args[1]) if len(args) > 1 else "-"
        method = getattr(self, "command", "-") or "-"
        is_mcp_path = raw_path == "/mcp" or parse_local_mcp_path(raw_path) is not None
        if (
            not self.ctx.settings.verbose_http
            and is_mcp_path
            and method == "POST"
            and status == "200"
            and getattr(self, "_logged_tool_call", False)
        ):
            self._logged_tool_call = False
            return
        self._logged_tool_call = False

        ident = self._ingress_identity()
        try:
            status_int = int(status)
        except ValueError:
            status_int = 0

        is_noise = False
        if is_mcp_path:
            if method == "OPTIONS" and status == "204":
                is_noise = True
                self.ctx.health.record(ident, method="OPTIONS", status_code=204, ok=True, quiet=True)
            elif method == "GET" and status == "405":
                is_noise = True
                self.ctx.health.record(ident, method="GET probe", status_code=405, ok=True, quiet=True)
            elif method == "DELETE" and status in ("200", "401"):
                is_noise = True
                if status == "200":
                    self.ctx.health.record(ident, method="DELETE", status_code=200, ok=True, quiet=True)
            elif method == "HEAD" and status == "200":
                is_noise = True
                self.ctx.health.record(ident, method="HEAD", status_code=200, ok=True, quiet=True)
            elif status == "401" and (
                method in ("HEAD", "GET")
                or not (self.headers.get("Authorization") or "").strip()
            ):
                # Routine RFC 9728 OAuth 2.1 discovery / unauthenticated challenge — not a tunnel failure.
                is_noise = True
            elif status_int >= 400:
                self.ctx.health.record(
                    ident,
                    method=f"{method} {clean_path}",
                    status_code=status_int,
                    ok=False,
                    error=f"HTTP {status_int}",
                )
        elif method == "OPTIONS" and status == "204":
            is_noise = True

        if is_noise and not self.ctx.settings.verbose_http and self.ctx.console._tui is None:
            # In plain stdout mode without --verbose-http, suppress routine preflight/probe noise.
            return

        self.ctx.console.log_http(
            method,
            clean_path,
            status,
            source_label=ident.label if is_mcp_path else "",
            source_kind=ident.kind if is_mcp_path else "",
            is_noise=is_noise and not self.ctx.settings.verbose_http,
        )

    def _request_host(self) -> str:
        raw_host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
        return raw_host.split(",", 1)[0].strip().replace("\r", "").replace("\n", "")

    def _base_url(self) -> str:
        host = self._request_host()
        norm_host = normalize_host(host)
        if norm_host and norm_host in self.ctx.exposure.active_hosts():
            return f"https://{norm_host}"
        if self.ctx.settings.public_url:
            return self.ctx.settings.public_url
        ngrok_snap = self.ctx.exposure.snapshot("ngrok")
        if ngrok_snap.is_active and ngrok_snap.public_url:
            return ngrok_snap.public_url
        if not host:
            host = f"{self.ctx.settings.host}:{self.ctx.settings.port}"
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
        if proto not in ("http", "https"):
            host_only = host.split(":", 1)[0].lower()
            proto = "http" if host_only in ("127.0.0.1", "localhost", "::1") else "https"
        return f"{proto}://{host}".rstrip("/")

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, HEAD, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID",
        )
        self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate")
        self.send_header("Access-Control-Max-Age", "7200")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        head_only: bool = False,
        include_cors: bool = True,
    ) -> None:
        self.close_connection = True
        self.send_response(status)
        if include_cors:
            self._send_cors_headers()
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        if content_type:
            self.send_header("Content-Type", content_type)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: Mapping[str, str] | None = None,
        head_only: bool = False,
        include_cors: bool = True,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            raw,
            content_type="application/json; charset=utf-8",
            extra_headers=extra_headers,
            head_only=head_only,
            include_cors=include_cors,
        )

    def _send_html(
        self,
        status: int,
        document: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        raw = document.encode("utf-8")
        headers = {
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": (
                "default-src 'none'; "
                "img-src 'self' data:; "
                "style-src 'unsafe-inline'; "
                "script-src 'unsafe-inline'; "
                "form-action 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'none'"
            ),
        }
        if extra_headers:
            headers.update(extra_headers)
        self._send_bytes(
            status,
            raw,
            content_type="text/html; charset=utf-8",
            extra_headers=headers,
        )

    def _send_unauthorized(self, *, head_only: bool = False) -> None:
        www_auth = f'Bearer resource_metadata="{self._base_url()}/.well-known/oauth-protected-resource"'
        if head_only:
            self._send_bytes(
                HTTPStatus.UNAUTHORIZED,
                b"",
                content_type="application/json; charset=utf-8",
                extra_headers={"WWW-Authenticate": www_auth},
                head_only=True,
            )
            return
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"error": "unauthorized", "message": "Valid OAuth 2.1 Bearer token required."},
            extra_headers={"WWW-Authenticate": www_auth},
        )

    def _check_bearer(self) -> bool:
        return self.ctx.oauth.is_valid_bearer(
            self.headers.get("Authorization", ""),
            request_host=self._request_host(),
        )

    def _read_body(self) -> bytes:
        te_values = self.headers.get_all("Transfer-Encoding") or []
        te_combined = ",".join(te_values).lower()
        if "chunked" in te_combined:
            return decode_chunked_stream(self.rfile, max_bytes=MAX_REQUEST_BYTES)

        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header") from exc
        if length < 0:
            raise BodyReadError(HTTPStatus.BAD_REQUEST, "Negative Content-Length")
        if length > MAX_REQUEST_BYTES:
            raise BodyReadError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body exceeds size limit")
        if length == 0:
            return b""
        return _read_exact(self.rfile, length)

    def _check_local_guard(self) -> tuple[bool, str]:
        """Enforce loopback/LAN peer, zero proxy headers, local/LAN Host, and non-public Origin."""
        peer_ip = str((self.client_address[0] if self.client_address else "") or "").strip()
        if not _is_local_or_lan_ip(peer_ip):
            return False, "Local/LAN endpoint requires a direct loopback or private LAN connection"
        for hdr in _PROXY_HEADERS:
            if self.headers.get(hdr):
                return False, f"Proxied requests ({hdr}) are not allowed on local/LAN endpoint"
        host_hdr = self.headers.get("Host") or ""
        if host_hdr and not _is_allowed_local_host(host_hdr):
            return False, "Invalid Host header for local/LAN endpoint"
        origin = self.headers.get("Origin") or ""
        if not _is_allowed_local_origin(origin):
            return False, "Cross-origin web access is denied on local/LAN endpoint"
        return True, ""

    def _authorize_local_mcp(self, token: str, *, head_only: bool = False) -> bool:
        """Validate loopback security guards and active RAM-only local exposure token."""
        ok_guard, reason = self._check_local_guard()
        if not ok_guard:
            self.ctx.audit.log("local_access_denied", ok=False, error=reason)
            if head_only:
                self._send_bytes(HTTPStatus.FORBIDDEN, b"", head_only=True, include_cors=False)
            else:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden", "message": reason},
                    include_cors=False,
                )
            return False

        if not self.ctx.oauth.is_valid_local_token(token):
            if head_only:
                self._send_bytes(HTTPStatus.NOT_FOUND, b"", head_only=True)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return False
        return True

    def do_OPTIONS(self) -> None:
        path = urlparse(self.path).path
        if path.startswith("/local/"):
            ok_guard, reason = self._check_local_guard()
            if not ok_guard:
                self.ctx.audit.log("local_access_denied", ok=False, error=reason)
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden", "message": reason},
                    include_cors=False,
                )
                return
        self._send_bytes(HTTPStatus.NO_CONTENT, b"")

    def do_HEAD(self) -> None:
        path = urlparse(self.path).path
        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token, head_only=True):
                return
            self._send_bytes(HTTPStatus.OK, b"", head_only=True)
            return
        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized(head_only=True)
                return
            self._send_bytes(HTTPStatus.OK, b"", head_only=True)
            return
        self._send_bytes(HTTPStatus.OK, b"", head_only=True)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        base = self._base_url()

        if path in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            self._send_json(
                HTTPStatus.OK,
                {
                    "resource": f"{base}/mcp",
                    "authorization_servers": [base],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": SCOPES_SUPPORTED,
                },
            )
            return

        if path in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ):
            self._send_json(
                HTTPStatus.OK,
                {
                    "issuer": base,
                    "authorization_endpoint": f"{base}/authorize",
                    "token_endpoint": f"{base}/token",
                    "registration_endpoint": f"{base}/register",
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": [
                        "none",
                        "client_secret_post",
                        "client_secret_basic",
                    ],
                    "scopes_supported": SCOPES_SUPPORTED,
                },
            )
            return

        if path in ("/favicon.svg", "/favicon.ico"):
            self._send_bytes(
                HTTPStatus.OK,
                _load_brand_icon_svg(),
                content_type="image/svg+xml; charset=utf-8",
                extra_headers={"Cache-Control": "public, max-age=86400"},
            )
            return

        if path == "/authorize":
            qs = parse_qs(parsed.query)
            self._log_authorize_prompt(qs)
            self._render_authorize_form(qs, error_msg="")
            return

        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token):
                return
            self._send_bytes(
                HTTPStatus.METHOD_NOT_ALLOWED,
                b"",
                extra_headers={"Allow": "POST, DELETE, OPTIONS"},
            )
            return

        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized()
                return
            self._send_bytes(
                HTTPStatus.METHOD_NOT_ALLOWED,
                b"",
                extra_headers={"Allow": "POST, DELETE, OPTIONS"},
            )
            return

        if path == "/":
            workspaces = self.ctx.config_loader.get_workspaces()
            exp_snap = self.ctx.exposure.snapshot()
            all_exps = {
                s.provider: {"state": s.state, "auth_mode": s.auth_mode}
                for s in self.ctx.exposure.snapshots()
            }
            if self._wants_html_status():
                self._render_status_page(workspaces=workspaces, all_exps=all_exps)
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "server": {"name": SERVER_NAME, "version": __version__},
                    "mcp_endpoint": f"{base}/mcp",
                    "workspaces": [
                        {"alias": alias, "mode": workspaces[alias].mode}
                        for alias in sorted(workspaces)
                    ],
                    "safe_mode": self.ctx.settings.safe_mode,
                    "sudo_elevation": self.ctx.settings.allow_sudo,
                    "secret_redaction": self.ctx.settings.redact_secrets,
                    "snapshots": self.ctx.settings.enable_snapshots,
                    "dynamic_exposure": {
                        "provider": exp_snap.provider,
                        "state": exp_snap.state,
                    },
                    "dynamic_exposures": all_exps,
                    "health": self.ctx.health.to_public_dict(),
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path

        if path == "/register":
            self._handle_register()
            return
        if path == "/authorize":
            self._handle_authorize_submit()
            return
        if path == "/token":
            self._handle_token()
            return
        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token):
                return
            self._handle_mcp_rpc()
            return
        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized()
                return
            self._handle_mcp_rpc()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        local_token = parse_local_mcp_path(path)
        if local_token is not None:
            if not self._authorize_local_mcp(local_token):
                return
            self._send_json(HTTPStatus.OK, {"status": "session_closed"})
            return
        if path == "/mcp":
            if not self._check_bearer():
                self._send_unauthorized()
                return
            self._send_json(HTTPStatus.OK, {"status": "session_closed"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _read_body_or_error(self) -> bytes | None:
        try:
            return self._read_body()
        except BodyReadError as exc:
            self.ctx.audit.log(
                "http_body_error",
                ok=False,
                path=urlparse(self.path).path,
                status=int(exc.status),
                content_length=self.headers.get("Content-Length") or "",
                error=exc.message,
            )
            self._send_json(exc.status, {"error": "bad_request", "message": exc.message})
            return None

    def _wants_html_status(self) -> bool:
        """Return True when the client is a web browser requesting HTML on GET /."""
        accept = (self.headers.get("Accept") or "").lower()
        if "text/html" not in accept:
            return False
        if "application/json" in accept and accept.find("application/json") < accept.find("text/html"):
            return False
        return True

    def _resolve_authorize_client(self, client_id: str, redirect_uri: str) -> tuple[str, str, bool]:
        """Resolve safe display metadata `(client_name, callback_host, is_https)` for OAuth prompts."""
        client_rec = self.ctx.oauth.get_client(client_id)
        raw_client_name = str((client_rec or {}).get("client_name") or "").strip()
        parsed_redir = urlparse(redirect_uri) if redirect_uri else None
        callback_host = (parsed_redir.hostname or "").strip() if parsed_redir else ""
        callback_scheme = (parsed_redir.scheme or "").lower() if parsed_redir else ""
        is_https_cb = callback_scheme == "https"
        if not raw_client_name:
            host_l = callback_host.lower()
            if "gemini" in host_l or "google" in host_l:
                raw_client_name = "Gemini Web"
            elif "claude" in host_l or "anthropic" in host_l:
                raw_client_name = "Claude Web"
            elif "chatgpt" in host_l or "openai" in host_l:
                raw_client_name = "ChatGPT Web"
            elif callback_host:
                raw_client_name = callback_host
            else:
                raw_client_name = "Web AI Client"
        return raw_client_name, callback_host, is_https_cb

    def _log_authorize_prompt(self, qs: dict[str, list[str]]) -> None:
        """Surface an immediate TUI/console alert and audit entry when /authorize is opened."""
        cid = qs.get("client_id", [""])[0]
        redir = qs.get("redirect_uri", [""])[0]
        client_name, cb_host, _ = self._resolve_authorize_client(cid, redir)
        ident = self._ingress_identity()
        peer_ip = str((self.client_address[0] if self.client_address else "") or "").strip()
        target_part = f" ({cb_host})" if cb_host and cb_host.lower() != client_name.lower() else ""
        ip_part = f"peer {peer_ip}" if peer_ip else ""
        self.ctx.audit.log("auth_prompt", ok=True, host=cb_host or peer_ip)
        self.ctx.console.log_rpc_event(
            "auth_prompt",
            source_label=ident.label,
            source_kind=ident.kind,
            summary=f"OAuth consent opened by {client_name}{target_part}",
            meta=ip_part,
            is_noise=False,
        )
        self._rpc_logged = True

    def _render_status_page(
        self,
        *,
        workspaces: Mapping[str, Any],
        all_exps: Mapping[str, dict[str, Any]],
    ) -> None:
        """Render a clean dark-mode HookerMCP Hub status page for browser visits to GET /."""
        mode_cls = "safe" if self.ctx.settings.safe_mode else "full"
        mode_txt = "SAFE MODE" if self.ctx.settings.safe_mode else "FULL MODE"
        pills = [f'<span class="pill {mode_cls}">{mode_txt}</span>']
        if self.ctx.settings.allow_sudo:
            pills.append('<span class="pill sudo">SUDO GATE</span>')
        if self.ctx.settings.redact_secrets:
            pills.append('<span class="pill shield">SECRET SHIELD</span>')
        if self.ctx.settings.enable_snapshots:
            pills.append('<span class="pill snap">UNDO SNAPSHOTS</span>')

        ws_chips = "".join(
            f'<span class="chip"><code>{html.escape(alias)}</code>'
            f'<span class="b {"rw" if workspaces[alias].is_writable else "ro"}">'
            f'{"RW" if workspaces[alias].is_writable else "RO"}</span></span>'
            for alias in sorted(workspaces)
        ) or '<span class="muted">None configured</span>'

        try:
            mcp_list = self.ctx.mcp_bridge.server_statuses()
        except Exception:
            mcp_list = []
        mcp_chips = "".join(
            f'<span class="chip mcp">{html.escape(str(item.get("name") or ""))}</span>'
            for item in mcp_list
            if str(item.get("name") or "").strip()
        )
        mcp_block = (
            f'<div class="blk"><div class="lbl">Bridged Stdio MCPs ({len(mcp_list)})</div>'
            f'<div class="chips">{mcp_chips}</div></div>'
            if mcp_chips
            else ""
        )

        exp_rows = []
        for prov, info in all_exps.items():
            st = str(info.get("state") or "inactive")
            dot = "ok" if st == "active" else ("warn" if st == "starting" else "idle")
            exp_rows.append(
                f'<span class="chip"><span class="dot {dot}"></span>'
                f'{html.escape(prov)} <span class="muted">{html.escape(st)}</span></span>'
            )
        exp_html = "".join(exp_rows) or '<span class="muted">Local loopback only</span>'

        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <title>HookerMCP — Hub Status</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
      background:
        radial-gradient(620px circle at 14% 10%, rgba(255, 46, 136, 0.16), transparent 60%),
        radial-gradient(560px circle at 86% 90%, rgba(34, 211, 238, 0.14), transparent 60%),
        #090b12;
      color: #f1f5f9;
      margin: 0;
      padding: 28px 16px;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
    }}
    .card {{
      width: 100%;
      max-width: 520px;
      position: relative;
      background: rgba(18, 21, 36, 0.9);
      border: 1px solid rgba(255, 255, 255, 0.09);
      border-radius: 20px;
      padding: 26px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.56);
      overflow: hidden;
    }}
    .card::before {{
      content: "";
      position: absolute;
      inset: 0 0 auto 0;
      height: 3px;
      background: linear-gradient(90deg, #ff2e88, #a855f7 52%, #22d3ee);
    }}
    .head {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }}
    .brand {{ display: flex; align-items: center; gap: 12px; }}
    .brand img {{ width: 48px; height: 48px; border-radius: 12px; }}
    h1 {{ margin: 0; font-size: 20px; font-weight: 800; }}
    .w1 {{ color: #ffe4ef; }} .w2 {{ color: #67e8f9; }}
    .sub {{ font-size: 12px; color: #94a3b8; margin-top: 2px; }}
    .online {{ display: inline-flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 700; color: #6ee7b7; background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.34); padding: 4px 10px; border-radius: 999px; }}
    .dot {{ width: 7px; height: 7px; border-radius: 50%; display: inline-block; }}
    .dot.ok {{ background: #34d399; box-shadow: 0 0 8px rgba(52, 211, 153, 0.75); }}
    .dot.warn {{ background: #fbbf24; }} .dot.idle {{ background: #64748b; }}
    .pills {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 16px; }}
    .pill {{ font-size: 10.5px; font-weight: 700; padding: 3px 8px; border-radius: 999px; border: 1px solid transparent; }}
    .pill.safe {{ background: rgba(16, 185, 129, 0.14); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.3); }}
    .pill.full {{ background: rgba(245, 158, 11, 0.14); color: #fcd34d; border-color: rgba(245, 158, 11, 0.34); }}
    .pill.sudo {{ background: rgba(239, 68, 68, 0.15); color: #fca5a5; border-color: rgba(239, 68, 68, 0.34); }}
    .pill.shield {{ background: rgba(34, 211, 238, 0.12); color: #67e8f9; border-color: rgba(34, 211, 238, 0.3); }}
    .pill.snap {{ background: rgba(168, 85, 247, 0.14); color: #d8b4fe; border-color: rgba(168, 85, 247, 0.3); }}
    .blk {{ margin-bottom: 14px; }}
    .lbl {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.65px; color: #94a3b8; margin-bottom: 7px; }}
    .chips {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    .chip {{ display: inline-flex; align-items: center; gap: 6px; font-size: 12px; background: rgba(9, 12, 22, 0.72); border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 8px; padding: 4px 8px; }}
    .chip.mcp {{ border-color: rgba(168, 85, 247, 0.3); font-family: ui-monospace, monospace; }}
    code {{ font-family: ui-monospace, monospace; color: #e2e8f0; }}
    .b {{ font-size: 10px; font-weight: 800; padding: 1px 5px; border-radius: 4px; }}
    .rw {{ background: rgba(20, 83, 45, 0.75); color: #86efac; }}
    .ro {{ background: rgba(30, 58, 138, 0.75); color: #93c5fd; }}
    .muted {{ color: #64748b; font-size: 11.5px; }}
    .foot {{ margin-top: 14px; padding-top: 12px; border-top: 1px solid rgba(148, 163, 184, 0.15); font-size: 12px; color: #94a3b8; }}
    .foot code {{ color: #67e8f9; background: rgba(9, 12, 22, 0.8); padding: 2px 6px; border-radius: 5px; }}
  </style>
</head>
<body>
  <section class="card">
    <div class="head">
      <div class="brand">
        <img src="/favicon.svg" alt="HookerMCP">
        <div>
          <h1><span class="w1">HOOKER</span><span class="w2">MCP</span></h1>
          <div class="sub">v{html.escape(__version__)} &middot; Unified Local MCP Hub</div>
        </div>
      </div>
      <span class="online"><span class="dot ok"></span>Online</span>
    </div>
    <div class="pills">{"".join(pills)}</div>
    <div class="blk">
      <div class="lbl">Mounted Workspaces ({len(workspaces)})</div>
      <div class="chips">{ws_chips}</div>
    </div>
    {mcp_block}
    <div class="blk">
      <div class="lbl">Exposures</div>
      <div class="chips">{exp_html}</div>
    </div>
    <div class="foot">Connect your AI client to <code>/mcp</code> (OAuth 2.1 + PKCE).</div>
  </section>
</body>
</html>"""
        self._send_html(HTTPStatus.OK, page)

    def _render_authorize_form(
        self,
        qs: dict[str, list[str]],
        *,
        error_msg: str,
        status: int = HTTPStatus.OK,
        retry_after_sec: int = 0,
    ) -> None:
        fields = {
            "client_id": qs.get("client_id", [""])[0],
            "redirect_uri": qs.get("redirect_uri", [""])[0],
            "state": qs.get("state", [""])[0],
            "code_challenge": qs.get("code_challenge", [""])[0],
            "code_challenge_method": qs.get("code_challenge_method", ["S256"])[0],
            "scope": qs.get("scope", ["mcp:tools"])[0],
            "resource": qs.get("resource", [""])[0],
        }
        hidden_inputs = "\n".join(
            f'<input type="hidden" name="{html.escape(k, quote=True)}" value="{html.escape(v, quote=True)}">'
            for k, v in fields.items()
        )

        # Resolve requesting client display info (never leaks server secrets or local paths).
        raw_client_name, callback_host, is_https_cb = self._resolve_authorize_client(
            fields["client_id"], fields["redirect_uri"]
        )

        pkce_method = (fields["code_challenge_method"] or "S256").upper()
        has_pkce = bool(fields["code_challenge"])
        cb_badge_cls = "ok" if is_https_cb else "warn"
        cb_display = callback_host or "direct-session"
        client_bar_html = (
            '<div class="client-bar">'
            '<div class="client-meta">'
            '<span class="client-label">Connecting client</span>'
            f'<div class="client-name">{html.escape(raw_client_name)}</div>'
            f'<div class="client-host"><span class="dot {cb_badge_cls}"></span>'
            f'{"https://" if is_https_cb else ""}{html.escape(cb_display)}</div>'
            "</div>"
            '<div class="client-tags">'
            f'<span class="pill {"pkce" if has_pkce else "muted"}">'
            f'{"PKCE " + html.escape(pkce_method) if has_pkce else "OAuth 2.1"}</span>'
            "</div>"
            "</div>"
        )

        # Live lockout status (covers both POST 429 and GET while locked).
        lock_sec = max(int(retry_after_sec or 0), self.ctx.oauth.lockout_remaining_sec())
        if lock_sec > 0 and not error_msg:
            error_msg = f"Too many failed PIN attempts. Try again in {lock_sec}s."

        err_cls = "err locked" if lock_sec > 0 else "err"
        err_html = (
            f'<div id="auth-err" class="{err_cls}" role="alert" data-retry="{lock_sec}">'
            f'<span class="err-dot">!</span>'
            f'<span id="auth-err-text">{html.escape(error_msg)}</span>'
            "</div>"
            if error_msg
            else ""
        )

        workspaces = self.ctx.config_loader.get_workspaces()
        show_paths = self.ctx.settings.show_paths_on_auth
        ws_cards = []
        for alias in sorted(workspaces):
            spec = workspaces[alias]
            badge_cls = "rw" if spec.is_writable else "ro"
            badge_txt = "RW" if spec.is_writable else "RO"
            path_part = (
                f'<div class="ws-path" title="{html.escape(str(spec.path), quote=True)}">'
                f"{html.escape(str(spec.path))}</div>"
                if show_paths
                else ""
            )
            ws_cards.append(
                '<div class="ws-item">'
                '<div class="ws-top">'
                f'<span class="ws-name">{html.escape(alias)}</span>'
                f'<span class="badge {badge_cls}">{badge_txt}</span>'
                "</div>"
                f"{path_part}"
                "</div>"
            )
        ws_html = (
            f'<div class="ws-grid">{"".join(ws_cards)}</div>'
            if ws_cards
            else '<div class="empty-note">No workspaces configured</div>'
        )

        # Non-blocking bridged stdio MCP server chips.
        mcp_section_html = ""
        try:
            mcp_statuses = self.ctx.mcp_bridge.server_statuses()
        except Exception:
            mcp_statuses = []
        if mcp_statuses:
            mcp_chips = []
            for item in mcp_statuses:
                m_name = str(item.get("name") or "").strip()
                if not m_name:
                    continue
                m_state = str(item.get("state") or "idle").lower()
                dot_cls = "ok" if m_state in ("running", "ready", "connected") else ("err" if m_state == "error" else "idle")
                t_cnt = item.get("tool_count")
                cnt_txt = f' <span class="mcp-cnt">{int(t_cnt)}</span>' if isinstance(t_cnt, int) and t_cnt > 0 else ""
                mcp_chips.append(
                    f'<span class="mcp-chip"><span class="dot {dot_cls}"></span>'
                    f'{html.escape(m_name)}{cnt_txt}</span>'
                )
            if mcp_chips:
                mcp_section_html = (
                    '<div class="section">'
                    '<div class="sec-head">'
                    '<span>Bridged Stdio MCPs</span>'
                    f'<span class="sec-count">{len(mcp_chips)}</span>'
                    "</div>"
                    f'<div class="mcp-wrap">{"".join(mcp_chips)}</div>'
                    "</div>"
                )

        # Compact security posture chips.
        mode_pill_cls = "safe" if self.ctx.settings.safe_mode else "full"
        mode_pill_txt = "SAFE MODE" if self.ctx.settings.safe_mode else "FULL MODE"
        mode_desc = (
            "Read/write scoped workspaces only (delete, download &amp; shell disabled)"
            if self.ctx.settings.safe_mode
            else "Includes delete, download &amp; shell tools on RW workspaces"
        )
        posture_pills = [f'<span class="pill {mode_pill_cls}">{mode_pill_txt}</span>']
        if self.ctx.settings.allow_sudo:
            posture_pills.append('<span class="pill sudo">SUDO GATE</span>')
        if self.ctx.settings.redact_secrets:
            posture_pills.append('<span class="pill shield">SECRET SHIELD</span>')
        if self.ctx.settings.enable_snapshots:
            posture_pills.append('<span class="pill snap">UNDO SNAPSHOTS</span>')
        posture_html = "".join(posture_pills)

        input_extra = " shake" if (error_msg and lock_sec <= 0) else ""
        disabled_attr = " disabled" if lock_sec > 0 else ""
        can_deny = validate_redirect_uri(fields["redirect_uri"])
        deny_btn_html = (
            '<button type="submit" name="decision" value="deny" formnovalidate class="btn-deny">Deny</button>'
            if can_deny
            else ""
        )

        page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <title>Authorize HookerMCP</title>
  <style>
    :root {{
      --bg-0: #080a11;
      --bg-1: #121524;
      --bg-2: #0d101c;
      --line: rgba(148, 163, 184, 0.16);
      --pink: #ff2e88;
      --purple: #a855f7;
      --cyan: #22d3ee;
      --emerald: #34d399;
      --amber: #fbbf24;
      --red: #f87171;
      --text: #f1f5f9;
      --muted: #94a3b8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      font-family: system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif;
      background:
        radial-gradient(640px circle at 12% 8%, rgba(255, 46, 136, 0.18), transparent 60%),
        radial-gradient(580px circle at 88% 92%, rgba(34, 211, 238, 0.14), transparent 60%),
        linear-gradient(160deg, #0b0d17 0%, #140e22 50%, #09111c 100%);
      color: var(--text);
      margin: 0;
      padding: 28px 16px;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
    }}
    .shell {{
      width: 100%;
      max-width: 540px;
    }}
    .card {{
      position: relative;
      background: rgba(18, 21, 36, 0.88);
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
      border: 1px solid rgba(255, 255, 255, 0.09);
      border-radius: 20px;
      padding: 26px 26px 22px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.58), 0 0 0 1px rgba(255, 46, 136, 0.08) inset;
      overflow: hidden;
    }}
    .card::before {{
      content: "";
      position: absolute;
      inset: 0 0 auto 0;
      height: 3px;
      background: linear-gradient(90deg, var(--pink), var(--purple) 52%, var(--cyan));
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 14px;
      margin-bottom: 16px;
    }}
    .brand-icon {{
      width: 54px;
      height: 54px;
      border-radius: 14px;
      flex-shrink: 0;
      box-shadow: 0 8px 22px rgba(255, 46, 136, 0.25), 0 0 0 1px rgba(255, 255, 255, 0.08);
    }}
    .brand-title {{
      display: flex;
      align-items: baseline;
      gap: 8px;
      flex-wrap: wrap;
    }}
    h1 {{
      margin: 0;
      font-size: 21px;
      font-weight: 800;
      letter-spacing: 0.3px;
      line-height: 1.15;
    }}
    .w-hooker {{ color: #ffe4ef; }}
    .w-mcp {{ color: #67e8f9; }}
    .ver {{
      font-size: 11px;
      font-weight: 700;
      color: var(--muted);
      background: rgba(148, 163, 184, 0.12);
      border: 1px solid rgba(148, 163, 184, 0.18);
      padding: 2px 7px;
      border-radius: 999px;
    }}
    .sub {{
      margin: 4px 0 0;
      font-size: 12.5px;
      color: var(--muted);
    }}
    .client-bar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      background: rgba(9, 12, 22, 0.72);
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 11px 14px;
      margin-bottom: 14px;
    }}
    .client-label {{
      display: block;
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.7px;
      color: var(--muted);
      margin-bottom: 2px;
    }}
    .client-name {{
      font-size: 14.5px;
      font-weight: 700;
      color: #f8fafc;
    }}
    .client-host {{
      font-size: 12px;
      color: #94a3b8;
      display: flex;
      align-items: center;
      gap: 6px;
      margin-top: 2px;
      word-break: break-all;
    }}
    .dot {{
      width: 7px;
      height: 7px;
      border-radius: 50%;
      display: inline-block;
      flex-shrink: 0;
    }}
    .dot.ok {{ background: var(--emerald); box-shadow: 0 0 8px rgba(52, 211, 153, 0.7); }}
    .dot.warn {{ background: var(--amber); }}
    .dot.err {{ background: var(--red); }}
    .dot.idle {{ background: #64748b; }}
    .posture {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 8px;
    }}
    .mode-note {{
      margin: 0 0 16px;
      font-size: 12px;
      color: var(--muted);
    }}
    .pill {{
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.45px;
      padding: 3px 8px;
      border-radius: 999px;
      border: 1px solid transparent;
      white-space: nowrap;
    }}
    .pill.safe {{ background: rgba(16, 185, 129, 0.14); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.32); }}
    .pill.full {{ background: rgba(245, 158, 11, 0.14); color: #fcd34d; border-color: rgba(245, 158, 11, 0.34); }}
    .pill.sudo {{ background: rgba(239, 68, 68, 0.15); color: #fca5a5; border-color: rgba(239, 68, 68, 0.34); }}
    .pill.shield {{ background: rgba(34, 211, 238, 0.12); color: #67e8f9; border-color: rgba(34, 211, 238, 0.3); }}
    .pill.snap {{ background: rgba(168, 85, 247, 0.14); color: #d8b4fe; border-color: rgba(168, 85, 247, 0.32); }}
    .pill.pkce {{ background: rgba(56, 189, 248, 0.14); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.32); }}
    .pill.muted {{ background: rgba(148, 163, 184, 0.12); color: #cbd5e1; border-color: rgba(148, 163, 184, 0.2); }}
    .section {{
      margin-bottom: 14px;
    }}
    .sec-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.7px;
      color: var(--muted);
      margin-bottom: 8px;
    }}
    .sec-count {{
      background: rgba(148, 163, 184, 0.14);
      color: #cbd5e1;
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 10.5px;
    }}
    .ws-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
      gap: 7px;
      max-height: 158px;
      overflow-y: auto;
      padding-right: 2px;
    }}
    .ws-item {{
      background: rgba(9, 12, 22, 0.7);
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 8px 10px;
    }}
    .ws-top {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }}
    .ws-name {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12.5px;
      color: #e2e8f0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .ws-path {{
      margin-top: 4px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 10.5px;
      color: #64748b;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .badge {{
      font-size: 10px;
      font-weight: 800;
      padding: 2px 6px;
      border-radius: 5px;
      letter-spacing: 0.4px;
      flex-shrink: 0;
    }}
    .rw {{ background: rgba(20, 83, 45, 0.75); color: #86efac; border: 1px solid rgba(52, 211, 153, 0.3); }}
    .ro {{ background: rgba(30, 58, 138, 0.75); color: #93c5fd; border: 1px solid rgba(96, 165, 250, 0.3); }}
    .mcp-wrap {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .mcp-chip {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      color: #e2e8f0;
      background: rgba(9, 12, 22, 0.72);
      border: 1px solid rgba(168, 85, 247, 0.28);
      border-radius: 8px;
      padding: 4px 9px;
    }}
    .mcp-cnt {{
      font-size: 10.5px;
      color: #c084fc;
      font-weight: 700;
    }}
    .empty-note {{
      font-size: 13px;
      color: var(--muted);
      font-style: italic;
      padding: 8px 0;
    }}
    .err {{
      display: flex;
      align-items: center;
      gap: 10px;
      background: rgba(127, 29, 29, 0.38);
      border: 1px solid rgba(248, 113, 113, 0.55);
      color: #fecaca;
      padding: 10px 12px;
      border-radius: 10px;
      font-size: 13px;
      margin-bottom: 14px;
    }}
    .err.locked {{
      background: rgba(120, 53, 15, 0.38);
      border-color: rgba(251, 191, 36, 0.55);
      color: #fde68a;
    }}
    .err-dot {{
      width: 20px;
      height: 20px;
      border-radius: 50%;
      background: rgba(248, 113, 113, 0.22);
      color: #fca5a5;
      font-weight: 800;
      font-size: 12px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }}
    .err.locked .err-dot {{
      background: rgba(251, 191, 36, 0.22);
      color: #fde68a;
    }}
    form {{
      margin-top: 4px;
    }}
    label.pin-lbl {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12.5px;
      font-weight: 600;
      color: #cbd5e1;
      margin-bottom: 6px;
    }}
    .pin-hint {{
      font-size: 11px;
      font-weight: 400;
      color: #64748b;
    }}
    .pin-wrap {{
      position: relative;
      margin-bottom: 14px;
    }}
    input.pin-input {{
      width: 100%;
      padding: 12px 44px 12px 14px;
      font-size: 16px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      letter-spacing: 0.8px;
      background: #090c16;
      color: #f8fafc;
      border: 1px solid rgba(148, 163, 184, 0.28);
      border-radius: 10px;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }}
    input.pin-input::placeholder {{
      font-family: system-ui, -apple-system, sans-serif;
      letter-spacing: 0;
      font-size: 13.5px;
      color: #475569;
    }}
    input.pin-input:focus {{
      outline: none;
      border-color: var(--pink);
      box-shadow: 0 0 0 3px rgba(255, 46, 136, 0.22);
    }}
    input.pin-input:disabled {{
      opacity: 0.5;
      cursor: not-allowed;
    }}
    .eye-btn {{
      position: absolute;
      right: 8px;
      top: 50%;
      transform: translateY(-50%);
      background: transparent;
      border: 0;
      color: #64748b;
      width: 32px;
      height: 32px;
      border-radius: 7px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 0;
    }}
    .eye-btn:hover {{
      color: #e2e8f0;
      background: rgba(148, 163, 184, 0.12);
    }}
    .actions {{
      display: flex;
      gap: 10px;
    }}
    .btn-approve {{
      flex: 1;
      padding: 12px 18px;
      font-size: 14.5px;
      font-weight: 700;
      letter-spacing: 0.2px;
      color: #ffffff;
      background: linear-gradient(95deg, #e11d5a 0%, #9333ea 54%, #0891b2 100%);
      border: 0;
      border-radius: 10px;
      cursor: pointer;
      box-shadow: 0 8px 22px rgba(225, 29, 90, 0.26);
      transition: transform 0.1s ease, filter 0.15s ease, opacity 0.15s ease;
    }}
    .btn-approve:hover:not(:disabled) {{ filter: brightness(1.1); transform: translateY(-1px); }}
    .btn-approve:active:not(:disabled) {{ transform: translateY(0); }}
    .btn-approve:disabled {{ opacity: 0.48; cursor: not-allowed; box-shadow: none; }}
    .btn-deny {{
      padding: 12px 16px;
      font-size: 14px;
      font-weight: 600;
      color: #cbd5e1;
      background: rgba(30, 41, 59, 0.72);
      border: 1px solid rgba(148, 163, 184, 0.22);
      border-radius: 10px;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
    }}
    .btn-deny:hover {{
      background: rgba(127, 29, 29, 0.42);
      border-color: rgba(248, 113, 113, 0.45);
      color: #fecaca;
    }}
    .foot {{
      margin-top: 14px;
      padding-top: 12px;
      border-top: 1px solid var(--line);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      font-size: 11.5px;
      color: #64748b;
    }}
    .foot code {{
      background: rgba(9, 12, 22, 0.7);
      color: #94a3b8;
      padding: 1px 6px;
      border-radius: 5px;
      font-size: 11px;
    }}
    @keyframes shake {{
      0%, 100% {{ transform: translateX(0); }}
      20% {{ transform: translateX(-5px); }}
      40% {{ transform: translateX(5px); }}
      60% {{ transform: translateX(-4px); }}
      80% {{ transform: translateX(3px); }}
    }}
    .shake {{ animation: shake 0.36s ease; }}
  </style>
</head>
<body>
  <main class="shell">
    <section class="card">
      <div class="brand">
        <img class="brand-icon" src="/favicon.svg" alt="HookerMCP">
        <div>
          <div class="brand-title">
            <h1><span class="w-hooker">HOOKER</span><span class="w-mcp">MCP</span></h1>
            <span class="ver">v{html.escape(__version__)}</span>
          </div>
          <div class="sub">Authorize HookerMCP &middot; Unified Local Workspace &amp; MCP Hub</div>
        </div>
      </div>

      {client_bar_html}

      <div class="posture">{posture_html}</div>
      <p class="mode-note">{mode_desc}</p>

      <div class="section">
        <div class="sec-head">
          <span>Mounted Workspaces</span>
          <span class="sec-count">{len(workspaces)}</span>
        </div>
        {ws_html}
      </div>

      {mcp_section_html}
      {err_html}

      <form id="auth-form" method="POST" action="/authorize">
        {hidden_inputs}
        <label class="pin-lbl" for="pin">
          <span>Local Server PIN</span>
          <span class="pin-hint">Press <code>p</code> in Hooker TUI to copy</span>
        </label>
        <div class="pin-wrap">
          <input id="pin" class="pin-input{input_extra}" type="password" name="pin"
                 autocomplete="one-time-code" placeholder="Paste or type your server PIN"
                 autofocus required{disabled_attr}>
          <button id="toggle-pin" class="eye-btn" type="button" aria-label="Show or hide PIN" title="Show / hide PIN">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z"/>
              <circle cx="12" cy="12" r="3"/>
            </svg>
          </button>
        </div>
        <div class="actions">
          {deny_btn_html}
          <button id="approve-btn" class="btn-approve" type="submit" name="decision" value="approve"{disabled_attr}>
            Approve &amp; Hook In
          </button>
        </div>
      </form>

      <div class="foot">
        <span>Rotating PIN revokes all sessions</span>
        <span><code>hooker config set pin</code></span>
      </div>
    </section>
  </main>
  <script>
    (function () {{
      var pin = document.getElementById("pin");
      var eye = document.getElementById("toggle-pin");
      var form = document.getElementById("auth-form");
      var approve = document.getElementById("approve-btn");
      var err = document.getElementById("auth-err");
      var errText = document.getElementById("auth-err-text");

      if (eye && pin) {{
        eye.addEventListener("click", function () {{
          var showing = pin.type === "text";
          pin.type = showing ? "password" : "text";
          eye.style.color = showing ? "" : "#67e8f9";
          pin.focus();
        }});
      }}

      if (form && approve) {{
        form.addEventListener("submit", function (ev) {{
          var submitter = ev.submitter;
          if (submitter && submitter.value === "deny") {{
            return;
          }}
          if (approve.disabled) {{
            ev.preventDefault();
            return;
          }}
          approve.textContent = "Hooking in...";
          approve.style.opacity = "0.75";
        }});
      }}

      if (err && errText) {{
        var secs = parseInt(err.getAttribute("data-retry") || "0", 10);
        if (secs > 0) {{
          var tick = function () {{
            if (secs <= 0) {{
              err.style.display = "none";
              if (pin) {{ pin.disabled = false; pin.focus(); }}
              if (approve) {{ approve.disabled = false; }}
              return;
            }}
            var m = Math.floor(secs / 60);
            var s = secs % 60;
            var fmt = m > 0 ? (m + "m " + (s < 10 ? "0" : "") + s + "s") : (s + "s");
            errText.textContent = "Too many failed PIN attempts. Try again in " + fmt + ".";
            secs -= 1;
            window.setTimeout(tick, 1000);
          }};
          tick();
        }}
      }}
    }})();
  </script>
</body>
</html>"""
        self._send_html(status, page)

    def _handle_register(self) -> None:
        raw = self._read_body_or_error()
        if raw is None:
            return
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_client_metadata"})
            return
        if not isinstance(payload, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_client_metadata"})
            return
        record = self.ctx.oauth.register_client(payload)
        self.ctx.audit.log("oauth_register", ok=True)
        self._send_json(HTTPStatus.CREATED, record)

    def _handle_authorize_submit(self) -> None:
        raw = self._read_body_or_error()
        if raw is None:
            return
        try:
            form = parse_qs(raw.decode("utf-8"))
        except UnicodeDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
            return

        redirect_uri = form.get("redirect_uri", [""])[0].strip()
        if not validate_redirect_uri(redirect_uri):
            self.ctx.audit.log("auth_invalid_redirect", ok=False, error="invalid redirect_uri")
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "invalid_request", "error_description": "A valid http/https redirect_uri is required."},
            )
            return

        decision = form.get("decision", ["approve"])[0].strip().lower()
        state = form.get("state", [""])[0]
        callback_host = (urlparse(redirect_uri).hostname or "your AI client").strip()

        if decision == "deny":
            params = {"error": "access_denied", "error_description": "User denied authorization."}
            if state:
                params["state"] = state
            sep = "&" if "?" in redirect_uri else "?"
            location = f"{redirect_uri}{sep}{urlencode(params)}"
            self.ctx.audit.log("auth_denied", ok=False, error="user denied")
            self._render_authorize_redirect(
                location=location,
                approved=False,
                callback_host=callback_host,
            )
            return

        pin = form.get("pin", [""])[0]
        pin_res = self.ctx.oauth.check_pin(pin)
        if not pin_res.ok:
            if pin_res.locked:
                self.ctx.audit.log("auth_locked", ok=False, error=f"locked {pin_res.retry_after_sec}s")
                self._render_authorize_form(
                    form,
                    error_msg=f"Too many failed PIN attempts. Try again in {pin_res.retry_after_sec}s.",
                    status=HTTPStatus.TOO_MANY_REQUESTS,
                    retry_after_sec=pin_res.retry_after_sec,
                )
            else:
                self.ctx.audit.log("auth_failed", ok=False, error="incorrect PIN")
                self._render_authorize_form(
                    form,
                    error_msg=f"Incorrect PIN ({pin_res.remaining_attempts} attempt(s) left).",
                    status=HTTPStatus.UNAUTHORIZED,
                )
            return

        code = self.ctx.oauth.create_auth_code(
            client_id=form.get("client_id", [""])[0],
            redirect_uri=redirect_uri,
            code_challenge=form.get("code_challenge", [""])[0],
            code_challenge_method=form.get("code_challenge_method", ["S256"])[0],
            scope=form.get("scope", ["mcp:tools"])[0],
        )
        params = {"code": code}
        if state:
            params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        location = f"{redirect_uri}{sep}{urlencode(params)}"
        self.ctx.audit.log("auth_granted", ok=True)
        self._render_authorize_redirect(
            location=location,
            approved=True,
            callback_host=callback_host,
        )

    def _render_authorize_redirect(
        self,
        *,
        location: str,
        approved: bool,
        callback_host: str,
    ) -> None:
        safe_attr = html.escape(location, quote=True)
        safe_js = json.dumps(location)
        title = "Hooked In — HookerMCP" if approved else "Access Denied — HookerMCP"
        heading = "Hooked In!" if approved else "Access Denied"
        accent = "#34d399" if approved else "#f87171"
        ring_bg = "rgba(52, 211, 153, 0.14)" if approved else "rgba(248, 113, 113, 0.14)"
        glyph = (
            '<polyline points="20 6 9 17 4 12"/>'
            if approved
            else '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>'
        )
        subtitle = (
            f"Authorization approved. Returning to <strong>{html.escape(callback_host)}</strong>..."
            if approved
            else f"Authorization cancelled. Returning to <strong>{html.escape(callback_host)}</strong>..."
        )
        redirect_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta http-equiv="refresh" content="0;url={safe_attr}">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <title>{title}</title>
  <style>
    body {{
      font-family: system-ui, -apple-system, 'Segoe UI', sans-serif;
      background:
        radial-gradient(560px circle at 18% 12%, rgba(255, 46, 136, 0.16), transparent 60%),
        radial-gradient(520px circle at 84% 88%, rgba(34, 211, 238, 0.14), transparent 60%),
        #090b12;
      color: #f1f5f9;
      margin: 0;
      padding: 24px 16px;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      box-sizing: border-box;
    }}
    .card {{
      width: 100%;
      max-width: 420px;
      text-align: center;
      background: rgba(18, 21, 36, 0.9);
      border: 1px solid rgba(255, 255, 255, 0.09);
      border-radius: 18px;
      padding: 32px 26px;
      box-shadow: 0 20px 56px rgba(0, 0, 0, 0.55);
    }}
    .ring {{
      width: 60px;
      height: 60px;
      border-radius: 50%;
      margin: 0 auto 16px;
      background: {ring_bg};
      border: 2px solid {accent};
      color: {accent};
      display: flex;
      align-items: center;
      justify-content: center;
    }}
    h1 {{ margin: 0 0 8px; font-size: 22px; font-weight: 800; }}
    p {{ margin: 0 0 18px; font-size: 14px; color: #94a3b8; line-height: 1.5; }}
    strong {{ color: #e2e8f0; }}
    a.fallback {{
      display: inline-block;
      padding: 10px 16px;
      border-radius: 9px;
      background: rgba(34, 211, 238, 0.12);
      border: 1px solid rgba(34, 211, 238, 0.35);
      color: #67e8f9;
      text-decoration: none;
      font-size: 13px;
      font-weight: 600;
    }}
    a.fallback:hover {{ background: rgba(34, 211, 238, 0.2); }}
  </style>
</head>
<body>
  <div class="card">
    <div class="ring">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">{glyph}</svg>
    </div>
    <h1>{heading}</h1>
    <p>{subtitle}</p>
    <a class="fallback" href="{safe_attr}">Continue to {html.escape(callback_host)} &rarr;</a>
  </div>
  <script>window.location.replace({safe_js});</script>
</body>
</html>"""
        self._send_html(HTTPStatus.OK, redirect_html)

    def _extract_basic_auth(self) -> tuple[str, str]:
        header = self.headers.get("Authorization", "")
        if not header.lower().startswith("basic "):
            return "", ""
        token = header.split(None, 1)[1].strip()
        try:
            decoded = base64.b64decode(token).decode("utf-8")
        except Exception:
            return "", ""
        if ":" not in decoded:
            return "", ""
        cid, csec = decoded.split(":", 1)
        return cid, csec

    def _handle_token(self) -> None:
        raw = self._read_body_or_error()
        if raw is None:
            return
        no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        ctype = (self.headers.get("Content-Type") or "").lower()
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"}, extra_headers=no_store)
            return

        if "application/json" in ctype:
            try:
                body = json.loads(decoded or "{}")
            except json.JSONDecodeError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"}, extra_headers=no_store)
                return
            if not isinstance(body, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"}, extra_headers=no_store)
                return
            get_val = lambda k: str(body.get(k) or "")
        else:
            form = parse_qs(decoded)
            get_val = lambda k: form.get(k, [""])[0]

        basic_cid, basic_sec = self._extract_basic_auth()
        grant_type = get_val("grant_type")

        if grant_type == "authorization_code":
            tokens, err = self.ctx.oauth.exchange_authorization_code(
                code=get_val("code"),
                code_verifier=get_val("code_verifier"),
                redirect_uri=get_val("redirect_uri"),
                client_id=get_val("client_id") or basic_cid,
                client_secret=get_val("client_secret") or basic_sec,
            )
            if not tokens:
                self.ctx.audit.log("oauth_token", ok=False, error=err)
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_grant", "error_description": err},
                    extra_headers=no_store,
                )
                return
            self.ctx.audit.log("oauth_token", ok=True)
            self._send_json(HTTPStatus.OK, tokens, extra_headers=no_store)
            return

        if grant_type == "refresh_token":
            tokens, err = self.ctx.oauth.exchange_refresh_token(refresh_token=get_val("refresh_token"))
            if not tokens:
                self.ctx.audit.log("oauth_refresh", ok=False, error=err)
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_grant", "error_description": err},
                    extra_headers=no_store,
                )
                return
            self.ctx.audit.log("oauth_refresh", ok=True)
            self._send_json(HTTPStatus.OK, tokens, extra_headers=no_store)
            return

        self._send_json(
            HTTPStatus.BAD_REQUEST,
            {"error": "unsupported_grant_type"},
            extra_headers=no_store,
        )

    def _handle_mcp_rpc(self) -> None:
        t_req = time.monotonic()
        ident = self._ingress_identity()
        raw = self._read_body_or_error()
        if raw is None:
            self.ctx.health.record(ident, method="rpc", status_code=400, ok=False, error="Body read error")
            return
        try:
            req = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.ctx.health.record(ident, method="rpc", status_code=400, ok=False, error="JSON parse error")
            self.ctx.audit.log(
                "mcp_parse_error",
                ok=False,
                bytes=len(raw),
                status=int(HTTPStatus.BAD_REQUEST),
                error=str(exc)[:160],
            )
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            )
            return

        if not isinstance(req, dict):
            self.ctx.health.record(ident, method="rpc", status_code=400, ok=False, error="Invalid JSON-RPC request")
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
            )
            return

        session_id = self.headers.get("Mcp-Session-Id") or secrets.token_hex(12)
        if "id" not in req or req["id"] is None:
            notif_method = str(req.get("method") or "notification")
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method=notif_method,
                status_code=202,
                ok=True,
                duration_ms=elapsed_ms,
                quiet=True,
            )
            self._rpc_logged = True
            self.ctx.console.log_rpc_event(
                "event",
                source_label=ident.label,
                source_kind=ident.kind,
                summary=notif_method,
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=not self.ctx.settings.verbose_http,
                coalesce_key=f"event:{ident.channel_id}:{notif_method}",
            )
            self._send_bytes(
                HTTPStatus.ACCEPTED,
                b"",
                extra_headers={"Mcp-Session-Id": session_id},
            )
            return

        req_id = req["id"]
        method = str(req.get("method") or "")
        params = req.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self.ctx.health.record(ident, method=method or "rpc", status_code=200, ok=False, error="Invalid params")
            self._send_json(
                HTTPStatus.OK,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params"},
                },
                extra_headers={"Mcp-Session-Id": session_id},
            )
            return

        if method == "initialize":
            client_proto = str(params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
            client_info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
            c_name = str(client_info.get("name") or "").strip()
            c_ver = str(client_info.get("version") or "").strip()
            client_disp = f"{c_name} v{c_ver}" if (c_name and c_ver) else (c_name or "MCP client")
            result: dict[str, Any] = {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": (
                    "To conserve per-turn tool limits, use `batch_ops` whenever performing 2 or more "
                    "file reads, directory listings, searches, shell commands, or small targeted edits (<2 KB each). "
                    "Use `replace_in_file(edits=[...])` for multiple hunks in one file, and keep `write_file` "
                    "and large multi-KB `replace_in_file` payloads standalone to avoid nested-JSON serialization "
                    "failures on MCP clients. Never nest `batch_ops` or call `run_sudo_command` inside `batch_ops`."
                ),
            }
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method="initialize",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                client_name=c_name or client_disp,
            )
            self._rpc_logged = True
            self.ctx.console.log_rpc_event(
                "connect",
                source_label=ident.label,
                source_kind=ident.kind,
                summary=f"{client_disp} connected",
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=False,
                coalesce_key=f"connect:{ident.channel_id}:{client_disp}",
            )
        elif method == "ping":
            result = {}
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method="ping",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                quiet=True,
            )
            self._rpc_logged = True
            self.ctx.console.log_rpc_event(
                "ping",
                source_label=ident.label,
                source_kind=ident.kind,
                summary="ping",
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=not self.ctx.settings.verbose_http,
                coalesce_key=f"ping:{ident.channel_id}",
            )
        elif method == "tools/list":
            tools_list = self.ctx.tools.list_tool_schemas()
            result = {"tools": tools_list}
            elapsed_ms = (time.monotonic() - t_req) * 1000.0
            self.ctx.health.record(
                ident,
                method="tools/list",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                quiet=True,
            )
            self._rpc_logged = True
            grouped_tools: dict[str, list[str]] = {}
            for tdef in tools_list:
                tname = str(tdef.get("name") or "").strip()
                if not tname:
                    continue
                if "__" in tname:
                    srv_name, orig_name = tname.split("__", 1)
                    grouped_tools.setdefault(srv_name, []).append(orig_name)
                else:
                    grouped_tools.setdefault("hookermcp", []).append(tname)
            tools_preview: list[str] = []
            for grp_name, names in grouped_tools.items():
                tools_preview.append(f"{grp_name} ({len(names)}): {', '.join(names)}")
            self.ctx.console.log_rpc_event(
                "sync",
                source_label=ident.label,
                source_kind=ident.kind,
                summary=f"tools/list ({len(tools_list)} tools)",
                meta=f"{int(round(elapsed_ms))}ms",
                is_noise=not self.ctx.settings.verbose_http,
                coalesce_key=f"sync:{ident.channel_id}",
                body_lines=tools_preview,
            )
        elif method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments")
            if tool_args is not None and not isinstance(tool_args, dict):
                self.ctx.health.record(
                    ident,
                    method=f"tools/call:{tool_name}",
                    status_code=200,
                    ok=False,
                    error="Tool arguments must be an object",
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Tool arguments must be an object"},
                    },
                    extra_headers={"Mcp-Session-Id": session_id},
                )
                return
            t0 = time.monotonic()
            content_blocks, log_text, is_error = self.ctx.tools.execute_content(tool_name, tool_args)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self._logged_tool_call = True
            self._rpc_logged = True
            # Completed HTTP 200 JSON-RPC proves the tunnel & auth are healthy; tool-level
            # isError results (e.g. missing file or bad arg) are shown in the feed, not as tunnel ERR.
            self.ctx.health.record(
                ident,
                method=f"tools/call:{tool_name}",
                status_code=200,
                ok=True,
                duration_ms=elapsed_ms,
                is_tool_call=True,
            )
            self.ctx.console.log_tool_call(
                tool_name,
                tool_args,
                log_text,
                is_error,
                elapsed_ms,
                source_label=ident.label,
                source_kind=ident.kind,
            )
            result = {
                "content": content_blocks,
                "isError": is_error,
            }
        else:
            self.ctx.health.record(
                ident,
                method=method or "unknown",
                status_code=200,
                ok=False,
                error=f"Method not found: {method}",
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                },
                extra_headers={"Mcp-Session-Id": session_id},
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {"jsonrpc": "2.0", "id": req_id, "result": result},
            extra_headers={"Mcp-Session-Id": session_id},
        )
