"""Tests unitaires du transport MCP HTTP (Streamable HTTP 2025-06-18 + repli HTTP+SSE 2024-11-05)."""

from __future__ import annotations

import http.server
import ipaddress
import json
import os
import queue
import socketserver
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.config import ConfigError
from mqtt_agent_bus.export_security import ACCESS_DENIED, AuditSink, ExportFilter
from mqtt_agent_bus.gateway import ExportedServer, create_backend_handler, load_gateway_config
from mqtt_agent_bus.mcp_http import HttpMcpHandler, load_headers_file, validate_mcp_http_url


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_https_ca_and_server_cert(tmp_path: Path) -> tuple[Path, Path, Path]:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ac-essai")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path = tmp_path / "srv.crt"
    key_path = tmp_path / "srv.key"
    cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(key_path, 0o600)
    return ca_path, cert_path, key_path


# =========================================================================
# 1. Règle LAN / TLS (2026-12-07) & headers_file 0600
# =========================================================================
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/mcp",
    "http://[::1]:8444/mcp",
    "https://mcp.example.com/mcp",
    "https://198.51.100.10:8443/mcp",
])
def test_validate_mcp_http_url_accepts_local_http_and_any_https(url: str):
    parsed = validate_mcp_http_url(url)
    assert parsed.scheme in ("http", "https")


@pytest.mark.parametrize("url", [
    "http://8.8.8.8/mcp",
    "http://1.1.1.1:8080/mcp",
    "http://192.0.2.16:8443/mcp",
    # R6 : sites distants WireGuard et réseaux VPN refusés en clair par défaut
    "http://198.51.100.10:8443/mcp",
    "http://203.0.113.50:8443/mcp",
    "http://203.0.113.1:8443/mcp",
    "http://203.0.113.12:8443/mcp",
    "http://203.0.113.22:8443/mcp",
    "http://198.51.100.5/mcp",
    "http://user:secret@192.0.2.16:8443/mcp",
    "ftp://192.0.2.16/mcp",
    "http:///mcp",
])
def test_validate_mcp_http_url_rejects_public_vpn_and_bad_urls(url: str):
    with pytest.raises(ConfigError):
        validate_mcp_http_url(url)


def test_http_en_clair_par_defaut_sur_la_machine_locale_seulement():
    from mqtt_agent_bus.mcp_http import DEFAULT_PLAIN_HTTP_NETWORKS
    assert DEFAULT_PLAIN_HTTP_NETWORKS == ("127.0.0.0/8", "::1/128")


def test_r6_plain_http_allowed_networks_explicit_override():
    parsed = validate_mcp_http_url(
        "http://198.51.100.5:8080/mcp",
        plain_http_allowed_networks=("198.51.100.0/24",),
    )
    assert parsed.hostname == "198.51.100.5"


def test_r7_dns_rebinding_blocked_at_connect_time(monkeypatch):
    import socket as sock_mod

    state = {"ip": "127.0.0.1"}

    def fake_getaddrinfo(host, port, type=0):  # noqa: A002
        if host == "rebind.lan":
            return [(sock_mod.AF_INET, sock_mod.SOCK_STREAM, 6, "", (state["ip"], port or 80))]
        raise OSError("unexpected host")

    monkeypatch.setattr(sock_mod, "getaddrinfo", fake_getaddrinfo)

    spec = ExportedServer(
        name="rebind", server_name="tools/atelier/rebind",
        transport="streamable-http", url="http://rebind.lan:8443/mcp",
        allowed_tools=("ping",), allow_write=False,
    )
    # Chargement OK car rebind.lan -> 127.0.0.1
    h = HttpMcpHandler(spec, "cli", lambda _m: None)
    try:
        # Simulation d'un DNS rebinding vers un site VPN / public juste avant la requête
        state["ip"] = "198.51.100.50"
        out: list[dict[str, Any]] = []
        h._send = out.append
        h.on_message({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}})
        assert "error" in out[-1]
        assert "hors plain_http_allowed_networks" in out[-1]["error"]["message"]
    finally:
        h.close()


def test_headers_file_0600_formats_and_gateway_rejects_inline_headers(tmp_path: Path):
    h_json = tmp_path / "h.json"
    h_json.write_text(json.dumps({"Authorization": "Bearer secret-token-123"}), encoding="utf-8")
    os.chmod(h_json, 0o644)
    with pytest.raises(ConfigError, match="permissions"):
        load_headers_file(h_json)
    os.chmod(h_json, 0o600)
    assert load_headers_file(h_json) == {"Authorization": "Bearer secret-token-123"}

    h_kv = tmp_path / "h.txt"
    h_kv.write_text("# commentaire\nX-Api-Key: k-999\n", encoding="utf-8")
    os.chmod(h_kv, 0o600)
    assert load_headers_file(h_kv) == {"X-Api-Key": "k-999"}

    # CRLF interdit
    h_crlf = tmp_path / "crlf.json"
    h_crlf.write_text(json.dumps({"X-Test": "ok\r\nEvil: 1"}), encoding="utf-8")
    os.chmod(h_crlf, 0o600)
    with pytest.raises(ConfigError, match="caractère interdit"):
        load_headers_file(h_crlf)

    # gateway.json refuse 'headers' en clair
    gw = tmp_path / "gateway.json"
    gw.write_text(json.dumps({"servers": [{
        "name": "z", "server_name": "tools/x/z", "transport": "http",
        "url": "http://192.0.2.16:8443/mcp",
        "headers": {"Authorization": "Bearer leak"},
        "allow_write": False, "allowed_tools": ["host_get"],
    }]}), encoding="utf-8")
    os.chmod(gw, 0o600)
    with pytest.raises(ConfigError, match="headers_file"):
        load_gateway_config(gw)


# =========================================================================
# 2. Streamable HTTP (2025-06-18) : JSON, SSE, Mcp-Session-Id, DELETE + ExportFilter
# =========================================================================
def test_streamable_http_json_and_sse_with_export_filter_and_delete(tmp_path: Path):
    seen_headers: list[dict[str, str]] = []
    deleted_sessions: list[str] = []

    class FakeStreamableHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seen_headers.append({
                "auth": self.headers.get("Authorization", ""),
                "proto": self.headers.get("MCP-Protocol-Version", ""),
                "sid": self.headers.get("Mcp-Session-Id", ""),
            })
            if self.headers.get("Authorization") != "Bearer top-secret-xyz":
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"unauthorized")
                return

            method = body.get("method")
            if method == "initialize":
                resp = {"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "fake-streamable"}}}
                payload = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "sess-stream-42")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return

            if method == "tools/list":
                resp = {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "tools": [
                            {"name": "host_get", "annotations": {"readOnlyHint": True}},
                            {"name": "host_delete", "annotations": {"readOnlyHint": False}},
                        ]
                    },
                }
                payload = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if method == "tools/call":
                # Réponse en flux SSE (spécification Streamable HTTP 2025-06-18)
                resp = {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "content": [{"type": "text", "text": "ok-host"}],
                        "structuredContent": {"hosts": ["serveur1"]},
                        "isError": False,
                    },
                }
                sse = f"event: message\ndata: {json.dumps(resp)}\n\n".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
                return

        def do_DELETE(self):
            deleted_sessions.append(self.headers.get("Mcp-Session-Id", ""))
            self.send_response(204)
            self.end_headers()

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), FakeStreamableHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        headers_path = tmp_path / "zabbix.headers"
        headers_path.write_text('{"Authorization": "Bearer top-secret-xyz"}\n', encoding="utf-8")
        os.chmod(headers_path, 0o600)

        spec = ExportedServer(
            name="zabbix",
            server_name="tools/atelier/zabbix",
            transport="http",
            url=f"http://127.0.0.1:{port}/mcp",
            headers_file=str(headers_path),
            allowed_tools=("host_get", "host_delete"),
            allow_write=False,
        )
        audit_path = tmp_path / "audit.jsonl"
        audit = AuditSink(audit_path)
        sent: list[dict[str, Any]] = []
        filt = ExportFilter(
            spec=spec,
            caller="hub-atelier",
            inner_factory=lambda s: create_backend_handler(spec, "hub-atelier", s),
            send=sent.append,
            audit=audit,
            hub_id="hub-atelier",
        )
        try:
            filt.on_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
            assert sent[-1]["result"]["serverInfo"]["name"] == "fake-streamable"

            filt.on_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
            filt.on_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            assert [tool["name"] for tool in sent[-1]["result"]["tools"]] == ["host_get"]

            # Appel autorisé (réponse SSE)
            filt.on_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "host_get", "arguments": {}}})
            assert sent[-1]["result"]["structuredContent"] == {"hosts": ["serveur1"]}

            # Appel d'écriture bloqué par ExportFilter
            filt.on_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "host_delete", "arguments": {}}})
            assert sent[-1]["error"]["code"] == ACCESS_DENIED

            # Vérifier propagation Mcp-Session-Id et MCP-Protocol-Version
            assert seen_headers[1]["sid"] == "sess-stream-42"
            assert seen_headers[1]["proto"] == "2025-06-18"
            # Zéro fuite du jeton Authorization dans le journal d'audit
            assert "top-secret-xyz" not in audit_path.read_text(encoding="utf-8")
        finally:
            filt.close()
        assert deleted_sessions == ["sess-stream-42"]
    finally:
        srv.shutdown()
        srv.server_close()


# =========================================================================
# 3. Repli automatique Streamable HTTP -> ancien HTTP+SSE (2024-11-05) + reconnexion
# =========================================================================
def test_http_sse_legacy_fallback_and_reconnect():
    sse_out: queue.Queue[str | None] = queue.Queue()
    get_count = 0
    post_received: list[dict[str, Any]] = []

    class FakeLegacySseHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            pass

        def do_GET(self):
            nonlocal get_count
            if self.path != "/sse":
                self.send_response(404)
                self.end_headers()
                return
            get_count += 1
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(b"event: endpoint\ndata: /messages?sid=legacy1\n\n")
            self.wfile.flush()
            while True:
                item = sse_out.get()
                if item is None:
                    break
                try:
                    self.wfile.write(item.encode("utf-8"))
                    self.wfile.flush()
                except OSError:
                    break

        def do_POST(self):
            # Refuse POST sur /sse (déclenche le repli 2024-11-05 !)
            if self.path == "/sse":
                self.send_response(405)
                self.end_headers()
                return
            if self.path.startswith("/messages"):
                length = int(self.headers.get("Content-Length", "0"))
                msg = json.loads(self.rfile.read(length).decode("utf-8"))
                post_received.append(msg)
                self.send_response(202)
                self.end_headers()
                if msg.get("method") == "initialize":
                    resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"serverInfo": {"name": "legacy-sse"}}}
                    sse_out.put(f"event: message\ndata: {json.dumps(resp)}\n\n")
                elif msg.get("method") == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "ping", "annotations": {"readOnlyHint": True}}]}}
                    sse_out.put(f"event: message\ndata: {json.dumps(resp)}\n\n")
                return
            self.send_response(404)
            self.end_headers()

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), FakeLegacySseHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        spec = ExportedServer(
            name="legacy",
            server_name="tools/atelier/legacy",
            transport="http",  # auto -> bascule vers SSE sur 405
            url=f"http://127.0.0.1:{port}/sse",
            allowed_tools=("ping",),
            allow_write=False,
            reconnect_base_s=0.05,
            reconnect_max_s=0.2,
        )
        received: list[dict[str, Any]] = []
        ev = threading.Event()

        def on_resp(m: dict) -> None:
            received.append(m)
            ev.set()

        h = HttpMcpHandler(spec, "cli-1", on_resp)
        try:
            h.on_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
            assert ev.wait(timeout=3.0)
            assert received[-1]["result"]["serverInfo"]["name"] == "legacy-sse"
            assert h._mode == "sse"

            # Couper le flux SSE et vérifier la reconnexion automatique
            sse_out.put(None)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and get_count < 2:
                time.sleep(0.05)
            assert get_count >= 2, "le flux SSE doit se reconnecter automatiquement"

            ev.clear()
            h.on_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            assert ev.wait(timeout=3.0)
            assert received[-1]["id"] == 2
        finally:
            h.close()
            sse_out.put(None)
    finally:
        srv.shutdown()
        srv.server_close()


# =========================================================================
# 4. HTTPS TLS strict avec CA personnalisée (ac-exemple)
# =========================================================================
def test_https_strict_tls_with_custom_ca(tmp_path: Path):
    ca_path, cert_path, key_path = _make_https_ca_and_server_cert(tmp_path)

    class OkHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            payload = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tls": "ok"}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), OkHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # 1. Avec ca_file = ca.crt => OK
        spec_ok = ExportedServer(
            name="tls-ok", server_name="tools/atelier/tls-ok",
            transport="streamable-http", url=f"https://127.0.0.1:{port}/mcp",
            ca_file=str(ca_path), allowed_tools=("ping",), allow_write=False,
        )
        out_ok: list[dict[str, Any]] = []
        h_ok = HttpMcpHandler(spec_ok, "cli", out_ok.append)
        try:
            h_ok.on_message({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}})
            assert out_ok[-1].get("result") == {"tls": "ok"}, out_ok[-1]
        finally:
            h_ok.close()

        # 2. Sans ca_file (CA système ne connaît pas notre CA de test) => refus TLS
        spec_bad = ExportedServer(
            name="tls-bad", server_name="tools/atelier/tls-bad",
            transport="streamable-http", url=f"https://127.0.0.1:{port}/mcp",
            ca_file=None, allowed_tools=("ping",), allow_write=False,
        )
        out_bad: list[dict[str, Any]] = []
        h_bad = HttpMcpHandler(spec_bad, "cli", out_bad.append)
        try:
            h_bad.on_message({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}})
            assert "error" in out_bad[-1]
        finally:
            h_bad.close()
    finally:
        srv.shutdown()
        srv.server_close()


# =========================================================================
# 5. Expiration (timeout) et taille de message bornée
# =========================================================================
def test_http_timeout_and_oversized_response_rejected():
    class SlowAndBigHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            if msg.get("method") == "slow":
                time.sleep(1.8)
            payload = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"pad": "A" * 5000}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            try:
                self.wfile.write(payload)
            except OSError:
                pass

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), SlowAndBigHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        spec = ExportedServer(
            name="limits", server_name="tools/atelier/limits",
            transport="streamable-http", url=f"http://127.0.0.1:{port}/mcp",
            allowed_tools=("ping",), allow_write=False,
            request_timeout_s=1.0, max_message_bytes=1024,
        )
        out: list[dict[str, Any]] = []
        h = HttpMcpHandler(spec, "cli", out.append)
        try:
            # Réponse > max_message_bytes (5000 > 1024) => erreur propre
            h.on_message({"jsonrpc": "2.0", "id": 1, "method": "big", "params": {}})
            assert "error" in out[-1] and "octets" in out[-1]["error"]["message"]

            # Requête > request_timeout_s => erreur expiration
            h.on_message({"jsonrpc": "2.0", "id": 2, "method": "slow", "params": {}})
            assert "error" in out[-1] and "expiration" in out[-1]["error"]["message"]
        finally:
            h.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_sse_rejects_cross_origin_endpoint_ssrf():
    spec = ExportedServer(
        name="ssrf", server_name="tools/atelier/ssrf",
        transport="streamable-http", url="http://127.0.0.1:8443/mcp",
        allowed_tools=("ping",), allow_write=False,
        plain_http_allowed_networks=("127.0.0.0/8", "192.0.2.0/24"),        # permise, mais d'une autre origine
    )
    h = HttpMcpHandler(spec, "cli", lambda _m: None)
    try:
        assert h._resolve_same_origin_endpoint("/messages?id=1") == "http://127.0.0.1:8443/messages?id=1"
        with pytest.raises(ConfigError, match="hors origine"):
            h._resolve_same_origin_endpoint("http://192.0.2.1:80/admin")
    finally:
        h.close()
