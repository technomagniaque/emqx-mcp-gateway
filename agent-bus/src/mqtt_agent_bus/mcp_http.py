"""Client MCP HTTP pour l'export de serveurs MCP distants (Étape 2).

Supporte derrière l'interface ``SessionHandler`` (``on_message``, ``close``) :
- Streamable HTTP (spécification MCP 2025-06-18 : POST JSON-RPC, réponse JSON ou SSE,
  ``Mcp-Session-Id``, ``MCP-Protocol-Version``, ``DELETE`` à la fermeture) ;
- Repli automatique (ou mode explicite) vers l'ancien transport HTTP+SSE (2024-11-05) ;
- En-têtes secrets lus uniquement depuis un fichier ``0600`` (``headers_file``), jamais en
  clair dans ``gateway.json`` ni dans les logs ;
- Vérification TLS stricte par défaut (CA configurable, ex. ``homelab-ca``) ; HTTP en clair
  accepté uniquement vers une adresse privée / loopback / link-local du LAN (règle du 2026-12-07) ;
- Reconnexion SSE avec délai croissant borné, expiration des requêtes, taille bornée.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import socket
import ssl
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterator

from .auth import validate_secret_file_0600
from .config import ConfigError
from .mcp_core import DEFAULT_PROTOCOL_VERSION, INTERNAL_ERROR, error_response

if TYPE_CHECKING:
    from .gateway import ExportedServer

log = logging.getLogger(__name__)

DEFAULT_HTTP_TIMEOUT_S = 30.0
DEFAULT_HTTP_MAX_BYTES = 512 * 1024
DEFAULT_RECONNECT_BASE_S = 0.5
DEFAULT_RECONNECT_MAX_S = 30.0
MAX_SSE_LINE_BYTES = 256 * 1024

HTTP_TRANSPORTS = frozenset({"http", "streamable-http", "sse"})

# R6 : HTTP en clair limité explicitement au loopback et au LAN local (jamais les tunnels VPN/sites distants)
DEFAULT_PLAIN_HTTP_NETWORKS: tuple[str, ...] = (
    "127.0.0.0/8",
    "::1/128",
    "192.168.0.0/24",
)

IpNet = ipaddress.IPv4Network | ipaddress.IPv6Network


# =========================================================================
# Validation URL (HTTP clair limité aux réseaux LAN explicites) & headers_file
# =========================================================================
def parse_allowed_networks(networks: tuple[str, ...] | list[str]) -> tuple[IpNet, ...]:
    parsed: list[IpNet] = []
    for entry in networks:
        try:
            parsed.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError as exc:
            raise ConfigError(f"réseau plain_http_allowed_networks invalide : {entry!r}") from exc
    return tuple(parsed)


def _ip_in_networks(addr: str, nets: tuple[IpNet, ...]) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in nets)


def resolve_and_verify_plain_http_ip(
    hostname: str,
    port: int,
    allowed_networks: tuple[str, ...] = DEFAULT_PLAIN_HTTP_NETWORKS,
) -> str:
    """Résout ``hostname`` et vérifie que TOUTES les IP appartiennent à ``allowed_networks`` (R6/R7).

    Retourne une IP littérale validée à épingler lors de l'ouverture de la connexion (anti-rebinding).
    """
    nets = parse_allowed_networks(allowed_networks)
    host = hostname.strip()
    if not host:
        raise ConfigError("nom d'hôte vide pour HTTP en clair")
    # Cas d'une IP littérale : pas de résolution DNS nécessaire
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not _ip_in_networks(str(ip), nets):
            raise ConfigError(
                f"HTTP en clair refusé pour {host!r} (hors plain_http_allowed_networks : "
                f"{list(allowed_networks)}) — utiliser https://"
            )
        return str(ip)

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ConfigError(
            f"HTTP en clair refusé : résolution DNS impossible pour {host!r} ({exc})"
        ) from exc
    if not infos:
        raise ConfigError(f"HTTP en clair refusé : aucune adresse résolue pour {host!r}")
    ips = [str(info[4][0]) for info in infos]
    for resolved_ip in ips:
        if not _ip_in_networks(resolved_ip, nets):
            raise ConfigError(
                f"HTTP en clair refusé pour {host!r} (résolu vers {resolved_ip!r}, "
                f"hors plain_http_allowed_networks)"
            )
    return ips[0]


def validate_mcp_http_url(
    url: str,
    *,
    plain_http_allowed_networks: tuple[str, ...] = DEFAULT_PLAIN_HTTP_NETWORKS,
) -> urllib.parse.SplitResult:
    """Valide une URL de serveur MCP HTTP(S) selon la règle LAN/TLS du 2026-12-07 (R6)."""
    if not url or not isinstance(url, str):
        raise ConfigError("url de serveur MCP HTTP manquante")
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ConfigError(f"schéma URL MCP non autorisé : {scheme!r} (attendu http ou https)")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("identifiants dans l'URL interdits (utiliser headers_file 0600)")
    if not parsed.hostname:
        raise ConfigError(f"nom d'hôte manquant dans l'URL : {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"port invalide dans l'URL : {url!r}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"port hors bornes dans l'URL : {url!r}")
    if scheme == "http":
        resolve_and_verify_plain_http_ip(
            parsed.hostname,
            port or 80,
            allowed_networks=plain_http_allowed_networks,
        )
    return parsed


def load_headers_file(path: Path) -> dict[str, str]:
    """Charge des en-têtes HTTP depuis un fichier 0600 (JSON objet ou lignes 'Clé: Valeur')."""
    validate_secret_file_0600(path, "headers_file")
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return {}
    headers: dict[str, str] = {}
    if text.startswith("{"):
        try:
            raw = json.loads(text)
        except ValueError as exc:
            raise ConfigError(f"headers_file ({path}) : JSON invalide ({exc})") from exc
        if not isinstance(raw, dict):
            raise ConfigError(f"headers_file ({path}) : objet JSON attendu")
        for k, v in raw.items():
            headers[str(k)] = str(v)
    else:
        for line_no, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key, sep, val = stripped.partition(":")
            if not sep or not key.strip():
                raise ConfigError(f"headers_file ({path}:{line_no}) : attendu 'Nom: Valeur'")
            headers[key.strip()] = val.strip()

    # Protection anti-injection CRLF
    for k, v in headers.items():
        if any(c in k or c in v for c in ("\r", "\n", "\x00")):
            raise ConfigError(f"headers_file ({path}) : caractère interdit dans l'en-tête {k!r}")
    return headers


def build_http_ssl_context(ca_file: str | None = None) -> ssl.SSLContext:
    """Construit un contexte TLS strict (vérification certificat + hostname, TLS >= 1.2)."""
    ca_resolved: str | None = None
    if ca_file:
        p = Path(ca_file).expanduser()
        if not p.is_file():
            raise ConfigError(f"ca_file introuvable : {p}")
        ca_resolved = str(p)
    ctx = ssl.create_default_context(cafile=ca_resolved)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# =========================================================================
# Lecture bornée et parseur SSE
# =========================================================================
def _read_bounded(resp: http.client.HTTPResponse, max_bytes: int) -> bytes:
    content_length = resp.getheader("Content-Length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise ValueError(f"corps HTTP > {max_bytes} octets")
        except ValueError as exc:
            if "octets" in str(exc):
                raise
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(16384, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"corps HTTP > {max_bytes} octets")
        chunks.append(chunk)
    return b"".join(chunks)


def iter_sse_events(
    resp: http.client.HTTPResponse,
    *,
    max_event_bytes: int = DEFAULT_HTTP_MAX_BYTES,
    stop_event: threading.Event | None = None,
) -> Iterator[tuple[str, str]]:
    """Itère sur les événements SSE ``(event_name, data)`` avec taille strictement bornée."""
    event_name = "message"
    data_lines: list[str] = []
    data_size = 0
    oversized = False

    while stop_event is None or not stop_event.is_set():
        raw_line = resp.readline(MAX_SSE_LINE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_SSE_LINE_BYTES:
            # Drainer le reste de la ligne et marquer l'événement comme surdimensionné
            oversized = True
            while len(raw_line) > MAX_SSE_LINE_BYTES and not raw_line.endswith(b"\n"):
                raw_line = resp.readline(MAX_SSE_LINE_BYTES + 1)
                if not raw_line:
                    break
            continue
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            if data_lines and not oversized:
                yield event_name, "\n".join(data_lines)
            elif oversized:
                log.warning("événement SSE > %d octets ignoré", max_event_bytes)
            event_name = "message"
            data_lines = []
            data_size = 0
            oversized = False
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "event":
            event_name = value or "message"
        elif field == "data":
            data_size += len(value.encode("utf-8")) + 1
            if data_size > max_event_bytes:
                oversized = True
                data_lines.clear()
            elif not oversized:
                data_lines.append(value)

    if data_lines and not oversized:
        yield event_name, "\n".join(data_lines)


# =========================================================================
# HttpMcpHandler — Streamable HTTP (2025-06-18) + repli HTTP+SSE (2024-11-05)
# =========================================================================
class HttpMcpHandler:
    """Relaie une session MCP over MQTT vers un serveur MCP HTTP (Streamable HTTP ou HTTP+SSE)."""

    def __init__(
        self,
        spec: ExportedServer,
        client_id: str,
        send: Callable[[dict], None],
    ) -> None:
        if not spec.url:
            raise ConfigError(f"{spec.name} : champ 'url' requis pour le transport {spec.transport!r}")
        self._spec = spec
        self._client_id = client_id
        self._send = send
        self._plain_http_networks = spec.plain_http_allowed_networks
        self._parsed = validate_mcp_http_url(
            spec.url, plain_http_allowed_networks=self._plain_http_networks
        )
        self._base_url = spec.url.strip()
        self._ssl_ctx = build_http_ssl_context(spec.ca_file) if self._parsed.scheme == "https" else None
        self._secret_headers: dict[str, str] = (
            load_headers_file(Path(spec.headers_file).expanduser()) if spec.headers_file else {}
        )
        self._timeout = float(spec.request_timeout_s)
        self._max_bytes = int(spec.max_message_bytes)
        self._reconnect_base = float(spec.reconnect_base_s)
        self._reconnect_max = float(spec.reconnect_max_s)

        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._session_id: str | None = None
        self._protocol_version: str = DEFAULT_PROTOCOL_VERSION

        # Mode actif : "streamable-http" ou "sse"
        self._mode = "sse" if spec.transport == "sse" else "streamable-http"
        self._allow_sse_fallback = spec.transport == "http"

        # État spécifique au repli / mode HTTP+SSE (2024-11-05)
        self._sse_endpoint_url: str | None = None
        self._sse_ready = threading.Event()
        self._sse_thread: threading.Thread | None = None
        self._sse_conn: http.client.HTTPConnection | None = None

        if self._mode == "sse":
            self._start_sse_loop()

    def _open_conn(
        self, parsed: urllib.parse.SplitResult, timeout: float
    ) -> http.client.HTTPConnection:
        host = parsed.hostname
        assert host is not None
        port = parsed.port
        if parsed.scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=self._ssl_ctx)
        # R7 : résolution et vérification à chaque connexion + épinglage de l'IP validée (anti-rebinding)
        pinned_ip = resolve_and_verify_plain_http_ip(
            host, port or 80, allowed_networks=self._plain_http_networks
        )
        return http.client.HTTPConnection(pinned_ip, port or 80, timeout=timeout)

    @staticmethod
    def _host_header(parsed: urllib.parse.SplitResult) -> str:
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parsed.port is not None:
            return f"{host}:{parsed.port}"
        return host

    @staticmethod
    def _path_with_query(parsed: urllib.parse.SplitResult) -> str:
        path = parsed.path or "/"
        if parsed.query:
            return f"{path}?{parsed.query}"
        return path

    def _common_headers(
        self, *, accept: str, parsed: urllib.parse.SplitResult | None = None
    ) -> dict[str, str]:
        target = parsed or self._parsed
        headers = {
            **self._secret_headers,
            "Host": self._host_header(target),
            "Accept": accept,
            "MCP-Protocol-Version": self._protocol_version,
        }
        with self._lock:
            sid = self._session_id
        if sid:
            headers["Mcp-Session-Id"] = sid
        return headers

    def _emit_json_payload(self, text: str) -> None:
        if not text.strip():
            return
        try:
            obj = json.loads(text)
        except ValueError:
            log.warning("[%s] réponse HTTP non JSON ignorée", self._spec.name)
            return
        if isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    self._send(item)
        elif isinstance(obj, dict):
            self._send(obj)

    # ------------------------------------------------------------ Streamable HTTP (2025-06-18)
    def _post_streamable(self, message: dict) -> tuple[int, bool]:
        """Envoie un POST Streamable HTTP. Retourne ``(status, fallback_needed)``."""
        body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > self._max_bytes:
            raise ValueError(f"requête > {self._max_bytes} octets")

        headers = self._common_headers(accept="application/json, text/event-stream")
        headers["Content-Type"] = "application/json"

        conn = self._open_conn(self._parsed, self._timeout)
        try:
            conn.request("POST", self._path_with_query(self._parsed), body=body, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            ctype = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            sid = resp.getheader("Mcp-Session-Id")
            if sid:
                with self._lock:
                    self._session_id = sid

            # Détection de repli vers l'ancien transport HTTP+SSE (2024-11-05)
            if (
                self._allow_sse_fallback
                and message.get("method") == "initialize"
                and status in (400, 404, 405, 501)
            ):
                resp.read()
                return status, True

            if status in (202, 204):
                resp.read()
                return status, False

            if status >= 400:
                err_body = _read_bounded(resp, min(4096, self._max_bytes)).decode("utf-8", errors="replace")
                if "id" in message:
                    self._send(
                        error_response(
                            message["id"],
                            INTERNAL_ERROR,
                            f"serveur MCP HTTP {status} : {err_body[:200]}",
                        )
                    )
                return status, False

            if ctype == "text/event-stream":
                for _ev_name, ev_data in iter_sse_events(
                    resp, max_event_bytes=self._max_bytes, stop_event=self._closed
                ):
                    self._emit_json_payload(ev_data)
            else:
                raw = _read_bounded(resp, self._max_bytes)
                if raw:
                    decoded = raw.decode("utf-8", errors="replace")
                    self._emit_json_payload(decoded)
            return status, False
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # ------------------------------------------------------------ Ancien HTTP+SSE (2024-11-05)
    def _resolve_same_origin_endpoint(self, raw_endpoint: str) -> str:
        joined = urllib.parse.urljoin(self._base_url, raw_endpoint.strip())
        parsed = validate_mcp_http_url(
            joined, plain_http_allowed_networks=self._plain_http_networks
        )
        if (
            parsed.scheme != self._parsed.scheme
            or parsed.hostname != self._parsed.hostname
            or parsed.port != self._parsed.port
        ):
            raise ConfigError(
                f"endpoint SSE hors origine refusé : {parsed.scheme}://{parsed.hostname}:{parsed.port}"
            )
        return joined

    def _start_sse_loop(self) -> None:
        with self._lock:
            if self._sse_thread is not None:
                return
            self._mode = "sse"
            self._sse_thread = threading.Thread(
                target=self._sse_reader_loop,
                daemon=True,
                name=f"mcp-sse-{self._spec.name}",
            )
            self._sse_thread.start()

    def _sse_reader_loop(self) -> None:
        attempt = 0
        while not self._closed.is_set():
            conn: http.client.HTTPConnection | None = None
            try:
                headers = self._common_headers(accept="text/event-stream")
                conn = self._open_conn(self._parsed, self._timeout)
                with self._lock:
                    self._sse_conn = conn
                conn.request("GET", self._path_with_query(self._parsed), headers=headers)
                resp = conn.getresponse()
                if resp.status != 200:
                    raise OSError(f"SSE HTTP {resp.status}")
                attempt = 0  # connexion établie : réinitialiser le délai
                # Retirer le timeout court pendant l'attente d'événements SSE
                if conn.sock is not None:
                    conn.sock.settimeout(None)
                for ev_name, ev_data in iter_sse_events(
                    resp, max_event_bytes=self._max_bytes, stop_event=self._closed
                ):
                    if ev_name == "endpoint":
                        ep_url = self._resolve_same_origin_endpoint(ev_data)
                        with self._lock:
                            self._sse_endpoint_url = ep_url
                        self._sse_ready.set()
                    else:
                        self._emit_json_payload(ev_data)
            except Exception as exc:  # noqa: BLE001
                if not self._closed.is_set():
                    log.warning("[%s] flux SSE interrompu (%s), reconnexion...", self._spec.name, exc)
            finally:
                with self._lock:
                    if self._sse_conn is conn:
                        self._sse_conn = None
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass
            if self._closed.is_set():
                break
            delay = min(self._reconnect_max, self._reconnect_base * (2**attempt))
            attempt += 1
            self._closed.wait(delay)

    def _post_sse_message(self, message: dict) -> None:
        if not self._sse_ready.wait(timeout=self._timeout):
            if "id" in message:
                self._send(
                    error_response(message["id"], INTERNAL_ERROR, "endpoint SSE non reçu avant expiration")
                )
            return
        with self._lock:
            ep_url = self._sse_endpoint_url
        assert ep_url is not None
        parsed_ep = urllib.parse.urlsplit(ep_url)
        body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > self._max_bytes:
            raise ValueError(f"requête > {self._max_bytes} octets")
        headers = self._common_headers(accept="application/json")
        headers["Content-Type"] = "application/json"

        conn = self._open_conn(parsed_ep, self._timeout)
        try:
            conn.request("POST", self._path_with_query(parsed_ep), body=body, headers=headers)
            resp = conn.getresponse()
            if resp.status >= 400:
                err_body = _read_bounded(resp, min(4096, self._max_bytes)).decode("utf-8", errors="replace")
                if "id" in message:
                    self._send(
                        error_response(
                            message["id"],
                            INTERNAL_ERROR,
                            f"serveur MCP SSE POST {resp.status} : {err_body[:200]}",
                        )
                    )
            else:
                raw = _read_bounded(resp, self._max_bytes)
                # Certains serveurs SSE renvoient aussi une réponse JSON synchrone
                if raw and resp.status == 200:
                    ctype = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
                    if ctype == "application/json":
                        self._emit_json_payload(raw.decode("utf-8", errors="replace"))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # ------------------------------------------------------------ Interface SessionHandler
    def on_message(self, message: dict) -> None:
        if self._closed.is_set():
            return
        if message.get("method") == "initialize":
            pv = (message.get("params") or {}).get("protocolVersion")
            if isinstance(pv, str) and pv:
                self._protocol_version = pv
        try:
            if self._mode == "sse":
                self._post_sse_message(message)
                return
            _status, fallback = self._post_streamable(message)
            if fallback:
                log.info("[%s] bascule automatique Streamable HTTP -> HTTP+SSE (2024-11-05)", self._spec.name)
                self._start_sse_loop()
                self._post_sse_message(message)
        except TimeoutError:
            if "id" in message:
                self._send(
                    error_response(
                        message["id"],
                        INTERNAL_ERROR,
                        f"expiration de la requête HTTP MCP ({self._timeout:.0f}s)",
                    )
                )
        except Exception as exc:  # noqa: BLE001
            if "id" in message:
                self._send(
                    error_response(
                        message["id"],
                        INTERNAL_ERROR,
                        f"erreur transport HTTP MCP : {exc}",
                    )
                )

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        with self._lock:
            sid = self._session_id
            sse_conn = self._sse_conn
            self._sse_conn = None
        if sse_conn is not None:
            try:
                if sse_conn.sock is not None:
                    sse_conn.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sse_conn.close()
            except OSError:
                pass
        # Streamable HTTP 2025-06-18 : fermeture explicite de session par DELETE (best-effort)
        if self._mode == "streamable-http" and sid:
            try:
                conn = self._open_conn(self._parsed, timeout=2.0)
                try:
                    headers = self._common_headers(accept="application/json")
                    conn.request("DELETE", self._path_with_query(self._parsed), headers=headers)
                    conn.getresponse().read()
                finally:
                    conn.close()
            except Exception:  # noqa: BLE001
                pass
