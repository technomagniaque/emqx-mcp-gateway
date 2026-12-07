"""Démon MQTT unique par machine (``mqtt-agent-bus hub``) — E1, E4, E8d, E9.

Une seule connexion MQTT par machine (``client_id = hub-<host>``) multiplexe :
- tous les agents locaux connectés via le socket Unix (Claude, Antigravity, Gemini) ;
- le serveur MCP du hub (``agents/<host>/hub``, couvert par l'unique LWT) ;
- les serveurs MCP locaux exportés en liste blanche (E8d, présence retenue avec
  ``MessageExpiryInterval = 120 s`` rafraîchie toutes les 60 s en MQTT 5, ou outils
  préfixés de ``agents/<host>/hub`` en repli MQTT 3.1.1) ;
- un pool partagé de sessions client MCP over MQTT (``SharedMcpClientPool``) qui
  remappe les ``id`` JSON-RPC entre sessions locales et propage ``notifications/cancelled``.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import logging
import os
import queue
import secrets
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties
from paho.mqtt.subscribeoptions import SubscribeOptions

from . import __version__
from .addressing import (
    Address,
    AddressError,
    account_for_host,
    inbox_topics,
    message_topic,
    parse_address,
    presence_filter,
    presence_topic,
    sanitize_segment,
    sender_account_from_topic,
    validate_publish_topic,
    validate_topic_filter,
)
from .bus import (
    INBOX_MAX,
    MAX_DATA_LEN,
    MAX_TEXT_LEN,
    MESSAGE_EXPIRY,
    SEEN_IDS_MAX,
    BusError,
    _Collector,
    decode_payload,
)
from .config import BusConfig, ConfigError
from .directory import Directory
from .gateway import ExportedServer, SubprocessHandler
from .mcp_core import (
    DEFAULT_PROTOCOL_VERSION,
    INTERNAL_ERROR,
    METHOD_NOT_FOUND,
    McpDispatcher,
    Tool,
    ToolError,
    error_response,
    schema,
)
from .mcp_mqtt import (
    COMPONENT_CLIENT,
    COMPONENT_SERVER,
    DEFAULT_IDLE_TIMEOUT,
    DEFAULT_MAX_SESSIONS,
    DISCONNECTED,
    MAX_MESSAGE_BYTES,
    SESSION_QUEUE_MAX,
    DispatcherHandler,
    HandlerFactory,
    McpMqttError,
    SessionHandler,
    client_capability_topic,
    client_presence_topic,
    control_topic,
    presence_topic as mcp_presence_topic,
    rpc_topic,
    server_capability_topic,
    valid_component_id,
)
from .transport import build_tls_client, connect_properties, dumps, make_properties, user_properties

log = logging.getLogger(__name__)

PRESENCE_EXPIRY_SEC = 120
PRESENCE_REFRESH_SEC = 60
ECHO_RING_MAX = 2048
ECHO_TTL_SEC = 10.0
ACCESS_DENIED = -32003
DEFAULT_AUDIT_LOG = Path("~/.local/state/mqtt-agent-bus/audit.jsonl").expanduser()
_STOP = object()

_CLIENT_ONLY_METHODS = frozenset({
    "initialize",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "notifications/initialized",
    "notifications/cancelled",
})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# =========================================================================
# Journal d'audit JSONL (E8d / E9)
# =========================================================================
class AuditLogger:
    """Journal horodaté en ajout seul (mode 0600) pour les appels d'outils exportés."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path).expanduser() if path else DEFAULT_AUDIT_LOG
        self._lock = threading.Lock()

    def record(
        self,
        *,
        caller: str,
        server_name: str,
        tool: str,
        allowed: bool,
        status: str,
        detail: str = "",
    ) -> None:
        entry = {
            "ts": _now_iso(),
            "caller": caller,
            "server_name": server_name,
            "tool": tool,
            "allowed": allowed,
            "status": status,
        }
        if detail:
            entry["detail"] = detail[:300]
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(self.path.parent, 0o700)
                except OSError:
                    pass
                fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, line.encode("utf-8"))
                finally:
                    os.close(fd)
            except OSError as exc:
                log.warning("impossible d'écrire le journal d'audit %s : %s", self.path, exc)


# =========================================================================
# Filtre anti-écho MQTT 3.1.1 (direction JSON-RPC principale + anneau SHA-256 secours)
# =========================================================================
class EchoFilter:
    """Évite qu'un client MQTT 3.1.1 (sans No Local) ne traite ses propres publications."""

    def __init__(self, max_entries: int = ECHO_RING_MAX, ttl: float = ECHO_TTL_SEC) -> None:
        self._max = max_entries
        self._ttl = ttl
        self._lock = threading.Lock()
        self._ring: deque[tuple[str, float]] = deque()
        self._counts: dict[str, int] = {}

    @staticmethod
    def _digest(topic: str, payload: bytes) -> str:
        h = hashlib.sha256()
        h.update(topic.encode("utf-8"))
        h.update(b"\x00")
        h.update(payload)
        return h.hexdigest()

    def note_sent(self, topic: str, payload: bytes) -> None:
        key = self._digest(topic, payload)
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            if len(self._ring) >= self._max:
                old_key, _ = self._ring.popleft()
                self._dec(old_key)
            self._ring.append((key, now))
            self._counts[key] = self._counts.get(key, 0) + 1

    def _dec(self, key: str) -> None:
        n = self._counts.get(key, 0)
        if n <= 1:
            self._counts.pop(key, None)
        else:
            self._counts[key] = n - 1

    def _prune(self, now: float) -> None:
        while self._ring and now - self._ring[0][1] > self._ttl:
            old_key, _ = self._ring.popleft()
            self._dec(old_key)

    def _consume_sent(self, topic: str, payload: bytes) -> bool:
        key = self._digest(topic, payload)
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            if self._counts.get(key, 0) > 0:
                self._dec(key)
                return True
        return False

    def is_self_echo(self, role: str, topic: str, payload: bytes, message: Any) -> bool:
        """Retourne True si le message reçu est notre propre écho.

        Mécanisme principal : direction JSON-RPC (rôle 'server' vs 'client').
        Mécanisme de secours : anneau SHA-256 des payloads émis récemment.
        """
        if isinstance(message, dict):
            has_method = "method" in message
            has_reply = "result" in message or "error" in message
            if role == "server":
                # Un serveur reçoit des requêtes/notifications (method) et envoie des réponses (result/error).
                if has_reply and not has_method:
                    return True
            elif role == "client":
                # Un client reçoit des réponses (result/error) ou notifications/ping du serveur.
                if has_method and not has_reply and message.get("method") in _CLIENT_ONLY_METHODS:
                    return True
        # Secours (ex. messages symétriques comme ping ou notifications/disconnected) :
        return self._consume_sent(topic, payload)


# =========================================================================
# Filtrage et audit des serveurs MCP exportés (E8d + E9)
# =========================================================================
class AuditFilteredHandler:
    """Enveloppe un handler de serveur MCP exporté : liste blanche, lecture seule, audit."""

    def __init__(
        self,
        spec: ExportedServer,
        caller: str,
        inner_factory: Callable[[Callable[[dict], None]], SessionHandler],
        send: Callable[[dict], None],
        audit: AuditLogger,
    ) -> None:
        self._spec = spec
        self._caller = caller
        self._send = send
        self._audit = audit
        self._lock = threading.Lock()
        self._allowed_set: set[str] | None = (
            set(spec.allowed_tools) if spec.allowed_tools is not None else None
        )
        # Outils identifiés comme read-only lors de tools/list
        self._readonly_tools: set[str] = set()
        self._known_tools: set[str] = set()
        self._catalog_loaded = threading.Event()
        self._pending_list_ids: set[Any] = set()
        self._pending_call_info: dict[Any, str] = {}
        self._probe_id = f"__hub_audit_probe_{secrets.token_hex(8)}__"
        self._inner = inner_factory(self._on_inner_response)

    def _ensure_catalog(self) -> None:
        if self._spec.allow_write or self._catalog_loaded.is_set():
            return
        self._inner.on_message({"jsonrpc": "2.0", "id": self._probe_id, "method": "tools/list", "params": {}})
        self._catalog_loaded.wait(timeout=5.0)

    def _is_tool_permitted(self, name: str, tool_desc: dict[str, Any] | None = None) -> bool:
        if self._allowed_set is not None and name not in self._allowed_set:
            return False
        if self._spec.allow_write:
            return True
        if tool_desc is not None:
            ann = tool_desc.get("annotations") or {}
            return bool(ann.get("readOnlyHint"))
        # Fail-closed : sans allow_write, seul un outil explicitement readOnlyHint=True est autorisé.
        return name in self._readonly_tools

    def on_message(self, message: dict) -> None:
        method = message.get("method")
        req_id = message.get("id")
        if method == "tools/list" and req_id is not None:
            with self._lock:
                self._pending_list_ids.add(req_id)
            self._inner.on_message(message)
            return

        if method == "tools/call":
            params = message.get("params") or {}
            tool_name = str(params.get("name", ""))
            self._ensure_catalog()
            if not self._is_tool_permitted(tool_name):
                self._audit.record(
                    caller=self._caller,
                    server_name=self._spec.server_name,
                    tool=tool_name,
                    allowed=False,
                    status="denied",
                    detail="outil hors liste blanche ou écriture désactivée",
                )
                if req_id is not None:
                    self._send(
                        error_response(
                            req_id,
                            ACCESS_DENIED,
                            f"outil non autorisé sur {self._spec.server_name} : {tool_name!r}",
                        )
                    )
                return
            if req_id is not None:
                with self._lock:
                    self._pending_call_info[req_id] = tool_name
            self._inner.on_message(message)
            return

        self._inner.on_message(message)

    def _index_tools(self, tools: list[Any]) -> list[dict[str, Any]]:
        filtered = []
        for t in tools:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                continue
            tname = t["name"]
            self._known_tools.add(tname)
            if (t.get("annotations") or {}).get("readOnlyHint"):
                self._readonly_tools.add(tname)
            if self._is_tool_permitted(tname, t):
                filtered.append(t)
        self._catalog_loaded.set()
        return filtered

    def _on_inner_response(self, message: dict) -> None:
        req_id = message.get("id")
        if req_id == self._probe_id:
            if isinstance(message.get("result"), dict) and isinstance(message["result"].get("tools"), list):
                self._index_tools(message["result"]["tools"])
            else:
                self._catalog_loaded.set()
            return
        is_list = False
        called_tool: str | None = None
        with self._lock:
            if req_id in self._pending_list_ids:
                self._pending_list_ids.discard(req_id)
                is_list = True
            elif req_id in self._pending_call_info:
                called_tool = self._pending_call_info.pop(req_id)

        if is_list and isinstance(message.get("result"), dict):
            tools = message["result"].get("tools")
            if isinstance(tools, list):
                filtered = self._index_tools(tools)
                message = {
                    **message,
                    "result": {**message["result"], "tools": filtered},
                }
        elif called_tool is not None:
            if "error" in message:
                status = "rpc_error"
                detail = str((message.get("error") or {}).get("message", ""))
            elif isinstance(message.get("result"), dict) and message["result"].get("isError"):
                status = "tool_error"
                detail = ""
            else:
                status = "ok"
                detail = ""
            self._audit.record(
                caller=self._caller,
                server_name=self._spec.server_name,
                tool=called_tool,
                allowed=True,
                status=status,
                detail=detail,
            )

        self._send(message)

    def close(self) -> None:
        self._inner.close()


# =========================================================================
# Pool partagé de sessions client MCP over MQTT (Complément 1)
# =========================================================================
@dataclass
class _InflightCall:
    session_id: str
    local_req_id: Any
    event: threading.Event
    box: list[dict[str, Any]] = field(default_factory=list)


class _SharedRemoteSession:
    def __init__(self, server_id: str, server_name: str, rpc: str) -> None:
        self.server_id = server_id
        self.server_name = server_name
        self.rpc = rpc
        self.initialized = False
        self.closed = False
        self.server_info: dict[str, Any] = {}
        self.init_lock = threading.Lock()
        self.inflight: dict[int, _InflightCall] = {}


class SharedMcpClientPool:
    """Multiplexe plusieurs sessions locales vers un même serveur MCP distant
    sur la connexion MQTT unique du hub :
    - initialize envoyé une seule fois par serveur distant ;
    - remappage des id JSON-RPC (session_id, local_req_id) <-> net_id unique ;
    - routage des réponses vers la bonne session locale ;
    - propagation de notifications/cancelled et nettoyage à la fermeture de session.
    """

    def __init__(
        self,
        hub_client_id: str,
        publish_fn: Callable[[str, bytes, int, bool, list[tuple[str, str]]], None],
        subscribe_fn: Callable[[list[tuple[str, bool]]], None],
        unsubscribe_fn: Callable[[list[str]], None],
        is_mqtt5_fn: Callable[[], bool],
        echo_filter: EchoFilter,
        timeout: float = 30.0,
    ) -> None:
        self.hub_client_id = hub_client_id
        self._publish_fn = publish_fn
        self._subscribe_fn = subscribe_fn
        self._unsubscribe_fn = unsubscribe_fn
        self._is_mqtt5 = is_mqtt5_fn
        self._echo = echo_filter
        self._timeout = timeout
        self._lock = threading.RLock()
        self._ids = itertools.count(1)
        self._sessions: dict[tuple[str, str], _SharedRemoteSession] = {}
        self._init_locks: dict[tuple[str, str], threading.Lock] = {}
        self._by_rpc: dict[str, _SharedRemoteSession] = {}
        self._by_presence: dict[str, list[_SharedRemoteSession]] = {}

    def _pub_props(self) -> list[tuple[str, str]]:
        return [
            ("MCP-COMPONENT-TYPE", COMPONENT_CLIENT),
            ("MCP-MQTT-CLIENT-ID", self.hub_client_id),
        ]

    def _send_json(self, topic: str, payload: dict[str, Any]) -> None:
        raw = dumps(payload)
        if not self._is_mqtt5():
            self._echo.note_sent(topic, raw)
        self._publish_fn(topic, raw, 1, False, self._pub_props())

    def _get_or_create(self, server_id: str, server_name: str) -> _SharedRemoteSession:
        key = (server_id, server_name)
        with self._lock:
            sess = self._sessions.get(key)
            if sess is not None and not sess.closed:
                return sess
            rpc = rpc_topic(self.hub_client_id, server_id, server_name)
            sess = _SharedRemoteSession(server_id, server_name, rpc)
            self._sessions[key] = sess
            self._by_rpc[rpc] = sess
            ptopic = mcp_presence_topic(server_id, server_name)
            self._by_presence.setdefault(ptopic, []).append(sess)
            return sess

    def ensure_initialized(self, server_id: str, server_name: str, timeout: float | None = None) -> _SharedRemoteSession:
        key = (server_id, server_name)
        with self._lock:
            init_lock = self._init_locks.setdefault(key, threading.Lock())
        with init_lock:
            sess = self._get_or_create(server_id, server_name)
            if sess.initialized and not sess.closed:
                return sess
            ptopic = mcp_presence_topic(server_id, server_name)
            ctopic = server_capability_topic(server_id, server_name)
            self._subscribe_fn([(ctopic, False), (ptopic, False), (sess.rpc, True)])
            init_params: dict[str, Any] = {
                "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": f"mqtt-agent-bus:{self.hub_client_id}", "version": __version__},
            }
            if not self._is_mqtt5():
                init_params["_meta"] = {"mqtt_client_id": self.hub_client_id}
            result = self._do_request(
                sess,
                session_id="__hub_init__",
                local_req_id="init",
                method="initialize",
                params=init_params,
                timeout=timeout or self._timeout,
                topic=control_topic(server_id, server_name),
            )
            sess.server_info = result or {}
            sess.initialized = True
            self._send_json(sess.rpc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            return sess

    def request(
        self,
        *,
        session_id: str,
        local_req_id: Any,
        server_id: str,
        server_name: str,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        sess = self.ensure_initialized(server_id, server_name, timeout=timeout)
        return self._do_request(
            sess,
            session_id=session_id,
            local_req_id=local_req_id,
            method=method,
            params=params or {},
            timeout=timeout or self._timeout,
            topic=sess.rpc,
        )

    def _do_request(
        self,
        sess: _SharedRemoteSession,
        *,
        session_id: str,
        local_req_id: Any,
        method: str,
        params: dict[str, Any],
        timeout: float,
        topic: str,
    ) -> Any:
        if sess.closed:
            raise McpMqttError("session MCP fermée")
        net_id = next(self._ids)
        call = _InflightCall(session_id=session_id, local_req_id=local_req_id, event=threading.Event())
        with self._lock:
            if sess.closed:
                raise McpMqttError("session MCP fermée")
            sess.inflight[net_id] = call
        self._send_json(topic, {"jsonrpc": "2.0", "id": net_id, "method": method, "params": params})
        try:
            if not call.event.wait(timeout):
                self._send_json(
                    sess.rpc,
                    {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": net_id}},
                )
                raise McpMqttError(f"pas de réponse à {method} après {timeout:.0f}s")
        finally:
            with self._lock:
                sess.inflight.pop(net_id, None)
        response = call.box[0]
        if "error" in response:
            err = response["error"]
            raise McpMqttError(f"erreur {err.get('code')} : {err.get('message')}")
        return response.get("result")

    def cancel_request(self, session_id: str, local_req_id: Any) -> int:
        """Annule une requête en cours d'une session locale et propage notifications/cancelled."""
        to_cancel: list[tuple[_SharedRemoteSession, int, _InflightCall]] = []
        with self._lock:
            for sess in self._sessions.values():
                for net_id, call in list(sess.inflight.items()):
                    if call.session_id == session_id and call.local_req_id == local_req_id:
                        sess.inflight.pop(net_id, None)
                        to_cancel.append((sess, net_id, call))
        for sess, net_id, call in to_cancel:
            if not sess.closed:
                self._send_json(
                    sess.rpc,
                    {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": net_id}},
                )
            call.box.append({"error": {"code": -32800, "message": "requête annulée"}})
            call.event.set()
        return len(to_cancel)

    def cancel_session(self, session_id: str) -> int:
        """Nettoie toutes les requêtes en vol d'une session locale déconnectée."""
        to_cancel: list[tuple[_SharedRemoteSession, int, _InflightCall]] = []
        with self._lock:
            for sess in self._sessions.values():
                for net_id, call in list(sess.inflight.items()):
                    if call.session_id == session_id:
                        sess.inflight.pop(net_id, None)
                        to_cancel.append((sess, net_id, call))
        for sess, net_id, call in to_cancel:
            if not sess.closed:
                self._send_json(
                    sess.rpc,
                    {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": net_id}},
                )
            call.box.append({"error": {"code": -32800, "message": "session locale fermée"}})
            call.event.set()
        return len(to_cancel)

    def handle_mqtt_message(self, topic: str, payload: bytes) -> bool:
        """Traite un message entrant destiné au pool client. Retourne True s'il a été consommé."""
        with self._lock:
            pres_sessions = list(self._by_presence.get(topic, ()))
            rpc_sess = self._by_rpc.get(topic)

        if pres_sessions and not payload:
            for s in pres_sessions:
                self._close_session(s, "serveur déconnecté")
            return False  # laisser aussi Directory mettre à jour sa table

        if rpc_sess is None:
            return False
        if len(payload) > MAX_MESSAGE_BYTES:
            return True
        message = decode_payload(payload)
        if not isinstance(message, dict):
            return True
        if not self._is_mqtt5() and self._echo.is_self_echo("client", topic, payload, message):
            return True
        if message.get("method") == "notifications/disconnected":
            self._close_session(rpc_sess, "serveur déconnecté")
            return True
        if "method" in message and "id" in message:
            if message["method"] == "ping":
                self._send_json(rpc_sess.rpc, {"jsonrpc": "2.0", "id": message["id"], "result": {}})
            else:
                self._send_json(
                    rpc_sess.rpc,
                    error_response(message["id"], METHOD_NOT_FOUND, "non supporté"),
                )
            return True
        net_id = message.get("id")
        if not isinstance(net_id, int):
            return True
        with self._lock:
            call = rpc_sess.inflight.get(net_id)
        if call is not None:
            call.box.append(message)
            call.event.set()
        return True

    def _close_session(self, sess: _SharedRemoteSession, reason: str) -> None:
        with self._lock:
            if sess.closed:
                return
            sess.closed = True
            self._sessions.pop((sess.server_id, sess.server_name), None)
            self._by_rpc.pop(sess.rpc, None)
            ptopic = mcp_presence_topic(sess.server_id, sess.server_name)
            if ptopic in self._by_presence:
                self._by_presence[ptopic] = [s for s in self._by_presence[ptopic] if s is not sess]
                if not self._by_presence[ptopic]:
                    self._by_presence.pop(ptopic, None)
            pending = list(sess.inflight.values())
            sess.inflight.clear()
        for call in pending:
            call.box.append({"error": {"code": -32000, "message": reason}})
            call.event.set()

    def close_all(self, notify_broker: bool = True) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        if notify_broker and sessions:
            self._send_json(client_presence_topic(self.hub_client_id), DISCONNECTED)
        for sess in sessions:
            self._close_session(sess, "hub arrêté")

    def on_broker_disconnected(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for sess in sessions:
            self._close_session(sess, "connexion broker perdue")


# =========================================================================
# Multiplexeur de serveurs MCP entrants sur la connexion unique (Q1 + §6.1 E8d)
# =========================================================================
class _IncomingSession:
    def __init__(self, client_id: str, server_name: str) -> None:
        self.client_id = client_id
        self.server_name = server_name
        self.handler: SessionHandler | None = None
        self.queue: queue.Queue = queue.Queue(maxsize=SESSION_QUEUE_MAX)
        self.last_activity = time.monotonic()
        self.closed = threading.Event()
        self.thread: threading.Thread | None = None


@dataclass
class _RegisteredServer:
    server_name: str
    description: str
    meta: dict[str, Any]
    factory: HandlerFactory
    max_sessions: int = DEFAULT_MAX_SESSIONS
    is_primary: bool = False  # True uniquement pour agents/<host>/hub (couvert par LWT)


class HubMcpServerMux:
    """Héberge agents/<host>/hub et les serveurs exportés E8d sur l'unique connexion du hub."""

    def __init__(
        self,
        hub_id: str,
        publish_fn: Callable[[str, bytes, int, bool, list[tuple[str, str]], int | None], None],
        subscribe_fn: Callable[[list[tuple[str, bool]]], None],
        unsubscribe_fn: Callable[[list[str]], None],
        is_mqtt5_fn: Callable[[], bool],
        echo_filter: EchoFilter,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    ) -> None:
        self.hub_id = hub_id
        self._publish_fn = publish_fn
        self._subscribe_fn = subscribe_fn
        self._unsubscribe_fn = unsubscribe_fn
        self._is_mqtt5 = is_mqtt5_fn
        self._echo = echo_filter
        self._idle_timeout = idle_timeout
        self._lock = threading.RLock()
        self._servers: dict[str, _RegisteredServer] = {}
        self._sessions: dict[tuple[str, str], _IncomingSession] = {}  # (server_name, client_id)

    def register_server(
        self,
        server_name: str,
        description: str,
        factory: HandlerFactory,
        *,
        meta: dict[str, Any] | None = None,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        is_primary: bool = False,
    ) -> None:
        if not server_name or set(server_name) & {"+", "#"}:
            raise McpMqttError(f"server_name invalide : {server_name!r}")
        with self._lock:
            self._servers[server_name] = _RegisteredServer(
                server_name=server_name,
                description=description,
                meta=meta or {},
                factory=factory,
                max_sessions=max_sessions,
                is_primary=is_primary,
            )

    def _pub_props(self) -> list[tuple[str, str]]:
        return [
            ("MCP-COMPONENT-TYPE", COMPONENT_SERVER),
            ("MCP-MQTT-CLIENT-ID", self.hub_id),
        ]

    def _send_json(
        self,
        topic: str,
        payload: Any,
        *,
        retain: bool = False,
        expiry: int | None = None,
    ) -> None:
        raw = payload if isinstance(payload, bytes) else dumps(payload)
        if len(raw) > MAX_MESSAGE_BYTES and isinstance(payload, dict) and "id" in payload:
            raw = dumps(error_response(payload["id"], INTERNAL_ERROR, "réponse trop volumineuse"))
        if not self._is_mqtt5() and not retain:
            self._echo.note_sent(topic, raw)
        self._publish_fn(topic, raw, 1, retain, self._pub_props(), expiry)

    def publish_all_presences(self, subscribe_controls: bool = True) -> None:
        with self._lock:
            servers = list(self._servers.values())
        if subscribe_controls and servers:
            self._subscribe_fn([(control_topic(self.hub_id, s.server_name), False) for s in servers])
        for srv in servers:
            # En MQTT 3.1.1, seul le serveur primaire (hub/<host>) est publié ; les exportés
            # sont exposés en outils préfixés sur hub/<host> (§6.1).
            if not srv.is_primary and not self._is_mqtt5():
                continue
            online = {
                "jsonrpc": "2.0",
                "method": "notifications/server/online",
                "params": {
                    "server_name": srv.server_name,
                    "description": srv.description,
                    "meta": srv.meta,
                },
            }
            expiry = None if srv.is_primary else PRESENCE_EXPIRY_SEC
            self._send_json(
                mcp_presence_topic(self.hub_id, srv.server_name),
                online,
                retain=True,
                expiry=expiry,
            )

    def refresh_exported_presences(self) -> None:
        """Republie toutes les 60 s les présences exportées avec Message Expiry = 120 s (MQTT 5)."""
        if not self._is_mqtt5():
            return
        with self._lock:
            exported = [s for s in self._servers.values() if not s.is_primary]
        for srv in exported:
            online = {
                "jsonrpc": "2.0",
                "method": "notifications/server/online",
                "params": {
                    "server_name": srv.server_name,
                    "description": srv.description,
                    "meta": srv.meta,
                },
            }
            self._send_json(
                mcp_presence_topic(self.hub_id, srv.server_name),
                online,
                retain=True,
                expiry=PRESENCE_EXPIRY_SEC,
            )

    def handle_mqtt_message(self, topic: str, payload: bytes, props: Properties | None) -> bool:
        if len(payload) > MAX_MESSAGE_BYTES:
            return False
        ctrl_prefix = f"$mcp-server/{self.hub_id}/"
        if topic.startswith(ctrl_prefix):
            server_name = topic[len(ctrl_prefix) :]
            message = decode_payload(payload)
            client_id = user_properties(props).get("MCP-MQTT-CLIENT-ID", "")
            if not client_id and isinstance(message, dict):
                # Repli MQTT 3.1.1 via params._meta.mqtt_client_id
                meta = (message.get("params") or {}).get("_meta")
                if isinstance(meta, dict):
                    client_id = str(meta.get("mqtt_client_id", ""))
            self._on_control(server_name, client_id, message)
            return True

        if topic.startswith("$mcp-rpc/"):
            parts = topic.split("/", 3)
            if len(parts) == 4 and parts[2] == self.hub_id:
                client_id, server_name = parts[1], parts[3]
                message = decode_payload(payload)
                if not self._is_mqtt5() and self._echo.is_self_echo("server", topic, payload, message):
                    return True
                if isinstance(message, dict) and message.get("method") == "notifications/disconnected":
                    self._close_session(server_name, client_id)
                else:
                    self._enqueue(server_name, client_id, message)
                return True

        if topic.startswith("$mcp-client/presence/"):
            # Ne fermer la session que sur payload vide (LWT) ou notifications/disconnected
            # (un client emqx/mcp-python-sdk peut aussi publier notifications/client/online).
            if payload:
                msg_obj = decode_payload(payload)
                if not (isinstance(msg_obj, dict) and msg_obj.get("method") == "notifications/disconnected"):
                    return True
            client_id = topic.rsplit("/", 1)[1]
            with self._lock:
                keys = [k for k in self._sessions if k[1] == client_id]
            for sname, cid in keys:
                self._close_session(sname, cid)
            return bool(keys)

        return False

    def _on_control(self, server_name: str, client_id: str, message: Any) -> None:
        if not isinstance(message, dict) or message.get("method") != "initialize":
            return
        if not valid_component_id(client_id):
            log.warning("initialize sur %s sans MCP-MQTT-CLIENT-ID valide : ignoré", server_name)
            return
        with self._lock:
            srv = self._servers.get(server_name)
            if srv is None:
                return
            key = (server_name, client_id)
            sess = self._sessions.get(key)
            if sess is None:
                active_for_srv = sum(1 for s, _ in self._sessions if s == server_name)
                if active_for_srv >= srv.max_sessions:
                    sess = None
                else:
                    sess = _IncomingSession(client_id, server_name)
                    self._sessions[key] = sess
        reply_topic = rpc_topic(client_id, self.hub_id, server_name)
        if sess is None:
            self._send_json(reply_topic, error_response(message.get("id"), -32000, "trop de sessions"))
            return
        if sess.thread is None:
            self._subscribe_fn([
                (client_presence_topic(client_id), False),
                (client_capability_topic(client_id), False),
                (reply_topic, True),
            ])
            sess.thread = threading.Thread(
                target=self._run_session,
                args=(srv, sess),
                daemon=True,
                name=f"hub-mcp-{client_id}",
            )
            sess.thread.start()
        self._enqueue(server_name, client_id, message)

    def _enqueue(self, server_name: str, client_id: str, message: Any) -> None:
        with self._lock:
            sess = self._sessions.get((server_name, client_id))
        if sess is None or not isinstance(message, (dict, list)):
            return
        sess.last_activity = time.monotonic()
        items = message if isinstance(message, list) else [message]
        for item in items:
            try:
                sess.queue.put_nowait(item)
            except queue.Full:
                if isinstance(item, dict) and "id" in item:
                    self._send_json(
                        rpc_topic(client_id, self.hub_id, server_name),
                        error_response(item["id"], -32000, "serveur saturé"),
                    )

    def _run_session(self, srv: _RegisteredServer, sess: _IncomingSession) -> None:
        reply_topic = rpc_topic(sess.client_id, self.hub_id, sess.server_name)
        try:
            sess.handler = srv.factory(sess.client_id, lambda m: self._send_json(reply_topic, m))
        except Exception as exc:  # noqa: BLE001
            log.error("hub serveur %s : démarrage session impossible : %s", srv.server_name, exc)
            first = sess.queue.get()
            if isinstance(first, dict) and "id" in first:
                self._send_json(reply_topic, error_response(first["id"], INTERNAL_ERROR, f"démarrage impossible : {exc}"))
            self._close_session(sess.server_name, sess.client_id)
            return
        while not sess.closed.is_set():
            try:
                item = sess.queue.get(timeout=1)
            except queue.Empty:
                continue
            if item is _STOP:
                break
            try:
                sess.handler.on_message(item)
            except Exception:  # noqa: BLE001
                log.exception("hub serveur %s : erreur session %s", srv.server_name, sess.client_id)
        sess.handler.close()

    def _close_session(self, server_name: str, client_id: str) -> None:
        with self._lock:
            sess = self._sessions.pop((server_name, client_id), None)
        if sess is None:
            return
        sess.closed.set()
        try:
            sess.queue.put_nowait(_STOP)
        except queue.Full:
            pass
        self._unsubscribe_fn([
            client_presence_topic(client_id),
            client_capability_topic(client_id),
            rpc_topic(client_id, self.hub_id, server_name),
        ])

    def sweep_idle(self) -> None:
        now = time.monotonic()
        with self._lock:
            idle = [k for k, s in self._sessions.items() if now - s.last_activity > self._idle_timeout]
        for sname, cid in idle:
            self._send_json(rpc_topic(cid, self.hub_id, sname), DISCONNECTED)
            self._close_session(sname, cid)

    def close_all(self, clear_presences: bool = True) -> None:
        with self._lock:
            keys = list(self._sessions.keys())
            servers = list(self._servers.values())
        for sname, cid in keys:
            if clear_presences:
                self._send_json(rpc_topic(cid, self.hub_id, sname), DISCONNECTED)
            self._close_session(sname, cid)
        if clear_presences:
            for srv in servers:
                if srv.is_primary or self._is_mqtt5():
                    self._send_json(mcp_presence_topic(self.hub_id, srv.server_name), b"", retain=True)


# =========================================================================
# Vue par agent local (compatible avec tools.build_agent_tools)
# =========================================================================
class _LocalAgentState:
    def __init__(self, session_id: str, me: Address, description: str, inbox_list: list[str]) -> None:
        self.session_id = session_id
        self.me = me
        self.description = description
        self.status_text = "en ligne"
        self.started_at = _now_iso()
        self.inbox_topics = inbox_list
        self.inbox: deque[dict[str, Any]] = deque(maxlen=INBOX_MAX)
        self.seen_ids: deque[str] = deque(maxlen=SEEN_IDS_MAX)
        self.lock = threading.RLock()
        self.cv = threading.Condition(self.lock)


class _SessionMcpAdapter:
    """Adapte SharedMcpClientPool à l'interface attendue par tools.build_agent_tools."""

    def __init__(self, pool: SharedMcpClientPool, session_id: str) -> None:
        self._pool = pool
        self._session_id = session_id
        self._local_seq = itertools.count(1)

    def session(self, server_id: str, server_name: str) -> _BoundSession:
        return _BoundSession(self._pool, self._session_id, server_id, server_name, self._local_seq)


class _BoundSession:
    def __init__(
        self,
        pool: SharedMcpClientPool,
        session_id: str,
        server_id: str,
        server_name: str,
        local_seq: itertools.count,
    ) -> None:
        self._pool = pool
        self._session_id = session_id
        self.server_id = server_id
        self.server_name = server_name
        self._local_seq = local_seq

    def request(self, method: str, params: dict | None = None, timeout: float | None = None) -> Any:
        return self._pool.request(
            session_id=self._session_id,
            local_req_id=next(self._local_seq),
            server_id=self.server_id,
            server_name=self.server_name,
            method=method,
            params=params,
            timeout=timeout,
        )


class LocalAgentView:
    """Facade par session locale exposant l'API d'AgentBus sur la connexion unique du Hub."""

    def __init__(self, hub: MachineHub, state: _LocalAgentState) -> None:
        self._hub = hub
        self._state = state
        self.me = state.me

    def status(self) -> dict[str, Any]:
        st = self._hub.status()
        with self._state.lock:
            unread = len(self._state.inbox)
        return {
            **st,
            "address": str(self.me),
            "unread_messages": unread,
            "inbox_topics": list(self._state.inbox_topics),
        }

    def list_agents(self) -> list[dict[str, Any]]:
        return self._hub.list_agents(me=str(self.me))

    def send(
        self,
        to: str,
        text: str,
        thread: str | None = None,
        reply_to: str | None = None,
        data: Any = None,
    ) -> dict[str, Any]:
        return self._hub.send_from(self._state, to=to, text=text, thread=thread, reply_to=reply_to, data=data)

    def find_message(self, message_id: str) -> dict[str, Any] | None:
        with self._state.lock:
            for m in self._state.inbox:
                if m.get("id") == message_id:
                    return dict(m)
        return None

    def read_inbox(self, wait_seconds: float = 0, limit: int = 20, peek: bool = False) -> list[dict[str, Any]]:
        deadline = time.monotonic() + max(0.0, wait_seconds)
        with self._state.cv:
            while not self._state.inbox:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._state.cv.wait(rem)
            items = list(self._state.inbox)[: max(1, limit)]
            if not peek:
                for _ in range(len(items)):
                    self._state.inbox.popleft()
            return items

    def set_status(self, status: str) -> None:
        with self._state.lock:
            self._state.status_text = status[:200]
        self._hub.publish_local_agent_presence(self._state)

    def collect(
        self,
        filters: list[str],
        seconds: float,
        max_messages: int = 100,
        publish: tuple[str, str, int, bool] | None = None,
    ) -> list[dict[str, Any]]:
        return self._hub.collect(filters, seconds, max_messages, publish=publish)

    def publish(self, topic: str, payload: str, qos: int = 0, retain: bool = False) -> dict[str, Any]:
        return self._hub.publish_user(topic, payload, qos=qos, retain=retain)

    def audit_device_command(
        self,
        *,
        device_id: str,
        protocol: str,
        action: str,
        allowed: bool,
        status: str,
        detail: str = "",
    ) -> None:
        self._hub.audit.record(
            caller=str(self.me),
            server_name=f"device:{protocol}:{device_id}",
            tool=action or "set",
            allowed=allowed,
            status=status,
            detail=detail,
        )

    def deliver_local(self, data: dict[str, Any]) -> str:
        return self._hub.deliver_to_agent(self._state, data)


# =========================================================================
# MachineHub — démon unique par machine (1 seule connexion MQTT)
# =========================================================================
class MachineHub:
    """Démon unique par machine portant LA seule connexion MQTT du poste."""

    def __init__(
        self,
        config: BusConfig,
        exported_servers: list[ExportedServer] | None = None,
        audit_logger: AuditLogger | None = None,
        *,
        allow_experimental_export: bool = False,
    ) -> None:
        if exported_servers and not allow_experimental_export:
            raise ConfigError(
                "export de serveurs MCP prévu dans une phase ultérieure "
                "(désactivé par défaut ; voir docs/architecture-export-mcp.md)"
            )
        self.config = config
        self.host = config.me.host
        self.hub_id = config.hub_id
        self.hub_server_name = f"agents/{self.host}/hub"
        self.audit = audit_logger or AuditLogger(config.audit_log)
        self._exported_specs = list(exported_servers or [])
        self._protocol = mqtt.MQTTv311 if config.mqtt_protocol == "3.1.1" else mqtt.MQTTv5
        self._ever_connected = False
        self._fell_back_311 = False
        self._lock = threading.RLock()
        self._connected = threading.Event()
        self._stopping = threading.Event()
        self._last_error: str | None = None
        self._account = sanitize_segment(config.username or "anonymous")
        self._echo = EchoFilter()
        self._local_agents: dict[str, _LocalAgentState] = {}
        self._presence: dict[str, dict[str, Any]] = {}
        self._watches: list[tuple[str, Callable[[mqtt.MQTTMessage], None]]] = []
        self._collectors: list[_Collector] = []
        self._sub_refs: dict[str, int] = {}
        self._sub_nolocal: dict[str, bool] = {}

        self._client = self._build_client(self._protocol)
        self.directory = Directory(self, config.clients_topic)

        self.mcp_pool = SharedMcpClientPool(
            hub_client_id=self.hub_id,
            publish_fn=self._raw_publish,
            subscribe_fn=self._subscribe_many,
            unsubscribe_fn=self._unsubscribe_many,
            is_mqtt5_fn=self.is_mqtt5,
            echo_filter=self._echo,
        )
        self.server_mux = HubMcpServerMux(
            hub_id=self.hub_id,
            publish_fn=self._raw_publish_with_expiry,
            subscribe_fn=self._subscribe_many,
            unsubscribe_fn=self._unsubscribe_many,
            is_mqtt5_fn=self.is_mqtt5,
            echo_filter=self._echo,
        )
        self._register_hub_servers()

    def is_mqtt5(self) -> bool:
        return self._protocol == mqtt.MQTTv5

    # ------------------------------------------------------------ setup MQTT
    def _build_client(self, protocol: int) -> mqtt.Client:
        client = build_tls_client(self.config, self.hub_id, protocol=protocol)
        # LWT unique = présence du serveur agents/<host>/hub (vide et retenu, Q1 / D1)
        client.will_set(mcp_presence_topic(self.hub_id, self.hub_server_name), b"", qos=1, retain=True)
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_message = self._on_message
        return client

    def _register_hub_servers(self) -> None:
        meta = {
            "hub": self.host,
            "implementation": "mqtt-agent-bus/hub",
            "version": __version__,
        }
        self.server_mux.register_server(
            self.hub_server_name,
            f"Hub MQTT de la machine {self.host}",
            self._make_hub_handler,
            meta=meta,
            is_primary=True,
        )
        for spec in self._exported_specs:
            self.server_mux.register_server(
                spec.server_name,
                spec.description or f"Serveur MCP exporté {spec.name} ({self.host})",
                self._make_exported_factory(spec),
                meta={"hub": self.host, "exported": spec.name, "allow_write": spec.allow_write},
                max_sessions=spec.max_sessions,
                is_primary=False,
            )

    def _make_hub_handler(self, caller: str, send: Callable[[dict], None]) -> SessionHandler:
        def hub_status() -> dict[str, Any]:
            return self.status()

        def local_agents() -> dict[str, Any]:
            with self._lock:
                agents = [
                    {"address": str(s.me), "status": s.status_text, "description": s.description}
                    for s in self._local_agents.values()
                ]
            return {"host": self.host, "agents": agents}

        def send_message(to_agent: str, text: str, thread: str | None = None) -> dict[str, Any]:
            if not text:
                raise ToolError("texte vide")
            with self._lock:
                targets = [
                    s
                    for s in self._local_agents.values()
                    if to_agent in {str(s.me), f"{s.me.kind}@{s.me.host}", s.me.kind, "*"}
                ]
            if not targets:
                raise ToolError(f"aucun agent local correspondant à {to_agent!r} sur {self.host}")
            ids = []
            for st in targets:
                ids.append(
                    self.deliver_to_agent(
                        st,
                        {
                            "from": f"mcp:{caller}",
                            "to": str(st.me),
                            "text": text[:MAX_TEXT_LEN],
                            "thread": thread,
                            "verified": False,
                            "sender_account": None,
                        },
                    )
                )
            return {"delivered": len(ids), "ids": ids}

        s = {"type": "string"}
        tools = [
            Tool("hub_status", f"État du hub MQTT {self.host}.", schema(), hub_status, read_only=True),
            Tool("agents_list", f"Agents locaux connectés au hub {self.host}.", schema(), local_agents, read_only=True),
            Tool(
                "send_message",
                f"Dépose un message vers un agent local de {self.host} (ex. 'claude', 'antigravity', '*').",
                schema({"to_agent": s, "text": s, "thread": s}, ["to_agent", "text"]),
                send_message,
            ),
        ]
        dispatcher = McpDispatcher(
            f"hub:{self.host}",
            __version__,
            tools,
            instructions=f"Hub MCP over MQTT de {self.host}.",
        )
        return DispatcherHandler(dispatcher, send)

    def _make_exported_factory(self, spec: ExportedServer) -> HandlerFactory:
        def factory(caller: str, send: Callable[[dict], None]) -> SessionHandler:
            return AuditFilteredHandler(
                spec=spec,
                caller=caller,
                inner_factory=lambda inner_send: SubprocessHandler(spec, caller, inner_send),
                send=send,
                audit=self.audit,
            )

        return factory

    # ------------------------------------------------------------ interface Directory
    def add_watch(self, topic_filter: str, callback: Callable[[mqtt.MQTTMessage], None]) -> None:
        validate_topic_filter(topic_filter)
        with self._lock:
            self._watches.append((topic_filter, callback))
        self._subscribe_many([(topic_filter, False)])

    def mark_host_offline(self, host: str) -> None:
        """Règle Q1 : présence hub/<host> vide ⇒ tous les agents de cette machine hors ligne."""
        with self._lock:
            stale = [k for k, v in self._presence.items() if v.get("host") == host]
            for k in stale:
                self._presence.pop(k, None)

    # ------------------------------------------------------------ cycle de vie
    def start(self) -> None:
        self._subscribe_many([(presence_filter(self.config.prefix), False)])
        if self.is_mqtt5():
            meta = {"hub": self.host, "implementation": "mqtt-agent-bus/hub", "version": __version__}
            props = connect_properties(
                0, [("MCP-COMPONENT-TYPE", COMPONENT_SERVER), ("MCP-META", json.dumps(meta))]
            )
            self._client.connect_async(
                self.config.host,
                self.config.port,
                keepalive=self.config.keepalive,
                clean_start=True,
                properties=props,
            )
        else:
            self._client.connect_async(
                self.config.host,
                self.config.port,
                keepalive=self.config.keepalive,
            )
        self._client.loop_start()
        threading.Thread(target=self._maintenance_loop, daemon=True, name="hub-maint").start()

    def wait_connected(self, timeout: float = 10.0) -> bool:
        return self._connected.wait(timeout)

    def stop(self) -> None:
        self._stopping.set()
        if self._connected.is_set():
            self.mcp_pool.close_all(notify_broker=True)
            with self._lock:
                locals_copy = list(self._local_agents.values())
            for st in locals_copy:
                self._raw_publish(presence_topic(self.config.prefix, st.me), b"", 1, True, [])
            self.server_mux.close_all(clear_presences=True)
            time.sleep(0.2)
        else:
            self.mcp_pool.close_all(notify_broker=False)
            self.server_mux.close_all(clear_presences=False)
        self._client.disconnect()
        self._client.loop_stop()

    def _maintenance_loop(self) -> None:
        last_refresh = time.monotonic()
        while not self._stopping.wait(10):
            self.server_mux.sweep_idle()
            if self._connected.is_set() and time.monotonic() - last_refresh >= PRESENCE_REFRESH_SEC:
                last_refresh = time.monotonic()
                self.server_mux.refresh_exported_presences()
                with self._lock:
                    agents = list(self._local_agents.values())
                for st in agents:
                    self.publish_local_agent_presence(st)

    # ------------------------------------------------------------ publish/subscribe
    def _raw_publish(
        self,
        topic: str,
        payload: bytes,
        qos: int,
        retain: bool,
        user_props: list[tuple[str, str]],
    ) -> None:
        self._raw_publish_with_expiry(topic, payload, qos, retain, user_props, None)

    def _raw_publish_with_expiry(
        self,
        topic: str,
        payload: bytes,
        qos: int,
        retain: bool,
        user_props: list[tuple[str, str]],
        expiry: int | None,
    ) -> None:
        if self.is_mqtt5():
            fields: dict[str, Any] = {}
            if expiry is not None:
                fields["MessageExpiryInterval"] = expiry
            props = make_properties(PacketTypes.PUBLISH, user_props, **fields) if (user_props or fields) else None
            self._client.publish(topic, payload, qos=qos, retain=retain, properties=props)
        else:
            self._client.publish(topic, payload, qos=qos, retain=retain)

    def _subscribe_many(self, items: list[tuple[str, bool]]) -> None:
        to_sub: list[tuple[str, bool]] = []
        with self._lock:
            for topic, no_local in items:
                prev = self._sub_refs.get(topic, 0)
                self._sub_refs[topic] = prev + 1
                self._sub_nolocal[topic] = self._sub_nolocal.get(topic, False) or no_local
                if prev == 0 and self._connected.is_set():
                    to_sub.append((topic, self._sub_nolocal[topic]))
        if to_sub:
            self._do_subscribe(to_sub)

    def _unsubscribe_many(self, topics: list[str]) -> None:
        to_unsub: list[str] = []
        with self._lock:
            for topic in topics:
                prev = self._sub_refs.get(topic, 0)
                if prev <= 1:
                    self._sub_refs.pop(topic, None)
                    self._sub_nolocal.pop(topic, None)
                    if prev == 1 and self._connected.is_set():
                        to_unsub.append(topic)
                else:
                    self._sub_refs[topic] = prev - 1
        if to_unsub:
            self._client.unsubscribe(to_unsub)

    def _do_subscribe(self, items: list[tuple[str, bool]]) -> None:
        if self.is_mqtt5():
            self._client.subscribe([(t, SubscribeOptions(qos=1, noLocal=nl)) for t, nl in items])
        else:
            self._client.subscribe([(t, 1) for t, _ in items])

    # ------------------------------------------------------------ callbacks paho
    def _should_fallback_to_311(self, reason_code: Any) -> bool:
        """Bascule 5 -> 3.1.1 uniquement sur vrai refus de version protocole (S1 : 132 ou 1)."""
        if (
            self.config.mqtt_protocol != "auto"
            or self._protocol != mqtt.MQTTv5
            or self._ever_connected
            or self._fell_back_311
            or self._stopping.is_set()
        ):
            return False
        val = getattr(reason_code, "value", None)
        if val is None and isinstance(reason_code, int):
            val = reason_code
        return val in (1, 132)

    def _trigger_fallback_to_311(self, reason: Any) -> None:
        with self._lock:
            if self._fell_back_311 or self._stopping.is_set():
                return
            self._fell_back_311 = True
        log.warning(
            "hub %s : MQTT 5 refusé par le broker (%s), bascule automatique vers MQTT 3.1.1",
            self.hub_id,
            reason,
        )

        def _switch() -> None:
            old_client = self._client
            try:
                old_client.disconnect()
                old_client.loop_stop()
            except Exception as exc:  # noqa: BLE001
                log.debug("hub %s : arrêt client MQTT 5 lors de la bascule 3.1.1 : %s", self.hub_id, exc)
            if self._stopping.is_set():
                return
            self._protocol = mqtt.MQTTv311
            new_client = self._build_client(mqtt.MQTTv311)
            self._client = new_client
            new_client.connect_async(
                self.config.host,
                self.config.port,
                keepalive=self.config.keepalive,
            )
            new_client.loop_start()

        threading.Thread(target=_switch, daemon=True, name="hub-mqtt311-fallback").start()

    def _on_connect(self, _client, _userdata, _flags, reason_code, _props) -> None:
        if hasattr(reason_code, "is_failure") and reason_code.is_failure:
            self._last_error = f"connexion refusée par le broker : {reason_code}"
            log.error("hub %s : %s", self.hub_id, self._last_error)
            if self._should_fallback_to_311(reason_code):
                self._trigger_fallback_to_311(reason_code)
            return
        self._ever_connected = True
        self._last_error = None
        self._connected.set()
        with self._lock:
            all_subs = [(t, self._sub_nolocal.get(t, False)) for t in self._sub_refs]
            locals_copy = list(self._local_agents.values())
        if all_subs:
            self._do_subscribe(all_subs)
        self.server_mux.publish_all_presences(subscribe_controls=True)
        for st in locals_copy:
            self.publish_local_agent_presence(st)
        log.info(
            "hub %s connecté à %s:%s (MQTT %s, 1 seule connexion pour %d agent(s) local(aux))",
            self.hub_id,
            self.config.host,
            self.config.port,
            "5.0" if self.is_mqtt5() else "3.1.1",
            len(locals_copy),
        )

    def _on_disconnect(self, _client, _userdata, _flags, reason_code, _props) -> None:
        self._connected.clear()
        self.mcp_pool.on_broker_disconnected()
        if not self._stopping.is_set():
            self._last_error = f"déconnecté : {reason_code}"
            log.warning("hub %s déconnecté : %s", self.hub_id, reason_code)

    def _on_message(self, _client, _userdata, msg: mqtt.MQTTMessage) -> None:
        try:
            self._dispatch_mqtt(msg)
        except Exception:  # noqa: BLE001
            log.exception("hub %s : erreur sur %s", self.hub_id, msg.topic)

    def _dispatch_mqtt(self, msg: mqtt.MQTTMessage) -> None:
        topic = msg.topic
        # 1. Pool client MCP over MQTT (réponses sur $mcp-rpc/{hub_id}/...)
        if self.mcp_pool.handle_mqtt_message(topic, msg.payload):
            return
        # 2. Serveurs MCP hébergés (hub/<host> et serveurs exportés E8d)
        if self.server_mux.handle_mqtt_message(topic, msg.payload, getattr(msg, "properties", None)):
            return
        # 3. Présence des agents
        pres_prefix = f"{self.config.prefix}/presence/"
        if topic.startswith(pres_prefix):
            self._on_agent_presence(topic[len(pres_prefix) :], msg.payload)
            return
        # 4. Messages destinés aux agents locaux
        msg_prefix = f"{self.config.prefix}/msg/"
        if topic.startswith(msg_prefix):
            self._on_agent_message(msg)
            return
        # 5. Watches permanents (Directory, etc.) & collecteurs temporaires
        with self._lock:
            watches = list(self._watches)
            collectors = list(self._collectors)
        for filt, cb in watches:
            if mqtt.topic_matches_sub(filt, topic):
                cb(msg)
        for col in collectors:
            col.offer(msg)

    # ------------------------------------------------------------ agents locaux
    def register_local_agent(
        self, kind: str, instance: str | None = None, description: str = ""
    ) -> tuple[str, LocalAgentView, _SessionMcpAdapter]:
        session_id = secrets.token_hex(6)
        me = Address(
            kind=sanitize_segment(kind or "agent"),
            host=self.host,
            instance=sanitize_segment(instance or secrets.token_hex(3)),
        )
        topics = inbox_topics(self.config.prefix, me)
        st = _LocalAgentState(session_id, me, description, topics)
        with self._lock:
            self._local_agents[session_id] = st
        self._subscribe_many([(t, False) for t in topics])
        if self._connected.is_set():
            self.publish_local_agent_presence(st)
        view = LocalAgentView(self, st)
        adapter = _SessionMcpAdapter(self.mcp_pool, session_id)
        return session_id, view, adapter

    def unregister_local_agent(self, session_id: str) -> None:
        self.mcp_pool.cancel_session(session_id)
        with self._lock:
            st = self._local_agents.pop(session_id, None)
        if st is None:
            return
        self._unsubscribe_many(st.inbox_topics)
        if self._connected.is_set():
            self._raw_publish(presence_topic(self.config.prefix, st.me), b"", 1, True, [])
        with self._lock:
            self._presence.pop(f"{st.me.host}/{st.me.kind}/{st.me.instance}", None)

    def publish_local_agent_presence(self, st: _LocalAgentState) -> None:
        if not self._connected.is_set():
            return
        payload = {
            "address": str(st.me),
            "kind": st.me.kind,
            "host": st.me.host,
            "instance": st.me.instance,
            "persistent": False,
            "description": st.description,
            "status": st.status_text,
            "version": __version__,
            "started_at": st.started_at,
            "updated_at": _now_iso(),
            "hub_id": self.hub_id,
        }
        expiry = PRESENCE_EXPIRY_SEC if self.is_mqtt5() else None
        self._raw_publish_with_expiry(
            presence_topic(self.config.prefix, st.me),
            dumps(payload),
            1,
            True,
            [],
            expiry,
        )

    def _on_agent_presence(self, key: str, payload: bytes) -> None:
        with self._lock:
            if not payload:
                self._presence.pop(key, None)
                return
            data = decode_payload(payload)
            if isinstance(data, dict):
                self._presence[key] = data

    def _on_agent_message(self, msg: mqtt.MQTTMessage) -> None:
        data = decode_payload(msg.payload)
        if not isinstance(data, dict):
            return
        sender_acc = sender_account_from_topic(msg.topic)
        claimed_from = str(data.get("from", ""))
        claimed_host = claimed_from.split("@", 1)[1].split("/", 1)[0] if "@" in claimed_from else ""
        verified = bool(sender_acc and claimed_host and sender_acc == account_for_host(claimed_host))
        enriched = {
            **data,
            "verified": verified,
            "sender_account": sender_acc,
            "received_at": _now_iso(),
        }
        with self._lock:
            agents = list(self._local_agents.values())
        for st in agents:
            if str(st.me) == claimed_from:
                continue  # ne jamais se livrer son propre message
            if any(mqtt.topic_matches_sub(f, msg.topic) for f in st.inbox_topics):
                self.deliver_to_agent(st, enriched)

    def deliver_to_agent(self, st: _LocalAgentState, data: dict[str, Any]) -> str:
        msg_id = str(data.get("id") or uuid.uuid4().hex)
        entry = {**data, "id": msg_id}
        with st.cv:
            if msg_id in st.seen_ids:
                return msg_id
            st.seen_ids.append(msg_id)
            st.inbox.append(entry)
            st.cv.notify_all()
        return msg_id

    def send_from(
        self,
        st: _LocalAgentState,
        *,
        to: str,
        text: str,
        thread: str | None = None,
        reply_to: str | None = None,
        data: Any = None,
    ) -> dict[str, Any]:
        if not self._connected.is_set():
            raise BusError(f"hub {self.hub_id} non connecté au broker ({self._last_error or 'hors ligne'})")
        if len(text) > MAX_TEXT_LEN:
            raise BusError(f"message trop long (> {MAX_TEXT_LEN} caractères)")
        try:
            target = parse_address(to)
        except AddressError as exc:
            raise BusError(str(exc)) from exc
        if data is not None and len(dumps(data)) > MAX_DATA_LEN:
            raise BusError(f"champ data trop volumineux (> {MAX_DATA_LEN} octets)")
        msg_id = uuid.uuid4().hex
        thread_id = thread or msg_id
        payload = {
            "id": msg_id,
            "from": str(st.me),
            "to": str(target),
            "text": text,
            "thread": thread_id,
            "reply_to": reply_to,
            "data": data,
            "sent_at": _now_iso(),
        }
        topic = message_topic(self.config.prefix, target, self._account)
        expiry = MESSAGE_EXPIRY if self.is_mqtt5() else None
        self._raw_publish_with_expiry(topic, dumps(payload), 1, False, [], expiry)
        return {"id": msg_id, "thread": thread_id, "to": str(target)}

    def list_agents(self, me: str = "") -> list[dict[str, Any]]:
        with self._lock:
            items = [
                {**dict(v), "is_me": v.get("address") == me}
                for v in self._presence.values()
            ]
        return sorted(items, key=lambda a: str(a.get("address", "")))

    def collect(
        self,
        filters: list[str],
        seconds: float,
        max_messages: int = 100,
        publish: tuple[str, str, int, bool] | None = None,
    ) -> list[dict[str, Any]]:
        if not self._connected.is_set():
            raise BusError(f"hub {self.hub_id} non connecté au broker")
        for f in filters:
            validate_topic_filter(f)
        col = _Collector(tuple(filters), limit=max_messages)
        with self._lock:
            self._collectors.append(col)
        self._subscribe_many([(f, False) for f in filters])
        try:
            if publish is not None:
                time.sleep(0.15)
                topic, payload, qos, retain = publish
                self.publish_user(topic, payload, qos=qos, retain=retain)
            time.sleep(seconds)
        finally:
            with self._lock:
                if col in self._collectors:
                    self._collectors.remove(col)
            self._unsubscribe_many(filters)
        return col.messages

    def publish_user(self, topic: str, payload: str, qos: int = 0, retain: bool = False) -> dict[str, Any]:
        if not self._connected.is_set():
            raise BusError(f"hub {self.hub_id} non connecté au broker")
        validate_publish_topic(topic)
        self._raw_publish(topic, payload.encode("utf-8"), int(qos), bool(retain), [])
        return {"published": topic, "bytes": len(payload.encode("utf-8")), "retain": bool(retain)}

    def status(self) -> dict[str, Any]:
        with self._lock:
            local_count = len(self._local_agents)
            exported = [s.server_name for s in self._exported_specs]
        return {
            "hub_mode": True,
            "hub_id": self.hub_id,
            "host": self.host,
            "broker": f"mqtts://{self.config.host}:{self.config.port}",
            "mqtt_protocol": "5.0" if self.is_mqtt5() else "3.1.1",
            "fell_back_311": self._fell_back_311,
            "mqtt_connections": 1 if self._connected.is_set() else 0,
            "connected": self._connected.is_set(),
            "last_error": self._last_error,
            "local_agents": local_count,
            "exported_servers": exported,
            "discovery": self.directory.summary(),
        }
