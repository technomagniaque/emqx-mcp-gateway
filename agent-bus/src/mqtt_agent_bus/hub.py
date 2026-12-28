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
from .auth import AuthError, AuthProvider, E8eClientAuth, E8eClientLease
from .federation.certificats import Signataire
from .federation.deposer import Attendus
from .federation.depots import Depots, Nouvelle
from .federation.erreurs import ErreurFederation
from .federation.lancement import preparer_signes
from .federation.signes import Signes
from .signature_ordres import SignataireMessages, VerificateurMessages, cn_du_certificat
from .config import BusConfig, ConfigError
from .directory import Directory
from .export_security import (
    ACCESS_DENIED,
    DEFAULT_AUDIT_LOG,
    AuditFilteredHandler,
    AuditLogger,
    AuditSink,
    ExportFilter,
)
from .gateway import ExportedServer, SubprocessHandler, create_backend_handler, validate_exported_server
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

MAX_D_AILLEURS = 10_000


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
# Pool partagé de sessions client MCP over MQTT (Complément 1 + M3 + E8e)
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
        self.auth_lock = threading.Lock()
        self.e8e_lease: E8eClientLease | None = None
        self.inflight: dict[int, _InflightCall] = {}
        # net_progress_token -> (session_id, local_progress_token)
        self.progress_routes: dict[str, tuple[str, Any]] = {}
        # Court-circuit local quand le hub appelle son propre serveur (server_id == hub_client_id)
        self.local_handler: SessionHandler | None = None
        self.local_queue: queue.Queue | None = None
        self.local_thread: threading.Thread | None = None


class SharedMcpClientPool:
    """Multiplexe plusieurs sessions locales vers un même serveur MCP distant
    sur la connexion MQTT unique du hub :
    - initialize envoyé une seule fois par serveur distant ;
    - remappage des id JSON-RPC (session_id, local_req_id) <-> net_id unique ;
    - routage des réponses et des notifications MCP (M3 : progressToken + */list_changed) ;
    - négociation E8e cert-challenge + preuve _meta.auth par requête côté client ;
    - propagation de notifications/cancelled et nettoyage à la fermeture de session.
    """

    def __init__(
        self,
        hub_client_id: str,
        publish_fn: Callable[[str, bytes, int, bool, list[tuple[str, str]]], Any],
        subscribe_fn: Callable[[list[tuple[str, bool]]], None],
        unsubscribe_fn: Callable[[list[str]], None],
        is_mqtt5_fn: Callable[[], bool],
        echo_filter: EchoFilter,
        timeout: float = 30.0,
        client_auth: E8eClientAuth | None = None,
        local_server_opener: Callable[[str, str, Callable[[dict], None]], SessionHandler | None] | None = None,
    ) -> None:
        self.hub_client_id = hub_client_id
        self._publish_fn = publish_fn
        self._subscribe_fn = subscribe_fn
        self._unsubscribe_fn = unsubscribe_fn
        self._is_mqtt5 = is_mqtt5_fn
        self._echo = echo_filter
        self._timeout = timeout
        self._client_auth = client_auth
        self._local_server_opener = local_server_opener
        self._lock = threading.RLock()
        self._ids = itertools.count(1)
        self._sessions: dict[tuple[str, str], _SharedRemoteSession] = {}
        self._init_locks: dict[tuple[str, str], threading.Lock] = {}
        self._by_rpc: dict[str, _SharedRemoteSession] = {}
        self._by_capability: dict[str, _SharedRemoteSession] = {}
        self._by_presence: dict[str, list[_SharedRemoteSession]] = {}
        self._notif_sinks: dict[str, Callable[[dict[str, Any]], None]] = {}

    def register_notification_sink(
        self, session_id: str, callback: Callable[[dict[str, Any]], None]
    ) -> None:
        with self._lock:
            self._notif_sinks[session_id] = callback

    def unregister_notification_sink(self, session_id: str) -> None:
        with self._lock:
            self._notif_sinks.pop(session_id, None)

    def open_local_session(
        self, server_name: str, client_id: str, send: Callable[[dict], None]
    ) -> SessionHandler | None:
        """Ouvre une session locale en mémoire vers un serveur enregistré sur ce hub (auto-appel)."""
        with self._lock:
            srv = self._servers.get(server_name)
        if srv is None:
            return None
        return srv.factory(client_id, send)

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
            ctopic = server_capability_topic(server_id, server_name)
            self._by_capability[ctopic] = sess
            ptopic = mcp_presence_topic(server_id, server_name)
            self._by_presence.setdefault(ptopic, []).append(sess)
            return sess

    def _deliver(self, sess: _SharedRemoteSession, topic: str, payload: dict[str, Any]) -> None:
        if sess.local_queue is not None:
            try:
                sess.local_queue.put_nowait(payload)
            except queue.Full:
                raise McpMqttError("file locale du serveur saturée")
            return
        self._send_json(topic, payload)

    def _run_local_loopback(self, sess: _SharedRemoteSession) -> None:
        assert sess.local_queue is not None
        assert sess.local_handler is not None
        try:
            while not sess.closed:
                try:
                    item = sess.local_queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                if item is _STOP:
                    break
                try:
                    sess.local_handler.on_message(item)
                except Exception:  # noqa: BLE001
                    log.exception("auto-appel hub %s : erreur handler", sess.server_name)
        finally:
            try:
                sess.local_handler.close()
            except Exception:  # noqa: BLE001
                pass

    def ensure_initialized(self, server_id: str, server_name: str, timeout: float | None = None) -> _SharedRemoteSession:
        key = (server_id, server_name)
        with self._lock:
            init_lock = self._init_locks.setdefault(key, threading.Lock())
        with init_lock:
            sess = self._get_or_create(server_id, server_name)
            if sess.initialized and not sess.closed:
                return sess
            # Court-circuit local si le hub interroge son propre serveur (évite le blocage noLocal MQTT 5
            # et la collision sur $mcp-rpc/{hub_id}/{hub_id}/..., tout en passant par la même factory sécurisée).
            if server_id == self.hub_client_id and self._local_server_opener is not None:
                handler = self._local_server_opener(
                    server_name,
                    self.hub_client_id,
                    lambda msg, s=sess: self._handle_rpc_message(s, msg),
                )
                if handler is None:
                    self._close_session(sess, f"serveur local inconnu : {server_name}")
                    raise McpMqttError(f"serveur MCP local inconnu sur {self.hub_client_id} : {server_name!r}")
                sess.local_handler = handler
                sess.local_queue = queue.Queue(maxsize=SESSION_QUEUE_MAX)
                sess.local_thread = threading.Thread(
                    target=self._run_local_loopback,
                    args=(sess,),
                    daemon=True,
                    name=f"hub-self-{server_name}",
                )
                sess.local_thread.start()
            else:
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
                attach_proof=False,
            )
            sess.server_info = result or {}
            sess.initialized = True
            self._deliver(sess, sess.rpc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            return sess

    def _negotiate_e8e(
        self,
        sess: _SharedRemoteSession,
        *,
        auth_mode: str,
        hub_id: str,
        timeout: float,
    ) -> bool:
        if self._client_auth is None:
            return False
        with sess.auth_lock:
            if sess.e8e_lease is not None and not sess.e8e_lease.is_expired():
                return True
            if auth_mode in ("cert-challenge", "human-approval") and self._client_auth.can_cert_challenge:
                sess.e8e_lease = self._client_auth.negotiate_cert_challenge(
                    hub_id=hub_id,
                    server_name=sess.server_name,
                    rpc_call=lambda m, p: self._do_request(
                        sess,
                        session_id="__hub_auth__",
                        local_req_id=m,
                        method=m,
                        params=p,
                        timeout=timeout,
                        topic=sess.rpc,
                        attach_proof=False,
                    ),
                )
                return True
            if auth_mode == "token" and self._client_auth.can_token:
                sess.e8e_lease = self._client_auth.negotiate_token_lease(
                    hub_id=hub_id,
                    server_name=sess.server_name,
                    rpc_call=lambda m, p: self._do_request(
                        sess,
                        session_id="__hub_auth__",
                        local_req_id=m,
                        method=m,
                        params=p,
                        timeout=timeout,
                        topic=sess.rpc,
                        attach_proof=False,
                    ),
                    client_id=self.hub_client_id,
                )
                return True
            return False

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
        eff_timeout = timeout or self._timeout
        sess = self.ensure_initialized(server_id, server_name, timeout=eff_timeout)
        try:
            return self._do_request(
                sess,
                session_id=session_id,
                local_req_id=local_req_id,
                method=method,
                params=params or {},
                timeout=eff_timeout,
                topic=sess.rpc,
                attach_proof=True,
            )
        except McpMqttError as exc:
            if (
                exc.code == ACCESS_DENIED
                and isinstance(exc.data, dict)
                and exc.data.get("auth_required")
            ):
                # Invalider un éventuel bail expiré avant renégociation
                with sess.auth_lock:
                    if exc.data.get("reason") == "lease_expired":
                        sess.e8e_lease = None
                auth_mode = str(exc.data.get("auth_mode") or "")
                hub_id = str(exc.data.get("hub_id") or server_id)
                if self._negotiate_e8e(sess, auth_mode=auth_mode, hub_id=hub_id, timeout=eff_timeout):
                    return self._do_request(
                        sess,
                        session_id=session_id,
                        local_req_id=local_req_id,
                        method=method,
                        params=params or {},
                        timeout=eff_timeout,
                        topic=sess.rpc,
                        attach_proof=True,
                    )
            raise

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
        attach_proof: bool = True,
    ) -> Any:
        if sess.closed:
            raise McpMqttError("session MCP fermée")
        net_id = next(self._ids)
        call = _InflightCall(session_id=session_id, local_req_id=local_req_id, event=threading.Event())

        # M3 : remappage du progressToken vers un jeton réseau unique
        out_params = dict(params)
        net_progress_token: str | None = None
        raw_meta = out_params.get("_meta")
        if isinstance(raw_meta, dict) and "progressToken" in raw_meta:
            local_token = raw_meta["progressToken"]
            net_progress_token = f"pt_{net_id}_{secrets.token_hex(4)}"
            out_params["_meta"] = {**raw_meta, "progressToken": net_progress_token}

        # E8e : ajout de la preuve cryptographique par requête avec net_id exact
        if attach_proof and sess.e8e_lease is not None:
            out_params = E8eClientAuth.attach_request_proof(
                sess.e8e_lease,
                req_id=net_id,
                method=method,
                params=out_params,
            )

        with self._lock:
            if sess.closed:
                raise McpMqttError("session MCP fermée")
            sess.inflight[net_id] = call
            if net_progress_token is not None:
                sess.progress_routes[net_progress_token] = (session_id, raw_meta["progressToken"])  # type: ignore[index]

        self._deliver(sess, topic, {"jsonrpc": "2.0", "id": net_id, "method": method, "params": out_params})
        try:
            if not call.event.wait(timeout):
                self._deliver(
                    sess,
                    sess.rpc,
                    {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": net_id}},
                )
                raise McpMqttError(f"pas de réponse à {method} après {timeout:.0f}s")
        finally:
            with self._lock:
                sess.inflight.pop(net_id, None)
                if net_progress_token is not None:
                    sess.progress_routes.pop(net_progress_token, None)
        response = call.box[0]
        if "error" in response:
            err = response["error"]
            raise McpMqttError(
                f"erreur {err.get('code')} : {err.get('message')}",
                code=err.get("code"),
                data=err.get("data"),
            )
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
                self._deliver(
                    sess,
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
                for tok, (sid, _) in list(sess.progress_routes.items()):
                    if sid == session_id:
                        sess.progress_routes.pop(tok, None)
                for net_id, call in list(sess.inflight.items()):
                    if call.session_id == session_id:
                        sess.inflight.pop(net_id, None)
                        to_cancel.append((sess, net_id, call))
        for sess, net_id, call in to_cancel:
            if not sess.closed:
                self._deliver(
                    sess,
                    sess.rpc,
                    {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": net_id}},
                )
            call.box.append({"error": {"code": -32800, "message": "session locale fermée"}})
            call.event.set()
        return len(to_cancel)

    def _route_notification(self, sess: _SharedRemoteSession, message: dict[str, Any]) -> None:
        """M3 : route notifications/progress (remappage progressToken) et diffuse */list_changed."""
        method = str(message.get("method") or "")
        params = message.get("params")
        if method == "notifications/progress" and isinstance(params, dict):
            net_token = params.get("progressToken")
            if not isinstance(net_token, str):
                return
            with self._lock:
                route = sess.progress_routes.get(net_token)
                sink = self._notif_sinks.get(route[0]) if route is not None else None
            if route is not None and sink is not None:
                _sid, local_token = route
                rewritten = {
                    **message,
                    "params": {**params, "progressToken": local_token},
                }
                try:
                    sink(rewritten)
                except Exception:  # noqa: BLE001
                    log.debug("échec d'envoi notifications/progress vers %s", _sid)
            return

        if method.endswith("/list_changed") or method == "notifications/message":
            with self._lock:
                sinks = list(self._notif_sinks.values())
            for sink in sinks:
                try:
                    sink(dict(message))
                except Exception:  # noqa: BLE001
                    log.debug("échec diffusion notification %s", method)

    def _handle_rpc_message(self, rpc_sess: _SharedRemoteSession, message: dict[str, Any]) -> None:
        if message.get("method") == "notifications/disconnected":
            self._close_session(rpc_sess, "serveur déconnecté")
            return
        if "method" in message and "id" not in message:
            self._route_notification(rpc_sess, message)
            return
        if "method" in message and "id" in message:
            if message["method"] == "ping":
                self._deliver(rpc_sess, rpc_sess.rpc, {"jsonrpc": "2.0", "id": message["id"], "result": {}})
            else:
                self._deliver(
                    rpc_sess,
                    rpc_sess.rpc,
                    error_response(message["id"], METHOD_NOT_FOUND, "non supporté"),
                )
            return
        net_id = message.get("id")
        if not isinstance(net_id, int):
            return
        with self._lock:
            call = rpc_sess.inflight.get(net_id)
        if call is not None:
            call.box.append(message)
            call.event.set()

    def handle_mqtt_message(self, topic: str, payload: bytes) -> bool:
        """Traite un message entrant destiné au pool client. Retourne True s'il a été consommé."""
        with self._lock:
            pres_sessions = list(self._by_presence.get(topic, ()))
            cap_sess = self._by_capability.get(topic)
            rpc_sess = self._by_rpc.get(topic)

        if pres_sessions and not payload:
            for s in pres_sessions:
                self._close_session(s, "serveur déconnecté")
            return False  # laisser aussi Directory mettre à jour sa table

        if cap_sess is not None:
            if payload and len(payload) <= MAX_MESSAGE_BYTES:
                msg_cap = decode_payload(payload)
                if isinstance(msg_cap, dict) and "method" in msg_cap and "id" not in msg_cap:
                    self._route_notification(cap_sess, msg_cap)
            return True

        if rpc_sess is None:
            return False
        if len(payload) > MAX_MESSAGE_BYTES:
            return True
        message = decode_payload(payload)
        if not isinstance(message, dict):
            return True
        if not self._is_mqtt5() and self._echo.is_self_echo("client", topic, payload, message):
            return True
        self._handle_rpc_message(rpc_sess, message)
        return True

    def _close_session(self, sess: _SharedRemoteSession, reason: str) -> None:
        with self._lock:
            if sess.closed:
                return
            sess.closed = True
            self._sessions.pop((sess.server_id, sess.server_name), None)
            self._by_rpc.pop(sess.rpc, None)
            ctopic = server_capability_topic(sess.server_id, sess.server_name)
            if self._by_capability.get(ctopic) is sess:
                self._by_capability.pop(ctopic, None)
            ptopic = mcp_presence_topic(sess.server_id, sess.server_name)
            if ptopic in self._by_presence:
                self._by_presence[ptopic] = [s for s in self._by_presence[ptopic] if s is not sess]
                if not self._by_presence[ptopic]:
                    self._by_presence.pop(ptopic, None)
            sess.progress_routes.clear()
            local_q = sess.local_queue
            pending = list(sess.inflight.values())
            sess.inflight.clear()
        if local_q is not None:
            try:
                local_q.put_nowait(_STOP)
            except queue.Full:
                pass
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

    def open_local_session(
        self, server_name: str, client_id: str, send: Callable[[dict], None]
    ) -> SessionHandler | None:
        """Ouvre une session locale en mémoire vers un serveur enregistré sur ce hub (auto-appel)."""
        with self._lock:
            srv = self._servers.get(server_name)
        if srv is None:
            return None
        return srv.factory(client_id, send)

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
    ) -> Any:
        raw = payload if isinstance(payload, bytes) else dumps(payload)
        if len(raw) > MAX_MESSAGE_BYTES and isinstance(payload, dict) and "id" in payload:
            raw = dumps(error_response(payload["id"], INTERNAL_ERROR, "réponse trop volumineuse"))
        if not self._is_mqtt5() and not retain:
            self._echo.note_sent(topic, raw)
        return self._publish_fn(topic, raw, 1, retain, self._pub_props(), expiry)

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

    def close_all(self, clear_presences: bool = True) -> list[Any]:
        infos: list[Any] = []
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
                    info = self._send_json(
                        mcp_presence_topic(self.hub_id, srv.server_name), b"", retain=True
                    )
                    if info is not None:
                        infos.append(info)
        return infos


def _d_une_autre_zone(entree: dict[str, Any]) -> bool:
    return bool((entree.get("zone") or {}).get("verifiee"))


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
        self.lus: deque[dict[str, Any]] = deque(maxlen=INBOX_MAX)     # pour y répondre après les avoir lus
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
        zone: str | None = None,
        sujet: str | None = None,
    ) -> dict[str, Any]:
        if zone is None and sujet is None:
            return self._hub.send_from(self._state, to=to, text=text, thread=thread, reply_to=reply_to, data=data)
        if not zone or not sujet:
            raise BusError("vers une autre zone, « zone » et « sujet » sont tous deux obligatoires")
        return self._hub.send_to_zone(self._state, to=to, text=text, zone=zone, sujet=sujet, thread=thread, reply_to=reply_to, data=data)

    def find_message(self, message_id: str) -> dict[str, Any] | None:
        with self._state.lock:
            for m in [*self._state.inbox, *self._state.lus]:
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
                    self._state.lus.append(self._state.inbox.popleft())
        if not peek:
            for entree in items:
                self._hub.lu(entree)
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
        audit_logger: AuditSink | None = None,
    ) -> None:
        validated_exported = list(exported_servers or [])
        for spec in validated_exported:
            validate_exported_server(spec)
        self.config = config
        self.host = config.me.host
        self.hub_id = config.hub_id
        self.hub_server_name = f"agents/{self.host}/hub"
        self.audit = audit_logger or AuditSink(config.audit_log)
        self._exported_specs = validated_exported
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

        self._client_auth = E8eClientAuth(
            cert_file=config.cert_file,
            key_file=config.key_file,
        )
        # Signature des messages et reconnaissance des ordres du coordinateur (règle du 2026-12-09)
        self._signataire: SignataireMessages | None = None
        if config.cert_file and config.key_file:
            try:
                self._signataire = SignataireMessages(config.cert_file, config.key_file)
            except (OSError, ValueError, AuthError) as exc:
                log.warning("signature des messages désactivée : %s", exc)
        if not config.coordinateurs:
            log.warning("aucun coordinateur configuré (MQTT_AGENT_BUS_COORDINATEURS) : "
                        "aucun message ne sera reconnu comme un ordre")
        self._verificateur = VerificateurMessages(
            config.ca_file,
            config.coordinateurs,
            config.signataires_proprietaire,
            mon_cn=self._signataire.cn if self._signataire is not None else None,
            hote_local=self.host,
        )
        # Ordres du propriétaire vérifiés (coordinateur seulement), gardés pour le relais : id -> (message signé, expiration)
        self._en_panne = set[str]()                # tâches d'entretien
        self._depots = self._ouvrir_depots(config)
        self._signes = self._ouvrir_signes(config)
        self._attendus: Attendus | None = None     # documents signés qu'une commande vient de déposer
        self._un_depot = threading.Lock()
        # Messages d'autres zones : id -> connecteur, clé, déjà lu par un agent. En mémoire : après un arrêt, le connecteur les renvoie.
        self._d_ailleurs: dict[str, dict[str, Any]] = {}
        self._ordres_proprietaire: dict[str, tuple[dict[str, Any], float]] = {}
        self.server_mux = HubMcpServerMux(
            hub_id=self.hub_id,
            publish_fn=self._raw_publish_with_expiry,
            subscribe_fn=self._subscribe_many,
            unsubscribe_fn=self._unsubscribe_many,
            is_mqtt5_fn=self.is_mqtt5,
            echo_filter=self._echo,
        )
        self.mcp_pool = SharedMcpClientPool(
            hub_client_id=self.hub_id,
            publish_fn=self._raw_publish,
            subscribe_fn=self._subscribe_many,
            unsubscribe_fn=self._unsubscribe_many,
            is_mqtt5_fn=self.is_mqtt5,
            echo_filter=self._echo,
            client_auth=self._client_auth,
            local_server_opener=self.server_mux.open_local_session,
        )
        self._exported_auth_providers: dict[str, AuthProvider] = {}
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
            # A5 : un AuthProvider dédié et isolé par serveur exporté
            auth_provider = AuthProvider(
                hub_id=self.hub_id,
                server_name=spec.server_name,
                config=spec.auth,
                sensitive=spec.sensitive,
                audit_cb=self.audit.record,
            )
            self._exported_auth_providers[spec.server_name] = auth_provider
            self.server_mux.register_server(
                spec.server_name,
                spec.description or f"Serveur MCP exporté {spec.name} ({self.host})",
                self._make_exported_factory(spec, auth_provider),
                meta={
                    "hub": self.host,
                    "exported": spec.name,
                    "allow_write": spec.allow_write,
                    "sensitive": spec.sensitive,
                    "auth_mode": spec.auth.mode,
                },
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

    def _make_exported_factory(
        self, spec: ExportedServer, auth_provider: AuthProvider | None = None
    ) -> HandlerFactory:
        def factory(caller: str, send: Callable[[dict], None]) -> SessionHandler:
            return ExportFilter(
                spec=spec,
                caller=caller,
                inner_factory=lambda inner_send: create_backend_handler(spec, caller, inner_send, hub_id=self.hub_id),
                send=send,
                audit=self.audit,
                hub_id=self.hub_id,
                auth_provider=auth_provider,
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
        if self._depots is not None:
            self._subscribe_many([(f"federation/v1/refus/{self._depots.cn}", False)])
        if self._signes is not None:
            self._subscribe_many([(f"federation/v1/remise/{self._compte_federation}", False)])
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
            purge_infos: list[Any] = []
            for st in locals_copy:
                info = self._raw_publish(presence_topic(self.config.prefix, st.me), b"", 1, True, [])
                if info is not None:
                    purge_infos.append(info)
            purge_infos.extend(self.server_mux.close_all(clear_presences=True))
            # A1 : attendre la confirmation de publication des purges retenues avant disconnect
            for info in purge_infos:
                wait_fn = getattr(info, "wait_for_publish", None)
                if callable(wait_fn):
                    try:
                        wait_fn(timeout=2.0)
                    except Exception:  # noqa: BLE001
                        pass
        else:
            self.mcp_pool.close_all(notify_broker=False)
            self.server_mux.close_all(clear_presences=False)
        self._client.disconnect()
        self._client.loop_stop()
        if self._signes is not None:
            self._signes.fermer()

    def _maintenance_loop(self) -> None:
        last_refresh = time.monotonic()
        while not self._stopping.wait(10):
            self._entretenir("sessions MCP", self.server_mux.sweep_idle)
            self._entretenir("dépôts", self._suivre_depots)
            self._entretenir("signes de vie", self._suivre_signes)
            if self._connected.is_set() and time.monotonic() - last_refresh >= PRESENCE_REFRESH_SEC:
                last_refresh = time.monotonic()
                self._entretenir("présence des serveurs MCP", self.server_mux.refresh_exported_presences)
                with self._lock:
                    agents = list(self._local_agents.items())
                for nom, st in agents:
                    self._entretenir(f"présence de {nom}", lambda st=st: self.publish_local_agent_presence(st))

    def _entretenir(self, nom: str, tache: Callable[[], Any]) -> None:
        """Une tâche en panne (disque plein, base abîmée) n'emporte ni les autres, ni le fil qui les lance. Dit une fois à la panne, une fois au retour."""
        try:
            tache()
        except Exception:  # noqa: BLE001
            if nom not in self._en_panne:
                self._en_panne.add(nom)
                log.exception("hub %s : entretien, %s en panne", self.hub_id, nom)
        else:
            if nom in self._en_panne:
                self._en_panne.discard(nom)
                log.info("hub %s : entretien, %s rétabli", self.hub_id, nom)

    # ------------------------------------------------------------ publish/subscribe
    def _raw_publish(
        self,
        topic: str,
        payload: bytes,
        qos: int,
        retain: bool,
        user_props: list[tuple[str, str]],
    ) -> Any:
        return self._raw_publish_with_expiry(topic, payload, qos, retain, user_props, None)

    def _raw_publish_with_expiry(
        self,
        topic: str,
        payload: bytes,
        qos: int,
        retain: bool,
        user_props: list[tuple[str, str]],
        expiry: int | None,
    ) -> Any:
        if self.is_mqtt5():
            fields: dict[str, Any] = {}
            if expiry is not None:
                fields["MessageExpiryInterval"] = expiry
            props = make_properties(PacketTypes.PUBLISH, user_props, **fields) if (user_props or fields) else None
            return self._client.publish(topic, payload, qos=qos, retain=retain, properties=props)
        return self._client.publish(topic, payload, qos=qos, retain=retain)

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
            locals_copy = list(self._local_agents.items())
        if all_subs:
            self._do_subscribe(all_subs)
        self._entretenir("présence des serveurs MCP", lambda: self.server_mux.publish_all_presences(subscribe_controls=True))
        for nom, st in locals_copy:
            self._entretenir(f"présence de {nom}", lambda st=st: self.publish_local_agent_presence(st))
        self._entretenir("dépôts", lambda: self._suivre_depots(tous=True))
        self._entretenir("signes de vie", self._reprendre_signes)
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
        if (attendus := self._attendus) is not None and topic == f"federation/v1/refus/{self._compte_federation}":
            attendus.reponse(msg.payload.decode("utf-8", "replace"))
        if self._depots is not None and topic == f"federation/v1/refus/{self._depots.cn}":
            nouvelle = self._depots.reponse(msg.payload.decode("utf-8", "replace"))
            if nouvelle:
                self._prevenir(nouvelle)
            return
        if self._signes is not None and topic == f"federation/v1/remise/{self._compte_federation}":
            self._signes.recevoir(msg.payload.decode("utf-8", "replace"), datetime.now(timezone.utc))
            self._suivre_signes()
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
            "ordre": self._verificateur.verifier(data),
        }
        self._suivre_ordre(data, enriched["ordre"], claimed_from, sender_acc)
        enriched.pop("zone", None)                 # ce bloc ne vient jamais de l'expéditeur
        ailleurs = data["data"].get("federation") if isinstance(data.get("data"), dict) else None
        if isinstance(ailleurs, dict):
            connu = self._provenance(data, ailleurs, enriched["ordre"])
            if connu and connu["lu"]:              # ``pris`` s'est perdu en route
                self._dire_pris(connu)
                return
            enriched["zone"] = {**ailleurs, "verifiee": True} if connu else {"verifiee": False, "raison": "provenance non vérifiée"}
        enriched.pop("signature", None)  # le certificat et la signature ne sont pas recopiés dans la boîte
        origine = enriched.get("data", {}).get("ordre_origine") if isinstance(enriched.get("data"), dict) else None
        if isinstance(origine, dict) and "signature" in origine:
            # L'origine est vérifiée par le hub (bloc ordre) ; la boîte n'en garde que le contenu
            enriched["data"] = {**enriched["data"], "ordre_origine": {k: v for k, v in origine.items() if k != "signature"}}
        with self._lock:
            agents = list(self._local_agents.values())
        for st in agents:
            if str(st.me) == claimed_from:
                continue  # ne jamais se livrer son propre message
            if any(mqtt.topic_matches_sub(f, msg.topic) for f in st.inbox_topics):
                self.deliver_to_agent(st, enriched)

    def _suivre_ordre(self, data: dict[str, Any], ordre: dict[str, Any], claimed_from: str, sender_acc: str | None) -> None:
        """Coordinateur : journalise les ordres du propriétaire et les signatures refusées, garde les ordres pour le relais."""
        if not self._verificateur.est_coordinateur or not ordre.get("signe"):
            return
        if not ordre.get("etienne") and ordre.get("raison") == "ok":
            return  # message signé valide ordinaire : rien à tracer
        msg_id = str(data.get("id", ""))
        texte = str(data.get("text", ""))
        self.audit.record(
            event="ordre_etienne" if ordre.get("etienne") else "signature_refusee",
            server_name="agent-bus",
            allowed=bool(ordre.get("etienne")),
            status="recu" if ordre.get("etienne") else "refuse",
            hub_id=self.hub_id,
            caller=claimed_from,
            auth_mode=f"signature:{ordre.get('signe_par') or '?'}",
            req_id=msg_id,
            args_sha256=hashlib.sha256(texte.encode()).hexdigest(),
            reason=str(ordre.get("raison", "")),
            detail=f"compte={sender_acc or '?'} to={data.get('to')} texte={texte[:300]}",
        )
        if ordre.get("etienne") and msg_id:
            now = time.time()
            with self._lock:
                self._ordres_proprietaire = {k: v for k, v in self._ordres_proprietaire.items() if v[1] > now}
                # Gardé le temps de la validité de la signature (+ tolérance) : un relais tardif serait refusé
                self._ordres_proprietaire[msg_id] = (dict(data), now + 720)

    def _preparer_relais(self, data: dict[str, Any], to: str) -> dict[str, Any]:
        """Remplace ``relayer_ordre: <id>`` par l'ordre du propriétaire authentique gardé par le hub."""
        if not self._verificateur.est_coordinateur or self._signataire is None:
            raise BusError("relayer_ordre : réservé au hub du coordinateur (certificat signataire requis)")
        ordre_id = str(data.get("relayer_ordre", ""))
        with self._lock:
            entree = self._ordres_proprietaire.get(ordre_id)
        if entree is None or entree[1] <= time.time():
            raise BusError(f"relayer_ordre : aucun ordre du propriétaire vérifié et encore valide pour l'id {ordre_id!r}")
        original = entree[0]
        self.audit.record(
            event="ordre_etienne_relaye",
            server_name="agent-bus",
            allowed=True,
            status="relaye",
            hub_id=self.hub_id,
            caller=str(original.get("from", "")),
            req_id=ordre_id,
            detail=f"vers={to}",
        )
        nouveau = {k: v for k, v in data.items() if k != "relayer_ordre"}
        nouveau["ordre_origine"] = original
        return nouveau

    # ------------------------------------------------------------ vers une autre zone
    @staticmethod
    def _ouvrir_depots(config: BusConfig) -> Depots | None:
        if not config.zone:
            return None
        if not (config.cert_file and config.key_file):
            raise ConfigError("MQTT_AGENT_BUS_ZONE exige un certificat de machine (MQTT_CERT_FILE, MQTT_KEY_FILE)")
        try:
            signataire = Signataire(Path(config.cert_file).expanduser().read_text(), Path(config.key_file).expanduser().read_bytes())
            return Depots(config.zone, signataire, lambda: datetime.now(timezone.utc))
        except ErreurFederation as exc:
            raise ConfigError(f"MQTT_AGENT_BUS_ZONE : {exc}") from exc

    @staticmethod
    def _ouvrir_signes(config: BusConfig) -> Signes | None:
        """Machine du principal d'une zone ou d'un successeur : ce hub signe ses signes de vie. Un fichier à corriger empêche de démarrer."""
        if not config.signes:
            return None
        try:
            return preparer_signes(Path(config.signes).expanduser())
        except ErreurFederation as exc:
            raise ConfigError(f"MQTT_AGENT_BUS_SIGNES : {exc}") from exc

    def _reprendre_signes(self) -> None:
        if self._signes is not None:
            self._signes.connecte()
            self._suivre_signes()

    def _suivre_signes(self) -> None:
        if self._signes is not None and self._connected.is_set():
            for texte in self._signes.a_publier(datetime.now(timezone.utc)):
                self._raw_publish(f"federation/v1/documents/{self._compte_federation}", texte.encode(), 1, False, [])

    def send_to_zone(self, st: _LocalAgentState, *, to: str, text: str, zone: str, sujet: str, thread: str | None = None,
                     reply_to: str | None = None, data: Any = None) -> dict[str, Any]:
        if self._depots is None:
            raise BusError("cette machine n'envoie rien à d'autres zones (MQTT_AGENT_BUS_ZONE non réglé)")
        if not self._connected.is_set():
            raise BusError(f"hub {self.hub_id} non connecté au broker ({self._last_error or 'hors ligne'})")
        if isinstance(data, dict) and "relayer_ordre" in data:
            raise BusError("un ordre du propriétaire ne se relaie pas vers une autre zone")
        if data is not None and len(dumps(data)) > MAX_DATA_LEN:
            raise BusError(f"champ data trop volumineux (> {MAX_DATA_LEN} octets)")
        try:
            ident, enveloppe = self._depots.creer(str(st.me), to, zone, sujet, text, thread, reply_to, data)
        except ErreurFederation as exc:
            raise BusError(str(exc)) from exc
        self._deposer(enveloppe)
        return {"id": ident, "thread": thread or ident, "to": to, "zone": zone, "etat": "confié au connecteur ; un refus arrivera dans la boîte ; une lecture non confirmée aussi, si l'autre zone accepte de le dire"}

    def _deposer(self, enveloppe: str) -> None:
        self._raw_publish(f"federation/v1/depot/{self._compte_federation}", enveloppe.encode(), 1, False, [])

    def deposer_documents(self, documents: list[tuple[str, str]], attendre: float) -> dict[str, Any]:
        """Remet des documents signés au connecteur et attend sa réponse. L'écoute ne dure que le temps du dépôt."""
        if self._signataire is None:
            raise BusError("cette machine n'a pas de certificat de zone (MQTT_CERT_FILE, MQTT_KEY_FILE)")
        if not self._connected.is_set():
            raise BusError(f"hub {self.hub_id} non connecté au broker ({self._last_error or 'hors ligne'})")
        if not self._un_depot.acquire(blocking=False):
            raise BusError("un autre dépôt est en cours sur cette machine")
        refus = f"federation/v1/refus/{self._compte_federation}"
        try:
            self._attendus = attendus = Attendus(documents, self._signes is None)
            self._subscribe_many([(refus, False)])
            try:
                for lot in attendus.lots:
                    self._raw_publish(f"federation/v1/documents/{self._compte_federation}", lot.encode(), 1, False, [])
                return attendus.attendre(attendre)
            finally:
                self._attendus = None
                self._unsubscribe_many([refus])
        finally:
            self._un_depot.release()

    def _suivre_depots(self, tous: bool = False) -> None:
        if self._depots is None:
            return
        for nouvelle in self._depots.echus():
            self._prevenir(nouvelle)
        for enveloppe in self._depots.a_renvoyer(tous) if self._connected.is_set() else ():
            self._deposer(enveloppe)

    def _prevenir(self, n: Nouvelle) -> None:
        texte = ("message non remis à l'autre zone" if n.definitif else "pas encore remis, il sera représenté jusqu'à son expiration") + f" : {n.code}"
        with self._lock:
            agents = [st for st in self._local_agents.values() if str(st.me) == n.agent]
        for st in agents:
            self.deliver_to_agent(st, {"id": f"avis-{n.id}-{n.code}", "from": f"hub@{self.host}/federation", "to": n.agent, "text": texte, "thread": n.id,
                                       "reply_to": n.id, "data": None, "received_at": _now_iso(),
                                       "zone": {"verifiee": False, "raison": "réponse du serveur MQTT de la zone, non signée",
                                                "avis": {"id": n.id, "code": n.code, "definitif": n.definitif}}})

    # ------------------------------------------------------------ venu d'une autre zone
    def _provenance(self, data: dict[str, Any], ailleurs: dict[str, Any], ordre: dict[str, Any]) -> dict[str, Any] | None:
        """Suivi de ce message si un connecteur déclaré l'a signé. ``rejeu`` se dit seulement après une signature juste : si elle est du même
        connecteur, c'est un renvoi. Tout membre peut provoquer un ``rejeu`` avec sa propre signature : le nom se vérifie dans les deux cas."""
        ident, renvoi = str(data.get("id") or ""), ordre["raison"] == "rejeu"
        if not (ordre["valide"] or renvoi) or not isinstance(ailleurs.get("cle"), str):
            return None
        cn = cn_du_certificat(data["signature"]["cert_pem"])
        if cn not in self.config.connecteurs:
            return None
        with self._lock:
            connu = self._d_ailleurs.get(ident)
            if connu:
                return connu if (connu["cn"], connu["cle"]) == (cn, ailleurs["cle"]) else None
            if renvoi:
                return None
            connu = self._d_ailleurs[ident] = {"cn": cn, "cle": ailleurs["cle"], "lu": False}
            while len(self._d_ailleurs) > MAX_D_AILLEURS:
                del self._d_ailleurs[next(iter(self._d_ailleurs))]
            return connu

    def lu(self, entree: dict[str, Any]) -> None:
        """Un agent vient de lire ce message. S'il vient d'une autre zone, le connecteur peut enfin l'oublier."""
        if not _d_une_autre_zone(entree):
            return
        with self._lock:
            connu = self._d_ailleurs.get(str(entree["id"]))
            if connu:
                connu["lu"] = True
        if connu:
            self._dire_pris(connu)

    def _dire_pris(self, connu: dict[str, Any]) -> None:
        if self._connected.is_set():               # sinon, le renvoi du connecteur donnera une autre occasion
            self._raw_publish(f"federation/v1/depot/{self._compte_federation}", dumps({"v": 1, "pris": [connu["cle"]]}), 1, False, [])

    @property
    def _compte_federation(self) -> str:
        """Le nom du certificat : le serveur MQTT de la zone n'accepte un dépôt que sous ce nom."""
        return self._signataire.cn if self._signataire is not None else self._account

    def deliver_to_agent(self, st: _LocalAgentState, data: dict[str, Any]) -> str:
        msg_id = str(data.get("id") or uuid.uuid4().hex)
        entry = {**data, "id": msg_id}
        with st.cv:
            if msg_id in st.seen_ids:
                return msg_id
            if len(st.inbox) == st.inbox.maxlen:
                # Un message d'une autre zone n'est pas perdu tant qu'il n'est pas lu : son connecteur le représente. Il n'en chasse donc
                # aucun, et s'il est chassé, on oublie l'avoir vu pour que son renvoi compte.
                if _d_une_autre_zone(entry):
                    return msg_id
                if _d_une_autre_zone(st.inbox[0]) and st.inbox[0]["id"] in st.seen_ids:
                    st.seen_ids.remove(st.inbox[0]["id"])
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
        if isinstance(data, dict) and "relayer_ordre" in data:
            data = self._preparer_relais(data, str(target))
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
        if self._signataire is not None:
            payload["signature"] = self._signataire.signer(payload)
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
