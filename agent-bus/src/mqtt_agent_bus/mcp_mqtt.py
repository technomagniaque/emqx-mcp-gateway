"""Transport MCP over MQTT (spécification mqtt.ai / EMQX, révision 2025-03-26).

Topics :
  $mcp-server/{server-id}/{server-name}                 contrôle (initialize)
  $mcp-server/presence/{server-id}/{server-name}        présence (retenue)
  $mcp-server/capability/{server-id}/{server-name}      notifications de capacités
  $mcp-client/presence/{mcp-client-id}                  déconnexion client
  $mcp-client/capability/{mcp-client-id}                capacités client
  $mcp-rpc/{mcp-client-id}/{server-id}/{server-name}    requêtes/réponses (No Local)

Règles appliquées : MQTT 5, Session Expiry = 0, propriétés utilisateur
MCP-COMPONENT-TYPE (+ MCP-META au CONNECT, MCP-MQTT-CLIENT-ID à chaque PUBLISH),
nouveau client-id pour chaque initialize côté client.
"""

from __future__ import annotations

import itertools
import json
import logging
import queue
import secrets
import threading
import time
from typing import Any, Callable, Protocol

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.subscribeoptions import SubscribeOptions

from . import __version__
from .config import BusConfig
from .mcp_core import (
    DEFAULT_PROTOCOL_VERSION,
    INTERNAL_ERROR,
    METHOD_NOT_FOUND,
    McpDispatcher,
    error_response,
)
from .transport import build_tls_client, connect_properties, dumps, make_properties, user_properties

log = logging.getLogger(__name__)

COMPONENT_SERVER = "mcp-server"
COMPONENT_CLIENT = "mcp-client"
DISCONNECTED = {"jsonrpc": "2.0", "method": "notifications/disconnected"}
FORBIDDEN_ID_CHARS = set("/+#")
DEFAULT_MAX_SESSIONS = 16
DEFAULT_IDLE_TIMEOUT = 15 * 60
SESSION_QUEUE_MAX = 100
MAX_MESSAGE_BYTES = 512 * 1024  # sous la taille de paquet par défaut d'EMQX (1 Mo)
_STOP = object()


class McpMqttError(RuntimeError):
    def __init__(self, message: str, *, code: int | None = None, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.data = data


def valid_component_id(value: str) -> bool:
    return bool(value) and not (set(value) & FORBIDDEN_ID_CHARS) and len(value) <= 128


def control_topic(server_id: str, server_name: str) -> str:
    return f"$mcp-server/{server_id}/{server_name}"


def presence_topic(server_id: str, server_name: str) -> str:
    return f"$mcp-server/presence/{server_id}/{server_name}"


def server_capability_topic(server_id: str, server_name: str) -> str:
    return f"$mcp-server/capability/{server_id}/{server_name}"


def rpc_topic(client_id: str, server_id: str, server_name: str) -> str:
    return f"$mcp-rpc/{client_id}/{server_id}/{server_name}"


def client_presence_topic(client_id: str) -> str:
    return f"$mcp-client/presence/{client_id}"


def client_capability_topic(client_id: str) -> str:
    return f"$mcp-client/capability/{client_id}"


def _decode(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


# =========================================================================
# Côté serveur
# =========================================================================
class SessionHandler(Protocol):
    def on_message(self, message: dict) -> None: ...

    def close(self) -> None: ...


HandlerFactory = Callable[[str, Callable[[dict], None]], SessionHandler]


class DispatcherHandler:
    """Session servie par un ``McpDispatcher`` en mémoire (outils Python)."""

    def __init__(self, dispatcher: McpDispatcher, send: Callable[[dict], None]) -> None:
        self._dispatcher = dispatcher
        self._send = send

    def on_message(self, message: dict) -> None:
        response = self._dispatcher.handle(message)
        if response is not None:
            self._send(response)

    def close(self) -> None:
        return None


class _Session:
    """Session serveur : file de messages traitée en série par un thread dédié."""

    def __init__(self, client_id: str) -> None:
        self.client_id = client_id
        self.handler: SessionHandler | None = None
        self.queue: queue.Queue = queue.Queue(maxsize=SESSION_QUEUE_MAX)
        self.last_activity = time.monotonic()
        self.closed = threading.Event()
        self.thread: threading.Thread | None = None


class McpMqttServerHost:
    """Publie un serveur MCP sur MQTT ; une session (handler) par client MCP.

    Aucun travail lent dans les callbacks paho : création des handlers (sous-processus),
    traitement et fermeture se font dans le thread de chaque session.
    """

    def __init__(
        self,
        config: BusConfig,
        server_name: str,
        description: str,
        handler_factory: HandlerFactory,
        meta: dict[str, Any] | None = None,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        server_id: str | None = None,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    ) -> None:
        self.config = config
        self.server_id = server_id or f"mcps-{config.me.host}-{secrets.token_hex(4)}"
        if not valid_component_id(self.server_id):
            raise McpMqttError(f"server-id invalide : {self.server_id!r}")
        if not server_name or set(server_name) & {"+", "#"}:
            raise McpMqttError(f"server-name invalide : {server_name!r}")
        self.server_name = server_name
        self.description = description
        self.meta = meta or {}
        self._factory = handler_factory
        self._max_sessions = max_sessions
        self._idle_timeout = idle_timeout
        self._sessions: dict[str, _Session] = {}
        self._orphans: list[str] = []
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._connected = threading.Event()
        self._client = build_tls_client(config, self.server_id)
        self._client.on_connect = self._on_connect
        self._client.on_disconnect = self._on_disconnect
        self._client.on_message = self._on_message
        self._set_will()

    def _set_will(self) -> None:
        self._client.will_set(presence_topic(self.server_id, self.server_name), b"", 1, True)

    def _pub_props(self):
        return make_properties(
            PacketTypes.PUBLISH,
            [("MCP-COMPONENT-TYPE", COMPONENT_SERVER), ("MCP-MQTT-CLIENT-ID", self.server_id)],
        )

    def _publish(self, topic: str, payload: Any, retain: bool = False) -> None:
        body = payload if isinstance(payload, bytes) else dumps(payload)
        if len(body) > MAX_MESSAGE_BYTES and isinstance(payload, dict) and "id" in payload:
            body = dumps(error_response(payload["id"], INTERNAL_ERROR, "réponse trop volumineuse"))
        self._client.publish(topic, body, qos=1, retain=retain, properties=self._pub_props())

    def _rpc(self, client_id: str) -> str:
        return rpc_topic(client_id, self.server_id, self.server_name)

    def start(self) -> None:
        props = connect_properties(
            0,
            [("MCP-COMPONENT-TYPE", COMPONENT_SERVER), ("MCP-META", json.dumps(self.meta))],
        )
        self._client.connect_async(
            self.config.host, self.config.port, self.config.keepalive,
            clean_start=True, properties=props,
        )
        self._client.loop_start()
        threading.Thread(target=self._sweep_idle, daemon=True, name="mcp-srv-sweep").start()

    def wait_connected(self, timeout: float) -> bool:
        return self._connected.wait(timeout)

    def stop(self) -> None:
        self._stopping.set()
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            if self._connected.is_set():
                self._publish(self._rpc(session.client_id), DISCONNECTED)
            self._shutdown_session(session)
        if self._connected.is_set():
            info = self._client.publish(
                presence_topic(self.server_id, self.server_name), b"", 1, True,
                properties=self._pub_props(),
            )
            info.wait_for_publish(timeout=3)
        self._client.disconnect()
        self._client.loop_stop()

    # ------------------------------------------------------------ callbacks
    def _on_connect(self, client, _u, _flags, reason_code, props) -> None:
        if reason_code.is_failure:
            log.error("serveur MCP %s : connexion refusée (%s)", self.server_name, reason_code)
            return
        suggested = user_properties(props).get("MCP-SERVER-NAME")
        if suggested and suggested != self.server_name and not set(suggested) & {"+", "#"}:
            log.info("nom de serveur imposé par le broker : %s -> %s", self.server_name, suggested)
            self.server_name = suggested
            self._set_will()  # pris en compte à la prochaine connexion
        client.subscribe([(control_topic(self.server_id, self.server_name), SubscribeOptions(qos=1))])
        with self._lock:
            orphans, self._orphans = self._orphans, []
        for client_id in orphans:  # sessions perdues pendant la coupure : prévenir les clients
            self._publish(self._rpc(client_id), DISCONNECTED)
        online = {
            "jsonrpc": "2.0",
            "method": "notifications/server/online",
            "params": {
                "server_name": self.server_name,
                "description": self.description,
                "meta": self.meta,
            },
        }
        self._publish(presence_topic(self.server_id, self.server_name), online, retain=True)
        self._connected.set()
        log.info("serveur MCP over MQTT en ligne : %s (%s)", self.server_name, self.server_id)

    def _on_disconnect(self, _c, _u, _f, reason_code, _p) -> None:
        self._connected.clear()
        if self._stopping.is_set():
            return
        # Session MQTT propre (clean start) : abonnements perdus, LWT des clients manqués.
        with self._lock:
            lost = list(self._sessions.values())
            self._sessions.clear()
            self._orphans.extend(s.client_id for s in lost)
        for session in lost:
            self._shutdown_session(session)
        if reason_code.is_failure:
            log.warning("serveur MCP %s déconnecté : %s", self.server_name, reason_code)

    def _session_subscriptions(self, client_id: str) -> list[tuple[str, SubscribeOptions]]:
        return [
            (client_presence_topic(client_id), SubscribeOptions(qos=1)),
            (client_capability_topic(client_id), SubscribeOptions(qos=1)),
            (self._rpc(client_id), SubscribeOptions(qos=1, noLocal=True)),
        ]

    def _on_message(self, _c, _u, msg: mqtt.MQTTMessage) -> None:
        try:
            self._route(msg)
        except Exception:  # noqa: BLE001 - ne jamais tuer le thread réseau
            log.exception("serveur MCP %s : erreur sur %s", self.server_name, msg.topic)

    def _route(self, msg: mqtt.MQTTMessage) -> None:
        if len(msg.payload) > MAX_MESSAGE_BYTES:
            log.warning("serveur MCP %s : message trop volumineux ignoré", self.server_name)
            return
        message = _decode(msg.payload)
        topic = msg.topic
        if topic == control_topic(self.server_id, self.server_name):
            client_id = user_properties(msg.properties).get("MCP-MQTT-CLIENT-ID", "")
            self._on_control(client_id, message)
        elif topic.startswith("$mcp-rpc/"):
            client_id = topic.split("/")[1]
            if isinstance(message, dict) and message.get("method") == "notifications/disconnected":
                self._close_session(client_id)
            else:
                self._enqueue(client_id, message)
        elif topic.startswith("$mcp-client/presence/"):
            self._close_session(topic.rsplit("/", 1)[1])

    def _on_control(self, client_id: str, message: Any) -> None:
        if not isinstance(message, dict) or message.get("method") != "initialize":
            return
        if not valid_component_id(client_id):
            log.warning("initialize sans MCP-MQTT-CLIENT-ID valide : ignoré")
            return
        with self._lock:
            session = self._sessions.get(client_id)
            if session is None:
                if len(self._sessions) >= self._max_sessions:
                    session = None
                else:
                    session = _Session(client_id)
                    self._sessions[client_id] = session
        if session is None:
            # Pas d'abonnement pour ce client : la réponse d'erreur part sur son topic RPC.
            self._publish(self._rpc(client_id), error_response(message.get("id"), -32000, "trop de sessions"))
            return
        if session.thread is None:
            self._client.subscribe(self._session_subscriptions(client_id))
            session.thread = threading.Thread(
                target=self._run_session, args=(session,), daemon=True, name=f"mcp-{client_id}"
            )
            session.thread.start()
        self._enqueue(client_id, message)

    def _enqueue(self, client_id: str, message: Any) -> None:
        with self._lock:
            session = self._sessions.get(client_id)
        if session is None or not isinstance(message, (dict, list)):
            return
        session.last_activity = time.monotonic()
        items = message if isinstance(message, list) else [message]
        for item in items:
            try:
                session.queue.put_nowait(item)
            except queue.Full:
                log.warning("serveur MCP %s : file pleine pour %s", self.server_name, client_id)
                if isinstance(item, dict) and "id" in item:
                    self._publish(self._rpc(client_id), error_response(item["id"], -32000, "serveur saturé"))

    def _run_session(self, session: _Session) -> None:
        reply_topic = self._rpc(session.client_id)
        try:
            session.handler = self._factory(session.client_id, lambda m: self._publish(reply_topic, m))
        except Exception as exc:  # noqa: BLE001 - ex. commande introuvable
            log.error("serveur MCP %s : création de session impossible : %s", self.server_name, exc)
            first = session.queue.get()
            if isinstance(first, dict) and "id" in first:
                self._publish(reply_topic, error_response(first["id"], INTERNAL_ERROR, f"démarrage impossible : {exc}"))
            self._close_session(session.client_id)
            return
        while not session.closed.is_set():
            try:
                item = session.queue.get(timeout=1)
            except queue.Empty:
                continue
            if item is _STOP:
                break
            try:
                session.handler.on_message(item)
            except Exception:  # noqa: BLE001
                log.exception("serveur MCP %s : erreur de session", self.server_name)
        session.handler.close()

    def _shutdown_session(self, session: _Session) -> None:
        session.closed.set()
        try:
            session.queue.put_nowait(_STOP)
        except queue.Full:
            pass
        if session.thread is None and session.handler:
            session.handler.close()

    def _close_session(self, client_id: str) -> None:
        with self._lock:
            session = self._sessions.pop(client_id, None)
        if session is None:
            return
        self._shutdown_session(session)
        if self._connected.is_set():
            self._client.unsubscribe([t for t, _ in self._session_subscriptions(client_id)])
        log.info("serveur MCP %s : session %s fermée", self.server_name, client_id)

    def _sweep_idle(self) -> None:
        while not self._stopping.wait(30):
            now = time.monotonic()
            with self._lock:
                idle = [cid for cid, s in self._sessions.items() if now - s.last_activity > self._idle_timeout]
            for client_id in idle:
                log.info("serveur MCP %s : session %s inactive", self.server_name, client_id)
                self._publish(self._rpc(client_id), DISCONNECTED)
                self._close_session(client_id)

    @property
    def session_count(self) -> int:
        with self._lock:
            return len(self._sessions)


# =========================================================================
# Côté client
# =========================================================================
class McpMqttClientSession:
    """Une session MCP vers un serveur précis (une connexion MQTT dédiée)."""

    def __init__(self, config: BusConfig, server_id: str, server_name: str, timeout: float = 30) -> None:
        self.config = config
        self.server_id = server_id
        self.server_name = server_name
        self.client_id = f"mcpc-{config.me.host}-{config.me.kind}-{secrets.token_hex(4)}"
        self._timeout = timeout
        self._ids = itertools.count(1)
        self._pending: dict[Any, tuple[threading.Event, list]] = {}
        self._lock = threading.Lock()
        self._connected = threading.Event()
        self._subscribed = threading.Event()
        self.closed = False
        self.server_info: dict[str, Any] = {}
        from .auth import E8eClientAuth, E8eClientLease

        self._client_auth = E8eClientAuth(cert_file=config.cert_file, key_file=config.key_file)
        self._e8e_lease: E8eClientLease | None = None
        self._auth_lock = threading.Lock()
        self._client = build_tls_client(config, self.client_id)
        self._client.reconnect_delay_set(1, 2)
        self._client.will_set(client_presence_topic(self.client_id), dumps(DISCONNECTED), 1, False)
        self._client.on_connect = lambda *a: self._connected.set() if not a[3].is_failure else None
        self._client.on_disconnect = self._on_disconnect
        self._client.on_subscribe = self._on_subscribe
        self._subscribe_error: str | None = None
        self._client.on_message = self._on_message

    @property
    def _rpc(self) -> str:
        return rpc_topic(self.client_id, self.server_id, self.server_name)

    def _pub_props(self):
        return make_properties(
            PacketTypes.PUBLISH,
            [("MCP-COMPONENT-TYPE", COMPONENT_CLIENT), ("MCP-MQTT-CLIENT-ID", self.client_id)],
        )

    def _publish(self, topic: str, message: dict) -> None:
        self._client.publish(topic, dumps(message), qos=1, properties=self._pub_props())

    def open(self) -> dict[str, Any]:
        meta = {"agent": str(self.config.me), "implementation": "mqtt-agent-bus", "version": __version__}
        props = connect_properties(
            0, [("MCP-COMPONENT-TYPE", COMPONENT_CLIENT), ("MCP-META", json.dumps(meta))]
        )
        self._client.connect_async(
            self.config.host, self.config.port, self.config.keepalive,
            clean_start=True, properties=props,
        )
        self._client.loop_start()
        if not self._connected.wait(15):
            self.close()
            raise McpMqttError("connexion au broker impossible pour la session MCP")
        self._client.subscribe([
            (server_capability_topic(self.server_id, self.server_name), SubscribeOptions(qos=1)),
            (presence_topic(self.server_id, self.server_name), SubscribeOptions(qos=1)),
            (self._rpc, SubscribeOptions(qos=1, noLocal=True)),
        ])
        if not self._subscribed.wait(10):
            self.close()
            raise McpMqttError("abonnement RPC non confirmé par le broker")
        if self._subscribe_error:
            self.close()
            raise McpMqttError(f"abonnement RPC refusé par le broker (ACL ?) : {self._subscribe_error}")
        init_params = {
            "protocolVersion": DEFAULT_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": f"mqtt-agent-bus:{self.config.me}", "version": __version__},
        }
        result = self._request(
            "initialize", init_params, self._timeout,
            topic=control_topic(self.server_id, self.server_name),
        )
        self.server_info = result
        self._publish(self._rpc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def request(self, method: str, params: dict | None = None, timeout: float | None = None) -> Any:
        if self.closed:
            raise McpMqttError("session fermée")
        eff_timeout = timeout or self._timeout
        try:
            return self._request(method, params or {}, eff_timeout, topic=self._rpc, attach_proof=True)
        except McpMqttError as exc:
            from .auth import ACCESS_DENIED

            if (
                exc.code == ACCESS_DENIED
                and isinstance(exc.data, dict)
                and exc.data.get("auth_required")
                and self._client_auth.can_cert_challenge
                and exc.data.get("auth_mode") in ("cert-challenge", "human-approval")
            ):
                hub_id = str(exc.data.get("hub_id") or self.server_id)
                with self._auth_lock:
                    self._e8e_lease = self._client_auth.negotiate_cert_challenge(
                        hub_id=hub_id,
                        server_name=self.server_name,
                        rpc_call=lambda m, p: self._request(m, p, eff_timeout, topic=self._rpc, attach_proof=False),
                    )
                return self._request(method, params or {}, eff_timeout, topic=self._rpc, attach_proof=True)
            raise

    def _request(
        self,
        method: str,
        params: dict,
        timeout: float,
        topic: str,
        *,
        attach_proof: bool = False,
    ) -> Any:
        request_id = next(self._ids)
        out_params = params
        if attach_proof and self._e8e_lease is not None:
            from .auth import E8eClientAuth

            out_params = E8eClientAuth.attach_request_proof(
                self._e8e_lease, req_id=request_id, method=method, params=out_params
            )
        event, box = threading.Event(), []
        with self._lock:
            self._pending[request_id] = (event, box)
        self._publish(topic, {"jsonrpc": "2.0", "id": request_id, "method": method, "params": out_params})
        try:
            if not event.wait(timeout):
                raise McpMqttError(f"pas de réponse à {method} après {timeout:.0f}s")
        finally:
            with self._lock:
                self._pending.pop(request_id, None)
        response = box[0]
        if "error" in response:
            err = response["error"]
            raise McpMqttError(
                f"erreur {err.get('code')} : {err.get('message')}",
                code=err.get("code"),
                data=err.get("data"),
            )
        return response.get("result")

    def _on_subscribe(self, _c, _u, _mid, reason_codes, _p) -> None:
        failures = [str(rc) for rc in reason_codes if rc.is_failure]
        if failures:
            self._subscribe_error = ", ".join(failures)
        self._subscribed.set()

    def _on_message(self, client, _u, msg: mqtt.MQTTMessage) -> None:
        try:
            self._handle(client, msg)
        except Exception:  # noqa: BLE001 - un serveur malveillant ne doit pas tuer le thread réseau
            log.exception("session MCP %s : message invalide", self.server_name)

    def _handle(self, client, msg: mqtt.MQTTMessage) -> None:
        if msg.topic == presence_topic(self.server_id, self.server_name):
            if not msg.payload:  # serveur parti
                self._mark_closed()
                client.disconnect()
            return
        if msg.topic != self._rpc or len(msg.payload) > MAX_MESSAGE_BYTES:
            return
        message = _decode(msg.payload)
        if not isinstance(message, dict):
            return
        if message.get("method") == "notifications/disconnected":
            self._mark_closed()
            client.disconnect()
            return
        if "method" in message and "id" in message:  # requête du serveur
            if message["method"] == "ping":
                self._publish(self._rpc, {"jsonrpc": "2.0", "id": message["id"], "result": {}})
            else:
                self._publish(self._rpc, error_response(message["id"], METHOD_NOT_FOUND, "non supporté"))
            return
        response_id = message.get("id")
        if not isinstance(response_id, (int, str)):
            return
        with self._lock:
            pending = self._pending.get(response_id)
        if pending:
            pending[1].append(message)
            pending[0].set()

    def _on_disconnect(self, client, _u, _f, reason_code, _p) -> None:
        if not self.closed:
            log.warning("session MCP %s perdue : %s", self.server_name, reason_code)
            self._mark_closed()
            client.disconnect()  # pas de reconnexion : nouveau client-id requis

    def _mark_closed(self) -> None:
        self.closed = True
        with self._lock:
            pending = list(self._pending.values())
        for event, box in pending:
            box.append({"error": {"code": -32000, "message": "serveur déconnecté"}})
            event.set()

    def close(self) -> None:
        if self._connected.is_set() and not self.closed:
            info = self._client.publish(
                client_presence_topic(self.client_id), dumps(DISCONNECTED), qos=1,
                properties=self._pub_props(),
            )
            info.wait_for_publish(timeout=3)
        self._mark_closed()
        self._client.disconnect()
        self._client.loop_stop()


class McpMqttClientManager:
    """Réutilise une session par serveur ; recrée la session si elle est tombée."""

    def __init__(self, config: BusConfig, max_sessions: int = 8) -> None:
        self._config = config
        self._max = max_sessions
        self._sessions: dict[str, McpMqttClientSession] = {}
        self._opening: dict[str, threading.Lock] = {}
        self._lock = threading.Lock()

    def session(self, server_id: str, server_name: str) -> McpMqttClientSession:
        with self._lock:
            opening = self._opening.setdefault(server_id, threading.Lock())
        with opening:  # un seul open() concurrent par serveur
            stale = evicted = None
            with self._lock:
                existing = self._sessions.get(server_id)
                if existing and not existing.closed:
                    return existing
                stale = self._sessions.pop(server_id, None)
                if len(self._sessions) >= self._max:
                    evicted = self._sessions.pop(next(iter(self._sessions)))
            for old in (stale, evicted):
                if old is not None:
                    old.close()
            session = McpMqttClientSession(self._config, server_id, server_name)
            session.open()
            with self._lock:
                self._sessions[server_id] = session
            return session

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            session.close()
