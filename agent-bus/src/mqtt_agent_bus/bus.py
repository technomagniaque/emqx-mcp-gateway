"""Client MQTT (TLS) : présence, boîte de réception des agents, lecture/écriture de topics."""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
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
from .config import BusConfig
from .transport import build_tls_client

log = logging.getLogger(__name__)

SESSION_EXPIRY_PERSISTENT = 7 * 24 * 3600
MESSAGE_EXPIRY = 24 * 3600
WILL_DELAY = 5
INBOX_MAX = 1000
SEEN_IDS_MAX = 5000
MAX_TEXT_LEN = 64 * 1024
MAX_DATA_LEN = 16 * 1024
MAX_DECODE_LEN = 256 * 1024
MAX_PRESENCE_ENTRIES = 2000
RC_SESSION_TAKEN_OVER = 142


class BusError(RuntimeError):
    """Erreur côté bus (non connecté, délai dépassé, etc.)."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def decode_payload(payload: bytes) -> Any:
    """Payload -> objet JSON si possible, sinon texte, sinon hexadécimal (taille bornée)."""
    if len(payload) > MAX_DECODE_LEN:
        return {"truncated": True, "size": len(payload), "head": payload[:512].decode("utf-8", "replace")}
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return {"binary_hex": payload[:256].hex(), "size": len(payload)}
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return text


@dataclass(eq=False)
class _Collector:
    filters: tuple[str, ...]
    messages: list[dict[str, Any]] = field(default_factory=list)
    limit: int = 100

    def offer(self, msg: mqtt.MQTTMessage) -> None:
        if len(self.messages) >= self.limit:
            return
        if any(mqtt.topic_matches_sub(f, msg.topic) for f in self.filters):
            self.messages.append(
                {
                    "topic": msg.topic,
                    "payload": decode_payload(msg.payload),
                    "retained": bool(msg.retain),
                    "qos": msg.qos,
                }
            )


class AgentBus:
    """Connexion MQTT d'une instance d'agent. Thread-safe."""

    def __init__(self, config: BusConfig) -> None:
        self.config = config
        self.me = config.me
        self._lock = threading.RLock()
        self._connected = threading.Event()
        self._last_error: str | None = None
        self._taken_over = False
        self._inbox: deque[dict[str, Any]] = deque(maxlen=INBOX_MAX)
        self._inbox_cv = threading.Condition(self._lock)
        self._seen_ids: deque[str] = deque(maxlen=SEEN_IDS_MAX)
        self._presence: dict[str, dict[str, Any]] = {}
        self._collectors: list[_Collector] = []
        self._publish_failures: dict[int, str] = {}
        self._sub_refs: dict[str, int] = {}
        self._watches: list[tuple[str, Callable[[mqtt.MQTTMessage], None]]] = []
        self._status = "en ligne"
        self._started_at = _now_iso()
        self._inbox_topics = inbox_topics(config.prefix, self.me)
        self._account = sanitize_segment(config.username or "anonymous")
        self._permanent = set(self._inbox_topics) | {presence_filter(config.prefix)}
        self._client = self._build_client()

    # ------------------------------------------------------------------ setup
    def _build_client(self) -> mqtt.Client:
        cfg = self.config
        client = build_tls_client(cfg, cfg.client_id)
        will_props = Properties(PacketTypes.WILLMESSAGE)
        if cfg.persistent:
            will_props.WillDelayInterval = WILL_DELAY
        client.will_set(
            presence_topic(cfg.prefix, self.me), b"", qos=1, retain=True, properties=will_props
        )
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_message = self._on_message
        client.on_publish = self._on_publish
        return client

    def add_watch(self, topic_filter: str, callback: Callable[[mqtt.MQTTMessage], None]) -> None:
        """Abonnement permanent (rétabli à chaque reconnexion). À appeler avant ``start()``."""
        validate_topic_filter(topic_filter)
        with self._lock:
            self._watches.append((topic_filter, callback))
            self._permanent.add(topic_filter)

    def start(self) -> None:
        props = Properties(PacketTypes.CONNECT)
        props.SessionExpiryInterval = SESSION_EXPIRY_PERSISTENT if self.config.persistent else 0
        self._client.connect_async(
            self.config.host,
            self.config.port,
            keepalive=self.config.keepalive,
            clean_start=not self.config.persistent,
            properties=props,
        )
        self._client.loop_start()

    def wait_connected(self, timeout: float) -> bool:
        return self._connected.wait(timeout)

    def stop(self) -> None:
        if self._connected.is_set():
            info = self._client.publish(presence_topic(self.config.prefix, self.me), b"", 1, True)
            info.wait_for_publish(timeout=3)
        self._client.disconnect()
        self._client.loop_stop()

    # -------------------------------------------------------------- callbacks
    def _on_connect(self, client, _userdata, flags, reason_code, _props) -> None:
        if reason_code.is_failure:
            self._last_error = f"connexion refusée par le broker : {reason_code}"
            log.error(self._last_error)
            return
        self._last_error = None
        options = SubscribeOptions(qos=1, noLocal=True)
        subs = [(t, options) for t in self._inbox_topics]
        subs.append((presence_filter(self.config.prefix), SubscribeOptions(qos=1)))
        with self._lock:
            subs.extend((f, SubscribeOptions(qos=1)) for f in self._sub_refs)
            subs.extend((f, SubscribeOptions(qos=0)) for f in dict.fromkeys(w for w, _ in self._watches))
        client.subscribe(subs)
        self._publish_presence()
        self._connected.set()
        log.info(
            "connecté à %s:%s en tant que %s (session reprise : %s)",
            self.config.host, self.config.port, self.me, flags.session_present,
        )

    def _on_disconnect(self, client, _userdata, _flags, reason_code, _props) -> None:
        was_connected = self._connected.is_set()
        self._connected.clear()
        if reason_code == RC_SESSION_TAKEN_OVER:
            self._taken_over = True
            self._last_error = (
                f"session reprise par un autre processus utilisant l'adresse {self.me} ; "
                "reconnexion désactivée (AGENT_INSTANCE doit être unique)"
            )
            log.error(self._last_error)
            client.disconnect()
            return
        if reason_code.is_failure and was_connected:  # garder la cause d'un refus de CONNECT
            self._last_error = f"déconnecté : {reason_code}"
            log.warning(self._last_error)

    def _on_publish(self, _client, _userdata, mid, reason_code, _props) -> None:
        if reason_code.is_failure:  # ex. 0x87 Not authorized (ACL)
            with self._lock:
                self._publish_failures[mid] = str(reason_code)

    def _confirm(self, info: mqtt.MQTTMessageInfo, what: str) -> None:
        info.wait_for_publish(timeout=10)
        with self._lock:
            failure = self._publish_failures.pop(info.mid, None)
        if failure:
            raise BusError(f"{what} refusé par le broker : {failure} (ACL ?)")
        if not info.is_published():
            raise BusError(f"{what} non confirmé par le broker (délai dépassé)")

    def _on_message(self, _client, _userdata, msg: mqtt.MQTTMessage) -> None:
        try:
            prefix = self.config.prefix
            if msg.topic.startswith(f"{prefix}/presence/"):
                self._handle_presence(msg)
            if any(mqtt.topic_matches_sub(f, msg.topic) for f in self._inbox_topics):
                self._handle_inbox(msg)
            with self._lock:
                for collector in self._collectors:
                    collector.offer(msg)
                watches = list(self._watches)
            for topic_filter, callback in watches:
                if mqtt.topic_matches_sub(topic_filter, msg.topic):
                    callback(msg)
        except Exception:  # noqa: BLE001 - un message corrompu ne doit pas tuer la boucle réseau
            log.exception("erreur de traitement du message sur %s", msg.topic)

    def _handle_presence(self, msg: mqtt.MQTTMessage) -> None:
        key = msg.topic.split("/presence/", 1)[1]
        with self._lock:
            if not msg.payload:
                self._presence.pop(key, None)
                return
            data = decode_payload(msg.payload)
            if isinstance(data, dict) and (
                key in self._presence or len(self._presence) < MAX_PRESENCE_ENTRIES
            ):
                self._presence[key] = data

    def _handle_inbox(self, msg: mqtt.MQTTMessage) -> None:
        data = decode_payload(msg.payload)
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            log.warning("message d'agent ignoré (format invalide) sur %s", msg.topic)
            return
        if data.get("from") == str(self.me):
            return
        account = sender_account_from_topic(msg.topic)
        try:
            claimed_host = parse_address(str(data.get("from", ""))).host
        except AddressError:
            claimed_host = ""
        verified = bool(claimed_host) and account == account_for_host(claimed_host)
        self.deliver_local({**data, "sender_account": account, "verified": verified})

    def deliver_local(self, data: dict[str, Any]) -> str:
        """Dépose un message dans la boîte de réception locale (dédoublonné par id)."""
        message_id = str(data.get("id") or uuid.uuid4().hex)[:64]
        with self._inbox_cv:
            if message_id in self._seen_ids:
                return message_id
            self._seen_ids.append(message_id)
            self._inbox.append(
                {
                    "id": message_id,
                    "from": str(data.get("from", "?")),
                    "to": str(data.get("to", "?")),
                    "text": data["text"][:MAX_TEXT_LEN],
                    "thread": str(data.get("thread"))[:64] if data.get("thread") else None,
                    "reply_to": str(data.get("reply_to"))[:64] if data.get("reply_to") else None,
                    "data": data.get("data") if len(str(data.get("data"))) <= MAX_DATA_LEN else
                    {"truncated": True},
                    "verified": bool(data.get("verified", False)),
                    "sender_account": data.get("sender_account"),
                    "sent_at": data.get("ts"),
                    "received_at": _now_iso(),
                    "read": False,
                }
            )
            self._inbox_cv.notify_all()
        return message_id

    # ---------------------------------------------------------------- helpers
    def _require_connected(self) -> None:
        if self._connected.is_set():
            return
        detail = self._last_error or "connexion en cours"
        raise BusError(
            f"broker {self.config.host}:{self.config.port} non connecté ({detail}). "
            "Vérifier le VPN/WireGuard, les identifiants et le certificat CA."
        )

    def _publish_presence(self) -> None:
        cfg = self.config
        payload = {
            "address": str(self.me),
            "kind": self.me.kind,
            "host": self.me.host,
            "instance": self.me.instance,
            "persistent": cfg.persistent,
            "description": cfg.description,
            "status": self._status,
            "version": __version__,
            "started_at": self._started_at,
            "updated_at": _now_iso(),
        }
        self._client.publish(
            presence_topic(cfg.prefix, self.me), json.dumps(payload), qos=1, retain=True
        )

    # ------------------------------------------------------------ public API
    def status(self) -> dict[str, Any]:
        with self._lock:
            unread = sum(1 for m in self._inbox if not m["read"])
        return {
            "address": str(self.me),
            "client_id": self.config.client_id,
            "broker": f"mqtts://{self.config.host}:{self.config.port}",
            "connected": self._connected.is_set(),
            "last_error": self._last_error,
            "persistent_session": self.config.persistent,
            "unread_messages": unread,
            "inbox_topics": self._inbox_topics,
        }

    def set_status(self, status: str) -> None:
        self._require_connected()
        self._status = status[:500]
        self._publish_presence()

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            agents = [dict(v) for v in self._presence.values()]
        for agent in agents:
            agent["is_me"] = agent.get("address") == str(self.me)
        return sorted(agents, key=lambda a: str(a.get("address")))

    def send(
        self,
        to: str,
        text: str,
        thread: str | None = None,
        reply_to: str | None = None,
        data: Any = None,
    ) -> dict[str, Any]:
        self._require_connected()
        if not text or len(text) > MAX_TEXT_LEN:
            raise BusError(f"texte vide ou trop long (max {MAX_TEXT_LEN} caractères)")
        target: Address = parse_address(to)
        message_id = uuid.uuid4().hex
        message = {
            "v": 1,
            "id": message_id,
            "from": str(self.me),
            "to": str(target),
            "text": text,
            "thread": thread or message_id,
            "reply_to": reply_to,
            "data": data,
            "ts": _now_iso(),
        }
        props = Properties(PacketTypes.PUBLISH)
        props.MessageExpiryInterval = MESSAGE_EXPIRY
        props.ContentType = "application/json"
        info = self._client.publish(
            message_topic(self.config.prefix, target, self._account), json.dumps(message), qos=1,
            properties=props,
        )
        self._confirm(info, "message")
        return {"id": message_id, "thread": message["thread"], "to": str(target)}

    def find_message(self, message_id: str) -> dict[str, Any] | None:
        with self._lock:
            return next((dict(m) for m in self._inbox if m["id"] == message_id), None)

    def read_inbox(self, wait_seconds: float = 0, limit: int = 20, peek: bool = False) -> list[dict]:
        deadline = time.monotonic() + max(0.0, wait_seconds)
        with self._inbox_cv:
            while True:
                unread = [m for m in self._inbox if not m["read"]]
                remaining = deadline - time.monotonic()
                if unread or remaining <= 0:
                    break
                self._inbox_cv.wait(timeout=remaining)
            selected = unread[: max(1, limit)]
            result = [{k: v for k, v in m.items() if k != "read"} for m in selected]
            if not peek:
                for m in selected:
                    m["read"] = True
        return result

    def _subscribe_refs(self, filters: tuple[str, ...]) -> None:
        to_sub = []
        with self._lock:
            for f in filters:
                self._sub_refs[f] = self._sub_refs.get(f, 0) + 1
                to_sub.append((f, SubscribeOptions(qos=1)))
        self._client.subscribe(to_sub)

    def _unsubscribe_refs(self, filters: tuple[str, ...]) -> None:
        to_unsub = []
        with self._lock:
            for f in filters:
                count = self._sub_refs.get(f, 0) - 1
                if count <= 0:
                    self._sub_refs.pop(f, None)
                    if f not in self._permanent:
                        to_unsub.append(f)
                else:
                    self._sub_refs[f] = count
        if to_unsub and self._connected.is_set():
            self._client.unsubscribe(to_unsub)

    def collect(
        self,
        filters: list[str],
        seconds: float,
        max_messages: int = 100,
        publish: tuple[str, str, int, bool] | None = None,
    ) -> list[dict[str, Any]]:
        """S'abonne temporairement à ``filters`` et renvoie les messages reçus (retenus inclus).

        Si ``publish`` est fourni, il est publié après l'abonnement (motif requête/réponse).
        """
        self._require_connected()
        unique = tuple(dict.fromkeys(validate_topic_filter(f) for f in filters))
        if not unique:
            raise BusError("aucun filtre fourni")
        collector = _Collector(filters=unique, limit=max(1, max_messages))
        with self._lock:
            self._collectors.append(collector)
        try:
            self._subscribe_refs(unique)
            if publish is not None:
                self.publish(*publish)
            deadline = time.monotonic() + max(0.1, seconds)
            while time.monotonic() < deadline and len(collector.messages) < collector.limit:
                time.sleep(0.05)
        finally:
            with self._lock:
                self._collectors.remove(collector)
            self._unsubscribe_refs(unique)
        with self._lock:
            return list(collector.messages)

    def publish(self, topic: str, payload: str, qos: int = 0, retain: bool = False) -> dict:
        self._require_connected()
        validate_publish_topic(topic)
        if topic.startswith(f"{self.config.prefix}/"):
            raise BusError(
                f"les topics '{self.config.prefix}/...' sont réservés au bus : "
                "utiliser agent_send / agent_set_status"
            )
        if qos not in (0, 1, 2):
            raise BusError("qos doit valoir 0, 1 ou 2")
        info = self._client.publish(topic, payload.encode("utf-8"), qos=qos, retain=retain)
        if info.rc != mqtt.MQTT_ERR_SUCCESS:
            raise BusError(f"échec de publication : {mqtt.error_string(info.rc)}")
        if qos > 0:
            self._confirm(info, "publication")
        return {"topic": topic, "qos": qos, "retain": retain, "bytes": len(payload.encode())}
