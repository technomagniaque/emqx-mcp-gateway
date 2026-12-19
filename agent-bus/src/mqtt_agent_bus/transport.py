"""Fabrique de clients paho-mqtt (MQTT 5 over TLS uniquement)."""

from __future__ import annotations

import json
import ssl
from typing import Any, Iterable

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

from .config import BusConfig


def build_tls_client(
    config: BusConfig, client_id: str, protocol: int = mqtt.MQTTv5
) -> mqtt.Client:
    """Client MQTT (v5 par défaut, ou 3.1.1 en repli) avec TLS et identifiants."""
    kwargs: dict[str, Any] = {
        "callback_api_version": mqtt.CallbackAPIVersion.VERSION2,
        "client_id": client_id,
        "protocol": protocol,
    }
    if protocol != mqtt.MQTTv5:
        kwargs["clean_session"] = not config.persistent
    client = mqtt.Client(**kwargs)
    context = ssl.create_default_context(cafile=config.ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = config.check_hostname
    if not config.tls_strict:
        # Certificats anciens sans extensions X.509 complètes (Python >= 3.13 est strict).
        context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    if config.cert_file:
        context.load_cert_chain(config.cert_file, config.key_file)
    client.tls_set_context(context)
    if not config.check_hostname:
        client.tls_insecure_set(True)
    if config.username:
        client.username_pw_set(config.username, config.password)
    client.reconnect_delay_set(min_delay=1, max_delay=60)
    return client


def make_properties(packet_type: int, user: Iterable[tuple[str, str]] = (), **fields: Any) -> Properties:
    props = Properties(packet_type)
    for name, value in fields.items():
        setattr(props, name, value)
    pairs = list(user)
    if pairs:
        props.UserProperty = pairs
    return props


def connect_properties(session_expiry: int, user: Iterable[tuple[str, str]] = ()) -> Properties:
    return make_properties(PacketTypes.CONNECT, user, SessionExpiryInterval=session_expiry)


def user_properties(props: Properties | None) -> dict[str, str]:
    """Propriétés utilisateur MQTT 5 -> dict (la dernière valeur l'emporte)."""
    if props is None:
        return {}
    pairs = getattr(props, "UserProperty", None) or []
    return {str(k): str(v) for k, v in pairs}


def dumps(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
