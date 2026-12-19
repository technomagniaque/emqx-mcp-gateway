"""Découverte universelle d'appareils MQTT et pilote WLED natif (E5, E6, E9).

Protocole pris en charge en abonnement passif (lecture seule au démarrage, zéro publication) :
- **WLED natif** : ``wled/<appareil>/status``, ``g`` (luminosité), ``c`` (couleur hex), ``v`` (XML complet) ;
  commandes sur ``wled/<appareil>/api`` (JSON WLED) ou ``wled/<appareil>``.
- **Home Assistant MQTT Discovery** : réutilise les entités ``homeassistant/.../config`` déjà
  développées par ``Directory``.
- **Zigbee2MQTT** : ``zigbee2mqtt/bridge/devices`` et ``zigbee2mqtt/bridge/state``.
- **Tasmota** : ``tele/+/LWT``, ``tele/+/STATE``, ``stat/+/RESULT``.
- **Homie Convention** : ``homie/+/$name``, ``homie/+/$state``, ``homie/+/$nodes``.
- **Appareils MQTT génériques** : regroupement passif par préfixe sur demande (``register_generic_observation``)
  en ignorant les espaces techniques (``$SYS``, ``$mcp-*``, ``agents/``, ``emqx/``).

Sécurité (E6 / E9) :
- Aucun XML avec ``<!DOCTYPE`` ou ``<!ENTITY`` n'est analysé (protection XXE).
- Toute commande passe par ``build_device_command`` après lecture de l'état connu (``state_before``)
  et est journalisée dans ``AuditLogger`` (mode 0600).
"""

from __future__ import annotations

import json
import re
import threading
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

import paho.mqtt.client as mqtt

from .bus import decode_payload

MAX_DEVICES = 2000
MAX_XML_BYTES = 32 * 1024

WLED_FILTER = "wled/#"
Z2M_DEVICES_FILTER = "zigbee2mqtt/bridge/devices"
Z2M_STATE_FILTER = "zigbee2mqtt/bridge/state"
TASMOTA_FILTERS = ("tele/+/LWT", "tele/+/STATE", "stat/+/RESULT")
HOMIE_FILTERS = ("homie/+/$name", "homie/+/$state", "homie/+/$nodes")

_HEX_COLOR_RE = re.compile(r"^#?([0-9a-fA-F]{6})([0-9a-fA-F]{2})?$")
_RESERVED_PREFIXES = ("$SYS", "$mcp-server", "$mcp-client", "$mcp-rpc", "agents", "emqx", "homeassistant")
# Racines déjà gérées par un pilote validé : interdites au chemin « générique » (D1, relecture 2026-12-06).
_DRIVER_ROOTS = ("wled", "homeassistant", "zigbee2mqtt", "tele", "stat", "cmnd", "tasmota", "homie", "agents", "emqx")
# Commandes Tasmota autorisées (D2) : pilotage d'état uniquement, jamais Reset/Upgrade/Backlog/Rule/WifiConfig…
TASMOTA_ALLOWED_COMMANDS = frozenset({
    "power", "dimmer", "color", "ct", "hsbcolor", "white", "fade", "speed", "scheme", "state", "status",
})
_TASMOTA_POWER_RE = re.compile(r"^power([1-8])?$", re.IGNORECASE)
_TASMOTA_NAME_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")
MAX_GENERIC_STATE_KEYS = 32
WLED_MAX_SEGMENT = 31


class DeviceError(ValueError):
    """Erreur de résolution, de validation ou de commande d'appareil MQTT."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_hex_color(value: str) -> tuple[int, int, int, str]:
    """Valide une couleur hexadécimale (#RRGGBB ou RRGGBB[WW]) -> (r, g, b, '#RRGGBB')."""
    m = _HEX_COLOR_RE.match(value.strip())
    if not m:
        raise DeviceError(f"couleur hexadécimale invalide : {value!r} (attendu #RRGGBB)")
    hex6 = m.group(1).upper()
    return int(hex6[0:2], 16), int(hex6[2:4], 16), int(hex6[4:6], 16), f"#{hex6}"


def parse_wled_xml(raw: bytes | str) -> dict[str, Any]:
    """Parse de façon sûre le payload XML ``wled/<device>/v`` (sans XXE, taille bornée)."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    if len(text) > MAX_XML_BYTES or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}

    state: dict[str, Any] = {}
    ac = root.findtext("ac")
    if ac is not None and ac.isdigit():
        bri = max(0, min(255, int(ac)))
        state["brightness"] = bri
        state["power"] = bri > 0

    cls = [el.text for el in root.findall("cl") if el.text is not None and el.text.isdigit()]
    if len(cls) >= 3:
        r, g, b = (max(0, min(255, int(c))) for c in cls[:3])
        state["rgb"] = [r, g, b]
        state["color_hex"] = f"#{r:02X}{g:02X}{b:02X}"

    for tag, key in (("fx", "effect"), ("sx", "speed"), ("ix", "intensity"), ("ps", "preset"), ("pl", "playlist")):
        val = root.findtext(tag)
        if val is not None:
            try:
                state[key] = int(val)
            except ValueError:
                pass
    desc = root.findtext("ds")
    if desc:
        state["name"] = desc.strip()[:120]
    return state


def build_wled_command(
    device: dict[str, Any],
    *,
    action: str | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[str, str, list[str]]:
    """Construit ``(topic, payload, listen_topics)`` pour un appareil WLED natif.

    Actions prises en charge :
    - ``on`` / ``off`` / ``toggle``
    - ``set`` (ou action omise avec ``params``) : ``on`` (bool), ``brightness`` (0..255),
      ``color`` (``#RRGGBB``) ou ``rgb`` (``[r,g,b]``), ``effect`` (int), ``speed`` (0..255),
      ``intensity`` (0..255), ``preset`` (int), ``transition`` (int dixièmes de seconde).
    - ``restore`` : restaure un instantané ``state`` (issu de ``state_before``).
    """
    base = str(device.get("base_topic") or "").rstrip("/")
    if not base:
        raise DeviceError("topic de base WLED manquant")
    api_topic = f"{base}/api"
    listen = [f"{base}/g", f"{base}/c", f"{base}/v"]
    p = dict(params or {})
    act = (action or "set").strip().lower()

    if act == "on":
        return api_topic, json.dumps({"on": True, "v": True}), listen
    if act == "off":
        return api_topic, json.dumps({"on": False, "v": True}), listen
    if act == "toggle":
        return api_topic, json.dumps({"on": "t", "v": True}), listen
    if act == "restore":
        src = p.get("state") if isinstance(p.get("state"), dict) else p
        p = {
            k: src[k]
            for k in ("power", "on", "brightness", "rgb", "color", "color_hex", "effect", "speed", "intensity", "preset")
            if k in src and src[k] is not None
        }
        if "power" in p and "on" not in p:
            p["on"] = bool(p.pop("power"))
        if "color_hex" in p and "rgb" not in p and "color" not in p:
            p["color"] = p.pop("color_hex")
        p.pop("color_hex", None)
        # WLED applique « ps » après « seg » : un preset écraserait les couleurs restaurées (D4).
        if "preset" in p and any(k in p for k in ("rgb", "color", "effect", "speed", "intensity", "brightness")):
            p.pop("preset")
        act = "set"

    if act != "set":
        raise DeviceError(f"action WLED inconnue : {action!r} (attendu : on, off, toggle, set, restore)")

    payload: dict[str, Any] = {"v": True}
    if "on" in p:
        payload["on"] = bool(p["on"])
    if "brightness" in p:
        bri = int(p["brightness"])
        if not 0 <= bri <= 255:
            raise DeviceError("brightness WLED doit être compris entre 0 et 255")
        payload["bri"] = bri
        if "on" not in payload:
            payload["on"] = bri > 0
    if "preset" in p:
        payload["ps"] = int(p["preset"])
    if "transition" in p:
        payload["transition"] = max(0, min(65535, int(p["transition"])))

    seg: dict[str, Any] = {}
    if "rgb" in p:
        rgb = p["rgb"]
        if not isinstance(rgb, (list, tuple)) or len(rgb) < 3:
            raise DeviceError("rgb WLED doit contenir au moins 3 entiers [r, g, b]")
        vals = [int(c) for c in rgb[:3]]
        if any(not 0 <= c <= 255 for c in vals):
            raise DeviceError("chaque composante rgb WLED doit être entre 0 et 255")
        seg["col"] = [vals]
    elif "color" in p:
        r, g, b, _hex = parse_hex_color(str(p["color"]))
        seg["col"] = [[r, g, b]]

    for k, wled_k, lo, hi in (
        ("effect", "fx", 0, 255),
        ("speed", "sx", 0, 255),
        ("intensity", "ix", 0, 255),
    ):
        if k in p:
            val = int(p[k])
            if not lo <= val <= hi:
                raise DeviceError(f"{k} WLED doit être entre {lo} et {hi}")
            seg[wled_k] = val

    if seg:
        seg_id = int(p.get("segment", 0))
        if not 0 <= seg_id <= WLED_MAX_SEGMENT:
            raise DeviceError(f"segment WLED doit être entre 0 et {WLED_MAX_SEGMENT}")
        seg["id"] = seg_id
        payload["seg"] = [seg]
        if "on" not in payload:
            payload["on"] = True

    if len(payload) <= 1:
        raise DeviceError("aucun paramètre WLED fourni (on, brightness, color/rgb, effect, speed, intensity, preset)")
    return api_topic, json.dumps(payload, separators=(",", ":")), listen


class DeviceRegistry:
    """Annuaire unifié multi-protocoles des appareils MQTT découverts."""

    def __init__(self, bus: Any, directory: Any | None = None) -> None:
        self._bus = bus
        self._directory = directory
        self._lock = threading.Lock()
        self._devices: dict[str, dict[str, Any]] = {}
        self._z2m_bridge_online: bool | None = None

        bus.add_watch(WLED_FILTER, self._on_wled)
        bus.add_watch(Z2M_DEVICES_FILTER, self._on_z2m_devices)
        bus.add_watch(Z2M_STATE_FILTER, self._on_z2m_state)
        for flt in TASMOTA_FILTERS:
            bus.add_watch(flt, self._on_tasmota)
        for flt in HOMIE_FILTERS:
            bus.add_watch(flt, self._on_homie)

    def _upsert(self, device_id: str, protocol: str, defaults: dict[str, Any]) -> dict[str, Any] | None:
        if device_id not in self._devices and len(self._devices) >= MAX_DEVICES:
            return None
        dev = self._devices.setdefault(
            device_id,
            {
                "device_id": device_id,
                "protocol": protocol,
                "online": None,
                "state": {},
                "topics": {},
                **defaults,
            },
        )
        dev["seen_at"] = _now_iso()
        return dev

    # -------------------------------------------------------------- WLED
    def _on_wled(self, msg: mqtt.MQTTMessage) -> None:
        parts = msg.topic.split("/")
        if len(parts) < 2 or parts[0] != "wled":
            return
        name = parts[1]
        if not name or name in ("all",):
            return
        suffix = "/".join(parts[2:]) if len(parts) > 2 else ""
        # Ignorer les topics purement commande si émis par quelqu'un d'autre
        if suffix in ("api", "col"):
            return
        device_id = f"wled/{name}"
        base = f"wled/{name}"
        raw = msg.payload.decode("utf-8", errors="replace").strip()
        with self._lock:
            dev = self._upsert(
                device_id,
                "wled",
                {
                    "name": name,
                    "base_topic": base,
                    "topics": {
                        "status": f"{base}/status",
                        "state_xml": f"{base}/v",
                        "brightness": f"{base}/g",
                        "color": f"{base}/c",
                        "command": base,
                        "api": f"{base}/api",
                    },
                    "capabilities": ["on_off", "brightness", "rgb_color", "effect", "preset", "restore"],
                },
            )
            if dev is None:
                return
            state = dev["state"]
            if suffix == "status":
                low = raw.lower()
                if low == "online":
                    dev["online"] = True
                elif low in ("offline", ""):
                    dev["online"] = False
            elif suffix == "g":
                if raw.isdigit():
                    bri = max(0, min(255, int(raw)))
                    state["brightness"] = bri
                    state["power"] = bri > 0
                    if dev["online"] is None:
                        dev["online"] = True
            elif suffix == "c":
                if raw:
                    try:
                        r, g, b, hx = parse_hex_color(raw)
                        state["rgb"] = [r, g, b]
                        state["color_hex"] = hx
                    except DeviceError:
                        state["color_raw"] = raw[:32]
            elif suffix == "v":
                parsed = parse_wled_xml(msg.payload)
                if parsed:
                    if "name" in parsed:
                        dev["name"] = parsed.pop("name")
                    state.update(parsed)
                    if dev["online"] is None:
                        dev["online"] = True

    # ------------------------------------------------------- Zigbee2MQTT
    def _on_z2m_state(self, msg: mqtt.MQTTMessage) -> None:
        raw = msg.payload.decode("utf-8", errors="replace").strip()
        data = decode_payload(msg.payload)
        state_str = data.get("state") if isinstance(data, dict) else raw
        online = str(state_str).lower() == "online"
        with self._lock:
            self._z2m_bridge_online = online
            for dev in self._devices.values():
                if dev["protocol"] == "zigbee2mqtt":
                    dev["online"] = online

    def _on_z2m_devices(self, msg: mqtt.MQTTMessage) -> None:
        data = decode_payload(msg.payload)
        if not isinstance(data, list):
            return
        with self._lock:
            for item in data:
                if not isinstance(item, dict):
                    continue
                if item.get("type") == "Coordinator":
                    continue
                fname = str(item.get("friendly_name") or item.get("ieee_address") or "").strip()
                if not fname:
                    continue
                device_id = f"zigbee2mqtt/{fname}"
                definition = item.get("definition") if isinstance(item.get("definition"), dict) else {}
                exposes = definition.get("exposes") if isinstance(definition.get("exposes"), list) else []
                caps = [str(e.get("type") or e.get("property") or "") for e in exposes if isinstance(e, dict)]
                dev = self._upsert(
                    device_id,
                    "zigbee2mqtt",
                    {
                        "name": fname,
                        "ieee_address": item.get("ieee_address"),
                        "model": definition.get("model"),
                        "vendor": definition.get("vendor"),
                        "topics": {
                            "state": f"zigbee2mqtt/{fname}",
                            "command": f"zigbee2mqtt/{fname}/set",
                            "get": f"zigbee2mqtt/{fname}/get",
                        },
                        "capabilities": [c for c in caps if c],
                    },
                )
                if dev is not None and dev["online"] is None and self._z2m_bridge_online is not None:
                    dev["online"] = self._z2m_bridge_online

    # ----------------------------------------------------------- Tasmota
    def _on_tasmota(self, msg: mqtt.MQTTMessage) -> None:
        parts = msg.topic.split("/")
        if len(parts) != 3:
            return
        prefix, dev_topic, kind = parts
        if not dev_topic:
            return
        device_id = f"tasmota/{dev_topic}"
        raw = msg.payload.decode("utf-8", errors="replace").strip()
        with self._lock:
            dev = self._upsert(
                device_id,
                "tasmota",
                {
                    "name": dev_topic,
                    "topics": {
                        "lwt": f"tele/{dev_topic}/LWT",
                        "state": f"tele/{dev_topic}/STATE",
                        "result": f"stat/{dev_topic}/RESULT",
                        "command_prefix": f"cmnd/{dev_topic}",
                        "command": f"cmnd/{dev_topic}/POWER",
                    },
                    "capabilities": ["on_off", "cmnd"],
                },
            )
            if dev is None:
                return
            if prefix == "tele" and kind == "LWT":
                dev["online"] = raw.lower() == "online"
            elif kind in ("STATE", "RESULT"):
                data = decode_payload(msg.payload)
                if isinstance(data, dict):
                    for k in ("POWER", "POWER1", "POWER2", "Dimmer", "Color", "CT", "HSBColor"):
                        if k in data:
                            dev["state"][k.lower()] = data[k]
                    if "POWER" in data:
                        dev["state"]["power"] = str(data["POWER"]).upper() == "ON"
                    elif "POWER1" in data:
                        dev["state"]["power"] = str(data["POWER1"]).upper() == "ON"
                    if dev["online"] is None:
                        dev["online"] = True

    # ------------------------------------------------------------- Homie
    def _on_homie(self, msg: mqtt.MQTTMessage) -> None:
        parts = msg.topic.split("/")
        if len(parts) != 3 or parts[0] != "homie":
            return
        dev_name, prop = parts[1], parts[2]
        if not dev_name:
            return
        device_id = f"homie/{dev_name}"
        raw = msg.payload.decode("utf-8", errors="replace").strip()
        with self._lock:
            dev = self._upsert(
                device_id,
                "homie",
                {
                    "name": dev_name,
                    "topics": {"base": f"homie/{dev_name}", "state": f"homie/{dev_name}/$state"},
                    "capabilities": [],
                },
            )
            if dev is None:
                return
            if prop == "$name" and raw:
                dev["name"] = raw[:120]
            elif prop == "$state":
                dev["state"]["homie_state"] = raw
                dev["online"] = raw == "ready"
            elif prop == "$nodes" and raw:
                nodes = [n.strip() for n in raw.split(",") if n.strip()]
                dev["capabilities"] = nodes

    # ------------------------------------------------------- Génériques
    def observe_generic_messages(self, messages: list[dict[str, Any]]) -> int:
        """Enregistre des appareils génériques observés passivement sur des topics inconnus."""
        added = 0
        with self._lock:
            for m in messages:
                topic = str(m.get("topic") or "")
                if not topic:
                    continue
                parts = topic.split("/")
                root = parts[0]
                if root in _RESERVED_PREFIXES or root in ("wled", "zigbee2mqtt", "tele", "stat", "cmnd", "homie"):
                    continue
                dev_key = "/".join(parts[:2]) if len(parts) >= 2 else root
                device_id = f"mqtt/{dev_key}"
                is_new = device_id not in self._devices
                dev = self._upsert(
                    device_id,
                    "generic",
                    {
                        "name": dev_key,
                        "topics": {"observed": []},
                        "capabilities": ["mqtt_publish"],
                    },
                )
                if dev is None:
                    continue
                if is_new:
                    added += 1
                obs = dev["topics"].setdefault("observed", [])
                if topic not in obs and len(obs) < 32:
                    obs.append(topic)
                preview = m.get("payload")
                if topic not in dev["state"] and len(dev["state"]) >= MAX_GENERIC_STATE_KEYS:
                    continue
                dev["state"][topic] = preview if isinstance(preview, (dict, list, int, float, bool)) else str(preview)[:160]
        return added

    # ------------------------------------------------ Consolidation & lecture
    def _ha_as_devices(self) -> list[dict[str, Any]]:
        if self._directory is None:
            return []
        out: list[dict[str, Any]] = []
        for ent in self._directory.list_ha_entities():
            disc_id = ent["discovery_id"]
            topics = {
                k: ent[k]
                for k in ("state_topic", "command_topic", "availability_topic", "brightness_command_topic")
                if k in ent
            }
            out.append({
                "device_id": f"ha/{disc_id}",
                "protocol": "homeassistant",
                "name": ent.get("name") or ent.get("device") or disc_id,
                "component": ent.get("component"),
                "device": ent.get("device"),
                "online": None,
                "state": {},
                "topics": topics,
                "payload_on": ent.get("payload_on"),
                "payload_off": ent.get("payload_off"),
                "capabilities": [k for k in ("command_topic", "brightness_command_topic") if k in ent],
            })
        return out

    def list_devices(
        self,
        *,
        protocol: str = "",
        online_only: bool = False,
        contains: str = "",
    ) -> list[dict[str, Any]]:
        proto = protocol.strip().lower()
        needle = contains.strip().lower()
        with self._lock:
            items = [json.loads(json.dumps(d)) for d in self._devices.values()]
        items.extend(self._ha_as_devices())
        filtered = [
            d
            for d in items
            if (not proto or d.get("protocol") == proto)
            and (not online_only or d.get("online") is True)
            and (not needle or needle in json.dumps(d, ensure_ascii=False).lower())
        ]
        return sorted(filtered, key=lambda d: (str(d.get("protocol", "")), str(d.get("device_id", ""))))

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        key = device_id.strip()
        with self._lock:
            if key in self._devices:
                return json.loads(json.dumps(self._devices[key]))
            # Tolérer le nom court WLED (ex. 'salon' -> 'wled/salon') si non ambigu
            matches = [d for d in self._devices.values() if d.get("name") == key]
            if len(matches) == 1:
                return json.loads(json.dumps(matches[0]))
        for ha_dev in self._ha_as_devices():
            if ha_dev["device_id"] == key or ha_dev["device_id"] == f"ha/{key}":
                return ha_dev
        return None

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        with self._lock:
            for d in self._devices.values():
                p = str(d.get("protocol", "unknown"))
                counts[p] = counts.get(p, 0) + 1
        ha_n = len(self._directory.ha_entities) if self._directory is not None else 0
        if ha_n:
            counts["homeassistant"] = ha_n
        return {"devices_total": sum(counts.values()), "devices_by_protocol": counts}


def _check_generic_topic(device: dict[str, Any], topic: str) -> None:
    """D1 : un appareil générique ne publie que sous son propre préfixe découvert.

    La publication libre reste possible par l'outil explicite ``mqtt_publish``.
    """
    if "+" in topic or "#" in topic or topic.startswith("$") or "\x00" in topic:
        raise DeviceError(f"topic générique invalide : {topic!r}")
    if topic.split("/")[0] in _DRIVER_ROOTS:
        raise DeviceError(f"topic {topic!r} réservé à un pilote validé (utiliser son device_id) ou à mqtt_publish")
    observed = [str(t) for t in ((device.get("topics") or {}).get("observed") or [])]
    base = str(device.get("name") or "")
    if topic in observed or (base and (topic == base or topic.startswith(base + "/"))):
        return
    raise DeviceError(f"topic {topic!r} hors du préfixe de l'appareil générique {device.get('device_id')!r}")


def build_device_command(
    device: dict[str, Any],
    *,
    action: str | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[str, str, list[str]]:
    """Construit ``(topic, payload, listen_topics)`` selon le protocole de l'appareil."""
    proto = str(device.get("protocol") or "")
    p = dict(params or {})
    act = (action or "").strip().lower()

    if proto == "wled":
        return build_wled_command(device, action=action, params=params)

    if proto == "zigbee2mqtt":
        cmd_topic = (device.get("topics") or {}).get("command")
        state_topic = (device.get("topics") or {}).get("state")
        if not cmd_topic:
            raise DeviceError(f"command_topic absent pour {device['device_id']}")
        body = dict(p)
        if act in ("on", "off", "toggle") and "state" not in body:
            body["state"] = act.upper()
        if not body:
            raise DeviceError("commande Zigbee2MQTT vide (fournir action ou params)")
        return cmd_topic, json.dumps(body, separators=(",", ":")), [state_topic] if state_topic else []

    if proto == "tasmota":
        prefix = (device.get("topics") or {}).get("command_prefix")
        res_topic = (device.get("topics") or {}).get("result")
        if not prefix:
            raise DeviceError(f"command_prefix absent pour {device['device_id']}")
        cmd = str(p.get("command") or "POWER").strip()
        if not _TASMOTA_NAME_RE.match(cmd) or not (
            cmd.lower() in TASMOTA_ALLOWED_COMMANDS or _TASMOTA_POWER_RE.match(cmd)
        ):
            raise DeviceError(
                f"commande Tasmota refusée : {cmd!r} (autorisées : Power[1-8], "
                + ", ".join(sorted(c for c in TASMOTA_ALLOWED_COMMANDS if c != "power")) + ")"
            )
        if act in ("on", "off", "toggle"):
            val = act.upper()
        elif "value" in p:
            val = str(p["value"])
        elif "brightness" in p:
            cmd = "Dimmer"
            val = str(max(0, min(100, int(p["brightness"]))))
        else:
            raise DeviceError("commande Tasmota invalide (fournir action on/off/toggle ou params.command/value)")
        return f"{prefix}/{cmd}", val, [res_topic] if res_topic else []

    if proto == "homeassistant":
        topics = device.get("topics") or {}
        cmd_topic = topics.get("command_topic")
        state_topic = topics.get("state_topic")
        if not cmd_topic:
            raise DeviceError(f"aucun command_topic sur l'entité {device['device_id']} (capteur en lecture seule ?)")
        if act == "on":
            payload = str(device.get("payload_on") or "ON")
        elif act == "off":
            payload = str(device.get("payload_off") or "OFF")
        elif "payload" in p:
            payload = p["payload"] if isinstance(p["payload"], str) else json.dumps(p["payload"])
        else:
            raise DeviceError("commande Home Assistant invalide (action on/off ou params.payload)")
        return cmd_topic, payload, [state_topic] if state_topic else []

    if proto == "generic":
        cmd_topic = str(p.get("topic") or "").strip()
        if not cmd_topic or "payload" not in p:
            raise DeviceError("appareil générique : fournir params.topic et params.payload")
        _check_generic_topic(device, cmd_topic)
        payload = p["payload"] if isinstance(p["payload"], str) else json.dumps(p["payload"])
        listen = [str(t) for t in (p.get("listen_topics") or [])]
        return cmd_topic, payload, listen

    raise DeviceError(f"protocole non pris en charge pour commande : {proto!r}")
