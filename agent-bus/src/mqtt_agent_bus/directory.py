"""Découverte automatique et permanente de ce qui est connecté à EMQX, par MQTT uniquement.

Sources (toutes en abonnement permanent, donc l'annuaire est déjà rempli
quand un outil le consulte) :

* ``$mcp-server/presence/+/#``       serveurs MCP over MQTT (présence retenue, spec mqtt.ai)
* ``<clients_topic>/#``              annuaire des clients MQTT, publié en retenu par une
                                     règle EMQX (voir deploy/emqx/README.md)
* ``$SYS/brokers/+/clients/+/+``     événements connected/disconnected d'EMQX (temps réel)
* ``homeassistant/.../config``       entités MQTT discovery de Home Assistant
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any

import paho.mqtt.client as mqtt

from .bus import AgentBus, decode_payload
from .devices import DeviceRegistry

MCP_PRESENCE_FILTER = "$mcp-server/presence/+/#"
SYS_CLIENT_EVENTS_FILTER = "$SYS/brokers/+/clients/+/+"
HA_CONFIG_FILTERS = ("homeassistant/+/+/config", "homeassistant/+/+/+/config")
MAX_ENTRIES = 5000  # par annuaire : borne la mémoire face à un client malveillant


def _room(table: dict, key: str) -> bool:
    return key in table or len(table) < MAX_ENTRIES

# Abréviations courantes de MQTT discovery (Home Assistant).
_HA_ABBREVIATIONS = {
    "stat_t": "state_topic",
    "cmd_t": "command_topic",
    "avty_t": "availability_topic",
    "json_attr_t": "json_attributes_topic",
    "uniq_id": "unique_id",
    "obj_id": "object_id",
    "dev_cla": "device_class",
    "unit_of_meas": "unit_of_measurement",
    "val_tpl": "value_template",
    "cmd_tpl": "command_template",
    "pl_on": "payload_on",
    "pl_off": "payload_off",
    "pl_prs": "payload_press",
    "bri_cmd_t": "brightness_command_topic",
    "bri_stat_t": "brightness_state_topic",
    "pos_t": "position_topic",
    "set_pos_t": "set_position_topic",
    "mode_cmd_t": "mode_command_topic",
    "temp_cmd_t": "temperature_command_topic",
    "dev": "device",
}
_HA_KEEP = (
    "name", "unique_id", "device_class", "unit_of_measurement", "state_topic",
    "command_topic", "availability_topic", "json_attributes_topic", "payload_on",
    "payload_off", "payload_press", "brightness_command_topic", "position_topic",
    "set_position_topic", "mode_command_topic", "temperature_command_topic", "options",
    "min", "max", "step",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def expand_ha_config(config: dict[str, Any]) -> dict[str, Any]:
    """Développe les abréviations HA et substitue la base ``~`` dans les topics."""
    expanded = {_HA_ABBREVIATIONS.get(k, k): v for k, v in config.items()}
    base = expanded.pop("~", None)
    if isinstance(base, str):
        for key, value in list(expanded.items()):
            if key.endswith("_topic") and isinstance(value, str):
                if value.startswith("~"):
                    expanded[key] = base + value[1:]
                elif value.endswith("~"):
                    expanded[key] = value[:-1] + base
    return expanded


class Directory:
    def __init__(self, bus: AgentBus, clients_topic: str = "emqx/clients") -> None:
        self._bus = bus
        self._lock = threading.Lock()
        self._clients_topic = clients_topic.rstrip("/")
        self.mcp_servers: dict[str, dict[str, Any]] = {}
        self.clients: dict[str, dict[str, Any]] = {}
        self.ha_entities: dict[str, dict[str, Any]] = {}
        bus.add_watch(MCP_PRESENCE_FILTER, self._on_mcp_presence)
        bus.add_watch(f"{self._clients_topic}/#", self._on_client_record)
        bus.add_watch(SYS_CLIENT_EVENTS_FILTER, self._on_sys_client_event)
        for topic_filter in HA_CONFIG_FILTERS:
            bus.add_watch(topic_filter, self._on_ha_config)
        self.devices = DeviceRegistry(bus, directory=self)

    # ------------------------------------------------------------ MCP servers
    def _on_mcp_presence(self, msg: mqtt.MQTTMessage) -> None:
        rest = msg.topic[len("$mcp-server/presence/") :]
        server_id, _, server_name = rest.partition("/")
        if not server_id or not server_name:
            return
        entry_key = f"{server_id}/{server_name}"
        hub_offline_host: str | None = None
        with self._lock:
            if not msg.payload:
                self.mcp_servers.pop(entry_key, None)
                self.mcp_servers.pop(server_id, None)  # rétrocompatibilité
                # Règle Q1/§6.1/D1 : présence du hub (agents/<host>/hub ou hub/<host>)
                # vide => tous ses serveurs exportés (même server_id) et tous les agents
                # de cette machine hors ligne.
                parts = server_name.split("/")
                if len(parts) == 3 and parts[0] == "agents" and parts[2] == "hub":
                    hub_offline_host = parts[1]
                elif server_name.startswith("hub/"):
                    hub_offline_host = server_name.split("/", 1)[1]
                if hub_offline_host:
                    stale = [
                        k for k, v in self.mcp_servers.items() if v.get("server_id") == server_id
                    ]
                    for k in stale:
                        self.mcp_servers.pop(k, None)
            else:
                data = decode_payload(msg.payload)
                params = data.get("params", {}) if isinstance(data, dict) else {}
                if not isinstance(params, dict) or not _room(self.mcp_servers, entry_key):
                    return
                self.mcp_servers[entry_key] = {
                    "server_id": server_id,
                    "server_name": server_name,
                    "description": params.get("description", ""),
                    "meta": params.get("meta", {}),
                    "seen_at": _now_iso(),
                }
        if hub_offline_host and hasattr(self._bus, "mark_host_offline"):
            self._bus.mark_host_offline(hub_offline_host)

    def list_mcp_servers(self, name_filter: str = "#") -> list[dict[str, Any]]:
        with self._lock:
            servers = [dict(s) for s in self.mcp_servers.values()]
        return sorted(
            (s for s in servers if mqtt.topic_matches_sub(name_filter, s["server_name"])),
            key=lambda s: (s["server_name"], s["server_id"]),
        )

    def resolve_mcp_server(self, server: str) -> dict[str, Any] | None:
        """Accepte un server_name, un server_id ou 'server_id/server_name'."""
        with self._lock:
            if server in self.mcp_servers:
                return dict(self.mcp_servers[server])
            matches = sorted(
                (s for s in self.mcp_servers.values() if s["server_name"] == server),
                key=lambda s: s["server_id"],
            )
            if matches:
                return dict(matches[0])
            by_id = sorted(
                (s for s in self.mcp_servers.values() if s["server_id"] == server),
                key=lambda s: s["server_name"],
            )
            return dict(by_id[0]) if by_id else None

    # ----------------------------------------------------------- MQTT clients
    def _on_client_record(self, msg: mqtt.MQTTMessage) -> None:
        clientid = msg.topic[len(self._clients_topic) + 1 :]
        if not clientid:
            return
        with self._lock:
            if not msg.payload:
                self.clients.pop(clientid, None)
                return
            data = decode_payload(msg.payload)
            if isinstance(data, dict) and _room(self.clients, clientid):
                record = self.clients.setdefault(clientid, {"clientid": clientid})
                record.update(data)
                record["source"] = "rule"

    def _on_sys_client_event(self, msg: mqtt.MQTTMessage) -> None:
        parts = msg.topic.split("/")
        if len(parts) < 6 or parts[-1] not in {"connected", "disconnected"}:
            return
        data = decode_payload(msg.payload)
        if not isinstance(data, dict):
            return
        clientid = str(data.get("clientid") or parts[-2])
        with self._lock:
            if not _room(self.clients, clientid):
                return
            record = self.clients.setdefault(clientid, {"clientid": clientid, "source": "$SYS"})
            record["online"] = parts[-1] == "connected"
            for key in ("username", "ipaddress", "proto_ver", "connected_at", "disconnected_at", "reason"):
                if key in data:
                    record[key] = data[key]
            record["last_event_at"] = _now_iso()

    def list_clients(self, online_only: bool = True, contains: str = "") -> list[dict[str, Any]]:
        needle = contains.lower()
        with self._lock:
            clients = [dict(c) for c in self.clients.values()]
        selected = [
            c for c in clients
            if (not online_only or c.get("online", True))
            and (not needle or needle in str(c.get("clientid", "")).lower()
                 or needle in str(c.get("username", "")).lower())
        ]
        return sorted(selected, key=lambda c: str(c.get("clientid")))

    # ------------------------------------------------------------ HA entities
    def _on_ha_config(self, msg: mqtt.MQTTMessage) -> None:
        parts = msg.topic.split("/")
        component = parts[1]
        key = "/".join(parts[1:-1])
        with self._lock:
            if not msg.payload:
                self.ha_entities.pop(key, None)
                return
            data = decode_payload(msg.payload)
            if not isinstance(data, dict) or not _room(self.ha_entities, key):
                return
            expanded = expand_ha_config(data)
            entity = {"component": component, "discovery_id": key}
            entity.update({k: expanded[k] for k in _HA_KEEP if k in expanded})
            device = expanded.get("device")
            if isinstance(device, dict):
                entity["device"] = device.get("name") or device.get("mdl") or device.get("model")
            self.ha_entities[key] = entity

    def list_ha_entities(self, component: str = "", contains: str = "") -> list[dict[str, Any]]:
        needle = contains.lower()
        with self._lock:
            entities = [dict(e) for e in self.ha_entities.values()]
        selected = [
            e for e in entities
            if (not component or e["component"] == component)
            and (not needle or needle in json_text(e).lower())
        ]
        return sorted(selected, key=lambda e: e["discovery_id"])

    def summary(self) -> dict[str, Any]:
        with self._lock:
            online = sum(1 for c in self.clients.values() if c.get("online", True))
            components: dict[str, int] = {}
            for entity in self.ha_entities.values():
                components[entity["component"]] = components.get(entity["component"], 0) + 1
            return {
                "mcp_servers": len(self.mcp_servers),
                "mqtt_clients_online": online,
                "mqtt_clients_known": len(self.clients),
                "ha_entities": len(self.ha_entities),
                "ha_components": components,
                **self.devices.summary(),
            }


def json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)
