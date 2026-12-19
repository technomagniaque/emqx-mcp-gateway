"""Tests unitaires étape 4 — Découverte universelle d'appareils MQTT, pilote WLED et S1."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.devices import (
    DeviceError,
    DeviceRegistry,
    build_device_command,
    build_wled_command,
    parse_hex_color,
    parse_wled_xml,
)
from mqtt_agent_bus.directory import Directory
from mqtt_agent_bus.hub import MachineHub


class _FakeBus:
    def __init__(self) -> None:
        self.watches: list[tuple[str, object]] = []

    def add_watch(self, topic_filter: str, callback) -> None:
        self.watches.append((topic_filter, callback))


def _msg(topic: str, payload: str | bytes) -> SimpleNamespace:
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return SimpleNamespace(topic=topic, payload=raw)


# ---------------------------------------------------------------------------
# 1. WLED XML, couleurs hexadécimales, XXE, commandes et restauration
# ---------------------------------------------------------------------------
def test_wled_xml_parsing_and_xxe_rejection():
    xml = (
        "<vs><ac>180</ac><cl>10</cl><cl>200</cl><cl>255</cl>"
        "<fx>12</fx><sx>128</sx><ix>90</ix><ps>3</ps><ds>Bandeau Bureau</ds></vs>"
    )
    parsed = parse_wled_xml(xml)
    assert parsed == {
        "brightness": 180,
        "power": True,
        "rgb": [10, 200, 255],
        "color_hex": "#0AC8FF",
        "effect": 12,
        "speed": 128,
        "intensity": 90,
        "preset": 3,
        "name": "Bandeau Bureau",
    }

    # Protection XXE : tout XML contenant DOCTYPE/ENTITY est ignoré
    xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><vs><ac>100</ac><ds>&xxe;</ds></vs>'
    assert parse_wled_xml(xxe) == {}


def test_wled_command_builder_and_restore():
    dev = {"device_id": "wled/bureau", "protocol": "wled", "base_topic": "wled/bureau"}

    topic, payload, listen = build_wled_command(
        dev, action="set", params={"brightness": 210, "color": "#112233", "effect": 5, "speed": 100}
    )
    assert topic == "wled/bureau/api"
    body = json.loads(payload)
    assert body["on"] is True
    assert body["bri"] == 210
    assert body["seg"] == [{"col": [[17, 34, 51]], "fx": 5, "sx": 100, "id": 0}]
    assert "wled/bureau/v" in listen

    # Restauration d'un état sauvegardé (state_before)
    _, rest_payload, _ = build_wled_command(
        dev,
        action="restore",
        params={"state": {"power": True, "brightness": 128, "rgb": [255, 136, 0], "effect": 0}},
    )
    rest = json.loads(rest_payload)
    assert rest["on"] is True
    assert rest["bri"] == 128
    assert rest["seg"][0]["col"] == [[255, 136, 0]]

    # Validation des bornes
    with pytest.raises(DeviceError):
        build_wled_command(dev, action="set", params={"brightness": 300})
    with pytest.raises(DeviceError):
        parse_hex_color("not-a-color")


# ---------------------------------------------------------------------------
# 2. Découverte multi-protocoles (WLED, HA, Zigbee2MQTT, Tasmota, Homie, générique)
# ---------------------------------------------------------------------------
def test_device_registry_discovers_all_protocols_and_builds_commands():
    bus = _FakeBus()
    directory = Directory(bus)  # type: ignore[arg-type]
    reg = directory.devices

    # WLED
    reg._on_wled(_msg("wled/salon/status", "online"))
    reg._on_wled(_msg("wled/salon/g", "140"))
    reg._on_wled(_msg("wled/salon/c", "#FF00AA"))

    # Home Assistant Discovery
    directory._on_ha_config(
        _msg(
            "homeassistant/switch/prise_bureau/config",
            json.dumps({
                "name": "Prise Bureau",
                "stat_t": "zigbee2mqtt/prise_bureau",
                "cmd_t": "zigbee2mqtt/prise_bureau/set",
                "pl_on": "ON",
                "pl_off": "OFF",
            }),
        )
    )

    # Zigbee2MQTT
    reg._on_z2m_state(_msg("zigbee2mqtt/bridge/state", json.dumps({"state": "online"})))
    reg._on_z2m_devices(
        _msg(
            "zigbee2mqtt/bridge/devices",
            json.dumps([
                {"type": "Coordinator", "friendly_name": "Coordinator"},
                {
                    "type": "Router",
                    "friendly_name": "lampe_chambre",
                    "ieee_address": "0x00158d0001",
                    "definition": {"vendor": "IKEA", "model": "LED1924G9", "exposes": [{"type": "light"}]},
                },
            ]),
        )
    )

    # Tasmota
    reg._on_tasmota(_msg("tele/prise_lab/LWT", "Online"))
    reg._on_tasmota(_msg("tele/prise_lab/STATE", json.dumps({"POWER": "ON", "Dimmer": 75})))

    # Homie
    reg._on_homie(_msg("homie/thermostat1/$name", "Thermostat Salon"))
    reg._on_homie(_msg("homie/thermostat1/$state", "ready"))
    reg._on_homie(_msg("homie/thermostat1/$nodes", "temp,relay"))

    # Appareil MQTT générique (et exclusion des espaces réservés)
    added = reg.observe_generic_messages([
        {"topic": "$SYS/broker/uptime", "payload": "100"},
        {"topic": "agents/presence/claude/etituxedo/a", "payload": "{}"},
        {"topic": "garage/porte/etat", "payload": "fermee"},
    ])
    assert added == 1

    all_devs = reg.list_devices()
    protocols = {d["protocol"] for d in all_devs}
    assert protocols == {"wled", "homeassistant", "zigbee2mqtt", "tasmota", "homie", "generic"}

    # Vérification commandes multi-protocoles
    t_z2m, p_z2m, _ = build_device_command(reg.get_device("zigbee2mqtt/lampe_chambre"), action="on")  # type: ignore[arg-type]
    assert t_z2m == "zigbee2mqtt/lampe_chambre/set" and json.loads(p_z2m) == {"state": "ON"}

    t_tas, p_tas, _ = build_device_command(reg.get_device("tasmota/prise_lab"), action="off")  # type: ignore[arg-type]
    assert t_tas == "cmnd/prise_lab/POWER" and p_tas == "OFF"

    t_ha, p_ha, _ = build_device_command(reg.get_device("ha/switch/prise_bureau"), action="on")  # type: ignore[arg-type]
    assert t_ha == "zigbee2mqtt/prise_bureau/set" and p_ha == "ON"


# ---------------------------------------------------------------------------
# 3. Non-régression S1 : bascule MQTT 5 -> 3.1.1 limitée aux codes 132 et 1
# ---------------------------------------------------------------------------
def test_s1_fallback_only_on_protocol_version_refusal(tmp_path):
    empty = tmp_path / "empty.env"
    empty.write_text("", encoding="utf-8")
    cfg = load_config({
        "MQTT_AGENT_BUS_CONFIG": str(empty),
        "MQTT_HOST": "broker.test",
        "AGENT_HOST": "s1test",
        "MQTT_PROTOCOL": "auto",
    })
    hub = MachineHub(cfg)
    assert hub.status()["fell_back_311"] is False

    # Seuls 132 (MQTT 5 Unsupported Protocol Version) et 1 (MQTT 3.1.1 CONNACK) déclenchent
    assert hub._should_fallback_to_311(SimpleNamespace(value=132)) is True
    assert hub._should_fallback_to_311(SimpleNamespace(value=1)) is True

    # Aucune autre erreur ne doit déclencher la bascule (ni 129, ni 130, ni 135, ni texte)
    for bad in (
        SimpleNamespace(value=129),
        SimpleNamespace(value=130),
        SimpleNamespace(value=135),
        "Malformed packet",
        "Protocol error",
        "Unsupported feature",
    ):
        assert hub._should_fallback_to_311(bad) is False, f"faux positif S1 sur {bad!r}"
