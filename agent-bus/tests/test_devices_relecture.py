"""Tests des correctifs de relecture de l'étape 4 (D1-D4, état Zigbee2MQTT, ordre du journal)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from mqtt_agent_bus.devices import (
    MAX_GENERIC_STATE_KEYS,
    DeviceError,
    DeviceRegistry,
    build_device_command,
    build_wled_command,
)
from mqtt_agent_bus.directory import Directory
from mqtt_agent_bus.mcp_core import ToolError
from mqtt_agent_bus.tools import build_agent_tools


class _FakeBus:
    def __init__(self) -> None:
        self.watches: list[tuple[str, object]] = []

    def add_watch(self, topic_filter: str, callback) -> None:
        self.watches.append((topic_filter, callback))


def _msg(topic: str, payload: str) -> SimpleNamespace:
    return SimpleNamespace(topic=topic, payload=payload.encode("utf-8"))


def _generic_device(reg: DeviceRegistry) -> dict:
    reg.observe_generic_messages([{"topic": "garage/porte/etat", "payload": "fermee"}])
    return reg.get_device("mqtt/garage/porte")  # type: ignore[return-value]


# D1 ------------------------------------------------------------------------
def test_generic_command_allowed_under_own_prefix():
    reg = DeviceRegistry(_FakeBus())
    dev = _generic_device(reg)
    topic, payload, _ = build_device_command(dev, params={"topic": "garage/porte/set", "payload": "ouvrir"})
    assert (topic, payload) == ("garage/porte/set", "ouvrir")


@pytest.mark.parametrize("topic", [
    "homeassistant/switch/x/config",
    "wled/salon/api",
    "cmnd/prise/Reset",
    "zigbee2mqtt/bridge/request/permit_join",
    "agents/msg/etituxedo/claude/x/y",
    "$SYS/foo",
    "garage/#",
    "salon/lumiere/set",          # autre appareil
])
def test_generic_command_rejects_foreign_or_driver_topics(topic):
    reg = DeviceRegistry(_FakeBus())
    dev = _generic_device(reg)
    with pytest.raises(DeviceError):
        build_device_command(dev, params={"topic": topic, "payload": "x"})


def test_generic_state_is_bounded():
    reg = DeviceRegistry(_FakeBus())
    msgs = [{"topic": f"capteur/a/t{i}", "payload": str(i)} for i in range(MAX_GENERIC_STATE_KEYS + 20)]
    reg.observe_generic_messages(msgs)
    assert len(reg.get_device("mqtt/capteur/a")["state"]) == MAX_GENERIC_STATE_KEYS  # type: ignore[index]


# D2 ------------------------------------------------------------------------
def _tasmota(reg: DeviceRegistry) -> dict:
    reg._on_tasmota(_msg("tele/prise/LWT", "Online"))
    return reg.get_device("tasmota/prise")  # type: ignore[return-value]


@pytest.mark.parametrize("cmd", ["Reset", "Upgrade", "OtaUrl", "Backlog", "Rule1", "WifiConfig",
                                 "MqttHost", "Password", "Power/../Reset", "Power#", "Power9"])
def test_tasmota_dangerous_commands_rejected(cmd):
    reg = DeviceRegistry(_FakeBus())
    with pytest.raises(DeviceError):
        build_device_command(_tasmota(reg), params={"command": cmd, "value": "1"})


@pytest.mark.parametrize("cmd", ["POWER", "Power2", "Dimmer", "Color", "CT", "HSBColor", "Status"])
def test_tasmota_allowed_commands(cmd):
    reg = DeviceRegistry(_FakeBus())
    topic, payload, _ = build_device_command(_tasmota(reg), params={"command": cmd, "value": "1"})
    assert topic == f"cmnd/prise/{cmd}" and payload == "1"


# D4 ------------------------------------------------------------------------
def test_wled_segment_bounded():
    dev = {"base_topic": "wled/salon"}
    with pytest.raises(DeviceError):
        build_wled_command(dev, params={"color": "#FF0000", "segment": 99})
    _, payload, _ = build_wled_command(dev, params={"color": "#FF0000", "segment": 3})
    assert json.loads(payload)["seg"][0]["id"] == 3


def test_wled_restore_drops_preset_when_colors_restored():
    dev = {"base_topic": "wled/salon"}
    _, payload, _ = build_wled_command(
        dev, action="restore",
        params={"state": {"power": True, "brightness": 90, "color_hex": "#00FF00", "preset": 4}},
    )
    data = json.loads(payload)
    assert "ps" not in data and data["seg"][0]["col"] == [[0, 255, 0]]
    _, payload2, _ = build_wled_command(dev, action="restore", params={"state": {"preset": 4}})
    assert json.loads(payload2)["ps"] == 4


# Zigbee2MQTT ---------------------------------------------------------------
def test_z2m_bridge_offline_marks_devices_offline():
    reg = DeviceRegistry(_FakeBus())
    reg._on_z2m_state(_msg("zigbee2mqtt/bridge/state", '{"state":"online"}'))
    reg._on_z2m_devices(_msg("zigbee2mqtt/bridge/devices", json.dumps(
        [{"friendly_name": "lampe", "ieee_address": "0x1", "definition": {"exposes": []}}])))
    assert reg.get_device("zigbee2mqtt/lampe")["online"] is True  # type: ignore[index]
    reg._on_z2m_state(_msg("zigbee2mqtt/bridge/state", '{"state":"offline"}'))
    assert reg.get_device("zigbee2mqtt/lampe")["online"] is False  # type: ignore[index]


# D3 + ordre du journal ------------------------------------------------------
class _ToolBus(_FakeBus):
    def __init__(self, fail: bool = False) -> None:
        super().__init__()
        self.fail = fail
        self.audit: list[dict] = []
        self.published: list[tuple] = []

    def collect(self, filters, seconds, limit, publish=None):
        if publish is not None:
            self.publish(*publish)
        return []

    def publish(self, topic, payload, qos=0, retain=False):
        if self.fail:
            raise RuntimeError("broker indisponible")
        self.published.append((topic, payload))
        return {}

    def audit_device_command(self, **kw):
        self.audit.append(kw)


def _device_command(bus: _ToolBus):
    directory = Directory(bus)  # type: ignore[arg-type]
    directory.devices._on_wled(_msg("wled/salon/status", "offline"))
    directory.devices._on_wled(_msg("wled/salon/c", "#112233"))
    tools = {t.name: t for t in build_agent_tools(bus, directory, None)}  # type: ignore[arg-type]
    return tools["device_command"].handler


def test_forced_command_is_marked_in_audit():
    bus = _ToolBus()
    _device_command(bus)(device_id="wled/salon", action="on", force=True, listen_seconds=0)
    assert bus.audit[-1]["status"] == "published" and "forced=true" in bus.audit[-1]["detail"]


def test_audit_written_after_publish_and_reports_failure():
    bus = _ToolBus(fail=True)
    with pytest.raises(Exception):
        _device_command(bus)(device_id="wled/salon", action="on", force=True, listen_seconds=0)
    assert bus.audit[-1]["status"] == "publish_failed" and not bus.published


def test_rejected_command_is_audited():
    bus = _ToolBus()
    with pytest.raises((ToolError, DeviceError)):
        _device_command(bus)(device_id="wled/salon", action="danse", force=True, listen_seconds=0)
    assert bus.audit[-1]["status"] == "rejected" and not bus.published
