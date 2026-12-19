"""Test d'intégration étape 4 — Découverte multi-protocoles et émulateur WLED sur Mosquitto Docker."""

from __future__ import annotations

import io
import json
import os
import stat
import threading
import time
import sys
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
import pytest

from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.ipc import HubIpcServer, serve_via_hub

if str(Path(__file__).parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).parent))
from test_integration_step3_matrix import _mosquitto_tls_broker  # noqa: E402

pytestmark = pytest.mark.integration


class _SimulatedWled:
    """Émulateur fidèle d'un contrôleur WLED sur MQTT (status, g, c, v XML, api JSON)."""

    def __init__(self, device_name: str, port: int, ca_crt: Path) -> None:
        self.base = f"wled/{device_name}"
        self.power = True
        self.brightness = 128
        self.rgb = [255, 136, 0]
        self.effect = 0
        self.speed = 128
        self.intensity = 128
        self.preset = 0
        self._connected = threading.Event()
        self._client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"sim-wled-{device_name}", protocol=mqtt.MQTTv5)
        self._client.tls_set(ca_certs=str(ca_crt))
        self._client.on_connect = self._on_connect
        self._client.on_message = self._on_message
        self._port = port

    def _xml(self) -> str:
        r, g, b = self.rgb
        bri = self.brightness if self.power else 0
        return (
            f"<vs><ac>{bri}</ac><cl>{r}</cl><cl>{g}</cl><cl>{b}</cl>"
            f"<fx>{self.effect}</fx><sx>{self.speed}</sx><ix>{self.intensity}</ix>"
            f"<ps>{self.preset}</ps><ds>WLED Simule Bureau</ds></vs>"
        )

    def _publish_state(self) -> None:
        r, g, b = self.rgb
        bri = self.brightness if self.power else 0
        self._client.publish(f"{self.base}/g", str(bri), qos=1, retain=True)
        self._client.publish(f"{self.base}/c", f"#{r:02X}{g:02X}{b:02X}", qos=1, retain=True)
        self._client.publish(f"{self.base}/v", self._xml(), qos=1, retain=True)

    def _on_connect(self, client, _ud, _flags, rc, _props) -> None:
        if rc == 0:
            client.subscribe([(f"{self.base}/api", 1), (self.base, 1)])
            client.publish(f"{self.base}/status", "online", qos=1, retain=True)
            self._publish_state()
            self._connected.set()

    def _on_message(self, _client, _ud, msg: mqtt.MQTTMessage) -> None:
        raw = msg.payload.decode("utf-8", errors="replace").strip()
        if msg.topic == f"{self.base}/api":
            data = json.loads(raw)
            if "on" in data:
                self.power = not self.power if data["on"] == "t" else bool(data["on"])
            if "bri" in data:
                self.brightness = max(0, min(255, int(data["bri"])))
            if "ps" in data:
                self.preset = int(data["ps"])
            segs = data.get("seg") or []
            if segs and isinstance(segs[0], dict):
                seg = segs[0]
                if "col" in seg and seg["col"]:
                    self.rgb = [int(c) for c in seg["col"][0][:3]]
                if "fx" in seg:
                    self.effect = int(seg["fx"])
                if "sx" in seg:
                    self.speed = int(seg["sx"])
                if "ix" in seg:
                    self.intensity = int(seg["ix"])
            self._publish_state()

    def set_offline(self) -> None:
        self._client.publish(f"{self.base}/status", "offline", qos=1, retain=True)

    def start(self) -> None:
        self._client.connect("localhost", self._port, keepalive=30)
        self._client.loop_start()
        assert self._connected.wait(10)

    def stop(self) -> None:
        self._client.disconnect()
        self._client.loop_stop()


def _call_hub_tools(sock: Path, calls: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    reqs: list[dict[str, Any]] = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
    ]
    for i, (name, args) in enumerate(calls, start=2):
        reqs.append({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}})

    r_fd, w_fd = os.pipe()
    in_s = os.fdopen(r_fd, "r", encoding="utf-8")
    out_s = io.StringIO()

    def feed() -> None:
        with os.fdopen(w_fd, "w", encoding="utf-8") as w:
            for r in reqs:
                w.write(json.dumps(r) + "\n")
                w.flush()
            time.sleep(3.5)

    ft = threading.Thread(target=feed, daemon=True)
    ft.start()
    rc = serve_via_hub(in_s, out_s, socket_path=sock, kind="claude", instance="devtest", autostart=False)
    in_s.close()
    ft.join(timeout=5)
    assert rc == 0
    by_id = {r["id"]: r for r in (json.loads(l) for l in out_s.getvalue().splitlines() if l.strip())}
    return [by_id[i] for i in range(2, 2 + len(calls))]


def test_step4_universal_discovery_and_simulated_wled_end_to_end(tmp_path: Path):
    with _mosquitto_tls_broker(tmp_path) as broker:
        sim_wled = _SimulatedWled("bureau", broker["port"], broker["ca_crt"])
        sim_wled.start()

        # Publier aussi des appareils retenus HA, Zigbee2MQTT, Tasmota, Homie et un capteur générique
        seed = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="seed-devices", protocol=mqtt.MQTTv5)
        seed.tls_set(ca_certs=str(broker["ca_crt"]))
        seed.connect("localhost", broker["port"], keepalive=30)
        seed.loop_start()
        seed.publish("homeassistant/light/salon/config", json.dumps({"name": "Salon", "cmd_t": "ha/salon/set", "stat_t": "ha/salon/state"}), qos=1, retain=True)
        seed.publish("zigbee2mqtt/bridge/state", json.dumps({"state": "online"}), qos=1, retain=True)
        seed.publish("zigbee2mqtt/bridge/devices", json.dumps([{"type": "Router", "friendly_name": "spot_cuisine", "definition": {"model": "L1", "exposes": [{"type": "light"}]}}]), qos=1, retain=True)
        seed.publish("tele/prise1/LWT", "Online", qos=1, retain=True)
        seed.publish("tele/prise1/STATE", json.dumps({"POWER": "ON"}), qos=1, retain=True)
        seed.publish("homie/capteur1/$name", "Capteur Cave", qos=1, retain=True)
        seed.publish("homie/capteur1/$state", "ready", qos=1, retain=True)
        seed.publish("garage/porte/etat", "fermee", qos=1, retain=True)
        time.sleep(0.3)

        empty_env = tmp_path / "empty.env"
        empty_env.write_text("", encoding="utf-8")
        audit_path = tmp_path / "audit-step4.jsonl"
        cfg = load_config({
            "MQTT_AGENT_BUS_CONFIG": str(empty_env),
            "MQTT_HOST": "localhost",
            "MQTT_PORT": str(broker["port"]),
            "MQTT_CA_FILE": str(broker["ca_crt"]),
            "AGENT_HOST": "step4hub",
            "MQTT_AGENT_BUS_AUDIT_LOG": str(audit_path),
        })
        hub = MachineHub(cfg)
        sock = tmp_path / "run" / "hub.sock"
        ipc = HubIpcServer(hub, socket_path=sock)
        hub.start()
        ipc.start()
        try:
            assert hub.wait_connected(10)
            # Attendre réception des messages retenus par le hub
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                protos = {d["protocol"] for d in hub.directory.devices.list_devices()}
                if {"wled", "homeassistant", "zigbee2mqtt", "tasmota", "homie"}.issubset(protos):
                    break
                time.sleep(0.1)

            # 1. devices_scan (capte le générique garage/porte) + device_get WLED + device_command set + restore
            res_scan, res_get, res_set = _call_hub_tools(
                sock,
                [
                    ("devices_scan", {"topic_filter": "#", "seconds": 0.6}),
                    ("device_get", {"device_id": "wled/bureau"}),
                    (
                        "device_command",
                        {
                            "device_id": "wled/bureau",
                            "action": "set",
                            "params": {"brightness": 200, "color": "#0044FF", "effect": 9},
                            "listen_seconds": 0.8,
                        },
                    ),
                ],
            )
            scan_data = res_scan["result"]["structuredContent"]
            all_protos = {d["protocol"] for d in scan_data["devices"]}
            assert {"wled", "homeassistant", "zigbee2mqtt", "tasmota", "homie", "generic"}.issubset(all_protos)

            initial_dev = res_get["result"]["structuredContent"]
            assert initial_dev["online"] is True
            assert initial_dev["state"]["brightness"] == 128
            assert initial_dev["state"]["color_hex"] == "#FF8800"

            set_data = res_set["result"]["structuredContent"]
            assert set_data["state_before"]["brightness"] == 128
            assert set_data["state_before"]["color_hex"] == "#FF8800"
            assert set_data["state_after"]["brightness"] == 200
            assert set_data["state_after"]["color_hex"] == "#0044FF"
            assert set_data["state_after"]["effect"] == 9

            # 2. Restauration de l'état initial sauvegardé (E6)
            (res_restore,) = _call_hub_tools(
                sock,
                [
                    (
                        "device_command",
                        {
                            "device_id": "wled/bureau",
                            "action": "restore",
                            "params": {"state": set_data["state_before"]},
                            "listen_seconds": 0.8,
                        },
                    )
                ],
            )
            rest_data = res_restore["result"]["structuredContent"]
            assert rest_data["state_after"]["brightness"] == 128
            assert rest_data["state_after"]["color_hex"] == "#FF8800"

            # 3. Refus quand l'appareil passe hors ligne (E6 / E9)
            sim_wled.set_offline()
            time.sleep(0.3)
            (res_offline,) = _call_hub_tools(
                sock, [("device_command", {"device_id": "wled/bureau", "action": "off"})]
            )
            assert res_offline["result"]["isError"] is True

            # 4. Vérification du journal d'audit 0600 (E9)
            assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600
            entries = [json.loads(l) for l in audit_path.read_text(encoding="utf-8").splitlines()]
            assert len(entries) == 3
            assert [e["status"] for e in entries] == ["published", "published", "offline_refused"]
        finally:
            ipc.stop()
            hub.stop()
            seed.disconnect()
            seed.loop_stop()
            sim_wled.stop()
