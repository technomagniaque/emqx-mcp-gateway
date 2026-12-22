"""Tests unitaires de l'étape 4 — correction des 2 défauts relevés le 2026-12-08.

1. Client MCP déjà ouvert (`serve_via_hub`) :
   - `capabilities.tools.listChanged` annoncé à `True` et catalogue complet (dont `device_*`)
     servi dès le premier `tools/list` ;
   - émission de `notifications/tools/list_changed` vers le client déjà ouvert lorsque le
     catalogue change (`update_session_tools` / `broadcast_tools_list_changed`) ;
   - reconnexion transparente de `serve_via_hub` lors d'un redémarrage du hub avec émission
     automatique de `notifications/tools/list_changed`.
2. Auto-appel du hub vers lui-même (`mcp_tools agents/regie/hub` depuis le coordinateur) :
   - court-circuit local in-process évitant le blocage `noLocal=True` MQTT 5 / collision
     `$mcp-rpc/{hub_id}/{hub_id}/...`, tout en conservant `ExportFilter` + `AuthProvider`
     E8e + `AuditSink` pour les serveurs exportés.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.auth import AuthConfig
from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.gateway import ExportedServer
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.ipc import HubIpcServer, serve_via_hub
from mqtt_agent_bus.mcp_core import Tool, schema
from mqtt_agent_bus.mcp_docker import DockerConfig


def _make_hub(tmp_path: Path, host: str = "regie", **extra_env: str) -> MachineHub:
    cfg = load_config({
        "MQTT_HOST": "broker.test",
        "AGENT_HOST": host,
        "MQTT_AGENT_BUS_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
        **extra_env,
    })
    return MachineHub(cfg)


def _start_relay_pipes(sock_path: Path, *, reconnect_timeout_s: float = 5.0):
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    in_stream = os.fdopen(in_r, "r", encoding="utf-8")
    in_writer = os.fdopen(in_w, "w", encoding="utf-8", buffering=1)
    out_reader = os.fdopen(out_r, "r", encoding="utf-8")
    out_stream = os.fdopen(out_w, "w", encoding="utf-8", buffering=1)

    errors: list[Exception] = []

    def run():
        try:
            serve_via_hub(
                in_stream,
                out_stream,
                socket_path=sock_path,
                kind="claude",
                autostart=False,
                reconnect_timeout_s=reconnect_timeout_s,
            )
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            try:
                in_stream.close()
            except OSError:
                pass
            try:
                out_stream.close()
            except OSError:
                pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, in_writer, out_reader, errors


def _read_msg(reader, timeout: float = 4.0) -> dict[str, Any]:
    box: list[str] = []

    def _do():
        box.append(reader.readline())

    rt = threading.Thread(target=_do, daemon=True)
    rt.start()
    rt.join(timeout=timeout)
    assert box and box[0], "aucune ligne reçue sur stdout du relais"
    return json.loads(box[0])


# =========================================================================
# 1a & 1b : Catalogue complet (device_*) + listChanged=True + notification dynamique
# =========================================================================
def test_defect1_full_catalog_including_devices_and_dynamic_list_changed(tmp_path: Path):
    hub = _make_hub(tmp_path, host="regie")
    sock = tmp_path / "run" / "hub.sock"
    ipc = HubIpcServer(hub, socket_path=sock)
    ipc.start()
    t, writer, reader, errors = _start_relay_pipes(sock)
    try:
        # 1. initialize -> capabilities.tools.listChanged == True
        writer.write(json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        }) + "\n")
        init_resp = _read_msg(reader)
        assert init_resp["result"]["capabilities"]["tools"]["listChanged"] is True

        writer.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")

        # 2. Premier tools/list -> catalogue complet incluant device_* dès l'ouverture
        writer.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        list_resp = _read_msg(reader)
        names = {tool["name"] for tool in list_resp["result"]["tools"]}
        assert {"devices_list", "device_get", "devices_scan", "device_command"}.issubset(names)
        assert {"mcp_servers", "mcp_tools", "mcp_call", "agent_inbox", "agent_send"}.issubset(names)

        # 3. Mise à jour dynamique du catalogue -> notifications/tools/list_changed émise au client ouvert
        extra = Tool("dynamic_probe", "Outil ajouté à chaud", schema(), lambda: {"ok": True}, read_only=True)
        notified = ipc.update_session_tools(lambda _sid: [extra])
        assert notified == 1
        notif = _read_msg(reader)
        assert notif == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}

        # 4. Le client refait tools/list et voit immédiatement le nouvel outil
        writer.write(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}) + "\n")
        list2 = _read_msg(reader)
        assert [tool["name"] for tool in list2["result"]["tools"]] == ["dynamic_probe"]
    finally:
        writer.close()
        t.join(timeout=3)
        reader.close()
        ipc.stop()
    assert not errors


# =========================================================================
# 1c : Reconnexion transparente de serve_via_hub après redémarrage du hub + list_changed
# =========================================================================
def test_defect1_serve_via_hub_reconnects_after_hub_restart_and_emits_list_changed(tmp_path: Path):
    sock = tmp_path / "run" / "hub.sock"
    hub1 = _make_hub(tmp_path, host="regie")
    ipc1 = HubIpcServer(hub1, socket_path=sock)
    ipc1.start()

    t, writer, reader, errors = _start_relay_pipes(sock, reconnect_timeout_s=5.0)
    ipc2: HubIpcServer | None = None
    try:
        writer.write(json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        }) + "\n")
        assert "serverInfo" in _read_msg(reader)["result"]
        writer.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")

        # Simuler un redémarrage du service hub (ex. après mise à jour)
        ipc1.stop()
        time.sleep(0.15)
        hub2 = _make_hub(tmp_path, host="regie")
        ipc2 = HubIpcServer(hub2, socket_path=sock)
        ipc2.start()

        # Le relais doit se reconnecter tout seul et émettre notifications/tools/list_changed !
        notif = _read_msg(reader, timeout=5.0)
        assert notif == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}

        # Une requête MCP suivante fonctionne immédiatement sur le nouveau hub
        writer.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        list_resp = _read_msg(reader)
        names = {tool["name"] for tool in list_resp["result"]["tools"]}
        assert "device_command" in names
    finally:
        writer.close()
        t.join(timeout=3)
        reader.close()
        if ipc2 is not None:
            ipc2.stop()
    assert not errors


# =========================================================================
# 2a : Auto-appel du hub vers agents/regie/hub (mcp_tools + mcp_call)
# =========================================================================
def test_defect2_hub_self_call_mcp_tools_and_call_no_timeout(tmp_path: Path):
    hub = _make_hub(tmp_path, host="regie")
    # Enregistrer dans Directory la présence du propre serveur du hub (comme sur le broker réel)
    hub.directory._on_mcp_presence(
        SimpleNamespace(
            topic="$mcp-server/presence/hub-regie/agents/regie/hub",
            payload=json.dumps({"params": {"description": "Hub régie"}}).encode("utf-8"),
        )
    )
    sock = tmp_path / "run" / "hub.sock"
    ipc = HubIpcServer(hub, socket_path=sock)
    ipc.start()
    t, writer, reader, errors = _start_relay_pipes(sock)
    try:
        writer.write(json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        }) + "\n")
        _read_msg(reader)

        # Appel mcp_tools sur agents/regie/hub DEPUIS hub-regie lui-même
        t0 = time.monotonic()
        writer.write(json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "mcp_tools", "arguments": {"server": "agents/regie/hub"}},
        }) + "\n")
        resp_tools = _read_msg(reader, timeout=5.0)
        elapsed = time.monotonic() - t0
        assert elapsed < 3.0, f"l'auto-appel ne doit pas expirer ({elapsed:.2f}s)"
        assert resp_tools["result"]["isError"] is False
        sc = resp_tools["result"]["structuredContent"]
        assert sc["server_name"] == "agents/regie/hub"
        assert {x["name"] for x in sc["tools"]} == {"hub_status", "agents_list", "send_message"}

        # Appel mcp_call sur agents/regie/hub -> hub_status
        writer.write(json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "mcp_call", "arguments": {"server": "agents/regie/hub", "tool": "hub_status"}},
        }) + "\n")
        resp_call = _read_msg(reader, timeout=5.0)
        assert resp_call["result"]["isError"] is False
        inner = resp_call["result"]["structuredContent"]["structuredContent"]
        assert inner["hub_id"] == "hub-regie" and inner["host"] == "regie"
    finally:
        writer.close()
        t.join(timeout=3)
        reader.close()
        ipc.stop()
        hub.mcp_pool.close_all(notify_broker=False)
    assert not errors


# =========================================================================
# 2b : Auto-appel du hub vers un serveur exporté protégé par E8e (aucun contournement)
# =========================================================================
def test_defect2_hub_self_call_to_e8e_exported_server_enforces_security(tmp_path: Path):
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "self-test-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    cli_key = ec.generate_private_key(ec.SECP256R1())
    cli_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hub-atelier")])
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(cli_name).issuer_name(ca_name).public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path = tmp_path / "hub-atelier.crt"
    key_path = tmp_path / "hub-atelier.key"
    cert_path.write_bytes(cli_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        cli_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    os.chmod(key_path, 0o600)

    work = tmp_path / "projet-exemple"
    work.mkdir()
    spec = ExportedServer(
        name="docker",
        server_name="tools/atelier/docker",
        transport="docker",
        allow_write=False,
        allowed_tools=("docker_info",),
        sensitive=True,
        docker=DockerConfig(socket_path=str(tmp_path / "absent.sock"), allowed_mount_roots=(str(work),)),
        auth=AuthConfig(mode="cert-challenge", ca_file=str(ca_path), allowed_clients=("hub-atelier",)),
    )
    audit_path = tmp_path / "audit-self.jsonl"
    cfg = load_config({
        "MQTT_HOST": "broker.test",
        "AGENT_HOST": "atelier",
        "MQTT_CERT_FILE": str(cert_path),
        "MQTT_KEY_FILE": str(key_path),
        "MQTT_AGENT_BUS_AUDIT_LOG": str(audit_path),
    })
    hub = MachineHub(cfg, exported_servers=[spec])
    try:
        # Appel local sur tools/atelier/docker : doit négocier E8e automatiquement et renvoyer uniquement docker_info
        res = hub.mcp_pool.request(
            session_id="local-1",
            local_req_id=1,
            server_id="hub-atelier",
            server_name="tools/atelier/docker",
            method="tools/list",
            params={},
            timeout=5.0,
        )
        assert [t["name"] for t in res["tools"]] == ["docker_info"]
        # Vérifier qu'auth_challenge et auth_verify ont bien eu lieu (aucun contournement E8e)
        entries = [json.loads(l) for l in audit_path.read_text(encoding="utf-8").splitlines()]
        assert any(e["event"] == "auth_challenge" and e["allowed"] for e in entries)
        assert any(e["event"] == "auth_verify" and e["client_id"] == "hub-atelier" and e["allowed"] for e in entries)
    finally:
        hub.mcp_pool.close_all(notify_broker=False)
