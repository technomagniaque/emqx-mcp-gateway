"""Test d'intégration du hub unique par machine contre un Mosquitto 2.x réel en TLS (E1, E2, E8d).

Lancement : ``pytest -m integration tests/test_integration_hub.py`` (Docker requis).
"""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.gateway import ExportedServer
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.ipc import HubIpcServer, serve_via_hub

pytestmark = pytest.mark.integration

MOSQUITTO_IMAGE = "eclipse-mosquitto@sha256:6a332cc7a8dbe011cbc076180cbb76b37c6f0f55809682ea08e7980ef0112ad9"


def _openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _make_certs(directory: Path) -> None:
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Hub Test CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.crt", cwd=directory,
    )
    _openssl(
        "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
        "-keyout", "server.key", "-out", "server.csr", cwd=directory,
    )
    (directory / "san.ext").write_text(
        "subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",
        encoding="utf-8",
    )
    _openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "2", "-extfile", "san.ext", "-out", "server.crt", cwd=directory,
    )
    for name in ("server.key", "server.crt", "ca.crt"):
        (directory / name).chmod(0o644)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_tls(port: int, ca: Path, timeout: float = 30.0) -> None:
    ctx = ssl.create_default_context(cafile=str(ca))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost"):
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Mosquitto TLS injoignable sur 127.0.0.1:{port}")


@pytest.fixture(scope="module")
def mosquitto_broker(tmp_path_factory):
    if not shutil.which("docker"):
        if os.environ.get("MQTT_HUB_REQUIRE_INTEGRATION", "").strip().lower() in {"1", "true", "yes"}:
            pytest.fail("MQTT_HUB_REQUIRE_INTEGRATION=1 : Docker absent")
        pytest.skip("Docker absent")
    r = subprocess.run(["docker", "info"], capture_output=True)
    if r.returncode != 0:
        if os.environ.get("MQTT_HUB_REQUIRE_INTEGRATION", "").strip().lower() in {"1", "true", "yes"}:
            pytest.fail("MQTT_HUB_REQUIRE_INTEGRATION=1 : Daemon Docker inaccessible")
        pytest.skip("Daemon Docker inaccessible")

    work = tmp_path_factory.mktemp("mosquitto-hub")
    certs = work / "certs"
    certs.mkdir()
    _make_certs(certs)
    port = _free_port()

    conf = work / "mosquitto.conf"
    conf.write_text(
        textwrap.dedent(
            """\
            listener 8883 0.0.0.0
            cafile /mosquitto/certs/ca.crt
            certfile /mosquitto/certs/server.crt
            keyfile /mosquitto/certs/server.key
            allow_anonymous true
            sys_interval 1
            log_type all
            """
        ),
        encoding="utf-8",
    )
    conf.chmod(0o644)

    cname = f"test-mosquitto-hub-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        [
            "docker", "run", "-d", "--rm", "--name", cname,
            "-p", f"127.0.0.1:{port}:8883",
            "-v", f"{conf}:/mosquitto/config/mosquitto.conf:ro",
            "-v", f"{certs}:/mosquitto/certs:ro",
            MOSQUITTO_IMAGE,
        ],
        check=True,
        capture_output=True,
    )
    try:
        _wait_tls(port, certs / "ca.crt")
        yield {"port": port, "ca": certs / "ca.crt", "container": cname}
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)


def _write_fake_mcp_server(path: Path) -> None:
    """Petit serveur MCP stdio autonome exposant 1 outil read-only (echo) et 1 outil d'écriture (wipe)."""
    path.write_text(
        textwrap.dedent(
            """\
            import json, sys
            for raw in sys.stdin:
                raw = raw.strip()
                if not raw:
                    continue
                msg = json.loads(raw)
                m = msg.get("method")
                rid = msg.get("id")
                if rid is None:
                    continue
                if m == "initialize":
                    resp = {"jsonrpc": "2.0", "id": rid, "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake-ro", "version": "1.0"},
                    }}
                elif m == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
                        {"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}}, "annotations": {"readOnlyHint": True}},
                        {"name": "wipe", "description": "Write", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": False}},
                    ]}}
                elif m == "tools/call":
                    name = msg["params"]["name"]
                    args = msg["params"].get("arguments", {})
                    resp = {"jsonrpc": "2.0", "id": rid, "result": {
                        "content": [{"type": "text", "text": f"{name}:{args.get('msg', '')}"}],
                        "isError": False,
                    }}
                else:
                    resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}}
                sys.stdout.write(json.dumps(resp) + "\\n")
                sys.stdout.flush()
            """
        ),
        encoding="utf-8",
    )


def test_e1_ten_sessions_one_broker_connection_and_e8d_direct_export_on_mosquitto(mosquitto_broker, tmp_path: Path):
    port = mosquitto_broker["port"]
    ca = str(mosquitto_broker["ca"])
    cname = mosquitto_broker["container"]

    fake_srv_script = tmp_path / "fake_mcp.py"
    _write_fake_mcp_server(fake_srv_script)

    audit_path = tmp_path / "beta-audit.jsonl"
    cfg_alpha = load_config({"MQTT_HOST": "localhost", "MQTT_PORT": str(port), "MQTT_CA_FILE": ca, "AGENT_HOST": "alpha"})
    cfg_beta = load_config({
        "MQTT_HOST": "localhost",
        "MQTT_PORT": str(port),
        "MQTT_CA_FILE": ca,
        "AGENT_HOST": "beta",
        "MQTT_AGENT_BUS_AUDIT_LOG": str(audit_path),
    })

    exported = [
        ExportedServer(
            name="echo-ro",
            server_name="beta/echo-ro",
            description="Serveur echo en lecture seule",
            command=sys.executable,
            args=(str(fake_srv_script),),
            allowed_tools=("echo", "wipe"),
            allow_write=False,
        )
    ]

    hub_alpha = MachineHub(cfg_alpha)
    hub_beta = MachineHub(cfg_beta, exported_servers=exported, allow_experimental_export=True)
    sock_alpha = tmp_path / "alpha" / "hub.sock"
    ipc_alpha = HubIpcServer(hub_alpha, socket_path=sock_alpha)

    hub_alpha.start()
    hub_beta.start()
    ipc_alpha.start()
    try:
        assert hub_alpha.wait_connected(10)
        assert hub_beta.wait_connected(10)

        # Attendre que hub_alpha découvre beta/echo-ro
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            names = [s["server_name"] for s in hub_alpha.directory.list_mcp_servers()]
            if "beta/echo-ro" in names and "agents/beta/hub" in names:
                break
            time.sleep(0.1)
        assert "beta/echo-ro" in [s["server_name"] for s in hub_alpha.directory.list_mcp_servers()]

        # Lancer 10 sessions serve simultanées sur hub_alpha ; 2 appellent beta/echo-ro en parallèle !
        results: dict[int, list[dict[str, Any]]] = {}
        errors: list[Exception] = []

        def run_session(idx: int) -> None:
            reqs: list[dict[str, Any]] = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            ]
            if idx in (0, 1):
                reqs.append({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "mcp_call", "arguments": {"server": "beta/echo-ro", "tool": "echo", "arguments": {"msg": f"hello-{idx}"}}},
                })
            elif idx == 2:
                # Vérifier que l'outil d'écriture 'wipe' est bien refusé côté serveur exporté !
                reqs.append({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "mcp_call", "arguments": {"server": "beta/echo-ro", "tool": "wipe", "arguments": {}}},
                })
            else:
                reqs.append({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "bus_status", "arguments": {}},
                })

            r_fd, w_fd = os.pipe()
            in_s = os.fdopen(r_fd, "r", encoding="utf-8")
            out_s = io.StringIO()

            def feed():
                with os.fdopen(w_fd, "w", encoding="utf-8") as w:
                    for r in reqs:
                        w.write(json.dumps(r) + "\n")
                        w.flush()
                    time.sleep(1.5)  # garde les 10 sessions ouvertes en même temps

            ft = threading.Thread(target=feed, daemon=True)
            ft.start()
            try:
                rc = serve_via_hub(in_s, out_s, socket_path=sock_alpha, kind="claude", autostart=False)
                assert rc == 0
                results[idx] = [json.loads(l) for l in out_s.getvalue().splitlines() if l.strip()]
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                in_s.close()
                ft.join(timeout=3)

        threads = [threading.Thread(target=run_session, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()

        # Pendant que les 10 sessions tournent, vérifier sur Mosquitto qu'il n'y a QUE 2 clients (hub-alpha + hub-beta) !
        time.sleep(0.6)
        assert hub_alpha.status()["local_agents"] == 10
        logs = subprocess.run(["docker", "logs", cname], capture_output=True, text=True, check=True).stderr
        connected_clients = set()
        for line in logs.splitlines():
            if "New client connected from" in line and " as " in line:
                cid = line.split(" as ", 1)[1].split(" ", 1)[0]
                connected_clients.add(cid)
        assert connected_clients == {"hub-alpha", "hub-beta"}, f"E1 violé : clients Mosquitto = {connected_clients}"

        for t in threads:
            t.join(timeout=10)

        assert not errors
        for idx in (0, 1):
            by_id = {r["id"]: r for r in results[idx]}
            text = by_id[2]["result"]["content"][0]["text"]
            assert f"hello-{idx}" in text

        # idx == 2 : wipe doit avoir échoué (outil refusé)
        by_id_2 = {r["id"]: r for r in results[2]}
        assert by_id_2[2]["result"]["isError"] is True

        # Journal d'audit côté hub_beta
        audit_entries = [json.loads(l) for l in audit_path.read_text(encoding="utf-8").splitlines()]
        assert any(e["tool"] == "echo" and e["allowed"] is True for e in audit_entries)
        assert any(e["tool"] == "wipe" and e["allowed"] is False for e in audit_entries)

        # Arrêt de hub_beta : ses 2 serveurs (agents/beta/hub + beta/echo-ro) disparaissent
        hub_beta.stop()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not any(s["server_id"] == "hub-beta" for s in hub_alpha.directory.list_mcp_servers()):
                break
            time.sleep(0.1)
        assert not any(s["server_id"] == "hub-beta" for s in hub_alpha.directory.list_mcp_servers())
    finally:
        ipc_alpha.stop()
        hub_beta.stop()
        hub_alpha.stop()
