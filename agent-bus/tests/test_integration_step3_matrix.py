"""Tests d'intégration étape 3 — Matrice brokers indépendants + oracle officiel EMQX.

Couvre sur conteneurs Docker jetables (sans jamais toucher à l'EMQX de production) :
1. Mosquitto 2.0 TLS en MQTT 3.1.1 : E1 (10 sessions = 1 connexion), E2/E3 (découverte sans API EMQX),
   filtrage d'écho 3.1.1, messagerie inter-hub et appel MCP distant sur ``agents/beta/hub``.
2. Mosquitto 2.0 TLS en MQTT 5 + bascule automatique MQTT 5 -> MQTT 3.1.1 (``MQTT_PROTOCOL=auto``)
   derrière un proxy TLS simulant un broker 3.1.1-only (CONNACK 0x01).
3. EMQX 6.3.2 TLS (``emqx/emqx-enterprise:6.3.2``) avec dashboard/API REST EMQX coupée :
   E1 (10 sessions = 1 connexion vérifiée par ``emqx ctl clients list``), E3 (découverte sans API EMQX),
   messagerie inter-hub et appel MCP distant.
4. E4 — Interopérabilité bidirectionnelle avec l'oracle officiel ``emqx/mcp-python-sdk`` sur Mosquitto 2.0 :
   - client officiel ``MqttTransportClient`` découvrant et appelant notre hub ``agents/hubsrv/hub`` ;
   - notre hub ``MachineHub`` découvrant et appelant un serveur officiel ``FastMCP.run_mqtt_async``.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.ipc import HubIpcServer, serve_via_hub

pytestmark = pytest.mark.integration

MOSQUITTO_IMAGE = "eclipse-mosquitto@sha256:6a332cc7a8dbe011cbc076180cbb76b37c6f0f55809682ea08e7980ef0112ad9"
EMQX_IMAGE = "emqx/emqx-enterprise@sha256:135116400e11b25224350b2e55c874f4e224d357b593fb554ca1b1f398c631ac"


# ---------------------------------------------------------------------------
# Utilitaires certificats TLS, ports libres et conteneurs Docker jetables
# ---------------------------------------------------------------------------
def _require_or_skip(reason: str) -> None:
    if os.environ.get("MQTT_HUB_REQUIRE_INTEGRATION", "").strip().lower() in {"1", "true", "yes"}:
        pytest.fail(f"MQTT_HUB_REQUIRE_INTEGRATION=1 : {reason}")
    pytest.skip(reason)


def _docker_has_image(image: str) -> bool:
    if not shutil.which("docker"):
        return False
    res = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
    return res.returncode == 0


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tls(host: str, port: int, ca_crt: Path, timeout: float = 35.0) -> None:
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost"):
                    return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError(f"TLS {host}:{port} non joignable après {timeout}s")


def _generate_tls_certs(cert_dir: Path) -> tuple[Path, Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.crt"
    srv_key = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_crt = cert_dir / "server.crt"
    ext = cert_dir / "san.ext"
    ext.write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt),
            "-subj", "/CN=step3-test-ca", "-days", "2",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True, capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=localhost",
        ],
        check=True, capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
            "-CAcreateserial", "-out", str(srv_crt), "-days", "2", "-extfile", str(ext),
        ],
        check=True, capture_output=True,
    )
    for p in (ca_crt, srv_crt, srv_key):
        os.chmod(p, 0o644)
    return ca_crt, srv_crt, srv_key


@contextlib.contextmanager
def _mosquitto_tls_broker(tmp_path: Path):
    if not _docker_has_image(MOSQUITTO_IMAGE):
        _require_or_skip(f"image Docker {MOSQUITTO_IMAGE} absente")
    ca_crt, srv_crt, srv_key = _generate_tls_certs(tmp_path / "mosq-certs")
    conf = tmp_path / "mosquitto.conf"
    conf.write_text(
        "\n".join([
            "listener 8883 0.0.0.0",
            "allow_anonymous true",
            "cafile /mosquitto/certs/ca.crt",
            "certfile /mosquitto/certs/server.crt",
            "keyfile /mosquitto/certs/server.key",
            "log_dest stderr",
            "log_type all",
        ]) + "\n",
        encoding="utf-8",
    )
    port = _free_port()
    cname = f"step3-mosq-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        [
            "docker", "run", "-d", "--rm", "--name", cname,
            "-p", f"127.0.0.1:{port}:8883",
            "-v", f"{conf}:/mosquitto/config/mosquitto.conf:ro",
            "-v", f"{ca_crt.parent}:/mosquitto/certs:ro",
            MOSQUITTO_IMAGE,
        ],
        check=True, capture_output=True,
    )
    try:
        _wait_tls("127.0.0.1", port, ca_crt, timeout=20.0)
        yield {"cname": cname, "port": port, "ca_crt": ca_crt, "srv_crt": srv_crt, "srv_key": srv_key}
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)


@contextlib.contextmanager
def _emqx_632_tls_broker(tmp_path: Path):
    if not _docker_has_image(EMQX_IMAGE):
        _require_or_skip(f"image Docker {EMQX_IMAGE} absente")
    ca_crt, srv_crt, srv_key = _generate_tls_certs(tmp_path / "emqx-certs")
    port = _free_port()
    cname = f"step3-emqx-{uuid.uuid4().hex[:8]}"
    # Dashboard / API REST EMQX explicitement coupée (E3) ; seul le listener TLS 8883 est exposé.
    subprocess.run(
        [
            "docker", "run", "-d", "--rm", "--name", cname,
            "-p", f"127.0.0.1:{port}:8883",
            "-v", f"{ca_crt.parent}:/opt/emqx/certs:ro",
            "-e", "EMQX_DASHBOARD__LISTENERS__HTTP__ENABLE=false",
            "-e", "EMQX_LISTENERS__SSL__DEFAULT__BIND=0.0.0.0:8883",
            "-e", "EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__CACERTFILE=/opt/emqx/certs/ca.crt",
            "-e", "EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__CERTFILE=/opt/emqx/certs/server.crt",
            "-e", "EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__KEYFILE=/opt/emqx/certs/server.key",
            "-e", "EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__VERIFY=verify_none",
            EMQX_IMAGE,
        ],
        check=True, capture_output=True,
    )
    try:
        _wait_tls("127.0.0.1", port, ca_crt, timeout=45.0)
        # Attendre que le nœud EMQX soit prêt à répondre à emqx ctl
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            r = subprocess.run(["docker", "exec", cname, "emqx", "ctl", "status"], capture_output=True, text=True)
            if r.returncode == 0 and "is started" in r.stdout:
                break
            time.sleep(0.5)
        yield {"cname": cname, "port": port, "ca_crt": ca_crt}
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)


def _run_ten_serve_sessions(
    sock_alpha: Path,
    *,
    target_server: str,
    target_agent: str,
) -> tuple[dict[int, list[dict[str, Any]]], list[Exception]]:
    """Lance 10 relais ``serve_via_hub`` concurrents sur ``hub_alpha``."""
    results: dict[int, list[dict[str, Any]]] = {}
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        reqs: list[dict[str, Any]] = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        ]
        if idx in (0, 1):
            reqs.append({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "mcp_call",
                    "arguments": {"server": target_server, "tool": "hub_status", "arguments": {}},
                },
            })
        elif idx == 2:
            reqs.append({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "agent_send",
                    "arguments": {"to": target_agent, "text": "ping-inter-hub", "thread": "step3"},
                },
            })
        else:
            reqs.append({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "bus_status", "arguments": {}},
            })

        r_fd, w_fd = os.pipe()
        in_s = os.fdopen(r_fd, "r", encoding="utf-8")
        out_s = io.StringIO()

        def feed() -> None:
            with os.fdopen(w_fd, "w", encoding="utf-8") as w:
                for req in reqs:
                    w.write(json.dumps(req) + "\n")
                    w.flush()
                time.sleep(1.5)

        ft = threading.Thread(target=feed, daemon=True)
        ft.start()
        try:
            rc = serve_via_hub(
                in_s, out_s, socket_path=sock_alpha,
                kind="claude" if idx % 2 == 0 else "antigravity",
                instance=f"s{idx}", autostart=False,
            )
            assert rc == 0
            results[idx] = [json.loads(line) for line in out_s.getvalue().splitlines() if line.strip()]
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            in_s.close()
            ft.join(timeout=3)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    return results, errors, threads  # type: ignore[return-value]


def _make_hub(
    tmp_path: Path,
    *,
    host: str,
    port: int,
    ca_crt: Path,
    protocol: str,
) -> tuple[MachineHub, HubIpcServer, Path]:
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("", encoding="utf-8")
    cfg = load_config({
        "MQTT_AGENT_BUS_CONFIG": str(empty_env),
        "MQTT_HOST": "localhost",
        "MQTT_PORT": str(port),
        "MQTT_CA_FILE": str(ca_crt),
        "AGENT_HOST": host,
        "MQTT_PROTOCOL": protocol,
        "MQTT_AGENT_BUS_AUDIT_LOG": str(tmp_path / f"audit-{host}.jsonl"),
    })
    hub = MachineHub(cfg)  # SANS export (décision 10d4379)
    sock = tmp_path / f"run-{host}" / "hub.sock"
    ipc = HubIpcServer(hub, socket_path=sock)
    return hub, ipc, sock


def _wait_server(hub: MachineHub, server_name: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        names = [s["server_name"] for s in hub.directory.list_mcp_servers()]
        if server_name in names:
            return
        time.sleep(0.1)
    raise AssertionError(
        f"serveur {server_name!r} non découvert dans {timeout}s ; vus={hub.directory.list_mcp_servers()}"
    )


@pytest.fixture(scope="module")
def emqx_632_broker(tmp_path_factory):
    with _emqx_632_tls_broker(tmp_path_factory.mktemp("emqx-632")) as broker:
        yield broker


def _emqx_connected_clients(cname: str) -> set[str]:
    r = subprocess.run(
        ["docker", "exec", cname, "emqx_ctl", "clients", "list"],
        capture_output=True, text=True,
    )
    if r.returncode == 0 and r.stdout.strip():
        cids = set()
        for line in r.stdout.splitlines():
            if "clientid=" in line:
                cids.add(line.split("clientid=", 1)[1].split(",", 1)[0].strip())
        if cids:
            return cids
    # Repli direct sur la table ETS d'EMQX (fonctionne même dashboard/API REST coupée)
    ev = subprocess.run(
        [
            "docker", "exec", cname, "emqx", "eval",
            "lists:usort([C || {C, _} <- ets:tab2list(emqx_channel)]).",
        ],
        capture_output=True, text=True, check=True,
    )
    import re
    return set(re.findall(r'<<"([^"]+)">>', ev.stdout))


def _mosquitto_connected_clients(cname: str) -> set[str]:
    logs = subprocess.run(["docker", "logs", cname], capture_output=True, text=True, check=True).stderr
    clients = set()
    for line in logs.splitlines():
        if "New client connected from" in line and " as " in line:
            clients.add(line.split(" as ", 1)[1].split(" ", 1)[0])
    return clients


# ---------------------------------------------------------------------------
# 1. Mosquitto 2.0 TLS — MQTT 3.1.1 (E1, E2, E3 sans API EMQX, EchoFilter)
# ---------------------------------------------------------------------------
def test_step3_mosquitto_mqtt311_e1_e3_and_echo_filter(tmp_path: Path):
    with _mosquitto_tls_broker(tmp_path) as broker:
        hub_a, ipc_a, sock_a = _make_hub(tmp_path, host="alpha311", port=broker["port"], ca_crt=broker["ca_crt"], protocol="3.1.1")
        hub_b, ipc_b, sock_b = _make_hub(tmp_path, host="beta311", port=broker["port"], ca_crt=broker["ca_crt"], protocol="3.1.1")
        hub_a.start()
        hub_b.start()
        ipc_a.start()
        ipc_b.start()
        try:
            assert hub_a.wait_connected(10)
            assert hub_b.wait_connected(10)
            assert hub_a.status()["mqtt_protocol"] == "3.1.1"
            assert hub_b.status()["mqtt_protocol"] == "3.1.1"

            # Enregistrer un agent local sur beta pour recevoir ping-inter-hub
            sid_b, view_b, _ = hub_b.register_local_agent(kind="claude", instance="rx")
            _wait_server(hub_a, "agents/beta311/hub")

            # Lancer 10 sessions simultanées sur hub_a
            results, errors, threads = _run_ten_serve_sessions(
                sock_a, target_server="agents/beta311/hub", target_agent="claude@beta311/rx"
            )
            time.sleep(0.6)
            assert hub_a.status()["local_agents"] == 10
            assert _mosquitto_connected_clients(broker["cname"]) == {"hub-alpha311", "hub-beta311"}

            for t in threads:
                t.join(timeout=12)
            assert not errors

            # Appels MCP over MQTT en 3.1.1 réussis sans boucle d'écho
            for idx in (0, 1):
                by_id = {r["id"]: r for r in results[idx]}
                assert by_id[2]["result"]["isError"] is False
                assert "hub-beta311" in by_id[2]["result"]["content"][0]["text"]

            # Message inter-hub reçu par beta311
            inbox = view_b.read_inbox(wait_seconds=5.0, peek=True)
            assert any(m.get("text") == "ping-inter-hub" for m in inbox), f"inbox={inbox}"
            hub_b.unregister_local_agent(sid_b)
        finally:
            ipc_a.stop()
            ipc_b.stop()
            hub_a.stop()
            hub_b.stop()


# ---------------------------------------------------------------------------
# 2. Mosquitto 2.0 TLS — MQTT 5 + bascule auto MQTT 5 -> MQTT 3.1.1
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def _mqtt311_only_tls_proxy(upstream_port: int, srv_crt: Path, srv_key: Path, ca_crt: Path):
    """Proxy TLS local qui refuse MQTT 5 (CONNACK 0x01) et relaie MQTT 3.1.1 vers Mosquitto."""
    listen_port = _free_port()
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(str(srv_crt), str(srv_key))
    cli_ctx = ssl.create_default_context(cafile=str(ca_crt))
    stop = threading.Event()
    saw_v5_reject = threading.Event()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", listen_port))
    sock.listen(16)
    sock.settimeout(0.2)

    def pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while not stop.is_set():
                data = src.recv(4096)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    def handle(raw_conn: socket.socket) -> None:
        try:
            c = srv_ctx.wrap_socket(raw_conn, server_side=True)
        except OSError:
            raw_conn.close()
            return
        try:
            first = c.recv(4096)
            if not first:
                c.close()
                return
            # Paquet CONNECT : fixed header + remaining length + 0x00 0x04 'M' 'Q' 'T' 'T' <level>
            idx = first.find(b"\x00\x04MQTT")
            if idx != -1 and len(first) > idx + 6 and first[idx + 6] == 5:
                saw_v5_reject.set()
                # CONNACK MQTT 3.1.1 return code 0x01 = Unacceptable protocol version
                c.sendall(b"\x20\x02\x00\x01")
                c.close()
                return
            up_raw = socket.create_connection(("127.0.0.1", upstream_port), timeout=5.0)
            up = cli_ctx.wrap_socket(up_raw, server_hostname="localhost")
            up.sendall(first)
            t1 = threading.Thread(target=pipe, args=(c, up), daemon=True)
            t2 = threading.Thread(target=pipe, args=(up, c), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            up.close()
            c.close()
        except OSError:
            with contextlib.suppress(OSError):
                c.close()

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    at = threading.Thread(target=accept_loop, daemon=True)
    at.start()
    try:
        yield {"port": listen_port, "saw_v5_reject": saw_v5_reject}
    finally:
        stop.set()
        sock.close()
        at.join(timeout=2)


def test_step3_mosquitto_mqtt5_and_auto_fallback_to_311(tmp_path: Path):
    with _mosquitto_tls_broker(tmp_path) as broker:
        # Partie A : MQTT_PROTOCOL=auto se connecte en MQTT 5 sur Mosquitto 2.0
        hub5, ipc5, sock5 = _make_hub(tmp_path, host="auto5", port=broker["port"], ca_crt=broker["ca_crt"], protocol="auto")
        hub5.start()
        ipc5.start()
        try:
            assert hub5.wait_connected(10)
            assert hub5.status()["mqtt_protocol"] == "5.0"

            # Partie B : MQTT_PROTOCOL=auto derrière un broker 3.1.1-only bascule automatiquement en 3.1.1
            with _mqtt311_only_tls_proxy(
                broker["port"], broker["srv_crt"], broker["srv_key"], broker["ca_crt"]
            ) as proxy:
                hub_fb, ipc_fb, _ = _make_hub(
                    tmp_path, host="autofb", port=proxy["port"], ca_crt=broker["ca_crt"], protocol="auto"
                )
                hub_fb.start()
                ipc_fb.start()
                try:
                    assert hub_fb.wait_connected(12), f"échec bascule 3.1.1 : {hub_fb.status()}"
                    assert proxy["saw_v5_reject"].is_set(), "le hub devait d'abord tenter MQTT 5"
                    assert hub_fb.status()["mqtt_protocol"] == "3.1.1"
                    # Les deux hubs (5.0 et 3.1.1) se découvrent mutuellement sans API EMQX
                    _wait_server(hub_fb, "agents/auto5/hub")
                    _wait_server(hub5, "agents/autofb/hub")
                finally:
                    ipc_fb.stop()
                    hub_fb.stop()
        finally:
            ipc5.stop()
            hub5.stop()


# ---------------------------------------------------------------------------
# 3. EMQX 6.3.2 TLS — E1 (10 sessions = 1 connexion) + E3 (API EMQX coupée)
# ---------------------------------------------------------------------------
def test_step3_emqx_632_e1_ten_sessions_and_e3_without_emqx_api(tmp_path: Path, emqx_632_broker):
    broker = emqx_632_broker
    hub_a, ipc_a, sock_a = _make_hub(tmp_path, host="emqxalpha", port=broker["port"], ca_crt=broker["ca_crt"], protocol="auto")
    hub_b, ipc_b, sock_b = _make_hub(tmp_path, host="emqxbeta", port=broker["port"], ca_crt=broker["ca_crt"], protocol="auto")
    hub_a.start()
    hub_b.start()
    ipc_a.start()
    ipc_b.start()
    try:
        assert hub_a.wait_connected(15)
        assert hub_b.wait_connected(15)
        assert hub_a.status()["mqtt_protocol"] == "5.0"

        sid_b, view_b, _ = hub_b.register_local_agent(kind="claude", instance="rx")
        _wait_server(hub_a, "agents/emqxbeta/hub")

        results, errors, threads = _run_ten_serve_sessions(
            sock_a, target_server="agents/emqxbeta/hub", target_agent="claude@emqxbeta/rx"
        )
        time.sleep(0.7)
        assert hub_a.status()["local_agents"] == 10

        # Vérifier directement dans EMQX 6.3.2 qu'il n'y a QUE 2 clients connectés (1 par machine)
        client_ids = _emqx_connected_clients(broker["cname"])
        assert client_ids == {"hub-emqxalpha", "hub-emqxbeta"}, f"E1 EMQX violé : {client_ids}"

        for t in threads:
            t.join(timeout=12)
        assert not errors

        for idx in (0, 1):
            by_id = {r["id"]: r for r in results[idx]}
            assert by_id[2]["result"]["isError"] is False
            assert "hub-emqxbeta" in by_id[2]["result"]["content"][0]["text"]

        inbox = view_b.read_inbox(wait_seconds=5.0, peek=True)
        assert any(m.get("text") == "ping-inter-hub" for m in inbox), f"inbox={inbox}"
        hub_b.unregister_local_agent(sid_b)
    finally:
        ipc_a.stop()
        ipc_b.stop()
        hub_a.stop()
        hub_b.stop()


# ---------------------------------------------------------------------------
# 4. E4 — Conformité bidirectionnelle avec l'oracle officiel emqx/mcp-python-sdk
# (sur EMQX 6.3.2 car emqx/mcp-python-sdk exige RetainAvailable=1 explicite dans CONNACK,
#  alors que Mosquitto 2.0 l'omet conformément au défaut MQTT 5.0 §3.2.2.3.12)
# ---------------------------------------------------------------------------
def test_step3_e4_official_emqx_mcp_python_sdk_interoperability(tmp_path: Path, emqx_632_broker):
    mcp_client_mod = pytest.importorskip("mcp.client.mqtt")
    mcp_fastmcp_mod = pytest.importorskip("mcp.server.fastmcp")
    mcp_shared_mod = pytest.importorskip("mcp.shared.mqtt")

    MqttOptions = mcp_shared_mod.MqttOptions
    MqttTransportClient = mcp_client_mod.MqttTransportClient
    FastMCP = mcp_fastmcp_mod.FastMCP

    broker = emqx_632_broker
    hub, ipc, sock = _make_hub(tmp_path, host="hubsrv", port=broker["port"], ca_crt=broker["ca_crt"], protocol="5")
    hub.start()
    ipc.start()
    try:
        assert hub.wait_connected(15)
        opts = MqttOptions(
            host="localhost",
            port=broker["port"],
            tls_enabled=True,
            ca_certs=str(broker["ca_crt"]),
        )

        # ---- Sens A : client officiel emqx/mcp-python-sdk -> notre serveur hub agents/hubsrv/hub ----
        async def run_sdk_client_against_our_hub() -> tuple[list[str], str]:
            discovered = asyncio.Event()
            subscribed = asyncio.Event()

            async def on_disc(_client, server_name: str) -> None:
                if server_name == "agents/hubsrv/hub":
                    discovered.set()

            async def on_sub(res: str) -> None:
                assert res == "success", f"souscription topics serveur SDK échouée : {res}"
                subscribed.set()

            async with MqttTransportClient(
                mcp_client_name="emqx-sdk-oracle-client",
                client_id="sdk-oracle-cli",
                server_name_filter="agents/hubsrv/#",
                auto_connect_to_mcp_server=False,
                on_mcp_server_discovered=on_disc,
                mqtt_options=opts,
            ) as sdk_client:
                started = await sdk_client.start(timeout=timedelta(seconds=10))
                assert started is True, f"échec démarrage client SDK : {started}"
                await asyncio.wait_for(discovered.wait(), timeout=10.0)
                server_id = sdk_client.pick_server_id("agents/hubsrv/hub")
                assert server_id == "hub-hubsrv"
                assert sdk_client._subscribe_mcp_server_topics(server_id, "agents/hubsrv/hub", on_sub)
                await asyncio.wait_for(subscribed.wait(), timeout=10.0)
                # Utiliser MqttClientSession dans un bloc async with propre (évite le bogue amont
                # d'AsyncExitStack non fermé dans after_initialize() d'emqx/mcp-python-sdk sous anyio 4.16).
                session_obj = sdk_client._create_session(server_id, "agents/hubsrv/hub", read_timeout_seconds=10.0)
                sdk_client.client_sessions["agents/hubsrv/hub"] = session_obj
                async with session_obj as session:
                    init_res = await session.initialize()
                    assert init_res.serverInfo.name == "hub:hubsrv"
                    tools_res = await session.list_tools()
                    tool_names = [t.name for t in tools_res.tools]
                    call_res = await session.call_tool("hub_status", {})
                    assert not call_res.isError
                    text = call_res.content[0].text
                sdk_client.client_sessions.pop("agents/hubsrv/hub", None)
                return tool_names, text

        tool_names, hub_status_text = asyncio.run(run_sdk_client_against_our_hub())
        assert "hub_status" in tool_names
        assert "agents_list" in tool_names
        assert "hub-hubsrv" in hub_status_text

        # ---- Sens B : notre hub MachineHub -> serveur officiel FastMCP emqx/mcp-python-sdk ----
        sdk_srv = FastMCP(
            name="demo/sdk-oracle",
            mqtt_server_description="Serveur officiel emqx/mcp-python-sdk",
            mqtt_client_id="sdk-oracle-srv",
            mqtt_options=opts,
        )

        @sdk_srv.tool()
        def sdk_add(a: int, b: int) -> int:
            """Additionne deux entiers."""
            return a + b

        srv_loop_holder: dict[str, Any] = {}

        def run_sdk_server() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            task = loop.create_task(sdk_srv.run_mqtt_async())
            srv_loop_holder["loop"] = loop
            srv_loop_holder["task"] = task
            try:
                loop.run_until_complete(task)
            except (asyncio.CancelledError, BaseExceptionGroup):
                pass
            finally:
                loop.close()

        srv_thread = threading.Thread(target=run_sdk_server, daemon=True)
        srv_thread.start()
        try:
            _wait_server(hub, "demo/sdk-oracle", timeout=12.0)

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "mcp_tools", "arguments": {"server": "demo/sdk-oracle"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mcp_call", "arguments": {"server": "demo/sdk-oracle", "tool": "sdk_add", "arguments": {"a": 19, "b": 23}}}},
            ]
            r_fd, w_fd = os.pipe()
            in_s = os.fdopen(r_fd, "r", encoding="utf-8")
            out_s = io.StringIO()

            def feed() -> None:
                with os.fdopen(w_fd, "w", encoding="utf-8") as w:
                    for req in reqs:
                        w.write(json.dumps(req) + "\n")
                        w.flush()
                    time.sleep(2.0)

            ft = threading.Thread(target=feed, daemon=True)
            ft.start()
            rc = serve_via_hub(in_s, out_s, socket_path=sock, kind="claude", instance="sdktest", autostart=False)
            in_s.close()
            ft.join(timeout=3)
            assert rc == 0

            by_id = {r["id"]: r for r in (json.loads(l) for l in out_s.getvalue().splitlines() if l.strip())}
            assert by_id[2]["result"]["isError"] is False
            assert "sdk_add" in by_id[2]["result"]["content"][0]["text"]
            assert by_id[3]["result"]["isError"] is False
            assert "42" in by_id[3]["result"]["content"][0]["text"]
        finally:
            if "loop" in srv_loop_holder and "task" in srv_loop_holder:
                srv_loop_holder["loop"].call_soon_threadsafe(srv_loop_holder["task"].cancel)
            srv_thread.join(timeout=5)
    finally:
        ipc.stop()
        hub.stop()
