"""Tests unitaires du hub unique par machine, du multiplexeur MCP, d'E8d et de l'IPC (Étape 2)."""

from __future__ import annotations

import io
import json
import os
import socket
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mqtt_agent_bus.directory import Directory
from mqtt_agent_bus.gateway import ExportedServer
from mqtt_agent_bus.hub import (
    ACCESS_DENIED,
    AuditFilteredHandler,
    AuditLogger,
    EchoFilter,
    HubMcpServerMux,
    MachineHub,
    SharedMcpClientPool,
)
from mqtt_agent_bus.ipc import (
    HubIpcServer,
    HubUnavailableError,
    query_hub_check,
    serve_via_hub,
)
from mqtt_agent_bus.mcp_core import McpDispatcher, Tool, schema
from mqtt_agent_bus.mcp_mqtt import DispatcherHandler, McpMqttError
from mqtt_agent_bus.config import load_config


# ---------------------------------------------------------------------------
# 1. Multiplexage client MCP (Complément 1 : 2 sessions, même id, réponses croisées + cancel)
# ---------------------------------------------------------------------------
def test_shared_mcp_client_pool_multiplexing_and_id_remapping():
    published: list[tuple[str, dict[str, Any]]] = []
    subs: list[tuple[str, bool]] = []
    pool: SharedMcpClientPool

    def fake_pub(topic: str, payload: bytes, qos: int, retain: bool, props: list[tuple[str, str]]) -> None:
        msg = json.loads(payload.decode("utf-8"))
        published.append((topic, msg))
        # Simuler un serveur distant asynchrone sur $mcp-server/... et $mcp-rpc/...
        if msg.get("method") == "initialize":
            rpc = "$mcp-rpc/hub-eti/srv-1/tools/remote/calc"
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"serverInfo": {"name": "calc"}}}
            threading.Timer(0.01, lambda: pool.handle_mqtt_message(rpc, json.dumps(resp).encode())).start()

    pool = SharedMcpClientPool(
        hub_client_id="hub-eti",
        publish_fn=fake_pub,
        subscribe_fn=lambda items: subs.extend(items),
        unsubscribe_fn=lambda _t: None,
        is_mqtt5_fn=lambda: True,
        echo_filter=EchoFilter(),
        timeout=5.0,
    )

    results: dict[str, Any] = {}
    errors: dict[str, Exception] = {}

    def worker(sess_id: str, value: str) -> None:
        try:
            results[sess_id] = pool.request(
                session_id=sess_id,
                local_req_id=1,  # MÊME id local dans les 2 sessions !
                server_id="srv-1",
                server_name="tools/remote/calc",
                method="tools/call",
                params={"name": "echo", "arguments": {"v": value}},
                timeout=5.0,
            )
        except Exception as exc:  # noqa: BLE001
            errors[sess_id] = exc

    t_a = threading.Thread(target=worker, args=("sess-A", "alpha"))
    t_b = threading.Thread(target=worker, args=("sess-B", "beta"))
    t_a.start()
    t_b.start()

    # Attendre que les 2 tools/call soient publiés
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        calls = [m for _, m in published if m.get("method") == "tools/call"]
        if len(calls) == 2:
            break
        time.sleep(0.01)

    inits = [m for _, m in published if m.get("method") == "initialize"]
    calls = [m for _, m in published if m.get("method") == "tools/call"]
    assert len(inits) == 1, "initialize ne doit être envoyé qu'UNE seule fois par serveur distant"
    assert len(calls) == 2
    assert calls[0]["id"] != calls[1]["id"], "les id réseau doivent être remappés de façon unique"

    # Répondre DANS L'ORDRE INVERSE (réponse croisée)
    rpc = "$mcp-rpc/hub-eti/srv-1/tools/remote/calc"
    for call_msg in reversed(calls):
        v = call_msg["params"]["arguments"]["v"]
        reply = {"jsonrpc": "2.0", "id": call_msg["id"], "result": {"echo": v}}
        pool.handle_mqtt_message(rpc, json.dumps(reply).encode())

    t_a.join(timeout=3)
    t_b.join(timeout=3)
    assert not errors
    assert results["sess-A"] == {"echo": "alpha"}
    assert results["sess-B"] == {"echo": "beta"}


def test_shared_mcp_client_pool_cancel_and_session_cleanup():
    published: list[tuple[str, dict[str, Any]]] = []
    pool: SharedMcpClientPool

    def fake_pub(topic: str, payload: bytes, qos: int, retain: bool, props: list[tuple[str, str]]) -> None:
        msg = json.loads(payload.decode("utf-8"))
        published.append((topic, msg))
        if msg.get("method") == "initialize":
            rpc = "$mcp-rpc/hub-eti/srv-2/hub/ct100"
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"serverInfo": {"name": "ct100"}}}
            threading.Timer(0.01, lambda: pool.handle_mqtt_message(rpc, json.dumps(resp).encode())).start()

    pool = SharedMcpClientPool(
        hub_client_id="hub-eti",
        publish_fn=fake_pub,
        subscribe_fn=lambda _i: None,
        unsubscribe_fn=lambda _t: None,
        is_mqtt5_fn=lambda: True,
        echo_filter=EchoFilter(),
        timeout=5.0,
    )

    caught: dict[str, Exception] = {}

    def slow_call(sess: str, req_id: int) -> None:
        try:
            pool.request(
                session_id=sess,
                local_req_id=req_id,
                server_id="srv-2",
                server_name="hub/ct100",
                method="tools/call",
                params={"name": "slow"},
                timeout=5.0,
            )
        except Exception as exc:  # noqa: BLE001
            caught[sess] = exc

    t1 = threading.Thread(target=slow_call, args=("sess-1", 42))
    t2 = threading.Thread(target=slow_call, args=("sess-2", 99))
    t1.start()
    t2.start()

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if len([m for _, m in published if m.get("method") == "tools/call"]) == 2:
            break
        time.sleep(0.01)

    assert pool.cancel_request("sess-1", 42) == 1
    assert pool.cancel_session("sess-2") == 1
    t1.join(timeout=2)
    t2.join(timeout=2)

    assert isinstance(caught["sess-1"], McpMqttError)
    assert isinstance(caught["sess-2"], McpMqttError)
    cancelled = [m for _, m in published if m.get("method") == "notifications/cancelled"]
    assert len(cancelled) == 2


# ---------------------------------------------------------------------------
# 2. Filtre anti-écho MQTT 3.1.1 (Complément 2 : direction principale + SHA-256 secours)
# ---------------------------------------------------------------------------
def test_echo_filter_mqtt311_direction_primary_and_sha256_fallback():
    ef = EchoFilter()
    topic = "$mcp-rpc/hub-a/hub-b/hub/b"

    # Rôle serveur : ignore ses propres réponses (result/error), accepte les requêtes (method)
    srv_reply = {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
    cli_req = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    assert ef.is_self_echo("server", topic, json.dumps(srv_reply).encode(), srv_reply) is True
    assert ef.is_self_echo("server", topic, json.dumps(cli_req).encode(), cli_req) is False

    # Rôle client : ignore ses propres appels client-only, accepte les réponses serveur
    assert ef.is_self_echo("client", topic, json.dumps(cli_req).encode(), cli_req) is True
    assert ef.is_self_echo("client", topic, json.dumps(srv_reply).encode(), srv_reply) is False

    # Secours SHA-256 pour un message symétrique (ex. ping)
    ping = {"jsonrpc": "2.0", "id": 7, "method": "ping"}
    raw_ping = json.dumps(ping).encode()
    assert ef.is_self_echo("client", topic, raw_ping, ping) is False
    ef.note_sent(topic, raw_ping)
    assert ef.is_self_echo("client", topic, raw_ping, ping) is True
    # Consommé une fois : un vrai ping distant identique ensuite n'est plus bloqué
    assert ef.is_self_echo("client", topic, raw_ping, ping) is False


# ---------------------------------------------------------------------------
# 3. E8d + E9 : Filtrage liste blanche, lecture seule par défaut et journal d'audit
# ---------------------------------------------------------------------------
def test_audit_filtered_handler_allowlist_readonly_and_audit_log(tmp_path: Path):
    called: list[str] = []
    tools = [
        Tool("read_doc", "Lire", schema(), lambda: (called.append("read_doc") or {"ok": 1}), read_only=True),
        Tool("list_items", "Lister", schema(), lambda: (called.append("list_items") or {"ok": 2}), read_only=True),
        Tool("delete_all", "Supprimer", schema(), lambda: (called.append("delete_all") or {"ok": 3}), read_only=False),
    ]
    dispatcher = McpDispatcher("fake-git", "1.0", tools)
    spec = ExportedServer(
        name="git-ro",
        server_name="agy-cli/git-ro",
        command="true",
        allowed_tools=("read_doc", "delete_all"),
        allow_write=False,
    )
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(audit_path)
    sent: list[dict[str, Any]] = []

    handler = AuditFilteredHandler(
        spec=spec,
        caller="hub-pixel11pro",
        inner_factory=lambda s: DispatcherHandler(dispatcher, s),
        send=sent.append,
        audit=audit,
    )

    # 1. tools/list : seul read_doc passe (list_items hors liste blanche, delete_all en écriture)
    handler.on_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    names = [t["name"] for t in sent[-1]["result"]["tools"]]
    assert names == ["read_doc"]

    # 2. tools/call autorisé (read_doc)
    handler.on_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_doc", "arguments": {}}})
    assert "result" in sent[-1] and not sent[-1]["result"]["isError"]
    assert called == ["read_doc"]

    # 3. tools/call refusé : écriture (delete_all) et hors liste blanche (list_items)
    handler.on_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_all", "arguments": {}}})
    assert sent[-1]["error"]["code"] == ACCESS_DENIED

    handler.on_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_items", "arguments": {}}})
    assert sent[-1]["error"]["code"] == ACCESS_DENIED
    assert called == ["read_doc"], "aucun outil refusé ne doit atteindre le serveur interne"

    # 4. Vérification du journal d'audit (mode 0600 + 3 entrées)
    assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600
    entries = [json.loads(l) for l in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 3
    assert [(e["tool"], e["allowed"], e["status"]) for e in entries] == [
        ("read_doc", True, "ok"),
        ("delete_all", False, "denied"),
        ("list_items", False, "denied"),
    ]


# ---------------------------------------------------------------------------
# 4. Q1 / §6.1 / D1 : Présence agents/<host>/hub vide => serveurs exportés + agents hors ligne
# ---------------------------------------------------------------------------
def test_directory_hub_offline_clears_exported_servers_and_agents():
    offline_hosts: list[str] = []

    class FakeBus:
        def add_watch(self, _f, _cb):
            pass

        def mark_host_offline(self, host: str):
            offline_hosts.append(host)

    d = Directory(FakeBus())  # type: ignore[arg-type]
    online_hub = json.dumps({"params": {"description": "Hub CT 100"}}).encode()
    online_git = json.dumps({"params": {"description": "Git RO"}}).encode()
    d._on_mcp_presence(SimpleNamespace(topic="$mcp-server/presence/hub-agy-cli/agents/agy-cli/hub", payload=online_hub))  # type: ignore[arg-type]
    d._on_mcp_presence(SimpleNamespace(topic="$mcp-server/presence/hub-agy-cli/tools/agy-cli/git-ro", payload=online_git))  # type: ignore[arg-type]
    assert len(d.list_mcp_servers()) == 2
    assert d.resolve_mcp_server("tools/agy-cli/git-ro")["server_id"] == "hub-agy-cli"

    # LWT du hub : payload vide sur agents/agy-cli/hub
    d._on_mcp_presence(SimpleNamespace(topic="$mcp-server/presence/hub-agy-cli/agents/agy-cli/hub", payload=b""))  # type: ignore[arg-type]
    assert d.list_mcp_servers() == []
    assert offline_hosts == ["agy-cli"]


# ---------------------------------------------------------------------------
# 5. E1 + E9 : Socket Unix 0600, SO_PEERCRED, 10 relais serve sans connexion broker
# ---------------------------------------------------------------------------
def _make_offline_hub(tmp_path: Path) -> MachineHub:
    cfg = load_config({
        "MQTT_HOST": "broker.test",
        "AGENT_HOST": "etituxedo",
        "MQTT_AGENT_BUS_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
    })
    hub = MachineHub(cfg)
    # Ne PAS appeler hub.start() : 0 connexion réseau pendant le test unitaire IPC
    return hub


def test_ipc_unix_socket_permissions_and_uid_refusal(tmp_path: Path):
    hub = _make_offline_hub(tmp_path)
    sock_path = tmp_path / "run" / "hub.sock"
    ipc = HubIpcServer(hub, socket_path=sock_path)
    ipc.start()
    try:
        assert stat.S_IMODE(sock_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(sock_path.stat().st_mode) == 0o600

        # check via socket Unix
        rep = query_hub_check(sock_path)
        assert rep["hub_mode"] is True
        assert rep["hub_id"] == "hub-etituxedo"
        assert rep["mqtt_connections"] == 0  # hub.start() non appelé
    finally:
        ipc.stop()

    # Vérifier le refus SO_PEERCRED si expected_uid != uid courant (Linux)
    if hasattr(socket, "SO_PEERCRED"):
        sock2 = tmp_path / "run2" / "hub.sock"
        ipc_strict = HubIpcServer(hub, socket_path=sock2, expected_uid=os.getuid() + 1)
        ipc_strict.start()
        try:
            with pytest.raises(HubUnavailableError):
                query_hub_check(sock2)
        finally:
            ipc_strict.stop()


def test_ipc_ten_concurrent_serve_relays_zero_broker_connections(tmp_path: Path):
    hub = _make_offline_hub(tmp_path)
    sock_path = tmp_path / "run" / "hub.sock"
    ipc = HubIpcServer(hub, socket_path=sock_path)
    ipc.start()
    try:
        # 10 relais serve simultanés, chacun envoie initialize + tools/call(bus_status)
        outputs: list[list[dict[str, Any]]] = [[] for _ in range(10)]
        errors: list[Exception] = []

        def run_relay(idx: int) -> None:
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bus_status", "arguments": {}}},
            ]
            # Petit délai avant EOF pour que les 10 sessions se chevauchent dans le hub
            r_fd, w_fd = os.pipe()
            in_stream = os.fdopen(r_fd, "r", encoding="utf-8")
            out_buf = io.StringIO()

            def feeder() -> None:
                with os.fdopen(w_fd, "w", encoding="utf-8") as w:
                    for r in reqs:
                        w.write(json.dumps(r) + "\n")
                        w.flush()
                    time.sleep(0.25)

            ft = threading.Thread(target=feeder, daemon=True)
            ft.start()
            try:
                rc = serve_via_hub(
                    in_stream,
                    out_buf,
                    socket_path=sock_path,
                    kind="claude" if idx % 2 == 0 else "antigravity",
                    autostart=False,
                )
                assert rc == 0
                outputs[idx] = [json.loads(l) for l in out_buf.getvalue().splitlines() if l.strip()]
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                in_stream.close()
                ft.join(timeout=2)

        threads = [threading.Thread(target=run_relay, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        assert not errors
        for idx, resp_list in enumerate(outputs):
            assert len(resp_list) == 2, f"relais {idx} : attendu 2 réponses, reçu {resp_list}"
            by_id = {r["id"]: r for r in resp_list}
            assert "serverInfo" in by_id[1]["result"]
            st = by_id[2]["result"]["structuredContent"]
            assert st["hub_mode"] is True
            assert st["hub_id"] == "hub-etituxedo"

        # Après fermeture des 10 relais, toutes les sessions locales sont nettoyées
        time.sleep(0.1)
        assert hub.status()["local_agents"] == 0
    finally:
        ipc.stop()


def test_serve_via_hub_fails_cleanly_without_hub_never_opens_broker(tmp_path: Path):
    missing = tmp_path / "absent" / "hub.sock"
    with pytest.raises(HubUnavailableError):
        serve_via_hub(io.StringIO(""), io.StringIO(), socket_path=missing, autostart=False)


def test_export_strict_validation_rejects_incomplete_spec(tmp_path: Path):
    from mqtt_agent_bus.config import ConfigError

    cfg = load_config({"MQTT_HOST": "broker.test", "AGENT_HOST": "etituxedo"})
    # M1 : allowed_tools vide refusé au démarrage du hub
    spec_empty = ExportedServer(name="git-ro", server_name="tools/etituxedo/git-ro", command="true")
    with pytest.raises(ConfigError, match="allowed_tools"):
        MachineHub(cfg, exported_servers=[spec_empty])

    # sensitive=True avec auth.mode='none' refusé
    spec_sensitive = ExportedServer(
        name="docker",
        server_name="tools/etituxedo/docker",
        command="true",
        allowed_tools=("docker_info",),
        allow_write=False,
        sensitive=True,
    )
    with pytest.raises(ConfigError, match="sensitive"):
        MachineHub(cfg, exported_servers=[spec_sensitive])

    # Spécification non sensible valide acceptée sans verrou expérimental
    spec_ok = ExportedServer(
        name="git-ro",
        server_name="tools/etituxedo/git-ro",
        command="true",
        allowed_tools=("git_log",),
        allow_write=False,
    )
    hub = MachineHub(cfg, exported_servers=[spec_ok])
    assert hub.status()["exported_servers"] == ["tools/etituxedo/git-ro"]


def test_ipc_bounded_readline_drains_oversized_frame_without_oom(tmp_path: Path, monkeypatch):
    import mqtt_agent_bus.ipc as ipc_mod

    monkeypatch.setattr(ipc_mod, "MAX_IPC_LINE", 256)
    hub = _make_offline_hub(tmp_path)
    sock_path = tmp_path / "run" / "hub.sock"
    ipc = HubIpcServer(hub, socket_path=sock_path)
    ipc.start()
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect(str(sock_path))
        try:
            rfile = s.makefile("r", encoding="utf-8")
            # 1. Handshake hello (dans la limite)
            s.sendall((json.dumps({"op": "hello", "kind": "test"}) + "\n").encode("utf-8"))
            hello_resp = json.loads(rfile.readline())
            assert hello_resp["ok"] is True

            # 2. Trame surdimensionnée (> 3x MAX_IPC_LINE) suivie d'une requête MCP valide
            oversized = json.dumps({"op": "mcp", "pad": "A" * 900}) + "\n"
            valid = json.dumps({
                "op": "mcp",
                "message": {"jsonrpc": "2.0", "id": 42, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            }) + "\n"
            s.sendall((oversized + valid).encode("utf-8"))

            resp = json.loads(rfile.readline())
            assert resp["op"] == "mcp_response"
            assert resp["response"]["id"] == 42
            assert "serverInfo" in resp["response"]["result"]
        finally:
            s.close()
    finally:
        ipc.stop()


def test_client_online_presence_does_not_close_incoming_mcp_session(tmp_path: Path):
    hub = _make_offline_hub(tmp_path)
    hub.server_mux.handle_mqtt_message(
        f"$mcp-server/{hub.hub_id}/{hub.hub_server_name}",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "_meta": {"mqtt_client_id": "sdk-cli"}}}).encode(),
        None,
    )
    assert (hub.hub_server_name, "sdk-cli") in hub.server_mux._sessions
    hub.server_mux.handle_mqtt_message(
        "$mcp-client/presence/sdk-cli",
        json.dumps({"jsonrpc": "2.0", "method": "notifications/client/online"}).encode(),
        None,
    )
    assert (hub.hub_server_name, "sdk-cli") in hub.server_mux._sessions
    hub.server_mux.handle_mqtt_message("$mcp-client/presence/sdk-cli", b"", None)
    assert (hub.hub_server_name, "sdk-cli") not in hub.server_mux._sessions
    hub.server_mux.close_all(clear_presences=False)
