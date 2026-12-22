"""Tests unitaires du module Docker natif sur FAUX démon Docker (socket Unix temporaire).

Aucun test ne se connecte jamais au vrai Docker du poste (règle du cahier des charges).
"""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import struct
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.auth import ACCESS_DENIED, AuthConfig, AuthProvider, E8eClientAuth
from mqtt_agent_bus.config import ConfigError
from mqtt_agent_bus.export_security import AuditSink, ExportFilter
from mqtt_agent_bus.gateway import ExportedServer, create_backend_handler, load_gateway_config
from mqtt_agent_bus.mcp_docker import (
    DOCKER_ALL_TOOLS,
    DOCKER_RO_TOOLS,
    DOCKER_RW_TOOLS,
    OWNER_LABEL_KEY,
    SERVER_LABEL_KEY,
    DockerConfig,
    demux_docker_stream,
    resolve_docker_socket,
)


class _UnixHTTPServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_docker_stream_frame(stream_type: int, data: bytes) -> bytes:
    return struct.pack(">BxxxI", stream_type, len(data)) + data


def _make_pki(tmp_path: Path, cn: str = "hub-regie") -> tuple[Path, Path, Path]:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "docker-test-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    cli_key = ec.generate_private_key(ec.SECP256R1())
    cli_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(cli_name)
        .issuer_name(ca_name)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{cn}.crt"
    key_path = tmp_path / f"{cn}.key"
    cert_path.write_bytes(cli_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        cli_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(key_path, 0o600)
    return ca_path, cert_path, key_path


def _start_fake_docker_daemon(sock_path: Path, *, inspect_map: dict[str, dict[str, Any]] | None = None):
    calls: list[tuple[str, str, Any]] = []
    containers_db: dict[str, dict[str, Any]] = {
        "c123": {
            "Id": "c123",
            "State": {"Running": True},
            "Config": {
                "Labels": {
                    OWNER_LABEL_KEY: "hub-atelier",
                    SERVER_LABEL_KEY: "tools/atelier/docker",
                }
            },
            "HostConfig": {"Privileged": False, "Binds": [], "Mounts": []},
            "Mounts": [],
        },
        "foreign-root": {
            "Id": "foreign-root",
            "State": {"Running": True},
            "Config": {"Labels": {}},
            "HostConfig": {"Privileged": True, "Binds": ["/var/run/docker.sock:/var/run/docker.sock"]},
            "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}],
        },
        "labeled-priv": {
            "Id": "labeled-priv",
            "State": {"Running": True},
            "Config": {
                "Labels": {
                    OWNER_LABEL_KEY: "hub-atelier",
                    SERVER_LABEL_KEY: "tools/atelier/docker",
                }
            },
            "HostConfig": {"Privileged": True, "Binds": []},
            "Mounts": [],
        },
        "labeled-sock": {
            "Id": "labeled-sock",
            "State": {"Running": True},
            "Config": {
                "Labels": {
                    OWNER_LABEL_KEY: "hub-atelier",
                    SERVER_LABEL_KEY: "tools/atelier/docker",
                }
            },
            "HostConfig": {"Privileged": False, "Binds": ["/var/run/docker.sock:/var/run/docker.sock"]},
            "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}],
        },
    }
    if inspect_map:
        containers_db.update(inspect_map)

    class FakeDockerHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def address_string(self):
            return "unix-local"

        def log_message(self, format, *args):  # noqa: A002
            pass

        def _reply_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _reply_raw(self, code: int, raw: bytes, ctype: str = "application/octet-stream") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            calls.append(("GET", self.path, None))
            if self.path == "/info":
                self._reply_json(200, {"ID": "fake-engine", "Containers": 2, "Images": 3})
            elif self.path == "/version":
                self._reply_json(200, {"Version": "29.10.1-fake", "ApiVersion": "1.47"})
            elif self.path.startswith("/containers/json"):
                self._reply_json(200, [{"Id": "c123", "Names": ["/demo"], "State": "running"}])
            elif self.path.startswith("/containers/") and self.path.endswith("/json"):
                cid = self.path.split("/")[2]
                if cid in containers_db:
                    self._reply_json(200, containers_db[cid])
                else:
                    self._reply_json(404, {"message": f"no such container: {cid}"})
            elif self.path.startswith("/containers/") and "/logs" in self.path:
                body = (
                    _make_docker_stream_frame(1, b"ligne stdout 1\n")
                    + _make_docker_stream_frame(2, b"ligne stderr 2\n")
                )
                self._reply_raw(200, body)
            elif self.path.startswith("/containers/") and "/stats" in self.path:
                self._reply_json(200, {"cpu_stats": {"online_cpus": 4}, "memory_stats": {"usage": 1024}})
            elif self.path.startswith("/images/json"):
                self._reply_json(200, [{"Id": "sha256:aaa", "RepoTags": ["debian:trixie"]}])
            elif self.path.startswith("/images/") and self.path.endswith("/json"):
                self._reply_json(200, {"Id": "sha256:aaa", "Architecture": "amd64"})
            elif self.path == "/networks":
                self._reply_json(200, [{"Name": "bridge", "Driver": "bridge"}])
            elif self.path == "/volumes":
                self._reply_json(200, {"Volumes": [{"Name": "data"}]})
            elif self.path == "/exec/ex1/json":
                self._reply_json(200, {"Id": "ex1", "Running": False, "ExitCode": 0})
            else:
                self._reply_json(404, {"message": f"not found: {self.path}"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            ctype = (self.headers.get("Content-Type") or "").lower()
            parsed_body: Any = raw
            if "json" in ctype and raw:
                parsed_body = json.loads(raw.decode("utf-8"))
            calls.append(("POST", self.path, parsed_body))

            path_only = self.path.split("?", 1)[0]
            if self.path.startswith("/containers/create"):
                self._reply_json(201, {"Id": "new-c999", "Warnings": []})
            elif path_only.startswith("/containers/") and path_only.endswith(("/start", "/stop", "/restart")):
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/containers/c123/exec":
                self._reply_json(201, {"Id": "ex1"})
            elif self.path == "/exec/ex1/start":
                self._reply_raw(200, _make_docker_stream_frame(1, b"hello from exec\n"))
            elif self.path.startswith("/images/create"):
                self._reply_raw(200, b'{"status":"Pull complete"}\n', "application/json")
            elif self.path.startswith("/build"):
                self._reply_raw(200, b'{"stream":"Successfully built 1234"}\n', "application/json")
            else:
                self._reply_json(404, {"message": f"not found: {self.path}"})

    srv = _UnixHTTPServer(str(sock_path), FakeDockerHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, calls


# =========================================================================
# 1. Validation de configuration Docker (sensitive forcé, E8e, zéro suppression)
# =========================================================================
def test_docker_gateway_config_forces_sensitive_e8e_and_forbids_deletions(tmp_path: Path):
    ca_path, _, _ = _make_pki(tmp_path)

    def write_gw(server_obj: dict[str, Any]) -> Path:
        p = tmp_path / "gateway.json"
        p.write_text(json.dumps({"servers": [server_obj]}), encoding="utf-8")
        os.chmod(p, 0o600)
        return p

    base = {
        "name": "docker",
        "server_name": "tools/atelier/docker",
        "transport": "docker",
        "allow_write": False,
        "allowed_tools": ["docker_info", "containers_list"],
        "docker": {"allowed_mount_roots": ["~/Projets/projet-exemple"]},
        "auth": {"mode": "cert-challenge", "ca_file": str(ca_path), "allowed_clients": ["hub-regie"]},
    }

    # sensitive omis => forcé à True automatiquement
    (spec,) = load_gateway_config(write_gw(base))
    assert spec.sensitive is True

    # aucun dossier de montage par défaut : il se choisit
    with pytest.raises(ConfigError, match="allowed_mount_roots"):
        load_gateway_config(write_gw({k: v for k, v in base.items() if k != "docker"}))

    # sensitive: false explicitement => refusé
    with pytest.raises(ConfigError, match="sensitive=false interdit"):
        load_gateway_config(write_gw({**base, "sensitive": False}))

    # auth.mode == none => refusé (car sensitive forcé)
    with pytest.raises(ConfigError, match="sensitive=true"):
        load_gateway_config(write_gw({**base, "auth": {"mode": "none"}}))

    # allowed_clients vide => refusé
    with pytest.raises(ConfigError, match="allowed_clients"):
        load_gateway_config(write_gw({**base, "auth": {"mode": "cert-challenge", "ca_file": str(ca_path), "allowed_clients": []}}))

    # Outil de suppression interdit (rm / prune / rmi)
    for forbidden_tool in ("container_rm", "image_rmi", "system_prune", "volume_rm"):
        with pytest.raises(ConfigError, match="suppression"):
            load_gateway_config(write_gw({**base, "allowed_tools": ["docker_info", forbidden_tool]}))

    # Racine de montage système interdite
    for bad_root in ("/", "/etc", "/var/run", "/dev"):
        with pytest.raises(ConfigError, match="système interdite"):
            load_gateway_config(write_gw({**base, "docker": {"allowed_mount_roots": [bad_root]}}))

    # DOCKER_HOST tcp:// refusé
    with pytest.raises(ConfigError, match="unix://"):
        resolve_docker_socket("tcp://127.0.0.1:2375")

    # D8 : allow_write=true avec image_build / image_pull / container_create exige allowed_images non vide
    for write_tool in ("container_create", "image_pull", "image_build"):
        with pytest.raises(ConfigError, match="allowed_images"):
            load_gateway_config(write_gw({
                **base,
                "allow_write": True,
                "allowed_tools": ["docker_info", write_tool],
                "docker": {"allowed_mount_roots": ["~/Projets/projet-exemple"], "allowed_images": []},
            }))
        # Avec allowed_images renseigné => accepté
        (spec_rw,) = load_gateway_config(write_gw({
            **base,
            "allow_write": True,
            "allowed_tools": ["docker_info", write_tool],
            "docker": {"allowed_mount_roots": ["~/Projets/projet-exemple"], "allowed_images": ["projet-exemple*"]},
        }))
        assert spec_rw.docker is not None and spec_rw.docker.allowed_images == ("projet-exemple*",)


def test_no_deletion_tools_exist_in_docker_catalog():
    for name in DOCKER_ALL_TOOLS:
        assert not any(tok in name for tok in ("rm", "prune", "delete", "remove")), name


# =========================================================================
# 2. Lecture seule par défaut (10 outils RO) avec E8e cert-challenge + faux Docker Unix
# =========================================================================
def test_docker_readonly_all_10_tools_with_e8e_on_fake_unix_socket(tmp_path: Path):
    sock_path = tmp_path / "docker.sock"
    srv, calls = _start_fake_docker_daemon(sock_path)
    try:
        ca_path, cert_path, key_path = _make_pki(tmp_path, cn="hub-regie")
        work_root = tmp_path / "projet-exemple"
        work_root.mkdir()

        spec = ExportedServer(
            name="docker",
            server_name="tools/atelier/docker",
            transport="docker",
            allow_write=False,
            allowed_tools=tuple(sorted(DOCKER_RO_TOOLS | {"container_create"})),
            sensitive=True,
            docker=DockerConfig(
                socket_path=str(sock_path),
                allowed_mount_roots=(str(work_root),),
            ),
            auth=AuthConfig(mode="cert-challenge", ca_file=str(ca_path), allowed_clients=("hub-regie",)),
        )
        audit_path = tmp_path / "audit.jsonl"
        audit = AuditSink(audit_path)
        auth_prov = AuthProvider(hub_id="hub-atelier", server_name=spec.server_name, config=spec.auth, sensitive=True, audit_cb=audit.record)
        sent: list[dict[str, Any]] = []
        filt = ExportFilter(
            spec=spec,
            caller="hub-regie",
            inner_factory=lambda s: create_backend_handler(spec, "hub-regie", s, hub_id="hub-atelier"),
            send=sent.append,
            audit=audit,
            hub_id="hub-atelier",
            auth_provider=auth_prov,
        )

        # Négociation E8e
        cli = E8eClientAuth(cert_file=str(cert_path), key_file=str(key_path))
        lease = cli.negotiate_cert_challenge(
            hub_id="hub-atelier", server_name=spec.server_name,
            rpc_call=lambda m, p: auth_prov.handle_auth_method(m, 1, p),
        )

        def call(req_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
            signed = E8eClientAuth.attach_request_proof(lease, req_id=req_id, method=method, params=params)
            filt.on_message({"jsonrpc": "2.0", "id": req_id, "method": method, "params": signed})
            return sent[-1]

        # tools/list : exactement les 10 outils RO (container_create exclu car allow_write=False)
        r_list = call(10, "tools/list", {})
        tool_names = {t["name"] for t in r_list["result"]["tools"]}
        assert tool_names == DOCKER_RO_TOOLS

        # Tester les 10 outils RO
        assert call(11, "tools/call", {"name": "docker_info", "arguments": {}})["result"]["structuredContent"]["ID"] == "fake-engine"
        assert call(12, "tools/call", {"name": "docker_version", "arguments": {}})["result"]["structuredContent"]["Version"] == "29.10.1-fake"
        assert len(json.loads(call(13, "tools/call", {"name": "containers_list", "arguments": {"all": True}})["result"]["content"][0]["text"])) == 1
        assert call(14, "tools/call", {"name": "container_inspect", "arguments": {"container": "c123"}})["result"]["structuredContent"]["Id"] == "c123"
        logs_res = call(15, "tools/call", {"name": "container_logs", "arguments": {"container": "c123", "tail": 50}})["result"]["structuredContent"]
        assert "ligne stdout 1" in logs_res["logs"] and "ligne stderr 2" in logs_res["logs"]
        assert call(16, "tools/call", {"name": "container_stats", "arguments": {"container": "c123"}})["result"]["structuredContent"]["cpu_stats"]["online_cpus"] == 4
        assert len(json.loads(call(17, "tools/call", {"name": "images_list", "arguments": {}})["result"]["content"][0]["text"])) == 1
        assert call(18, "tools/call", {"name": "image_inspect", "arguments": {"image": "debian:trixie"}})["result"]["structuredContent"]["Architecture"] == "amd64"
        assert len(json.loads(call(19, "tools/call", {"name": "networks_list", "arguments": {}})["result"]["content"][0]["text"])) == 1
        assert call(20, "tools/call", {"name": "volumes_list", "arguments": {}})["result"]["structuredContent"]["Volumes"][0]["Name"] == "data"

        # Appel écriture refusé par ExportFilter quand allow_write=False
        denied = call(21, "tools/call", {"name": "container_create", "arguments": {"image": "debian:trixie"}})
        assert denied["error"]["code"] == ACCESS_DENIED
    finally:
        srv.shutdown()
        srv.server_close()


# =========================================================================
# 3. Garde-fous container_create / image_pull / image_build + audit + écriture
# =========================================================================
def test_docker_write_tools_and_all_security_guardrails(tmp_path: Path):
    sock_path = tmp_path / "docker-rw.sock"
    srv, calls = _start_fake_docker_daemon(sock_path)
    try:
        ca_path, cert_path, key_path = _make_pki(tmp_path, cn="hub-regie")
        projet_root = tmp_path / "projet-exemple"
        projet_sub = projet_root / "work"
        projet_sub.mkdir(parents=True)
        (projet_sub / "Dockerfile").write_text("FROM debian:trixie\n", encoding="utf-8")

        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("secret", encoding="utf-8")
        escape_link = projet_root / "escape"
        escape_link.symlink_to(outside)

        spec = ExportedServer(
            name="docker-rw",
            server_name="tools/atelier/docker",
            transport="docker",
            allow_write=True,
            allowed_tools=tuple(sorted(DOCKER_ALL_TOOLS)),
            sensitive=True,
            docker=DockerConfig(
                socket_path=str(sock_path),
                allowed_mount_roots=(str(projet_root),),
                allowed_devices=(),  # vide par défaut
                allowed_images=("debian:trixie", "image-essai*"),
            ),
            auth=AuthConfig(mode="cert-challenge", ca_file=str(ca_path), allowed_clients=("hub-regie",)),
        )
        audit_path = tmp_path / "audit-rw.jsonl"
        audit = AuditSink(audit_path)
        auth_prov = AuthProvider(hub_id="hub-atelier", server_name=spec.server_name, config=spec.auth, sensitive=True, audit_cb=audit.record)
        sent: list[dict[str, Any]] = []
        filt = ExportFilter(
            spec=spec,
            caller="hub-regie",
            inner_factory=lambda s: create_backend_handler(spec, "hub-regie", s, hub_id="hub-atelier"),
            send=sent.append,
            audit=audit,
            hub_id="hub-atelier",
            auth_provider=auth_prov,
        )

        cli = E8eClientAuth(cert_file=str(cert_path), key_file=str(key_path))
        lease = cli.negotiate_cert_challenge(
            hub_id="hub-atelier", server_name=spec.server_name,
            rpc_call=lambda m, p: auth_prov.handle_auth_method(m, 1, p),
        )
        seq = iter(range(100, 300))

        def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            rid = next(seq)
            signed = E8eClientAuth.attach_request_proof(
                lease, req_id=rid, method="tools/call", params={"name": name, "arguments": arguments}
            )
            filt.on_message({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": signed})
            return sent[-1]

        # --- Cas REFUSÉS (-32001 ACCESS_DENIED) : aucun ne doit atteindre le démon Docker ---
        forbidden_cases = [
            # Montages interdits
            {"image": "debian:trixie", "binds": [f"{outside}:/data"]},
            {"image": "debian:trixie", "binds": [f"{projet_root}/../outside:/data"]},
            {"image": "debian:trixie", "binds": [f"{escape_link}:/data"]},
            {"image": "debian:trixie", "binds": ["/:/host"]},
            {"image": "debian:trixie", "binds": ["/etc:/etc-host:ro"]},
            {"image": "debian:trixie", "binds": ["/var/run/docker.sock:/var/run/docker.sock"]},
            {"image": "debian:trixie", "mounts": [{"Type": "bind", "Source": str(escape_link), "Target": "/x"}]},
            # Options dangereuses HostConfig
            {"image": "debian:trixie", "host_config": {"Privileged": True}},
            {"image": "debian:trixie", "host_config": {"PidMode": "host"}},
            {"image": "debian:trixie", "host_config": {"NetworkMode": "host"}},
            {"image": "debian:trixie", "host_config": {"IpcMode": "host"}},
            {"image": "debian:trixie", "host_config": {"CapAdd": ["SYS_ADMIN"]}},
            {"image": "debian:trixie", "host_config": {"SecurityOpt": ["seccomp=unconfined"]}},
            {"image": "debian:trixie", "host_config": {"Devices": ["/dev/hidraw0"]}},
            {"image": "debian:trixie", "host_config": {"AutoRemove": True}},
            # D9 : PortBindings sur 0.0.0.0 ou IP LAN interdit par défaut
            {"image": "debian:trixie", "host_config": {"PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}}},
            {"image": "debian:trixie", "host_config": {"PortBindings": {"80/tcp": [{"HostIp": "192.0.2.67", "HostPort": "8080"}]}}},
            # Image hors allowed_images
            {"image": "alpine:latest"},
        ]
        for args in forbidden_cases:
            res = call_tool("container_create", args)
            assert "error" in res and res["error"]["code"] == ACCESS_DENIED, f"aurait dû refuser : {args} -> {res}"

        assert calls == [], f"aucun appel refusé ne doit atteindre le démon Docker : {calls}"

        # --- Cas AUTORISÉS ---
        # 1. container_create : labels D7 + PortBindings HostIp vide forcé à 127.0.0.1 (D9)
        ok_create = call_tool("container_create", {
            "image": "debian:trixie",
            "name": "projet-build",
            "cmd": ["echo", "ok"],
            "binds": [f"{projet_sub}:/workspace:ro"],
            "host_config": {
                "Memory": 512 * 1024 * 1024,
                "ReadonlyRootfs": True,
                "PortBindings": {"8080/tcp": [{"HostPort": "18080"}]},
            },
        })
        assert ok_create["result"]["structuredContent"]["Id"] == "new-c999"
        create_posts = [body for m, p, body in calls if m == "POST" and p.startswith("/containers/create")]
        assert create_posts[0]["Labels"] == {
            OWNER_LABEL_KEY: "hub-atelier",
            SERVER_LABEL_KEY: "tools/atelier/docker",
        }
        assert create_posts[0]["HostConfig"]["PortBindings"]["8080/tcp"] == [
            {"HostIp": "127.0.0.1", "HostPort": "18080"}
        ]

        # 2. D7 : conteneur NON étiqueté (foreign-root) => lecture OK mais start/stop/restart/exec REFUSÉS (-32001)
        assert call_tool("container_inspect", {"container": "foreign-root"})["result"]["structuredContent"]["Id"] == "foreign-root"
        for op, extra in (("container_start", {}), ("container_stop", {}), ("container_restart", {}), ("container_exec", {"cmd": ["id"]})):
            r_for = call_tool(op, {"container": "foreign-root", **extra})
            assert r_for["error"]["code"] == ACCESS_DENIED
            assert r_for["error"]["data"]["reason"] == "container_not_owned"

        # 3. D7 : conteneur étiqueté MAIS privilégié ou montant docker.sock => start et exec REFUSÉS (-32001)
        assert call_tool("container_start", {"container": "labeled-priv"})["error"]["code"] == ACCESS_DENIED
        assert call_tool("container_exec", {"container": "labeled-priv", "cmd": ["id"]})["error"]["code"] == ACCESS_DENIED
        assert call_tool("container_start", {"container": "labeled-sock"})["error"]["code"] == ACCESS_DENIED
        assert call_tool("container_exec", {"container": "labeled-sock", "cmd": ["id"]})["error"]["code"] == ACCESS_DENIED

        # Vérifier qu'aucun POST n'a été envoyé vers foreign-root, labeled-priv ou labeled-sock
        assert not any(
            m == "POST" and any(bad in p for bad in ("foreign-root", "labeled-priv", "labeled-sock"))
            for m, p, _ in calls
        )

        # 4. Conteneur étiqueté et sain (c123) : start / stop / restart / exec autorisés !
        assert call_tool("container_start", {"container": "c123"})["result"]["structuredContent"]["ok"] is True
        assert call_tool("container_stop", {"container": "c123", "timeout": 5})["result"]["structuredContent"]["ok"] is True
        assert call_tool("container_restart", {"container": "c123"})["result"]["structuredContent"]["ok"] is True
        exec_res = call_tool("container_exec", {"container": "c123", "cmd": ["id"]})["result"]["structuredContent"]
        assert exec_res["exit_code"] == 0 and "hello from exec" in exec_res["output"]
        exec_posts = [body for m, p, body in calls if m == "POST" and p == "/containers/c123/exec"]
        assert exec_posts and exec_posts[0]["Privileged"] is False

        # 5. image_pull autorisée vs refusée
        assert call_tool("image_pull", {"image": "alpine", "tag": "latest"})["error"]["code"] == ACCESS_DENIED
        assert call_tool("image_pull", {"image": "debian", "tag": "trixie"})["result"]["structuredContent"]["status"] == "pulled"

        # 6. image_build : contexte autorisé OK, contexte hors racine refusé, symlink sortant dans contexte refusé
        assert call_tool("image_build", {"context_dir": str(outside), "tag": "image-essai:1"})["error"]["code"] == ACCESS_DENIED
        assert call_tool("image_build", {"context_dir": str(projet_sub), "tag": "image-essai:1"})["result"]["structuredContent"]["status"] == "built"

        (projet_sub / "badlink").symlink_to(outside / "secret.txt")
        assert call_tool("image_build", {"context_dir": str(projet_sub), "tag": "image-essai:2"})["error"]["code"] == ACCESS_DENIED

        # 7. Vérifier le journal d'audit (action, cible, args_sha256, décision, client_id E8e, lease_id)
        entries = [json.loads(l) for l in audit_path.read_text(encoding="utf-8").splitlines()]
        mcp_calls = [e for e in entries if e["event"] == "mcp_call"]
        denied_entries = [e for e in mcp_calls if not e["allowed"]]
        allowed_entries = [e for e in mcp_calls if e["allowed"]]
        # forbidden_cases + 4 foreign-root + 4 labeled-priv/sock + 3 pull/build refusés
        assert len(denied_entries) == len(forbidden_cases) + 4 + 4 + 3
        assert all(e["client_id"] == "hub-regie" and e["lease_id"] == lease.lease_id and e["args_sha256"] for e in mcp_calls)
        assert any(e["tool"] == "container_create" and "debian:trixie" in e.get("detail", "") for e in allowed_entries)
        assert any(e["reason"] == "container_not_owned" for e in denied_entries)
    finally:
        srv.shutdown()
        srv.server_close()


def test_demux_docker_stream_handles_multiplexed_and_plain_text():
    mux = _make_docker_stream_frame(1, b"out ") + _make_docker_stream_frame(2, b"err")
    assert demux_docker_stream(mux, 1024) == "out err"
    assert demux_docker_stream(b"plain tty output", 1024) == "plain tty output"
    assert demux_docker_stream(mux, 3) == "out"
