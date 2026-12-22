"""Passerelle MCP over MQTT : publie des serveurs MCP locaux sur le broker.

C'est le rôle du plugin Erlang emqx-mcp-gateway (« stdio_servers »), déplacé sur
chaque machine : il fonctionne avec n'importe quel EMQX (dont 6.x sur HAOS) et
les serveurs tournent là où se trouvent leurs dépendances.

Fichier de configuration (JSON 0600, par défaut ~/.config/mqtt-agent-bus/gateway.json) :

    {
      "audit": {"path": "~/.local/state/mqtt-agent-bus/audit.jsonl", "max_bytes": 10485760, "backup_count": 5},
      "servers": [
        {
          "name": "git-ro",
          "server_name": "tools/regie/git-ro",
          "description": "Lecture seule",
          "command": "python3", "args": ["/chemin/server.py"],
          "allow_write": false,
          "allowed_tools": ["git_log", "git_read_file"],
          "sensitive": true,
          "auth": {"mode": "cert-challenge", "ca_file": "~/.config/mqtt-agent-bus/ca.crt", "allowed_clients": ["hub-atelier"]},
          "enabled": true
        }
      ]
    }
"""

from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .auth import AuthConfig, AuthProvider, validate_auth_config, validate_secret_file_0600
from .config import BusConfig, ConfigError
from .export_security import (
    DEFAULT_ALLOWED_METHODS,
    DEFAULT_AUDIT_BACKUP_COUNT,
    DEFAULT_AUDIT_LOG,
    DEFAULT_AUDIT_MAX_BYTES,
    AuditSink,
    ExportFilter,
)
from .mcp_docker import (
    DEFAULT_ALLOWED_MOUNT_ROOTS,
    DEFAULT_ALLOWED_PORT_BIND_IPS,
    DEFAULT_DOCKER_TIMEOUT_S,
    DEFAULT_MAX_LOG_LINES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DOCKER_ALL_TOOLS,
    DOCKER_IMAGE_WRITE_TOOLS,
    DockerConfig,
    DockerMcpHandler,
    validate_docker_config,
)
from .mcp_http import (
    DEFAULT_HTTP_MAX_BYTES,
    DEFAULT_HTTP_TIMEOUT_S,
    DEFAULT_PLAIN_HTTP_NETWORKS,
    DEFAULT_RECONNECT_BASE_S,
    DEFAULT_RECONNECT_MAX_S,
    HTTP_TRANSPORTS,
    HttpMcpHandler,
    load_headers_file,
    parse_allowed_networks,
    validate_mcp_http_url,
)
from .mcp_mqtt import McpMqttServerHost, SessionHandler

log = logging.getLogger(__name__)

DEFAULT_GATEWAY_CONFIG = Path("~/.config/mqtt-agent-bus/gateway.json").expanduser()
MAX_LINE = 256 * 1024  # au-delà, la réponse est remplacée par une erreur JSON-RPC
_SECRET_ENV_PREFIXES = ("MQTT_", "AGENT_", "BUS_", "DISCOVERY_")


def child_environment(extra: dict[str, str]) -> dict[str, str]:
    """Environnement du sous-processus, sans les identifiants MQTT du pont."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(_SECRET_ENV_PREFIXES)}
    env.update(extra)
    return env


@dataclass(frozen=True)
class AuditConfig:
    path: str = str(DEFAULT_AUDIT_LOG)
    max_bytes: int = DEFAULT_AUDIT_MAX_BYTES
    backup_count: int = DEFAULT_AUDIT_BACKUP_COUNT


ALL_TRANSPORTS = frozenset({"stdio", "docker"}) | HTTP_TRANSPORTS


@dataclass(frozen=True)
class ExportedServer:
    name: str
    server_name: str
    command: str = ""
    args: tuple[str, ...] = ()
    description: str = ""
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    max_sessions: int = 4
    allowed_tools: tuple[str, ...] = ()
    allow_write: bool = False
    allowed_methods: tuple[str, ...] = DEFAULT_ALLOWED_METHODS
    sensitive: bool = False
    auth: AuthConfig = field(default_factory=AuthConfig)
    transport: str = "stdio"
    url: str | None = None
    headers_file: str | None = None
    ca_file: str | None = None
    request_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S
    max_message_bytes: int = DEFAULT_HTTP_MAX_BYTES
    reconnect_base_s: float = DEFAULT_RECONNECT_BASE_S
    reconnect_max_s: float = DEFAULT_RECONNECT_MAX_S
    plain_http_allowed_networks: tuple[str, ...] = DEFAULT_PLAIN_HTTP_NETWORKS
    docker: DockerConfig | None = None


@dataclass(frozen=True)
class GatewayConfig:
    servers: list[ExportedServer]
    audit: AuditConfig = field(default_factory=AuditConfig)


def validate_exported_server(spec: ExportedServer) -> None:
    """Valide strictement un serveur exporté (M1, H1, E8e, sensitive, transport stdio/HTTP)."""
    if not spec.name or not isinstance(spec.name, str):
        raise ConfigError("serveur exporté : 'name' non vide requis")
    if not spec.server_name or set(spec.server_name) & {"+", "#"}:
        raise ConfigError(f"{spec.name} : server_name invalide ({spec.server_name!r})")
    if spec.transport not in ALL_TRANSPORTS:
        raise ConfigError(f"{spec.name} : transport invalide ({spec.transport!r})")
    if spec.transport == "stdio":
        if not spec.command or not isinstance(spec.command, str):
            raise ConfigError(f"{spec.name} : 'command' requis pour le transport stdio")
    elif spec.transport in HTTP_TRANSPORTS:
        if not spec.url:
            raise ConfigError(f"{spec.name} : 'url' requis pour le transport {spec.transport!r}")
        parse_allowed_networks(spec.plain_http_allowed_networks)
        validate_mcp_http_url(
            spec.url, plain_http_allowed_networks=spec.plain_http_allowed_networks
        )
        if spec.headers_file:
            load_headers_file(Path(spec.headers_file).expanduser())
        if spec.ca_file and not Path(spec.ca_file).expanduser().is_file():
            raise ConfigError(f"{spec.name} : ca_file introuvable ({spec.ca_file})")
        if not (1.0 <= float(spec.request_timeout_s) <= 600.0):
            raise ConfigError(f"{spec.name} : request_timeout_s hors bornes [1, 600]")
        if not (1024 <= int(spec.max_message_bytes) <= 16 * 1024 * 1024):
            raise ConfigError(f"{spec.name} : max_message_bytes hors bornes [1024, 16777216]")
        if not (0.05 <= float(spec.reconnect_base_s) <= float(spec.reconnect_max_s) <= 300.0):
            raise ConfigError(f"{spec.name} : délais de reconnexion invalides")
    elif spec.transport == "docker":
        if not spec.sensitive:
            raise ConfigError(
                f"{spec.name} : serveur Docker : sensitive=true obligatoire "
                "(l'API Docker équivaut à root sur l'hôte -> E8e obligatoire)"
            )
        eff_docker = spec.docker or DockerConfig()
        validate_docker_config(eff_docker, server_label=spec.name)
        unknown_docker_tools = [t for t in spec.allowed_tools if t not in DOCKER_ALL_TOOLS]
        if unknown_docker_tools:
            raise ConfigError(
                f"{spec.name} : outils Docker non reconnus ou interdits (aucune suppression autorisée) : "
                f"{unknown_docker_tools}"
            )
        # D8 : allowed_images non vide obligatoire si allow_write=true avec create/pull/build
        if spec.allow_write and (set(spec.allowed_tools) & DOCKER_IMAGE_WRITE_TOOLS):
            if not eff_docker.allowed_images:
                raise ConfigError(
                    f"{spec.name} : docker.allowed_images non vide obligatoire lorsque allow_write=true "
                    "autorise container_create, image_pull ou image_build (protection D8)"
                )
    if not isinstance(spec.allow_write, bool):
        raise ConfigError(f"{spec.name} : allow_write doit être un booléen")
    if not spec.allowed_tools or not all(isinstance(t, str) and t.strip() for t in spec.allowed_tools):
        raise ConfigError(
            f"{spec.name} : allowed_tools obligatoire et non vide (règle M1, refus par défaut)"
        )
    if not spec.allowed_methods or not all(isinstance(m, str) and m.strip() for m in spec.allowed_methods):
        raise ConfigError(f"{spec.name} : allowed_methods doit être une liste non vide")
    if spec.max_sessions < 1 or spec.max_sessions > 128:
        raise ConfigError(f"{spec.name} : max_sessions hors bornes [1, 128]")
    validate_auth_config(spec.auth, sensitive=spec.sensitive, server_label=spec.name)


def _parse_auth_config(raw_auth: Any, *, server_label: str) -> AuthConfig:
    if raw_auth is None:
        return AuthConfig()
    if not isinstance(raw_auth, dict):
        raise ConfigError(f"{server_label} : champ 'auth' doit être un objet JSON")
    raw_clients = raw_auth.get("allowed_clients", [])
    if not isinstance(raw_clients, list):
        raise ConfigError(f"{server_label} : auth.allowed_clients doit être une liste")
    try:
        return AuthConfig(
            mode=str(raw_auth.get("mode", "none")),
            ca_file=str(raw_auth["ca_file"]) if raw_auth.get("ca_file") else None,
            allowed_clients=tuple(str(c) for c in raw_clients if str(c).strip()),
            lease_ttl_s=int(raw_auth.get("lease_ttl_s", 900)),
            challenge_ttl_s=int(raw_auth.get("challenge_ttl_s", 30)),
            max_pending_per_client=int(raw_auth.get("max_pending_per_client", 5)),
            per_request_proof=str(raw_auth.get("per_request_proof", "ecdh-hmac")),
            approval_timeout_s=int(raw_auth.get("approval_timeout_s", 60)),
            token_file=str(raw_auth["token_file"]) if raw_auth.get("token_file") else None,
        )
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{server_label} : bloc auth invalide ({exc})") from exc


def _parse_docker_config(raw_docker: Any, *, server_label: str) -> DockerConfig:
    if raw_docker is None:
        return DockerConfig()
    if not isinstance(raw_docker, dict):
        raise ConfigError(f"{server_label} : champ 'docker' doit être un objet JSON")
    roots = raw_docker.get("allowed_mount_roots")
    if roots is not None and not isinstance(roots, list):
        raise ConfigError(f"{server_label} : docker.allowed_mount_roots doit être une liste")
    devs = raw_docker.get("allowed_devices")
    if devs is not None and not isinstance(devs, list):
        raise ConfigError(f"{server_label} : docker.allowed_devices doit être une liste")
    imgs = raw_docker.get("allowed_images")
    if imgs is not None and not isinstance(imgs, list):
        raise ConfigError(f"{server_label} : docker.allowed_images doit être une liste")
    pb_ips = raw_docker.get("allowed_port_bind_ips")
    if pb_ips is not None and not isinstance(pb_ips, list):
        raise ConfigError(f"{server_label} : docker.allowed_port_bind_ips doit être une liste")
    try:
        return DockerConfig(
            socket_path=str(raw_docker["socket_path"]) if raw_docker.get("socket_path") else None,
            allowed_mount_roots=(
                tuple(str(r) for r in roots) if roots is not None else DEFAULT_ALLOWED_MOUNT_ROOTS
            ),
            allowed_devices=tuple(str(d) for d in devs) if devs is not None else (),
            allowed_images=tuple(str(i) for i in imgs) if imgs is not None else (),
            allowed_port_bind_ips=(
                tuple(str(ip) for ip in pb_ips) if pb_ips is not None else DEFAULT_ALLOWED_PORT_BIND_IPS
            ),
            max_log_lines=int(raw_docker.get("max_log_lines", DEFAULT_MAX_LOG_LINES)),
            max_output_bytes=int(raw_docker.get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)),
            request_timeout_s=float(raw_docker.get("request_timeout_s", DEFAULT_DOCKER_TIMEOUT_S)),
        )
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{server_label} : bloc docker invalide ({exc})") from exc


def _parse_audit_config(raw_audit: Any) -> AuditConfig:
    if raw_audit is None:
        return AuditConfig()
    if not isinstance(raw_audit, dict):
        raise ConfigError("gateway.json : champ 'audit' doit être un objet JSON")
    try:
        return AuditConfig(
            path=str(raw_audit.get("path", DEFAULT_AUDIT_LOG)),
            max_bytes=int(raw_audit.get("max_bytes", DEFAULT_AUDIT_MAX_BYTES)),
            backup_count=int(raw_audit.get("backup_count", DEFAULT_AUDIT_BACKUP_COUNT)),
        )
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"gateway.json : bloc audit invalide ({exc})") from exc


def load_gateway_file(path: Path, *, check_permissions: bool = True) -> GatewayConfig:
    """Charge et valide strictement gateway.json (mode 0600, M1, allow_write explicite, E8e)."""
    if check_permissions:
        validate_secret_file_0600(path, "configuration de passerelle")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"configuration de passerelle introuvable : {path}") from exc
    except ValueError as exc:
        raise ConfigError(f"{path} : JSON invalide ({exc})") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} : objet JSON attendu")
    servers = raw.get("servers")
    if not isinstance(servers, list):
        raise ConfigError(f"{path} : clé 'servers' (liste) attendue")

    audit_cfg = _parse_audit_config(raw.get("audit"))
    result: list[ExportedServer] = []
    for index, item in enumerate(servers):
        if not isinstance(item, dict):
            raise ConfigError(f"{path} : serveur n°{index} doit être un objet JSON")
        if not item.get("enabled", True):
            continue
        label = str(item.get("name") or f"serveur n°{index}")
        if "allow_write" not in item or not isinstance(item.get("allow_write"), bool):
            raise ConfigError(
                f"{path} : {label} : champ booléen 'allow_write' explicite obligatoire"
            )
        raw_allowed = item.get("allowed_tools")
        if not isinstance(raw_allowed, list) or not raw_allowed:
            raise ConfigError(
                f"{path} : {label} : 'allowed_tools' (liste non vide) obligatoire (M1)"
            )
        raw_methods = item.get("allowed_methods")
        if raw_methods is not None and not isinstance(raw_methods, list):
            raise ConfigError(f"{path} : {label} : 'allowed_methods' doit être une liste")
        sensitive = item.get("sensitive", False)
        if not isinstance(sensitive, bool):
            raise ConfigError(f"{path} : {label} : 'sensitive' doit être un booléen")

        if "headers" in item:
            raise ConfigError(
                f"{path} : {label} : 'headers' en clair interdit dans gateway.json "
                "(utiliser 'headers_file' en mode 0600)"
            )
        default_transport = "http" if item.get("url") else "stdio"
        transport = str(item.get("transport", default_transport)).strip().lower()
        # Serveur Docker natif : sensitive=true forcé (API Docker = root)
        if transport == "docker":
            if "sensitive" in item and item["sensitive"] is False:
                raise ConfigError(
                    f"{path} : {label} : sensitive=false interdit pour le transport 'docker'"
                )
            sensitive = True
        docker_cfg = _parse_docker_config(item.get("docker"), server_label=label) if transport == "docker" else None

        raw_plain_nets = item.get("plain_http_allowed_networks")
        if raw_plain_nets is not None and not isinstance(raw_plain_nets, list):
            raise ConfigError(f"{path} : {label} : 'plain_http_allowed_networks' doit être une liste")

        try:
            auth_cfg = _parse_auth_config(item.get("auth"), server_label=label)
            spec = ExportedServer(
                name=str(item["name"]),
                server_name=str(item["server_name"]),
                command=str(item["command"]) if "command" in item and item["command"] is not None else "",
                args=tuple(str(a) for a in item.get("args", [])),
                description=str(item.get("description", "")),
                env={str(k): str(v) for k, v in item.get("env", {}).items()},
                cwd=item.get("cwd"),
                max_sessions=int(item.get("max_sessions", 4)),
                allowed_tools=tuple(str(t) for t in raw_allowed),
                allow_write=bool(item["allow_write"]),
                allowed_methods=(
                    tuple(str(m) for m in raw_methods)
                    if raw_methods is not None
                    else DEFAULT_ALLOWED_METHODS
                ),
                sensitive=sensitive,
                auth=auth_cfg,
                transport=transport,
                url=str(item["url"]) if item.get("url") else None,
                headers_file=str(item["headers_file"]) if item.get("headers_file") else None,
                ca_file=str(item["ca_file"]) if item.get("ca_file") else None,
                request_timeout_s=float(item.get("request_timeout_s", DEFAULT_HTTP_TIMEOUT_S)),
                max_message_bytes=int(item.get("max_message_bytes", DEFAULT_HTTP_MAX_BYTES)),
                reconnect_base_s=float(item.get("reconnect_base_s", DEFAULT_RECONNECT_BASE_S)),
                reconnect_max_s=float(item.get("reconnect_max_s", DEFAULT_RECONNECT_MAX_S)),
                plain_http_allowed_networks=(
                    tuple(str(n) for n in raw_plain_nets)
                    if raw_plain_nets is not None
                    else DEFAULT_PLAIN_HTTP_NETWORKS
                ),
                docker=docker_cfg,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"{path} : serveur n°{index} invalide ({exc})") from exc
        validate_exported_server(spec)
        result.append(spec)
    return GatewayConfig(servers=result, audit=audit_cfg)


def load_gateway_config(path: Path, *, check_permissions: bool = True) -> list[ExportedServer]:
    return load_gateway_file(path, check_permissions=check_permissions).servers


class SubprocessHandler:
    """Relaie une session MCP over MQTT vers un sous-processus MCP stdio."""

    def __init__(self, spec: ExportedServer, client_id: str, send: Callable[[dict], None]) -> None:
        self._spec = spec
        self._client_id = client_id
        self._send = send
        self._write_lock = threading.Lock()
        env = child_environment(spec.env)
        self._proc = subprocess.Popen(  # noqa: S603 - commande fournie par l'administrateur local
            [spec.command, *spec.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=spec.cwd,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=True,  # permet de tuer tout le groupe de processus
        )
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        log.info("[%s] session %s : processus %s démarré", spec.name, client_id, self._proc.pid)

    def _pump_stdout(self) -> None:
        assert self._proc.stdout is not None
        while True:
            line = self._proc.stdout.readline(MAX_LINE + 1)
            if not line:
                break
            if len(line) > MAX_LINE:
                self._drop_oversized_line()
                continue
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                log.warning("[%s] sortie non JSON ignorée : %.200s", self._spec.name, line)
                continue
            self._send(message)

    def _drop_oversized_line(self) -> None:
        assert self._proc.stdout is not None
        while True:  # consomme le reste de la ligne
            chunk = self._proc.stdout.readline(MAX_LINE)
            if not chunk or chunk.endswith("\n"):
                break
        log.warning("[%s] réponse > %d octets supprimée", self._spec.name, MAX_LINE)

    def _pump_stderr(self) -> None:
        assert self._proc.stderr is not None
        for line in self._proc.stderr:
            log.info("[%s] %s", self._spec.name, line.rstrip())

    def _signal_group(self, sig: int) -> None:
        try:
            os.killpg(self._proc.pid, sig)
        except (ProcessLookupError, PermissionError, AttributeError):
            self._proc.kill()

    def on_message(self, message: dict) -> None:
        if self._proc.poll() is not None or self._proc.stdin is None:
            log.warning("[%s] processus terminé, message ignoré", self._spec.name)
            return
        line = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
        with self._write_lock:
            try:
                self._proc.stdin.write(line + "\n")
                self._proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                log.warning("[%s] écriture impossible vers le processus", self._spec.name)

    def close(self) -> None:
        if self._proc.poll() is None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                self._signal_group(signal.SIGTERM)
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._signal_group(signal.SIGKILL)
        log.info("[%s] session %s : processus arrêté", self._spec.name, self._client_id)


def create_backend_handler(
    spec: ExportedServer,
    client_id: str,
    send: Callable[[dict], None],
    *,
    audit: AuditSink | None = None,
    hub_id: str = "",
) -> SessionHandler:
    """Instancie le handler backend selon le transport déclaré (stdio, http/streamable-http, sse, docker)."""
    if spec.transport == "stdio":
        return SubprocessHandler(spec, client_id, send)
    if spec.transport in HTTP_TRANSPORTS:
        return HttpMcpHandler(spec, client_id, send)
    if spec.transport == "docker":
        return DockerMcpHandler(spec, client_id, send, audit=audit, hub_id=hub_id)
    raise ConfigError(f"{spec.name} : transport non supporté ({spec.transport!r})")


def build_gateway_hosts(
    config: BusConfig,
    servers: list[ExportedServer],
    *,
    audit: AuditSink | None = None,
) -> list[McpMqttServerHost]:
    """Construit des hôtes passerelle autonomes alignés sur ExportFilter + AuditSink + AuthProvider (A1)."""
    sink = audit or AuditSink(config.audit_log)
    hosts: list[McpMqttServerHost] = []
    required = f"tools/{config.me.host}/"
    for spec in servers:
        validate_exported_server(spec)
        if not spec.server_name.startswith(required):
            raise ConfigError(
                f"{spec.name} : server_name doit commencer par '{required}' "
                "(seul nom autorisé par l'ACL du compte de cette machine)"
            )
        server_id = f"mcps-{config.me.host}-{spec.name}"[:128]
        auth_provider = AuthProvider(
            hub_id=server_id,
            server_name=spec.server_name,
            config=spec.auth,
            sensitive=spec.sensitive,
            audit_cb=sink.record,
        )
        meta = {
            "gateway": f"{config.me.host}",
            "implementation": "mqtt-agent-bus/gateway",
            "transport": spec.transport,
            "allow_write": spec.allow_write,
            "sensitive": spec.sensitive,
            "auth_mode": spec.auth.mode,
        }

        def _make_factory(s: ExportedServer, ap: AuthProvider, sid: str):
            def _factory(cid: str, send: Callable[[dict], None]):
                return ExportFilter(
                    spec=s,
                    caller=cid,
                    inner_factory=lambda inner_send: create_backend_handler(s, cid, inner_send, hub_id=sid),
                    send=send,
                    audit=sink,
                    hub_id=sid,
                    auth_provider=ap,
                )

            return _factory

        hosts.append(
            McpMqttServerHost(
                config,
                server_name=spec.server_name,
                description=spec.description,
                handler_factory=_make_factory(spec, auth_provider, server_id),
                meta=meta,
                max_sessions=spec.max_sessions,
                server_id=server_id,
            )
        )
    return hosts
