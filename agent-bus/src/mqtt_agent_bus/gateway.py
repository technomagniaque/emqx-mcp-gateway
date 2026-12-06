"""Passerelle MCP over MQTT : publie des serveurs MCP stdio locaux sur le broker.

C'est le rôle du plugin Erlang emqx-mcp-gateway (« stdio_servers »), déplacé sur
chaque machine : il fonctionne avec n'importe quel EMQX (dont 6.x sur HAOS) et
les serveurs tournent là où se trouvent leurs dépendances.

Fichier de configuration (JSON, par défaut ~/.config/mqtt-agent-bus/gateway.json) :

    {"servers": [
      {"name": "desktop-lan",
       "server_name": "tools/etituxedo/desktop-lan",
       "description": "Diagnostic LAN",
       "command": "python3", "args": ["/chemin/server.py"],
       "env": {"CLE": "valeur"}, "cwd": "/chemin", "max_sessions": 4,
       "enabled": true}
    ]}

Chaque client MCP over MQTT obtient son propre sous-processus (un serveur stdio
ne sert qu'une session), arrêté quand le client se déconnecte.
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
from typing import Callable

from .config import BusConfig, ConfigError
from .mcp_mqtt import McpMqttServerHost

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
class ExportedServer:
    name: str
    server_name: str
    command: str
    args: tuple[str, ...] = ()
    description: str = ""
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    max_sessions: int = 4
    allowed_tools: tuple[str, ...] | None = None
    allow_write: bool = False


def load_gateway_config(path: Path) -> list[ExportedServer]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"configuration de passerelle introuvable : {path}") from exc
    except ValueError as exc:
        raise ConfigError(f"{path} : JSON invalide ({exc})") from exc
    servers = raw.get("servers") if isinstance(raw, dict) else None
    if not isinstance(servers, list):
        raise ConfigError(f"{path} : clé 'servers' (liste) attendue")
    result = []
    for index, item in enumerate(servers):
        if not isinstance(item, dict) or not item.get("enabled", True):
            continue
        try:
            raw_allowed = item.get("allowed_tools")
            allowed_tools = (
                tuple(str(t) for t in raw_allowed) if raw_allowed is not None else None
            )
            result.append(
                ExportedServer(
                    name=str(item["name"]),
                    server_name=str(item["server_name"]),
                    command=str(item["command"]),
                    args=tuple(str(a) for a in item.get("args", [])),
                    description=str(item.get("description", "")),
                    env={str(k): str(v) for k, v in item.get("env", {}).items()},
                    cwd=item.get("cwd"),
                    max_sessions=int(item.get("max_sessions", 4)),
                    allowed_tools=allowed_tools,
                    allow_write=bool(item.get("allow_write", False)),
                )
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"{path} : serveur n°{index} invalide ({exc})") from exc
    return result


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


def build_gateway_hosts(config: BusConfig, servers: list[ExportedServer]) -> list[McpMqttServerHost]:
    hosts = []
    required = f"tools/{config.me.host}/"
    for spec in servers:
        if not spec.server_name.startswith(required):
            raise ConfigError(
                f"{spec.name} : server_name doit commencer par '{required}' "
                "(seul nom autorisé par l'ACL du compte de cette machine)"
            )
        meta = {"gateway": f"{config.me.host}", "implementation": "mqtt-agent-bus/gateway"}
        hosts.append(
            McpMqttServerHost(
                config,
                server_name=spec.server_name,
                description=spec.description,
                handler_factory=lambda cid, send, s=spec: SubprocessHandler(s, cid, send),
                meta=meta,
                max_sessions=spec.max_sessions,
            )
        )
    return hosts
