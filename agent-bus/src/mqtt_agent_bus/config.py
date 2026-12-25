"""Configuration : variables d'environnement, complétées par un fichier ``KEY=VALUE``.

Ordre de priorité : environnement > fichier (``MQTT_AGENT_BUS_CONFIG`` ou
``~/.config/mqtt-agent-bus/config.env``) > valeurs par défaut.
Le TLS est obligatoire : il n'existe aucune option pour le désactiver.
"""

from __future__ import annotations

import os
import secrets
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from .addressing import Address, sanitize_segment

DEFAULT_CONFIG_PATH = Path("~/.config/mqtt-agent-bus/config.env").expanduser()
DEFAULT_TLS_PORT = 8883
DEFAULT_PREFIX = "agents"


class ConfigError(ValueError):
    """Configuration absente ou incohérente."""


@dataclass(frozen=True)
class BusConfig:
    host: str
    port: int
    username: str | None
    password: str | None
    ca_file: str | None
    cert_file: str | None
    key_file: str | None
    check_hostname: bool
    tls_strict: bool
    keepalive: int
    prefix: str
    me: Address
    persistent: bool
    description: str
    expose_mcp_endpoint: bool = True
    clients_topic: str = "emqx/clients"
    socket_path: str | None = None
    audit_log: str | None = None
    gateway_config: str | None = None
    mqtt_protocol: str = "auto"  # "auto" (5 -> repli 3.1.1), "5", "3.1.1"
    # CN des certificats dont les messages signés valent ordres du coordinateur (règle du 2026-12-09)
    coordinateurs: tuple[str, ...] = ()
    # CN des clés du propriétaire (téléphone, biométrie) dont les messages signés valent ses ordres,
    # reconnus seulement par le hub d'un coordinateur (phase 3, règle du 2026-12-09)
    signataires_proprietaire: tuple[str, ...] = ()
    # CN des connecteurs de cette zone : eux seuls peuvent dire qu'un message vient d'une autre zone. Vide : provenance jamais confirmée.
    connecteurs: tuple[str, ...] = ()
    # ``<organisation>/<zone>`` de cette machine. Vide : ses agents ne peuvent rien envoyer à une autre zone.
    zone: str = ""
    # Fichier JSON des signes de vie (``federation/lancement.py``), sur la machine du principal ou d'un successeur. Vide : aucun.
    signes: str = ""

    def __post_init__(self) -> None:
        if set(self.connecteurs) & {*self.coordinateurs, *self.signataires_proprietaire}:
            raise ConfigError("un connecteur ne peut être ni coordinateur ni clé du propriétaire : il apporte les messages d'autres zones")

    @property
    def client_id(self) -> str:
        return f"agent-{self.me.kind}-{self.me.host}-{self.me.instance}"[:128]

    @property
    def hub_id(self) -> str:
        return f"hub-{self.me.host}"[:128]


def parse_env_file(path: Path) -> dict[str, str]:
    """Lit un fichier ``KEY=VALUE`` (lignes vides et ``#`` ignorées, guillemets retirés)."""
    values: dict[str, str] = {}
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :]
        key, sep, value = stripped.partition("=")
        if not sep or not key.strip():
            raise ConfigError(f"{path}:{line_no} : ligne invalide (attendu KEY=VALUE)")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _merged_settings(env: Mapping[str, str]) -> dict[str, str]:
    config_path = Path(env.get("MQTT_AGENT_BUS_CONFIG", str(DEFAULT_CONFIG_PATH))).expanduser()
    settings: dict[str, str] = {}
    if config_path.is_file():
        settings.update(parse_env_file(config_path))
    elif "MQTT_AGENT_BUS_CONFIG" in env:
        raise ConfigError(f"fichier de configuration introuvable : {config_path}")
    settings.update({k: v for k, v in env.items() if v != ""})
    return settings


def _bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on", "oui"}:
        return True
    if lowered in {"0", "false", "no", "off", "non"}:
        return False
    raise ConfigError(f"booléen invalide : {value!r}")


def _int(value: str | None, default: int, name: str, low: int, high: int) -> int:
    if value is None:
        return default
    try:
        number = int(value)
    except ValueError as exc:
        raise ConfigError(f"{name} doit être un entier") from exc
    if not low <= number <= high:
        raise ConfigError(f"{name} doit être compris entre {low} et {high}")
    return number


def _existing_file(value: str | None, name: str) -> str | None:
    if not value:
        return None
    path = Path(value).expanduser()
    if not path.is_file():
        raise ConfigError(f"{name} : fichier introuvable ({path})")
    return str(path)


def _password(settings: Mapping[str, str]) -> str | None:
    password_file = settings.get("MQTT_PASSWORD_FILE")
    if password_file:
        path = Path(password_file).expanduser()
        if not path.is_file():
            raise ConfigError(f"MQTT_PASSWORD_FILE introuvable : {path}")
        return path.read_text(encoding="utf-8").strip()
    return settings.get("MQTT_PASSWORD")


def _clients_topic(value: str) -> str:
    topic = value.strip().strip("/")
    if not topic or any(c in topic for c in "+#"):
        raise ConfigError("DISCOVERY_CLIENTS_TOPIC invalide")
    return topic


def load_config(env: Mapping[str, str] | None = None) -> BusConfig:
    settings = _merged_settings(os.environ if env is None else env)

    instance_raw = settings.get("AGENT_INSTANCE")
    persistent = bool(instance_raw)
    me = Address(
        kind=sanitize_segment(settings.get("AGENT_KIND", "agent")),
        host=sanitize_segment(settings.get("AGENT_HOST", socket.gethostname().split(".")[0])),
        instance=sanitize_segment(instance_raw or secrets.token_hex(3)),
    )

    cert_file = _existing_file(settings.get("MQTT_CERT_FILE"), "MQTT_CERT_FILE")
    key_file = _existing_file(settings.get("MQTT_KEY_FILE"), "MQTT_KEY_FILE")
    if bool(cert_file) != bool(key_file):
        raise ConfigError("MQTT_CERT_FILE et MQTT_KEY_FILE vont ensemble (mTLS)")

    username = settings.get("MQTT_USERNAME")
    password = _password(settings)
    if password and not username:
        raise ConfigError("MQTT_PASSWORD fourni sans MQTT_USERNAME")

    host = settings.get("MQTT_HOST", "").strip()
    if not host:
        raise ConfigError("MQTT_HOST manquant (nom DNS du broker, présent dans le certificat)")

    prefix = settings.get("BUS_PREFIX", DEFAULT_PREFIX).strip("/")
    if not prefix or any(c in prefix for c in "+#$"):
        raise ConfigError("BUS_PREFIX invalide")

    return BusConfig(
        host=host,
        port=_int(settings.get("MQTT_PORT"), DEFAULT_TLS_PORT, "MQTT_PORT", 1, 65535),
        username=username,
        password=password,
        ca_file=_existing_file(settings.get("MQTT_CA_FILE"), "MQTT_CA_FILE"),
        cert_file=cert_file,
        key_file=key_file,
        check_hostname=_bool(settings.get("MQTT_TLS_CHECK_HOSTNAME"), True),
        tls_strict=_bool(settings.get("MQTT_TLS_STRICT"), True),
        keepalive=_int(settings.get("MQTT_KEEPALIVE"), 30, "MQTT_KEEPALIVE", 5, 3600),
        prefix=prefix,
        me=me,
        persistent=persistent,
        description=settings.get("AGENT_DESCRIPTION", ""),
        expose_mcp_endpoint=_bool(settings.get("AGENT_MCP_ENDPOINT"), True),
        clients_topic=_clients_topic(settings.get("DISCOVERY_CLIENTS_TOPIC", "emqx/clients")),
        socket_path=settings.get("MQTT_AGENT_BUS_SOCKET") or None,
        audit_log=settings.get("MQTT_AGENT_BUS_AUDIT_LOG") or None,
        gateway_config=settings.get("MQTT_AGENT_BUS_GATEWAY_CONFIG") or None,
        mqtt_protocol=_protocol(settings.get("MQTT_PROTOCOL", "auto")),
        coordinateurs=tuple(c.strip() for c in (settings.get("MQTT_AGENT_BUS_COORDINATEURS") or "").split(",") if c.strip()),
        zone=(settings.get("MQTT_AGENT_BUS_ZONE") or "").strip(),
        signes=(settings.get("MQTT_AGENT_BUS_SIGNES") or "").strip(),
        connecteurs=tuple(c.strip() for c in (settings.get("MQTT_AGENT_BUS_CONNECTEURS") or "").split(",") if c.strip()),
        signataires_proprietaire=tuple(c.strip() for c in (settings.get("MQTT_AGENT_BUS_SIGNATAIRES_ETIENNE") or "").split(",") if c.strip()),
    )


def _protocol(value: str) -> str:
    cleaned = value.strip().lower()
    if cleaned not in {"auto", "5", "3.1.1"}:
        raise ConfigError(f"MQTT_PROTOCOL invalide : {value!r} (attendu : auto, 5, 3.1.1)")
    return cleaned
