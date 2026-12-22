"""Serveur MCP Docker natif sur socket Unix (Étape 3 — tools/<machine>/docker).

Parle directement à l'API Docker Engine en HTTP/1.1 sur socket Unix (bibliothèque standard
Python uniquement, aucune dépendance au binaire ``docker``).

Sécurité (fail-closed) :
- ``sensitive: true`` forcé dans ``gateway.json`` (API Docker = root sur l'hôte -> E8e
  obligatoire + ``allowed_clients`` explicite).
- Lecture seule par défaut (10 outils RO). Écriture uniquement si ``allow_write: true`` ET
  outil explicitement listé dans ``allowed_tools`` (7 outils RW).
- **Aucune** opération de suppression (pas de ``rm``, ``prune``, ``rmi``).
- Garde-fous stricts sur ``container_create`` / ``image_build`` / ``image_pull`` : refus
  JSON-RPC ``-32001`` (``ACCESS_DENIED``) + audit sur tout montage hors
  ``allowed_mount_roots`` (obligatoire, aucun par défaut), ``..``, symlink sortant,
  ``/``, ``/etc``, ``/var/run/docker.sock``, ``privileged``, ``pid/network/ipc=host``,
  ``cap_add``, ``security_opt`` non par défaut, ``devices`` hors ``allowed_devices`` (vide
  par défaut), ou image hors ``allowed_images``.
"""

from __future__ import annotations

import fnmatch
import http.client
import io
import json
import logging
import os
import re
import socket
import struct
import tarfile
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from .auth import ACCESS_DENIED, canonical_params_hash
from .config import ConfigError
from .export_security import AuditSink
from .mcp_core import DEFAULT_PROTOCOL_VERSION, McpDispatcher, Tool, ToolError, error_response, schema

if TYPE_CHECKING:
    from .gateway import ExportedServer

log = logging.getLogger(__name__)

DEFAULT_DOCKER_SOCKET = "/var/run/docker.sock"
DEFAULT_ALLOWED_MOUNT_ROOTS: tuple[str, ...] = ()        # à régler : aucun dossier par défaut
DEFAULT_ALLOWED_PORT_BIND_IPS: tuple[str, ...] = ("127.0.0.1", "::1")
DEFAULT_MAX_LOG_LINES = 500
DEFAULT_MAX_OUTPUT_BYTES = 128 * 1024
DEFAULT_MAX_BUILD_TAR_BYTES = 64 * 1024 * 1024
DEFAULT_DOCKER_TIMEOUT_S = 30.0

OWNER_LABEL_KEY = "org.technomagniaque.mqtt-agent-bus.owner"
SERVER_LABEL_KEY = "org.technomagniaque.mqtt-agent-bus.server"

DOCKER_IMAGE_WRITE_TOOLS = frozenset({"container_create", "image_pull", "image_build"})

# Chemins hôte toujours interdits en montage, même si quelqu'un tentait de les configurer
_FORBIDDEN_HOST_PATHS: tuple[str, ...] = (
    "/",
    "/etc",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run",
    "/run",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
)

# Outils lecture seule vs écriture (ZÉRO outil de suppression)
DOCKER_RO_TOOLS = frozenset({
    "docker_info",
    "docker_version",
    "containers_list",
    "container_inspect",
    "container_logs",
    "container_stats",
    "images_list",
    "image_inspect",
    "networks_list",
    "volumes_list",
})

DOCKER_RW_TOOLS = frozenset({
    "container_create",
    "container_start",
    "container_stop",
    "container_restart",
    "container_exec",
    "image_pull",
    "image_build",
})

DOCKER_ALL_TOOLS = DOCKER_RO_TOOLS | DOCKER_RW_TOOLS

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,255}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class DockerPolicyError(Exception):
    """Violation d'un garde-fou Docker traduite en JSON-RPC -32001 + audit."""

    def __init__(self, reason: str, message: str, *, target: str = "") -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.target = target


@dataclass(frozen=True)
class DockerConfig:
    socket_path: str | None = None
    allowed_mount_roots: tuple[str, ...] = DEFAULT_ALLOWED_MOUNT_ROOTS
    allowed_devices: tuple[str, ...] = ()
    allowed_images: tuple[str, ...] = ()
    allowed_port_bind_ips: tuple[str, ...] = DEFAULT_ALLOWED_PORT_BIND_IPS
    max_log_lines: int = DEFAULT_MAX_LOG_LINES
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    request_timeout_s: float = DEFAULT_DOCKER_TIMEOUT_S


def resolve_docker_socket(configured: str | None = None) -> str:
    """Résout le chemin du socket Unix Docker (config > DOCKER_HOST unix:// > /var/run/docker.sock)."""
    raw = (configured or "").strip()
    if not raw:
        env_host = os.environ.get("DOCKER_HOST", "").strip()
        if env_host:
            if env_host.startswith("unix://"):
                raw = env_host[len("unix://") :]
            else:
                raise ConfigError(
                    f"DOCKER_HOST non Unix refusé ({env_host!r}) : seul unix:// est supporté"
                )
        else:
            raw = DEFAULT_DOCKER_SOCKET
    if "://" in raw:
        if raw.startswith("unix://"):
            raw = raw[len("unix://") :]
        else:
            raise ConfigError(
                f"socket Docker non Unix refusé ({raw!r}) : seul unix:// ou un chemin absolu est supporté"
            )
    if not raw.startswith("/"):
        raise ConfigError(f"chemin de socket Docker invalide : {raw!r}")
    return raw


def _is_forbidden_root(real_path: str) -> bool:
    norm = os.path.normpath(real_path)
    if norm in ("/", "/root", "/home", "/var", "/usr", "/bin", "/sbin", "/lib", "/opt"):
        return True
    if norm in _FORBIDDEN_HOST_PATHS:
        return True
    for bad in ("/etc", "/proc", "/sys", "/dev", "/boot", "/var/run", "/run"):
        if norm == bad or norm.startswith(bad + "/"):
            return True
    return False


def validate_docker_config(cfg: DockerConfig, *, server_label: str = "") -> None:
    prefix = f"{server_label} : " if server_label else ""
    if cfg.socket_path is not None:
        resolve_docker_socket(cfg.socket_path)
    if not cfg.allowed_mount_roots:
        raise ConfigError(f"{prefix}docker.allowed_mount_roots ne peut pas être vide")
    for root in cfg.allowed_mount_roots:
        if not isinstance(root, str) or not root.strip():
            raise ConfigError(f"{prefix}racine de montage Docker vide")
        if ".." in Path(root).parts:
            raise ConfigError(f"{prefix}racine de montage Docker avec '..' interdite : {root!r}")
        expanded = os.path.realpath(os.path.expanduser(root.strip()))
        if _is_forbidden_root(expanded):
            raise ConfigError(f"{prefix}racine de montage Docker système interdite : {root!r} -> {expanded!r}")
    for dev in cfg.allowed_devices:
        if not isinstance(dev, str) or not dev.startswith("/dev/") or ".." in Path(dev).parts:
            raise ConfigError(f"{prefix}périphérique allowed_devices invalide : {dev!r}")
    for ip_str in cfg.allowed_port_bind_ips:
        if not isinstance(ip_str, str) or not ip_str.strip():
            raise ConfigError(f"{prefix}adresse allowed_port_bind_ips invalide : {ip_str!r}")
    if not (1 <= int(cfg.max_log_lines) <= 10000):
        raise ConfigError(f"{prefix}docker.max_log_lines hors bornes [1, 10000]")
    if not (1024 <= int(cfg.max_output_bytes) <= 4 * 1024 * 1024):
        raise ConfigError(f"{prefix}docker.max_output_bytes hors bornes [1024, 4194304]")
    if not (1.0 <= float(cfg.request_timeout_s) <= 600.0):
        raise ConfigError(f"{prefix}docker.request_timeout_s hors bornes [1, 600]")


# =========================================================================
# Validation des chemins hôte, montages, images et HostConfig
# =========================================================================
def _has_dotdot(raw_path: str) -> bool:
    return ".." in raw_path.replace("\\", "/").split("/")


def _is_under_root(real_path: str, real_root: str) -> bool:
    try:
        return Path(real_path).is_relative_to(Path(real_root))
    except ValueError:
        return False


def validate_host_mount_path(
    raw_source: str,
    allowed_roots: tuple[str, ...],
    *,
    label: str = "montage hôte",
) -> str:
    """Valide qu'un chemin hôte est résolu sous ``allowed_roots`` (realpath, sans '..' ni chemin système)."""
    if not isinstance(raw_source, str) or not raw_source.strip():
        raise DockerPolicyError("mount_path_invalid", f"{label} vide refusé", target=str(raw_source))
    src = raw_source.strip()
    if "\x00" in src or _has_dotdot(src):
        raise DockerPolicyError(
            "mount_traversal_forbidden",
            f"{label} contenant '..' ou octet nul refusé : {src!r}",
            target=src,
        )
    expanded = os.path.expanduser(src)
    if not os.path.isabs(expanded):
        raise DockerPolicyError(
            "mount_path_not_absolute",
            f"{label} relatif refusé : {src!r}",
            target=src,
        )
    real_src = os.path.realpath(expanded)
    if _is_forbidden_root(real_src) or real_src.endswith("/docker.sock"):
        raise DockerPolicyError(
            "mount_forbidden_system_path",
            f"{label} système interdit : {src!r} (-> {real_src!r})",
            target=src,
        )
    resolved_roots = [os.path.realpath(os.path.expanduser(r)) for r in allowed_roots]
    if not any(_is_under_root(real_src, r) for r in resolved_roots):
        raise DockerPolicyError(
            "mount_outside_allowed_roots",
            f"{label} hors allowed_mount_roots : {src!r} (-> {real_src!r})",
            target=src,
        )
    return real_src


def validate_image_allowed(image: str, allowed_images: tuple[str, ...]) -> str:
    if not isinstance(image, str) or not image.strip() or not _SAFE_ID_RE.match(image.strip()):
        raise DockerPolicyError("invalid_image_name", f"nom d'image invalide : {image!r}", target=str(image))
    clean = image.strip()
    if allowed_images and not any(fnmatch.fnmatchcase(clean, pat) for pat in allowed_images):
        raise DockerPolicyError(
            "image_not_allowed",
            f"image {clean!r} non autorisée par allowed_images",
            target=clean,
        )
    return clean


def _validate_docker_ref(ref: str, kind: str) -> str:
    if not isinstance(ref, str) or not ref.strip() or ".." in ref or "/" in ref or "?" in ref or "#" in ref:
        raise ToolError(f"identifiant {kind} invalide : {ref!r}")
    clean = ref.strip()
    if not _SAFE_ID_RE.match(clean):
        raise ToolError(f"identifiant {kind} invalide : {ref!r}")
    return clean


def _validate_device_allowed(dev_path: str, allowed_devices: tuple[str, ...]) -> str:
    if not isinstance(dev_path, str) or not dev_path.strip():
        raise DockerPolicyError("device_forbidden", "chemin de périphérique vide refusé")
    raw = dev_path.strip()
    if _has_dotdot(raw) or not raw.startswith("/dev/"):
        raise DockerPolicyError("device_forbidden", f"périphérique invalide : {raw!r}", target=raw)
    real_dev = os.path.realpath(raw)
    if not allowed_devices:
        raise DockerPolicyError(
            "device_forbidden",
            f"montage de périphérique refusé par défaut (allowed_devices vide) : {raw!r}",
            target=raw,
        )
    for pat in allowed_devices:
        if fnmatch.fnmatchcase(raw, pat) and fnmatch.fnmatchcase(real_dev, pat):
            return real_dev
    raise DockerPolicyError(
        "device_forbidden",
        f"périphérique {raw!r} (-> {real_dev!r}) hors allowed_devices",
        target=raw,
    )


def _sanitize_port_bindings(
    raw_pb: Any, allowed_ips: tuple[str, ...], *, target: str
) -> dict[str, list[dict[str, str]]]:
    """D9 : force HostIp=127.0.0.1 si vide et refuse toute IP hors allowed_port_bind_ips."""
    if not isinstance(raw_pb, dict):
        raise DockerPolicyError("port_bind_ip_forbidden", "PortBindings doit être un objet", target=target)
    allowed_set = {ip.strip() for ip in allowed_ips if ip.strip()}
    result: dict[str, list[dict[str, str]]] = {}
    for container_port, entries in raw_pb.items():
        if not isinstance(entries, list):
            raise DockerPolicyError("port_bind_ip_forbidden", f"PortBindings[{container_port!r}] doit être une liste", target=target)
        clean_list: list[dict[str, str]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise DockerPolicyError("port_bind_ip_forbidden", "entrée PortBindings invalide", target=target)
            raw_ip = str(entry.get("HostIp") or entry.get("host_ip") or "").strip()
            eff_ip = raw_ip or "127.0.0.1"
            if eff_ip not in allowed_set:
                raise DockerPolicyError(
                    "port_bind_ip_forbidden",
                    f"PortBindings HostIp={eff_ip!r} interdit (autorisés : {sorted(allowed_set)})",
                    target=target,
                )
            host_port = str(entry.get("HostPort") or entry.get("host_port") or "").strip()
            clean_list.append({"HostIp": eff_ip, "HostPort": host_port})
        result[str(container_port)] = clean_list
    return result


def validate_inspected_host_config(
    inspect_data: dict[str, Any],
    cfg: DockerConfig,
    *,
    container_id: str,
) -> None:
    """D7 : revalide la HostConfig et les Mounts réels d'un conteneur avant start ou exec."""
    hc = inspect_data.get("HostConfig")
    if not isinstance(hc, dict):
        raise DockerPolicyError(
            "host_config_missing",
            f"HostConfig absent de l'inspection du conteneur {container_id!r}",
            target=container_id,
        )
    lowered = {k.lower(): v for k, v in hc.items()}

    if lowered.get("privileged"):
        raise DockerPolicyError("privileged_forbidden", "conteneur privilégié interdit", target=container_id)
    for mode_key, reason in (
        ("pidmode", "pid_host_forbidden"),
        ("networkmode", "network_host_forbidden"),
        ("ipcmode", "ipc_host_forbidden"),
        ("utsmode", "uts_host_forbidden"),
        ("usernsmode", "userns_host_forbidden"),
        ("cgroupnsmode", "cgroupns_host_forbidden"),
    ):
        val = lowered.get(mode_key)
        if val is not None:
            sval = str(val).strip().lower()
            if sval == "host" or sval.startswith("container:") or (mode_key == "ipcmode" and sval == "shareable"):
                raise DockerPolicyError(reason, f"conteneur {container_id!r} : {mode_key}={val!r} interdit", target=container_id)

    if lowered.get("capadd"):
        raise DockerPolicyError("cap_add_forbidden", f"conteneur {container_id!r} : CapAdd non vide interdit", target=container_id)
    if lowered.get("securityopt"):
        raise DockerPolicyError("security_opt_forbidden", f"conteneur {container_id!r} : SecurityOpt non par défaut interdit", target=container_id)
    if lowered.get("devicecgrouprules"):
        raise DockerPolicyError("device_forbidden", f"conteneur {container_id!r} : DeviceCgroupRules interdit", target=container_id)

    for dev in (lowered.get("devices") or []):
        host_dev = dev.get("PathOnHost", "") if isinstance(dev, dict) else str(dev).split(":", 1)[0]
        _validate_device_allowed(str(host_dev), cfg.allowed_devices)

    for bind in (lowered.get("binds") or []):
        if not isinstance(bind, str) or ":" not in bind:
            raise DockerPolicyError("mount_path_invalid", f"bind invalide sur {container_id!r}", target=container_id)
        validate_host_mount_path(bind.split(":", 1)[0], cfg.allowed_mount_roots, label="bind existant")

    for m in (lowered.get("mounts") or []):
        if isinstance(m, dict):
            mtype = str(m.get("Type") or "").strip().lower()
            if mtype == "bind":
                validate_host_mount_path(str(m.get("Source") or ""), cfg.allowed_mount_roots, label="mount existant")
            elif mtype and mtype != "tmpfs":
                raise DockerPolicyError("mount_type_forbidden", f"mount {mtype!r} interdit sur {container_id!r}", target=container_id)

    # Vérifier aussi le tableau top-level Mounts de GET /containers/{id}/json
    for m in (inspect_data.get("Mounts") or []):
        if isinstance(m, dict):
            mtype = str(m.get("Type") or "").strip().lower()
            if mtype == "bind":
                validate_host_mount_path(str(m.get("Source") or ""), cfg.allowed_mount_roots, label="mount actif")
            elif mtype and mtype != "tmpfs":
                raise DockerPolicyError("mount_type_forbidden", f"mount actif {mtype!r} interdit sur {container_id!r}", target=container_id)


def validate_and_build_create_payload(
    *,
    image: str,
    cfg: DockerConfig,
    owner_id: str = "",
    server_name: str = "",
    cmd: list[str] | None = None,
    env: list[str] | None = None,
    working_dir: str | None = None,
    binds: list[str] | None = None,
    mounts: list[dict[str, Any]] | None = None,
    host_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Valide tous les garde-fous de ``container_create`` et construit le corps JSON Docker."""
    clean_image = validate_image_allowed(image, cfg.allowed_images)
    hc_in = dict(host_config) if isinstance(host_config, dict) else {}

    # Normalisation insensible à la casse pour empêcher les contournements par casse
    lowered_keys = {k.lower(): (k, v) for k, v in hc_in.items()}

    def _get_hc(key_lower: str) -> Any:
        entry = lowered_keys.get(key_lower)
        return entry[1] if entry is not None else None

    # 1. Refus privileged
    if _get_hc("privileged"):
        raise DockerPolicyError("privileged_forbidden", "privileged=true interdit", target=clean_image)

    # 2. Refus pid=host, network=host, ipc=host, uts=host, userns=host, cgroupns=host
    for mode_key, reason in (
        ("pidmode", "pid_host_forbidden"),
        ("networkmode", "network_host_forbidden"),
        ("ipcmode", "ipc_host_forbidden"),
        ("utsmode", "uts_host_forbidden"),
        ("usernsmode", "userns_host_forbidden"),
        ("cgroupnsmode", "cgroupns_host_forbidden"),
    ):
        val = _get_hc(mode_key)
        if val is not None:
            sval = str(val).strip().lower()
            if sval == "host" or sval.startswith("container:") or (mode_key == "ipcmode" and sval == "shareable"):
                raise DockerPolicyError(reason, f"{mode_key}={val!r} interdit", target=clean_image)

    # 3. Refus cap_add
    cap_add = _get_hc("capadd")
    if cap_add:
        raise DockerPolicyError("cap_add_forbidden", f"CapAdd interdit : {cap_add!r}", target=clean_image)

    # 4. Refus security_opt non par défaut
    sec_opt = _get_hc("securityopt")
    if sec_opt:
        raise DockerPolicyError("security_opt_forbidden", f"SecurityOpt non par défaut interdit : {sec_opt!r}", target=clean_image)

    # 5. Refus DeviceCgroupRules et contrôle strict de Devices
    if _get_hc("devicecgrouprules"):
        raise DockerPolicyError("device_forbidden", "DeviceCgroupRules interdit", target=clean_image)
    if _get_hc("volumesfrom"):
        raise DockerPolicyError("volumes_from_forbidden", "VolumesFrom interdit", target=clean_image)
    if _get_hc("autoremove"):
        raise DockerPolicyError("auto_remove_forbidden", "AutoRemove interdit (aucune suppression automatique)", target=clean_image)

    safe_devices: list[dict[str, Any]] = []
    raw_devices = _get_hc("devices")
    if raw_devices:
        if not isinstance(raw_devices, list):
            raise DockerPolicyError("device_forbidden", "Devices doit être une liste", target=clean_image)
        for dev in raw_devices:
            if isinstance(dev, str):
                host_dev = dev.split(":", 1)[0]
                real_dev = _validate_device_allowed(host_dev, cfg.allowed_devices)
                safe_devices.append({
                    "PathOnHost": real_dev,
                    "PathInContainer": host_dev,
                    "CgroupPermissions": "rw",
                })
            elif isinstance(dev, dict):
                host_dev = str(dev.get("PathOnHost", ""))
                real_dev = _validate_device_allowed(host_dev, cfg.allowed_devices)
                safe_devices.append({
                    "PathOnHost": real_dev,
                    "PathInContainer": str(dev.get("PathInContainer") or real_dev),
                    "CgroupPermissions": str(dev.get("CgroupPermissions") or "rw"),
                })
            else:
                raise DockerPolicyError("device_forbidden", "entrée Devices invalide", target=clean_image)

    # 6. Contrôle strict de tous les montages Binds (paramètre binds + HostConfig.Binds)
    all_binds_raw: list[str] = []
    if binds:
        all_binds_raw.extend(binds)
    hc_binds = _get_hc("binds")
    if hc_binds:
        if not isinstance(hc_binds, list):
            raise DockerPolicyError("mount_path_invalid", "HostConfig.Binds doit être une liste", target=clean_image)
        all_binds_raw.extend(str(b) for b in hc_binds)

    safe_binds: list[str] = []
    for entry in all_binds_raw:
        if not isinstance(entry, str) or ":" not in entry:
            raise DockerPolicyError("mount_path_invalid", f"spécification bind invalide : {entry!r}", target=clean_image)
        parts = entry.split(":")
        src_raw, dst = parts[0], parts[1]
        opts = ":".join(parts[2:]) if len(parts) > 2 else ""
        if not dst.startswith("/") or _has_dotdot(dst):
            raise DockerPolicyError("mount_path_invalid", f"destination bind invalide : {dst!r}", target=clean_image)
        real_src = validate_host_mount_path(src_raw, cfg.allowed_mount_roots, label="bind")
        safe_binds.append(f"{real_src}:{dst}" + (f":{opts}" if opts else ""))

    # 7. Contrôle strict de Mounts (paramètre mounts + HostConfig.Mounts)
    all_mounts_raw: list[dict[str, Any]] = []
    if mounts:
        all_mounts_raw.extend(mounts)
    hc_mounts = _get_hc("mounts")
    if hc_mounts:
        if not isinstance(hc_mounts, list):
            raise DockerPolicyError("mount_path_invalid", "HostConfig.Mounts doit être une liste", target=clean_image)
        all_mounts_raw.extend(hc_mounts)

    safe_mounts: list[dict[str, Any]] = []
    for m in all_mounts_raw:
        if not isinstance(m, dict):
            raise DockerPolicyError("mount_path_invalid", "entrée Mounts invalide", target=clean_image)
        mtype = str(m.get("Type") or m.get("type") or "bind").strip().lower()
        target_path = str(m.get("Target") or m.get("target") or "").strip()
        if not target_path.startswith("/") or _has_dotdot(target_path):
            raise DockerPolicyError("mount_path_invalid", f"Target mount invalide : {target_path!r}", target=clean_image)
        if mtype == "bind":
            src_raw = str(m.get("Source") or m.get("source") or "")
            real_src = validate_host_mount_path(src_raw, cfg.allowed_mount_roots, label="mount bind")
            safe_mounts.append({
                "Type": "bind",
                "Source": real_src,
                "Target": target_path,
                "ReadOnly": bool(m.get("ReadOnly", m.get("read_only", False))),
            })
        elif mtype == "tmpfs":
            safe_mounts.append({"Type": "tmpfs", "Target": target_path})
        else:
            raise DockerPolicyError(
                "mount_type_forbidden",
                f"type de montage non autorisé : {mtype!r} (seuls bind sous allowed_mount_roots et tmpfs)",
                target=clean_image,
            )

    # 8. Construction d'un HostConfig en liste blanche stricte de champs sûrs
    safe_hc: dict[str, Any] = {}
    if safe_binds:
        safe_hc["Binds"] = safe_binds
    if safe_mounts:
        safe_hc["Mounts"] = safe_mounts
    if safe_devices:
        safe_hc["Devices"] = safe_devices
    allowed_scalar_hc = {
        "memory": "Memory",
        "nanocpus": "NanoCpus",
        "cpushares": "CpuShares",
        "pidslimit": "PidsLimit",
        "readonlyrootfs": "ReadonlyRootfs",
        "networkmode": "NetworkMode",
        "restartpolicy": "RestartPolicy",
        "portbindings": "PortBindings",
        "tmpfs": "Tmpfs",
    }
    already_handled = {
        "privileged", "pidmode", "ipcmode", "utsmode", "usernsmode", "cgroupnsmode",
        "capadd", "securityopt", "devicecgrouprules", "volumesfrom", "autoremove",
        "devices", "binds", "mounts",
    }
    for key_l, (orig_k, val) in lowered_keys.items():
        if key_l in already_handled:
            continue
        if key_l in allowed_scalar_hc:
            if key_l == "portbindings" and val is not None:
                safe_hc["PortBindings"] = _sanitize_port_bindings(
                    val, cfg.allowed_port_bind_ips, target=clean_image
                )
            else:
                safe_hc[allowed_scalar_hc[key_l]] = val
        else:
            raise DockerPolicyError(
                "host_config_option_forbidden",
                f"option HostConfig non autorisée : {orig_k!r}",
                target=clean_image,
            )

    payload: dict[str, Any] = {"Image": clean_image, "HostConfig": safe_hc}
    if owner_id or server_name:
        payload["Labels"] = {
            OWNER_LABEL_KEY: owner_id,
            SERVER_LABEL_KEY: server_name,
        }
    if cmd is not None:
        payload["Cmd"] = [str(c) for c in cmd]
    if env is not None:
        payload["Env"] = [str(e) for e in env]
    if working_dir is not None:
        payload["WorkingDir"] = str(working_dir)
    return payload


# =========================================================================
# Client HTTP/1.1 sur socket Unix Docker Engine (stdlib uniquement)
# =========================================================================
class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = DEFAULT_DOCKER_TIMEOUT_S) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def demux_docker_stream(raw: bytes, max_bytes: int) -> str:
    """Démultiplexe les trames stdout/stderr Docker (en-tête 8 octets) ou décode en UTF-8 brut."""
    if not raw:
        return ""
    pos = 0
    out = bytearray()
    parsed_frames = 0
    total = len(raw)
    while pos + 8 <= total:
        stream_type = raw[pos]
        if stream_type not in (0, 1, 2) or raw[pos + 1 : pos + 4] != b"\x00\x00\x00":
            parsed_frames = 0
            break
        size = struct.unpack(">I", raw[pos + 4 : pos + 8])[0]
        pos += 8
        if pos + size > total:
            # Trame tronquée à cause de la borne de lecture
            chunk = raw[pos:]
            out.extend(chunk[: max(0, max_bytes - len(out))])
            parsed_frames += 1
            break
        remaining = max_bytes - len(out)
        if remaining <= 0:
            parsed_frames += 1
            break
        out.extend(raw[pos : pos + min(size, remaining)])
        pos += size
        parsed_frames += 1

    if parsed_frames > 0:
        return out.decode("utf-8", errors="replace")
    return raw[:max_bytes].decode("utf-8", errors="replace")


class UnixDockerClient:
    """Client minimal HTTP/1.1 sur socket Unix vers l'API Docker Engine."""

    def __init__(
        self,
        socket_path: str,
        *,
        timeout: float = DEFAULT_DOCKER_TIMEOUT_S,
        max_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> None:
        self.socket_path = socket_path
        self.timeout = float(timeout)
        self.max_bytes = int(max_bytes)

    def request_raw(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> tuple[int, bytes, str]:
        limit = self.max_bytes if max_bytes is None else max_bytes
        hdrs = {"Host": "docker"}
        if headers:
            hdrs.update(headers)
        if body is not None and "Content-Length" not in hdrs:
            hdrs["Content-Length"] = str(len(body))
        conn = _UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            status = resp.status
            ctype = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            chunks: list[bytes] = []
            read_total = 0
            while read_total < limit:
                chunk = resp.read(min(16384, limit - read_total))
                if not chunk:
                    break
                chunks.append(chunk)
                read_total += len(chunk)
            return status, b"".join(chunks), ctype
        except OSError as exc:
            raise ToolError(f"socket Docker injoignable ({self.socket_path}) : {exc}") from exc
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        max_bytes: int | None = None,
    ) -> Any:
        body: bytes | None = None
        headers: dict[str, str] = {"Accept": "application/json"}
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        status, raw, _ctype = self.request_raw(
            method, path, body=body, headers=headers, max_bytes=max_bytes or (2 * 1024 * 1024)
        )
        if status == 204 or not raw:
            if status >= 400:
                raise ToolError(f"API Docker HTTP {status}")
            return {"ok": True, "status": status}
        text = raw.decode("utf-8", errors="replace")
        try:
            data = json.loads(text)
        except ValueError:
            if status >= 400:
                raise ToolError(f"API Docker HTTP {status} : {text[:250]}")
            return {"raw": text[: self.max_bytes]}
        if status >= 400:
            msg = data.get("message", text[:250]) if isinstance(data, dict) else text[:250]
            raise ToolError(f"API Docker HTTP {status} : {msg}")
        return data


def _build_context_tar(context_dir: str, allowed_roots: tuple[str, ...]) -> bytes:
    """Archive ``context_dir`` en tar mémoire après vérification realpath + refus des symlinks sortants."""
    real_ctx = validate_host_mount_path(context_dir, allowed_roots, label="contexte image_build")
    ctx_path = Path(real_ctx)
    if not ctx_path.is_dir():
        raise DockerPolicyError("build_context_not_dir", f"context_dir n'est pas un dossier : {context_dir!r}", target=context_dir)

    buf = io.BytesIO()
    total_size = 0
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for root, dirs, files in os.walk(real_ctx, followlinks=False):
            # Ne pas suivre de lien symbolique vers un dossier hors contexte
            for name in list(dirs):
                full = os.path.join(root, name)
                if os.path.islink(full):
                    target_real = os.path.realpath(full)
                    if not _is_under_root(target_real, real_ctx):
                        raise DockerPolicyError(
                            "build_symlink_escape",
                            f"lien symbolique sortant du contexte build interdit : {full!r} -> {target_real!r}",
                            target=context_dir,
                        )
            for name in files:
                full = os.path.join(root, name)
                if os.path.islink(full):
                    target_real = os.path.realpath(full)
                    if not _is_under_root(target_real, real_ctx):
                        raise DockerPolicyError(
                            "build_symlink_escape",
                            f"lien symbolique sortant du contexte build interdit : {full!r} -> {target_real!r}",
                            target=context_dir,
                        )
                st = os.lstat(full)
                total_size += st.st_size
                if total_size > DEFAULT_MAX_BUILD_TAR_BYTES:
                    raise DockerPolicyError(
                        "build_context_too_large",
                        f"contexte build > {DEFAULT_MAX_BUILD_TAR_BYTES} octets",
                        target=context_dir,
                    )
                arcname = os.path.relpath(full, real_ctx)
                tf.add(full, arcname=arcname, recursive=False)
    return buf.getvalue()


# =========================================================================
# Handler MCP Docker intégré (SessionHandler)
# =========================================================================
class DockerMcpHandler:
    """Serveur MCP intégré exposant l'API Docker Engine (RO par défaut, RW sur liste blanche, zéro suppression)."""

    def __init__(
        self,
        spec: ExportedServer,
        client_id: str,
        send: Callable[[dict], None],
        *,
        audit: AuditSink | None = None,
        hub_id: str = "",
    ) -> None:
        self._spec = spec
        self._client_id = client_id
        self._send = send
        self._audit = audit
        self._hub_id = hub_id
        self._owner_id = hub_id or spec.name
        self._cfg = spec.docker or DockerConfig()
        validate_docker_config(self._cfg, server_label=spec.name)
        self._sock_path = resolve_docker_socket(self._cfg.socket_path)
        self._client = UnixDockerClient(
            self._sock_path,
            timeout=self._cfg.request_timeout_s,
            max_bytes=self._cfg.max_output_bytes,
        )
        self._dispatcher = McpDispatcher(
            name=f"docker:{spec.name}",
            version="0.1.0",
            tools=self._build_tools(),
            instructions="Serveur MCP Docker natif (lecture seule par défaut, aucune suppression).",
        )

    def _audit_policy_decision(
        self,
        *,
        req_id: Any,
        tool: str,
        params: dict[str, Any],
        allowed: bool,
        reason: str,
        status: str,
        target: str = "",
        detail: str = "",
    ) -> None:
        if self._audit is None:
            return
        self._audit.record(
            event="mcp_call",
            hub_id=self._hub_id,
            server_name=self._spec.server_name,
            client_id=self._client_id,
            auth_mode=self._spec.auth.mode,
            req_id=req_id,
            method="tools/call",
            tool=tool,
            args_sha256=canonical_params_hash(params),
            allowed=allowed,
            reason=reason,
            status=status,
            detail=(f"target={target} {detail}".strip() if target else detail),
        )

    def on_message(self, message: dict) -> None:
        if not isinstance(message, dict):
            return
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}

        # Intercepter DockerPolicyError directement pour renvoyer -32001 (ACCESS_DENIED) + audit
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            tool = self._dispatcher._tools.get(tool_name)
            if tool is not None:
                # Valider les arguments via le dispatcher mais laisser DockerPolicyError remonter
                allowed_keys = set(tool.input_schema.get("properties", {}))
                unknown = set(arguments) - allowed_keys
                missing = [r for r in tool.input_schema.get("required", []) if r not in arguments]
                if not unknown and not missing:
                    started = time.monotonic()
                    try:
                        value = tool.handler(**arguments)
                    except DockerPolicyError as exc:
                        self._audit_policy_decision(
                            req_id=req_id,
                            tool=tool_name,
                            params=arguments,
                            allowed=False,
                            reason=exc.reason,
                            status="denied",
                            target=exc.target,
                            detail=exc.message,
                        )
                        if req_id is not None:
                            self._send(
                                error_response(
                                    req_id,
                                    ACCESS_DENIED,
                                    exc.message,
                                    data={"reason": exc.reason, "target": exc.target},
                                )
                            )
                        return
                    except (ToolError, ValueError, TypeError) as exc:
                        if req_id is not None:
                            from .mcp_core import _tool_result, result_response

                            self._send(result_response(req_id, _tool_result(str(exc), True)))
                        return
                    if req_id is not None:
                        from .mcp_core import _tool_result, result_response

                        self._send(result_response(req_id, _tool_result(value, False)))
                    return

        response = self._dispatcher.handle(message)
        if response is not None:
            self._send(response)

    def close(self) -> None:
        return None

    # ------------------------------------------------------------ Outils Docker
    def _build_tools(self) -> list[Tool]:
        c = self._client
        cfg = self._cfg

        # --- Lecture seule (10 outils) ---
        def docker_info() -> Any:
            return c.request_json("GET", "/info")

        def docker_version() -> Any:
            return c.request_json("GET", "/version")

        def containers_list(all: bool = False, limit: int = 100) -> Any:  # noqa: A002
            q = urllib.parse.urlencode({"all": "true" if all else "false", "limit": max(1, min(500, int(limit)))})
            return c.request_json("GET", f"/containers/json?{q}")

        def container_inspect(container: str) -> Any:
            cid = _validate_docker_ref(container, "conteneur")
            return c.request_json("GET", f"/containers/{urllib.parse.quote(cid, safe='')}/json")

        def container_logs(
            container: str,
            tail: int = 100,
            stdout: bool = True,
            stderr: bool = True,
            timestamps: bool = False,
        ) -> dict[str, Any]:
            cid = _validate_docker_ref(container, "conteneur")
            eff_tail = max(1, min(cfg.max_log_lines, int(tail)))
            q = urllib.parse.urlencode({
                "stdout": "true" if stdout else "false",
                "stderr": "true" if stderr else "false",
                "timestamps": "true" if timestamps else "false",
                "tail": str(eff_tail),
            })
            status, raw, _ = c.request_raw(
                "GET",
                f"/containers/{urllib.parse.quote(cid, safe='')}/logs?{q}",
                max_bytes=cfg.max_output_bytes,
            )
            if status >= 400:
                raise ToolError(f"API Docker logs HTTP {status} : {raw.decode('utf-8', errors='replace')[:200]}")
            text = demux_docker_stream(raw, cfg.max_output_bytes)
            return {
                "container": cid,
                "tail": eff_tail,
                "truncated": len(raw) >= cfg.max_output_bytes,
                "logs": text,
            }

        def container_stats(container: str) -> Any:
            cid = _validate_docker_ref(container, "conteneur")
            return c.request_json("GET", f"/containers/{urllib.parse.quote(cid, safe='')}/stats?stream=false")

        def images_list(all: bool = False) -> Any:  # noqa: A002
            q = urllib.parse.urlencode({"all": "true" if all else "false"})
            return c.request_json("GET", f"/images/json?{q}")

        def image_inspect(image: str) -> Any:
            if not isinstance(image, str) or not image.strip() or not _SAFE_ID_RE.match(image.strip()):
                raise ToolError(f"identifiant image invalide : {image!r}")
            return c.request_json("GET", f"/images/{urllib.parse.quote(image.strip(), safe='')}/json")

        def networks_list() -> Any:
            return c.request_json("GET", "/networks")

        def volumes_list() -> Any:
            return c.request_json("GET", "/volumes")

        # --- Vérification de propriété + revalidation HostConfig (D7) ---
        def _require_owned_container(cid: str, *, revalidate_host_config: bool) -> dict[str, Any]:
            inspect = c.request_json("GET", f"/containers/{urllib.parse.quote(cid, safe='')}/json")
            if not isinstance(inspect, dict):
                raise DockerPolicyError("container_not_owned", f"inspection invalide pour {cid!r}", target=cid)
            labels = (inspect.get("Config") or {}).get("Labels")
            if not isinstance(labels, dict):
                labels = {}
            if (
                labels.get(OWNER_LABEL_KEY) != self._owner_id
                or labels.get(SERVER_LABEL_KEY) != self._spec.server_name
            ):
                raise DockerPolicyError(
                    "container_not_owned",
                    f"conteneur {cid!r} non créé par cette passerelle ({self._owner_id}/{self._spec.server_name})",
                    target=cid,
                )
            if revalidate_host_config:
                validate_inspected_host_config(inspect, cfg, container_id=cid)
            return inspect

        # --- Écriture (7 outils, read_only=False ; JAMAIS de rm/prune/rmi) ---
        def container_create(
            image: str,
            name: str | None = None,
            cmd: list[str] | None = None,
            env: list[str] | None = None,
            working_dir: str | None = None,
            binds: list[str] | None = None,
            mounts: list[dict[str, Any]] | None = None,
            host_config: dict[str, Any] | None = None,
        ) -> Any:
            payload = validate_and_build_create_payload(
                image=image,
                cfg=cfg,
                owner_id=self._owner_id,
                server_name=self._spec.server_name,
                cmd=cmd,
                env=env,
                working_dir=working_dir,
                binds=binds,
                mounts=mounts,
                host_config=host_config,
            )
            path = "/containers/create"
            if name:
                if not _SAFE_NAME_RE.match(name):
                    raise ToolError(f"nom de conteneur invalide : {name!r}")
                path += "?" + urllib.parse.urlencode({"name": name})
            return c.request_json("POST", path, payload=payload)

        def container_start(container: str) -> Any:
            cid = _validate_docker_ref(container, "conteneur")
            _require_owned_container(cid, revalidate_host_config=True)
            return c.request_json("POST", f"/containers/{urllib.parse.quote(cid, safe='')}/start")

        def container_stop(container: str, timeout: int = 10) -> Any:
            cid = _validate_docker_ref(container, "conteneur")
            _require_owned_container(cid, revalidate_host_config=False)
            t = max(0, min(300, int(timeout)))
            return c.request_json("POST", f"/containers/{urllib.parse.quote(cid, safe='')}/stop?t={t}")

        def container_restart(container: str, timeout: int = 10) -> Any:
            cid = _validate_docker_ref(container, "conteneur")
            _require_owned_container(cid, revalidate_host_config=True)
            t = max(0, min(300, int(timeout)))
            return c.request_json("POST", f"/containers/{urllib.parse.quote(cid, safe='')}/restart?t={t}")

        def container_exec(
            container: str,
            cmd: list[str],
            working_dir: str | None = None,
            env: list[str] | None = None,
        ) -> dict[str, Any]:
            cid = _validate_docker_ref(container, "conteneur")
            _require_owned_container(cid, revalidate_host_config=True)
            if not cmd or not isinstance(cmd, list):
                raise ToolError("cmd (liste non vide) requis pour container_exec")
            exec_req: dict[str, Any] = {
                "AttachStdout": True,
                "AttachStderr": True,
                "Privileged": False,  # toujours non privilégié
                "Cmd": [str(x) for x in cmd],
            }
            if working_dir:
                exec_req["WorkingDir"] = str(working_dir)
            if env:
                exec_req["Env"] = [str(e) for e in env]
            created = c.request_json(
                "POST", f"/containers/{urllib.parse.quote(cid, safe='')}/exec", payload=exec_req
            )
            exec_id = created.get("Id") if isinstance(created, dict) else None
            if not exec_id:
                raise ToolError("API Docker exec : Id manquant")
            start_body = json.dumps({"Detach": False, "Tty": False}).encode("utf-8")
            status, raw, _ = c.request_raw(
                "POST",
                f"/exec/{urllib.parse.quote(str(exec_id), safe='')}/start",
                body=start_body,
                headers={"Content-Type": "application/json"},
                max_bytes=cfg.max_output_bytes,
            )
            if status >= 400:
                raise ToolError(f"API Docker exec/start HTTP {status}")
            inspect = c.request_json("GET", f"/exec/{urllib.parse.quote(str(exec_id), safe='')}/json")
            return {
                "container": cid,
                "exec_id": exec_id,
                "exit_code": inspect.get("ExitCode") if isinstance(inspect, dict) else None,
                "truncated": len(raw) >= cfg.max_output_bytes,
                "output": demux_docker_stream(raw, cfg.max_output_bytes),
            }

        def image_pull(image: str, tag: str = "latest") -> dict[str, Any]:
            full_ref = image if ":" in image else f"{image}:{tag}"
            validate_image_allowed(full_ref, cfg.allowed_images)
            q = urllib.parse.urlencode({"fromImage": image, "tag": tag})
            status, raw, _ = c.request_raw("POST", f"/images/create?{q}", max_bytes=cfg.max_output_bytes)
            if status >= 400:
                raise ToolError(f"API Docker pull HTTP {status} : {raw.decode('utf-8', errors='replace')[:250]}")
            return {
                "image": full_ref,
                "status": "pulled",
                "output": raw.decode("utf-8", errors="replace")[-4096:],
            }

        def image_build(context_dir: str, tag: str, dockerfile: str = "Dockerfile") -> dict[str, Any]:
            validate_image_allowed(tag, cfg.allowed_images)
            if _has_dotdot(dockerfile) or os.path.isabs(dockerfile):
                raise DockerPolicyError(
                    "invalid_dockerfile_path",
                    f"chemin Dockerfile invalide : {dockerfile!r}",
                    target=dockerfile,
                )
            tar_bytes = _build_context_tar(context_dir, cfg.allowed_mount_roots)
            q = urllib.parse.urlencode({"t": tag, "dockerfile": dockerfile})
            status, raw, _ = c.request_raw(
                "POST",
                f"/build?{q}",
                body=tar_bytes,
                headers={"Content-Type": "application/x-tar"},
                max_bytes=cfg.max_output_bytes,
            )
            if status >= 400:
                raise ToolError(f"API Docker build HTTP {status} : {raw.decode('utf-8', errors='replace')[:250]}")
            return {
                "tag": tag,
                "context_dir": os.path.realpath(os.path.expanduser(context_dir)),
                "status": "built",
                "output": raw.decode("utf-8", errors="replace")[-4096:],
            }

        s = {"type": "string"}
        b = {"type": "boolean"}
        i = {"type": "integer"}
        str_list = {"type": "array", "items": s}
        obj_list = {"type": "array", "items": {"type": "object"}}

        return [
            # Lecture seule (10)
            Tool("docker_info", "Informations générales du démon Docker.", schema(), docker_info, read_only=True),
            Tool("docker_version", "Version du démon et de l'API Docker.", schema(), docker_version, read_only=True),
            Tool("containers_list", "Liste les conteneurs Docker.", schema({"all": b, "limit": i}), containers_list, read_only=True),
            Tool("container_inspect", "Inspecte un conteneur Docker.", schema({"container": s}, ["container"]), container_inspect, read_only=True),
            Tool("container_logs", "Lit les derniers logs bornés d'un conteneur.", schema({"container": s, "tail": i, "stdout": b, "stderr": b, "timestamps": b}, ["container"]), container_logs, read_only=True),
            Tool("container_stats", "Statistiques instantanées (stream=false) d'un conteneur.", schema({"container": s}, ["container"]), container_stats, read_only=True),
            Tool("images_list", "Liste les images Docker locales.", schema({"all": b}), images_list, read_only=True),
            Tool("image_inspect", "Inspecte une image Docker.", schema({"image": s}, ["image"]), image_inspect, read_only=True),
            Tool("networks_list", "Liste les réseaux Docker.", schema(), networks_list, read_only=True),
            Tool("volumes_list", "Liste les volumes Docker.", schema(), volumes_list, read_only=True),
            # Écriture (7, aucune suppression)
            Tool(
                "container_create",
                "Crée un conteneur Docker avec garde-fous stricts (montages sous allowed_mount_roots, sans privileged/host/cap_add/devices).",
                schema({
                    "image": s,
                    "name": s,
                    "cmd": str_list,
                    "env": str_list,
                    "working_dir": s,
                    "binds": str_list,
                    "mounts": obj_list,
                    "host_config": {"type": "object"},
                }, ["image"]),
                container_create,
                read_only=False,
            ),
            Tool("container_start", "Démarre un conteneur existant.", schema({"container": s}, ["container"]), container_start, read_only=False),
            Tool("container_stop", "Arrête un conteneur en cours d'exécution.", schema({"container": s, "timeout": i}, ["container"]), container_stop, read_only=False),
            Tool("container_restart", "Redémarre un conteneur.", schema({"container": s, "timeout": i}, ["container"]), container_restart, read_only=False),
            Tool("container_exec", "Exécute une commande non privilégiée dans un conteneur (sortie bornée).", schema({"container": s, "cmd": str_list, "working_dir": s, "env": str_list}, ["container", "cmd"]), container_exec, read_only=False),
            Tool("image_pull", "Télécharge une image Docker autorisée.", schema({"image": s, "tag": s}, ["image"]), image_pull, read_only=False),
            Tool("image_build", "Construit une image Docker depuis un contexte autorisé.", schema({"context_dir": s, "tag": s, "dockerfile": s}, ["context_dir", "tag"]), image_build, read_only=False),
        ]
