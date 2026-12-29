"""Générateurs d'unités systemd et launchd (passerelle, connecteur, inscription, entree, N mosquitto)."""
from __future__ import annotations

import inspect
import os
import plistlib
import pwd
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from .securite_fs import PlanComptes


class ErreurUnite(Exception):
    """Échec de vérification ou d'activation d'un service."""


@dataclass(frozen=True)
class InstanceMosquitto:
    """Description d'une instance Mosquitto quelconque (passerelle, zone...)."""

    nom: str
    config: Path
    binaire_mosquitto: Path | None = None
    avec_entree: bool = False


@dataclass(frozen=True)
class ServiceAActiver:
    role: str
    unite: str
    fichier_config: Path
    fichier_unite: Path
    utilisateur_uniquement: bool = False
    utilisateur: str | None = None


_DESCRIPTIONS = {
    "passerelle": "mqtt-agent-bus : passerelle entre zones",
    "connecteur": "mqtt-agent-bus : connecteur de zone",
    "inscription": "mqtt-agent-bus : inscription des appareils",
    "entree": "mqtt-agent-bus : listes de révocation du Mosquitto de la passerelle",
}


def _durcissement_systemd(*, famille: str = "AF_INET AF_INET6 AF_UNIX") -> str:
    return (
        "UMask=0077\n"
        "StateDirectoryMode=0700\n"
        "NoNewPrivileges=yes\n"
        "CapabilityBoundingSet=\n"
        "ProtectSystem=strict\n"
        "ProtectHome=yes\n"
        "PrivateTmp=yes\n"
        "PrivateDevices=yes\n"
        "ProtectKernelTunables=yes\n"
        "ProtectKernelModules=yes\n"
        "ProtectControlGroups=yes\n"
        f"RestrictAddressFamilies={famille}\n"
        "RestrictNamespaces=yes\n"
        "LockPersonality=yes\n"
        "MemoryDenyWriteExecute=yes\n"
        "SystemCallFilter=@system-service\n"
    )


def generer_systemd_service(
    *,
    role: str,
    binaire: Path,
    fichier_config: Path,
    compte: str,
    state_dir: str,
    after: tuple[str, ...] = ("network-online.target",),
    groupe_partage: str | None = None,
    read_write_paths: tuple[Path, ...] = (),
    famille: str = "AF_INET AF_INET6 AF_UNIX",
) -> str:
    """Produit une unité systemd durcie pour un service applicatif."""
    partage = ""
    if groupe_partage and read_write_paths:
        partage += f"SupplementaryGroups={groupe_partage}\n"
        partage += "".join(f"ReadWritePaths=-{p}\n" for p in read_write_paths)
    return (
        "[Unit]\n"
        f"Description={_DESCRIPTIONS[role]}\n"
        f"After={' '.join(after)}\n"
        "Wants=network-online.target\n"
        "StartLimitIntervalSec=0\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={compte}\n"
        f"ExecStart={binaire} {role} --fichier {fichier_config}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "RestartPreventExitStatus=78\n"
        f"StateDirectory={state_dir}\n"
        + partage
        + _durcissement_systemd(famille=famille)
        + "\n[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def generer_systemd_mosquitto(instance: InstanceMosquitto, *, compte: str) -> str:
    """Produit une unité systemd pour une instance Mosquitto (Restart=always pour entree)."""
    bin_mosq = instance.binaire_mosquitto or Path("/usr/sbin/mosquitto")
    return (
        "[Unit]\n"
        f"Description=mqtt-agent-bus : Mosquitto ({instance.nom})\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "StartLimitIntervalSec=0\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={compte}\n"
        f"ExecStart={bin_mosq} -c {instance.config}\n"
        "ExecReload=/bin/kill -HUP $MAINPID\n"
        "Restart=always\n"
        "RestartSec=1\n"
        f"StateDirectory=mqtt-agent-bus-mosquitto-{instance.nom}\n"
        + _durcissement_systemd()
        + f"ReadOnlyPaths={instance.config.parent}\n"
        "\n[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def generer_unites_systemd(
    *,
    roles: Iterable[str],
    instances_mosquitto: Iterable[InstanceMosquitto],
    binaire: Path,
    etc_base: Path,
    partage_dir: Path | None,
    comptes: PlanComptes,
) -> dict[str, str]:
    """Génère les unités systemd (services + entree + N instances Mosquitto)."""
    compte_par_role = {
        "passerelle": comptes.passerelle,
        "connecteur": comptes.connecteur,
        "inscription": comptes.inscription,
    }
    etat_par_role = {
        "passerelle": "mqtt-agent-bus",
        "connecteur": "mqtt-connecteur",
        "inscription": "mqtt-agent-bus-inscription",
    }
    sorties: dict[str, str] = {}
    for role in roles:
        after = ("network-online.target", "mqtt-agent-bus-passerelle.service") if role == "inscription" else ("network-online.target",)
        utilise_partage = role in ("passerelle", "inscription") and partage_dir is not None
        sorties[f"mqtt-agent-bus-{role}.service"] = generer_systemd_service(
            role=role,
            binaire=binaire,
            fichier_config=etc_base / role / f"{role}.json",
            compte=compte_par_role[role],
            state_dir=etat_par_role[role],
            after=after,
            groupe_partage=comptes.groupe_partage if utilise_partage else None,
            read_write_paths=(partage_dir,) if utilise_partage and partage_dir is not None else (),
        )
    for inst in instances_mosquitto:
        sorties[f"mqtt-agent-bus-mosquitto-{inst.nom}.service"] = generer_systemd_mosquitto(
            inst,
            compte=comptes.mosquitto,
        )
        if inst.avec_entree:
            sorties[f"mqtt-agent-bus-entree-{inst.nom}.service"] = generer_systemd_service(
                role="entree",
                binaire=binaire,
                fichier_config=inst.config.parent / "entree.json",
                compte=comptes.mosquitto,
                state_dir=f"mqtt-agent-bus-mosquitto-{inst.nom}",
                after=(f"mqtt-agent-bus-mosquitto-{inst.nom}.service",),
                groupe_partage=comptes.groupe_partage if partage_dir is not None else None,
                read_write_paths=(partage_dir,) if partage_dir is not None else (),
                famille="AF_UNIX",
            )
    return sorties


def _plist_xml(donnees: dict[str, object]) -> str:
    return plistlib.dumps(donnees, fmt=plistlib.FMT_XML, sort_keys=False).decode("utf-8")


def generer_plists_launchd(
    *,
    roles: Iterable[str],
    instances_mosquitto: Iterable[InstanceMosquitto],
    binaire: Path,
    etc_base: Path,
    log_dir: Path,
    comptes: PlanComptes,
    inclure_hub_utilisateur: bool = False,
    home_utilisateur: Path | None = None,
) -> dict[str, str]:
    """Génère les fichiers .plist launchd sans ~ ni variable d'environnement."""
    compte_par_role = {
        "passerelle": comptes.passerelle,
        "connecteur": comptes.connecteur,
        "inscription": comptes.inscription,
    }
    sorties: dict[str, str] = {}
    for role in roles:
        cfg = etc_base / role / f"{role}.json"
        sorties[f"mqtt-agent-bus.{role}.plist"] = _plist_xml(
            {
                "Label": f"mqtt-agent-bus.{role}",
                "UserName": compte_par_role[role],
                "ProgramArguments": [str(binaire), role, "--fichier", str(cfg), "--launchd"],
                "RunAtLoad": True,
                "KeepAlive": {"SuccessfulExit": False},
                "ThrottleInterval": 10,
                "Umask": 63,
                "StandardErrorPath": str(log_dir / f"mqtt-agent-bus-{role}.log"),
            }
        )
    for inst in instances_mosquitto:
        bin_mosq = inst.binaire_mosquitto or Path("/usr/local/sbin/mosquitto")
        sorties[f"mqtt-agent-bus.mosquitto-{inst.nom}.plist"] = _plist_xml(
            {
                "Label": f"mqtt-agent-bus.mosquitto-{inst.nom}",
                "UserName": comptes.mosquitto,
                "ProgramArguments": [str(bin_mosq), "-c", str(inst.config)],
                "RunAtLoad": True,
                "KeepAlive": True,
                "ThrottleInterval": 10,
                "Umask": 63,
                "StandardErrorPath": str(log_dir / f"mqtt-agent-bus-mosquitto-{inst.nom}.log"),
            }
        )
        if inst.avec_entree:
            sorties[f"mqtt-agent-bus.entree-{inst.nom}.plist"] = _plist_xml(
                {
                    "Label": f"mqtt-agent-bus.entree-{inst.nom}",
                    "UserName": comptes.mosquitto,
                    "ProgramArguments": [str(binaire), "entree", "--fichier", str(inst.config.parent / "entree.json"), "--launchd"],
                    "RunAtLoad": True,
                    "KeepAlive": {"SuccessfulExit": False},
                    "ThrottleInterval": 10,
                    "Umask": 63,
                    "StandardErrorPath": str(log_dir / f"mqtt-agent-bus-entree-{inst.nom}.log"),
                }
            )
    if inclure_hub_utilisateur:
        home = home_utilisateur or Path.home()
        sorties["mqtt-agent-bus.hub.plist"] = _plist_xml(
            {
                "Label": "mqtt-agent-bus.hub",
                "ProgramArguments": [str(binaire), "hub"],
                "RunAtLoad": True,
                "KeepAlive": True,
                "ThrottleInterval": 5,
                "Umask": 63,
                "StandardErrorPath": str(home / "Library" / "Logs" / "mqtt-agent-bus-hub.log"),
            }
        )
    return sorties


def _accepte_kwarg_user(runner: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(runner)
    except (TypeError, ValueError):
        return False
    for p in sig.parameters.values():
        if p.kind is inspect.Parameter.VAR_KEYWORD or p.name == "user":
            return True
    return False


def activer_services(
    *,
    init: str,
    binaire: Path,
    services: Iterable[ServiceAActiver],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    """Vérifie chaque configuration (--verifier) sous le compte du service avant activation."""
    liste = list(services)
    peut_user = os.geteuid() == 0 and _accepte_kwarg_user(runner)
    for srv in liste:
        if srv.role in ("passerelle", "connecteur", "inscription", "entree"):
            kw_run: dict[str, object] = {"capture_output": True, "text": True, "check": False}
            if peut_user and srv.utilisateur:
                pw = pwd.getpwnam(srv.utilisateur)
                kw_run["user"] = pw.pw_uid
                kw_run["group"] = pw.pw_gid
            res = runner([str(binaire), srv.role, "--fichier", str(srv.fichier_config), "--verifier"], **kw_run)
            if res.returncode != 0:
                raise ErreurUnite(f"Vérification refusée pour {srv.role} : {res.stderr.strip()}")

    if init == "aucun":
        return

    if init == "systemd":
        res_reload = runner(["systemctl", "daemon-reload"], capture_output=True, text=True, check=False)
        if res_reload.returncode != 0:
            raise ErreurUnite(f"systemctl daemon-reload a échoué : {res_reload.stderr.strip()}")
        for srv in liste:
            res_en = runner(["systemctl", "enable", "--now", srv.unite], capture_output=True, text=True, check=False)
            if res_en.returncode != 0:
                raise ErreurUnite(f"Activation impossible pour {srv.unite} : {res_en.stderr.strip()}")
        return

    if init == "launchd":
        domaine_user = f"gui/{os.getuid()}"
        for srv in liste:
            domaine = domaine_user if srv.utilisateur_uniquement else "system"
            runner(["launchctl", "bootout", domaine, str(srv.fichier_unite)], capture_output=True, text=True, check=False)
            res_boot = runner(["launchctl", "bootstrap", domaine, str(srv.fichier_unite)], capture_output=True, text=True, check=False)
            if res_boot.returncode != 0:
                raise ErreurUnite(f"Activation launchd impossible pour {srv.unite} : {res_boot.stderr.strip()}")
        return

    raise ErreurUnite(f"Gestionnaire de services inconnu : {init}")
