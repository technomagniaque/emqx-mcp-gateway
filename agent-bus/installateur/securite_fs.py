"""Comptes séparés par service, pose des droits et nettoyage sur confirmation explicite."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class PlanComptes:
    """Un compte dédié par rôle pour isoler les clés entre services."""

    passerelle: str
    connecteur: str
    inscription: str
    mosquitto: str


def comptes_pour_os(os_nom: str) -> PlanComptes:
    if os_nom == "darwin":
        return PlanComptes(
            passerelle="_mqttagentbus",
            connecteur="_mqttconnecteur",
            inscription="_mqttinscription",
            mosquitto="_mosquitto",
        )
    return PlanComptes(
        passerelle="mqtt-agent-bus",
        connecteur="mqtt-connecteur",
        inscription="mqtt-inscription",
        mosquitto="mosquitto",
    )


def _chown_noop(_chemin: Path, _user: str, _groupe: str | None = None) -> None:
    return


def appliquer_droits_services(
    *,
    etc_base: Path,
    var_base: Path,
    partage_dir: Path | None,
    comptes: PlanComptes,
    chown_fn: Callable[[Path, str, str | None], None] = _chown_noop,
) -> None:
    """Pose 0700 sur chaque service, 0600 sur ses clés/configs et 0750/0640 sur le dépôt partagé."""
    roles = {
        "passerelle": comptes.passerelle,
        "connecteur": comptes.connecteur,
        "inscription": comptes.inscription,
        "mosquitto": comptes.mosquitto,
    }
    for role, compte in roles.items():
        dossier_etc = etc_base / role
        if dossier_etc.is_dir():
            os.chmod(dossier_etc, 0o700)
            chown_fn(dossier_etc, compte, compte)
            for fichier in dossier_etc.iterdir():
                if fichier.is_file() and not fichier.is_symlink():
                    mode = 0o600 if fichier.suffix in (".cle", ".key", ".json") else 0o644
                    os.chmod(fichier, mode)
                    chown_fn(fichier, compte, compte)

        dossier_var = var_base / role
        dossier_var.mkdir(parents=True, exist_ok=True)
        os.chmod(dossier_var, 0o700)
        chown_fn(dossier_var, compte, compte)

    if partage_dir is not None and partage_dir.is_dir():
        os.chmod(partage_dir, 0o750)
        chown_fn(partage_dir, comptes.passerelle, comptes.inscription)
        doc = partage_dir / "documents.json"
        if doc.is_file() and not doc.is_symlink():
            os.chmod(doc, 0o640)
            chown_fn(doc, comptes.passerelle, comptes.inscription)


def nettoyer_transport(dossier: Path, *, demander: Callable[[str], str]) -> bool:
    """N'efface le dossier de transport qu'après un « oui » explicite."""
    if not dossier.exists():
        return False
    reponse = demander(f"Tapez « oui » pour effacer le dossier temporaire {dossier.name} : ").strip()
    if reponse != "oui":
        return False
    shutil.rmtree(dossier)
    return True
