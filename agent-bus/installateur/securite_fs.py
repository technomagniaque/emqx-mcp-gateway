"""Comptes séparés par service, pose des droits par descripteurs et nettoyage sur « oui »."""
from __future__ import annotations

import grp
import os
import pwd
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .fs_sur import (
    ErreurFsSur,
    ouvrir_dossier_sur,
    ouvrir_fichier_sur,
    ouvrir_sous_dossier_sur,
    uids_services_admis,
)


class ErreurSecuriteFs(Exception):
    """Compte manquant, lien symbolique interdit ou droits insuffisants."""


@dataclass(frozen=True)
class PlanComptes:
    """Un compte dédié par rôle pour isoler les clés entre services."""

    passerelle: str
    connecteur: str
    inscription: str
    mosquitto: str
    groupe_partage: str = "mqtt-agent-bus-partage"


def comptes_pour_os(os_nom: str) -> PlanComptes:
    if os_nom == "darwin":
        return PlanComptes(
            passerelle="_mqttagentbus",
            connecteur="_mqttconnecteur",
            inscription="_mqttinscription",
            mosquitto="_mosquitto",
            groupe_partage="_mqttpartage",
        )
    return PlanComptes(
        passerelle="mqtt-agent-bus",
        connecteur="mqtt-connecteur",
        inscription="mqtt-agent-bus-inscription",
        mosquitto="mosquitto",
        groupe_partage="mqtt-agent-bus-partage",
    )


def resoudre_compte_reel(nom: str) -> tuple[int, int]:
    """Résout (uid, gid) d'un compte système ; échoue clairement s'il manque."""
    try:
        ent = pwd.getpwnam(nom)
    except KeyError as exc:
        raise ErreurSecuriteFs(f"Compte système manquant : {nom}. Créez-le avant de poser les droits.") from exc
    return ent.pw_uid, ent.pw_gid


def resoudre_groupe_reel(nom: str) -> int:
    """Résout le gid d'un groupe système ; échoue clairement s'il manque."""
    try:
        return grp.getgrnam(nom).gr_gid
    except KeyError as exc:
        raise ErreurSecuriteFs(f"Groupe système manquant : {nom}. Créez-le avant de poser les droits.") from exc


def fchown_reel(fd: int, uid: int, gid: int) -> None:
    """Change le propriétaire par descripteur ; exige root si la cible diffère du compte courant."""
    if os.geteuid() == 0:
        os.fchown(fd, uid, gid)
    elif (uid, gid) != (os.geteuid(), os.getegid()):
        raise ErreurSecuriteFs("Droits administrateur (root) requis pour attribuer les fichiers aux comptes des services.")


def _parcourir_fd(
    dfd: int,
    *,
    uid: int,
    gid: int,
    uids_admis: frozenset[int],
    fchown_fn: Callable[[int, int, int], None],
) -> None:
    os.fchmod(dfd, 0o700)
    fchown_fn(dfd, uid, gid)
    for nom in sorted(os.listdir(dfd)):
        try:
            st = os.lstat(nom, dir_fd=dfd)
        except OSError as exc:
            raise ErreurSecuriteFs(f"Accès impossible à {nom} : {exc.strerror}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ErreurSecuriteFs(f"Lien symbolique refusé dans le dossier de service : {nom}")
        if stat.S_ISDIR(st.st_mode):
            sous_fd = ouvrir_sous_dossier_sur(dfd, nom, uids_admis=uids_admis)
            try:
                _parcourir_fd(sous_fd, uid=uid, gid=gid, uids_admis=uids_admis, fchown_fn=fchown_fn)
            finally:
                os.close(sous_fd)
        else:
            ffd, _ = ouvrir_fichier_sur(dfd, nom, uids_admis=uids_admis)
            try:
                mode = 0o600 if Path(nom).suffix in (".cle", ".key", ".json", ".db") else 0o644
                os.fchmod(ffd, mode)
                fchown_fn(ffd, uid, gid)
            finally:
                os.close(ffd)


def _appliquer_sur_dossier(
    dossier: Path,
    *,
    uid: int,
    gid: int,
    uids_admis: frozenset[int],
    fchown_fn: Callable[[int, int, int], None],
    creer: bool = False,
) -> None:
    dfd = ouvrir_dossier_sur(
        dossier,
        creer=creer,
        uids_admis=uids_admis,
        mode_creation=0o700,
        proprietaire=(uid, gid),
        fchown_fn=fchown_fn,
    )
    try:
        _parcourir_fd(dfd, uid=uid, gid=gid, uids_admis=uids_admis, fchown_fn=fchown_fn)
    finally:
        os.close(dfd)


def appliquer_droits_services(
    *,
    etc_base: Path,
    var_base: Path,
    partage_dir: Path | None,
    comptes: PlanComptes,
    resoudre_compte: Callable[[str], tuple[int, int]] = resoudre_compte_reel,
    resoudre_groupe: Callable[[str], int] = resoudre_groupe_reel,
    fchown_fn: Callable[[int, int, int], None] = fchown_reel,
    uids_admis: frozenset[int] | None = None,
) -> None:
    """Pose 0700/0600 (récursif sans symlink) et le dossier commun 3770 par descripteurs."""
    ids_roles: dict[str, tuple[int, int]] = {
        "passerelle": resoudre_compte(comptes.passerelle),
        "mosquitto": resoudre_compte(comptes.mosquitto),
    }
    if os.path.lexists(etc_base / "connecteur"):
        ids_roles["connecteur"] = resoudre_compte(comptes.connecteur)
    if os.path.lexists(etc_base / "inscription") or partage_dir is not None:
        ids_roles["inscription"] = resoudre_compte(comptes.inscription)
    admis = (
        uids_admis
        if uids_admis is not None
        else frozenset({*uids_services_admis(), *(u for u, _ in ids_roles.values())})
    )

    try:
        etc_fd = ouvrir_dossier_sur(etc_base, uids_admis=admis)
        try:
            entrees_etc = sorted(os.listdir(etc_fd))
        finally:
            os.close(etc_fd)

        for nom_dir in entrees_etc:
            if nom_dir in ("passerelle", "connecteur", "inscription"):
                uid, gid = ids_roles[nom_dir]
            elif nom_dir == "mosquitto" or nom_dir.startswith("mosquitto-"):
                uid, gid = ids_roles["mosquitto"]
            else:
                continue
            _appliquer_sur_dossier(
                etc_base / nom_dir,
                uid=uid,
                gid=gid,
                uids_admis=admis,
                fchown_fn=fchown_fn,
                creer=False,
            )

        var_base.parent.mkdir(parents=True, exist_ok=True)
        vbase_fd = ouvrir_dossier_sur(var_base, creer=True, uids_admis=admis, mode_creation=0o755)
        os.close(vbase_fd)
        for role, (uid, gid) in ids_roles.items():
            _appliquer_sur_dossier(
                var_base / role,
                uid=uid,
                gid=gid,
                uids_admis=admis,
                fchown_fn=fchown_fn,
                creer=True,
            )

        if partage_dir is not None and os.path.lexists(partage_dir):
            gid_partage = resoudre_groupe(comptes.groupe_partage)
            uid_p, _ = ids_roles["passerelle"]
            uid_i, _ = ids_roles["inscription"]
            uid_m, _ = ids_roles["mosquitto"]
            auteurs_partage = {
                "documents.json": uid_p,
                "ac-appareils.pem": uid_p,
                "telephones.crl": uid_i,
                "telephones.posee.crl": uid_m,
                "revoques.crl": uid_m,
            }
            pfd = ouvrir_dossier_sur(partage_dir, uids_admis=admis, autoriser_groupe_ecriture=True)
            try:
                os.fchmod(pfd, 0o3770)
                uid_root = 0 if fchown_fn is not fchown_reel or os.geteuid() == 0 else os.geteuid()
                fchown_fn(pfd, uid_root, gid_partage)
                for nom in sorted(os.listdir(pfd)):
                    ffd, _ = ouvrir_fichier_sur(pfd, nom, uids_admis=admis)
                    try:
                        os.fchmod(ffd, 0o640)
                        fchown_fn(ffd, auteurs_partage.get(nom, uid_p), gid_partage)
                    finally:
                        os.close(ffd)
            finally:
                os.close(pfd)
    except ErreurFsSur as exc:
        raise ErreurSecuriteFs(str(exc)) from exc


def nettoyer_transport(dossier: Path, *, demander: Callable[[str], str]) -> bool:
    """N'efface le dossier de transport qu'après un « oui » explicite."""
    if not dossier.exists():
        return False
    reponse = demander(f"Tapez « oui » pour effacer le dossier temporaire {dossier.name} : ").strip()
    if reponse != "oui":
        return False
    shutil.rmtree(dossier)
    return True
