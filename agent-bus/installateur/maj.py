"""Mise à jour par venv neuf + lien symbolique « courant », et retour arrière sans perte."""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable, Iterable

from .fs_sur import (
    ErreurFsSur,
    copier_arbre_sur,
    ecrire_fichier_sur,
    ouvrir_dossier_sur,
    ouvrir_fichier_sur,
    sauver_sqlite_sur,
    uids_services_admis,
)


class ErreurMaj(Exception):
    """Refus ou échec lors d'une mise à jour ou d'un retour arrière."""


def _fchown_reel(fd: int, uid: int, gid: int) -> None:
    if os.geteuid() == 0:
        os.fchown(fd, uid, gid)


def _basculer_lien_atomique(base_dir: Path, lien_nom: str, cible: Path, *, uids_admis: frozenset[int]) -> None:
    dfd = ouvrir_dossier_sur(base_dir, uids_admis=uids_admis)
    tmp_lien = f".{lien_nom}.tmp.{os.getpid()}"
    try:
        os.symlink(str(cible), tmp_lien, dir_fd=dfd)
        os.replace(tmp_lien, lien_nom, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    except BaseException:
        try:
            os.unlink(tmp_lien, dir_fd=dfd)
        except OSError:
            pass
        raise
    finally:
        os.close(dfd)


def _lire_texte_sur(chemin: Path, *, uids_admis: frozenset[int]) -> str:
    dfd = ouvrir_dossier_sur(chemin.parent, uids_admis=uids_admis)
    try:
        ffd, _ = ouvrir_fichier_sur(dfd, chemin.name, uids_admis=uids_admis)
        try:
            blocs: list[bytes] = []
            while True:
                chunk = os.read(ffd, 65536)
                if not chunk:
                    break
                blocs.append(chunk)
            return b"".join(blocs).decode("utf-8")
        finally:
            os.close(ffd)
    finally:
        os.close(dfd)


def sauvegarder_avant_maj(
    *,
    venv_base: Path,
    etc_dir: Path,
    var_dir: Path,
    unites_dir: Path,
    backups_dir: Path,
    uids_admis: frozenset[int] | None = None,
    stat_proprio_defaut: tuple[int, int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
    apres_archive_hook: Callable[[Path], None] | None = None,
) -> Path:
    """Sauvegarde le lien venv actif, configs, unités et bases SQLite avant bascule."""
    admis = uids_admis if uids_admis is not None else uids_services_admis()
    try:
        broot_fd = ouvrir_dossier_sur(backups_dir, creer=True, uids_admis=admis)
    except ErreurFsSur as exc:
        raise ErreurMaj(str(exc)) from exc

    horodatage = time.strftime("%Y%m%d-%H%M%S")
    bdir_nom = f"install-{horodatage}-{os.getpid()}"
    compteur = 0
    while os.path.lexists(backups_dir / bdir_nom):
        compteur += 1
        bdir_nom = f"install-{horodatage}-{os.getpid()}-{compteur}"
    bdir = backups_dir / bdir_nom

    try:
        bdir_fd = ouvrir_dossier_sur(bdir, creer=True, uids_admis=admis)
        try:
            courant = venv_base / "courant"
            if courant.is_symlink():
                cible_actuelle = str(courant.resolve())
                ecrire_fichier_sur(bdir_fd, "prev_venv", (cible_actuelle + "\n").encode("utf-8"), mode=0o600, uids_admis=admis)

            if etc_dir.exists():
                copier_arbre_sur(etc_dir, bdir / "etc", uids_admis=admis, stat_proprio_defaut=stat_proprio_defaut, fchown_fn=fchown_fn)
            if unites_dir.exists():
                copier_arbre_sur(unites_dir, bdir / "unites", uids_admis=admis, stat_proprio_defaut=stat_proprio_defaut, fchown_fn=fchown_fn)

            if var_dir.exists():
                vfd = ouvrir_dossier_sur(var_dir, uids_admis=admis)
                os.close(vfd)
                db_dst_fd = ouvrir_dossier_sur(bdir / "bases", creer=True, uids_admis=admis)
                os.close(db_dst_fd)
                for db in sorted(var_dir.rglob("*.db")):
                    if db.is_symlink():
                        raise ErreurMaj(f"Lien symbolique refusé sur une base : {db}")
                    rel = db.relative_to(var_dir)
                    sauver_sqlite_sur(db, bdir / "bases" / rel, uids_admis=admis, fchown_fn=fchown_fn)

            if apres_archive_hook is not None:
                apres_archive_hook(bdir)
        finally:
            os.close(bdir_fd)

        ecrire_fichier_sur(broot_fd, "latest", (str(bdir) + "\n").encode("utf-8"), mode=0o600, uids_admis=admis)
    except ErreurFsSur as exc:
        raise ErreurMaj(str(exc)) from exc
    except OSError as exc:
        raise ErreurMaj(f"Échec d'écriture de la sauvegarde : {exc.strerror}") from exc
    finally:
        os.close(broot_fd)
    return bdir


def _controler_services(
    *,
    init: str,
    action: str,
    roles: Iterable[str],
    unites_dir: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    if init == "aucun":
        return
    if init == "systemd":
        if action in ("restart", "start"):
            runner(["systemctl", "daemon-reload"], capture_output=True, text=True, check=False)
        for role in roles:
            unite = f"mqtt-agent-bus-{role}.service"
            res = runner(["systemctl", action, unite], capture_output=True, text=True, check=False)
            if res.returncode != 0 and action != "stop":
                raise ErreurMaj(f"systemctl {action} {unite} a échoué : {res.stderr.strip()}")
    elif init == "launchd":
        for role in roles:
            plist = unites_dir / f"mqtt-agent-bus.{role}.plist"
            runner(["launchctl", "bootout", "system", str(plist)], capture_output=True, text=True, check=False)
            if action != "stop":
                res = runner(["launchctl", "bootstrap", "system", str(plist)], capture_output=True, text=True, check=False)
                if res.returncode != 0:
                    raise ErreurMaj(f"launchctl bootstrap {plist.name} a échoué : {res.stderr.strip()}")


def mettre_a_jour(
    *,
    init: str,
    venv_base: Path,
    version_cible: str,
    preparer_venv_neuf: Callable[[Path], None],
    etc_dir: Path,
    var_dir: Path,
    unites_dir: Path,
    backups_dir: Path,
    roles: Iterable[str],
    uids_admis: frozenset[int] | None = None,
    stat_proprio_defaut: tuple[int, int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path:
    """Prépare un venv-<version> neuf, vérifie avec LUI, puis bascule le lien « courant »."""
    nouveau_venv = venv_base / f"venv-{version_cible}"
    if os.path.lexists(nouveau_venv):
        raise ErreurMaj(f"La version {version_cible} existe déjà ({nouveau_venv}) : utilisez un nouveau numéro de version.")
    admis = uids_admis if uids_admis is not None else uids_services_admis()
    roles_tuple = tuple(roles)
    bdir = sauvegarder_avant_maj(
        venv_base=venv_base,
        etc_dir=etc_dir,
        var_dir=var_dir,
        unites_dir=unites_dir,
        backups_dir=backups_dir,
        uids_admis=admis,
        stat_proprio_defaut=stat_proprio_defaut,
        fchown_fn=fchown_fn,
    )

    nouveau_venv = venv_base / f"venv-{version_cible}"
    preparer_venv_neuf(nouveau_venv)
    binaire_neuf = nouveau_venv / "bin" / "mqtt-agent-bus"

    for role in roles_tuple:
        if role in ("passerelle", "connecteur", "inscription"):
            cfg = etc_dir / role / f"{role}.json"
            res = runner([str(binaire_neuf), role, "--fichier", str(cfg), "--verifier"], capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise ErreurMaj(f"Pré-vérification refusée sur {nouveau_venv.name} pour {role} ; rien n'a changé.")

    try:
        _basculer_lien_atomique(venv_base, "courant", nouveau_venv, uids_admis=admis)
    except ErreurFsSur as exc:
        raise ErreurMaj(str(exc)) from exc

    _controler_services(init=init, action="restart", roles=roles_tuple, unites_dir=unites_dir, runner=runner)
    return bdir


def retour_arriere(
    *,
    init: str,
    venv_base: Path,
    etc_dir: Path,
    var_dir: Path,
    unites_dir: Path,
    backups_dir: Path,
    roles: Iterable[str],
    uids_admis: frozenset[int] | None = None,
    stat_proprio_defaut: tuple[int, int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path:
    """Rebascule « courant » sur l'ancien venv, restaure configs/unités et garde les bases SQLite."""
    admis = uids_admis if uids_admis is not None else uids_services_admis()
    try:
        fd = ouvrir_dossier_sur(backups_dir, uids_admis=admis)
        os.close(fd)
        latest = backups_dir / "latest"
        if not os.path.lexists(latest):
            raise ErreurMaj(f"Aucune sauvegarde trouvée dans {backups_dir}")
        bdir = Path(_lire_texte_sur(latest, uids_admis=admis).strip())
        bfd = ouvrir_dossier_sur(bdir, uids_admis=admis)
        os.close(bfd)
    except ErreurFsSur as exc:
        raise ErreurMaj(str(exc)) from exc

    roles_tuple = tuple(roles)
    _controler_services(init=init, action="stop", roles=roles_tuple, unites_dir=unites_dir, runner=runner)

    courant = venv_base / "courant"
    prev_venv_txt = bdir / "prev_venv"
    if prev_venv_txt.is_file():
        ancien_venv = Path(_lire_texte_sur(prev_venv_txt, uids_admis=admis).strip())
        archive_ref = bdir / "rolled-back-current"
        afd = ouvrir_dossier_sur(archive_ref, creer=True, uids_admis=admis)
        try:
            if courant.is_symlink():
                ecrire_fichier_sur(afd, "venv_cible", (str(courant.resolve()) + "\n").encode("utf-8"), mode=0o600, uids_admis=admis)
        finally:
            os.close(afd)
        _basculer_lien_atomique(venv_base, "courant", ancien_venv, uids_admis=admis)

    try:
        if (bdir / "etc").is_dir():
            copier_arbre_sur(bdir / "etc", etc_dir, uids_admis=admis, stat_proprio_defaut=stat_proprio_defaut, fchown_fn=fchown_fn)
        if (bdir / "unites").is_dir():
            copier_arbre_sur(bdir / "unites", unites_dir, uids_admis=admis, stat_proprio_defaut=stat_proprio_defaut, fchown_fn=fchown_fn)
    except ErreurFsSur as exc:
        raise ErreurMaj(str(exc)) from exc

    binaire_courant = venv_base / "courant" / "bin" / "mqtt-agent-bus"
    for role in roles_tuple:
        if role in ("passerelle", "connecteur", "inscription"):
            cfg = etc_dir / role / f"{role}.json"
            res = runner([str(binaire_courant), role, "--fichier", str(cfg), "--verifier"], capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise ErreurMaj(f"Vérification après retour arrière échouée pour {role}")

    _controler_services(init=init, action="start", roles=roles_tuple, unites_dir=unites_dir, runner=runner)
    return bdir
