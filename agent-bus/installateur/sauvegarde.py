"""Sauvegarde à chaud (SQLite backup, clés à part) et restauration avec marqueur reprise_requise."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from .fs_sur import (
    ErreurFsSur,
    ecrire_fichier_sur,
    ouvrir_dossier_sur,
    ouvrir_fichier_sur,
    sauver_sqlite_sur,
    uids_services_admis,
)
from .garde import ErreurGarde, verifier_absence_cles_hors_ligne


class ErreurSauvegarde(Exception):
    """Échec ou refus de sécurité lors d'une sauvegarde ou restauration."""


def _fchown_reel(fd: int, uid: int, gid: int) -> None:
    if os.geteuid() == 0:
        os.fchown(fd, uid, gid)


def _verifier_integrite_sqlite(db: Path, *, uids_admis: frozenset[int]) -> os.stat_result:
    try:
        dfd = ouvrir_dossier_sur(db.parent, uids_admis=uids_admis)
        try:
            ffd, st = ouvrir_fichier_sur(dfd, db.name, uids_admis=uids_admis)
            os.close(ffd)
        finally:
            os.close(dfd)
    except ErreurFsSur as exc:
        raise ErreurSauvegarde(str(exc)) from exc

    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            res = conn.execute("PRAGMA integrity_check").fetchone()
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        raise ErreurSauvegarde(f"Base SQLite corrompue ou illisible ({db.name}) : {exc}") from exc
    if not res or res[0] != "ok":
        raise ErreurSauvegarde(f"Échec du contrôle d'intégrité SQLite sur {db.name}")
    return st


def sauvegarder_etat(
    *,
    etc_dir: Path,
    var_dir: Path,
    destination: Path,
    uids_admis: frozenset[int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
    hook_ecriture: Callable[[Path], None] | None = None,
) -> Path:
    """Sauvegarde les bases (SQLite backup) et configs publiques hors clés privées."""
    admis = uids_admis if uids_admis is not None else uids_services_admis()
    try:
        for d in (etc_dir, var_dir, destination):
            fd = ouvrir_dossier_sur(d, uids_admis=admis)
            os.close(fd)
    except ErreurFsSur as exc:
        raise ErreurSauvegarde(str(exc)) from exc

    try:
        verifier_absence_cles_hors_ligne(destination)
    except ErreurGarde as exc:
        raise ErreurSauvegarde(
            "Le dossier de sauvegarde contient des clés hors ligne : utilisez un autre support."
        ) from exc

    horodatage = time.strftime("%Y%m%d-%H%M%S")
    final = destination / f"sauvegarde-{horodatage}-{os.getpid()}"
    compteur = 0
    while os.path.lexists(final):
        compteur += 1
        final = destination / f"sauvegarde-{horodatage}-{os.getpid()}-{compteur}"

    temporaire = Path(tempfile.mkdtemp(prefix=f".encours-{os.getpid()}-", dir=destination))
    os.chmod(temporaire, 0o700)
    try:
        bases_dst = temporaire / "bases"
        bases_dst.mkdir(mode=0o700)
        for db in sorted(var_dir.rglob("*.db")):
            if db.is_symlink():
                raise ErreurSauvegarde(f"Lien symbolique refusé sur une base : {db}")
            rel = db.relative_to(var_dir)
            sauver_sqlite_sur(db, bases_dst / rel, uids_admis=admis, fchown_fn=fchown_fn)

        etc_dst = temporaire / "etc"
        etc_dst_fd = ouvrir_dossier_sur(etc_dst, creer=True, uids_admis=admis)
        try:
            for ici, sous, noms in os.walk(etc_dir, followlinks=False):
                rel_dir = Path(ici).relative_to(etc_dir)
                src_dir_fd = ouvrir_dossier_sur(Path(ici), uids_admis=admis)
                try:
                    for s in list(sous):
                        if (Path(ici) / s).is_symlink():
                            raise ErreurSauvegarde(f"Lien symbolique refusé : {Path(ici) / s}")
                    if rel_dir != Path("."):
                        dst_sub_fd = ouvrir_dossier_sur(etc_dst / rel_dir, creer=True, uids_admis=admis)
                        os.close(dst_sub_fd)
                    for nom in sorted(noms):
                        fp = Path(ici) / nom
                        if fp.suffix in (".cle", ".key"):
                            continue
                        ffd, st = ouvrir_fichier_sur(src_dir_fd, nom, uids_admis=admis)
                        try:
                            blocs: list[bytes] = []
                            while True:
                                chunk = os.read(ffd, 65536)
                                if not chunk:
                                    break
                                blocs.append(chunk)
                        finally:
                            os.close(ffd)
                        rel_file = nom if rel_dir == Path(".") else f"{rel_dir}/{nom}"
                        ecrire_fichier_sur(
                            etc_dst_fd,
                            rel_file,
                            b"".join(blocs),
                            mode=st.st_mode & 0o777,
                            uid=st.st_uid,
                            gid=st.st_gid,
                            uids_admis=admis,
                            fchown_fn=fchown_fn,
                        )
                finally:
                    os.close(src_dir_fd)
        finally:
            os.close(etc_dst_fd)

        if hook_ecriture is not None:
            hook_ecriture(temporaire)

        os.rename(temporaire, final)
    except BaseException as exc:
        shutil.rmtree(temporaire, ignore_errors=True)
        if isinstance(exc, ErreurSauvegarde):
            raise
        if isinstance(exc, ErreurFsSur):
            raise ErreurSauvegarde(str(exc)) from exc
        if isinstance(exc, OSError):
            raise ErreurSauvegarde(f"Échec d'écriture de la sauvegarde : {exc.strerror}") from exc
        raise
    return final


def restaurer_etat(
    *,
    archive: Path,
    var_dir: Path,
    init: str = "aucun",
    roles: Iterable[str] = ("passerelle", "connecteur", "inscription"),
    uids_admis: frozenset[int] | None = None,
    proprietaire_cible: tuple[int, int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
    hook_apres_marqueur: Callable[[Path, Path], None] | None = None,
    hook_etape: Callable[[str, Path, Path], None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[Path]:
    """Vérifie l'archive, pose et synchronise reprise_requise, range l'ancienne base par dir_fd, puis pose la nouvelle."""
    admis = uids_admis if uids_admis is not None else uids_services_admis()
    try:
        for d in (archive, var_dir, archive / "bases"):
            fd = ouvrir_dossier_sur(d, uids_admis=admis)
            os.close(fd)
    except ErreurFsSur as exc:
        raise ErreurSauvegarde(str(exc)) from exc

    bases_src = archive / "bases"
    liste_bases = sorted(bases_src.rglob("*.db"))
    if not liste_bases:
        raise ErreurSauvegarde(f"Aucune base SQLite trouvée dans {archive}")
    stats_bases = {db: _verifier_integrite_sqlite(db, uids_admis=admis) for db in liste_bases}

    if init == "systemd":
        for role in roles:
            runner(["systemctl", "stop", f"mqtt-agent-bus-{role}.service"], capture_output=True, text=True, check=False)
    elif init == "launchd":
        for role in roles:
            runner(["launchctl", "bootout", "system", f"/Library/LaunchDaemons/mqtt-agent-bus.{role}.plist"], capture_output=True, text=True, check=False)

    repli = var_dir / f"avant-restauration-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    repli_fd = ouvrir_dossier_sur(repli, creer=True, uids_admis=admis)
    os.close(repli_fd)

    marqueurs: list[Path] = []
    for db_src in liste_bases:
        rel = db_src.relative_to(bases_src)
        cible = var_dir / rel
        src_st = stats_bases[db_src]
        uid_cible, gid_cible = proprietaire_cible if proprietaire_cible else (src_st.st_uid, src_st.st_gid)

        cible_parent_fd = ouvrir_dossier_sur(
            cible.parent,
            creer=True,
            uids_admis=admis,
            proprietaire=(uid_cible, gid_cible),
            fchown_fn=fchown_fn,
        )
        try:
            # 1. Poser et synchroniser D'ABORD le marqueur reprise_requise
            marqueur_nom = f"{cible.name}.reprise_requise"
            marqueur_txt = (
                json.dumps(
                    {
                        "v": 1,
                        "raison": "restauration",
                        "restaure_a": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")
            ecrire_fichier_sur(
                cible_parent_fd,
                marqueur_nom,
                marqueur_txt,
                mode=0o600,
                uid=uid_cible,
                gid=gid_cible,
                uids_admis=admis,
                fchown_fn=fchown_fn,
            )
            marqueur = cible.with_name(marqueur_nom)
            marqueurs.append(marqueur)
            if hook_etape is not None:
                hook_etape("marqueur", marqueur, cible)

            # 2. Ranger ensuite l'ancienne base et ses fichiers WAL/SHM par dir_fd (sans suivre de symlink)
            for ext in ("", "-wal", "-shm"):
                nom_ex = cible.name + ext
                try:
                    st_ex = os.lstat(nom_ex, dir_fd=cible_parent_fd)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st_ex.st_mode):
                    raise ErreurSauvegarde(f"Lien symbolique refusé sur {cible.parent / nom_ex}")
                dest_repli = repli / rel.parent
                dest_repli_fd = ouvrir_dossier_sur(dest_repli, creer=True, uids_admis=admis)
                try:
                    os.replace(nom_ex, nom_ex, src_dir_fd=cible_parent_fd, dst_dir_fd=dest_repli_fd)
                    os.fsync(cible_parent_fd)
                    os.fsync(dest_repli_fd)
                finally:
                    os.close(dest_repli_fd)

            if hook_apres_marqueur is not None:
                hook_apres_marqueur(marqueur, cible)
            if hook_etape is not None:
                hook_etape("rangement", marqueur, cible)

            # 3. Lire la base source par descripteur sûr et poser la base EN DERNIER
            src_parent_fd = ouvrir_dossier_sur(db_src.parent, uids_admis=admis)
            try:
                ffd, _ = ouvrir_fichier_sur(src_parent_fd, db_src.name, uids_admis=admis)
                try:
                    blocs: list[bytes] = []
                    while True:
                        chunk = os.read(ffd, 65536)
                        if not chunk:
                            break
                        blocs.append(chunk)
                finally:
                    os.close(ffd)
            finally:
                os.close(src_parent_fd)

            ecrire_fichier_sur(
                cible_parent_fd,
                cible.name,
                b"".join(blocs),
                mode=0o600,
                uid=uid_cible,
                gid=gid_cible,
                uids_admis=admis,
                fchown_fn=fchown_fn,
            )
            if hook_etape is not None:
                hook_etape("base", marqueur, cible)
        except ErreurFsSur as exc:
            raise ErreurSauvegarde(str(exc)) from exc
        finally:
            os.close(cible_parent_fd)
    return marqueurs
