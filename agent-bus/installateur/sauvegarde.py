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

from .garde import ErreurGarde, verifier_absence_cles_hors_ligne


class ErreurSauvegarde(Exception):
    """Échec ou refus de sécurité lors d'une sauvegarde ou restauration."""


def _exiger_dossier_sur(chemin: Path) -> None:
    if not os.path.lexists(chemin):
        raise ErreurSauvegarde(f"Dossier introuvable : {chemin}")
    st = chemin.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise ErreurSauvegarde(f"Lien symbolique refusé : {chemin}")
    if not stat.S_ISDIR(st.st_mode):
        raise ErreurSauvegarde(f"Un dossier était attendu : {chemin}")
    if st.st_uid not in (0, os.geteuid()):
        raise ErreurSauvegarde(f"Dossier détenu par un autre compte : {chemin}")
    if st.st_mode & 0o022:
        raise ErreurSauvegarde(f"Dossier modifiable par un autre compte : {chemin}")


def _exiger_fichier_sur(chemin: Path) -> None:
    st = chemin.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise ErreurSauvegarde(f"Lien symbolique refusé : {chemin}")
    if not stat.S_ISREG(st.st_mode):
        raise ErreurSauvegarde(f"Fichier ordinaire attendu : {chemin}")
    if st.st_uid not in (0, os.geteuid()):
        raise ErreurSauvegarde(f"Fichier détenu par un autre compte : {chemin}")
    if st.st_mode & 0o022:
        raise ErreurSauvegarde(f"Fichier modifiable par un autre compte : {chemin}")


def _sauver_base_wal(src: Path, dst: Path) -> None:
    _exiger_fichier_sur(src)
    os.close(os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    source = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    cible = sqlite3.connect(str(dst))
    try:
        source.backup(cible)
    finally:
        cible.close()
        source.close()


def _verifier_integrite_sqlite(db: Path) -> None:
    _exiger_fichier_sur(db)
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


def _ecrire_marqueur_reprise(db_cible: Path) -> Path:
    marqueur = db_cible.with_name(db_cible.name + ".reprise_requise")
    contenu = json.dumps(
        {
            "v": 1,
            "raison": "restauration",
            "restaure_a": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
        ensure_ascii=False,
    ) + "\n"
    fd, tmp_nom = tempfile.mkstemp(dir=db_cible.parent, prefix=f".{marqueur.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(contenu)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_nom, marqueur)
    except BaseException:
        Path(tmp_nom).unlink(missing_ok=True)
        raise
    return marqueur


def sauvegarder_etat(
    *,
    etc_dir: Path,
    var_dir: Path,
    destination: Path,
    hook_ecriture: Callable[[Path], None] | None = None,
) -> Path:
    """Sauvegarde les bases (SQLite backup) et configs publiques hors clés privées."""
    _exiger_dossier_sur(etc_dir)
    _exiger_dossier_sur(var_dir)
    _exiger_dossier_sur(destination)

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
        # 1. Bases SQLite à chaud (jamais par copie de fichier)
        bases_dst = temporaire / "bases"
        bases_dst.mkdir(mode=0o700)
        for db in sorted(var_dir.rglob("*.db")):
            if db.is_symlink():
                raise ErreurSauvegarde(f"Lien symbolique refusé sur une base : {db}")
            rel = db.relative_to(var_dir)
            (bases_dst / rel.parent).mkdir(mode=0o700, parents=True, exist_ok=True)
            _sauver_base_wal(db, bases_dst / rel)

        # 2. Configurations publiques (jamais les clés privées .cle / .key en clair)
        etc_dst = temporaire / "etc"
        etc_dst.mkdir(mode=0o700)
        for ici, sous, noms in os.walk(etc_dir, followlinks=False):
            rel_dir = Path(ici).relative_to(etc_dir)
            (etc_dst / rel_dir).mkdir(mode=0o700, exist_ok=True)
            for s in list(sous):
                if (Path(ici) / s).is_symlink():
                    raise ErreurSauvegarde(f"Lien symbolique refusé : {Path(ici) / s}")
            for nom in sorted(noms):
                fp = Path(ici) / nom
                _exiger_fichier_sur(fp)
                if fp.suffix in (".cle", ".key"):
                    continue
                cible = etc_dst / rel_dir / nom
                shutil.copyfile(fp, cible)
                os.chmod(cible, 0o600)

        if hook_ecriture is not None:
            hook_ecriture(temporaire)

        os.rename(temporaire, final)
    except BaseException as exc:
        shutil.rmtree(temporaire, ignore_errors=True)
        if isinstance(exc, ErreurSauvegarde):
            raise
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
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[Path]:
    """Vérifie l'archive, archive l'état courant, pose les bases et écrit reprise_requise."""
    _exiger_dossier_sur(archive)
    _exiger_dossier_sur(var_dir)

    bases_src = archive / "bases"
    _exiger_dossier_sur(bases_src)
    liste_bases = sorted(bases_src.rglob("*.db"))
    if not liste_bases:
        raise ErreurSauvegarde(f"Aucune base SQLite trouvée dans {archive}")
    for db in liste_bases:
        _verifier_integrite_sqlite(db)

    if init == "systemd":
        for role in roles:
            runner(["systemctl", "stop", f"mqtt-agent-bus-{role}.service"], capture_output=True, text=True, check=False)
    elif init == "launchd":
        for role in roles:
            runner(["launchctl", "bootout", "system", f"/Library/LaunchDaemons/mqtt-agent-bus.{role}.plist"], capture_output=True, text=True, check=False)

    repli = var_dir / f"avant-restauration-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    repli.mkdir(mode=0o700)

    marqueurs: list[Path] = []
    for db_src in liste_bases:
        rel = db_src.relative_to(bases_src)
        cible = var_dir / rel
        cible.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        for ext in ("", "-wal", "-shm"):
            existant = cible.with_name(cible.name + ext)
            if os.path.lexists(existant):
                dest_repli = repli / rel.parent
                dest_repli.mkdir(mode=0o700, parents=True, exist_ok=True)
                shutil.move(str(existant), str(dest_repli / existant.name))

        fd, tmp_nom = tempfile.mkstemp(dir=cible.parent, prefix=f".{cible.name}.")
        try:
            with os.fdopen(fd, "wb") as dst_f, db_src.open("rb") as src_f:
                os.fchmod(dst_f.fileno(), 0o600)
                shutil.copyfileobj(src_f, dst_f)
                dst_f.flush()
                os.fsync(dst_f.fileno())
            os.replace(tmp_nom, cible)
        except BaseException:
            Path(tmp_nom).unlink(missing_ok=True)
            raise
        marqueurs.append(_ecrire_marqueur_reprise(cible))
    return marqueurs
