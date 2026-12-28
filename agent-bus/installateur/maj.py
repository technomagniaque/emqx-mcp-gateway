"""Mise à jour idempotente, sauvegarde préalable et retour arrière sans suppression."""
from __future__ import annotations

import os
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Callable, Iterable


class ErreurMaj(Exception):
    """Refus ou échec lors d'une mise à jour ou d'un retour arrière."""


def _exiger_dossier_sur(chemin: Path, *, creer: bool = False) -> None:
    if os.path.lexists(chemin):
        st = chemin.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise ErreurMaj(f"Lien symbolique refusé : {chemin}")
        if not stat.S_ISDIR(st.st_mode):
            raise ErreurMaj(f"Un dossier était attendu : {chemin}")
        if st.st_uid not in (0, os.geteuid()):
            raise ErreurMaj(f"Dossier détenu par un autre compte : {chemin}")
        if st.st_mode & 0o022:
            raise ErreurMaj(f"Dossier modifiable par d'autres comptes (droits trop larges) : {chemin}")
    elif creer:
        chemin.mkdir(mode=0o700, parents=True)
        os.chmod(chemin, 0o700)


def _exiger_fichier_sur(chemin: Path) -> None:
    st = chemin.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise ErreurMaj(f"Lien symbolique refusé : {chemin}")
    if not stat.S_ISREG(st.st_mode):
        raise ErreurMaj(f"Fichier ordinaire attendu : {chemin}")
    if st.st_uid not in (0, os.geteuid()):
        raise ErreurMaj(f"Fichier détenu par un autre compte : {chemin}")
    if st.st_mode & 0o022:
        raise ErreurMaj(f"Fichier modifiable par d'autres comptes : {chemin}")


def _ecrire_atomique(chemin: Path, texte: str, mode: int = 0o600) -> None:
    fd, tmp_nom = tempfile.mkstemp(dir=chemin.parent, prefix=f".{chemin.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), mode)
            f.write(texte)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_nom, chemin)
    except BaseException:
        Path(tmp_nom).unlink(missing_ok=True)
        raise


def _sauver_sqlite_a_chaud(src: Path, dst: Path) -> None:
    _exiger_fichier_sur(src)
    os.close(os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    source = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    cible = sqlite3.connect(str(dst))
    try:
        source.backup(cible)
    finally:
        cible.close()
        source.close()


def _copier_arbre_sur(src: Path, dst: Path) -> None:
    if not src.exists():
        return
    _exiger_dossier_sur(src)
    dst.mkdir(mode=0o700, parents=True, exist_ok=True)
    for ici, sous, noms in os.walk(src, followlinks=False):
        rel = Path(ici).relative_to(src)
        cible_dir = dst / rel
        cible_dir.mkdir(mode=0o700, exist_ok=True)
        for s in list(sous):
            sp = Path(ici) / s
            if sp.is_symlink():
                raise ErreurMaj(f"Lien symbolique refusé dans la configuration : {sp}")
        for nom in noms:
            fp = Path(ici) / nom
            _exiger_fichier_sur(fp)
            cible = cible_dir / nom
            shutil.copyfile(fp, cible)
            os.chmod(cible, fp.stat().st_mode & 0o777)


def sauvegarder_avant_maj(
    *,
    site_packages: Path,
    etc_dir: Path,
    var_dir: Path,
    unites_dir: Path,
    backups_dir: Path,
    apres_archive_hook: Callable[[Path], None] | None = None,
) -> Path:
    """Sauvegarde code, configurations, unités et bases SQLite avant mise à jour."""
    _exiger_dossier_sur(backups_dir, creer=True)
    horodatage = time.strftime("%Y%m%d-%H%M%S")
    bdir = backups_dir / f"install-{horodatage}-{os.getpid()}"
    compteur = 0
    while os.path.lexists(bdir):
        compteur += 1
        bdir = backups_dir / f"install-{horodatage}-{os.getpid()}-{compteur}"

    bdir.mkdir(mode=0o700)
    try:
        items = list(site_packages.glob("mqtt_agent_bus")) + list(site_packages.glob("mqtt_agent_bus-*.dist-info"))
        if items:
            with tarfile.open(bdir / "prev_pkg.tar.gz", "w:gz") as tf:
                for p in items:
                    tf.add(p, arcname=p.name)

        _copier_arbre_sur(etc_dir, bdir / "etc")
        _copier_arbre_sur(unites_dir, bdir / "unites")

        if var_dir.exists():
            _exiger_dossier_sur(var_dir)
            db_dst = bdir / "bases"
            db_dst.mkdir(mode=0o700)
            for db in sorted(var_dir.rglob("*.db")):
                if db.is_symlink():
                    raise ErreurMaj(f"Lien symbolique refusé sur une base : {db}")
                rel = db.relative_to(var_dir)
                (db_dst / rel.parent).mkdir(mode=0o700, parents=True, exist_ok=True)
                _sauver_sqlite_a_chaud(db, db_dst / rel)

        if apres_archive_hook is not None:
            apres_archive_hook(bdir)

        _ecrire_atomique(backups_dir / "latest", str(bdir) + "\n", mode=0o600)
    except OSError as exc:
        raise ErreurMaj(f"Échec d'écriture de la sauvegarde (disque plein ?) : {exc.strerror}") from exc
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
            if action == "stop":
                runner(["launchctl", "bootout", "system", str(plist)], capture_output=True, text=True, check=False)
            else:
                runner(["launchctl", "bootout", "system", str(plist)], capture_output=True, text=True, check=False)
                res = runner(["launchctl", "bootstrap", "system", str(plist)], capture_output=True, text=True, check=False)
                if res.returncode != 0:
                    raise ErreurMaj(f"launchctl bootstrap {plist.name} a échoué : {res.stderr.strip()}")


def mettre_a_jour(
    *,
    init: str,
    venv: Path,
    site_packages: Path,
    binaire: Path,
    etc_dir: Path,
    var_dir: Path,
    unites_dir: Path,
    backups_dir: Path,
    roles: Iterable[str],
    appliquer_code: Callable[[], None],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path:
    """Sauvegarde, applique la mise à jour, vérifie (--verifier) puis bascule les services."""
    roles_tuple = tuple(roles)
    bdir = sauvegarder_avant_maj(
        site_packages=site_packages,
        etc_dir=etc_dir,
        var_dir=var_dir,
        unites_dir=unites_dir,
        backups_dir=backups_dir,
    )
    appliquer_code()
    for role in roles_tuple:
        if role in ("passerelle", "connecteur", "inscription"):
            cfg = etc_dir / role / f"{role}.json"
            res = runner([str(binaire), role, "--fichier", str(cfg), "--verifier"], capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise ErreurMaj(f"Pré-vérification refusée pour {role} ; le service actif n'est pas coupé.")
    _controler_services(init=init, action="restart", roles=roles_tuple, unites_dir=unites_dir, runner=runner)
    return bdir


def retour_arriere(
    *,
    init: str,
    venv: Path,
    site_packages: Path,
    binaire: Path,
    etc_dir: Path,
    var_dir: Path,
    unites_dir: Path,
    backups_dir: Path,
    roles: Iterable[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path:
    """Restaure paquet, configurations et unités sans supprimer l'état ni écraser les bases SQLite."""
    _exiger_dossier_sur(backups_dir)
    latest = backups_dir / "latest"
    if not os.path.lexists(latest):
        raise ErreurMaj(f"Aucune sauvegarde trouvée dans {backups_dir}")
    _exiger_fichier_sur(latest)
    bdir = Path(latest.read_text(encoding="utf-8").strip())
    _exiger_dossier_sur(bdir)

    roles_tuple = tuple(roles)
    _controler_services(init=init, action="stop", roles=roles_tuple, unites_dir=unites_dir, runner=runner)

    archive_pkg = bdir / "prev_pkg.tar.gz"
    if archive_pkg.is_file():
        _exiger_fichier_sur(archive_pkg)
        courant = bdir / "rolled-back-current"
        courant.mkdir(mode=0o700, exist_ok=True)
        for p in list(site_packages.glob("mqtt_agent_bus")) + list(site_packages.glob("mqtt_agent_bus-*.dist-info")):
            dest = courant / p.name
            if dest.exists():
                dest = courant / f"{p.name}-{int(time.time())}"
            shutil.move(str(p), str(dest))
        with tarfile.open(archive_pkg, "r:gz") as tf:
            tf.extractall(site_packages, filter="data")

    if (bdir / "etc").is_dir():
        _copier_arbre_sur(bdir / "etc", etc_dir)
    if (bdir / "unites").is_dir():
        _copier_arbre_sur(bdir / "unites", unites_dir)

    for role in roles_tuple:
        if role in ("passerelle", "connecteur", "inscription"):
            cfg = etc_dir / role / f"{role}.json"
            res = runner([str(binaire), role, "--fichier", str(cfg), "--verifier"], capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise ErreurMaj(f"Vérification après retour arrière échouée pour {role}")

    _controler_services(init=init, action="start", roles=roles_tuple, unites_dir=unites_dir, runner=runner)
    return bdir
