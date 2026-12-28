"""Opérations fichiers sûres par descripteurs (O_NOFOLLOW, dir_fd, fstat, fchmod, fchown)."""
from __future__ import annotations

import os
import pwd
import shutil
import sqlite3
import stat
from pathlib import Path
from typing import Callable, Iterable

COMPTES_SERVICES = (
    "mqtt-agent-bus",
    "mqtt-connecteur",
    "mqtt-agent-bus-inscription",
    "mqtt-inscription",
    "mosquitto",
    "_mqttagentbus",
    "_mqttconnecteur",
    "_mqttinscription",
    "_mosquitto",
)


class ErreurFsSur(Exception):
    """Refus de sécurité sur un chemin, un lien, un compte ou une opération fichier."""


def uids_services_admis(comptes: Iterable[str] = COMPTES_SERVICES) -> frozenset[int]:
    """Retourne les UID admis : root, compte courant et comptes des services existants."""
    uids = {0, os.geteuid()}
    for nom in comptes:
        try:
            uids.add(pwd.getpwnam(nom).pw_uid)
        except KeyError:
            continue
    return frozenset(uids)


def _defaut_uids(uids_admis: frozenset[int] | None) -> frozenset[int]:
    return uids_admis if uids_admis is not None else frozenset({0, os.geteuid()})


def _fchown_reel(fd: int, uid: int, gid: int) -> None:
    if os.geteuid() == 0:
        os.fchown(fd, uid, gid)


def _verifier_stat_dir(
    st: os.stat_result,
    etiquette: object,
    admis: frozenset[int],
    *,
    autoriser_groupe_ecriture: bool = False,
) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise ErreurFsSur(f"Un dossier était attendu : {etiquette}")
    if st.st_uid not in admis:
        raise ErreurFsSur(f"Dossier détenu par un compte non admis : {etiquette}")
    masque = 0o002 if autoriser_groupe_ecriture else 0o022
    if st.st_mode & masque:
        raise ErreurFsSur(f"Dossier modifiable par d'autres comptes : {etiquette}")


def _verifier_stat_reg(st: os.stat_result, etiquette: object, admis: frozenset[int]) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise ErreurFsSur(f"Fichier ordinaire attendu : {etiquette}")
    if st.st_uid not in admis:
        raise ErreurFsSur(f"Fichier détenu par un compte non admis : {etiquette}")
    if st.st_mode & 0o022:
        raise ErreurFsSur(f"Fichier modifiable par d'autres comptes : {etiquette}")


def _ouvrir_dir_segment(parent_fd: int | None, nom: str, *, etiquette: object) -> int:
    drapeaux = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        return os.open(nom, drapeaux) if parent_fd is None else os.open(nom, drapeaux, dir_fd=parent_fd)
    except OSError as exc:
        raise ErreurFsSur(f"Lien symbolique ou accès refusé sur {etiquette} : {exc.strerror}") from exc


def ouvrir_dossier_sur(
    chemin: Path,
    *,
    creer: bool = False,
    uids_admis: frozenset[int] | None = None,
    mode_creation: int = 0o700,
    proprietaire: tuple[int, int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
    autoriser_groupe_ecriture: bool = False,
) -> int:
    """Ouvre un dossier de proche en proche avec O_NOFOLLOW et contrôle fstat."""
    admis = _defaut_uids(uids_admis)
    abs_chemin = Path(os.path.abspath(str(chemin)))
    parties = abs_chemin.parts
    if not parties or parties[0] != "/":
        raise ErreurFsSur(f"Chemin absolu attendu : {chemin}")

    courant_fd = _ouvrir_dir_segment(None, "/", etiquette="/")
    try:
        for idx, segment in enumerate(parties[1:], start=1):
            est_dernier = idx == len(parties) - 1
            try:
                suivant_fd = _ouvrir_dir_segment(courant_fd, segment, etiquette=abs_chemin)
            except ErreurFsSur:
                if not (creer and est_dernier):
                    raise
                try:
                    os.mkdir(segment, mode_creation, dir_fd=courant_fd)
                except FileExistsError:
                    pass
                suivant_fd = _ouvrir_dir_segment(courant_fd, segment, etiquette=abs_chemin)
                os.fchmod(suivant_fd, mode_creation)
                if proprietaire is not None:
                    fchown_fn(suivant_fd, proprietaire[0], proprietaire[1])
            os.close(courant_fd)
            courant_fd = suivant_fd
            if est_dernier:
                _verifier_stat_dir(
                    os.fstat(courant_fd),
                    abs_chemin,
                    admis,
                    autoriser_groupe_ecriture=autoriser_groupe_ecriture,
                )
        return courant_fd
    except BaseException:
        os.close(courant_fd)
        raise


def ouvrir_sous_dossier_sur(
    parent_fd: int,
    nom: str,
    *,
    uids_admis: frozenset[int] | None = None,
) -> int:
    """Ouvre un sous-dossier direct via parent_fd avec O_NOFOLLOW et contrôle fstat."""
    admis = _defaut_uids(uids_admis)
    fd = _ouvrir_dir_segment(parent_fd, nom, etiquette=nom)
    try:
        _verifier_stat_dir(os.fstat(fd), nom, admis)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _descendre_et_creer(
    racine_fd: int,
    relatif: str,
    *,
    uids_admis: frozenset[int],
    creer_parents: bool = False,
    crochet_avant_ouverture: Callable[[], None] | None = None,
) -> tuple[int, str, list[int]]:
    parties = Path(relatif).parts
    if not parties or any(p in ("", ".", "..", "/") for p in parties):
        raise ErreurFsSur(f"Chemin relatif invalide : {relatif}")
    ouverts: list[int] = []
    cur = racine_fd
    try:
        for idx, seg in enumerate(parties[:-1]):
            if crochet_avant_ouverture is not None and idx == len(parties) - 2:
                crochet_avant_ouverture()
            try:
                nxt = _ouvrir_dir_segment(cur, seg, etiquette=relatif)
            except ErreurFsSur:
                if not creer_parents:
                    raise
                os.mkdir(seg, 0o700, dir_fd=cur)
                nxt = _ouvrir_dir_segment(cur, seg, etiquette=relatif)
                os.fchmod(nxt, 0o700)
            ouverts.append(nxt)
            _verifier_stat_dir(os.fstat(nxt), seg, uids_admis)
            cur = nxt
        return cur, parties[-1], ouverts
    except BaseException:
        for fd in reversed(ouverts):
            os.close(fd)
        raise


def ouvrir_fichier_sur(
    dir_fd: int,
    nom: str,
    *,
    uids_admis: frozenset[int] | None = None,
) -> tuple[int, os.stat_result]:
    """Ouvre un fichier ordinaire sans suivre les liens symboliques."""
    admis = _defaut_uids(uids_admis)
    try:
        fd = os.open(nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as exc:
        raise ErreurFsSur(f"Lien symbolique ou fichier illisible ({nom}) : {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        _verifier_stat_reg(st, nom, admis)
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def ecrire_fichier_sur(
    racine_fd: int,
    chemin_relatif: str,
    contenu: bytes,
    *,
    mode: int = 0o600,
    uid: int | None = None,
    gid: int | None = None,
    uids_admis: frozenset[int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
    crochet_avant_ouverture: Callable[[], None] | None = None,
) -> None:
    """Écrit un fichier neuf (O_EXCL + O_NOFOLLOW) puis le remplace atomiquement par dir_fd."""
    admis = _defaut_uids(uids_admis)
    parent_fd, nom_final, ouverts = _descendre_et_creer(
        racine_fd,
        chemin_relatif,
        uids_admis=admis,
        creer_parents=False,
        crochet_avant_ouverture=crochet_avant_ouverture,
    )
    if crochet_avant_ouverture is not None and "/" not in chemin_relatif:
        crochet_avant_ouverture()

    tmp_nom = f".{nom_final}.tmp.{os.getpid()}"
    compteur = 0
    while True:
        try:
            fd = os.open(
                tmp_nom,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                mode,
                dir_fd=parent_fd,
            )
            break
        except FileExistsError:
            compteur += 1
            tmp_nom = f".{nom_final}.tmp.{os.getpid()}.{compteur}"

    try:
        try:
            view = memoryview(contenu)
            total = 0
            while total < len(view):
                total += os.write(fd, view[total:])
            os.fchmod(fd, mode)
            if uid is not None and gid is not None:
                fchown_fn(fd, uid, gid)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_nom, nom_final, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)
    except BaseException:
        try:
            os.unlink(tmp_nom, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    finally:
        for d in reversed(ouverts):
            os.close(d)


def ajouter_ligne_sur(dir_fd: int, nom: str, ligne: bytes, *, mode: int = 0o600) -> None:
    """Ajoute une ligne en fin de fichier journal sans suivre de lien symbolique."""
    fd = os.open(nom, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
    try:
        os.fchmod(fd, mode)
        view = memoryview(ligne)
        total = 0
        while total < len(view):
            total += os.write(fd, view[total:])
        os.fsync(fd)
    finally:
        os.close(fd)


def copier_arbre_sur(
    src: Path,
    dst: Path,
    *,
    uids_admis: frozenset[int] | None = None,
    stat_proprio_defaut: tuple[int, int] | None = None,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
) -> None:
    """Copie un arbre par descripteurs en conservant propriétaire, groupe et droits."""
    admis = _defaut_uids(uids_admis)
    src_root_fd = ouvrir_dossier_sur(src, uids_admis=admis)
    try:
        src_st = os.fstat(src_root_fd)
        uid_dir, gid_dir = stat_proprio_defaut if stat_proprio_defaut else (src_st.st_uid, src_st.st_gid)
        dst_root_fd = ouvrir_dossier_sur(
            dst,
            creer=True,
            uids_admis=admis,
            mode_creation=src_st.st_mode & 0o777,
            proprietaire=(uid_dir, gid_dir),
            fchown_fn=fchown_fn,
        )
        try:
            _copier_dir_rec(
                src_root_fd,
                dst_root_fd,
                admis=admis,
                stat_proprio_defaut=stat_proprio_defaut,
                fchown_fn=fchown_fn,
            )
        finally:
            os.close(dst_root_fd)
    finally:
        os.close(src_root_fd)


def _copier_dir_rec(
    src_fd: int,
    dst_fd: int,
    *,
    admis: frozenset[int],
    stat_proprio_defaut: tuple[int, int] | None,
    fchown_fn: Callable[[int, int, int], None],
) -> None:
    # Lister uniquement via dir_fd
    noms = sorted(os.listdir(src_fd))
    for nom in noms:
        try:
            st = os.lstat(nom, dir_fd=src_fd)
        except OSError as exc:
            raise ErreurFsSur(f"Accès impossible à {nom} : {exc.strerror}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ErreurFsSur(f"Lien symbolique refusé : {nom}")
        if stat.S_ISDIR(st.st_mode):
            _verifier_stat_dir(st, nom, admis)
            sous_src = _ouvrir_dir_segment(src_fd, nom, etiquette=nom)
            try:
                try:
                    os.mkdir(nom, st.st_mode & 0o777, dir_fd=dst_fd)
                except FileExistsError:
                    pass
                sous_dst = _ouvrir_dir_segment(dst_fd, nom, etiquette=nom)
                try:
                    _verifier_stat_dir(os.fstat(sous_dst), nom, admis)
                    os.fchmod(sous_dst, st.st_mode & 0o777)
                    uid, gid = stat_proprio_defaut if stat_proprio_defaut else (st.st_uid, st.st_gid)
                    fchown_fn(sous_dst, uid, gid)
                    _copier_dir_rec(
                        sous_src,
                        sous_dst,
                        admis=admis,
                        stat_proprio_defaut=stat_proprio_defaut,
                        fchown_fn=fchown_fn,
                    )
                finally:
                    os.close(sous_dst)
            finally:
                os.close(sous_src)
        else:
            f_fd, f_st = ouvrir_fichier_sur(src_fd, nom, uids_admis=admis)
            try:
                blocs: list[bytes] = []
                while True:
                    chunk = os.read(f_fd, 65536)
                    if not chunk:
                        break
                    blocs.append(chunk)
                contenu = b"".join(blocs)
            finally:
                os.close(f_fd)
            uid, gid = stat_proprio_defaut if stat_proprio_defaut else (f_st.st_uid, f_st.st_gid)
            ecrire_fichier_sur(
                dst_fd,
                nom,
                contenu,
                mode=f_st.st_mode & 0o777,
                uid=uid,
                gid=gid,
                uids_admis=admis,
                fchown_fn=fchown_fn,
            )


def sauver_sqlite_sur(
    src_db: Path,
    dst_db: Path,
    *,
    uids_admis: frozenset[int] | None = None,
    mode: int = 0o600,
    fchown_fn: Callable[[int, int, int], None] = _fchown_reel,
) -> None:
    """Sauvegarde à chaud une base SQLite après contrôle par descripteur O_NOFOLLOW."""
    admis = _defaut_uids(uids_admis)
    src_dir_fd = ouvrir_dossier_sur(src_db.parent, uids_admis=admis)
    try:
        src_fd, src_st = ouvrir_fichier_sur(src_dir_fd, src_db.name, uids_admis=admis)
        os.close(src_fd)
    finally:
        os.close(src_dir_fd)

    dst_dir_fd = ouvrir_dossier_sur(dst_db.parent, creer=True, uids_admis=admis)
    tmp_nom = f".{dst_db.name}.tmp.{os.getpid()}"
    try:
        fd = os.open(
            tmp_nom,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode,
            dir_fd=dst_dir_fd,
        )
        os.close(fd)
        tmp_path = dst_db.parent / tmp_nom
        source = sqlite3.connect(f"file:{src_db}?mode=ro", uri=True)
        cible = sqlite3.connect(str(tmp_path))
        try:
            source.backup(cible)
        finally:
            cible.close()
            source.close()

        fd_check = os.open(tmp_nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dst_dir_fd)
        try:
            os.fchmod(fd_check, mode)
            fchown_fn(fd_check, src_st.st_uid, src_st.st_gid)
            os.fsync(fd_check)
        finally:
            os.close(fd_check)
        os.replace(tmp_nom, dst_db.name, src_dir_fd=dst_dir_fd, dst_dir_fd=dst_dir_fd)
        os.fsync(dst_dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_nom, dir_fd=dst_dir_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(dst_dir_fd)
