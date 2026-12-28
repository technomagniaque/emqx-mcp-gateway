"""Essais rouges/verts points 3, 4, 5, 10 : fs_sur (uids admis, fchown, anti-TOCTOU par dir_fd)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest


def test_fs_sur_admet_comptes_services_specifies(tmp_path: Path) -> None:
    from installateur.fs_sur import ErreurFsSur, ouvrir_dossier_sur

    d = tmp_path / "passerelle"
    d.mkdir(mode=0o700)
    uid_courant = os.geteuid()
    # Un dossier détenu par un UID non admis est refusé
    with pytest.raises(ErreurFsSur, match="compte"):
        fd = ouvrir_dossier_sur(d, uids_admis=frozenset({uid_courant + 999}))
        os.close(fd)

    # Quand l'UID du service figure dans uids_admis, il est accepté
    fd = ouvrir_dossier_sur(d, uids_admis=frozenset({0, uid_courant}))
    os.close(fd)


def test_fs_sur_conserve_proprietaire_groupe_et_droits_via_fchown(tmp_path: Path) -> None:
    from installateur.fs_sur import copier_arbre_sur

    src = tmp_path / "src"
    src.mkdir(mode=0o700)
    f = src / "passerelle.json"
    f.write_text('{"v":1}', encoding="utf-8")
    os.chmod(f, 0o640)

    dst = tmp_path / "dst"
    espion_fchown: list[tuple[int, int, int]] = []

    def faux_fchown(fd: int, uid: int, gid: int) -> None:
        espion_fchown.append((fd, uid, gid))

    # Simule un fichier source détenu par UID=2001, GID=2001 via stat_override
    copier_arbre_sur(
        src,
        dst,
        uids_admis=frozenset({0, os.geteuid(), 2001}),
        stat_proprio_defaut=(2001, 2001),
        fchown_fn=faux_fchown,
    )
    cible = dst / "passerelle.json"
    assert cible.is_file()
    assert (cible.stat().st_mode & 0o777) == 0o640
    assert any(uid == 2001 and gid == 2001 for _, uid, gid in espion_fchown)


def test_fs_sur_anti_toctou_lien_echange_entre_controle_et_ecriture(tmp_path: Path) -> None:
    from installateur.fs_sur import ErreurFsSur, ecrire_fichier_sur, ouvrir_dossier_sur

    cible_externe = tmp_path / "hors_zone.txt"
    cible_externe.write_text("INTACT", encoding="utf-8")

    dossier = tmp_path / "svc"
    dossier.mkdir(mode=0o700)
    sub = dossier / "sous"
    sub.mkdir(mode=0o700)

    def crochet_toctou() -> None:
        # Un attaquant remplace le sous-dossier par un symlink juste après contrôle
        sub.rmdir()
        sub.symlink_to(tmp_path)

    dfd = ouvrir_dossier_sur(dossier, uids_admis=frozenset({os.geteuid()}))
    try:
        with pytest.raises(ErreurFsSur, match="lien|O_NOFOLLOW|symlink|refus"):
            ecrire_fichier_sur(
                dfd,
                "sous/fichier.txt",
                b"PIRATE",
                mode=0o600,
                crochet_avant_ouverture=crochet_toctou,
            )
    finally:
        os.close(dfd)

    assert cible_externe.read_text(encoding="utf-8") == "INTACT"
    assert not (tmp_path / "fichier.txt").exists()
