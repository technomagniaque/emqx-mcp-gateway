"""Essais rouges/verts points 6, 7, 3, 4, 10 : ordre marqueur/base, venv-<version>/courant, fchown."""
from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path

import pytest


def _init_venv(venv_dir: Path, version: str) -> None:
    bin_dir = venv_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    b = bin_dir / "mqtt-agent-bus"
    b.write_text(f"#!/bin/sh\n# {version}\n", encoding="utf-8")
    b.chmod(0o755)
    sp = venv_dir / "lib" / "python3.13" / "site-packages" / "mqtt_agent_bus"
    sp.mkdir(parents=True, exist_ok=True)
    (sp / "__init__.py").write_text(f"__version__ = '{version}'\n", encoding="utf-8")


def test_point_6_marqueur_ecrit_et_synchronise_avant_la_base_et_fchown(tmp_path: Path) -> None:
    from installateur.sauvegarde import restaurer_etat, sauvegarder_etat

    etc_dir = tmp_path / "etc"
    var_dir = tmp_path / "var"
    (etc_dir / "passerelle").mkdir(parents=True)
    (var_dir / "passerelle").mkdir(parents=True)
    os.chmod(etc_dir, 0o700)
    os.chmod(etc_dir / "passerelle", 0o700)
    os.chmod(var_dir, 0o700)
    os.chmod(var_dir / "passerelle", 0o700)

    db = var_dir / "passerelle" / "passerelle.db"
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE vus (cle TEXT PRIMARY KEY)")
    c.execute("INSERT INTO vus VALUES ('v1')")
    c.commit()
    c.close()
    os.chmod(db, 0o600)

    dest = tmp_path / "arch"
    dest.mkdir(mode=0o700)
    archive = sauvegarder_etat(
        etc_dir=etc_dir,
        var_dir=var_dir,
        destination=dest,
        uids_admis=frozenset({0, os.geteuid()}),
    )

    # Évolution ultérieure
    c = sqlite3.connect(str(db))
    c.execute("INSERT INTO vus VALUES ('v2')")
    c.commit()
    c.close()

    ordre: list[str] = []
    espion_fchown: list[tuple[int, int, int]] = []

    def verifier_avant_base(marqueur: Path, db_cible: Path) -> None:
        # Au moment où le marqueur vient d'être posé, il doit déjà exister AVANT la nouvelle base
        assert marqueur.is_file()
        assert not db_cible.exists()
        ordre.append("marqueur_avant_base")

    restaurer_etat(
        archive=archive,
        var_dir=var_dir,
        init="aucun",
        uids_admis=frozenset({0, os.geteuid(), 2001}),
        proprietaire_cible=(2001, 2001),
        fchown_fn=lambda fd, u, g: espion_fchown.append((fd, u, g)),
        hook_apres_marqueur=verifier_avant_base,
    )
    assert ordre == ["marqueur_avant_base"]
    assert db.is_file()
    assert any(u == 2001 and g == 2001 for _, u, g in espion_fchown)


def test_point_7_maj_prepare_venv_neuf_puis_bascule_lien_courant_et_retour(tmp_path: Path) -> None:
    from installateur.maj import ErreurMaj, mettre_a_jour, retour_arriere

    venv_base = tmp_path / "opt"
    venv_base.mkdir(mode=0o700)
    v1 = venv_base / "venv-0.1.0"
    _init_venv(v1, "0.1.0")
    courant = venv_base / "courant"
    courant.symlink_to(v1)

    etc = tmp_path / "etc"
    (etc / "passerelle").mkdir(parents=True)
    os.chmod(etc, 0o700)
    os.chmod(etc / "passerelle", 0o700)
    (etc / "passerelle" / "passerelle.json").write_text('{"v":1}', encoding="utf-8")
    os.chmod(etc / "passerelle" / "passerelle.json", 0o600)

    var = tmp_path / "var"
    (var / "passerelle").mkdir(parents=True)
    os.chmod(var, 0o700)
    os.chmod(var / "passerelle", 0o700)
    unites = tmp_path / "unites"
    unites.mkdir(mode=0o700)
    backups = tmp_path / "backups"
    backups.mkdir(mode=0o700)

    # 1. Échec --verifier sur venv-0.2.0 : courant reste sur venv-0.1.0 !
    appels: list[list[str]] = []

    def verifier_ko(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        appels.append(cmd)
        if "--verifier" in cmd:
            return subprocess.CompletedProcess(cmd, 78, "", "invalide")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with pytest.raises(ErreurMaj):
        mettre_a_jour(
            init="systemd",
            venv_base=venv_base,
            version_cible="0.2.0",
            preparer_venv_neuf=lambda dst: _init_venv(dst, "0.2.0"),
            etc_dir=etc,
            var_dir=var,
            unites_dir=unites,
            backups_dir=backups,
            roles=("passerelle",),
            runner=verifier_ko,
        )
    assert courant.resolve() == v1.resolve()
    assert any("venv-0.2.0" in str(c[0]) for c in appels if "--verifier" in c)
    assert not any("systemctl" in c[0] for c in appels)

    # 2. Succès --verifier sur venv-0.2.1 : courant bascule sur venv-0.2.1
    appels.clear()
    mettre_a_jour(
        init="systemd",
        venv_base=venv_base,
        version_cible="0.2.1",
        preparer_venv_neuf=lambda dst: _init_venv(dst, "0.2.1"),
        etc_dir=etc,
        var_dir=var,
        unites_dir=unites,
        backups_dir=backups,
        roles=("passerelle",),
        runner=lambda c, **_kw: appels.append(c) or subprocess.CompletedProcess(c, 0, "", ""),
    )
    assert courant.resolve() == (venv_base / "venv-0.2.1").resolve()

    # 3. Retour arrière rebascule courant sur venv-0.1.0 et conserve propriétaire via fchown
    espion: list[tuple[int, int, int]] = []
    retour_arriere(
        init="systemd",
        venv_base=venv_base,
        etc_dir=etc,
        var_dir=var,
        unites_dir=unites,
        backups_dir=backups,
        roles=("passerelle",),
        uids_admis=frozenset({0, os.geteuid(), 2001}),
        stat_proprio_defaut=(2001, 2001),
        fchown_fn=lambda fd, u, g: espion.append((fd, u, g)),
        runner=lambda c, **_kw: subprocess.CompletedProcess(c, 0, "", ""),
    )
    assert courant.resolve() == v1.resolve()
    assert any(u == 2001 and g == 2001 for _, u, g in espion)


def test_point_10_pas_de_doublons_exiger_sur_dans_maj_et_sauvegarde() -> None:
    import installateur.maj as maj
    import installateur.sauvegarde as sauve

    assert not hasattr(maj, "_exiger_dossier_sur")
    assert not hasattr(maj, "_exiger_fichier_sur")
    assert not hasattr(sauve, "_exiger_dossier_sur")
    assert not hasattr(sauve, "_exiger_fichier_sur")
