"""Essais I5 : mise à jour sûre (--verifier préalable), retour arrière et cas hostiles."""
from __future__ import annotations

import errno
import os
import sqlite3
import subprocess
import sysconfig
import tarfile
from pathlib import Path

import pytest


def _creer_installation_factice(tmp_path: Path) -> dict[str, Path]:
    venv = tmp_path / "venv"
    sp = venv / "lib" / "python3.13" / "site-packages"
    pkg = sp / "mqtt_agent_bus"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("__version__ = '0.1.0'\n", encoding="utf-8")
    bin_dir = venv / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "python").write_text("#!/bin/sh\n", encoding="utf-8")
    binaire = bin_dir / "mqtt-agent-bus"
    binaire.write_text("#!/bin/sh\n", encoding="utf-8")
    binaire.chmod(0o755)

    etc = tmp_path / "etc"
    (etc / "passerelle").mkdir(parents=True)
    (etc / "passerelle" / "passerelle.json").write_text('{"v": 1}', encoding="utf-8")
    (etc / "passerelle" / "identite.cle").write_text("CLE_V1", encoding="utf-8")
    os.chmod(etc, 0o700)
    os.chmod(etc / "passerelle", 0o700)
    os.chmod(etc / "passerelle" / "identite.cle", 0o600)

    var = tmp_path / "var"
    (var / "passerelle").mkdir(parents=True)
    os.chmod(var, 0o700)
    os.chmod(var / "passerelle", 0o700)
    db = var / "passerelle" / "passerelle.db"
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE vus (cle TEXT PRIMARY KEY)")
    conn.execute("INSERT INTO vus VALUES ('msg-1')")
    conn.commit()
    conn.close()
    os.chmod(db, 0o600)

    unites = tmp_path / "unites"
    unites.mkdir()
    os.chmod(unites, 0o700)
    (unites / "mqtt-agent-bus-passerelle.service").write_text("[Service]\nExecStart=v1\n", encoding="utf-8")

    backups = tmp_path / "backups"
    backups.mkdir()
    os.chmod(backups, 0o700)
    return {"venv": venv, "sp": sp, "binaire": binaire, "etc": etc, "var": var, "db": db, "unites": unites, "backups": backups}


def test_maj_echec_verifier_laisse_service_actif_intact(tmp_path: Path) -> None:
    from installateur.maj import ErreurMaj, mettre_a_jour

    env = _creer_installation_factice(tmp_path)
    appels: list[list[str]] = []

    def faux_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        appels.append(cmd)
        if "--verifier" in cmd:
            return subprocess.CompletedProcess(cmd, 78, "", "config invalide")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with pytest.raises(ErreurMaj):
        mettre_a_jour(
            init="systemd",
            venv=env["venv"],
            site_packages=env["sp"],
            binaire=env["binaire"],
            etc_dir=env["etc"],
            var_dir=env["var"],
            unites_dir=env["unites"],
            backups_dir=env["backups"],
            roles=("passerelle",),
            appliquer_code=lambda: (env["sp"] / "mqtt_agent_bus" / "__init__.py").write_text("__version__ = '0.2.0'\n", encoding="utf-8"),
            runner=faux_run,
        )
    assert not any("systemctl" in c[0] for c in appels)
    assert (env["backups"] / "latest").is_file()


def test_retour_arriere_restaure_code_config_sans_ecraser_sqlite(tmp_path: Path) -> None:
    from installateur.maj import mettre_a_jour, retour_arriere

    env = _creer_installation_factice(tmp_path)
    appels: list[list[str]] = []

    def maj_code() -> None:
        (env["sp"] / "mqtt_agent_bus" / "__init__.py").write_text("__version__ = '0.2.0'\n", encoding="utf-8")
        (env["etc"] / "passerelle" / "identite.cle").write_text("CLE_V2", encoding="utf-8")

    mettre_a_jour(
        init="systemd",
        venv=env["venv"],
        site_packages=env["sp"],
        binaire=env["binaire"],
        etc_dir=env["etc"],
        var_dir=env["var"],
        unites_dir=env["unites"],
        backups_dir=env["backups"],
        roles=("passerelle",),
        appliquer_code=maj_code,
        runner=lambda c, **_kw: appels.append(c) or subprocess.CompletedProcess(c, 0, "", ""),
    )
    # Une écriture arrive en base APRÈS la mise à jour : le retour arrière ne doit pas la perdre !
    conn = sqlite3.connect(str(env["db"]))
    conn.execute("INSERT INTO vus VALUES ('msg-2-apres-maj')")
    conn.commit()
    conn.close()

    bdir = retour_arriere(
        init="systemd",
        venv=env["venv"],
        site_packages=env["sp"],
        binaire=env["binaire"],
        etc_dir=env["etc"],
        var_dir=env["var"],
        unites_dir=env["unites"],
        backups_dir=env["backups"],
        roles=("passerelle",),
        runner=lambda c, **_kw: appels.append(c) or subprocess.CompletedProcess(c, 0, "", ""),
    )
    assert "0.1.0" in (env["sp"] / "mqtt_agent_bus" / "__init__.py").read_text(encoding="utf-8")
    assert (env["etc"] / "passerelle" / "identite.cle").read_text(encoding="utf-8") == "CLE_V1"
    assert (env["etc"] / "passerelle" / "identite.cle").stat().st_mode & 0o777 == 0o600
    assert (bdir / "rolled-back-current" / "mqtt_agent_bus").exists()

    conn = sqlite3.connect(str(env["db"]))
    vus = {r[0] for r in conn.execute("SELECT cle FROM vus")}
    conn.close()
    assert "msg-2-apres-maj" in vus


def test_hostile_dossier_sauvegarde_modifiable_par_autrui_refuse(tmp_path: Path) -> None:
    from installateur.maj import ErreurMaj, sauvegarder_avant_maj

    env = _creer_installation_factice(tmp_path)
    os.chmod(env["backups"], 0o777)
    with pytest.raises(ErreurMaj, match="droit|autre"):
        sauvegarder_avant_maj(
            site_packages=env["sp"],
            etc_dir=env["etc"],
            var_dir=env["var"],
            unites_dir=env["unites"],
            backups_dir=env["backups"],
        )


def test_hostile_lien_symbolique_sur_latest_refuse(tmp_path: Path) -> None:
    from installateur.maj import ErreurMaj, retour_arriere

    env = _creer_installation_factice(tmp_path)
    cible = tmp_path / "piege"
    cible.mkdir()
    (env["backups"] / "latest").symlink_to(cible)
    with pytest.raises(ErreurMaj, match="lien"):
        retour_arriere(
            init="aucun",
            venv=env["venv"],
            site_packages=env["sp"],
            binaire=env["binaire"],
            etc_dir=env["etc"],
            var_dir=env["var"],
            unites_dir=env["unites"],
            backups_dir=env["backups"],
            roles=("passerelle",),
        )


def test_hostile_disque_plein_laisse_latest_intact_et_relance_possible(tmp_path: Path) -> None:
    from installateur.maj import ErreurMaj, sauvegarder_avant_maj

    env = _creer_installation_factice(tmp_path)
    ancien = env["backups"] / "20260101-000000"
    ancien.mkdir()
    (env["backups"] / "latest").write_text(str(ancien), encoding="utf-8")

    def faux_ecrire_enospc(*_a: object, **_kw: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    with pytest.raises(ErreurMaj):
        sauvegarder_avant_maj(
            site_packages=env["sp"],
            etc_dir=env["etc"],
            var_dir=env["var"],
            unites_dir=env["unites"],
            backups_dir=env["backups"],
            apres_archive_hook=faux_ecrire_enospc,
        )
    assert (env["backups"] / "latest").read_text(encoding="utf-8") == str(ancien)

    # Relance sans panne après échec : réussit proprement
    nouveau = sauvegarder_avant_maj(
        site_packages=env["sp"],
        etc_dir=env["etc"],
        var_dir=env["var"],
        unites_dir=env["unites"],
        backups_dir=env["backups"],
    )
    assert nouveau != ancien
    assert (env["backups"] / "latest").read_text(encoding="utf-8").strip() == str(nouveau)


def test_hostile_lien_symbolique_dans_etc_refuse(tmp_path: Path) -> None:
    from installateur.maj import ErreurMaj, sauvegarder_avant_maj

    env = _creer_installation_factice(tmp_path)
    cible = tmp_path / "externe"
    cible.write_text("PIEGE", encoding="utf-8")
    (env["etc"] / "passerelle" / "piege.cle").symlink_to(cible)
    with pytest.raises(ErreurMaj, match="Lien"):
        sauvegarder_avant_maj(
            site_packages=env["sp"],
            etc_dir=env["etc"],
            var_dir=env["var"],
            unites_dir=env["unites"],
            backups_dir=env["backups"],
        )
