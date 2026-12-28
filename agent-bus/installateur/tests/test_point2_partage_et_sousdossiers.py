"""Essais rouges/verts point 2 : dossier commun 3770, groupe partage, sous-dossiers, PLAN."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest


def test_point_2_sous_dossier_dans_service_et_dossier_commun_3770(tmp_path: Path) -> None:
    from installateur.securite_fs import ErreurSecuriteFs, appliquer_droits_services, comptes_pour_os

    comptes = comptes_pour_os("linux")
    etc = tmp_path / "etc"
    var = tmp_path / "var"
    partage = tmp_path / "partage"

    # Service avec un sous-dossier rangé + .pem + .cle
    (etc / "passerelle" / "archives").mkdir(parents=True)
    (etc / "passerelle" / "passerelle.json").write_text("{}", encoding="utf-8")
    (etc / "passerelle" / "archives" / "ca.pem").write_text("PEM", encoding="utf-8")
    (etc / "passerelle" / "archives" / "identite.cle").write_text("CLE", encoding="utf-8")
    os.chmod(etc, 0o700)

    partage.mkdir(mode=0o700)
    (partage / "documents.json").write_text("{}", encoding="utf-8")
    (partage / "ac-appareils.pem").write_text("PEM", encoding="utf-8")
    (partage / "telephones.crl").write_text("CRL", encoding="utf-8")
    (partage / "telephones.posee.crl").write_text("CRL", encoding="utf-8")

    uids = {
        comptes.passerelle: (3001, 3001),
        comptes.connecteur: (3002, 3002),
        comptes.inscription: (3003, 3003),
        comptes.mosquitto: (3004, 3004),
    }
    fchown_vus: list[tuple[int, int, int]] = []

    appliquer_droits_services(
        etc_base=etc,
        var_base=var,
        partage_dir=partage,
        comptes=comptes,
        resoudre_compte=lambda nom: uids[nom],
        resoudre_groupe=lambda _g: 3999,
        fchown_fn=lambda fd, u, g: fchown_vus.append((fd, u, g)),
    )

    assert (etc / "passerelle" / "archives").stat().st_mode & 0o777 == 0o700
    assert (etc / "passerelle" / "archives" / "identite.cle").stat().st_mode & 0o777 == 0o600
    # Dossier commun en 3770 (sticky + 0770) et groupe 3999
    assert (partage.stat().st_mode & 0o7777) == 0o3770
    assert (partage / "documents.json").stat().st_mode & 0o777 == 0o640
    # Qui possède quoi dans partage : passerelle (3001), inscription (3003), mosquitto (3004), tous avec gid=3999
    assert any(u == 3001 and g == 3999 for _, u, g in fchown_vus)
    assert any(u == 3003 and g == 3999 for _, u, g in fchown_vus)
    assert any(u == 3004 and g == 3999 for _, u, g in fchown_vus)

    # Un lien symbolique dans le sous-dossier doit être refusé
    cible = tmp_path / "hors.txt"
    cible.write_text("X", encoding="utf-8")
    (etc / "passerelle" / "archives" / "lien").symlink_to(cible)
    with pytest.raises(ErreurSecuriteFs, match="Lien|lien|symlink"):
        appliquer_droits_services(
            etc_base=etc,
            var_base=var,
            partage_dir=partage,
            comptes=comptes,
            resoudre_compte=lambda nom: uids[nom],
            resoudre_groupe=lambda _g: 3999,
            fchown_fn=lambda fd, u, g: None,
        )


def test_point_2_plan_et_creation_comptes_avec_groupe_partage_et_entree(tmp_path: Path) -> None:
    from installateur.__main__ import main

    affichages: list[str] = []
    cmds: list[list[str]] = []

    reponses = iter(["1", "1", "passerelle.exemple.org", "/media/usb1/org,/media/usb2/org", "oui"])

    def faux_install(_p: object, **_kw: object) -> object:
        from installateur.execution import ResultatInstallation

        etc = tmp_path / "etc"
        var = tmp_path / "var"
        unites = tmp_path / "unites"
        for d in (etc, var, unites):
            d.mkdir(parents=True, exist_ok=True)
        return ResultatInstallation(etc, var, unites, {}, True)

    def faux_venv(venv_dir: Path, _src: Path, **_kw: object) -> Path:
        (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
        b = venv_dir / "bin" / "mqtt-agent-bus"
        b.write_text("#!/bin/sh\n", encoding="utf-8")
        b.chmod(0o755)
        return b

    code = main(
        ["--profil", "linux", "--init", "aucun", "--racine", str(tmp_path)],
        demander=lambda _: next(reponses),
        afficher=affichages.append,
        executer_systeme=lambda c: cmds.append(c) or subprocess.CompletedProcess(c, 0, "", ""),
        installer_zone_fn=faux_install,
        preparer_venv_fn=faux_venv,
        dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
    )
    assert code == 0
    texte = "\n".join(affichages)
    assert "mqtt-agent-bus-partage" in texte
    assert "entree" in texte.lower() or "listes d'accès" in texte.lower() or "révocation" in texte.lower()
    assert any(c[0] == "groupadd" and "mqtt-agent-bus-partage" in c for c in cmds)
    assert any(c[0] == "usermod" and "mqtt-agent-bus-partage" in c for c in cmds)
