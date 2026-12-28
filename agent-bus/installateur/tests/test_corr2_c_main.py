"""Essais rouges/verts point C : __main__.py complet (--plan, oui, journalisation, reprise)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest


def test_point_c_option_plan_montre_sans_rien_faire(tmp_path: Path) -> None:
    from installateur.__main__ import main

    affichages: list[str] = []
    cmds_systeme: list[list[str]] = []

    reponses = iter(["1", "2", "3", "/media/usb1/org,/media/usb2/org"])
    code = main(
        ["--plan", "--profil", "linux", "--racine", str(tmp_path)],
        demander=lambda _: next(reponses),
        afficher=affichages.append,
        executer_systeme=lambda cmd: cmds_systeme.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""),
        dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
    )
    assert code == 0
    texte = "\n".join(affichages)
    assert "PLAN" in texte.upper()
    assert "mqtt-agent-bus" in texte
    assert "8883" in texte
    # --plan ne doit rien créer ni exécuter
    assert cmds_systeme == []
    assert not (tmp_path / "etc").exists()


def test_point_c_refus_confirmation_n_execute_rien(tmp_path: Path) -> None:
    from installateur.__main__ import main

    cmds_systeme: list[list[str]] = []
    reponses = iter(["1", "2", "3", "/media/usb1/org,/media/usb2/org", "non"])
    code = main(
        ["--profil", "linux", "--racine", str(tmp_path)],
        demander=lambda _: next(reponses),
        afficher=lambda _: None,
        executer_systeme=lambda cmd: cmds_systeme.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""),
        dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
    )
    assert code != 0
    assert cmds_systeme == []


def test_point_c_execution_complete_journalisee_et_reprise_apres_coupure(tmp_path: Path) -> None:
    from installateur.__main__ import main

    cmds_systeme: list[list[str]] = []
    affichages: list[str] = []

    def exec_sys(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        cmds_systeme.append(cmd)
        if cmd[0] == "systemctl" and "enable" in cmd and not (tmp_path / "deja_coupe").exists():
            (tmp_path / "deja_coupe").write_text("1", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 1, "", "coupure simulée")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def faux_install_zone(_params: object, **_kw: object) -> object:
        from installateur.execution import ResultatInstallation

        etc = tmp_path / "etc"
        var = tmp_path / "var"
        unites = tmp_path / "unites"
        for d in (etc, var, unites):
            d.mkdir(parents=True, exist_ok=True)
        (etc / "passerelle").mkdir(exist_ok=True)
        (etc / "passerelle" / "passerelle.json").write_text("{}", encoding="utf-8")
        return ResultatInstallation(etc, var, unites, {"mqtt-agent-bus-passerelle.service": "[Unit]\n"}, True)

    def faux_venv(venv_dir: Path, _src: Path, **_kw: object) -> Path:
        (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
        b = venv_dir / "bin" / "mqtt-agent-bus"
        b.write_text("#!/bin/sh\n", encoding="utf-8")
        b.chmod(0o755)
        return b

    # 1. Premier passage : coupe à l'étape d'activation
    rep1 = iter(["1", "2", "3", "/media/usb1/org,/media/usb2/org", "oui"])
    code1 = main(
        ["--profil", "linux", "--init", "systemd", "--racine", str(tmp_path)],
        demander=lambda _: next(rep1),
        afficher=affichages.append,
        executer_systeme=exec_sys,
        installer_zone_fn=faux_install_zone,
        preparer_venv_fn=faux_venv,
        dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
    )
    assert code1 != 0
    etat_json = tmp_path / "etat" / "etapes.json"
    journal_log = tmp_path / "etat" / "installateur.log"
    assert etat_json.is_file() and journal_log.is_file()
    etapes_faites = json.loads(etat_json.read_text(encoding="utf-8"))["fait"]
    assert "comptes" in etapes_faites and "venv" in etapes_faites and "installation" in etapes_faites
    assert "activation" not in etapes_faites

    # 2. Relance après coupure : ne refait pas "comptes" ni "installation", finit "activation"
    cmds_avant = len(cmds_systeme)
    rep2 = iter(["1", "2", "3", "/media/usb1/org,/media/usb2/org", "oui"])
    code2 = main(
        ["--profil", "linux", "--init", "systemd", "--racine", str(tmp_path)],
        demander=lambda _: next(rep2),
        afficher=affichages.append,
        executer_systeme=exec_sys,
        installer_zone_fn=faux_install_zone,
        preparer_venv_fn=faux_venv,
        dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
    )
    assert code2 == 0
    nouvelles_cmds = cmds_systeme[cmds_avant:]
    assert not any(c[0] == "useradd" for c in nouvelles_cmds)
    assert any(c[0] == "systemctl" for c in nouvelles_cmds)
