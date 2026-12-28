"""Essai critique point 2 : la reprise d'activation ne lit ni n'active jamais d'unité étrangère."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path


def test_critique_2_reprise_activation_ignore_unites_etrangeres(tmp_path: Path) -> None:
    from installateur.__main__ import main

    unites = tmp_path / "unites"
    unites.mkdir(parents=True, exist_ok=True)
    ssh_srv = unites / "ssh.service"
    ssh_srv.write_text("[Unit]\nDescription=OpenSSH\n", encoding="utf-8")
    etrange_illisible = unites / "autre-service.service"
    etrange_illisible.write_text("[Unit]\nDescription=Autre\n", encoding="utf-8")
    os.chmod(etrange_illisible, 0o000)

    cmds: list[list[str]] = []

    def exec_sys(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd)
        if cmd[:2] == ["systemctl", "enable"] and not (tmp_path / "deja_coupe").exists():
            (tmp_path / "deja_coupe").write_text("1", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 1, "", "coupure pendant activation")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def faux_install(_params: object, **_kw: object) -> object:
        from installateur.execution import ResultatInstallation

        etc = tmp_path / "etc"
        var = tmp_path / "var"
        for d in (etc / "passerelle", var):
            d.mkdir(parents=True, exist_ok=True)
        (etc / "passerelle" / "passerelle.json").write_text("{}", encoding="utf-8")
        unit_txt = "[Unit]\nDescription=Passerelle\n"
        (unites / "mqtt-agent-bus-passerelle.service").write_text(unit_txt, encoding="utf-8")
        return ResultatInstallation(etc, var, unites, {"mqtt-agent-bus-passerelle.service": unit_txt}, True)

    def faux_venv(venv_dir: Path, _src: Path, **_kw: object) -> Path:
        (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
        b = venv_dir / "bin" / "mqtt-agent-bus"
        b.write_text("#!/bin/sh\n", encoding="utf-8")
        b.chmod(0o755)
        return b

    try:
        # 1. Premier passage : coupe pendant l'activation
        rep1 = iter(["1", "2", "3", "/media/usb1/org,/media/usb2/org", "oui"])
        c1 = main(
            ["--profil", "linux", "--init", "systemd", "--racine", str(tmp_path)],
            demander=lambda _: next(rep1),
            afficher=lambda _m: None,
            executer_systeme=exec_sys,
            installer_zone_fn=faux_install,
            preparer_venv_fn=faux_venv,
            dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
        )
        assert c1 != 0

        etapes_data = json.loads((tmp_path / "etat" / "etapes.json").read_text(encoding="utf-8"))
        assert etapes_data.get("unites") == ["mqtt-agent-bus-passerelle.service"]

        # 2. Reprise : ne doit jamais ouvrir autre-service.service ni activer ssh.service
        avant = len(cmds)
        rep2 = iter(["1", "2", "3", "/media/usb1/org,/media/usb2/org", "oui"])
        c2 = main(
            ["--profil", "linux", "--init", "systemd", "--racine", str(tmp_path)],
            demander=lambda _: next(rep2),
            afficher=lambda _m: None,
            executer_systeme=exec_sys,
            installer_zone_fn=faux_install,
            preparer_venv_fn=faux_venv,
            dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
        )
        assert c2 == 0
        actives = [c[-1] for c in cmds[avant:] if c[:2] == ["systemctl", "enable"]]
        assert actives == ["mqtt-agent-bus-passerelle.service"]
        assert "ssh.service" not in actives
        assert "autre-service.service" not in actives
    finally:
        if etrange_illisible.exists():
            os.chmod(etrange_illisible, 0o644)
