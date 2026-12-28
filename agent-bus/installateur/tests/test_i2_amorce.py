"""Essais I2 : amorce bash/zsh (sans outils GNU) et construction du venv isolé."""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
LANCER_SH = RACINE / "installateur" / "lancer.sh"


def _ecrire_faux_python(dossier: Path, log: Path) -> Path:
    py = dossier / "python3"
    py.write_text(
        f'#!/bin/sh\necho "python3 $*" >> "{log}"\n'
        'if [ "$1" = "-c" ]; then exit 0; fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    py.chmod(0o755)
    return py


def test_lancer_sh_existe_et_sans_outils_gnu() -> None:
    assert LANCER_SH.is_file()
    contenu = LANCER_SH.read_text(encoding="utf-8")
    for interdit in ("cp -a", "install -D", "readlink -f", "sed -i"):
        assert interdit not in contenu


def test_lancer_sh_refuse_shell_autre_que_bash_ou_zsh(tmp_path: Path) -> None:
    res = subprocess.run(
        ["sh", str(LANCER_SH), "--aide"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 2
    assert "bash" in res.stderr.lower() and "zsh" in res.stderr.lower()


def test_lancer_sh_fonctionne_sous_bash_et_trouve_python(tmp_path: Path) -> None:
    log = tmp_path / "appels.log"
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    _ecrire_faux_python(stubs, log)
    env = {"PATH": f"{stubs}:/usr/bin:/bin", "HOME": str(tmp_path), "LC_ALL": "C.UTF-8"}
    res = subprocess.run(
        ["bash", str(LANCER_SH), "--verifier-amorce"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, res.stderr
    assert "installateur" in log.read_text(encoding="utf-8")


def test_preparer_venv_et_appel_install_sh(tmp_path: Path) -> None:
    from installateur.venv_outil import appeler_install_sh, chemins_venv, preparer_venv

    assert chemins_venv("linux", systeme=True) == Path("/opt/mqtt-agent-bus/venv")
    assert chemins_venv("darwin", systeme=True) == Path("/usr/local/mqtt-agent-bus/venv")
    assert str(chemins_venv("linux", systeme=False)).endswith(".local/share/mqtt-agent-bus/venv")

    appels: list[list[str]] = []

    def faux_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        appels.append(cmd)
        if len(cmd) >= 3 and cmd[1:3] == ["-m", "venv"]:
            venv_bin = Path(cmd[3]) / "bin"
            venv_bin.mkdir(parents=True, exist_ok=True)
            (venv_bin / "python").write_text("#!/bin/sh\n", encoding="utf-8")
            (venv_bin / "mqtt-agent-bus").write_text("#!/bin/sh\n", encoding="utf-8")
            (venv_bin / "mqtt-agent-bus").chmod(0o755)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    venv_dir = tmp_path / "opt" / "venv"
    src_dir = tmp_path / "agent-bus"
    src_dir.mkdir()
    roues = tmp_path / "roues"
    roues.mkdir()
    binaire = preparer_venv(venv_dir, src_dir, roues=roues, python_exe="/usr/bin/python3", runner=faux_run)
    assert binaire == venv_dir / "bin" / "mqtt-agent-bus"
    assert any("-m" in c and "venv" in c for c in appels)
    assert any("--no-index" in c and str(roues) in c for c in appels)

    fake_install = tmp_path / "install.sh"
    fake_install.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    appeler_install_sh(fake_install, ["--config-only"], runner=faux_run)
    assert appels[-1][0] == "bash"
    assert str(fake_install) in appels[-1]
    assert "--config-only" in appels[-1]
