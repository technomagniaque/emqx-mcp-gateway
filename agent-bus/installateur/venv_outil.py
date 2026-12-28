"""Création du venv isolé et appel à install.sh pour le poste client."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Callable, Sequence


class ErreurVenv(Exception):
    """Échec de préparation de l'environnement Python ou d'install.sh."""


def chemins_venv(os_nom: str, *, systeme: bool) -> Path:
    """Chemin standard du venv selon le système et la portée."""
    if not systeme:
        return Path.home() / ".local" / "share" / "mqtt-agent-bus" / "venv"
    if os_nom == "darwin":
        return Path("/usr/local/mqtt-agent-bus/venv")
    return Path("/opt/mqtt-agent-bus/venv")


def preparer_venv(
    venv_dir: Path,
    source_dir: Path,
    *,
    roues: Path | None = None,
    python_exe: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path:
    """Crée le venv isolé et installe mqtt-agent-bus (avec roues locales si fournies)."""
    py_hote = python_exe or sys.executable
    venv_dir.parent.mkdir(parents=True, exist_ok=True)
    py_venv = venv_dir / "bin" / "python"
    if not py_venv.exists():
        res = runner([py_hote, "-m", "venv", str(venv_dir)], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise ErreurVenv(f"Impossible de créer le venv dans {venv_dir} : {res.stderr.strip()}")

    pip_cmd = [str(py_venv), "-m", "pip", "install", "--quiet", "--upgrade"]
    if roues is not None:
        pip_cmd.extend(["--no-index", "--find-links", str(roues)])
    pip_cmd.append(str(source_dir))

    res_pip = runner(pip_cmd, capture_output=True, text=True, check=False)
    if res_pip.returncode != 0:
        raise ErreurVenv(f"Installation du paquet impossible : {res_pip.stderr.strip()}")

    binaire = venv_dir / "bin" / "mqtt-agent-bus"
    if not binaire.exists():
        raise ErreurVenv(f"Exécutable absent après installation : {binaire}")
    return binaire


def appeler_install_sh(
    install_sh: Path,
    arguments: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    """Délègue l'installation du poste (hub et clients) à install.sh sans le recopier."""
    if not install_sh.is_file():
        raise ErreurVenv(f"Script introuvable : {install_sh}")
    cmd = ["bash", str(install_sh), *arguments]
    res = runner(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise ErreurVenv(f"install.sh a échoué (code {res.returncode}) : {res.stderr.strip()}")
    return res
