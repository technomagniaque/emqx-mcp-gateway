"""Point d'entrée de l'installateur : python3 -m installateur."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Callable

from .detection import ErreurParcours
from .execution import ErreurParametre
from .fs_sur import ErreurFsSur
from .garde import ErreurGarde
from .lancement_complet import executer_lancement
from .securite_fs import ErreurSecuriteFs
from .unites import ErreurUnite
from .venv_outil import ErreurVenv


def construire_parseur() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="installateur", description="Installateur guidé de mqtt-agent-bus.")
    p.add_argument("--verifier-amorce", action="store_true", help="vérifie uniquement que l'amorce shell lance Python")
    p.add_argument("--plan", action="store_true", help="affiche le plan complet après les questions sans rien faire")
    p.add_argument("--profil", choices=("linux", "mac", "vps"), default=None, help="profil cible")
    p.add_argument("--init", choices=("auto", "systemd", "launchd", "aucun"), default="auto", help="gestionnaire de services")
    p.add_argument("--racine", type=Path, default=Path("/"), help="racine cible (utile pour tests isolés)")
    p.add_argument("--autoriser-essai-vps", action="store_true", help="autorise un essai jetable sur VPS")
    return p


def main(
    argv: list[str] | None = None,
    *,
    demander: Callable[[str], str] = input,
    afficher: Callable[[str], None] = print,
    executer_systeme: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    installer_zone_fn: Callable[..., object] | None = None,
    preparer_venv_fn: Callable[..., Path] | None = None,
    dev_fn: Callable[[Path], int] | None = None,
) -> int:
    args = construire_parseur().parse_args(argv)
    if args.verifier_amorce:
        return 0

    kw: dict[str, object] = {
        "profil_voulu": args.profil,
        "init_voulu": args.init,
        "racine": args.racine,
        "mode_plan": args.plan,
        "autoriser_essai_vps": args.autoriser_essai_vps,
        "demander": demander,
        "afficher": afficher,
        "dev_fn": dev_fn,
    }
    if executer_systeme is not None:
        kw["executer_systeme"] = executer_systeme
    if installer_zone_fn is not None:
        kw["installer_zone_fn"] = installer_zone_fn
    if preparer_venv_fn is not None:
        kw["preparer_venv_fn"] = preparer_venv_fn

    try:
        return executer_lancement(**kw)
    except (ErreurParcours, ErreurParametre) as exc:
        afficher(f"Refus : {exc.message if hasattr(exc, 'message') else exc}")
        return 78
    except (ErreurUnite, ErreurVenv, ErreurSecuriteFs, ErreurGarde, ErreurFsSur, RuntimeError, OSError) as exc:
        afficher(f"Erreur : {exc}")
        return 1
    except (KeyboardInterrupt, EOFError):
        afficher("Interrompu : rien n'est perdu, relancez pour reprendre.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
