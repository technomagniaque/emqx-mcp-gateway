"""``contrat`` : numéro de contrat d'administration et commandes disponibles."""
from __future__ import annotations

import argparse

from .sortie_etat import CONTRAT, emettre


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    def _contrat(args: argparse.Namespace) -> None:
        noms = sorted(commandes.choices)
        if args.etat:
            emettre({"v": 1, "contrat": CONTRAT, "commandes": noms})
        else:
            print(f"Contrat d'administration : {CONTRAT} ({len(noms)} commandes : {', '.join(noms)})")

    c = commandes.add_parser("contrat", help="numéro de contrat et commandes d'administration disponibles")
    c.add_argument("--etat", action="store_true", help="une seule ligne de JSON sur la sortie standard")
    c.set_defaults(faire=_contrat, code=0)
