"""Enchaînement atomique des commandes d'administration existantes (remplaçable par nouvelle-zone)."""
from __future__ import annotations

from typing import Callable

ETAPES_ZONE_ATOMIQUE = (
    "creer-organisation",
    "creer-zone",
    "demander",
    "certifier",
    "installer",
    "demander-lien",
    "certifier-liens",
    "installer-lien",
    "creer-cle",
    "reglages",
    "droits",
    "preparer",
    "verifier",
)


def orchestrer_zone_atomique(
    *,
    etapes: Callable[[str], None],
    avec_cle_admin: bool = True,
) -> list[str]:
    """Point unique d'enchaînement des commandes atomiques jusqu'à la disponibilité de « nouvelle-zone »."""
    executees: list[str] = []
    for nom in ETAPES_ZONE_ATOMIQUE:
        if nom == "creer-cle" and not avec_cle_admin:
            continue
        etapes(nom)
        executees.append(nom)
    return executees
