"""Adresses ``kind@machine[/instance]`` entre zones : jamais de joker chez un destinataire (§ 4)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..addressing import _ALIASES_ALL, AddressError, sanitize_segment
from . import lecture as l
from .erreurs import ErreurFederation

JOKER = "*"


@dataclass(frozen=True)
class Adresse:
    kind: str
    machine: str
    instance: str | None

    def __str__(self) -> str:
        return f"{self.kind}@{self.machine}" + (f"/{self.instance}" if self.instance else "")


def _segment(valeur: str, nom: str, joker: bool) -> str:
    if valeur in _ALIASES_ALL:
        if joker and valeur == JOKER:
            return JOKER
        raise ErreurFederation("destinataire_joker", f"{nom} : un destinataire précis est obligatoire")
    try:
        if sanitize_segment(valeur) == valeur:
            return valeur
    except AddressError:
        pass
    raise ErreurFederation("champ_invalide", f"{nom} : adresse invalide")


def _lire(valeur: Any, nom: str, joker: bool) -> Adresse:
    if not isinstance(valeur, str) or len(valeur) > 200:
        raise ErreurFederation("champ_invalide", f"{nom} : adresse invalide")
    if valeur in _ALIASES_ALL:
        return Adresse(_segment(valeur, nom, joker), JOKER, None)
    kind, arobase, reste = valeur.partition("@")
    machine, barre, instance = reste.partition("/")
    if not arobase or (barre and not instance):
        raise ErreurFederation("champ_invalide", f"{nom} : forme kind@machine/instance attendue")
    if machine != JOKER and l.separer_numero(machine)[1] != 1 and joker:
        raise ErreurFederation("champ_invalide", f"{nom} : nom d'origine attendu, sans numéro de remplaçant")
    return Adresse(_segment(kind, nom, joker), _segment(machine, nom, joker),
                   _segment(instance, nom, joker) if barre else None)


def lire_adresse(valeur: Any, nom: str) -> Adresse:
    return _lire(valeur, nom, joker=False)


def lire_motif(valeur: Any, nom: str) -> Adresse:
    """Motif d'une règle de droits : ``*``, ``claude@*``, ``claude@serveur-a``…"""
    return _lire(valeur, nom, joker=True)


def correspond(motif: Adresse, adresse: Adresse) -> bool:
    """Instance absente du motif : toutes. Un motif à instance précise n'accepte pas « toute la machine »."""
    return (motif.kind in (JOKER, adresse.kind) and motif.machine in (JOKER, adresse.machine)
            and motif.instance in (None, JOKER, adresse.instance))
