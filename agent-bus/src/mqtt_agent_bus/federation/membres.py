"""Types de membres, prouvés par le préfixe du CN de leur certificat (§ 2) — jamais déclarés par le client."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from . import lecture as l
from .erreurs import ErreurFederation

SUFFIXE_ORDRES = "-ordres"
PRINCIPAL = "principal"          # groupe des membres rattachés au contrôleur de la zone


class Type(Enum):
    AGENT = "agent"                  # agent IA
    CONTROLEUR = "controleur"        # contrôleur de zone : signe les droits et les ordres entre zones
    SOUSCONTROLEUR = "souscontroleur"  # dirige un groupe dans sa zone ; ne signe jamais de droits
    TELEPHONE = "telephone"
    CONNECTEUR = "connecteur"        # pièces techniques : n'écrivent jamais de message
    PASSERELLE = "passerelle"
    ADMIN = "admin"                  # certificat de secours d'une organisation, gardé hors ligne


CLIENTS = (Type.AGENT, Type.CONTROLEUR, Type.SOUSCONTROLEUR, Type.TELEPHONE)
_MACHINES = (Type.AGENT, Type.SOUSCONTROLEUR, Type.TELEPHONE)      # leur nom est celui de leur machine
DE_GROUPE = (Type.AGENT, Type.TELEPHONE)         # leur certificat nomme leur groupe
RELAIS = (Type.CONNECTEUR, Type.PASSERELLE)


@dataclass(frozen=True)
class Membre:
    """``nom`` : machine (agent, sous-contrôleur, téléphone), zone (contrôleur, connecteur), passerelle ou organisation."""

    type: Type
    nom: str
    cle_ordres: bool = False         # seconde clé d'un téléphone, qui exige son propriétaire à chaque usage

    @property
    def cn(self) -> str:
        """CN du membre : les deux clés d'un téléphone désignent le même membre."""
        return f"{self.type.value}-{self.nom}"


def lire_cn(cn: str, permis: tuple[Type, ...] = tuple(Type)) -> Membre:
    prefixe, tiret, nom = cn.partition("-")
    type_ = next((t for t in permis if t.value == prefixe), None)
    if type_ is None or not tiret:
        raise ErreurFederation("type_inconnu", "type de membre inconnu ou inattendu ici")
    ordres = type_ is Type.TELEPHONE and nom.endswith(SUFFIXE_ORDRES)
    if ordres:
        nom = nom[:-len(SUFFIXE_ORDRES)]
    if type_ is Type.TELEPHONE and nom.endswith(SUFFIXE_ORDRES):
        raise ErreurFederation("type_inconnu", "nom de téléphone réservé")
    if type_ is Type.SOUSCONTROLEUR and nom == PRINCIPAL:
        raise ErreurFederation("type_inconnu", "« principal » désigne le contrôleur de la zone")
    if type_ in _MACHINES:
        l.machine(nom, "machine")
    else:
        l.identifiant(nom, "membre")
    return Membre(type_, nom, ordres)


def nom_de_membre(permis: tuple[Type, ...]) -> l.Validateur:
    """Validateur d'un nom qualifié ``<organisation>/<CN>`` limité à certains types, sans clé d'ordres."""
    def valider(valeur, nom: str) -> str:
        organisation, _, cn = l.nom_qualifie(valeur, nom).partition("/")
        try:
            if lire_cn(cn, permis).cn == cn:
                return f"{organisation}/{cn}"
        except ErreurFederation:
            pass
        raise ErreurFederation("champ_invalide", f"{nom} : ce type de membre n'est pas admis ici")
    return valider
