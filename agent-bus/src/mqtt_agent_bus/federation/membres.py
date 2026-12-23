"""Types de membres, prouvés par le préfixe du CN de leur certificat (§ 2) — jamais déclarés par le client."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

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

    @property
    def machine(self) -> bool:
        return self.type in _MACHINES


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
    if type_ in _MACHINES or type_ is Type.ADMIN:       # un secours porte aussi un numéro : un peu plus long
        l.machine(nom, "machine")
    else:
        l.identifiant(nom, "membre")
    return Membre(type_, nom, ordres)


def lire_groupe(valeur: Any, nom: str) -> str:
    """Groupe d'un sous-contrôleur, sous son nom d'origine."""
    if l.machine_origine(valeur, nom) == PRINCIPAL:
        raise ErreurFederation("champ_invalide", f"{nom} : null désigne toute la zone")
    return valeur


def est_secours(cn: str, organisation: str) -> bool:
    """``admin-<organisation>``, ou un des secours numérotés d'une organisation qui a des successeurs."""
    base = f"{Type.ADMIN.value}-{organisation}"
    return cn in (base, f"{base}-1", f"{base}-2", f"{base}-3")


def exiger_nom_creable(origine: str, type_: Type, nom: str) -> str:
    """Le plus long certificat de ce membre, dernier remplaçant compris, doit tenir dans un CN X.509 (64 caractères)."""
    l.machine_origine(origine, nom)
    suffixe = SUFFIXE_ORDRES if type_ is Type.TELEPHONE else ""
    if len(f"{type_.value}-{origine}.r{l.NUMERO_MAX}{suffixe}") > 64:
        raise ErreurFederation("champ_invalide", f"{nom} : nom trop long")
    return origine


def nom_de_membre(permis: tuple[Type, ...], *, numero: bool = False) -> l.Validateur:
    """Validateur d'un nom qualifié ``<organisation>/<CN>`` limité à certains types, sans clé d'ordres. ``numero`` : admet
    un remplaçant (chemin d'un message) ; sinon, nom d'origine seulement."""
    def valider(valeur, nom: str) -> str:
        organisation, _, cn = l.nom_qualifie(valeur, nom).partition("/")
        try:
            membre = lire_cn(cn, permis)
            if membre.cn == cn and (numero or not membre.machine or l.separer_numero(membre.nom)[1] == 1):
                return f"{organisation}/{cn}"
        except ErreurFederation:
            pass
        raise ErreurFederation("champ_invalide", f"{nom} : ce type de membre n'est pas admis ici")
    return valider
