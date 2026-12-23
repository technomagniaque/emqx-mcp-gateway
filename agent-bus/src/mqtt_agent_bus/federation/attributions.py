"""Attributions : identifiants que le contrôleur principal confie à chaque sous-contrôleur (§ 3).

L'identifiant **est** le nom de machine du certificat (``telephone-<id>``, ``agent-<id>``). Le retirer de la liste
coupe aussitôt son porteur, sans attendre une liste de révocation. Ces documents ne sortent pas de la zone et de
sa passerelle.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from . import lecture as l
from .certificats import Signataire
from .confiance import Confiance
from .droits import controler_dates, lire_document, lire_mandats, signer_document, verifier_autorites
from .enveloppe import EnveloppeVerifiee
from .erreurs import ErreurFederation
from .membres import DE_GROUPE, PRINCIPAL, SUFFIXE_ORDRES, Type, exiger_nom_creable, nom_de_membre
from .numeros import Identifiants

MAX_ATTRIBUTION = 1024 * 1024
MAX_IDENTIFIANTS = 10000          # téléphones et agents ensemble
PREFIXE_ATTRIBUTIONS = b"agentbus-attributions-v1\n"


@dataclass(frozen=True)
class Attribution:
    zone: str
    souscontroleur: str           # groupe qualifié ``<organisation>/<nom>``
    mandats: Mapping[str, int]
    version: int
    emis: datetime
    telephones: tuple[str, ...]
    agents: tuple[str, ...]
    empreinte: str
    fin_signatures: datetime | None = None
    garde: bool = False


def _identifiant(type_: Type) -> l.Validateur:
    def valider(valeur: Any, nom: str) -> str:
        if exiger_nom_creable(valeur, type_, nom) == PRINCIPAL or valeur.endswith(SUFFIXE_ORDRES):
            raise ErreurFederation("champ_invalide", f"{nom} : nom réservé")
        return valeur
    return valider


def _souscontroleur(valeur: Any, nom: str) -> str:
    organisation, _, machine = l.nom_qualifie(valeur, nom).partition("/")
    nom_de_membre((Type.SOUSCONTROLEUR,))(f"{organisation}/{Type.SOUSCONTROLEUR.value}-{machine}", nom)
    exiger_nom_creable(machine, Type.SOUSCONTROLEUR, nom)
    return valeur


def _lire_corps(corps: str) -> Attribution:
    telephones, agents = (l.liste(_identifiant(t), MAX_IDENTIFIANTS) for t in (Type.TELEPHONE, Type.AGENT))
    c = l.lire_champs(l.lire_objet(corps, MAX_ATTRIBUTION), {
        "v": l.version_1, "zone": l.identifiant, "souscontroleur": _souscontroleur, "mandats": lire_mandats,
        "version": l.entier_positif, "emis": l.date_utc, "telephones": telephones, "agents": agents},
        "attribution")
    del c["v"]
    tous = [*c["telephones"], *c["agents"]]
    if len(tous) > MAX_IDENTIFIANTS:
        raise ErreurFederation("champ_invalide", f"attribution : {MAX_IDENTIFIANTS} identifiants au plus")
    if len(set(tous)) != len(tous):
        raise ErreurFederation("identifiant_en_double", "un identifiant ne sert qu'une fois dans la zone")
    return Attribution(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def octets_attribution(corps: str) -> bytes:
    return PREFIXE_ATTRIBUTIONS + corps.encode("utf-8")


def signer_attribution(corps: str, signatures: list[tuple[str, Signataire]]) -> str:
    _lire_corps(corps)
    return signer_document(corps, octets_attribution(corps), signatures)


def verifier_attribution(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Attribution:
    """Signée comme les droits de la zone ; jamais par le sous-contrôleur lui-même."""
    corps, signatures = lire_document(brut, MAX_ATTRIBUTION, "attribution")
    a = _lire_corps(corps)
    confiance.exiger_gestion(a.souscontroleur.partition("/")[0], a.zone)
    fin, garde = verifier_autorites(signatures, octets_attribution(corps), confiance, a.zone, a.mandats, maintenant,
                                    a.empreinte)
    controler_dates(a.emis, maintenant, a.version, *a.mandats.values())
    return replace(a, fin_signatures=fin, garde=garde)


class Attributions:
    """Attributions en vigueur des zones dont on a la charge. Immuable : ``avec`` rend une copie."""

    def __init__(self, documents: Mapping[tuple[str, str], Attribution] | None = None):
        self.documents = dict(documents or {})
        self._par_machine: dict[tuple[str, str], tuple[Type, str]] = {}
        for a in self.documents.values():
            for type_, noms in ((Type.TELEPHONE, a.telephones), (Type.AGENT, a.agents)):
                for nom in noms:
                    if (a.zone, nom) in self._par_machine:
                        raise ErreurFederation("identifiant_en_double", "identifiant déjà confié à un autre groupe")
                    self._par_machine[a.zone, nom] = type_, a.souscontroleur
        chefs = [(a.zone, a.souscontroleur.partition("/")[2]) for a in self.documents.values()]
        if len(set(chefs)) != len(chefs) or any(c in self._par_machine for c in chefs):
            raise ErreurFederation("identifiant_en_double", "identifiant déjà porté par un sous-contrôleur")

    def avec(self, a: Attribution) -> Attributions:
        """Remplace le document de ce sous-contrôleur. Un identifiant passe d'un groupe à l'autre en deux temps :
        retiré du premier, puis ajouté au second."""
        return Attributions({**self.documents, (a.zone, a.souscontroleur): a})

    def exiger(self, zone: str, machine: str, type_: Type, groupe: str) -> None:
        """Le groupe écrit dans le certificat doit être encore celui que le contrôleur principal attribue."""
        attendu = None if groupe.partition("/")[2] == PRINCIPAL else (type_, groupe)
        if self._par_machine.get((zone, machine)) != attendu:
            raise ErreurFederation("identifiant_non_attribue", "cet identifiant n'est pas, ou plus, confié à ce groupe")

    def identifiants(self, zone: str, groupe: str, type_: Type) -> tuple[str, ...]:
        a = self.documents.get((zone, groupe))
        return () if a is None else a.telephones if type_ is Type.TELEPHONE else a.agents

    def controler_auteur(self, e: EnveloppeVerifiee) -> None:
        """À chaque message, dans la zone d'origine et à sa passerelle : elles seules ont ces documents."""
        if e.auteur is None:
            raise ErreurFederation("origine_non_verifiee", "la signature d'origine n'a pas été vérifiée")
        if e.auteur.membre.type in DE_GROUPE:
            self.exiger(e.message.zone_origine, e.origine, e.auteur.membre.type, e.auteur.groupe or "")

    def situer(self, e: EnveloppeVerifiee, confiance: Confiance, identifiants: Identifiants,
               telephone: str | None = None) -> EnveloppeVerifiee:
        """À faire dans la zone de destination et à sa passerelle, avant ``autoriser_entree`` ou ``autoriser_interne`` :
        trouve le groupe du destinataire et tranche son numéro. ``telephone`` : groupe inscrit dans la table des membres
        de la passerelle si ``vers`` est un téléphone. Groupe ``None`` : ni téléphone ni membre d'un groupe attribué ;
        seul le champ « destinataires » le juge alors."""
        zone, origine = e.message.zone_destination, e.vers.machine
        groupe = telephone
        if telephone is not None:
            self.exiger(zone, origine, Type.TELEPHONE, telephone)
        elif (zone, origine) in self._par_machine:
            groupe = self._par_machine[zone, origine][1]
        chefs = [g.partition("/")[0] for z, g in self.documents if z == zone and g.partition("/")[2] == origine]
        gestion = confiance.zone(zone)
        organisations = chefs or [o for o in gestion.organisations if gestion.est_controleur(e.vers, o)] or gestion.organisations
        possibles = [groupe] if groupe else [f"{o}/{PRINCIPAL}" for o in organisations]
        verdict = identifiants.juger(zone, e.message.vers.machine, possibles, trancher=True)
        return replace(e, groupe_destinataire=groupe, refus_destinataire=verdict.refus, situe=True)
