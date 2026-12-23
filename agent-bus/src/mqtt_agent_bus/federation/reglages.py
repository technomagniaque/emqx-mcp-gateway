"""Réglages d'une zone, signés par un certificat de **secours** seulement (§ 3).

    {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": "…", "levee": true,
     "ouverture": "sensible", "nomination": "secours", "genres": ["telephone", "cle_materielle"],
     "administrateurs": {"mobile-a1": {"genre": "telephone", "groupe": null,
                                     "cle": "<SHA-256 de la clé publique>"}}, "decisions": []}

Ils nomment les administrateurs, dont la preuve remet un numéro en service. Le contrôleur ne peut pas les changer : volé,
il inscrirait le téléphone du voleur dans le groupe principal et signerait toutes les preuves avec.
"""
from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import datetime
from typing import Any

from . import lecture as l
from .certificats import Signataire, verifier_signature
from .confiance import Confiance
from .droits import controler_dates, lire_document, signer_document
from .erreurs import ErreurFederation
from .numeros import CLE_MATERIELLE, PHRASE, TELEPHONE, Administrateur, Reglages

MAX_REGLAGES = 1024 * 1024
MAX_ADMINISTRATEURS = 100
MAX_DECISIONS = 10000
GENRES = (TELEPHONE, CLE_MATERIELLE, PHRASE)
OUVERTURES = ("sensible", "toujours", "jamais")
NOMINATIONS = ("secours", "principal_et_administrateur")
PREFIXE_REGLAGES = b"agentbus-reglages-v1\n"


def _parmi(permis: tuple[str, ...]) -> l.Validateur:
    def lire(valeur: Any, nom: str) -> str:
        if valeur not in permis:
            raise ErreurFederation("champ_invalide", f"{nom} : {', '.join(permis)} attendu")
        return valeur
    return lire


def _reserve(quoi: str) -> ErreurFederation:
    """Valeur prévue au contrat, sans code derrière. L'ignorer ferait croire au propriétaire qu'elle protège sa zone."""
    return ErreurFederation("reglage_non_pris_en_charge", f"pas encore pris en charge : {quoi}")


def _genres(valeur: Any, nom: str) -> frozenset[str]:
    genres = l.liste(_parmi(GENRES), len(GENRES))(valeur, nom)
    if not genres:
        raise ErreurFederation("champ_invalide", f"{nom} : au moins un genre attendu")
    return frozenset(genres)


def _administrateurs(valeur: Any, nom: str) -> dict[str, Administrateur]:
    if not isinstance(valeur, dict) or len(valeur) > MAX_ADMINISTRATEURS:
        raise ErreurFederation("champ_invalide", f"{nom} : table de {MAX_ADMINISTRATEURS} administrateurs au plus attendue")
    table: dict[str, Administrateur] = {}
    for m, brut in valeur.items():
        a = l.lire_champs(brut, {"genre": _parmi(GENRES), "cle": l.empreinte_sha256, "groupe": l.facultatif(l.machine_origine)}, nom)
        if a["groupe"] is not None:
            raise _reserve("un administrateur limité à un groupe")
        table[l.machine(m, nom)] = Administrateur(a["genre"], a["cle"])
    if len({a.cle for a in table.values()}) != len(table):
        # Bloquer l'un des deux noms laisserait la même clé agir sous l'autre.
        raise ErreurFederation("champ_invalide", f"{nom} : une clé n'appartient qu'à un administrateur")
    return table


def _lire_corps(corps: str) -> Reglages:
    c = l.lire_champs(l.lire_objet(corps, MAX_REGLAGES), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "version": l.entier_positif,
        "emis": l.date_utc, "levee": l.booleen, "ouverture": _parmi(OUVERTURES),
        "nomination": _parmi(NOMINATIONS), "genres": _genres, "administrateurs": _administrateurs,
        "decisions": l.liste(l.empreinte_sha256, MAX_DECISIONS)}, "réglages")
    del c["v"]
    for champ, seule in (("ouverture", OUVERTURES[0]), ("nomination", NOMINATIONS[0])):
        if c[champ] != seule:
            raise _reserve(f"{champ} : {c[champ]}")
    c["decisions"] = frozenset(c["decisions"])
    return Reglages(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def empreinte_document(brut: str) -> str:
    """Empreinte d'un document déjà vérifié et gardé."""
    return _lire_corps(lire_document(brut, MAX_REGLAGES, "document de réglages")[0]).empreinte


def octets_reglages(corps: str) -> bytes:
    return PREFIXE_REGLAGES + corps.encode("utf-8")


def signer_reglages(corps: str, signataires: list[Signataire]) -> str:
    organisation = _lire_corps(corps).organisation
    return signer_document(corps, octets_reglages(corps), [(organisation, s) for s in signataires])


def verifier_reglages(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Reglages:
    corps, signatures = lire_document(brut, MAX_REGLAGES, "document de réglages")
    r = _lire_corps(corps)
    confiance.exiger_gestion(r.organisation, r.zone)
    if any((s["role"], s["organisation"]) != ("autorite", r.organisation) for s in signatures):
        raise ErreurFederation("reglages_non_signes", "seule l'organisation concernée signe ses réglages")
    certs = [confiance.verifier(s["cert_pem"], r.organisation, maintenant, r.empreinte) for s in signatures]
    if not confiance.regle_la_zone(certs):
        raise ErreurFederation("reglages_non_signes", "les réglages d'une zone se signent avec le secours")
    for s, cert in zip(signatures, certs, strict=True):
        verifier_signature(cert.cle, s["sig"], octets_reglages(corps))
    controler_dates(r.emis, maintenant, r.version)
    if {l.separer_numero(m)[0] for m in r.administrateurs} & {a.machine for a in confiance.zone(r.zone).controleurs.values()}:
        raise ErreurFederation("champ_invalide", "la machine d'un contrôleur n'est pas un administrateur")
    return replace(r, fin_signatures=min(c.fin for c in certs), garde=any(c.garde for c in certs))
