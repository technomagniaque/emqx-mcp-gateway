"""Réglages d'une zone, signés par un certificat de **secours** seulement (§ 3).

    {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": "…", "levee": true,
     "ouverture": "sensible", "nomination": "secours", "seuil": 1,
     "successeur": "principal_et_administrateur", "vol": 1, "secours_partage": "deux_juges",
     "genres": ["telephone", "cle_materielle"],
     "administrateurs": {"mobile-a1": {"genre": "telephone", "groupe": null,
                                     "cle": "<SHA-256 de la clé publique>"}}, "decisions": []}

Ils nomment les administrateurs, dont la preuve remet un numéro en service. Le contrôleur ne peut pas les changer : volé,
il inscrirait le téléphone du voleur dans le groupe principal et signerait toutes les preuves avec.

``seuil`` : 1, un secours suffit ; 2, il en faut deux, ou un secours et un administrateur (``accords``). C'est le seuil **en
vigueur** qui juge le document suivant : ``exiger_seuil``.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Set
from dataclasses import replace
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from . import lecture as l
from .certificats import MAX_SIGNATURE, Signataire, verifier_signature
from .confiance import Confiance
from .droits import controler_dates, lire_signature, signer_document
from .erreurs import ErreurFederation
from .membres import lire_groupe
from .preuves import MAX_CLE, lire_signee, preuve
from .numeros import (A_DEUX, CLE_MATERIELLE, DEUX_JUGES, JAMAIS, PAR_LE_SECOURS, PHRASE, PRINCIPAL_SEUL, SENSIBLE, TELEPHONE, TOUJOURS,
                      UN_ADMINISTRATEUR, Administrateur, Reglages)

MAX_REGLAGES = 1024 * 1024
MAX_ADMINISTRATEURS = 100
MAX_DECISIONS = 10000
MAX_ACCORDS_REGLAGES = 4
SEUILS = (1, 2)
VOLS = (1, 2, 3)
OUVERTURES = (SENSIBLE, TOUJOURS, JAMAIS)
GENRES = (TELEPHONE, CLE_MATERIELLE, PHRASE)
NOMINATIONS = (PAR_LE_SECOURS, A_DEUX)
SUCCESSEURS = (A_DEUX, PRINCIPAL_SEUL)
SECOURS_PARTAGE = (DEUX_JUGES, UN_ADMINISTRATEUR)
PREFIXE_REGLAGES = b"agentbus-reglages-v1\n"
PREFIXE_ACCORD = b"agentbus-reglages-accord-v1\n"


def _parmi(permis: tuple[str, ...]) -> l.Validateur:
    def lire(valeur: Any, nom: str) -> str:
        if valeur not in permis:
            raise ErreurFederation("champ_invalide", f"{nom} : {', '.join(permis)} attendu")
        return valeur
    return lire


CHAMPS_ADMINISTRATEUR = {"genre": _parmi(GENRES), "cle": l.empreinte_sha256, "groupe": l.facultatif(lire_groupe)}


def _un_de(permis: tuple[int, ...]) -> l.Validateur:
    def lire(valeur: Any, nom: str) -> int:
        if l.entier_positif(valeur, nom) not in permis:
            raise ErreurFederation("champ_invalide", f"{nom} : {', '.join(map(str, permis))} attendu")
        return valeur
    return lire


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
        table[l.machine(m, nom)] = Administrateur(**l.lire_champs(brut, CHAMPS_ADMINISTRATEUR, nom))
    exiger_cles_distinctes(table.values(), nom)
    return table


def exiger_cles_distinctes(administrateurs: Collection[Administrateur], nom: str) -> None:
    """Sinon, bloquer l'un des deux noms laisserait la même clé agir sous l'autre."""
    if len({a.cle for a in administrateurs}) != len(administrateurs):
        raise ErreurFederation("champ_invalide", f"{nom} : une clé n'appartient qu'à un administrateur")


def _lire_corps(corps: str) -> Reglages:
    c = l.lire_champs(l.lire_objet(corps, MAX_REGLAGES), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "version": l.entier_positif,
        "emis": l.date_utc, "levee": l.booleen, "ouverture": _parmi(OUVERTURES),
        "nomination": _parmi(NOMINATIONS), "seuil": _un_de(SEUILS), "successeur": _parmi(SUCCESSEURS), "vol": _un_de(VOLS),
        "secours_partage": _parmi(SECOURS_PARTAGE), "genres": _genres, "administrateurs": _administrateurs,
        "decisions": l.liste(l.empreinte_sha256, MAX_DECISIONS)}, "réglages")
    del c["v"]
    c["decisions"] = frozenset(c["decisions"])
    return Reglages(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def lire_accord_admin(valeur: Any, nom: str) -> dict[str, Any]:
    return l.lire_champs(valeur, {"cle": l.chaine(MAX_CLE * 2), "sig": l.chaine(MAX_SIGNATURE * 2)}, nom)


def cles_des_accords(bruts: Collection[dict[str, Any]], corps: str, maximum: int, octets: Callable[[str], bytes]) -> frozenset[str]:
    """Empreintes des clés dont la signature de ``corps`` est juste. Qu'elles comptent se juge ailleurs."""
    cles = [lire_signee({"texte": corps, **a}, "accord", maximum, octets)[1] for a in bruts]
    if len(set(cles)) != len(cles):
        raise ErreurFederation("champ_invalide", "un administrateur ne donne son accord qu'une fois")
    return frozenset(c for c in cles if c)


def ecrire_accords(corps: str, accords: Collection[tuple[ec.EllipticCurvePublicKey, bytes]]) -> list[dict[str, Any]]:
    return [{c: v for c, v in preuve(corps, cle, sig).items() if c != "texte"} for cle, sig in accords]


def _lire_document(brut: str | bytes) -> tuple[str, tuple[dict[str, Any], ...], tuple[dict[str, Any], ...]]:
    c = l.lire_champs(l.lire_objet(brut, MAX_REGLAGES), {
        "corps": l.chaine(MAX_REGLAGES), "signatures": l.liste(lire_signature, 16), "accords": l.liste(lire_accord_admin, MAX_ACCORDS_REGLAGES)},
        "document de réglages")
    return c["corps"], c["signatures"], c["accords"]


def lire_reglages(brut: str) -> Reglages:
    """Réglages déjà vérifiés et gardés."""
    return _lire_corps(_lire_document(brut)[0])


def empreinte_document(brut: str) -> str:
    """Empreinte d'un document déjà vérifié et gardé."""
    return lire_reglages(brut).empreinte


def octets_reglages(corps: str) -> bytes:
    return PREFIXE_REGLAGES + corps.encode("utf-8")


def octets_accord(corps: str) -> bytes:
    return PREFIXE_ACCORD + corps.encode("utf-8")


def signer_reglages(corps: str, signataires: list[Signataire], accords: Collection[tuple[ec.EllipticCurvePublicKey, bytes]] = ()) -> str:
    """``accords`` : (clé d'un administrateur, sa signature de ``octets_accord``)."""
    organisation = _lire_corps(corps).organisation
    signe = signer_document(corps, octets_reglages(corps), [(organisation, s) for s in signataires])
    return l.ecrire_json({**l.lire_objet(signe, MAX_REGLAGES), "accords": ecrire_accords(corps, accords)})


def verifier_reglages(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Reglages:
    """Signatures et dates. Le nombre de clés se juge avec les réglages en place : ``exiger_seuil``."""
    corps, signatures, bruts = _lire_document(brut)
    r = _lire_corps(corps)
    confiance.exiger_gestion(r.organisation, r.zone)
    if any((s["role"], s["organisation"]) != ("autorite", r.organisation) for s in signatures):
        raise ErreurFederation("reglages_non_signes", "seule l'organisation concernée signe ses réglages")
    certs = [confiance.verifier(s["cert_pem"], r.organisation, maintenant, r.empreinte) for s in signatures]
    if not confiance.regle_la_zone(certs):
        raise ErreurFederation("reglages_non_signes", "les réglages d'une zone se signent avec le secours")
    for s, cert in zip(signatures, certs, strict=True):
        verifier_signature(cert.cle, s["sig"], octets_reglages(corps))
    accords = cles_des_accords(bruts, corps, MAX_REGLAGES, octets_accord)
    controler_dates(r.emis, maintenant, r.version)
    if {l.separer_numero(m)[0] for m in r.administrateurs} & {a.machine for a in confiance.zone(r.zone).controleurs.values()}:
        raise ErreurFederation("champ_invalide", "la machine d'un contrôleur n'est pas un administrateur")
    return replace(r, fin_signatures=min(c.fin for c in certs), garde=any(c.garde for c in certs),
                   secours=frozenset(c.cn for c in certs), accords=accords)


def exiger_seuil(nouveau: Reglages, en_place: Reglages, administrateurs: Set[str]) -> None:
    """``administrateurs`` : clés des administrateurs de ``en_place`` qui comptent aujourd'hui pour toute la zone.

    Le seuil en place juge, même si ses réglages sont tombés avec leur signataire : une révocation ne le fait jamais descendre.
    Le monter demande déjà deux clés, ce qui prouve qu'elles existent : sinon la zone se fermerait elle-même."""
    if max(nouveau.seuil, en_place.seuil) == 2 and len(nouveau.secours) < 2 and not nouveau.accords & administrateurs:
        raise ErreurFederation("seuil_non_atteint", "il faut deux secours, ou un secours et un administrateur en règle")
