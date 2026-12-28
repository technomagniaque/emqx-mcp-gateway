"""Clés d'ordres des téléphones, retenues par leur contrôleur (§ 3).

    {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": null, "mandat": 1, "version": 1, "emis": "…",
     "cles": {"mobile-a": {"cle": "<SHA-256 de la clé publique>", "depuis": "…", "accords": [{"texte", "cle", "sig"}]}}}

L'autorité des appareils est en ligne : son certificat ne suffit donc pas pour un ordre. Le contrôleur n'inscrit ici qu'une clé dont il
a vérifié le témoin (§ 7), et une clé ne compte qu'avec l'accord d'un administrateur de toute la zone, jugé dans ``numeros.py`` : seul, il pourrait
inscrire la sienne et donner des ordres présentés comme ceux d'une personne. ``groupe`` : ``null`` pour toute la zone, sinon celui du sous-contrôleur qui signe.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import replace
from datetime import datetime
from typing import Any

from . import lecture as l
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, Signataire, verifier_signature
from .confiance import Confiance
from .droits import controler_dates
from .enveloppe import TOLERANCE_HORLOGE
from .erreurs import ErreurFederation
from .membres import lire_groupe
from .numeros import Accord, ClesOrdres
from .preuves import empreinte_cle, empreinte_texte, lire_signee

MAX_CLES_ORDRES = 1024 * 1024
MAX_TELEPHONES, MAX_ACCORDS, MAX_TEXTE = 1000, 4, 4096
PREFIXE_CLES_ORDRES = b"agentbus-cles-ordres-v1\n"
PREFIXE_ACCORD_CLE = b"agentbus-cle-ordres-accord-v1\n"


def octets_accord_cle(texte: str) -> bytes:
    return PREFIXE_ACCORD_CLE + texte.encode("utf-8")


def ecrire_accord_cle(organisation: str, zone: str, groupe: str | None, machine: str, cle: str, emis: datetime) -> str:
    return l.ecrire_json({"v": 1, "organisation": organisation, "zone": zone, "groupe": groupe, "machine": machine, "cle": cle, "emis": l.ecrire_date(emis)})


def lire_accord_cle(texte: str) -> dict[str, Any]:
    """Ce que l'administrateur a lu avant de signer : une clé, pour un téléphone, dans un document. ``emis`` distingue deux accords pour la même clé."""
    return l.lire_champs(l.lire_objet(texte, MAX_TEXTE), {"v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "groupe": l.facultatif(lire_groupe),
                                                         "machine": l.machine, "cle": l.empreinte_sha256, "emis": l.date_utc}, "accord")


def _accord(valeur: Any, nom: str) -> tuple[dict[str, Any], Accord]:
    texte, cle = lire_signee(valeur, nom, MAX_TEXTE, octets_accord_cle)
    return lire_accord_cle(texte), Accord(empreinte_texte(texte), cle)


_CLE = {"cle": l.empreinte_sha256, "depuis": l.date_utc, "accords": l.liste(_accord, MAX_ACCORDS)}


def _cles(valeur: Any, nom: str) -> dict[str, dict[str, Any]]:
    if not isinstance(valeur, dict) or len(valeur) > MAX_TELEPHONES:
        raise ErreurFederation("champ_invalide", f"{nom} : table de {MAX_TELEPHONES} téléphones au plus attendue")
    table = {l.machine(m, nom): l.lire_champs(brut, _CLE, nom) for m, brut in valeur.items()}
    if len({c["cle"] for c in table.values()}) != len(table):
        raise ErreurFederation("champ_invalide", f"{nom} : une clé n'appartient qu'à un téléphone")
    return table


def _lire_corps(corps: str) -> ClesOrdres:
    c = l.lire_champs(l.lire_objet(corps, MAX_CLES_ORDRES), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "groupe": l.facultatif(lire_groupe),
        "mandat": l.entier_positif, "version": l.entier_positif, "emis": l.date_utc, "cles": _cles}, "clés d'ordres")
    del c["v"]
    if any(x["depuis"] > c["emis"] + TOLERANCE_HORLOGE for x in c["cles"].values()):
        raise ErreurFederation("dates_incoherentes", "clé datée après le document qui la contient")
    for m, x in c["cles"].items():
        for lu, _ in x["accords"]:
            if (lu["organisation"], lu["zone"], lu["groupe"], lu["machine"], lu["cle"]) != (c["organisation"], c["zone"], c["groupe"], m, x["cle"]):
                raise ErreurFederation("champ_invalide", f"{m} : accord donné pour une autre clé ou un autre document")
            if lu["emis"] > c["emis"] + TOLERANCE_HORLOGE:
                raise ErreurFederation("dates_incoherentes", f"{m} : accord daté après le document qui le contient")
    c["accords"] = {m: tuple(a for _, a in x["accords"]) for m, x in c["cles"].items()}
    c["cles"] = {m: x["cle"] for m, x in c["cles"].items()}
    return ClesOrdres(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def octets_cles_ordres(corps: str) -> bytes:
    return PREFIXE_CLES_ORDRES + corps.encode("utf-8")


def signer_cles_ordres(corps: str, signataire: Signataire) -> str:
    _lire_corps(corps)
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets_cles_ordres(corps))).decode("ascii")})


def lire_cles_ordres(brut: str) -> ClesOrdres:
    """Sans juger la signature."""
    c = l.lire_champs(l.lire_objet(brut, MAX_CLES_ORDRES), {"corps": l.chaine(MAX_CLES_ORDRES), "cert_pem": l.quelconque, "sig": l.quelconque}, "document de clés d'ordres")
    return _lire_corps(c["corps"])


def verifier_cles_ordres(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> ClesOrdres:
    c = l.lire_champs(l.lire_objet(brut, MAX_CLES_ORDRES), {
        "corps": l.chaine(MAX_CLES_ORDRES), "cert_pem": l.chaine(MAX_CERT_PEM),
        "sig": l.base64_strict(MAX_SIGNATURE)}, "document de clés d'ordres")
    k = _lire_corps(c["corps"])
    confiance.exiger_gestion(k.organisation, k.zone)
    cert = confiance.verifier(c["cert_pem"], k.organisation, maintenant, k.empreinte)
    if not confiance.signe_pour_groupe(cert, k.zone, k.groupe, k.mandat):
        raise ErreurFederation("cles_ordres_non_signees", "ce signataire ne retient pas les clés de ces téléphones")
    verifier_signature(cert.cle, c["sig"], octets_cles_ordres(c["corps"]))
    controler_dates(k.emis, maintenant, k.version, k.mandat)
    return replace(k, signataire=cert.cn, garde=cert.garde, cle_signataire=empreinte_cle(cert.cle))
