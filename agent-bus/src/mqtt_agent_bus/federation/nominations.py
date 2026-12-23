"""Second chemin pour **ajouter** un administrateur (§ 3) : le contrôleur principal et un administrateur, ensemble.

Le contrôleur signe le document ; chaque nomination porte l'accord signé d'un administrateur :

    {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "nom": "mobile-c", "genre": "telephone", "groupe": null,
     "cle": "<SHA-256 de la clé publique>", "emis": "…"}

Sans effet tant que le secours n'a pas choisi ce réglage. Volé seul, ni l'un ni l'autre ne nomme personne.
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
from .numeros import Administrateur, Nomination, Nominations
from .preuves import empreinte_texte, lire_signee
from .reglages import CHAMPS_ADMINISTRATEUR, MAX_ADMINISTRATEURS, exiger_cles_distinctes

MAX_NOMINATIONS = 256 * 1024
MAX_NOMINATION = 4096
PREFIXE_NOMINATIONS = b"agentbus-nominations-v1\n"
PREFIXE_NOMINATION = b"agentbus-nomination-v1\n"


def lire_nomination(texte: str) -> tuple[str, str, Nomination]:
    """(organisation, zone, nomination). L'application affiche qui est nommé à partir de **cette** lecture."""
    c = l.lire_champs(l.lire_objet(texte, MAX_NOMINATION), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "nom": l.machine,
        **CHAMPS_ADMINISTRATEUR, "emis": l.date_utc}, "nomination")
    return c["organisation"], c["zone"], Nomination(c["nom"], Administrateur(c["genre"], c["cle"], c["groupe"]), c["emis"],
                                                    empreinte_texte(texte))


def octets_nomination(texte: str) -> bytes:
    return PREFIXE_NOMINATION + texte.encode("utf-8")


def _nomination(valeur: Any, nom: str) -> tuple[str, str, Nomination]:
    texte, cle = lire_signee(valeur, nom, MAX_NOMINATION, octets_nomination)
    organisation, zone, n = lire_nomination(texte)
    return organisation, zone, replace(n, cle=cle)


def _lire_corps(corps: str) -> Nominations:
    c = l.lire_champs(l.lire_objet(corps, MAX_NOMINATIONS), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "mandat": l.entier_positif,
        "version": l.entier_positif, "emis": l.date_utc, "nominations": l.liste(_nomination, MAX_ADMINISTRATEURS)}, "nominations")
    del c["v"]
    if any((o, z) != (c["organisation"], c["zone"]) for o, z, _ in c["nominations"]):
        raise ErreurFederation("champ_invalide", "nomination donnée pour une autre zone ou une autre organisation")
    toutes = c["nominations"] = tuple(n for _, _, n in c["nominations"])
    if len({n.nom for n in toutes}) != len(toutes):
        raise ErreurFederation("champ_invalide", "un nom n'est nommé qu'une fois")
    exiger_cles_distinctes([n.administrateur for n in toutes], "nominations")
    if any(n.emis > c["emis"] + TOLERANCE_HORLOGE for n in toutes):
        raise ErreurFederation("dates_incoherentes", "nomination datée après le document qui la contient")
    return Nominations(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def octets_nominations(corps: str) -> bytes:
    return PREFIXE_NOMINATIONS + corps.encode("utf-8")


def signer_nominations(corps: str, signataire: Signataire) -> str:
    _lire_corps(corps)
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets_nominations(corps))).decode("ascii")})


def verifier_nominations(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Nominations:
    """Signature et dates. Si une nomination compte : ``numeros.py``, avec les réglages de la zone."""
    c = l.lire_champs(l.lire_objet(brut, MAX_NOMINATIONS), {
        "corps": l.chaine(MAX_NOMINATIONS), "cert_pem": l.chaine(MAX_CERT_PEM),
        "sig": l.base64_strict(MAX_SIGNATURE)}, "document de nominations")
    n = _lire_corps(c["corps"])
    confiance.exiger_gestion(n.organisation, n.zone)
    cert = confiance.verifier(c["cert_pem"], n.organisation, maintenant, n.empreinte)
    if not confiance.signe_pour(cert, n.zone, n.mandat):
        raise ErreurFederation("nominations_non_signees", "signature ni du contrôleur de la zone ni du secours")
    verifier_signature(cert.cle, c["sig"], octets_nominations(c["corps"]))
    controler_dates(n.emis, maintenant, n.version, n.mandat)
    if {l.separer_numero(x.nom)[0] for x in n.nominations} & {a.machine for a in confiance.zone(n.zone).controleurs.values()}:
        raise ErreurFederation("champ_invalide", "la machine d'un contrôleur n'est pas un administrateur")
    return replace(n, garde=cert.garde, cert_pem=c["cert_pem"])
