"""Listes de révocation signées par chaque organisation (§ 2).

Sans elles, un appareil volé resterait accepté par chaque zone qui n'aurait pas corrigé son fichier à la main.
Chaque signataire (contrôleur d'une zone, ou certificat de secours) a sa propre liste ; elles s'additionnent.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from . import lecture as l
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, Signataire, verifier_signature
from .confiance import Confiance
from .droits import controler_version
from .enveloppe import TOLERANCE_HORLOGE
from .erreurs import ErreurFederation

MAX_REVOCATIONS = 1024 * 1024
MAX_EMPREINTES = 10000
SILENCE_MAX = timedelta(days=30)
PREFIXE_REVOCATIONS = b"agentbus-revocations-v1\n"


@dataclass(frozen=True)
class Revocations:
    organisation: str
    version: int
    emis: datetime
    revoques: tuple[str, ...]
    empreinte: str
    signataire: str = ""          # CN de l'auteur de la liste, prouvé par son certificat

    def silencieuse(self, maintenant: datetime) -> bool:
        """Vraie si l'organisation n'a rien republié depuis 30 jours : une passerelle retient peut-être la suite."""
        return maintenant - self.emis > SILENCE_MAX


def _lire_corps(corps: str) -> Revocations:
    c = l.lire_champs(l.lire_objet(corps, MAX_REVOCATIONS), {
        "v": l.version_1, "organisation": l.identifiant, "version": l.entier_positif, "emis": l.date_utc,
        "revoques": l.liste(l.empreinte_sha256, MAX_EMPREINTES)}, "révocations")
    del c["v"]
    return Revocations(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def octets_revocations(corps: str) -> bytes:
    return PREFIXE_REVOCATIONS + corps.encode("utf-8")


def signer_revocations(corps: str, signataire: Signataire) -> str:
    _lire_corps(corps)
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets_revocations(corps))).decode("ascii")})


def verifier_revocations(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Revocations:
    c = l.lire_champs(l.lire_objet(brut, MAX_REVOCATIONS), {
        "corps": l.chaine(MAX_REVOCATIONS), "cert_pem": l.chaine(MAX_CERT_PEM),
        "sig": l.base64_strict(MAX_SIGNATURE)}, "liste de révocation")
    liste = _lire_corps(c["corps"])
    cert = confiance.verifier(c["cert_pem"], liste.organisation, maintenant)
    zones = [z for z, d in confiance.zones.items() if liste.organisation in d.organisations]
    if cert.cn != f"admin-{liste.organisation}" and not any(confiance.signe_pour(cert, z) for z in zones):
        raise ErreurFederation("revocations_non_signees", "signature ni d'un contrôleur ni du certificat de secours")
    verifier_signature(cert.cle, c["sig"], octets_revocations(c["corps"]))
    if liste.emis > maintenant + TOLERANCE_HORLOGE:
        raise ErreurFederation("dates_incoherentes", "liste datée dans le futur")
    controler_version(liste.version, liste.emis)
    return replace(liste, signataire=cert.cn)
