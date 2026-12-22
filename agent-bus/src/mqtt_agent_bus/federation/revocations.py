"""Listes de révocation signées par chaque organisation (§ 2).

Sans elles, un appareil volé resterait accepté par chaque zone qui n'aurait pas corrigé son fichier à la main.
Chaque signataire (secours, contrôleur d'une zone, sous-contrôleur) a sa propre liste ; elles s'additionnent.
Celle d'un sous-contrôleur n'agit que sur les membres de son groupe.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from . import lecture as l
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, Signataire, verifier_signature
from .confiance import Confiance
from .droits import controler_dates
from .erreurs import ErreurFederation
from .membres import PRINCIPAL, Type, lire_cn

MAX_REVOCATIONS = 1024 * 1024
MAX_EMPREINTES = 10000
SILENCE_MAX = timedelta(days=30)
PREFIXE_REVOCATIONS = b"agentbus-revocations-v1\n"


@dataclass(frozen=True)
class Revocations:
    organisation: str
    mandat: int
    version: int
    emis: datetime
    revoques: tuple[str, ...]
    groupes: tuple[str, ...]      # sous-contrôleurs révoqués : tout leur groupe est coupé avec eux
    empreinte: str
    signataire: str = ""          # CN de l'auteur de la liste, prouvé par son certificat

    def silencieuse(self, maintenant: datetime) -> bool:
        """Vraie si l'organisation n'a rien republié depuis 30 jours : une passerelle retient peut-être la suite."""
        return maintenant - self.emis > SILENCE_MAX


def _groupe(valeur: object, nom: str) -> str:
    if valeur == PRINCIPAL:
        raise ErreurFederation("champ_invalide", f"{nom} : le groupe principal ne se révoque pas en bloc")
    return l.machine(valeur, nom)


def _lire_corps(corps: str) -> Revocations:
    c = l.lire_champs(l.lire_objet(corps, MAX_REVOCATIONS), {
        "v": l.version_1, "organisation": l.identifiant, "mandat": l.entier_positif, "version": l.entier_positif, "emis": l.date_utc,
        "revoques": l.liste(l.empreinte_sha256, MAX_EMPREINTES), "groupes": l.liste(_groupe, 1000)}, "révocations")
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
    if cert.cn.startswith(f"{Type.SOUSCONTROLEUR.value}-"):
        if liste.groupes:
            raise ErreurFederation("revocations_non_signees", "un sous-contrôleur ne révoque aucun groupe")
    elif cert.cn != f"admin-{liste.organisation}" and not any(confiance.signe_pour(cert, z, liste.mandat) for z in zones):
        raise ErreurFederation("revocations_non_signees", "signature ni d'un contrôleur ni du certificat de secours")
    verifier_signature(cert.cle, c["sig"], octets_revocations(c["corps"]))
    controler_dates(liste.emis, maintenant, liste.version, liste.mandat)
    return replace(liste, signataire=cert.cn)


def appliquer(confiance: Confiance, documents: Iterable[str], maintenant: datetime) -> tuple[
        Confiance, dict[str, ErreurFederation]]:
    """Confiance qui tient compte de toutes les listes gardées, et raison de chaque liste écartée.

    À refaire en entier à chaque nouvelle liste, à partir de la confiance locale : celle d'un signataire révoqué
    cesse ainsi d'agir aussitôt. Le secours passe d'abord, puis les contrôleurs, puis les sous-contrôleurs.
    Un rang n'agit que sur les rangs suivants : deux contrôleurs qui se révoquent l'un l'autre restent révoqués tous
    les deux, quel que soit l'ordre d'arrivée ; seul le secours rend la liste d'un contrôleur inactive.
    """
    restants, raisons = list(documents), dict[str, ErreurFederation]()
    for type_ in (Type.ADMIN, Type.CONTROLEUR, Type.SOUSCONTROLEUR):
        retenues: dict[str, Revocations] = {}
        for brut in restants:
            try:
                liste = verifier_revocations(brut, confiance, maintenant)
            except ErreurFederation as exc:
                raisons[brut] = exc
                continue
            if lire_cn(liste.signataire).type is type_:
                retenues[brut] = liste
        for liste in retenues.values():
            confiance = confiance.avec_revocations(liste.organisation, liste.signataire, liste.revoques, liste.groupes)
        restants = [b for b in restants if b not in retenues]
    return confiance, {b: raisons[b] for b in restants}
