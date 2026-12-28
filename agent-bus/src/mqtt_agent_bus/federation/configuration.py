"""Configuration d'une passerelle, signée par l'organisation à qui elle appartient (§ 5).

    {"v": 1, "organisation": "organisation-a", "passerelle": "passerelle-1", "zone": "zone-a", "mandat": 1, "version": 1, "emis": "…",
     "membres": [{"nom": "organisation-a/connecteur-zone-a", "zones": ["zone-a"], "groupe": null, "par": null}],
     "coupures": [], "limites": {"reserve": 1000, "par_seconde": 30}}

Le document est complet : il remplace le précédent. ``zone`` : celle dont le contrôleur signe, avec son ``mandat``. Les zones admises
(« de gestion ») sont dans le fichier local de la passerelle, jamais ici : une configuration ne change pas qui peut configurer."""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from . import lecture as l
from cryptography import x509

from .certificats import Signataire, verifier_signature
from .confiance import Confiance
from .droits import controler_dates, lire_document, signer_document
from .erreurs import ErreurFederation
from .membres import Type, lire_cn
from .table import Inscrit, Table

MAX_CONFIGURATION, MAX_LISTE_DES_LIENS = 1024 * 1024, 256 * 1024
MAX_MEMBRES, MAX_ZONES = 10_000, 1000
RESERVE, PAR_SECONDE = (10, 100_000), (1, 10_000)
PREFIXE = b"agentbus-passerelle-v1\n"


@dataclass(frozen=True)
class Configuration:
    organisation: str
    passerelle: str
    zone: str
    mandat: int
    version: int
    emis: datetime
    membres: tuple[Inscrit, ...]
    coupures: frozenset[str]
    reserve: int
    par_seconde: int
    empreinte: str
    liste_des_liens: str | None = None      # liste de révocation de l'autorité « liens », pour ``entree.py`` ; elle ne vaut que par sa propre signature

    @property
    def nom(self) -> str:
        return f"{self.organisation}/{self.passerelle}"

    @property
    def table(self) -> Table:
        return Table(self.membres, self.coupures)

    def exiger_gestionnaire(self, gestion: frozenset[str]) -> None:
        """Sans ce connecteur, plus personne ne pourrait envoyer la configuration suivante."""
        if not any((i := self.table.ligne(f"connecteur-{zone}")) and i.nom.partition("/")[0] == self.organisation for zone in gestion):
            raise ErreurFederation("passerelle_fermee", "il faut garder en service le connecteur d'une zone de gestion")


def _entre(bornes: tuple[int, int]) -> l.Validateur:
    def lire(valeur: Any, nom: str) -> int:
        if not bornes[0] <= l.entier_positif(valeur, nom) <= bornes[1]:
            raise ErreurFederation("champ_invalide", f"{nom} : de {bornes[0]} à {bornes[1]}")
        return valeur
    return lire


def nom_de_passerelle(valeur: Any, nom: str) -> str:
    return lire_cn(l.identifiant(valeur, nom), (Type.PASSERELLE,)).cn


def _limites(valeur: Any, nom: str) -> dict[str, int]:
    return l.lire_champs(valeur, {"reserve": _entre(RESERVE), "par_seconde": _entre(PAR_SECONDE)}, nom)


def _liste_des_liens(valeur: Any, nom: str) -> str:
    """Une seule liste PEM. Qui l'a signée se juge là où l'autorité des liens est connue : par l'outil qui la fait, puis par ``entree``."""
    try:
        x509.load_pem_x509_crl(l.chaine(MAX_LISTE_DES_LIENS)(valeur, nom).encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise ErreurFederation("champ_invalide", f"{nom} : liste de révocation PEM attendue") from exc
    return valeur


def lire_membre(valeur: Any, nom: str) -> Inscrit:
    c = l.lire_champs(valeur, {"nom": l.nom_qualifie, "zones": l.liste(l.identifiant, MAX_ZONES), "groupe": l.facultatif(l.nom_qualifie),
                               "par": l.facultatif(l.nom_qualifie)}, nom)
    return Inscrit(c["nom"], frozenset(c["zones"]), c["groupe"], c["par"])


def lire_corps(corps: str) -> Configuration:
    c = l.lire_champs(l.lire_objet(corps, MAX_CONFIGURATION), {
        "v": l.version_1, "organisation": l.identifiant, "passerelle": nom_de_passerelle, "zone": l.identifiant, "mandat": l.entier_positif,
        "version": l.entier_positif, "emis": l.date_utc, "membres": l.liste(lire_membre, MAX_MEMBRES),
        "coupures": l.liste(l.nom_qualifie, MAX_MEMBRES), "limites": _limites, "liste_des_liens": l.facultatif(_liste_des_liens)}, "configuration")
    resultat = Configuration(c["organisation"], c["passerelle"], c["zone"], c["mandat"], c["version"], c["emis"], tuple(c["membres"]),
                             frozenset(c["coupures"]), **c["limites"], empreinte=hashlib.sha256(corps.encode()).hexdigest(), liste_des_liens=c["liste_des_liens"])
    if any(i.nom == resultat.nom for i in resultat.membres):
        raise ErreurFederation("champ_invalide", "une passerelle n'est pas membre d'elle-même")
    Table(resultat.membres, resultat.coupures)     # la table se juge ici : un gestionnaire l'apprend avant l'envoi
    return resultat


def lire_configuration(brut: str) -> Configuration:
    """Sans juger les signatures : pour un texte déjà vérifié et gardé, ou pour savoir à qui il s'adresse."""
    return lire_corps(lire_document(brut, MAX_CONFIGURATION, "configuration de passerelle")[0])


def octets(corps: str) -> bytes:
    return PREFIXE + corps.encode("utf-8")


def signer_configuration(corps: str, signataire: Signataire) -> str:
    return signer_document(corps, octets(corps), [(lire_corps(corps).organisation, signataire)])


def verifier_configuration(brut: str, confiance: Confiance, maintenant: datetime) -> tuple[Configuration, str]:
    """(configuration, nom du signataire). Une seule signature : le contrôleur de ``zone`` ou un secours, de l'organisation propriétaire."""
    corps, signatures = lire_document(brut, MAX_CONFIGURATION, "configuration de passerelle")
    c = lire_corps(corps)
    if [s["organisation"] for s in signatures] != [c.organisation]:
        raise ErreurFederation("configuration_non_signee", "il faut une signature, de l'organisation propriétaire de la passerelle")
    [s] = signatures
    cert = confiance.verifier(s["cert_pem"], c.organisation, maintenant)
    if not confiance.signe_pour(cert, c.zone, c.mandat):
        raise ErreurFederation("configuration_non_signee", "signature ni du contrôleur de la zone ni du secours")
    verifier_signature(cert.cle, s["sig"], octets(corps))
    controler_dates(c.emis, maintenant, c.version, c.mandat)
    return c, cert.nom


def a_relire(brut: str, confiance: Confiance, maintenant: datetime) -> bool:
    """Le signataire de cette configuration, toujours en vigueur, a été révoqué depuis."""
    try:
        verifier_configuration(brut, confiance, maintenant)
    except ErreurFederation as refus:
        return refus.code == "certificat_revoque"
    return False


def changements(avant: Configuration | None, apres: Configuration) -> dict[str, Any]:
    """Pour le journal : ce qui a changé, noms seulement, 100 au plus par liste."""
    def lignes(c: Configuration | None) -> Mapping[str, Inscrit]:
        return {i.nom: i for i in c.membres} if c else {}
    a, b, coupes = lignes(avant), lignes(apres), avant.coupures if avant else frozenset()
    listes = {"ajoutes": b.keys() - a.keys(), "retires": a.keys() - b.keys(), "modifies": {n for n in a.keys() & b.keys() if a[n] != b[n]},
              "coupes": apres.coupures - coupes, "retablis": coupes - apres.coupures}
    return {**{nom: sorted(x)[:100] for nom, x in listes.items()}, "nombres": {nom: len(x) for nom, x in listes.items()},
            "limites": [apres.reserve, apres.par_seconde], "liste_des_liens": (avant.liste_des_liens if avant else None) != apres.liste_des_liens}
