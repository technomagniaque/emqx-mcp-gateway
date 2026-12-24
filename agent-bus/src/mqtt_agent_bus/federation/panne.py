"""Panne du contrôleur principal (§ 12) : signe de vie et acte de relais.

- **Signe de vie**, signé par le principal ou par un successeur nommé. Celui du principal, sous un mandat plus grand, met aussi
  fin à l'intérim : c'est le retour, qui ne dépend de personne d'autre.
- **Acte de relais**, signé par la passerelle arbitre que nomme la succession. Porte le texte complet de cette succession.

L'arbitre n'est cru que sur l'absence du principal : les pouvoirs, les durées et les noms viennent de la succession.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, CertificatVerifie, Signataire, verifier_signature
from .confiance import COMPLET, Confiance
from .droits import controler_dates
from .erreurs import ErreurFederation
from .releve import MAX_DOCUMENT, Succession, Successeur, lire_succession, origine

MAX_CORPS = 4096
MAX_ACTE = MAX_DOCUMENT + 64 * 1024
RANGS = PRIMAIRE, SECONDAIRE = "primaire", "secondaire"
RELAIS_PAR_JOUR = 2               # au même successeur ; au-delà, l'arbitre attend une décision humaine
JOUR = timedelta(days=1)


@dataclass(frozen=True)
class Vie:
    organisation: str
    zone: str
    mandat: int
    version: int
    emis: datetime
    empreinte: str
    successeur: str | None = None       # nom d'origine ; ``None`` : le principal


@dataclass(frozen=True)
class Acte:
    organisation: str
    zone: str
    version: int
    emis: datetime
    succession: Succession
    rang: str
    mandat: int
    debut: datetime                     # du relais : ne change pas quand l'acte est renouvelé
    fin: datetime
    texte: str                          # document de succession complet
    cert_pem: str
    empreinte: str

    @property
    def successeur(self) -> Successeur:
        s = self.succession.primaire if self.rang == PRIMAIRE else self.succession.secondaire
        if s is None:
            raise ErreurFederation("champ_invalide", "la succession ne nomme personne à ce rang")
        return s


def _rang(valeur: Any, nom: str) -> str:
    if valeur not in RANGS:
        raise ErreurFederation("champ_invalide", f"{nom} : rang inconnu")
    return valeur


_COMMUNS: dict[str, l.Validateur] = {
    "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "mandat": l.entier_positif, "version": l.entier_positif,
    "emis": l.date_utc}
_ACTE: dict[str, l.Validateur] = {"succession": l.empreinte_sha256, "rang": _rang, "debut": l.date_utc, "fin": l.date_utc}


def _corps(corps: str, champs: dict[str, l.Validateur], nom: str) -> dict[str, Any]:
    c = l.lire_champs(l.lire_objet(corps, MAX_CORPS), {**_COMMUNS, **champs}, nom)
    del c["v"]
    return {**c, "empreinte": hashlib.sha256(corps.encode("utf-8")).hexdigest()}


def _document(brut: str | bytes, acte: bool) -> dict[str, Any]:
    return l.lire_champs(l.lire_objet(brut, MAX_ACTE), {
        "corps": l.chaine(MAX_CORPS), "cert_pem": l.chaine(MAX_CERT_PEM), "sig": l.base64_strict(MAX_SIGNATURE),
        **({"succession": l.chaine(MAX_DOCUMENT)} if acte else {})}, "acte de relais" if acte else "signe de vie")


def octets_vie(corps: str) -> bytes:
    return f"agentbus-vie-v1\n{corps}".encode()


def octets_acte(corps: str) -> bytes:
    return f"agentbus-relais-v1\n{corps}".encode()


def _signer(corps: str, octets: bytes, signataire: Signataire, **champs: str) -> str:
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets)).decode("ascii"), **champs})


def signer_vie(corps: str, signataire: Signataire) -> str:
    _corps(corps, {}, "signe de vie")
    return _signer(corps, octets_vie(corps), signataire)


def signer_acte(corps: str, succession: str, passerelle: Signataire) -> str:
    """``succession`` : document complet, tel qu'il a été reçu."""
    _corps(corps, _ACTE, "acte de relais")
    return _signer(corps, octets_acte(corps), passerelle, succession=succession)


def lire_vie(brut: str | bytes) -> Vie:
    """Forme seule. ``verifier_vie`` pour un texte reçu."""
    return Vie(**_corps(_document(brut, False)["corps"], {}, "signe de vie"))


def lire_acte(brut: str | bytes) -> Acte:
    """Forme et cohérence avec la succession qu'il porte. ``verifier_acte`` pour un texte reçu."""
    d = _document(brut, True)
    c, s = _corps(d["corps"], _ACTE, "acte de relais"), lire_succession(d["succession"])
    if c["succession"] != s.empreinte or (c["organisation"], c["zone"]) != (s.organisation, s.zone):
        raise ErreurFederation("champ_invalide", "l'acte cite une autre succession que celle qu'il apporte")
    if s.panne is None:
        raise ErreurFederation("relais_non_prevu", "cette succession ne prévoit aucun relais en cas de panne")
    a = Acte(**{**c, "succession": s}, texte=d["succession"], cert_pem=d["cert_pem"])
    if not a.debut <= a.emis < a.fin <= a.emis + s.panne.duree:
        raise ErreurFederation("champ_invalide", "un acte commence avant sa date, et ne dépasse pas la durée prévue")
    if a.mandat == 1:
        raise ErreurFederation("champ_invalide", "le premier mandat est celui du principal")
    a.successeur                        # lève si personne n'est nommé à ce rang
    return a


def _verifier(brut: str | bytes, lu: Vie | Acte, confiance: Confiance, maintenant: datetime) -> CertificatVerifie:
    acte = isinstance(lu, Acte)
    d = _document(brut, acte)
    confiance.exiger_gestion(lu.organisation, lu.zone)
    cert = confiance.verifier(d["cert_pem"], lu.organisation, maintenant)
    verifier_signature(cert.cle, d["sig"], (octets_acte if acte else octets_vie)(d["corps"]))
    controler_dates(lu.emis, maintenant, lu.version, lu.mandat)
    return cert


def verifier_vie(brut: str | bytes, confiance: Confiance, maintenant: datetime, succession: Succession | None) -> Vie:
    """``succession`` : celle en vigueur, qui dit quels successeurs l'arbitre doit suivre."""
    v = lire_vie(brut)
    cert = _verifier(brut, v, confiance, maintenant)
    if cert.cn == f"controleur-{v.zone}" and confiance.role(cert, v.zone) == COMPLET:
        return v
    nom = origine(cert)
    if succession is None or nom is None or nom not in {s.nom for s in (succession.primaire, succession.secondaire) if s}:
        raise ErreurFederation("vie_non_signee", "ni le principal, ni un successeur nommé")
    return Vie(**{**vars(v), "successeur": nom})


def verifier_acte(brut: str | bytes, confiance: Confiance, maintenant: datetime, termine: bool = False) -> Acte:
    """Signature et dates. ``termine`` : accepte aussi un acte passé, pour juger ce qui a été signé pendant qu'il valait. La succession portée et le mandat se jugent dans ``etat.py``."""
    a = lire_acte(brut)
    cert = _verifier(brut, a, confiance, maintenant)
    if cert.cn != a.succession.panne.arbitre:
        raise ErreurFederation("relais_non_signe", "seule la passerelle arbitre que nomme la succession signe un acte")
    if maintenant >= a.fin and not termine:
        raise ErreurFederation("relais_termine", "acte de relais terminé")
    return a


def decider(succession: Succession, vies: Sequence[Vie], exclus: Sequence[str], actes: Sequence[Acte], mandat: int,
            maintenant: datetime, ecoute: datetime) -> str | None:
    """Corps de l'acte que l'arbitre doit signer maintenant, ou ``None``.

    ``vies`` : derniers signes de vie ; ``actes`` : tous ceux gardés ; ``mandat`` : le plus grand connu pour la zone."""
    p = succession.panne
    if maintenant - ecoute < p.delai:
        return None                     # il a pu manquer un signe de vie : son propre silence n'est pas celui du principal
    vivants = {v.successeur for v in vies if maintenant - v.emis <= p.delai}
    if None in vivants or not any(v.successeur is None for v in vies):
        return None                     # le principal est là, ou n'a jamais donné signe de vie : son absence ne se prouve pas
    courant = next((a for a in actes if a.mandat == mandat and a.succession.empreinte == succession.empreinte), None)
    for rang, s in zip(RANGS, (succession.primaire, succession.secondaire), strict=True):
        if s is None or s.nom not in vivants or s.nom in exclus:
            continue
        if courant and courant.rang == rang:
            if maintenant < courant.emis + p.duree / 2:
                return None
            break
        if sum(a.rang == rang and a.debut > maintenant - JOUR for a in actes) < RELAIS_PAR_JOUR:
            courant = None
            break
    else:
        return None
    quand = l.ecrire_date(maintenant)
    return l.ecrire_json({
        "v": 1, "organisation": succession.organisation, "zone": succession.zone, "version": int(maintenant.timestamp()), "emis": quand,
        "succession": succession.empreinte, "rang": rang, "mandat": courant.mandat if courant else mandat + 1,
        "debut": l.ecrire_date(courant.debut) if courant else quand, "fin": l.ecrire_date(maintenant + p.duree)})
