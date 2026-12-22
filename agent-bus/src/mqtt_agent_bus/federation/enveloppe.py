"""Enveloppe d'un message entre zones : corps signé de bout en bout et chemin attesté (§ 4)."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .adresses import Adresse, lire_adresse
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, CertificatVerifie, Signataire, verifier_signature
from .confiance import Confiance
from .erreurs import ErreurFederation
from .membres import CLIENTS, PRINCIPAL, RELAIS, Type, lire_cn, nom_de_membre

MAX_ENVELOPPE = 60 * 1024
MAX_SAUTS = 8
DUREE_MAX = timedelta(minutes=10)
TOLERANCE_HORLOGE = timedelta(seconds=120)
PREFIXE_MESSAGE = b"agentbus-message-v1\n"
PREFIXE_SAUT = b"agentbus-saut-v1\n"

_SCHEMA_CORPS: dict[str, l.Validateur] = {
    "v": l.version_1, "id": l.message_id, "zone_origine": l.identifiant, "organisation": l.identifiant,
    "zone_destination": l.identifiant, "nature": l.nature, "sujet": l.sujet, "de": lire_adresse,
    "vers": lire_adresse, "texte": l.chaine(MAX_ENVELOPPE, vide=True), "fil": l.facultatif(l.chaine(128)),
    "reponse_a": l.facultatif(l.message_id), "donnees": l.quelconque, "emis": l.date_utc, "expire": l.date_utc,
}
_SIGNATURE = l.base64_strict(MAX_SIGNATURE)
_CERT = l.chaine(MAX_CERT_PEM)


def _cn_relais(valeur: Any, nom: str) -> str:
    try:
        return lire_cn(l.chaine(64)(valeur, nom), RELAIS).cn
    except ErreurFederation as exc:
        raise ErreurFederation("champ_invalide", f"{nom} : connecteur ou passerelle attendu") from exc


_SCHEMA_SAUT: dict[str, l.Validateur] = {
    "passerelle": _cn_relais, "organisation": l.identifiant,
    "suivant": nom_de_membre((*RELAIS, Type.TELEPHONE)), "horodatage": l.date_utc}


@dataclass(frozen=True)
class Message:
    id: str
    zone_origine: str
    organisation: str
    zone_destination: str
    nature: str
    sujet: str
    de: Adresse
    vers: Adresse
    texte: str
    fil: str | None
    reponse_a: str | None
    donnees: Any
    emis: datetime
    expire: datetime

    @property
    def cle_rejeu(self) -> str:
        """L'organisation en fait partie : une autre ne peut pas « brûler » d'avance un identifiant."""
        return f"{self.organisation}/{self.zone_origine}/{self.id}"

    @property
    def fin_rejeu(self) -> datetime:
        return self.expire + TOLERANCE_HORLOGE


@dataclass(frozen=True)
class Saut:
    passerelle: str
    organisation: str
    suivant: str
    horodatage: datetime

    @property
    def nom(self) -> str:
        return f"{self.organisation}/{self.passerelle}"


@dataclass(frozen=True)
class EnveloppeVerifiee:
    """``auteur`` vaut ``None`` seulement chez un téléphone qui ne connaît pas l'origine : le message n'est
    alors attesté que par sa passerelle."""

    message: Message
    auteur: CertificatVerifie | None
    chemin: tuple[Saut, ...]


@dataclass(frozen=True)
class _SautBrut:
    texte: str
    cert_pem: str
    sig: bytes


@dataclass(frozen=True)
class _Brute:
    corps: str
    cert_pem: str
    sig: bytes
    chemin: tuple[_SautBrut, ...]


def lire_corps(corps: str) -> Message:
    champs = l.lire_champs(l.lire_objet(corps, MAX_ENVELOPPE), _SCHEMA_CORPS, "corps")
    del champs["v"]
    return Message(**champs)


def octets_message(corps: str) -> bytes:
    return PREFIXE_MESSAGE + corps.encode("utf-8")


def octets_saut(corps: str, signature_precedente: bytes, saut: str) -> bytes:
    """``signature_precedente`` : octets DER de la signature, pas leur écriture en base64."""
    return b"\n".join((PREFIXE_SAUT[:-1], hashlib.sha256(corps.encode("utf-8")).hexdigest().encode(),
                       hashlib.sha256(signature_precedente).hexdigest().encode(), saut.encode("utf-8")))


def _saut_brut(valeur: Any, nom: str) -> _SautBrut:
    c = l.lire_champs(valeur, {"saut": l.chaine(1024), "cert_pem": _CERT, "sig": _SIGNATURE}, nom)
    return _SautBrut(c["saut"], c["cert_pem"], c["sig"])


def _chemin(valeur: Any, nom: str) -> tuple[_SautBrut, ...]:
    if isinstance(valeur, list) and len(valeur) > MAX_SAUTS:
        raise ErreurFederation("trop_de_sauts", f"plus de {MAX_SAUTS} sauts")
    return l.liste(_saut_brut, MAX_SAUTS)(valeur, nom)


def _lire(brut: str | bytes) -> _Brute:
    c = l.lire_champs(l.lire_objet(brut, MAX_ENVELOPPE), {
        "v": l.version_1, "corps": l.chaine(MAX_ENVELOPPE), "signature": l.quelconque, "chemin": _chemin}, "enveloppe")
    s = l.lire_champs(c["signature"], {"cert_pem": _CERT, "sig": _SIGNATURE}, "signature")
    return _Brute(c["corps"], s["cert_pem"], s["sig"], c["chemin"])


def _ecrire(b: _Brute) -> str:
    def b64(octets: bytes) -> str:
        return base64.b64encode(octets).decode("ascii")
    texte = l.ecrire_json({
        "v": 1, "corps": b.corps, "signature": {"cert_pem": b.cert_pem, "sig": b64(b.sig)},
        "chemin": [{"saut": s.texte, "cert_pem": s.cert_pem, "sig": b64(s.sig)} for s in b.chemin]})
    if len(texte.encode("utf-8")) > MAX_ENVELOPPE:
        raise ErreurFederation("trop_gros", "message trop long pour changer de zone (60 Kio au plus)")
    return texte


def creer(signataire: Signataire, champs: dict[str, Any]) -> str:
    """Enveloppe signée par l'agent d'origine, sans aucun saut."""
    corps = l.ecrire_json({"v": 1, **champs})
    lire_corps(corps)
    return _ecrire(_Brute(corps, signataire.cert_pem, signataire.signer(octets_message(corps)), ()))


def ajouter_saut(brut: str | bytes, signataire: Signataire, organisation: str, suivant: str,
                 maintenant: datetime) -> str:
    """Ajoute l'attestation de passage de ``signataire``. L'appelant a déjà vérifié l'enveloppe."""
    b = _lire(brut)
    if len(b.chemin) >= MAX_SAUTS:
        raise ErreurFederation("trop_de_sauts", f"plus de {MAX_SAUTS} sauts")
    saut = l.ecrire_json({"passerelle": signataire.cn, "organisation": organisation, "suivant": suivant,
                          "horodatage": l.ecrire_date(maintenant)})
    l.lire_champs(l.lire_objet(saut, 1024), _SCHEMA_SAUT, "saut")
    precedente = b.chemin[-1].sig if b.chemin else b.sig
    sig = signataire.signer(octets_saut(b.corps, precedente, saut))
    return _ecrire(replace(b, chemin=(*b.chemin, _SautBrut(saut, signataire.cert_pem, sig))))


def _verifier_dates(m: Message, maintenant: datetime) -> None:
    if m.expire <= m.emis or m.emis > maintenant + TOLERANCE_HORLOGE:
        raise ErreurFederation("dates_incoherentes", "dates d'envoi et d'expiration incohérentes")
    if m.expire - m.emis > DUREE_MAX:
        raise ErreurFederation("duree_excessive", "durée de vie de plus de 10 minutes")
    if maintenant > m.expire + TOLERANCE_HORLOGE:
        raise ErreurFederation("expire", "message expiré")


def _verifier_auteur(b: _Brute, m: Message, confiance: Confiance, maintenant: datetime) -> CertificatVerifie:
    confiance.exiger_gestion(m.organisation, m.zone_origine)
    return _verifier_signature_auteur(b, m, confiance, maintenant)


def _verifier_signature_auteur(b: _Brute, m: Message, confiance: Confiance,
                               maintenant: datetime) -> CertificatVerifie:
    auteur = confiance.verifier(b.cert_pem, m.organisation, maintenant)
    verifier_signature(auteur.cle, b.sig, octets_message(b.corps))
    membre = lire_cn(auteur.cn, CLIENTS)
    if membre.type is Type.CONTROLEUR:
        # Son certificat nomme la zone ; la machine est celle déclarée dans la confiance locale.
        zone = confiance.zones.get(m.zone_origine)
        coherent = membre.nom == m.zone_origine and (zone is None or zone.est_controleur(m.de, m.organisation))
    else:
        coherent = membre.nom == m.de.machine
    if not coherent:
        raise ErreurFederation("auteur_incoherent", "le certificat n'est pas celui de l'auteur annoncé")
    if m.nature == "ordre":
        _verifier_ordre(m, auteur, confiance)
    return auteur


def _verifier_ordre(m: Message, auteur: CertificatVerifie, confiance: Confiance) -> None:
    """Qui peut donner un ordre, et à qui. Les droits signés disent ensuite si cet ordre-là est permis."""
    membre, zone = auteur.membre, confiance.zone(m.zone_destination)
    if m.zone_origine != m.zone_destination:
        permis, destinataire = membre.type is Type.CONTROLEUR, zone.est_controleur(m.vers)
    elif membre.type is Type.TELEPHONE:
        # Seulement au contrôleur dont il dépend : celui de son organisation, ou le sous-contrôleur du groupe.
        permis = membre.cle_ordres
        destinataire = (zone.est_controleur(m.vers, m.organisation) if auteur.ou == PRINCIPAL
                        else m.vers.machine == auteur.ou)
    else:
        permis, destinataire = membre.type in (Type.CONTROLEUR, Type.SOUSCONTROLEUR), True
    if not permis:
        raise ErreurFederation("signataire_refuse", "cet auteur ne peut pas donner cet ordre")
    if not destinataire:
        raise ErreurFederation("pas_controleur", "un ordre va seulement au contrôleur concerné")


def _verifier_sauts(b: _Brute, m: Message, confiance: Confiance, maintenant: datetime,
                    chez_un_telephone: bool) -> tuple[Saut, ...]:
    """Signatures, dates et continuité du chemin. Un téléphone ne connaît pas toutes les organisations du
    chemin : il s'en remet au dernier saut, celui de sa passerelle, qui signe la suite des précédents."""
    if not b.chemin:
        raise ErreurFederation("premier_saut_invalide", "chemin vide")
    sauts: list[Saut] = []
    precedente = b.sig
    for i, s in enumerate(b.chemin, 1):
        saut = Saut(**l.lire_champs(l.lire_objet(s.texte, 1024), _SCHEMA_SAUT, f"saut {i}"))
        inconnue = saut.organisation not in confiance.organisations
        if not (chez_un_telephone and inconnue and i < len(b.chemin)):
            cert = confiance.verifier(s.cert_pem, saut.organisation, maintenant)
            if cert.cn != saut.passerelle:
                raise ErreurFederation("chemin_incoherent", "un saut est signé par un autre membre")
            verifier_signature(cert.cle, s.sig, octets_saut(b.corps, precedente, s.texte))
        if not m.emis - TOLERANCE_HORLOGE <= saut.horodatage <= maintenant + TOLERANCE_HORLOGE:
            raise ErreurFederation("dates_incoherentes", "heure de passage incohérente")
        sauts.append(saut)
        precedente = s.sig
    return tuple(sauts)


def _verifier_premier_saut(premier: Saut, m: Message, auteur: CertificatVerifie | None, confiance: Confiance) -> None:
    """Connecteur de la zone d'origine ; pour un téléphone, une passerelle de **son** organisation."""
    par_passerelle = premier.passerelle.startswith("passerelle-")
    if auteur is not None and par_passerelle != (auteur.membre.type is Type.TELEPHONE):
        raise ErreurFederation("premier_saut_invalide", "le premier saut ne convient pas à ce type d'auteur")
    if par_passerelle:
        # Elle seule a vu le téléphone et appliqué ses droits : celle d'une autre organisation ne compte pas.
        if premier.organisation != m.organisation:
            raise ErreurFederation("premier_saut_invalide", "passerelle d'une autre organisation que l'auteur")
        return
    if premier.passerelle != f"connecteur-{m.zone_origine}":
        raise ErreurFederation("premier_saut_invalide", f"le premier saut n'est pas le connecteur de {m.zone_origine}")
    if m.zone_origine in confiance.zones:
        # Une autre organisation connue pourrait émettre un certificat au nom de ce connecteur.
        confiance.exiger_gestion(premier.organisation, m.zone_origine)


def _verifier_forme(sauts: tuple[Saut, ...], moi: str, deposant: str) -> None:
    """Après le premier saut, seulement des passerelles, chacune une seule fois, jusqu'à moi."""
    if any(not s.passerelle.startswith("passerelle-") for s in sauts[1:]):
        raise ErreurFederation("chemin_incoherent", "seule une passerelle peut relayer")
    noms = [s.nom for s in sauts]
    if len(set(noms)) != len(noms) or moi in noms:
        raise ErreurFederation("boucle", "le message est déjà passé par ici")
    if any(a.suivant != b.nom for a, b in zip(sauts, sauts[1:])):
        raise ErreurFederation("chemin_incoherent", "les sauts ne se suivent pas")
    if sauts[-1].suivant != moi:
        raise ErreurFederation("mauvais_destinataire", "ce message est destiné à un autre membre")
    if sauts[-1].nom != deposant:
        raise ErreurFederation("deposant_incoherent", "déposé par un autre membre que le dernier saut")


def verifier_depot(brut: str | bytes, confiance: Confiance, *, zone: str, maintenant: datetime,
                   telephone: str | None = None) -> EnveloppeVerifiee:
    """Enveloppe sans aucun saut, reçue directement de son auteur, membre de ``zone``.

    Un téléphone dépose à sa passerelle : ``telephone`` est son nom qualifié, prouvé par mTLS. Les autres
    clients déposent dans leur zone, sans ``telephone``. La destination est jugée par les droits.
    """
    b = _lire(brut)
    if b.chemin:
        raise ErreurFederation("chemin_incoherent", "un dépôt n'a pas encore de chemin")
    m = lire_corps(b.corps)
    if m.zone_origine != zone:
        raise ErreurFederation("zone_non_representee", "l'auteur n'appartient pas à cette zone")
    auteur = _verifier_auteur(b, m, confiance, maintenant)
    _verifier_dates(m, maintenant)
    attendu = f"{m.organisation}/{auteur.membre.cn}" if auteur.membre.type is Type.TELEPHONE else None
    if telephone != attendu:
        raise ErreurFederation("deposant_incoherent", "un téléphone dépose ses propres messages, à sa passerelle")
    return EnveloppeVerifiee(m, auteur, ())


def verifier(brut: str | bytes, confiance: Confiance, *, moi: str, deposant: str, maintenant: datetime,
             zone: str | None = None, vers_telephone: bool = False) -> EnveloppeVerifiee:
    """Enveloppe déjà en chemin, reçue par une passerelle, un connecteur ou un téléphone. Vérifie tout sauf
    les droits (``droits.py``) et le rejeu (``etat.py``).

    ``moi``, ``deposant`` : noms qualifiés de celui qui reçoit et du membre prouvé par la connexion mTLS.
    ``zone`` : zone du téléphone qui reçoit (un connecteur la porte dans son nom, une passerelle n'en a pas).
    ``vers_telephone`` : chez une passerelle, vrai si sa table des membres dit que ``vers`` est un téléphone.
    """
    b = _lire(brut)
    m = lire_corps(b.corps)
    mon_organisation, _, mon_cn = moi.partition("/")
    recepteur = lire_cn(mon_cn, (*RELAIS, Type.TELEPHONE))
    chez_un_telephone = recepteur.type is Type.TELEPHONE
    if recepteur.type is not Type.PASSERELLE:
        vers_telephone = chez_un_telephone
        if m.zone_destination != (zone if chez_un_telephone else recepteur.nom):
            raise ErreurFederation("zone_non_representee", "ce message n'est pas pour cette zone")
    if vers_telephone and m.nature == "ordre":
        raise ErreurFederation("pas_controleur", "un téléphone ne reçoit jamais d'ordre")
    confiance.zone(m.zone_destination)
    auteur = (_auteur_si_connu if chez_un_telephone else _verifier_auteur)(b, m, confiance, maintenant)
    _verifier_dates(m, maintenant)
    if (m.zone_origine == m.zone_destination and not vers_telephone
            and not (auteur and auteur.membre.type is Type.TELEPHONE)):
        raise ErreurFederation("zone_identique", "seuls les échanges d'un téléphone passent ici dans une même zone")
    sauts = _verifier_sauts(b, m, confiance, maintenant, chez_un_telephone)
    _verifier_premier_saut(sauts[0], m, auteur, confiance)
    _verifier_forme(sauts, moi, deposant)
    if chez_un_telephone:
        if not sauts[-1].nom.startswith(f"{mon_organisation}/passerelle-"):
            raise ErreurFederation("chemin_incoherent", "un téléphone n'écoute que les passerelles de son organisation")
        if recepteur.nom != m.vers.machine:
            raise ErreurFederation("mauvais_destinataire", "ce message est destiné à un autre téléphone")
    return EnveloppeVerifiee(m, auteur, sauts)


def _auteur_si_connu(b: _Brute, m: Message, confiance: Confiance, maintenant: datetime) -> CertificatVerifie | None:
    """Vérifie tout ce que l'on connaît de l'origine ; ``None`` si l'on n'en connaît pas assez pour conclure."""
    if m.zone_origine in confiance.zones:
        return _verifier_auteur(b, m, confiance, maintenant)
    if m.organisation in confiance.organisations:
        # Zone inconnue : on ne peut pas dire qui la gère, mais une fausse signature reste un refus.
        _verifier_signature_auteur(b, m, confiance, maintenant)
    return None
