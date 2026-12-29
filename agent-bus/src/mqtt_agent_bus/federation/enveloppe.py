"""Enveloppe d'un message entre zones : corps signé de bout en bout et chemin attesté (§ 4)."""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .adresses import Adresse, lire_adresse
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, CertificatVerifie, Signataire, verifier_signature
from .confiance import Confiance
from .erreurs import ErreurFederation
from .membres import CLIENTS, PRINCIPAL, RELAIS, Type, lire_cn, nom_de_membre
from .numeros import Identifiants
from .preuves import empreinte_cle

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
    "suivant": nom_de_membre((*RELAIS, Type.TELEPHONE), numero=True), "horodatage": l.date_utc}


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
    vers: Adresse                 # destinataire sous son nom d'origine : c'est lui que visent les droits
    origine: str = ""             # nom d'origine de l'auteur, une fois son numéro jugé
    refus_destinataire: ErreurFederation | None = None         # levé par ``droits.py``, après les droits de l'auteur
    groupe_destinataire: str | None = None
    situe: bool = False           # ``Attributions.situer`` a trouvé le groupe et tranché le numéro
    role: str | None = None       # CN du principal dont l'auteur tient le rôle après un vol : les droits du principal valent aussi pour lui
    vers_role: Adresse | None = None         # de même, adresse du principal que remplace le destinataire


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


def lire_message(brut: str | bytes) -> Message:
    """Message annoncé, **sans aucune vérification** : pour choisir les documents à regarder ou nommer le message refusé."""
    return lire_corps(_lire(brut).corps)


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


@dataclass(frozen=True)
class _Noms:
    """Seul accès aux noms d'origine dans ce module."""

    m: Message
    identifiants: Identifiants
    vers: Adresse
    refus_destinataire: ErreurFederation | None
    vers_role: Adresse | None

    @classmethod
    def lire(cls, m: Message, confiance: Confiance, identifiants: Identifiants) -> _Noms:
        zone = confiance.zones.get(m.zone_destination)
        possibles = identifiants.groupes_possibles(m.zone_destination, zone.organisations if zone else (), m.vers.machine)
        v = identifiants.juger(m.zone_destination, m.vers.machine, possibles, trancher=False)
        vers = replace(m.vers, machine=v.origine)
        return cls(m, identifiants, vers, v.refus, zone.adresse_visee(vers) if zone else None)

    def auteur(self, auteur: CertificatVerifie) -> str:
        """Machine de l'auteur, telle qu'il l'annonce : pour un contrôleur, son certificat ne la nomme pas."""
        groupe = auteur.groupe or f"{auteur.organisation}/{PRINCIPAL}"
        return self.identifiants.exiger(self.m.zone_origine, self.m.de.machine, groupe)

    def enveloppe(self, auteur: tuple[CertificatVerifie, str] | None, chemin: tuple[Saut, ...], confiance: Confiance) -> EnveloppeVerifiee:
        cert, origine = auteur or (None, "")
        releve = cert and cert.membre.type is Type.SOUSCONTROLEUR and confiance.role(cert, self.m.zone_origine)
        return EnveloppeVerifiee(self.m, cert, chemin, self.vers, origine, self.refus_destinataire,
                                 role=f"controleur-{self.m.zone_origine}" if releve else None, vers_role=self.vers_role)


def _verifier_auteur(b: _Brute, noms: _Noms, confiance: Confiance, maintenant: datetime) -> tuple[CertificatVerifie, str]:
    confiance.exiger_gestion(noms.m.organisation, noms.m.zone_origine)
    return _verifier_signature_auteur(b, noms, confiance, maintenant)


def _verifier_signature_auteur(b: _Brute, noms: _Noms, confiance: Confiance,
                               maintenant: datetime) -> tuple[CertificatVerifie, str]:
    """Certificat de l'auteur, et le nom d'origine que visent les droits (sa zone, pour un contrôleur)."""
    m = noms.m
    auteur = confiance.verifier(b.cert_pem, m.organisation, maintenant)
    verifier_signature(auteur.cle, b.sig, octets_message(b.corps))
    membre = lire_cn(auteur.cn, CLIENTS)
    if membre.type is Type.CONTROLEUR:
        # Son certificat nomme la zone ; la machine est celle déclarée dans la confiance locale.
        zone = confiance.zones.get(m.zone_origine)
        coherent = membre.nom == m.zone_origine and confiance.role(auteur, m.zone_origine) is not None
    else:
        zone, coherent = None, membre.nom == m.de.machine
    if not coherent:
        raise ErreurFederation("auteur_incoherent", "le certificat n'est pas celui de l'auteur annoncé")
    origine = noms.auteur(auteur)
    if zone and not zone.est_controleur(replace(m.de, machine=origine), m.organisation):
        raise ErreurFederation("auteur_incoherent", "cette machine n'est pas celle du contrôleur de la zone")
    if m.nature == "ordre":
        _verifier_ordre(m, noms, auteur, confiance)
    return auteur, membre.nom if membre.type is Type.CONTROLEUR else origine


def _verifier_ordre(m: Message, noms: _Noms, auteur: CertificatVerifie, confiance: Confiance) -> None:
    """Qui peut donner un ordre, et à qui. Les droits signés disent ensuite si cet ordre-là est permis."""
    membre, zone, vers = auteur.membre, confiance.zone(m.zone_destination), noms.vers
    chef_de_zone = confiance.role(auteur, m.zone_origine) is not None
    if m.zone_origine != m.zone_destination:
        permis, destinataire = chef_de_zone, zone.est_controleur(vers)
    elif membre.type is Type.TELEPHONE:
        # Seulement au contrôleur dont il dépend : celui de son organisation, ou le sous-contrôleur du groupe.
        permis = membre.cle_ordres
        destinataire = (zone.est_controleur(vers, m.organisation) if auteur.ou == PRINCIPAL
                        else vers.machine == auteur.ou)
    else:
        permis, destinataire = chef_de_zone or membre.type is Type.SOUSCONTROLEUR, True
    if not permis:
        raise ErreurFederation("signataire_refuse", "cet auteur ne peut pas donner cet ordre")
    if not destinataire:
        raise ErreurFederation("pas_controleur", "un ordre va seulement au contrôleur concerné")
    if membre.type is Type.TELEPHONE:
        noms.identifiants.exiger_cle_ordres(m.zone_origine, m.de.machine, auteur.groupe, empreinte_cle(auteur.cle))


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


def verifier_depot(brut: str | bytes, confiance: Confiance, identifiants: Identifiants, *, zone: str, maintenant: datetime,
                   telephone: str | None = None) -> EnveloppeVerifiee:
    """Enveloppe sans aucun saut, reçue directement de son auteur, membre de ``zone``.

    Un téléphone dépose à sa passerelle : ``telephone`` est son nom qualifié, prouvé par mTLS. Les autres
    clients déposent dans leur zone, sans ``telephone``. La destination est jugée par les droits.
    """
    confiance = confiance.a_l_heure(maintenant)
    b = _lire(brut)
    if b.chemin:
        raise ErreurFederation("chemin_incoherent", "un dépôt n'a pas encore de chemin")
    m = lire_corps(b.corps)
    if m.zone_origine != zone:
        raise ErreurFederation("zone_non_representee", "l'auteur n'appartient pas à cette zone")
    noms = _Noms.lire(m, confiance, identifiants)
    verifie = _verifier_auteur(b, noms, confiance, maintenant)
    auteur = verifie[0]
    _verifier_dates(m, maintenant)
    attendu = f"{m.organisation}/{auteur.membre.cn}" if auteur.membre.type is Type.TELEPHONE else None
    if telephone != attendu:
        raise ErreurFederation("deposant_incoherent", "un téléphone dépose ses propres messages, à sa passerelle")
    return noms.enveloppe(verifie, (), confiance)


def verifier(brut: str | bytes, confiance: Confiance, identifiants: Identifiants, *, moi: str, deposant: str, maintenant: datetime,
             zone: str | None = None, vers_telephone: bool = False) -> EnveloppeVerifiee:
    """Enveloppe déjà en chemin, reçue par une passerelle, un connecteur ou un téléphone. Vérifie tout sauf
    les droits (``droits.py``) et le rejeu (``etat.py``).

    ``moi``, ``deposant`` : noms qualifiés de celui qui reçoit et du membre prouvé par la connexion mTLS.
    ``zone`` : zone du téléphone qui reçoit (un connecteur la porte dans son nom, une passerelle n'en a pas).
    ``vers_telephone`` : chez une passerelle, vrai si sa table des membres dit que ``vers`` est un téléphone.
    """
    confiance = confiance.a_l_heure(maintenant)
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
    noms = _Noms.lire(m, confiance, identifiants)
    verifie = (_auteur_si_connu if chez_un_telephone else _verifier_auteur)(b, noms, confiance, maintenant)
    auteur = verifie[0] if verifie else None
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
        if noms.refus_destinataire:
            raise noms.refus_destinataire          # aucun droit n'est jugé ici : c'est le dernier contrôle
    return noms.enveloppe(verifie, sauts, confiance)


def _auteur_si_connu(b: _Brute, noms: _Noms, confiance: Confiance,
                     maintenant: datetime) -> tuple[CertificatVerifie, str] | None:
    """Vérifie tout ce que l'on connaît de l'origine ; ``None`` si l'on n'en connaît pas assez pour conclure."""
    if noms.m.zone_origine in confiance.zones:
        return _verifier_auteur(b, noms, confiance, maintenant)
    if noms.m.organisation in confiance.organisations:
        # Zone inconnue : on ne peut pas dire qui la gère, mais une fausse signature reste un refus.
        _verifier_signature_auteur(b, noms, confiance, maintenant)
    return None


MAX_PRIS = 100
NON_LU = "non_lu"                          # pas un refus : arrivé, mais aucune lecture confirmée avant ``expire``
# Il manque peut-être encore un document, ou de la place : le même message peut passer plus tard. Tous les autres refus sont définitifs.
# ``destinataire_refuse`` est la réponse discrète d'une passerelle : elle ne dit pas ce qui manque, donc rien ne doit le trahir.
PASSAGERS = frozenset({"file_pleine", "debit_depasse", "droits_absents", "droits_refuses", "identifiant_non_attribue", "identifiant_indetermine",
                       "cle_ordres_inconnue", "destinataire_refuse", "service_en_reprise"})


def cle_annoncee(brut: str) -> str | None:
    """Clé du rejeu telle que le texte la donne, sans aucune vérification ; ``None`` s'il est illisible."""
    try:
        return lire_message(brut).cle_rejeu
    except ErreurFederation:
        return None


def ecrire_pris(cle: str) -> str:
    return l.ecrire_json({"v": 1, "pris": [cle]})


def lire_pris(objet: dict[str, Any]) -> list[str]:
    cles = l.lire_champs(objet, {"v": l.version_1, "pris": l.quelconque}, "accusé")["pris"]
    if not isinstance(cles, list) or not 0 < len(cles) <= MAX_PRIS or not all(isinstance(c, str) and 0 < len(c) <= 300 for c in cles):
        raise ErreurFederation("champ_invalide", f"pris : 1 à {MAX_PRIS} messages")
    return cles


_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def code_de_refus(valeur: Any, nom: str) -> str:
    if not isinstance(valeur, str) or not _CODE.fullmatch(valeur):
        raise ErreurFederation("champ_invalide", f"{nom} : code de refus attendu")
    return valeur


def lire_avis(objet: dict[str, Any]) -> tuple[str, str] | None:
    """(id, code) d'un avis de refus ; ``None`` pour un ``rejeu``. Le texte libre d'une autre passerelle n'est **jamais** montré ni transmis."""
    c = l.lire_champs(objet, {"v": l.version_1, "avis": l.quelconque}, "avis")
    a = l.lire_champs(c["avis"], {"id": l.quelconque, "code": code_de_refus, "raison": l.quelconque}, "avis")
    if a["code"] == "rejeu":
        return None                              # déjà pris en charge
    if not isinstance(a["id"], str):
        raise ErreurFederation("avis_sans_objet", "la passerelle n'a pas pu lire ce message")
    return a["id"], a["code"]
