"""Attestation d'une clé Android (§ 7) : preuve que la clé est née dans le matériel d'un téléphone sain.

Ce module prouve, sans rien croire de ce que dit l'appareil :
- la chaîne remonte à une racine épinglée, sans certificat révoqué ;
- seule la feuille décrit une clé, et ses émetteurs sont de vraies autorités ;
- la clé ECDSA P-256 a été générée dans le StrongBox ou l'environnement sécurisé (TEE), selon la politique ;
- le téléphone a démarré verrouillé, avec un système vérifié ;
- la clé appartient à une application épinglée, et répond au défi de **cette** invitation ;
- la clé d'ordres exige la biométrie à chaque signature.
"""
from __future__ import annotations

import hmac
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ..federation import lecture as l
from ..federation.erreurs import ErreurFederation

_journal = logging.getLogger(__name__)

OID_ATTESTATION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
# Genre de l'attestation, écrit par l'appareil ; chaque genre a ses propres ``donnees``. « apple » est réservé.
ANDROID, APPLE = "android", "apple"
GENRES_ACCEPTES = (ANDROID,)
MAX_CHAINE = 48 * 1024
MAX_CERTIFICATS = 10

LOGICIEL, TEE, STRONGBOX = 0, 1, 2
NOMS_NIVEAUX = {TEE: "tee", STRONGBOX: "strongbox"}
# Étiquettes KeyMint utilisées.
TAG_PURPOSE, TAG_ALGORITHM, TAG_KEY_SIZE, TAG_DIGEST, TAG_EC_CURVE = 1, 2, 3, 5, 10
TAG_NO_AUTH_REQUIRED, TAG_USER_AUTH_TYPE, TAG_AUTH_TIMEOUT = 503, 504, 505
TAG_ORIGIN, TAG_ROOT_OF_TRUST, TAG_APPLICATION = 702, 704, 709
_ALGORITHME_EC, _COURBE_P256, _GENEREE, _DEMARRAGE_VERIFIE, _BIOMETRIE_FORTE = 3, 1, 0, 0, 2
_SIGNER, _VERIFIER = 2, 3
_SANS_CONDENSE, _SHA256 = 0, 4
# TLS signe un condensé déjà calculé ; la clé d'ordres ne signe que du SHA-256 calculé par le matériel.
_CONDENSES = {"tls": {_SANS_CONDENSE, _SHA256}, "ordres": {_SHA256}}
_EMPREINTE_RE = re.compile(r"[0-9a-f]{64}")


def _refus(message: str) -> ErreurFederation:
    return ErreurFederation("attestation_refusee", message)


@dataclass(frozen=True)
class Politique:
    """Réglages de l'organisation. ``applications`` : identifiant -> empreintes SHA-256 de ses certificats de signature."""

    applications: Mapping[str, frozenset[str]]
    niveaux: frozenset[int]

    def __post_init__(self) -> None:
        if not self.niveaux or not self.niveaux <= set(NOMS_NIVEAUX):
            raise ValueError("niveau matériel : StrongBox, TEE ou les deux")
        if not self.applications or not all(e and all(_EMPREINTE_RE.fullmatch(x) for x in e)
                                            for e in self.applications.values()):
            raise ValueError("au moins une application, avec l'empreinte de sa signature")


@dataclass(frozen=True)
class CleAttestee:
    cle: ec.EllipticCurvePublicKey
    niveau: str


# --- lecture DER, limitée à ce que contient une description de clé ---------------------------
@dataclass(frozen=True)
class _Element:
    classe: int
    numero: int
    valeur: bytes

    def exiger(self, *numeros: int) -> bytes:
        if self.classe != 0 or self.numero not in numeros:
            raise _refus("description de la clé illisible (type inattendu)")
        return self.valeur


_BOOLEEN, _ENTIER, _OCTETS, _ENUM, _SUITE, _ENSEMBLE = 1, 2, 4, 10, 16, 17


def _elements(donnees: bytes) -> list[_Element]:
    trouves, pos = [], 0
    try:
        while pos < len(donnees):
            classe, numero = donnees[pos] >> 6, donnees[pos] & 0x1F
            pos += 1
            if numero == 0x1F:
                numero = 0
                while True:
                    octet = donnees[pos]
                    pos += 1
                    numero = numero << 7 | octet & 0x7F
                    if not octet & 0x80:
                        break
            longueur = donnees[pos]
            pos += 1
            if longueur & 0x80:
                taille = longueur & 0x7F
                if not 1 <= taille <= 4 or pos + taille > len(donnees):
                    raise IndexError
                longueur = int.from_bytes(donnees[pos:pos + taille], "big")
                pos += taille
            if pos + longueur > len(donnees):
                raise IndexError
            trouves.append(_Element(classe, numero, donnees[pos:pos + longueur]))
            pos += longueur
    except IndexError as exc:
        raise _refus("description de la clé illisible (tronquée)") from exc
    return trouves


def _suite(donnees: bytes, minimum: int) -> list[_Element]:
    racine = _elements(donnees)
    if len(racine) != 1:
        raise _refus("description de la clé illisible (un seul élément attendu)")
    champs = _elements(racine[0].exiger(_SUITE))
    if len(champs) < minimum:
        raise _refus("description de la clé illisible (incomplète)")
    return champs


def _entier(e: _Element) -> int:
    return int.from_bytes(e.exiger(_ENTIER, _ENUM), "big", signed=True)


class _Autorisations:
    def __init__(self, element: _Element):
        self._champs: dict[int, _Element] = {}
        for e in _elements(element.exiger(_SUITE)):
            contenu = _elements(e.valeur)
            if e.classe != 2 or len(contenu) != 1 or e.numero in self._champs:
                raise _refus("description de la clé illisible (autorisations)")
            self._champs[e.numero] = contenu[0]

    def __contains__(self, etiquette: int) -> bool:
        return etiquette in self._champs

    def element(self, etiquette: int) -> _Element | None:
        return self._champs.get(etiquette)

    def entier(self, etiquette: int) -> int | None:
        return _entier(self._champs[etiquette]) if etiquette in self._champs else None

    def ensemble(self, etiquette: int) -> set[int]:
        if etiquette not in self._champs:
            return set()
        return {_entier(e) for e in _elements(self._champs[etiquette].exiger(_ENSEMBLE))}


@dataclass(frozen=True)
class Description:
    niveau_attestation: int
    niveau_cle: int
    defi: bytes
    logiciel: _Autorisations      # rempli par Android : aucune garantie matérielle
    materiel: _Autorisations


def lire_description(der: bytes) -> Description:
    c = _suite(der, 8)
    return Description(_entier(c[1]), _entier(c[3]), c[4].exiger(_OCTETS), _Autorisations(c[6]), _Autorisations(c[7]))


# --- chaîne ----------------------------------------------------------------------------------
def _charger(pem: Any) -> list[x509.Certificate]:
    if not isinstance(pem, str) or not pem.isascii() or len(pem) > MAX_CHAINE:
        raise _refus("chaîne d'attestation absente ou trop longue")
    try:
        chaine = x509.load_pem_x509_certificates(pem.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 — octets hostiles : doute = refus
        raise _refus("chaîne d'attestation illisible") from exc
    if not 2 <= len(chaine) <= MAX_CERTIFICATS:
        raise _refus("chaîne d'attestation trop courte ou trop longue")
    return chaine


def _extension(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> Any:
    try:
        return cert.extensions.get_extension_for_oid(oid).value
    except x509.ExtensionNotFound:
        return None
    except Exception as exc:  # noqa: BLE001 — extension mal formée ou en double : doute = refus
        raise _refus("chaîne d'attestation : extensions illisibles") from exc


def verifier_emetteurs(chaine: list[x509.Certificate]) -> None:
    """Seule la feuille décrit une clé, et seules de vraies autorités signent. Sans ce contrôle, une clé réellement
    attestée, sur le téléphone d'un attaquant, signerait une fausse description placée en tête de chaîne."""
    for i, cert in enumerate(chaine[1:], start=1):
        if _extension(cert, OID_ATTESTATION) is not None:
            raise _refus("description de clé ailleurs que dans la feuille")
        contraintes = _extension(cert, x509.BasicConstraints.oid)
        usage = _extension(cert, x509.KeyUsage.oid)
        if contraintes is None or not contraintes.ca or (usage is not None and not usage.key_cert_sign):
            raise _refus("un émetteur de la chaîne n'est pas une autorité")
        # RFC 5280 : autorités placées dessous, sans la feuille ni les certificats auto-émis.
        dessous = sum(d.subject != d.issuer for d in chaine[1:i])
        if contraintes.path_length is not None and dessous > contraintes.path_length:
            raise _refus("chaîne plus longue que ne le permet une de ses autorités")


def spki(cle: Any) -> bytes:
    return cle.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _spki_certificat(cert: x509.Certificate) -> bytes | None:
    """SPKI DER d'une racine, ou ``None`` si son algorithme (ex. ML-DSA-87 sous cryptography 43) n'est pas pris en charge ici."""
    try:
        return spki(cert.public_key())
    except (ValueError, UnsupportedAlgorithm):
        return None


def charger_racines(pem: bytes | str, *, maximum: int | None = None) -> list[x509.Certificate]:
    """Lit les racines d'attestation PEM ; ignore celles dont l'algorithme n'est pas connu de cette version de ``cryptography`` (ex. ML-DSA-87), et échoue si aucune n'est utilisable."""
    brut = pem.encode("utf-8") if isinstance(pem, str) else bytes(pem)
    toutes = x509.load_pem_x509_certificates(brut)
    if maximum is not None and len(toutes) > maximum:
        raise ValueError(f"{maximum} racines au plus")
    utilisables = [c for c in toutes if _spki_certificat(c) is not None]
    ignorees = len(toutes) - len(utilisables)
    if ignorees:
        _journal.warning("attestation : %d racine(s) d'un algorithme non pris en charge par cette version de cryptography ignorée(s)", ignorees)
    if not utilisables:
        raise ValueError("aucune racine d'attestation utilisable avec cette version de cryptography")
    return utilisables


def verifier_chaine(chaine: list[x509.Certificate], racines: list[x509.Certificate], statut: Any,
                    maintenant: datetime) -> None:
    """``statut`` : liste de Google (``{"entries": {série: …}}``). Toute entrée, révoquée ou suspendue, refuse."""
    entrees = statut.get("entries") if isinstance(statut, dict) else None
    if not isinstance(entrees, dict):
        raise _refus("liste de révocation des téléphones illisible")
    racines_spki = {s for r in racines if (s := _spki_certificat(r)) is not None}
    try:
        connue = spki(chaine[-1].public_key()) in racines_spki
        for cert, emetteur in zip(chaine, chaine[1:]):
            cert.verify_directly_issued_by(emetteur)
    except Exception as exc:  # noqa: BLE001 — octets hostiles : doute = refus
        raise _refus("chaîne d'attestation rompue") from exc
    if not connue:
        raise _refus("la chaîne ne remonte à aucune racine connue")
    # Les dates de la feuille sont choisies par le téléphone : seules celles des émetteurs comptent.
    if not all(c.not_valid_before_utc <= maintenant <= c.not_valid_after_utc for c in chaine[1:]):
        raise _refus("chaîne d'attestation hors de sa période de validité")
    verifier_emetteurs(chaine)
    if any(format(c.serial_number, "x") in entrees for c in chaine):
        raise _refus("un certificat de ce téléphone est révoqué")


# --- description -----------------------------------------------------------------------------
def _controler_cle(d: Description, role: str, politique: Politique) -> None:
    m = d.materiel
    if d.niveau_cle != d.niveau_attestation or d.niveau_cle not in politique.niveaux:
        raise _refus("niveau matériel de la clé insuffisant")
    if (m.entier(TAG_ALGORITHM), m.entier(TAG_EC_CURVE), m.entier(TAG_KEY_SIZE)) != (_ALGORITHME_EC, _COURBE_P256, 256):
        raise _refus("clé ECDSA P-256 obligatoire")
    if m.entier(TAG_ORIGIN) != _GENEREE:
        raise _refus("la clé n'a pas été générée dans le téléphone")
    usages = m.ensemble(TAG_PURPOSE)
    if _SIGNER not in usages or usages - {_SIGNER, _VERIFIER}:
        raise _refus("usages de la clé inattendus")
    if m.ensemble(TAG_DIGEST) != _CONDENSES[role]:
        raise _refus("condensés de la clé inattendus")
    if role == "ordres":
        if (TAG_NO_AUTH_REQUIRED in m or TAG_AUTH_TIMEOUT in m or m.entier(TAG_USER_AUTH_TYPE) != _BIOMETRIE_FORTE):
            raise _refus("la clé d'ordres doit exiger la biométrie à chaque signature")
    elif TAG_NO_AUTH_REQUIRED not in m:
        raise _refus("la clé de connexion doit servir en arrière-plan, sans authentification")


def _controler_demarrage(d: Description) -> None:
    racine = d.materiel.element(TAG_ROOT_OF_TRUST)
    if racine is None:
        raise _refus("état du démarrage absent")
    champs = _elements(racine.exiger(_SUITE))
    if len(champs) < 3:
        raise _refus("description de la clé illisible (démarrage)")
    if champs[1].exiger(_BOOLEEN) != b"\xff" or _entier(champs[2]) != _DEMARRAGE_VERIFIE:
        raise _refus("téléphone déverrouillé ou démarrage non vérifié")


def _controler_application(d: Description, politique: Politique) -> None:
    # Android remplit ce champ ; un système vérifié (contrôle précédent) ne ment pas.
    element = d.logiciel.element(TAG_APPLICATION) or d.materiel.element(TAG_APPLICATION)
    if element is None:
        raise _refus("identité de l'application absente")
    paquets, signatures = _suite(element.exiger(_OCTETS), 2)[:2]
    noms = [_elements(p.exiger(_SUITE))[:1] for p in _elements(paquets.exiger(_ENSEMBLE))]
    if len(noms) != 1 or not noms[0]:
        raise _refus("une seule application est attendue")
    permises = politique.applications.get(noms[0][0].exiger(_OCTETS).decode("utf-8", "replace"))
    if permises is None:
        raise _refus("application inconnue")
    empreintes = {e.exiger(_OCTETS).hex() for e in _elements(signatures.exiger(_ENSEMBLE))}
    if not empreintes or not empreintes <= permises:
        raise _refus("signature de l'application inconnue")


def verifier(attestation: Any, role: str, **contexte: Any) -> CleAttestee:
    """Seule entrée : choisit le vérificateur d'après ``genre``. Rien n'est cru sur parole, un mauvais genre échoue."""
    a = l.lire_champs(attestation, {"genre": l.chaine(16), "donnees": l.quelconque}, "attestation")
    if a["genre"] == APPLE:
        raise ErreurFederation("attestation_non_prise_en_charge", "les appareils Apple ne sont pas encore pris en charge")
    if a["genre"] != ANDROID:
        raise ErreurFederation("champ_invalide", "genre d'attestation inconnu")
    return verifier_android(a["donnees"], role, **contexte)


def verifier_android(pem: Any, role: str, *, defi: bytes, politique: Politique, racines: list[x509.Certificate], statut: Any,
             maintenant: datetime) -> CleAttestee:
    """Clé publique prouvée pour ``role`` (``tls`` ou ``ordres``), ou refus ``attestation_refusee``."""
    chaine = _charger(pem)
    verifier_chaine(chaine, racines, statut, maintenant)
    cle = chaine[0].public_key()
    if not isinstance(cle, ec.EllipticCurvePublicKey) or not isinstance(cle.curve, ec.SECP256R1):
        raise _refus("clé ECDSA P-256 obligatoire")
    extension = _extension(chaine[0], OID_ATTESTATION)
    if extension is None:
        raise _refus("attestation absente de la feuille")
    d = lire_description(extension.value)
    if not hmac.compare_digest(d.defi, defi):
        raise _refus("la clé ne répond pas au défi de cette invitation")
    _controler_cle(d, role, politique)
    _controler_demarrage(d)
    _controler_application(d, politique)
    return CleAttestee(cle, NOMS_NIVEAUX[d.niveau_cle])
