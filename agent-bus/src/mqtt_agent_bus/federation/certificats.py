"""Certificats ECDSA et signatures détachées du protocole v1 (§ 2)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import lecture as l
from .erreurs import ErreurFederation
from .membres import DE_GROUPE, Membre, lire_cn

MAX_CERT_PEM = 8192
MAX_SIGNATURE = 80                # une signature ECDSA P-256 en DER fait au plus 72 octets
_PEM_UNIQUE_RE = re.compile(r"\s*-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*")
# Tout ce que la bibliothèque peut lever devant un certificat mal formé ou d'un type inconnu.
ILLISIBLE = (ValueError, TypeError, UnsupportedAlgorithm, x509.DuplicateExtension, x509.InvalidVersion,
             x509.UnsupportedGeneralNameType)
_HACHAGES = (hashes.SHA256, hashes.SHA384, hashes.SHA512)


@dataclass(frozen=True)
class CertificatVerifie:
    cn: str
    organisation: str
    empreinte: str
    fin: datetime
    cle: ec.EllipticCurvePublicKey
    ou: str | None = None         # groupe d'un téléphone ou d'un agent, sans son organisation
    garde: bool = False           # certificat révoqué, mais le secours garde le document jugé
    ac_appareils: frozenset[str] = frozenset()     # ses émetteurs, s'il vient de l'autorité des appareils
    document: str | None = None   # SHA-256 du corps signé, quand c'est un document qui peut survivre à son signataire
    vu: datetime | None = None    # heure de cette vérification : un relais pour panne finit à une heure précise

    @property
    def groupe(self) -> str | None:
        """Groupe qualifié ``<organisation>/<groupe>`` d'un téléphone ou d'un agent ; ``None`` pour les autres membres."""
        return f"{self.organisation}/{self.ou}" if self.ou else None

    @property
    def nom(self) -> str:
        """Nom qualifié ``<organisation>/<CN>``."""
        return f"{self.organisation}/{self.cn}"

    @property
    def membre(self) -> Membre:
        return lire_cn(self.cn)


def empreinte(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def courte(octets: bytes) -> str:
    """96 bits, à comparer à l'œil entre deux écrans ou de vive voix."""
    h = octets.hex()[:24]
    return " ".join(h[i:i + 4] for i in range(0, 24, 4))


def empreinte_montree(cert: x509.Certificate) -> str:
    """Seule écriture d'une autorité devant une personne : toutes les commandes montrent la même."""
    return courte(bytes.fromhex(empreinte(cert)))


def lire_certificat(pem: str) -> x509.Certificate:
    """Un seul certificat, sans rien autour : un second bloc serait ignoré par certains outils."""
    if not isinstance(pem, str) or len(pem) > MAX_CERT_PEM or not _PEM_UNIQUE_RE.fullmatch(pem):
        raise ErreurFederation("certificat_invalide", "un seul certificat PEM est attendu")
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ILLISIBLE as exc:
        raise ErreurFederation("certificat_invalide", "certificat illisible") from exc


def _extension(cert: x509.Certificate, classe):
    try:
        return cert.extensions.get_extension_for_class(classe).value
    except x509.ExtensionNotFound:
        return None


def _controler_extensions(cert: x509.Certificate) -> None:
    if any(e.critical and isinstance(e.value, x509.UnrecognizedExtension) for e in cert.extensions):
        raise ErreurFederation("certificat_invalide", "extension critique inconnue")


def controler_ac(cert: x509.Certificate) -> None:
    """Ancre d'organisation : AC déclarée, clé ECDSA P-256 ou P-384 (jamais RSA)."""
    try:
        contraintes = _extension(cert, x509.BasicConstraints)
        usage = _extension(cert, x509.KeyUsage)
        cle = cert.public_key()
        _controler_extensions(cert)
    except ILLISIBLE as exc:
        raise ErreurFederation("certificat_invalide", "autorité illisible") from exc
    if contraintes is None or not contraintes.ca or (usage is not None and not usage.key_cert_sign):
        raise ErreurFederation("certificat_invalide", "ce certificat n'est pas une autorité")
    if not isinstance(cle, ec.EllipticCurvePublicKey) or not isinstance(cle.curve, (ec.SECP256R1, ec.SECP384R1)):
        raise ErreurFederation("cle_refusee", "autorité ECDSA P-256 ou P-384 obligatoire")


def valide_a(cert: x509.Certificate, instant: datetime) -> bool:
    return cert.not_valid_before_utc <= instant <= cert.not_valid_after_utc


def _controler_feuille(cert: x509.Certificate, serveur: bool = False) -> tuple[str, ec.EllipticCurvePublicKey]:
    try:
        contraintes = _extension(cert, x509.BasicConstraints)
        usage = _extension(cert, x509.KeyUsage)
        usages = _extension(cert, x509.ExtendedKeyUsage)
        cle = cert.public_key()
        noms = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        _controler_extensions(cert)
    except ILLISIBLE as exc:
        raise ErreurFederation("certificat_invalide", "certificat illisible") from exc
    if not isinstance(cle, ec.EllipticCurvePublicKey) or not isinstance(cle.curve, ec.SECP256R1):
        raise ErreurFederation("cle_refusee", "clé ECDSA P-256 obligatoire")
    if contraintes is not None and contraintes.ca:
        raise ErreurFederation("certificat_invalide", "une autorité ne signe pas de message")
    if serveur:
        if usages is None or list(usages) != [ExtendedKeyUsageOID.SERVER_AUTH]:
            raise ErreurFederation("certificat_invalide", "usage serverAuth seul attendu")
    elif usages is None or ExtendedKeyUsageOID.CLIENT_AUTH not in usages:
        raise ErreurFederation("certificat_invalide", "usage clientAuth absent")
    if usage is not None and not usage.digital_signature:
        raise ErreurFederation("certificat_invalide", "usage signature absent")
    if len(noms) != 1 or not isinstance(noms[0].value, str):
        raise ErreurFederation("certificat_invalide", "un seul nom (CN) est attendu")
    return noms[0].value, cle


def _de_groupe(cn: str) -> bool:
    return cn.partition("-")[0] in {t.value for t in DE_GROUPE}


def _groupe(cert: x509.Certificate, cn: str) -> str | None:
    """Groupe d'un téléphone ou d'un agent : une seule valeur ``OU``, écrite par l'organisation à l'inscription."""
    if not _de_groupe(cn):
        return None
    valeurs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    try:
        if len(valeurs) == 1:
            return l.machine_origine(valeurs[0].value, "groupe")
    except ErreurFederation:
        pass
    raise ErreurFederation("groupe_invalide", "ce membre appartient à un groupe, et à un seul")


def emis_par(cert: x509.Certificate, ac: x509.Certificate) -> bool:
    """Premier contrôle d'un certificat reçu : son contenu n'est analysé que si une ancre épinglée l'a signé."""
    try:
        if not isinstance(cert.signature_hash_algorithm, _HACHAGES):
            return False
        cert.verify_directly_issued_by(ac)
        return True
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001 — octets hostiles : la bibliothèque lève aussi KeyError ; doute = refus
        return False


def verifier_feuille(pem: str, organisation: str, ancres: tuple[x509.Certificate, ...],
                     ancres_appareils: tuple[x509.Certificate, ...], revoques: frozenset[str], maintenant: datetime,
                     serveur: bool = False) -> CertificatVerifie:
    """Certificat émis **directement** par une des ancres épinglées de ``organisation``. Celles des appareils sont en ligne, donc
    plus faciles à voler : elles n'émettent que des agents et des téléphones, jamais un contrôleur ni un secours."""
    cert = lire_certificat(pem)
    hors_ligne = [ac for ac in ancres if emis_par(cert, ac)]
    emetteurs = hors_ligne or [ac for ac in ancres_appareils if emis_par(cert, ac)]
    if not emetteurs:
        raise ErreurFederation("certificat_non_reconnu", "certificat d'une autre autorité")
    cn, cle = _controler_feuille(cert, serveur)
    if not hors_ligne and not _de_groupe(cn):
        raise ErreurFederation("autorite_non_permise", "l'autorité des appareils n'émet que des agents et des téléphones")
    marque, marques_ac = empreinte(cert), frozenset(empreinte(ac) for ac in emetteurs)
    if marque in revoques or marques_ac & revoques:        # plusieurs émetteurs : une seule clé, renouvelée
        raise ErreurFederation("certificat_revoque", "certificat révoqué")
    if not valide_a(cert, maintenant) or not any(valide_a(ac, maintenant) for ac in emetteurs):
        raise ErreurFederation("certificat_expire", "certificat expiré ou pas encore valide")
    return CertificatVerifie(cn, organisation, marque, cert.not_valid_after_utc, cle, _groupe(cert, cn),
                             ac_appareils=frozenset() if hors_ligne else marques_ac)


def verifier_signature(cle: ec.EllipticCurvePublicKey, signature: bytes, message: bytes) -> None:
    try:
        cle.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ErreurFederation("signature_invalide", "signature invalide") from exc


class Signataire:
    """Certificat d'organisation et sa clé privée, gardée en mémoire seulement."""

    def __init__(self, cert_pem: str, cle_pem: str | bytes):
        cert = lire_certificat(cert_pem)
        self.cert_pem = cert_pem
        self.cn, publique = _controler_feuille(cert)
        octets = cle_pem.encode("ascii") if isinstance(cle_pem, str) else cle_pem
        try:
            cle = serialization.load_pem_private_key(octets, password=None)
        except ILLISIBLE as exc:
            raise ErreurFederation("cle_refusee", "clé privée illisible") from exc
        if not isinstance(cle, ec.EllipticCurvePrivateKey) or cle.public_key() != publique:
            raise ErreurFederation("cle_refusee", "la clé privée ne va pas avec le certificat")
        self._cle = cle

    def signer(self, message: bytes) -> bytes:
        return self._cle.sign(message, ec.ECDSA(hashes.SHA256()))
