"""Autorité « appareils » : émet des certificats courts, ECDSA P-256, dont elle seule choisit le contenu."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..federation.certificats import ILLISIBLE, controler_ac, lire_certificat
from ..federation.erreurs import ErreurFederation
from ..federation.membres import DE_GROUPE, lire_cn

DUREE = timedelta(days=90)
MARGE_HORLOGE = timedelta(minutes=5)      # un appareil en retard de quelques minutes accepte son certificat
MAX_CSR = 4096
_NOM_DNS_RE = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*")


def exiger_p256(cle: Any) -> ec.EllipticCurvePublicKey:
    if not isinstance(cle, ec.EllipticCurvePublicKey) or not isinstance(cle.curve, ec.SECP256R1):
        raise ErreurFederation("cle_refusee", "clé ECDSA P-256 obligatoire")
    return cle


def cle_de_csr(pem: Any) -> ec.EllipticCurvePublicKey:
    """Clé d'une demande de certificat, dont la signature prouve la possession. Le nom et les extensions que
    l'appareil y a mis sont **ignorés**."""
    if not isinstance(pem, str) or not pem.isascii() or len(pem) > MAX_CSR:
        raise ErreurFederation("cle_refusee", "demande de certificat absente ou trop longue")
    try:
        csr = x509.load_pem_x509_csr(pem.encode("ascii"))
        cle = exiger_p256(csr.public_key())
        valide = csr.is_signature_valid
    except ILLISIBLE as exc:
        raise ErreurFederation("cle_refusee", "demande de certificat illisible") from exc
    if not valide:
        raise ErreurFederation("cle_refusee", "l'appareil ne prouve pas qu'il possède cette clé")
    return cle


def nom_de_serveur(nom: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(nom))
    except ValueError:
        if not _NOM_DNS_RE.fullmatch(nom):
            raise ValueError(f"nom de serveur invalide : {nom!r}") from None
        return x509.DNSName(nom)


class AutoriteAppareils:
    """La clé privée reste en mémoire. ``cert_pem`` est aussi l'émetteur du certificat TLS du service."""

    def __init__(self, cert_pem: str, cle_pem: str | bytes):
        self.cert_pem = cert_pem
        self.cert = lire_certificat(cert_pem)
        controler_ac(self.cert)
        cle = serialization.load_pem_private_key(cle_pem.encode() if isinstance(cle_pem, str) else cle_pem, password=None)
        if not isinstance(cle, ec.EllipticCurvePrivateKey) or cle.public_key() != self.cert.public_key():
            raise ErreurFederation("cle_refusee", "la clé privée ne va pas avec l'autorité")
        self._cle = cle

    def emettre(self, cle: ec.EllipticCurvePublicKey, cn: str, groupe: str, maintenant: datetime) -> str:
        if lire_cn(cn).type not in DE_GROUPE:
            raise ValueError("ce service n'émet que des certificats de téléphones et d'agents")
        nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, groupe)])
        return self._signer(cle, nom, ExtendedKeyUsageOID.CLIENT_AUTH, maintenant)

    def emettre_serveur(self, noms: Iterable[str], maintenant: datetime) -> tuple[str, str]:
        """Certificat TLS de ce service et sa clé neuve. L'appareil épingle cette autorité avant toute inscription. Il ne sert
        qu'à un serveur : aucun membre de la fédération ne porte ce nom ni cet usage."""
        cle = ec.generate_private_key(ec.SECP256R1())
        cert = self._signer(cle.public_key(), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "inscription")]),
                            ExtendedKeyUsageOID.SERVER_AUTH, maintenant,
                            x509.SubjectAlternativeName([nom_de_serveur(n) for n in noms]))
        return cert, cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()).decode("ascii")

    def signer_liste(self, numeros: Mapping[int, datetime], maintenant: datetime) -> str:
        """Liste pour Mosquitto. Elle vit plus longtemps que tout certificat déjà émis : après un passage à l'autorité suivante, la dernière sert encore jusqu'à leur fin. ``numeros`` : chacun avec la date de sa révocation."""
        c = (x509.CertificateRevocationListBuilder().issuer_name(self.cert.subject).last_update(maintenant)
             .next_update(min(maintenant + DUREE + timedelta(days=1), self.cert.not_valid_after_utc)))
        for n, depuis in sorted(numeros.items()):
            c = c.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(n).revocation_date(depuis).build())
        return c.sign(self._cle, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")

    def _signer(self, cle: ec.EllipticCurvePublicKey, nom: x509.Name, usage: x509.ObjectIdentifier, maintenant: datetime,
                noms_serveur: x509.SubjectAlternativeName | None = None) -> str:
        return signer_feuille(self.cert, self._cle, cle, nom, usage, maintenant, DUREE, noms_serveur)


def signer_feuille(ac: x509.Certificate, cle_ac: ec.EllipticCurvePrivateKey, cle: ec.EllipticCurvePublicKey, nom: x509.Name, usage: x509.ObjectIdentifier,
                   maintenant: datetime, duree: timedelta, noms_serveur: x509.SubjectAlternativeName | None = None) -> str:
    """Certificat d'une feuille : un seul usage, et jamais plus long que son autorité."""
    fin = min(maintenant + duree, ac.not_valid_after_utc)
    cert = (x509.CertificateBuilder().subject_name(nom)
            .issuer_name(ac.subject).public_key(exiger_p256(cle)).serial_number(x509.random_serial_number())
            .not_valid_before(max(maintenant - MARGE_HORLOGE, ac.not_valid_before_utc)).not_valid_after(fin)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(cle), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cle_ac.public_key()), critical=False))
    if noms_serveur is not None:
        cert = cert.add_extension(noms_serveur, critical=False)
    return cert.sign(cle_ac, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
