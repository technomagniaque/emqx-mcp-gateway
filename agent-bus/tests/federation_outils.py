"""Outils d'essai : autorités et certificats jetables, à dates fixes."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.federation import liens
from mqtt_agent_bus.federation.certificats import Signataire
from mqtt_agent_bus.inscription.autorite import signer_feuille

MAINTENANT = datetime(2026, 12, 22, 15, 0, 0, tzinfo=timezone.utc)
DEBUT = MAINTENANT - timedelta(days=21)


def pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def pem_cle(cle) -> str:
    return cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


class Autorite:
    def __init__(self, nom: str, courbe=None, *, cle=None):
        self.cle = cle or ec.generate_private_key(courbe or ec.SECP384R1())
        self.nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
        self.cert = (x509.CertificateBuilder().subject_name(self.nom).issuer_name(self.nom)
                     .public_key(self.cle.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(DEBUT).not_valid_after(DEBUT + timedelta(days=3650))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                     .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                     .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.cle.public_key()), critical=False)
                     .sign(self.cle, hashes.SHA384()))
        self.pem = pem(self.cert)

    @classmethod
    def relire(cls, cert_pem: str, cle_pem: str) -> Autorite:
        a = cls.__new__(cls)
        a.cert, a.pem = x509.load_pem_x509_certificate(cert_pem.encode()), cert_pem
        a.cle, a.nom = serialization.load_pem_private_key(cle_pem.encode(), None), a.cert.subject
        return a

    def emettre(self, cn, *, cle=None, ca=False, eku=ExtendedKeyUsageOID.CLIENT_AUTH, debut=DEBUT,
                duree=timedelta(days=365), critique_inconnue=False, noms=None, groupes=None,
                signature=True, hachage=None):
        cle = cle or ec.generate_private_key(ec.SECP256R1())
        if groupes is None:
            groupes = ["principal"] if cn.startswith(("agent-", "telephone-")) else []
        sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n) for n in (noms or [cn])]
                          + [x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, g) for g in groupes])
        c = (x509.CertificateBuilder().subject_name(sujet).issuer_name(self.nom)
             .public_key(cle.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(debut).not_valid_after(debut + duree)
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.cle.public_key()), critical=False))
        if eku is not None:
            c = c.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        if not signature:
            c = c.add_extension(x509.KeyUsage(False, False, False, False, True, False, False, False, False), critical=True)
        if critique_inconnue:
            c = c.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00"),
                                critical=True)
        return pem(c.sign(self.cle, hachage or hashes.SHA384())), cle

    def lien(self, membre, passerelle, quand=None) -> Signataire:
        """Certificat de lien, ou de service, comme l'outil l'écrit."""
        x, cle = liens.porte(membre, passerelle), ec.generate_private_key(ec.SECP256R1())
        s = Signataire(signer_feuille(self.cert, self.cle, cle.public_key(), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, x.cn)]), ExtendedKeyUsageOID.CLIENT_AUTH,
                                      quand or datetime.now(timezone.utc), liens.VIE, x509.SubjectAlternativeName([x509.UniformResourceIdentifier(x.champ)])), pem_cle(cle))
        s.cle_pem = pem_cle(cle)
        return s

    def signataire(self, cn, **kw) -> Signataire:
        cert, cle = self.emettre(cn, **kw)
        s = Signataire(cert, pem_cle(cle))
        s.cle_pem = pem_cle(cle)
        return s
