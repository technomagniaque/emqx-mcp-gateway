"""Fabrique de chaînes d'attestation Android synthétiques : racine et clés jetables, application fictive."""
from __future__ import annotations

from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from federation_outils import MAINTENANT
from mqtt_agent_bus.inscription import attestation as aa

PAQUET = "org.exemple.agentbus"
EMPREINTE = "5a" * 32
AUTRE_EMPREINTE = "c3" * 32
DEFI = bytes(range(32))


def tlv(etiquette: bytes, valeur: bytes) -> bytes:
    n = len(valeur)
    if n < 0x80:
        return etiquette + bytes([n]) + valeur
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return etiquette + bytes([0x80 | len(b)]) + b + valeur


def entier(v: int) -> bytes:
    return tlv(b"\x02", v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def enum(v: int) -> bytes:
    return tlv(b"\x0a", bytes([v]))


def octets(v: bytes) -> bytes:
    return tlv(b"\x04", v)


def booleen(v: bool) -> bytes:
    return tlv(b"\x01", b"\xff" if v else b"\x00")


def suite(*xs: bytes) -> bytes:
    return tlv(b"\x30", b"".join(xs))


def ensemble(*xs: bytes) -> bytes:
    return tlv(b"\x31", b"".join(sorted(xs)))


NUL = tlv(b"\x05", b"")


def explicite(n: int, contenu: bytes) -> bytes:
    if n < 31:
        return tlv(bytes([0xA0 | n]), contenu)
    parts = [n & 0x7F]
    while n := n >> 7:
        parts.insert(0, (n & 0x7F) | 0x80)
    return tlv(bytes([0xBF, *parts]), contenu)


def identite(paquets=(PAQUET,), empreintes=(EMPREINTE,)) -> bytes:
    return suite(ensemble(*[suite(octets(p.encode()), entier(1)) for p in paquets]),
                 ensemble(*[octets(bytes.fromhex(e)) for e in empreintes]))


def racine_de_confiance(verrouille=True, etat=0) -> bytes:
    return suite(octets(b"\x00" * 32), booleen(verrouille), enum(etat), octets(b"\x00" * 32))


def description(role="tls", *, niveau=aa.STRONGBOX, niveau_cle=None, defi=DEFI, application=None,
                retirer=(), ajouter=None, logiciel=None, double=()) -> bytes:
    materiel = {
        aa.TAG_PURPOSE: ensemble(entier(2)),
        aa.TAG_ALGORITHM: entier(3),
        aa.TAG_KEY_SIZE: entier(256),
        aa.TAG_DIGEST: ensemble(entier(4)) if role == "ordres" else ensemble(entier(0), entier(4)),
        aa.TAG_EC_CURVE: entier(1),
        aa.TAG_ORIGIN: entier(0),
        aa.TAG_ROOT_OF_TRUST: racine_de_confiance(),
        **({aa.TAG_USER_AUTH_TYPE: entier(2)} if role == "ordres" else {aa.TAG_NO_AUTH_REQUIRED: NUL}),
        **(ajouter or {})}
    for t in retirer:
        del materiel[t]
    champs = [explicite(t, v) for t, v in sorted(materiel.items())] + [explicite(t, materiel[t]) for t in double]
    if logiciel is None:
        logiciel = {aa.TAG_APPLICATION: octets(identite() if application is None else application)}
    return suite(entier(400), enum(niveau), entier(400), enum(niveau if niveau_cle is None else niveau_cle),
                 octets(defi), octets(b""), suite(*[explicite(t, v) for t, v in sorted(logiciel.items())]), suite(*champs))


def certificat(sujet, cle_publique, emetteur, cle_emetteur, *, ext=None, serie=None, fin=None, ac=None, longueur=None,
               signe=None) -> x509.Certificate:
    def nom(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(nom(sujet)).issuer_name(nom(emetteur)).public_key(cle_publique)
         .serial_number(serie or x509.random_serial_number()).not_valid_before(MAINTENANT - timedelta(days=60))
         .not_valid_after(fin or MAINTENANT + timedelta(days=30)))
    if ext is not None:
        b = b.add_extension(x509.UnrecognizedExtension(aa.OID_ATTESTATION, ext), critical=False)
    if ac is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ac, path_length=longueur), critical=True)
    if signe is not None:
        b = b.add_extension(x509.KeyUsage(not signe, False, False, False, False, signe, False, False, False), critical=True)
    return b.sign(cle_emetteur, hashes.SHA256())


def en_pem(*certs) -> str:
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


class Telephone:
    """Racine « Google » jetable, intermédiaire, clé d'attestation du téléphone et clé attestée."""

    def __init__(self):
        self.cle_racine = ec.generate_private_key(ec.SECP384R1())
        self.cle_inter, self.cle_puce, self.cle = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
        self.racine = certificat("racine", self.cle_racine.public_key(), "racine", self.cle_racine, ac=True, signe=True)

    def certificats(self, ext, *, cle=None, serie_inter=None, fin_inter=None, longueur_inter=None, puce_ac=True,
                    puce_signe=True, puce_ext=None) -> list[x509.Certificate]:
        return [
            certificat("Android Keystore Key", (cle or self.cle).public_key(), "puce", self.cle_puce, ext=ext),
            certificat("puce", self.cle_puce.public_key(), "inter", self.cle_inter, ac=puce_ac, signe=puce_signe, ext=puce_ext),
            certificat("inter", self.cle_inter.public_key(), "racine", self.cle_racine, serie=serie_inter, fin=fin_inter,
                       ac=True, longueur=longueur_inter, signe=True),
            self.racine]

    def chaine(self, ext, **kw) -> str:
        return en_pem(*self.certificats(ext, **kw))
