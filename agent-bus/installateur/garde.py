"""Garde contre les clés hors ligne oubliées, reconnues par leur contenu."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

MAX_FICHIER_ANALYSE = 1024 * 1024
_PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
_PEM_CLE_RE = re.compile(rb"-----BEGIN (?:EC |ENCRYPTED )?PRIVATE KEY-----.*?-----END (?:EC |ENCRYPTED )?PRIVATE KEY-----", re.S)


class ErreurGarde(Exception):
    """Une clé ou un secret hors ligne a été trouvé là où il ne doit pas être."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _pub_der(cle: object) -> bytes:
    return cle.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _est_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _est_secours(cert: x509.Certificate) -> bool:
    cns = [str(a.value) for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    return any(cn.startswith("admin-") for cn in cns)


def _est_coffre_phrase(brut: bytes) -> bool:
    if len(brut) > 4096 or not brut.lstrip().startswith(b"{"):
        return False
    try:
        obj = json.loads(brut.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    if not isinstance(obj, dict):
        return False
    cles = {"v", "derivation", "n", "sel", "nonce", "chiffre"}
    return cles <= obj.keys() and obj.get("v") == 1 and obj.get("derivation") == "scrypt"


def _extraire_pubs_hors_ligne(brut: bytes, *, autoriser_appareils: bool) -> set[bytes]:
    pubs: set[bytes] = set()
    # 1. Inspecter confiance.json s'il contient des ancres ac_pem
    if brut.lstrip().startswith(b"{"):
        try:
            obj = json.loads(brut.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("organisations"), dict):
            for org in obj["organisations"].values():
                if not isinstance(org, dict):
                    continue
                for champ in ("ac_pem", *(() if autoriser_appareils else ("ac_appareils_pem",))):
                    val = org.get(champ, "")
                    if isinstance(val, str):
                        for bloc in _PEM_CERT_RE.findall(val.encode("utf-8")):
                            try:
                                pubs.add(_pub_der(x509.load_pem_x509_certificate(bloc).public_key()))
                            except ValueError:
                                continue
            return pubs

    # 2. Tout autre fichier contenant un ou plusieurs certificats PEM
    for bloc in _PEM_CERT_RE.findall(brut):
        try:
            cert = x509.load_pem_x509_certificate(bloc)
        except ValueError:
            continue
        if _est_ca(cert) or _est_secours(cert):
            pubs.add(_pub_der(cert.public_key()))
    return pubs


def verifier_absence_cles_hors_ligne(racine: Path, *, autoriser_appareils: bool = False) -> None:
    """Refuse si une clé hors ligne (CA, secours ou coffre à phrase) est trouvée par son contenu."""
    if not racine.exists():
        return

    pubs_hors_ligne: set[bytes] = set()
    cles_trouvees: list[tuple[Path, bytes]] = []
    coffres: list[Path] = []

    for ici, sous, noms in os.walk(racine, followlinks=False):
        sous.sort()
        for nom in sorted(noms):
            chemin = Path(ici) / nom
            if chemin.is_symlink():
                continue
            try:
                taille = chemin.stat().st_size
                if taille > MAX_FICHIER_ANALYSE:
                    continue
                brut = chemin.read_bytes()
            except OSError:
                continue

            pubs_hors_ligne |= _extraire_pubs_hors_ligne(brut, autoriser_appareils=autoriser_appareils)
            if _est_coffre_phrase(brut):
                coffres.append(chemin)
            for bloc in _PEM_CLE_RE.findall(brut):
                try:
                    cle = serialization.load_pem_private_key(bloc, password=None)
                    cles_trouvees.append((chemin, _pub_der(cle.public_key())))
                except (TypeError, ValueError):
                    # Clé chiffrée PEM : suspecte aussi si présente sur un service en ligne
                    coffres.append(chemin)

    if coffres:
        raise ErreurGarde(
            "cle_hors_ligne_detectee",
            f"Clé fermée par phrase trouvée sur le service ({coffres[0].name}) : gardez-la hors ligne.",
        )

    for chemin, pub in cles_trouvees:
        if pub in pubs_hors_ligne:
            raise ErreurGarde(
                "cle_hors_ligne_detectee",
                f"Clé privée hors ligne détectée par son contenu ({chemin.name}) : retirez-la avant de continuer.",
            )
