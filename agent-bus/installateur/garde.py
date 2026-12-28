"""Garde contre les clés hors ligne oubliées, reconnues par leur contenu."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

MAX_FICHIER_ANALYSE = 1024 * 1024
_PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
_PEM_CLE_RE = re.compile(rb"-----BEGIN (?:EC |ENCRYPTED )?PRIVATE KEY-----.*?-----END (?:EC |ENCRYPTED )?PRIVATE KEY-----", re.S)
_EXTENSIONS_SENSIBLES = frozenset({".cle", ".key", ".pem", ".crt", ".der", ".p12", ".pfx"})
_MOTS_SENSIBLES = ("organisation", "liens", "admin", "appareils", "secours")


class ErreurGarde(Exception):
    """Une clé ou un secret hors ligne a été trouvé, ou un fichier est illisible."""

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


def _nom_comme_cle(chemin: Path) -> bool:
    nom = chemin.name.lower()
    return chemin.suffix.lower() in _EXTENSIONS_SENSIBLES or any(m in nom for m in _MOTS_SENSIBLES)


def _extraire_pubs_hors_ligne(brut: bytes, *, autoriser_appareils: bool) -> set[bytes]:
    pubs: set[bytes] = set()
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

    for bloc in _PEM_CERT_RE.findall(brut):
        try:
            cert = x509.load_pem_x509_certificate(bloc)
        except ValueError:
            continue
        if _est_ca(cert) or _est_secours(cert):
            pubs.add(_pub_der(cert.public_key()))
    return pubs


def _analyser_binaire(
    chemin: Path,
    brut: bytes,
    cles_trouvees: list[tuple[Path, bytes]],
    coffres: list[Path],
    pubs_hors_ligne: set[bytes],
) -> None:
    try:
        cle_der = serialization.load_der_private_key(brut, password=None)
        cles_trouvees.append((chemin, _pub_der(cle_der.public_key())))
    except TypeError:
        coffres.append(chemin)
    except ValueError:
        pass

    try:
        cle_p12, cert_p12, autres = pkcs12.load_key_and_certificates(brut, None)
        if cle_p12 is not None:
            cles_trouvees.append((chemin, _pub_der(cle_p12.public_key())))
            for cert in (cert_p12, *(autres or ())):
                if cert is not None and (_est_ca(cert) or _est_secours(cert)):
                    pubs_hors_ligne.add(_pub_der(cert.public_key()))
    except (TypeError, ValueError) as exc:
        msg = str(exc).lower()
        if "password" in msg or "mac" in msg or chemin.suffix.lower() in (".p12", ".pfx"):
            coffres.append(chemin)


def verifier_absence_cles_hors_ligne(racine: Path, *, autoriser_appareils: bool = False) -> None:
    """Refuse si une clé hors ligne (PEM, DER, PKCS#12, coffre) est trouvée ou un fichier illisible."""
    if not racine.exists():
        return

    pubs_hors_ligne: set[bytes] = set()
    cles_trouvees: list[tuple[Path, bytes]] = []
    coffres: list[Path] = []

    def sur_erreur_walk(exc: OSError) -> None:
        raise ErreurGarde("fichier_illisible", f"{exc.filename} : dossier illisible ({exc.strerror})") from exc

    for ici, sous, noms in os.walk(racine, followlinks=False, onerror=sur_erreur_walk):
        sous.sort()
        for nom in sorted(noms):
            chemin = Path(ici) / nom
            if chemin.is_symlink():
                continue
            try:
                taille = chemin.lstat().st_size
            except OSError as exc:
                raise ErreurGarde("fichier_illisible", f"{chemin} : lecture impossible ({exc.strerror})") from exc

            if taille > MAX_FICHIER_ANALYSE:
                if _nom_comme_cle(chemin):
                    raise ErreurGarde(
                        "fichier_trop_gros",
                        f"{chemin} : fichier trop gros pour un nom de clé ({taille} octets).",
                    )
                continue

            try:
                with chemin.open("rb") as f:
                    brut = f.read(MAX_FICHIER_ANALYSE + 1)
            except OSError as exc:
                raise ErreurGarde("fichier_illisible", f"{chemin} : lecture impossible ({exc.strerror})") from exc

            pubs_hors_ligne |= _extraire_pubs_hors_ligne(brut, autoriser_appareils=autoriser_appareils)
            if _est_coffre_phrase(brut):
                coffres.append(chemin)
            for bloc in _PEM_CLE_RE.findall(brut):
                try:
                    cle = serialization.load_pem_private_key(bloc, password=None)
                    cles_trouvees.append((chemin, _pub_der(cle.public_key())))
                except (TypeError, ValueError):
                    coffres.append(chemin)
            _analyser_binaire(chemin, brut, cles_trouvees, coffres, pubs_hors_ligne)

    if coffres:
        raise ErreurGarde(
            "cle_hors_ligne_detectee",
            f"Clé fermée ou protégée trouvée sur le service ({coffres[0].name}) : gardez-la hors ligne.",
        )

    for chemin, pub in cles_trouvees:
        if pub in pubs_hors_ligne:
            raise ErreurGarde(
                "cle_hors_ligne_detectee",
                f"Clé privée hors ligne détectée par son contenu ({chemin.name}) : retirez-la avant de continuer.",
            )
