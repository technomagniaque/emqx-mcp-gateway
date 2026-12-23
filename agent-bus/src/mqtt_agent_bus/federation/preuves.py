"""Texte signé par une personne : son téléphone, une clé matérielle ou une clé gardée dans un fichier (§ 3).

    {"texte": "…", "cle": "<clé publique P-256, DER, base64>", "sig": "<ECDSA-SHA256, DER, base64>"}

Même forme et même signature pour tous les genres. Chaque usage a son préfixe : un accord ne sert jamais à autre chose.
Sans clé ni signature, le texte ne vaut que si le secours l'accepte dans les réglages de la zone.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import lecture as l
from .certificats import ILLISIBLE, MAX_SIGNATURE, verifier_signature
from .erreurs import ErreurFederation

MAX_CLE = 256


def _spki(cle: ec.EllipticCurvePublicKey) -> bytes:
    return cle.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def empreinte_cle(cle: ec.EllipticCurvePublicKey) -> str:
    return hashlib.sha256(_spki(cle)).hexdigest()


def empreinte_texte(texte: str) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


def preuve(texte: str, cle: ec.EllipticCurvePublicKey | None = None, sig: bytes | None = None) -> dict[str, Any]:
    return {"texte": texte, "cle": cle and base64.b64encode(_spki(cle)).decode("ascii"),
            "sig": sig and base64.b64encode(sig).decode("ascii")}


def lire_signee(valeur: Any, nom: str, maximum: int, octets: Callable[[str], bytes]) -> tuple[str, str | None]:
    """(texte, empreinte de la clé qui l'a signé, ou ``None`` : décision du secours). Une signature fausse est refusée."""
    c = l.lire_champs(valeur, {"texte": l.chaine(maximum), "cle": l.facultatif(l.base64_strict(MAX_CLE)),
                               "sig": l.facultatif(l.base64_strict(MAX_SIGNATURE))}, nom)
    if c["cle"] is None and c["sig"] is None:
        return c["texte"], None
    if c["cle"] is None or c["sig"] is None:
        raise ErreurFederation("champ_invalide", f"{nom} : clé et signature vont ensemble")
    try:
        cle = serialization.load_der_public_key(c["cle"])
    except ILLISIBLE as exc:
        raise ErreurFederation("cle_refusee", f"{nom} : clé illisible") from exc
    if not isinstance(cle, ec.EllipticCurvePublicKey) or not isinstance(cle.curve, ec.SECP256R1) or _spki(cle) != c["cle"]:
        raise ErreurFederation("cle_refusee", f"{nom} : clé ECDSA P-256 attendue")
    verifier_signature(cle, c["sig"], octets(c["texte"]))
    return c["texte"], empreinte_cle(cle)
