"""Phrase tirée au hasard, faite pour le papier, et clé privée chiffrée par elle (contrat § 13 et § 15)."""
from __future__ import annotations

import math
import os
import re
import secrets
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import lecture as l
from .erreurs import ErreurFederation

# Ni c, q (k), ni z (s), ni g (j), ni h, w, x, y : elles se confondent à l'oreille ou à l'écriture.
CONSONNES, VOYELLES, MOTS = "bdfjklmnprstv", "aeiou", 8
BITS = MOTS * 2 * math.log2(len(CONSONNES) * len(VOYELLES))
# Jamais tirées, donc sans ambiguïté : qui les écrit voulait l'autre.
_MEME_SON = str.maketrans("cqzgy", "kksji")
_MOT = re.compile(f"(?:[{CONSONNES}][{VOYELLES}]){{2}}")

_N, _N_MIN, _N_MAX = 2**17, 2**16, 2**20           # 128 Mio ; plancher contre l'affaiblissement, plafond contre l'épuisement (1 Gio)
MAX_COFFRE = 4096


def tirer() -> list[str]:
    return ["".join(secrets.choice(CONSONNES) + secrets.choice(VOYELLES) for _ in range(2)) for _ in range(MOTS)]


def lire_phrase(saisie: str) -> str:
    """Forme unique de la phrase. Majuscules, accents, espaces et tirets ne comptent pas. Un refus dit le numéro du mot, jamais le mot."""
    sans_accent = "".join(c for c in unicodedata.normalize("NFD", saisie.lower()) if not unicodedata.combining(c))
    mots = [m.translate(_MEME_SON) for m in re.split(r"[\s\-‐-―]+", sans_accent) if m]
    if len(mots) != MOTS:                          # mots collés, ou coupés ailleurs
        colle = "".join(mots)
        if len(colle) != 4 * MOTS:
            raise ErreurFederation("phrase_incomplete", f"il faut {MOTS} mots de 4 lettres, soit {4 * MOTS} lettres ; il y en a {len(colle)}")
        mots = [colle[i:i + 4] for i in range(0, len(colle), 4)]
    if faux := [str(n) for n, m in enumerate(mots, 1) if not _MOT.fullmatch(m)]:
        raise ErreurFederation("mot_impossible", f"mot n° {', '.join(faux)} : à relire sur le papier")
    return "-".join(mots)


def _chiffre(phrase: str, sel: bytes, n: int) -> AESGCM:
    return AESGCM(Scrypt(salt=sel, length=32, n=n, r=8, p=1).derive(phrase.encode()))


def fermer(cle: ec.EllipticCurvePrivateKey, phrase: str) -> str:
    """Texte du coffre. L'en-tête est authentifié avec la clé."""
    sel, nonce = os.urandom(16), os.urandom(12)
    entete = {"v": 1, "derivation": "scrypt", "n": _N, "sel": sel.hex(), "nonce": nonce.hex()}
    brut = cle.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return l.ecrire_json({**entete, "chiffre": _chiffre(phrase, sel, _N).encrypt(nonce, brut, l.ecrire_json(entete).encode()).hex()})


def _hex(minimum: int, maximum: int) -> l.Validateur:
    def lire(valeur: object, nom: str) -> bytes:
        if not isinstance(valeur, str) or not re.fullmatch(f"(?:[0-9a-f]{{2}}){{{minimum},{maximum}}}", valeur):
            raise ErreurFederation("champ_invalide", f"{nom} : octets en hexadécimal attendus")
        return bytes.fromhex(valeur)
    return lire


def _cout(valeur: object, nom: str) -> int:
    if type(valeur) is not int or not _N_MIN <= valeur <= _N_MAX or valeur & (valeur - 1):
        raise ErreurFederation("coffre_refuse", f"{nom} : dérivation trop faible ou trop lourde, ce fichier a été modifié")
    return valeur


def _scrypt(valeur: object, nom: str) -> str:
    if valeur != "scrypt":
        raise ErreurFederation("coffre_refuse", f"{nom} : dérivation inconnue")
    return "scrypt"


def ouvrir(texte: str, phrase: str) -> ec.EllipticCurvePrivateKey:
    c = l.lire_champs(l.lire_objet(texte, MAX_COFFRE), {"v": l.version_1, "derivation": _scrypt, "n": _cout, "sel": _hex(16, 16), "nonce": _hex(12, 12),
                                                        "chiffre": _hex(17, 1024)}, "coffre")
    entete = l.ecrire_json({"v": 1, "derivation": "scrypt", "n": c["n"], "sel": c["sel"].hex(), "nonce": c["nonce"].hex()}).encode()
    try:
        cle = serialization.load_der_private_key(_chiffre(phrase, c["sel"], c["n"]).decrypt(c["nonce"], c["chiffre"], entete), None)
    except InvalidTag as exc:
        raise ErreurFederation("phrase_fausse", "ce n'est pas la phrase de cette clé, ou le fichier est abîmé") from exc
    if not isinstance(cle, ec.EllipticCurvePrivateKey):
        raise ErreurFederation("cle_refusee", "clé ECDSA attendue")
    return cle
