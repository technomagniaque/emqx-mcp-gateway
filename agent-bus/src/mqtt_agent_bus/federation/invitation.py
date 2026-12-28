"""Code d'invitation, lien et preuves mutuelles (§ 7).

Le contrôleur tire le code. La passerelle ne reçoit que l'identifiant public et ``K`` ; le secret va du contrôleur à l'appareil,
par le lien ou à la main. Le témoin, fait avec une seconde clé que la passerelle n'a pas, dit au contrôleur quelles clés
l'appareil a vraiment créées."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from . import lecture as l
from .adresses import lire_adresse
from .erreurs import ErreurFederation

ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
ITERATIONS = 600_000
# Après le « # », le navigateur n'envoie rien : le code secret ne part jamais vers le site de la page.
CHEMIN_LIEN = "/join#d="
# Mais un script de cette page lirait le code. Sans site choisi, le lien mène donc à un nom qui n'existe jamais (RFC 2606) :
# seule l'application s'en sert.
PAGE_ABSENTE = "https://invitation.invalid"
MAX_LIEN = 2048
_PUBLIC_RE = re.compile(f"[{ALPHABET}]{{4}}")
_CODE_RE = re.compile(f"[{ALPHABET}]{{16}}")
_HOTE_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?|\[[0-9a-f:.]+\]")
_BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]+")


def nouveau_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(16))


def normaliser_code(saisie: Any) -> str:
    """Tolère minuscules, espaces et tirets d'une saisie à la main ; rien d'autre."""
    code = re.sub(r"[ -]", "", saisie).upper() if isinstance(saisie, str) and len(saisie) <= 64 else ""
    if not _CODE_RE.fullmatch(code):
        raise ErreurFederation("requete_invalide", "code d'invitation invalide (16 caractères attendus)")
    return code


def afficher_code(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, 16, 4))


def deriver_cle(code: str) -> tuple[str, bytes]:
    """(identifiant public, K) : tout ce que la passerelle reçoit."""
    return code[:4], _deriver(code, "agentbus-invitation-v1:")


def deriver_temoin(code: str) -> bytes:
    """Clé du témoin, connue du contrôleur et de l'appareil. La passerelle devrait essayer 30^12 secrets pour la trouver."""
    return _deriver(code, "agentbus-temoin-v1:")


def _deriver(code: str, sel: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", code[4:].encode(), (sel + code[:4]).encode(), ITERATIONS, 32)


def identifiant_public(valeur: Any, nom: str) -> str:
    if not isinstance(valeur, str) or not _PUBLIC_RE.fullmatch(valeur):
        raise ErreurFederation("requete_invalide", f"{nom} : identifiant d'invitation de 4 caractères attendu")
    return valeur


def _preuve(cle: bytes, prefixe: bytes, corps: str) -> bytes:
    return hmac.new(cle, prefixe + corps.encode("utf-8"), hashlib.sha256).digest()


def preuve_serveur(cle: bytes, corps: str) -> bytes:
    return _preuve(cle, b"agentbus-serveur-v1\n", corps)


def preuve_appareil(cle: bytes, corps: str) -> bytes:
    return _preuve(cle, b"agentbus-appareil-v1\n", corps)


def temoin_appareil(cle_temoin: bytes, corps: str) -> bytes:
    return _preuve(cle_temoin, b"agentbus-temoin-v1\n", corps)


def controleur_groupe(valeur: Any, nom: str = "controleur_groupe") -> str | None:
    """Adresse du sous-contrôleur de l'appareil, ``None`` pour le groupe principal. Une chaîne vide n'est pas ``None`` : elle se scellerait pareil."""
    if valeur is not None:
        l.machine_origine(lire_adresse(valeur, nom).machine, nom)
    return valeur


def sceau_confiance(cle_temoin: bytes, organisation: str, chef: str | None, confiance: str) -> bytes:
    """Sceau de la confiance remise à l'appareil de ``organisation`` (``confiance_appareil.py``). ``chef`` : ``controleur_groupe``. Aucun des deux
    noms ne peut contenir de saut de ligne : un texte scellé ne se découpe que d'une façon."""
    return _preuve(cle_temoin, b"agentbus-confiance-v2\n", f"{l.identifiant(organisation, 'organisation')}\n{controleur_groupe(chef) or ''}\n{confiance}")


def preuve_valide(attendue: bytes, recue: bytes) -> bool:
    return hmac.compare_digest(attendue, recue)


@dataclass(frozen=True)
class Lien:
    serveur: str
    code: str
    empreinte_ac: str | None


def valider_serveur(valeur: Any, nom: str = "s") -> str:
    """``https://hôte[:port]`` seulement : ni chemin, ni identifiants, ni paramètre."""
    refus = ErreurFederation("requete_invalide", f"{nom} : adresse https://hôte:port attendue")
    if not isinstance(valeur, str) or len(valeur) > 300 or not valeur.startswith("https://"):
        raise refus
    try:
        u = urlsplit(valeur)
        port = u.port
    except ValueError as exc:
        raise refus from exc
    hote, _, suffixe = (u.netloc.rpartition(":") if port is not None else (u.netloc, "", ""))
    if valeur != f"https://{u.netloc}" or not _HOTE_RE.fullmatch(hote) or port == 0 or (port and suffixe != str(port)):
        raise refus
    return valeur


def _code_exact(valeur: Any, nom: str) -> str:
    if not isinstance(valeur, str) or not _CODE_RE.fullmatch(valeur):
        raise ErreurFederation("requete_invalide", f"{nom} : code invalide")
    return valeur


def creer_lien(serveur: str, code: str, empreinte_ac: str | None = None, page: str | None = None) -> str:
    """``page`` : site qui accueille le lien, jamais la passerelle. L'appareil n'en tire rien, il lit ``s``."""
    page = valider_serveur(page or PAGE_ABSENTE, "page")
    if urlsplit(page).hostname == urlsplit(valider_serveur(serveur)).hostname:
        raise ErreurFederation("requete_invalide", "la page d'invitation ne peut pas être sur la passerelle : elle lirait le code")
    objet = {"v": 2, "s": valider_serveur(serveur), "c": _code_exact(code, "c")}
    if empreinte_ac:
        objet["a"] = l.empreinte_sha256(empreinte_ac, "a")
    return page + CHEMIN_LIEN + base64.urlsafe_b64encode(l.ecrire_json(objet).encode()).decode().rstrip("=")


def version_2(valeur: Any, nom: str) -> int:
    if isinstance(valeur, bool) or valeur != 2 or not isinstance(valeur, int):
        raise ErreurFederation("version_inconnue", f"{nom} : version 2 attendue")
    return valeur


def lire_lien(lien: str) -> Lien:
    if not isinstance(lien, str) or len(lien) > MAX_LIEN or CHEMIN_LIEN not in lien:
        raise ErreurFederation("requete_invalide", "ce n'est pas un lien d'invitation")
    page, charge = lien.split(CHEMIN_LIEN, 1)
    valider_serveur(page, "page")
    try:
        if not _BASE64URL_RE.fullmatch(charge):
            raise ValueError
        octets = base64.urlsafe_b64decode(charge + "=" * (-len(charge) % 4))
    except (ValueError, binascii.Error) as exc:
        raise ErreurFederation("requete_invalide", "lien d'invitation abîmé") from exc
    objet = l.lire_objet(octets, MAX_LIEN)
    c = l.lire_champs({"a": None, **objet}, {"v": version_2, "s": valider_serveur, "c": _code_exact,
                                              "a": l.facultatif(l.empreinte_sha256)}, "lien")
    return Lien(c["s"], c["c"], c["a"])
