"""Lecture stricte du JSON et des champs reçus (§ 4) : tout ce qui est ambigu est refusé.

Deux langages (Python et Kotlin) lisent les mêmes textes. Une clé en double, un nombre infini ou un
demi-caractère Unicode pourraient être compris différemment de chaque côté : ils sont refusés.
"""
from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from .erreurs import ErreurFederation

MAX_PROFONDEUR = 16
MAX_ID = 48                       # « connecteur-<zone> » doit tenir dans un CN X.509 (64 caractères)
_ENTIER_MIN, _ENTIER_MAX = -(2**63), 2**63 - 1
_IDENTIFIANT_RE = re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9_])?")
_NUMERO_RE = re.compile(r"(.*)\.r([0-9]+)")
NUMERO_MAX = 9999
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_MESSAGE_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")
_SUJET_RE = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
_DATE_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")

Validateur = Callable[[Any, str], Any]


def _refus(message: str, code: str = "champ_invalide") -> ErreurFederation:
    return ErreurFederation(code, message)


def _controler_profondeur(texte: str) -> None:
    """Avant l'analyse : une imbrication extrême ferait déborder la pile de l'analyseur."""
    profondeur, dans_chaine, echappe = 0, False, False
    for c in texte:
        if dans_chaine:
            if echappe:
                echappe = False
            elif c == "\\":
                echappe = True
            elif c == '"':
                dans_chaine = False
        elif c == '"':
            dans_chaine = True
        elif c in "[{":
            profondeur += 1
            if profondeur > MAX_PROFONDEUR:
                raise _refus("JSON trop imbriqué", "json_invalide")
        elif c in "]}":
            profondeur -= 1


def _objet_sans_double(paires: list[tuple[str, Any]]) -> dict[str, Any]:
    objet: dict[str, Any] = {}
    for cle, valeur in paires:
        if cle in objet:
            raise _refus("clé JSON en double", "cle_en_double")
        objet[cle] = valeur
    return objet


def _constante_interdite(_: str) -> Any:
    raise _refus("NaN et Infinity sont interdits", "json_invalide")


def _flottant(texte: str) -> float:
    valeur = float(texte)
    if not math.isfinite(valeur):
        raise _refus("nombre hors limites", "json_invalide")
    return valeur


def _entier(texte: str) -> int:
    if len(texte) > 20 or not _ENTIER_MIN <= int(texte) <= _ENTIER_MAX:
        raise _refus("entier de plus de 64 bits", "json_invalide")
    return int(texte)


def _controler_chaines(valeur: Any) -> None:
    if isinstance(valeur, str):
        if any(c == "\x00" or "\ud800" <= c <= "\udfff" for c in valeur):
            raise _refus("caractère interdit dans une chaîne", "json_invalide")
    elif isinstance(valeur, dict):
        for cle, v in valeur.items():
            _controler_chaines(cle)
            _controler_chaines(v)
    elif isinstance(valeur, list):
        for v in valeur:
            _controler_chaines(v)


def lire_objet(brut: str | bytes, max_octets: int) -> dict[str, Any]:
    """Analyse un objet JSON d'au plus ``max_octets`` octets UTF-8, ou lève ``ErreurFederation``."""
    try:
        octets = brut.encode("utf-8") if isinstance(brut, str) else bytes(brut)
        if len(octets) > max_octets:
            raise _refus(f"plus de {max_octets} octets", "trop_gros")
        texte = octets.decode("utf-8")
    except UnicodeError as exc:
        raise _refus("texte qui n'est pas de l'UTF-8 valide", "json_invalide") from exc
    _controler_profondeur(texte)
    try:
        objet = json.loads(texte, object_pairs_hook=_objet_sans_double, parse_constant=_constante_interdite,
                           parse_float=_flottant, parse_int=_entier)
    except (ValueError, RecursionError) as exc:
        raise _refus("JSON invalide", "json_invalide") from exc
    if not isinstance(objet, dict):
        raise _refus("objet JSON attendu", "json_invalide")
    _controler_chaines(objet)
    return objet


def ecrire_json(objet: dict[str, Any]) -> str:
    return json.dumps(objet, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def lire_champs(objet: Any, schema: dict[str, Validateur], contexte: str) -> dict[str, Any]:
    """Exige exactement les champs du schéma : ni absent, ni inconnu."""
    if not isinstance(objet, dict):
        raise _refus(f"{contexte} : objet attendu")
    absents, inconnus = sorted(schema.keys() - objet.keys()), sorted(objet.keys() - schema.keys())
    if absents:
        raise _refus(f"{contexte} : champ absent ({', '.join(absents)})")
    if inconnus:
        raise _refus(f"{contexte} : champ inconnu")
    return {nom: valider(objet[nom], f"{contexte}.{nom}") for nom, valider in schema.items()}


# --- Validateurs de champs ------------------------------------------------------------------------

def booleen(valeur: Any, nom: str) -> bool:
    if not isinstance(valeur, bool):
        raise _refus(f"{nom} : booléen attendu")
    return valeur


def entier_positif(valeur: Any, nom: str) -> int:
    if isinstance(valeur, bool) or not isinstance(valeur, int) or valeur < 1:
        raise _refus(f"{nom} : entier positif attendu")
    return valeur


def version_1(valeur: Any, nom: str) -> int:
    if isinstance(valeur, bool) or not isinstance(valeur, int) or valeur != 1:
        raise _refus(f"{nom} : seule la version 1 est connue", "version_inconnue")
    return valeur


def chaine(maximum: int, *, vide: bool = False) -> Validateur:
    def valider(valeur: Any, nom: str) -> str:
        if not isinstance(valeur, str) or len(valeur) > maximum or (not vide and not valeur):
            raise _refus(f"{nom} : chaîne de {maximum} caractères au plus attendue")
        return valeur
    return valider


def libelle(maximum: int, *, vide: bool = False) -> Validateur:
    """Texte libre qu'une personne lira : ni commande de terminal, ni retour à la ligne, ni caractère invisible ou qui change le sens de lecture."""
    def valider(valeur: Any, nom: str) -> str:
        if not chaine(maximum, vide=vide)(valeur, nom).isprintable():
            raise _refus(f"{nom} : caractère invisible ou de commande interdit")
        return valeur
    return valider


def propre(texte: str) -> str:
    """À l'affichage : un texte venu d'ailleurs ne commande pas le terminal."""
    return texte if texte.isprintable() else ascii(texte)


def facultatif(valider: Validateur) -> Validateur:
    return lambda valeur, nom: None if valeur is None else valider(valeur, nom)


def liste(valider: Validateur, maximum: int) -> Validateur:
    def lire(valeur: Any, nom: str) -> tuple[Any, ...]:
        if not isinstance(valeur, list) or len(valeur) > maximum:
            raise _refus(f"{nom} : liste de {maximum} éléments au plus attendue")
        return tuple(valider(v, f"{nom}[{i}]") for i, v in enumerate(valeur))
    return lire


def quelconque(valeur: Any, _nom: str) -> Any:
    return valeur


def identifiant(valeur: Any, nom: str) -> str:
    """Nom de zone, d'organisation, de passerelle ou de machine (sûr dans un CN et un topic MQTT)."""
    if not isinstance(valeur, str) or len(valeur) > MAX_ID or not _IDENTIFIANT_RE.fullmatch(valeur):
        raise _refus(f"{nom} : identifiant invalide")
    return valeur


def separer_numero(machine: str) -> tuple[str, int]:
    """``mobile-g.r2`` -> ``("mobile-g", 2)`` : remplaçant n° 2 de ``mobile-g``. Une seule écriture par numéro : toute autre
    fin en ``.r<chiffres>`` est refusée, jamais lue comme un nom ordinaire."""
    m = _NUMERO_RE.fullmatch(machine)
    if m is None:
        return machine, 1
    origine, chiffres = m.groups()
    if len(chiffres) > 4 or chiffres.startswith("0") or int(chiffres) < 2 or _NUMERO_RE.fullmatch(origine):
        raise _refus("fin de nom réservée aux remplaçants, et mal écrite")
    return origine, int(chiffres)


def machine_origine(valeur: Any, nom: str) -> str:
    """Nom de machine sans numéro : le seul admis dans les droits, les attributions et les réglages."""
    if separer_numero(machine(valeur, nom))[1] != 1:
        raise _refus(f"{nom} : nom d'origine attendu, sans numéro de remplaçant")
    return valeur


def machine(valeur: Any, nom: str) -> str:
    """Nom de machine d'une adresse : 64 caractères au plus, comme dans une zone."""
    if not isinstance(valeur, str) or len(valeur) > 64 or not _IDENTIFIANT_RE.fullmatch(valeur):
        raise _refus(f"{nom} : nom de machine invalide")
    separer_numero(valeur)
    return valeur


def nom_qualifie(valeur: Any, nom: str) -> str:
    """``<organisation>/<CN>`` : un CN seul ne dit pas quelle autorité l'a donné. Pas de joker."""
    organisation, barre, cn = valeur.partition("/") if isinstance(valeur, str) else ("", "", "")
    if not barre or len(cn) > 64 or not _IDENTIFIANT_RE.fullmatch(cn):
        raise _refus(f"{nom} : nom <organisation>/<certificat> attendu")
    identifiant(organisation, nom)
    return valeur


def empreinte_sha256(valeur: Any, nom: str) -> str:
    if not isinstance(valeur, str) or not _HEX64_RE.fullmatch(valeur):
        raise _refus(f"{nom} : empreinte SHA-256 en minuscules attendue")
    return valeur


def message_id(valeur: Any, nom: str) -> str:
    if not isinstance(valeur, str) or not _MESSAGE_ID_RE.fullmatch(valeur):
        raise _refus(f"{nom} : identifiant de message invalide")
    return valeur


def sujet(valeur: Any, nom: str) -> str:
    if not isinstance(valeur, str) or len(valeur) > 128 or not _SUJET_RE.fullmatch(valeur):
        raise _refus(f"{nom} : sujet invalide")
    return valeur


def motif_sujet(valeur: Any, nom: str) -> str:
    """``*``, un sujet exact, ou ``préfixe/*``."""
    if valeur == "*":
        return "*"
    if isinstance(valeur, str) and valeur.endswith("/*"):
        sujet(valeur[:-2], nom)
        return valeur
    return sujet(valeur, nom)


def nature(valeur: Any, nom: str) -> str:
    if valeur not in ("donnee", "ordre"):
        raise _refus(f"{nom} : « donnee » ou « ordre » attendu")
    return valeur


def date_utc(valeur: Any, nom: str) -> datetime:
    """``AAAA-MM-JJTHH:MM:SSZ``, seule écriture acceptée."""
    m = _DATE_RE.fullmatch(valeur) if isinstance(valeur, str) else None
    if not m:
        raise _refus(f"{nom} : date AAAA-MM-JJTHH:MM:SSZ attendue")
    try:
        return datetime(*(int(g) for g in m.groups()), tzinfo=timezone.utc)
    except ValueError as exc:
        raise _refus(f"{nom} : date impossible") from exc


def ecrire_date(instant: datetime) -> str:
    return instant.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def base64_strict(maximum: int, *, exact: int | None = None) -> Validateur:
    """Base64 standard avec remplissage, écriture unique (les bits de fin non nuls sont refusés)."""
    def valider(valeur: Any, nom: str) -> bytes:
        try:
            if not isinstance(valeur, str) or not valeur or len(valeur) > maximum * 4 // 3 + 4:
                raise ValueError
            octets = base64.b64decode(valeur.encode("ascii"), validate=True)
            if base64.b64encode(octets).decode("ascii") != valeur:
                raise ValueError
        except (ValueError, binascii.Error) as exc:
            raise _refus(f"{nom} : base64 invalide") from exc
        if len(octets) > maximum or (exact is not None and len(octets) != exact):
            raise _refus(f"{nom} : longueur inattendue")
        return octets
    return valider
