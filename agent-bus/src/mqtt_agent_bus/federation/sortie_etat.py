"""Sortie structurée ``--etat`` (une ligne JSON) et masquage des chemins de clés."""
from __future__ import annotations

import argparse
import json
import re
import unicodedata
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from .erreurs import ErreurFederation

CONTRAT = 1
_CHEMIN_CLE_RE = re.compile(
    r"(?:/[^\s:;,'\"()\[\]{}<>]*|[^\s/:;,'\"()\[\]{}<>]+/)*[^\s/:;,'\"()\[\]{}<>]+\.(?:cle|key)\b",
    re.IGNORECASE,
)
_BLOC_CLE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BLOC_CLE_TRONQUE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
    re.DOTALL,
)
_CATEGORIES_CONTROLE = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_avertissements: ContextVar[list[str] | None] = ContextVar("avertissements_etat", default=None)


def est_chemin_cle(chemin: Path | str) -> bool:
    texte = str(chemin)
    return Path(texte).suffix.lower() in (".cle", ".key") or _CHEMIN_CLE_RE.search(texte) is not None


def chemins_a_masquer(args: argparse.Namespace) -> tuple[str, ...]:
    trouves: list[str] = []
    for nom in ("identite", "secours", "cle"):
        val = getattr(args, nom, None)
        valeurs = val if isinstance(val, (list, tuple)) else [val]
        for item in valeurs:
            if isinstance(item, (str, Path)):
                brut = str(item)
                trouves.append(brut)
                for fn in (lambda p: p.expanduser().absolute(), lambda p: p.expanduser().resolve()):
                    try:
                        trouves.append(str(fn(Path(brut))))
                    except (OSError, ValueError):
                        pass
    return tuple(dict.fromkeys(trouves))


def _est_controle(car: str, une_ligne: bool) -> bool:
    if car == "\n":
        return une_ligne
    if car in ("\r", "\u2028", "\u2029"):
        return True
    if not car.isprintable():
        return True
    return unicodedata.category(car) in _CATEGORIES_CONTROLE


def _echapper_controles(texte: str, *, une_ligne: bool = False) -> str:
    if not any(_est_controle(c, une_ligne) for c in texte):
        return texte
    return "".join(ascii(c)[1:-1] if _est_controle(c, une_ligne) else c for c in texte)


def nettoyer_texte(texte: str, caches: Iterable[str] = (), *, une_ligne: bool = False) -> str:
    resultat = texte
    for secret in sorted((c for c in caches if c), key=len, reverse=True):
        resultat = resultat.replace(secret, "[chemin masqué]")
    resultat = _BLOC_CLE_RE.sub("[secret masqué]", resultat)
    resultat = _BLOC_CLE_TRONQUE_RE.sub("[secret masqué]", resultat)
    resultat = _CHEMIN_CLE_RE.sub("[chemin masqué]", resultat)
    return _echapper_controles(resultat, une_ligne=une_ligne)


def assainir(valeur: Any, caches: Iterable[str] = ()) -> Any:
    if isinstance(valeur, str):
        return nettoyer_texte(valeur, caches, une_ligne=False)
    if isinstance(valeur, dict):
        return {nettoyer_texte(str(k), caches, une_ligne=True): assainir(v, caches) for k, v in valeur.items()}
    if isinstance(valeur, (list, tuple)):
        return [assainir(v, caches) for v in valeur]
    return valeur


def json_ligne(objet: dict[str, Any], caches: Iterable[str] = ()) -> str:
    return json.dumps(assainir(objet, caches), ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def emettre(objet: dict[str, Any], caches: Iterable[str] = ()) -> None:
    print(json_ligne(objet, caches))


def emettre_vue(
    commande: str,
    *,
    genre: str,
    fichier: str | None,
    empreinte: str | None,
    differences: list[str],
    avertissements: list[str],
    peremption: str | None,
    accord_requis: bool = False,
    demande_accord: str | None = None,
    caches: Iterable[str] = (),
) -> None:
    emettre(
        {
            "v": 1,
            "contrat": CONTRAT,
            "commande": commande,
            "genre": genre,
            "fichier": fichier,
            "empreinte": empreinte,
            "differences": differences,
            "avertissements": avertissements,
            "peremption": peremption,
            "accord_requis": accord_requis,
            "demande_accord": demande_accord,
        },
        caches,
    )


@contextmanager
def collecter_avertissements() -> Iterator[list[str]]:
    tampon: list[str] = []
    jeton = _avertissements.set(tampon)
    try:
        yield tampon
    finally:
        _avertissements.reset(jeton)


def avertir(message: str, retrait: str = "") -> None:
    """En ``--etat``, garde le message pour la ligne JSON ; sinon l'affiche exactement comme avant (``retrait`` compris)."""
    tampon = _avertissements.get()
    if tampon is not None:
        tampon.append(message)
    else:
        print(f"{retrait}{message}")


def exiger_sans_etat_sur_confirmer(args: argparse.Namespace) -> None:
    if getattr(args, "etat", False) and getattr(args, "confirmer", None) is not None:
        raise ErreurFederation("champ_invalide", "--etat ne s'utilise qu'avec --voir, jamais avec --confirmer")
