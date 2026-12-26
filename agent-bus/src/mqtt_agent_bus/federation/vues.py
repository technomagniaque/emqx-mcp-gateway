"""Ce que ``--voir`` montre et que ``--confirmer`` signe (contrat § 15) : le texte exact, gardé dans ``a-confirmer/`` avec la version qu'il remplace. Un agent sans terminal
ne signe donc que ce qui a été montré, et seulement si rien n'a bougé depuis."""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta
from pathlib import Path

from . import documents as do
from . import lecture as l
from .certificats import Signataire
from .confiance import Confiance
from .demandes import ecrire_tous
from .erreurs import ErreurFederation

VALABLE = timedelta(hours=24)


def sha(corps: str) -> str:
    return hashlib.sha256(corps.encode("utf-8")).hexdigest()


def taille(maximum: int) -> int:
    return 2 * maximum + 4096                      # le corps y est un texte, ses guillemets sont doublés


def organisation_de(confiance: Confiance, zone: str) -> str:
    organisations = confiance.zone(zone).organisations
    if len(organisations) != 1:
        raise ErreurFederation("pas_encore_code", "zone gérée à plusieurs : l'outil ne sait pas encore réunir leurs signatures")
    return organisations[0]


def ecrire(dossier: Path, nom: str, place: str | None, corps: str) -> Path:
    """``place`` : corps de la version en vigueur. Une vue n'est pas signée : la suivante la remplace."""
    vue = dossier / "a-confirmer" / nom
    vue.parent.mkdir(mode=0o700, exist_ok=True)
    neuf = vue.with_name(f".{vue.name}.{os.getpid()}")
    ecrire_tous({neuf: l.ecrire_json({"base": sha(place) if place is not None else None, "corps": corps})})
    os.replace(neuf, vue)
    return vue


def lire(chemin: Path, maximum: int) -> tuple[str | None, str]:
    """(empreinte de la version remplacée, corps)."""
    c = l.lire_champs(l.lire_objet(do.lire_fichier(chemin, taille(maximum)), taille(maximum)), {"base": l.facultatif(l.empreinte_sha256), "corps": l.chaine(maximum)}, "vue")
    return c["base"], c["corps"]


def lire_montree(chemin: Path, maximum: int, empreinte: str) -> tuple[str | None, str]:
    base, corps = lire(chemin, maximum)
    if sha(corps) != empreinte:
        raise ErreurFederation("empreinte_differente", "ce n'est pas le texte qui a été montré : refaire --voir")
    return base, corps


def exiger_a_jour(base: str | None, place: str | None, emis: datetime, maintenant: datetime) -> None:
    if (sha(place) if place is not None else None) != base or maintenant - emis > VALABLE:
        raise ErreurFederation("vue_depassee", "la version en vigueur a changé depuis, ou la vue a plus d'un jour : refaire --voir")


def controleur(identite: Path, zone: str) -> Signataire:
    cle, cert = (identite.expanduser().absolute() / f"controleur-{zone}.{x}" for x in ("cle", "crt"))
    texte = do.lire_fichier(cle, 4096)
    if cle.stat().st_mode & 0o077:
        raise ErreurFederation("fichier_expose", f"{cle} : une clé ne doit être lisible que par son propriétaire (chmod 600)")
    return Signataire(do.lire_fichier(cert, 8192), texte)


def ranger(dossier: Path, nom: str, signe: str) -> Path:
    chemin = dossier / "documents" / nom
    chemin.parent.mkdir(mode=0o700, exist_ok=True)
    ecrire_tous({chemin: signe})
    return chemin
