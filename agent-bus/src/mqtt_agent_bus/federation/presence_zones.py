"""Présence des zones : dite seulement entre zones qui ont un accord **dans les deux sens**, et jamais utilisée pour décider d'un droit.

Une zone est présente quand son connecteur est relié. Aucun téléphone ni agent n'est nommé. Entre passerelles, chaque zone porte le chemin par où
la nouvelle est passée : sans lui, deux passerelles pourraient se répéter sans fin qu'une zone partie est encore là."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from . import lecture as l
from .enveloppe import MAX_SAUTS
from .erreurs import ErreurFederation
from .membres import Type

if TYPE_CHECKING:
    from .relais import Inscrit

MAX_ZONES = 1000


def amies(accords: Iterable[tuple[str, str]]) -> dict[str, set[str]]:
    """``accords`` : couples (zone, avec) des documents de droits en vigueur."""
    tous, resultat = set(accords), dict[str, set[str]]()
    for zone, avec in tous:
        if zone != avec and (avec, zone) in tous:
            resultat.setdefault(zone, set()).add(avec)
    return resultat


class Presences:
    def __init__(self, nom: str):
        self._nom = nom
        self._presents: dict[str, Inscrit] = {}
        self._par_voisine: dict[str, dict[str, list[str]]] = {}      # CN de la voisine -> zone -> chemin
        self._amies: dict[str, set[str]] = {}
        self._dites: dict[str, Any] = {}
        self._change = False

    def accorder(self, accords: Iterable[tuple[str, str]]) -> None:
        nouvelles = amies(accords)
        self._change, self._amies = self._change or nouvelles != self._amies, nouvelles

    def arrive(self, membre: Inscrit) -> None:
        """Aussi à chaque nouveau lien d'une voisine déjà là : ce qui a été dit sur l'ancien est peut-être perdu."""
        if membre.type is not Type.TELEPHONE:
            self._presents[membre.cn], self._change = membre, True
            self._dites.pop(membre.cn, None)

    def parti(self, cn: str) -> None:
        if self._presents.pop(cn, None):
            self._par_voisine.pop(cn, None)
            self._change = True

    def redire(self, cn: str) -> None:
        """Ce membre vient d'envoyer sa liste de documents, comme à chaque connexion et toutes les dix minutes : il écoute. Une annonce faite avant
        qu'il ne soit réabonné s'est peut-être perdue."""
        if self._dites.pop(cn, None) is not None:
            self._change = True

    def recevoir(self, voisine: Inscrit, objet: dict[str, Any]) -> None:
        """Une voisine ne parle que des zones qu'elle représente dans notre table ; le reste est ignoré."""
        if voisine.type is not Type.PASSERELLE:
            raise ErreurFederation("type_refuse", "seule une passerelle voisine annonce des zones")
        zones = l.lire_champs(objet, {"v": l.version_1, "presentes": l.quelconque}, "présences")["presentes"]
        if not isinstance(zones, dict) or len(zones) > MAX_ZONES:
            raise ErreurFederation("champ_invalide", "présences : objet attendu, 1000 zones au plus")
        lues = dict[str, list[str]]()
        for zone, valeur in zones.items():
            chemin = l.liste(l.nom_qualifie, MAX_SAUTS)(valeur, "chemin")
            if not chemin or chemin[-1] != voisine.nom:
                raise ErreurFederation("champ_invalide", "présences : le chemin doit finir par la voisine qui parle")
            if l.identifiant(zone, "zone") in voisine.zones and self._nom not in chemin:
                lues[zone] = chemin
        if voisine.cn in self._presents and lues != self._par_voisine.get(voisine.cn, {}):
            self._par_voisine[voisine.cn], self._change = lues, True

    def annoncer(self) -> list[tuple[str, dict[str, Any]]]:
        """(CN, message) pour ceux à qui il y a du neuf à dire. Une liste est toujours complète : une zone absente de la liste n'est pas là."""
        if not self._change:
            return []
        self._change, resultat = False, []
        for cn, m in self._presents.items():
            chemins = {z: c for z in set().union(*(self._amies.get(z, ()) for z in m.zones)) if (c := self._chemin(z, m)) is not None}
            dit: Any = {z: [*c, self._nom] for z, c in sorted(chemins.items())} if m.type is Type.PASSERELLE else sorted(chemins)
            if self._dites.get(cn) != dit:
                self._dites[cn] = dit
                resultat.append((cn, {"v": 1, "presentes": dit}))
        return resultat

    def _chemin(self, zone: str, pour: Inscrit) -> list[str] | None:
        """Le plus court qui ne passe pas déjà par ``pour``."""
        if f"connecteur-{zone}" in self._presents:
            return []
        connus = (v[zone] for v in self._par_voisine.values() if zone in v)
        return min((c for c in connus if pour.nom not in c and len(c) < MAX_SAUTS), key=lambda c: (len(c), c), default=None)


class ZonesPresentes:
    """Côté connecteur : ce que chaque passerelle reliée dit des zones partenaires."""

    def __init__(self) -> None:
        self._dites: dict[str, frozenset[str]] = {}

    def recevoir(self, passerelle: str, objet: dict[str, Any]) -> None:
        lues = l.lire_champs(objet, {"v": l.version_1, "presentes": l.liste(l.identifiant, MAX_ZONES)}, "présences")["presentes"]
        self._dites[passerelle] = frozenset(lues)

    def oublier(self, passerelle: str) -> None:
        self._dites.pop(passerelle, None)

    def etat(self, zone: str, accords: Mapping[tuple[str, str], Any]) -> dict[str, bool | None]:
        """Pour chaque zone partenaire : là, pas là, ou ``None`` si aucune passerelle ne l'a encore dit. Une zone sans accord n'y paraît jamais."""
        return {z: any(z in d for d in self._dites.values()) if self._dites else None for z in sorted(amies(accords).get(zone, ()))}
