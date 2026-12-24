"""Table des membres d'une passerelle : qui y est inscrit, pour quelles zones, et par où passe un message."""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from . import lecture as l
from .enveloppe import EnveloppeVerifiee, Message
from .erreurs import ErreurFederation
from .membres import Type, lire_cn


@dataclass(frozen=True)
class Inscrit:
    """Ligne de la table des membres. ``zones`` : celles qu'il peut représenter. ``groupe`` : celui d'un téléphone, qualifié.
    ``par`` : passerelle voisine à laquelle ce téléphone est rattaché. Il n'est alors pas membre ici : on sait seulement par où passer."""

    nom: str
    zones: frozenset[str]
    groupe: str | None = None
    par: str | None = None

    @property
    def cn(self) -> str:
        return self.nom.partition("/")[2]

    @property
    def type(self) -> Type:
        return lire_cn(self.cn).type


class Table:
    """Membres de cette passerelle, par CN : c'est le CN que l'ACL du serveur MQTT lie au sujet.

    ``coupes`` : membres inscrits mais suspendus. Rien n'est accepté d'eux et rien ne part vers eux, même par un autre chemin."""

    def __init__(self, inscrits: Iterable[Inscrit], coupes: Iterable[str] = ()):
        self._par_cn: dict[str, Inscrit] = {}
        self._telephones: dict[tuple[str, str], Inscrit] = {}
        for i in inscrits:
            membre = lire_cn(i.cn, (Type.CONNECTEUR, Type.PASSERELLE, Type.TELEPHONE))
            telephone = membre.type is Type.TELEPHONE
            if (l.nom_qualifie(i.nom, "membre") != i.nom or membre.cn != i.cn or telephone != (i.groupe is not None)
                    or telephone and len(i.zones) != 1 or membre.type is Type.CONNECTEUR and i.zones != {membre.nom}
                    or i.par is not None and not telephone):
                raise ErreurFederation("champ_invalide", f"{i.nom} : zones ou groupe impossibles pour ce type de membre")
            lieu = next(iter(i.zones), ""), membre.nom
            if i.cn in self._par_cn or telephone and any(t.cn == i.cn for t in self._telephones.values()):
                raise ErreurFederation("identifiant_en_double", f"{i.cn} est déjà inscrit")
            if telephone:
                self._telephones[lieu] = i
            if i.par is None:
                self._par_cn[i.cn] = i
        for t in self._telephones.values():
            if t.par is not None and not self._mene(t):
                raise ErreurFederation("champ_invalide", f"{t.nom} : {t.par} n'est pas une passerelle voisine de son organisation, inscrite pour sa zone")
        self._coupes = frozenset(coupes)
        if not self._coupes <= {i.nom for i in (*self._par_cn.values(), *self._telephones.values())}:
            raise ErreurFederation("champ_invalide", "coupure d'un membre qui n'est pas inscrit")

    def _mene(self, t: Inscrit) -> Inscrit | None:
        """La passerelle voisine d'un téléphone. De son organisation : il n'écoute qu'elles."""
        return next((v for v in self._par_cn.values() if v.nom == t.par and v.type is Type.PASSERELLE and t.zones <= v.zones
                     and v.nom.partition("/")[0] == t.nom.partition("/")[0]), None)

    def __iter__(self) -> Iterator[Inscrit]:
        """Les membres en service."""
        return (i for i in self._par_cn.values() if i.nom not in self._coupes)

    def ligne(self, cn: str) -> Inscrit | None:
        """Le membre, s'il est en service."""
        i = self._par_cn.get(cn)
        return i if i and i.nom not in self._coupes else None

    def membre(self, cn: str) -> Inscrit:
        if cn not in self._par_cn:
            raise ErreurFederation("membre_inconnu", "ce membre n'est pas inscrit à cette passerelle")
        if self._par_cn[cn].nom in self._coupes:
            raise ErreurFederation("membre_coupe", "ce membre est suspendu par le propriétaire de la passerelle")
        return self._par_cn[cn]

    def telephone(self, m: Message) -> Inscrit | None:
        return self._telephones.get((m.zone_destination, m.vers.machine))

    def exiger_en_service(self, e: EnveloppeVerifiee) -> None:
        """Ni l'auteur ni aucun membre du chemin n'est suspendu : passer par un autre ne lève pas la suspension."""
        if self._coupes & {*(s.nom for s in e.chemin), *([e.auteur.nom] if e.auteur else [])}:
            raise ErreurFederation("membre_coupe", "message d'un membre suspendu, ou passé par lui")

    def suivant(self, m: Message, passes: frozenset[str]) -> Inscrit | None:
        t, i = self.telephone(m), self._suivant(m, passes | self._coupes)
        return None if self._coupes & {x.nom for x in (t, i) if x} else i

    def _suivant(self, m: Message, passes: frozenset[str]) -> Inscrit | None:
        """Le téléphone, sinon le connecteur de la zone, sinon une passerelle voisine par où le message n'est pas passé."""
        t = self.telephone(m)
        if t and t.par:
            voisine = self._mene(t)
            return voisine if t.par not in passes else None
        direct = t or self._par_cn.get(f"connecteur-{m.zone_destination}")
        return direct or next((i for i in self._par_cn.values() if i.type is Type.PASSERELLE and m.zone_destination in i.zones
                               and i.nom not in passes), None)
