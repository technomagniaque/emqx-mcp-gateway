"""Ce que les agents d'une machine envoient à une autre zone (§ 9, outils des agents).

Le hub signe l'enveloppe avec le certificat de sa machine, la dépose, et la garde jusqu'à ce que le connecteur réponde ``pris`` : un serveur MQTT qui
meurt entre les deux ne la perd pas. En mémoire seulement : si le hub s'arrête avant cette réponse, l'agent s'arrête aussi.
"""
from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from . import enveloppe as e
from . import lecture as l
from .certificats import Signataire
from .erreurs import ErreurFederation

VIE = timedelta(minutes=10)                        # la plus longue qu'une enveloppe accepte
RENVOI, RENVOI_MAX = timedelta(seconds=60), timedelta(seconds=240)
MAX_DEPOTS = 1000
SANS_REPONSE = "sans_reponse"


@dataclass
class _Depot:
    agent: str
    texte: str
    expire: datetime
    prochain: datetime
    delai: timedelta = RENVOI
    prevenu: bool = False


@dataclass(frozen=True)
class Nouvelle:
    """À remettre à ``agent`` : son message ``id`` est refusé, ou personne n'a répondu."""

    agent: str
    id: str
    code: str
    definitif: bool


class Depots:
    def __init__(self, ou: str, signataire: Signataire, horloge: Callable[[], datetime]):
        """``ou`` : ``<organisation>/<zone>`` de cette machine."""
        organisation, _, zone = ou.partition("/")
        self._organisation, self.zone = l.identifiant(organisation, "organisation"), l.identifiant(zone, "zone")
        self._signataire, self._horloge = signataire, horloge
        self._depots: dict[str, _Depot] = {}
        self._verrou = threading.Lock()

    @property
    def cn(self) -> str:
        return self._signataire.cn

    def creer(self, agent: str, vers: str, zone: str, sujet: str, texte: str, fil: str | None = None, reponse_a: str | None = None,
              donnees: Any = None) -> tuple[str, str]:
        """(id, enveloppe à déposer). Sans ``fil``, l'identifiant en ouvre un : la réponse doit revenir sur un fil que l'auteur connaît. Toujours une donnée : un ordre à une autre zone ne part pas d'un outil d'agent."""
        if zone == self.zone:
            raise ErreurFederation("champ_invalide", f"{zone} est cette zone : envoyer sans « zone »")
        maintenant, ident = self._horloge(), uuid.uuid4().hex
        brut = e.creer(self._signataire, {
            "id": ident, "zone_origine": self.zone, "organisation": self._organisation, "zone_destination": zone, "nature": "donnee", "sujet": sujet,
            "de": agent, "vers": vers, "texte": texte, "fil": fil or ident, "reponse_a": reponse_a, "donnees": donnees,
            "emis": l.ecrire_date(maintenant), "expire": l.ecrire_date(maintenant + VIE)})
        with self._verrou:
            if len(self._depots) >= MAX_DEPOTS:
                raise ErreurFederation("file_pleine", "le connecteur ne répond pas et trop de messages l'attendent")
            self._depots[ident] = _Depot(agent, brut, maintenant + VIE, maintenant + RENVOI)
        return ident, brut

    def a_renvoyer(self, tous: bool = False) -> list[str]:
        """Enveloppes sans réponse dont le délai est passé ; ``tous`` : après une reconnexion."""
        maintenant, textes = self._horloge(), []
        with self._verrou:
            for d in self._depots.values():
                if d.expire > maintenant and (tous or d.prochain <= maintenant):
                    d.delai = min(2 * d.delai, RENVOI_MAX)
                    d.prochain = maintenant + d.delai
                    textes.append(d.texte)
        return textes

    def echus(self) -> list[Nouvelle]:
        """Dépôts oubliés parce que leur date est passée, sans jamais avoir été pris. Après un refus passager, c'est la fin annoncée à l'agent."""
        maintenant = self._horloge()
        with self._verrou:
            finis = {i: d for i, d in self._depots.items() if d.expire <= maintenant}
            for i in finis:
                del self._depots[i]
        return [Nouvelle(d.agent, i, "expire" if d.prevenu else SANS_REPONSE, True) for i, d in finis.items()]

    def reponse(self, texte: str) -> Nouvelle | None:
        """Ce que le connecteur écrit dans ``refus/<cn>`` : ``pris``, ou le code d'un refus et l'``id`` refusé. Le reste est ignoré."""
        try:
            objet = l.lire_objet(texte, e.MAX_ENVELOPPE)
            if "pris" in objet:
                with self._verrou:
                    for cle in e.lire_pris(objet):
                        self._depots.pop(cle.rpartition("/")[2], None)
                return None
            champs = l.lire_champs(objet, {"v": l.version_1, "code": e.code_de_refus, "id": l.message_id}, "refus")
        except ErreurFederation:
            return None
        with self._verrou:
            d = self._depots.get(champs["id"])
            definitif = champs["code"] not in e.PASSAGERS
            if d is None or d.prevenu and not definitif:
                return None                        # un seul avis « pas encore remis » ; un refus définitif s'annonce toujours
            d.prevenu = True
            if definitif:
                del self._depots[champs["id"]]
        return Nouvelle(d.agent, champs["id"], champs["code"], definitif)
