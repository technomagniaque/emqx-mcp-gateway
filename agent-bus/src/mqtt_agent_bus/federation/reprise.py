"""Reprise après une sauvegarde remise en place (contrat § 9). Une base ancienne a oublié des révocations et des retraits : tant que ``<base>.reprise_requise`` existe, le service
redemande tous les documents et ne prend aucun message. Seule sa présence compte, jamais son contenu : illisible, il ferme aussi."""
from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Collection, Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path

journal = logging.getLogger(__name__)
EN_REPRISE = "service_en_reprise"
CALME = 2                              # battements d'affilée où rien ne manque : un voisin de plus a pu arriver entre-temps


def _exacte(genre: str, texte: str) -> str:
    """Comme dans une liste de documents (``remise.inventaire``)."""
    if genre == "revocations_de_panne":
        try:
            texte = json.loads(texte)["liste"]
        except (ValueError, KeyError, TypeError):
            pass
    return hashlib.sha256(str(texte).encode()).hexdigest()


class Reprise:
    def __init__(self, base: str | Path):
        self._marqueur = Path(f"{base}.reprise_requise")
        self.active = str(base) != ":memory:" and os.path.lexists(self._marqueur)
        self.depuis = datetime.fromtimestamp(os.lstat(self._marqueur).st_mtime, timezone.utc) if self.active else None
        self._listes: dict[str, frozenset[str]] = {}         # voisin -> textes qu'il a annoncés depuis ce démarrage
        self._vus, self._calme = set[str](), 0
        if self.active:
            journal.warning("%s : base restaurée ; aucun message n'est pris avant d'avoir relu tous les documents des autres membres", self._marqueur)

    def noter_liste(self, voisin: str, leur: Mapping[str, tuple[str, str]]) -> None:
        self._listes[voisin] = frozenset(exacte for _, exacte in leur.values())

    def noter_documents(self, documents: Iterable[tuple[str, str]]) -> None:
        """Jugés ici, acceptés ou non : un texte plus ancien que le nôtre est refusé, et c'est bien."""
        self._vus |= {_exacte(g, t) for g, t in documents}

    def perdre(self, voisin: str) -> None:
        self._listes.pop(voisin, None)

    def attend(self, voisins: Collection[str], tenus: Collection[str]) -> str:
        """Ce qui manque encore ; vide si rien."""
        if not voisins:
            return "aucun voisin joignable"
        if muets := sorted({*voisins} - self._listes.keys()):
            return f"la liste de {', '.join(muets)}"
        connus = {*tenus} | self._vus
        manquent = {v: n for v in sorted(voisins) if (n := len(self._listes[v] - connus))}
        return ", ".join(f"{n} document(s) de {v}" for v, n in manquent.items())

    def avancer(self, voisins: Collection[str], tenus: Collection[str]) -> bool:
        """À chaque battement. Vrai une fois : la reprise vient de finir."""
        if not self.active:
            return False
        self._calme = 0 if self.attend(voisins, tenus) else self._calme + 1
        return self._calme >= CALME and self.finir()

    def depot_neuf(self, emis: datetime | None) -> bool:
        """Pour qui lit le dépôt d'un autre programme : daté après la restauration, il vient d'un service qui a fini sa propre reprise."""
        return not self.active or emis is not None and self.depuis is not None and emis > self.depuis and self.finir()

    def finir(self) -> bool:
        try:
            os.unlink(self._marqueur)
            fd = os.open(self._marqueur.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            journal.error("%s : impossible à effacer (%s) ; le service reste fermé", self._marqueur, exc.strerror)
            return False
        self.active = False
        journal.warning("%s : reprise finie, les messages sont pris de nouveau", self._marqueur)
        return True
