"""Signes de vie du principal, ou d'un successeur, dans le hub de sa machine (contrat § 12). Aucun réseau : le hub porte les textes.

Le connecteur apporte les documents signés de la zone ; ils sont jugés ici, puis gardés dans une base à part. Il n'est donc pas cru sur parole : il
peut retenir un document, pas faire signer un mandat de son choix."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta

from . import lecture as l
from .certificats import Signataire
from .confiance import Confiance
from .erreurs import ErreurFederation
from .etat import Etat
from .presence import Presence
from .remise import MAX_REMISE, Registre, ecrire_inventaire, inventaire, lire_documents

journal = logging.getLogger("mqtt_agent_bus.federation")
DEMANDE = timedelta(minutes=1)


class Signes:
    def __init__(self, signataire: Signataire, organisation: str, zone: str, etat: Etat, locale: Confiance, reprise_automatique: bool = True):
        self._etat, self._registre = etat, Registre(etat, locale)
        self._presence = Presence(signataire, organisation, zone, etat, locale, reprise_automatique)
        self._verrou, self._a_jour = threading.Lock(), False           # la réception et la minuterie sont dans deux fils
        self._demande: datetime | None = None
        self._dit: str | None = None

    def connecte(self) -> None:
        """Connexion neuve : ce qui s'est signé pendant la coupure n'est pas encore connu."""
        with self._verrou:
            self._a_jour, self._demande = False, None

    def a_publier(self, maintenant: datetime) -> list[str]:
        """Textes pour ``documents/<cn>``, à demander toutes les quelques secondes : la liste chaque minute, un signe quand il est dû."""
        with self._verrou:
            textes = list[str]()
            if self._demande is None or maintenant - self._demande >= DEMANDE:
                self._demande = maintenant
                textes.append(ecrire_inventaire(inventaire(self._etat, maintenant)))
            try:
                vie = self._presence.signe(maintenant, self._a_jour)
                self._dit = None
            except ErreurFederation as refus:
                vie = None
                if self._dit != refus.code:        # une fois, pas toutes les dix secondes
                    self._dit = refus.code
                    journal.error("signes de vie arrêtés : %s : %s", refus.code, refus.message)
            return [*textes, l.ecrire_json({"v": 1, "documents": [{"genre": "vie", "texte": vie}]})] if vie else textes

    def recevoir(self, texte: str, maintenant: datetime) -> None:
        """Lot lu dans ``remise/<cn>``. Un document refusé se dit au journal ; les autres comptent."""
        try:
            c = l.lire_champs(l.lire_objet(texte, MAX_REMISE), {"v": l.version_1, "a_jour": l.booleen, "documents": l.quelconque}, "remise")
            documents = lire_documents({"v": 1, "documents": c["documents"]})
        except ErreurFederation as refus:
            journal.warning("remise illisible : %s", refus.code)
            return
        with self._verrou:
            for genre, code in self._registre.recevoir("connecteur", documents, maintenant).refus:
                journal.info("document %s pas encore admis : %s", genre, code)
            self._a_jour = c["a_jour"]              # le dernier lot fait foi : le connecteur a pu perdre ses passerelles depuis

    def fermer(self) -> None:
        with self._verrou:
            self._etat.fermer()
