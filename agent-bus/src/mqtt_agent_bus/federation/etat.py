"""Mémoire durable (SQLite) : messages déjà vus et dernière version de chaque document signé.

Elle survit au redémarrage : sans elle, un message capturé pourrait être rejoué juste après un arrêt,
et un certificat révoqué redeviendrait accepté jusqu'à la prochaine publication de la liste.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path

from .attributions import Attribution
from .confiance import Confiance
from .droits import Droits
from .enveloppe import Message
from .erreurs import ErreurFederation
from .membres import Type, lire_cn
from .revocations import Revocations, appliquer, verifier_revocations

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vus (cle TEXT PRIMARY KEY, fin INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS vus_fin ON vus (fin);
CREATE TABLE IF NOT EXISTS documents (
    document TEXT PRIMARY KEY, mandats TEXT NOT NULL, version INTEGER NOT NULL, empreinte TEXT NOT NULL,
    brut TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mandats (titulaire TEXT PRIMARY KEY, mandat INTEGER NOT NULL);
"""


def _titulaires(zone: str, mandats: Mapping[str, int]) -> dict[str, int]:
    return {f"{zone}/{organisation}": mandat for organisation, mandat in mandats.items()}


class Etat:
    def __init__(self, chemin: str | Path):
        self._verrou = threading.Lock()
        if str(chemin) != ":memory:":
            os.close(os.open(chemin, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600))
        self._base = sqlite3.connect(str(chemin), check_same_thread=False, timeout=5, isolation_level=None)
        self._base.execute("PRAGMA synchronous=FULL")
        self._base.executescript(_SCHEMA)

    def fermer(self) -> None:
        with self._verrou:
            self._base.close()

    def marquer(self, message: Message, maintenant: datetime) -> None:
        """À appeler après toutes les autres vérifications ; lève ``rejeu`` si ce message est déjà passé ici."""
        with self._verrou:
            self._base.execute("DELETE FROM vus WHERE fin < ?", (int(maintenant.timestamp()),))
            ajoute = self._base.execute("INSERT OR IGNORE INTO vus (cle, fin) VALUES (?, ?)",
                                        (message.cle_rejeu, int(message.fin_rejeu.timestamp()))).rowcount
        if not ajoute:
            raise ErreurFederation("rejeu", "message déjà reçu")

    def _accepter(self, document: str, mandats: Mapping[str, int], version: int, empreinte: str, brut: str) -> None:
        """``mandats`` : titulaire -> mandat. Le dernier vu est retenu par titulaire, tous documents confondus :
        un ancien contrôleur ne peut plus rien publier, même un document que l'on n'avait jamais vu."""
        with self._verrou:
            connu = self._base.execute("SELECT mandats, version, empreinte FROM documents WHERE document = ?",
                                       (document,)).fetchone()
            if connu and empreinte == connu[2]:
                return
            vus = {t: self._mandat(t) for t in mandats}
            if any(mandats[t] < vus[t] for t in mandats):
                raise ErreurFederation("mandat_depasse", "document signé sous un mandat qui n'a plus cours")
            # Un mandat plus grand repart avec sa propre suite de versions.
            if connu and mandats == json.loads(connu[0]):
                if version < connu[1]:
                    raise ErreurFederation("document_ancien", "document plus ancien que le dernier vu")
                if version == connu[1]:
                    raise ErreurFederation("document_contradictoire", "deux documents différents portent la même version")
            self._base.execute("BEGIN IMMEDIATE")
            try:
                self._base.executemany("INSERT OR REPLACE INTO mandats (titulaire, mandat) VALUES (?, ?)", mandats.items())
                self._base.execute("INSERT OR REPLACE INTO documents (document, mandats, version, empreinte, brut) "
                                   "VALUES (?, ?, ?, ?, ?)",
                                   (document, json.dumps(dict(mandats)), version, empreinte, brut))
            except BaseException:
                self._base.execute("ROLLBACK")
                raise
            self._base.execute("COMMIT")

    def _mandat(self, titulaire: str) -> int:
        ligne = self._base.execute("SELECT mandat FROM mandats WHERE titulaire = ?", (titulaire,)).fetchone()
        return ligne[0] if ligne else 0

    def accepter_droits(self, droits: Droits, brut: str) -> None:
        """(mandat, version) ne fait que croître ; deux textes pour un même numéro sont refusés."""
        self._accepter(f"droits/{droits.zone}/{droits.avec}", _titulaires(droits.zone, droits.mandats),
                       droits.version, droits.empreinte, brut)

    def accepter_attribution(self, a: Attribution, brut: str) -> None:
        self._accepter(f"attributions/{a.zone}/{a.souscontroleur}", _titulaires(a.zone, a.mandats), a.version,
                       a.empreinte, brut)

    def accepter_revocations(self, liste: Revocations, brut: str) -> None:
        """La liste d'un contrôleur suit le mandat de sa zone ; secours et sous-contrôleurs n'en exercent aucun :
        la leur n'est comparée qu'à elle-même."""
        auteur = lire_cn(liste.signataire)
        titulaire = (f"{auteur.nom}/{liste.organisation}" if auteur.type is Type.CONTROLEUR
                     else f"revocations/{liste.organisation}/{liste.signataire}")
        self._accepter(f"revocations/{liste.organisation}/{liste.signataire}", {titulaire: liste.mandat},
                       liste.version, liste.empreinte, brut)

    def recevoir_revocations(self, brut: str, locale: Confiance, maintenant: datetime) -> Confiance:
        """Juge et garde une liste reçue, puis rend la confiance à utiliser. ``locale`` : celle du fichier, sans
        aucune liste. La juger avec la confiance déjà réduite ferait dépendre le résultat de l'ordre d'arrivée."""
        _, ecartees = appliquer(locale, [*self.documents("revocations"), brut], maintenant)
        if brut in ecartees:
            raise ecartees[brut]
        self.accepter_revocations(verifier_revocations(brut, locale, maintenant), brut)
        return appliquer(locale, self.documents("revocations"), maintenant)[0]

    def documents(self, genre: str) -> list[str]:
        """Textes complets gardés (``droits``, ``attributions`` ou ``revocations``), à revérifier au démarrage."""
        with self._verrou:
            return [ligne[0] for ligne in self._base.execute(
                "SELECT brut FROM documents WHERE document LIKE ? ORDER BY document", (f"{genre}/%",))]
