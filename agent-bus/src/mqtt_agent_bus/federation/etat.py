"""Mémoire durable (SQLite) : messages déjà vus et dernière version de chaque document signé.

Elle survit au redémarrage : sans elle, un message capturé pourrait être rejoué juste après un arrêt,
et un certificat révoqué redeviendrait accepté jusqu'à la prochaine publication de la liste.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from .droits import Droits
from .enveloppe import Message, Passage
from .erreurs import ErreurFederation
from .revocations import Revocations

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vus (cle TEXT PRIMARY KEY, fin INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS vus_fin ON vus (fin);
CREATE TABLE IF NOT EXISTS documents (
    document TEXT PRIMARY KEY, version INTEGER NOT NULL, empreinte TEXT NOT NULL, brut TEXT NOT NULL);
"""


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

    def marquer(self, passage: Passage, message: Message, maintenant: datetime) -> None:
        """À appeler après toutes les autres vérifications ; lève ``rejeu`` si ce passage a déjà eu lieu."""
        with self._verrou:
            self._base.execute("DELETE FROM vus WHERE fin < ?", (int(maintenant.timestamp()),))
            ajoute = self._base.execute("INSERT OR IGNORE INTO vus (cle, fin) VALUES (?, ?)",
                                        (f"{passage.value}/{message.cle_rejeu}", int(message.fin_rejeu.timestamp()))).rowcount
        if not ajoute:
            raise ErreurFederation("rejeu", "message déjà reçu")

    def _accepter(self, document: str, version: int, empreinte: str, brut: str) -> None:
        with self._verrou:
            connue = self._base.execute("SELECT version, empreinte FROM documents WHERE document = ?",
                                        (document,)).fetchone()
            if connue and version < connue[0]:
                raise ErreurFederation("document_ancien", "document plus ancien que le dernier vu")
            if connue and version == connue[0] and empreinte != connue[1]:
                raise ErreurFederation("document_contradictoire", "deux documents différents portent la même version")
            self._base.execute("INSERT OR REPLACE INTO documents (document, version, empreinte, brut) "
                               "VALUES (?, ?, ?, ?)", (document, version, empreinte, brut))

    def accepter_droits(self, droits: Droits, brut: str) -> None:
        """``version`` ne fait que croître ; deux textes pour une même version sont refusés."""
        self._accepter(f"droits/{droits.zone}/{droits.avec}", droits.version, droits.empreinte, brut)

    def accepter_revocations(self, liste: Revocations, brut: str) -> None:
        self._accepter(f"revocations/{liste.organisation}/{liste.signataire}", liste.version, liste.empreinte, brut)

    def documents(self, genre: str) -> list[str]:
        """Textes complets gardés (``droits`` ou ``revocations``), à revérifier au démarrage."""
        with self._verrou:
            return [ligne[0] for ligne in self._base.execute(
                "SELECT brut FROM documents WHERE document LIKE ? ORDER BY document", (f"{genre}/%",))]
