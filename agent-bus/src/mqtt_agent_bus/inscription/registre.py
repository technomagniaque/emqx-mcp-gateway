"""Registre durable de l'inscription (SQLite) : invitations, membres, certificats, journal.

La base garantit elle-même ce qui compte : un identifiant public d'invitation n'est actif qu'une fois, et un nom de
machine ne sert qu'à un membre à la fois dans sa zone. Le code d'une invitation n'y figure jamais, seulement sa clé
dérivée, effacée dès qu'elle ne sert plus.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS invitations (
    num INTEGER PRIMARY KEY, id TEXT NOT NULL, cle BLOB, controleur_groupe TEXT, confiance TEXT, sceau BLOB, defi BLOB NOT NULL, zone TEXT NOT NULL, type TEXT NOT NULL,
    groupe TEXT NOT NULL, identifiant TEXT NOT NULL, proprietaire TEXT NOT NULL, demandeur TEXT NOT NULL,
    signataire TEXT NOT NULL, signataire_pem TEXT NOT NULL, cree INTEGER NOT NULL, expire INTEGER NOT NULL, etat TEXT NOT NULL DEFAULT 'active', demande TEXT, reponse TEXT,
    corps TEXT, temoin BLOB);
CREATE UNIQUE INDEX IF NOT EXISTS invitation_id ON invitations (id) WHERE cle IS NOT NULL OR corps IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS invitation_machine ON invitations (zone, identifiant) WHERE etat = 'active';
CREATE TABLE IF NOT EXISTS membres (
    num INTEGER PRIMARY KEY, zone TEXT NOT NULL, identifiant TEXT NOT NULL, type TEXT NOT NULL, groupe TEXT NOT NULL,
    proprietaire TEXT NOT NULL, demandeur TEXT NOT NULL, signataire TEXT NOT NULL, appareil TEXT NOT NULL,
    depuis INTEGER NOT NULL, suspendu INTEGER NOT NULL DEFAULT 0, etat TEXT NOT NULL DEFAULT 'actif');
CREATE UNIQUE INDEX IF NOT EXISTS membre_machine ON membres (zone, identifiant) WHERE etat = 'actif';
CREATE TABLE IF NOT EXISTS certificats (
    empreinte TEXT PRIMARY KEY, membre INTEGER NOT NULL REFERENCES membres (num), role TEXT NOT NULL, pem TEXT NOT NULL,
    fin INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS certificat_membre ON certificats (membre, role, fin);
CREATE TABLE IF NOT EXISTS demandes (cle TEXT PRIMARY KEY, fin INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS journal (num INTEGER PRIMARY KEY, instant INTEGER NOT NULL, evenement TEXT NOT NULL,
    details TEXT NOT NULL);
"""


GARDE_S = 7 * 24 * 3600            # après la fin de l'invitation : un contrôleur éteint retrouve ce que l'appareil a signé


class Registre:
    def __init__(self, chemin: str | Path):
        self._verrou = threading.RLock()
        if str(chemin) != ":memory:":
            os.close(os.open(chemin, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600))
        self._base = sqlite3.connect(str(chemin), check_same_thread=False, timeout=5, isolation_level=None)
        self._base.row_factory = sqlite3.Row
        for reglage in ("synchronous=FULL", "foreign_keys=ON", "secure_delete=ON"):
            self._base.execute(f"PRAGMA {reglage}")
        self._base.executescript(_SCHEMA)

    def fermer(self) -> None:
        with self._verrou:
            self._base.close()

    @contextmanager
    def transaction(self, maintenant: datetime) -> Iterator[Registre]:
        """Tout ou rien. Commence par libérer ce qui a expiré : invitations, et membres sans certificat valide."""
        instant = int(maintenant.timestamp())
        with self._verrou:
            self._base.execute("BEGIN IMMEDIATE")
            try:
                self._base.execute("UPDATE invitations SET etat = 'expiree' WHERE etat = 'active' AND expire <= ?", (instant,))
                self._base.execute("UPDATE invitations SET cle = NULL, confiance = NULL, sceau = NULL, reponse = NULL "
                                   "WHERE cle IS NOT NULL AND expire <= ?", (instant,))
                self._base.execute("UPDATE invitations SET corps = NULL, temoin = NULL WHERE corps IS NOT NULL AND expire + ? <= ?",
                                   (GARDE_S, instant))
                self._base.execute("UPDATE membres SET etat = 'expire' WHERE etat = 'actif' AND NOT EXISTS (SELECT 1 FROM "
                                   "certificats c WHERE c.membre = num AND c.fin > ?)", (instant,))
                self._base.execute("DELETE FROM demandes WHERE fin < ?", (instant,))
                yield self
            except BaseException:
                self._base.execute("ROLLBACK")
                raise
            self._base.execute("COMMIT")

    # --- à appeler dans une transaction --------------------------------------------------------
    def journaliser(self, instant: datetime, evenement: str, **details: str) -> None:
        self._base.execute("INSERT INTO journal (instant, evenement, details) VALUES (?, ?, ?)",
                           (int(instant.timestamp()), evenement, json.dumps(details, ensure_ascii=False)))

    def signaler(self, instant: datetime, evenement: str, **details: str) -> None:
        """Comme ``journaliser``, une seule fois : un défaut qui dure ne remplit pas le journal à chaque passage."""
        if (evenement, details) not in self.journal():
            self.journaliser(instant, evenement, **details)

    def demande_nouvelle(self, cle: str, fin: datetime) -> bool:
        return self._base.execute("INSERT OR IGNORE INTO demandes (cle, fin) VALUES (?, ?)",
                                  (cle, int(fin.timestamp()))).rowcount == 1

    def occupes(self, zone: str) -> set[str]:
        return {r[0] for r in self._base.execute(
            "SELECT identifiant FROM invitations WHERE zone = ? AND etat = 'active' UNION "
            "SELECT identifiant FROM membres WHERE zone = ? AND etat = 'actif'", (zone, zone))}

    def revoques_en_cours(self, maintenant: datetime, zone: str | None = None) -> list[sqlite3.Row]:
        """(zone, identifiant, type, pem) de chaque certificat d'un appareil révoqué, pas encore expiré : il ouvre encore ce qui ne connaît pas sa révocation."""
        return self._base.execute("SELECT m.zone, m.identifiant, m.type, c.pem FROM certificats c JOIN membres m ON m.num = c.membre WHERE m.etat = 'revoque' AND c.fin > ? "
                                  "AND (? IS NULL OR m.zone = ?)", (int(maintenant.timestamp()), zone, zone)).fetchall()

    def reserves(self, zone: str) -> set[str]:
        """Noms des membres dont les certificats ont expiré pendant une suspension : à eux, donc jamais donnés d'office."""
        return {r[0] for r in self._base.execute(
            "SELECT identifiant FROM membres WHERE zone = ? AND etat = 'expire' AND suspendu = 1", (zone,))}

    def suspendre(self, membre: int, suspendu: bool) -> None:
        self._base.execute("UPDATE membres SET suspendu = ? WHERE num = ?", (suspendu, membre))

    def invitation_connue(self, identifiant_public: str) -> sqlite3.Row | None:
        """Comme ``invitation``, et aussi une inscription finie que le contrôleur n'a peut-être pas encore récupérée."""
        return self._base.execute("SELECT * FROM invitations WHERE id = ? AND (cle IS NOT NULL OR corps IS NOT NULL)",
                                  (identifiant_public,)).fetchone()

    def ajouter_invitation(self, **champs: object) -> None:
        self._inserer("invitations", champs)

    def invitation(self, identifiant_public: str) -> sqlite3.Row | None:
        """Active, ou déjà utilisée mais pas encore expirée (pour redonner la même réponse)."""
        return self._base.execute("SELECT * FROM invitations WHERE id = ? AND cle IS NOT NULL", (identifiant_public,)).fetchone()

    def invitations_actives(self) -> list[sqlite3.Row]:
        return self._base.execute("SELECT * FROM invitations WHERE etat = 'active'").fetchall()

    def utiliser(self, num: int, demande: str, reponse: str, corps: str, temoin: bytes) -> None:
        self._base.execute("UPDATE invitations SET etat = 'utilisee', demande = ?, reponse = ?, corps = ?, temoin = ? WHERE num = ?",
                           (demande, reponse, corps, temoin, num))

    def annuler(self, num: int) -> None:
        self._base.execute("UPDATE invitations SET etat = 'annulee', cle = NULL, confiance = NULL, sceau = NULL, reponse = NULL "
                           "WHERE num = ?", (num,))

    def ajouter_membre(self, **champs: object) -> int:
        self._base.execute("UPDATE membres SET suspendu = 0 WHERE zone = ? AND identifiant = ?", (champs["zone"], champs["identifiant"]))
        return self._inserer("membres", champs)

    def ajouter_certificat(self, **champs: object) -> None:
        self._inserer("certificats", champs)

    def membre_de(self, empreinte: str) -> sqlite3.Row | None:
        """Membre actif qui porte ce certificat, avec le ``role`` de celui-ci."""
        return self._base.execute("SELECT m.*, c.role FROM certificats c JOIN membres m ON m.num = c.membre "
                                  "WHERE c.empreinte = ? AND m.etat = 'actif'", (empreinte,)).fetchone()

    def membres_actifs(self) -> list[sqlite3.Row]:
        return self._base.execute("SELECT * FROM membres WHERE etat = 'actif'").fetchall()

    def membres_revoques(self) -> list[sqlite3.Row]:
        return self._base.execute("SELECT * FROM membres WHERE etat = 'revoque' ORDER BY num").fetchall()

    def membres_invites_par(self, signataire: str) -> list[sqlite3.Row]:
        """Membres actifs dont l'invitation est signée par le certificat de cette empreinte. Après un vol, un humain les
        passe en revue : la date du vol ne prouve rien, donc rien n'est révoqué d'office."""
        return self._base.execute("SELECT * FROM membres WHERE signataire = ? AND etat = 'actif' ORDER BY num",
                                  (signataire,)).fetchall()

    def certificats_valides(self, membre: int, maintenant: datetime) -> list[sqlite3.Row]:
        """Du plus récent au plus ancien. Pour révoquer un membre, il faut les révoquer **tous**."""
        return self._base.execute("SELECT * FROM certificats WHERE membre = ? AND fin > ? ORDER BY fin DESC",
                                  (membre, int(maintenant.timestamp()))).fetchall()

    def revoquer(self, membre: int) -> None:
        self._base.execute("UPDATE membres SET etat = 'revoque' WHERE num = ?", (membre,))
        self._base.execute("UPDATE invitations SET cle = NULL, confiance = NULL, sceau = NULL, reponse = NULL, corps = NULL, "
                           "temoin = NULL WHERE etat = 'utilisee' AND "
                           "(zone, identifiant) = (SELECT zone, identifiant FROM membres WHERE num = ?)", (membre,))

    def journal(self) -> list[tuple[str, dict[str, str]]]:
        return [(r[0], json.loads(r[1])) for r in self._base.execute("SELECT evenement, details FROM journal ORDER BY num")]

    def _inserer(self, table: str, champs: dict[str, object]) -> int:
        noms = ", ".join(champs)          # noms de colonnes écrits dans ce paquet, jamais reçus
        return self._base.execute(f"INSERT INTO {table} ({noms}) VALUES ({', '.join('?' * len(champs))})",
                                  tuple(champs.values())).lastrowid or 0
