"""Mémoire durable (SQLite) : messages déjà vus et dernière version de chaque document signé.

Elle survit au redémarrage : sans elle, un message capturé pourrait être rejoué juste après un arrêt,
et un certificat révoqué redeviendrait accepté jusqu'à la prochaine publication de la liste.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections.abc import Callable, Iterable, Mapping, Set
from datetime import datetime
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from typing import Any

from .attributions import Attribution, Attributions, verifier_attribution
from . import lecture as l
from .certificats import empreinte, lire_certificat
from .cles_ordres import MAX_CLES_ORDRES, verifier_cles_ordres
from .confiance import Confiance, Relais
from .configuration import Configuration, changements, lire_configuration, verifier_configuration
from .droits import MAX_DROITS, Droits, confirmer, lire_document, verifier_droits
from .enveloppe import TOLERANCE_HORLOGE, Message
from .erreurs import ErreurFederation
from .identifiants import MAX_IDENTIFIANTS, en_vigueur, exiger_suite, lire_identifiants, lire_preuve, verifier_identifiants
from .membres import Type, est_secours, lire_cn
from .nominations import verifier_nominations
from .numeros import UN_ADMINISTRATEUR, Document, Identifiants, Nominations, Preuve
from .panne import Acte, decider, lire_acte, lire_vie, verifier_acte, verifier_vie
from .reglages import empreinte_document, exiger_seuil, lire_reglages, verifier_reglages
from .releve import (
    JUGES,
    Retour,
    Succession,
    Vol,
    juger_vol,
    lire_retour,
    lire_succession,
    lire_vol,
    releves,
    role_de,
    signe_par,
    signe_par_role,
    verifier_retour,
    verifier_succession,
)
from .reprise import Reprise
from .revocations import Revocations, appliquer, contenu, juger, lire_revocations, verifier_revocations

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vus (cle TEXT PRIMARY KEY, fin INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS vus_fin ON vus (fin);
CREATE TABLE IF NOT EXISTS sortie (
    numero INTEGER PRIMARY KEY AUTOINCREMENT, sujet TEXT NOT NULL, texte TEXT NOT NULL, octets INTEGER NOT NULL, fin INTEGER NOT NULL,
    cle TEXT);
CREATE INDEX IF NOT EXISTS sortie_cle ON sortie (cle);
CREATE INDEX IF NOT EXISTS sortie_sujet ON sortie (sujet, octets);
CREATE TABLE IF NOT EXISTS auteurs (cle TEXT PRIMARY KEY, id TEXT NOT NULL, auteur TEXT NOT NULL, fin INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS auteurs_id ON auteurs (id);
CREATE INDEX IF NOT EXISTS auteurs_fin ON auteurs (fin);
CREATE INDEX IF NOT EXISTS sortie_fin ON sortie (fin);
CREATE TABLE IF NOT EXISTS documents (
    document TEXT PRIMARY KEY, mandats TEXT NOT NULL, version INTEGER NOT NULL, empreinte TEXT NOT NULL,
    brut TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reglages_vus (empreinte TEXT PRIMARY KEY, brut TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS preuves_admises (
    preuve TEXT NOT NULL, portee TEXT NOT NULL, nomination TEXT NOT NULL, reglages TEXT NOT NULL REFERENCES reglages_vus,
    PRIMARY KEY (preuve, portee, nomination, reglages)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS nommes (
    nomination TEXT NOT NULL, signataires TEXT NOT NULL REFERENCES signataires, document TEXT NOT NULL,
    PRIMARY KEY (nomination, signataires)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS signataires (id TEXT PRIMARY KEY, certificats TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accords (
    document TEXT NOT NULL, accord TEXT NOT NULL, signataires TEXT NOT NULL REFERENCES signataires, retrait TEXT NOT NULL,
    PRIMARY KEY (document, accord, signataires)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mandats (titulaire TEXT PRIMARY KEY, mandat INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS configurations (
    numero INTEGER PRIMARY KEY AUTOINCREMENT, passerelle TEXT NOT NULL, recu TEXT NOT NULL, version INTEGER NOT NULL, signataire TEXT NOT NULL,
    empreinte TEXT NOT NULL, changements TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocages_admis (
    organisation TEXT NOT NULL, zone TEXT NOT NULL, groupe TEXT NOT NULL, certificat TEXT NOT NULL,
    machine TEXT NOT NULL, brule INTEGER NOT NULL, mandat INTEGER NOT NULL, version INTEGER NOT NULL, cert_pem TEXT NOT NULL,
    PRIMARY KEY (organisation, zone, groupe, certificat, machine, brule)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocages_preuves (
    organisation TEXT NOT NULL, zone TEXT NOT NULL, groupe TEXT NOT NULL, certificat TEXT NOT NULL,
    empreinte TEXT NOT NULL, mandat INTEGER NOT NULL, version INTEGER NOT NULL, brute TEXT NOT NULL,
    PRIMARY KEY (organisation, zone, groupe, certificat, empreinte)) WITHOUT ROWID;
"""


def _titulaires(zone: str, mandats: Mapping[str, int]) -> dict[str, int]:
    return {f"{zone}/{organisation}": mandat for organisation, mandat in mandats.items()}


MAX_TARDIVES = 16                 # listes d'un même acte reçues après lui
_TARDIVE = "tardive"
MAX_ANCIENNES = 16                # listes d'un même signataire qui disent encore quelque chose que sa dernière ne redit pas
_ANCIENNE = "ancienne"
_AVANT, _RELAYE = "avant-relais/", "relais/"          # dans ``mandats`` : dernier mandat du principal, et celui de l'acte qui a suivi
MAX_ALERTES = 100                            # par contrôleur, à part de ses messages
MAX_FILE, MAX_FILE_OCTETS = 1000, 16 * 1024 * 1024      # par destinataire : un membre absent ne remplit pas le disque
MAX_ACCORDS = 20000              # accords retenus par document de droits, hors signataires révoqués
_ECARTE = {"certificat_revoque", "groupe_revoque"}


def _si_revoque(juge: Callable[[str], object]) -> Callable[[str], bool]:
    def refuse(brut: str) -> bool:
        try:
            juge(brut)
        except ErreurFederation as exc:
            return exc.code in _ECARTE
        return False
    return refuse


def _certificats(signataires: Iterable[tuple[str, str]]) -> tuple[str, str]:
    """(identifiant, texte) de la table ``signataires``, depuis des couples (organisation, certificat)."""
    texte = json.dumps(sorted(signataires))
    return hashlib.sha256(texte.encode("utf-8")).hexdigest(), texte


def _signataires_revoques(confiance: Confiance, maintenant: datetime) -> Callable[[str, str], bool]:
    """Un des signataires de ce document est-il révoqué, sans que le document soit gardé ? Une expiration ne compte pas."""
    @cache
    def juge(certificats: str, document: str) -> bool:
        for organisation, cert_pem in json.loads(certificats):
            try:
                confiance.verifier(cert_pem, organisation, maintenant, document)
            except ErreurFederation as exc:
                if exc.code in _ECARTE:
                    return True
        return False
    return juge


@dataclass(frozen=True)
class Sortie:
    numero: int
    sujet: str
    texte: str
    cle: str | None = None                     # celle du rejeu ; ``None`` pour un avis


class Etat:
    def __init__(self, chemin: str | Path, memoire_blocages: bool = True):
        self._verrou, self.verrou = threading.RLock(), None         # ``verrou`` : fichier tenu par ``lancement.py``
        self._memoire_blocages = memoire_blocages
        if str(chemin) != ":memory:":
            os.close(os.open(chemin, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600))
        self._base = sqlite3.connect(str(chemin), check_same_thread=False, timeout=5, isolation_level=None)
        # WAL : une seule écriture disque par message. FULL : une ligne validée survit à une coupure de courant, NORMAL en perdrait.
        self._base.execute("PRAGMA journal_mode=WAL")
        self._base.execute("PRAGMA synchronous=FULL")
        self._base.executescript(_SCHEMA)
        self.reprise = Reprise(chemin)

    def sauvegarder(self, vers: Path) -> None:
        """Copie cohérente pendant le service. Copier les fichiers à la main perdrait ce qui est encore dans ``-wal``."""
        os.close(os.open(vers, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        copie = sqlite3.connect(str(vers))
        try:
            with self._verrou:
                self._base.backup(copie)
        finally:
            copie.close()

    def fermer(self) -> None:
        with self._verrou:
            self._base.close()

    def marquer(self, message: Message, maintenant: datetime, sorties: Iterable[tuple[str, str]] = (),
                auteur: str | None = None) -> None:
        """À appeler après toutes les autres vérifications ; lève ``rejeu`` si ce message est déjà passé ici.

        ``sorties`` : (sujet, texte) à envoyer, écrits **en même temps**. Séparés, un arrêt entre les deux perdrait le message : le
        déposant le renverrait et il serait pris pour un rejeu. Refusé, le message n'est pas marqué et peut être représenté.
        ``auteur`` : retient qui l'a écrit, pour lui remettre un avis de refus (``prendre_avis``)."""
        fin = int(message.expire.timestamp())

        def ecrire() -> None:
            if not self._base.execute("INSERT OR IGNORE INTO vus (cle, fin) VALUES (?, ?)",
                                      (message.cle_rejeu, int(message.fin_rejeu.timestamp()))).rowcount:
                raise ErreurFederation("rejeu", "message déjà reçu")
            for sujet, texte in sorties:
                self._mettre_en_file(sujet, texte, fin, message.cle_rejeu)
            if auteur:
                self._base.execute("INSERT INTO auteurs (cle, id, auteur, fin) VALUES (?, ?, ?, ?)",
                                   (message.cle_rejeu, message.id, auteur, int(message.fin_rejeu.timestamp())))

        heure = [(int(maintenant.timestamp()),)]
        with self._verrou:
            self._ecrire([*((f"DELETE FROM {t} WHERE fin < ?", heure) for t in ("vus", "auteurs")),
                          # Dans la zone, l'expiré reste le temps d'en prévenir l'auteur (``expires``) ; ``a_envoyer`` ne le montre plus.
                          ("DELETE FROM sortie WHERE fin < ? - CASE WHEN sujet GLOB 'zone/*' THEN ? ELSE 0 END",
                           [(*heure[0], int(TOLERANCE_HORLOGE.total_seconds()))])], ecrire)

    def _mettre_en_file(self, sujet: str, texte: str, fin: int, cle: str | None = None) -> None:
        """Dans une écriture déjà ouverte."""
        octets = len(texte.encode())
        nombre, total = self._base.execute("SELECT count(*), coalesce(sum(octets), 0) FROM sortie WHERE sujet = ?", (sujet,)).fetchone()
        if nombre >= MAX_FILE or total + octets > MAX_FILE_OCTETS:
            raise ErreurFederation("file_pleine", "trop de messages attendent ce destinataire")
        self._base.execute("INSERT INTO sortie (sujet, texte, octets, fin, cle) VALUES (?, ?, ?, ?, ?)", (sujet, texte, octets, fin, cle))

    def garder_alerte(self, sujet: str, cle: str, texte: str, fin: datetime) -> None:
        """``cle`` : ``…/alerte-<objet>-<contenu>-<heure>``. Une seule attend par objet : la nouvelle remplace l'ancienne, sauf si elle dit la même
        chose. ``sujet`` ne sert qu'aux alertes : leur limite ne prend rien aux messages, et aucun membre n'y écrit."""
        objet, contenu, _ = cle.rsplit("-", 2)
        with self._verrou:
            if self._base.execute("SELECT 1 FROM sortie WHERE sujet = ? AND cle GLOB ?", (sujet, f"{objet}-{contenu}-*")).fetchone():
                return
            if self._base.execute("SELECT count(*) FROM sortie WHERE sujet = ? AND cle NOT GLOB ?", (sujet, f"{objet}-*")).fetchone()[0] >= MAX_ALERTES:
                raise ErreurFederation("file_pleine", "trop d'alertes attendent ce contrôleur")
            self._ecrire([("DELETE FROM sortie WHERE sujet = ? AND cle GLOB ?", [(sujet, f"{objet}-*")]),
                          ("INSERT INTO sortie (sujet, texte, octets, fin, cle) VALUES (?, ?, ?, ?, ?)",
                           [(sujet, texte, len(texte.encode()), int(fin.timestamp()), cle)])])

    def piece(self, document: str) -> tuple[str, str] | None:
        """(empreinte, texte) du document gardé à cet emplacement."""
        with self._verrou:
            return self._base.execute("SELECT empreinte, brut FROM documents WHERE document = ?", (document,)).fetchone()

    def prendre_avis(self, ident: str | None, maintenant: datetime, fin: datetime, rediger: Callable[[str], tuple[str, str]],
                     genre: str = "") -> None:
        """Met en file l'avis rédigé pour l'auteur de ce message, une seule fois : une passerelle ne peut pas l'inonder.

        ``genre`` : devant la clé du message, pour que l'avis ait la sienne."""
        with self._verrou:
            lignes = self._base.execute("SELECT cle, auteur FROM auteurs WHERE id = ? AND fin >= ?",
                                        (ident, int(maintenant.timestamp()))).fetchall()
            if len(lignes) != 1:             # deux organisations d'une même zone peuvent avoir pris le même identifiant
                raise ErreurFederation("avis_sans_objet", "aucun message en attente d'avis sous cet identifiant")
            cle, auteur = lignes[0]
            self._ecrire([("DELETE FROM auteurs WHERE cle = ?", [(cle,)])],
                         lambda: self._mettre_en_file(*rediger(auteur), int(fin.timestamp()), genre + cle))

    def a_envoyer(self, maintenant: datetime, nombre: int = 100, apres: int = 0) -> list[Sortie]:
        """Les plus anciens d'abord, jamais un message expiré. ``apres`` : dernier numéro déjà lu, pour ne pas relire ceux dont l'accusé
        n'est pas encore venu ; 0 au démarrage et à chaque nouvelle connexion."""
        with self._verrou:
            return [Sortie(*x) for x in self._base.execute(
                "SELECT numero, sujet, texte, cle FROM sortie WHERE numero > ? AND fin >= ? ORDER BY numero LIMIT ?",
                (apres, int(maintenant.timestamp()), nombre))]

    def expires(self, avant: datetime) -> list[Sortie]:
        """Messages jamais ``pris`` dans la zone, expirés avant cette heure. Un avis n'en est pas un."""
        with self._verrou:
            return [Sortie(*x) for x in self._base.execute(
                "SELECT numero, sujet, texte, cle FROM sortie WHERE sujet GLOB 'zone/*' AND cle NOT GLOB 'avis/*' AND fin < ? ORDER BY numero",
                (int(avant.timestamp()),))]

    def envoye(self, numero: int) -> None:
        """Destinataire qui ne dit pas ``pris`` : à appeler à l'accusé du serveur MQTT, pas avant. Un arrêt entre l'envoi et cet appel renvoie le message : le rejeu l'arrête."""
        with self._verrou:
            self._base.execute("DELETE FROM sortie WHERE numero = ?", (numero,))

    def pris(self, sujet: str, cles: Iterable[str]) -> None:
        """Le destinataire de ``sujet`` a écrit ces messages, ou les a refusés pour de bon. Une clé inconnue ne fait rien."""
        with self._verrou:
            self._ecrire([("DELETE FROM sortie WHERE cle = ? AND sujet = ?", [(c, sujet) for c in cles])])

    def deja_vu(self, cle: str) -> bool:
        with self._verrou:
            return self._base.execute("SELECT 1 FROM vus WHERE cle = ?", (cle,)).fetchone() is not None

    def _accepter(self, document: str, mandats: Mapping[str, int], version: int, empreinte: str, brut: str,
                  revoque: Callable[[str], bool] | None = None, garde: bool = False, controle: Callable[[str], None] | None = None,
                  avec: Callable[[], None] | None = None) -> None:
        """``controle`` : dernier contrôle, qui reçoit le texte en place. ``avec`` : ce qui s'écrit en même temps ou pas du tout.

        ``mandats`` : titulaire -> mandat. Le dernier vu est retenu par titulaire, tous documents confondus :
        un ancien contrôleur ne peut plus rien publier, même un document que l'on n'avait jamais vu.

        ``revoque`` : dit si le texte en place est refusé parce que son signataire est révoqué. Un document gardé par le secours
        (``garde``) reprend alors sa place, malgré le numéro plus grand du voleur ; le même texte, signé par un autre, remplace
        le sien sans rien changer d'autre."""
        with self._verrou:
            connu = self._base.execute("SELECT mandats, version, empreinte, brut FROM documents WHERE document = ?",
                                       (document,)).fetchone()
            if connu and empreinte == connu[2]:
                if brut != connu[3] and revoque and revoque(connu[3]):
                    if controle:
                        controle(connu[3])
                    self._ecrire([("UPDATE documents SET brut = ? WHERE document = ?", [(brut, document)])], avec)
                return
            vus = {t: self._mandat(t) for t in mandats}
            if garde and revoque and (connu is None or revoque(connu[3])):
                connu, nouveaux = None, {t: max(m, vus[t]) for t, m in mandats.items()}
            elif any(m < self._plancher(t, vus[t]) or connu and m < json.loads(connu[0]).get(t, 0) for t, m in mandats.items()):
                raise ErreurFederation("mandat_depasse", "document signé sous un mandat qui n'a plus cours")
            else:
                nouveaux = {t: max(m, vus[t]) for t, m in mandats.items()}
            # Un mandat plus grand repart avec sa propre suite de versions.
            if connu and mandats == json.loads(connu[0]):
                if version < connu[1]:
                    raise ErreurFederation("document_ancien", "document plus ancien que le dernier vu")
                if version == connu[1]:
                    raise ErreurFederation("document_contradictoire", "deux documents différents portent la même version")
            if connu and controle:
                controle(connu[3])
            self._ecrire([
                ("INSERT OR REPLACE INTO mandats (titulaire, mandat) VALUES (?, ?)", nouveaux.items()),
                ("INSERT OR REPLACE INTO documents (document, mandats, version, empreinte, brut) VALUES (?, ?, ?, ?, ?)",
                 [(document, json.dumps(dict(mandats)), version, empreinte, brut)])], avec)

    def _ranger(self, document: str) -> None:
        """Copie à côté un texte cité, avant qu'un autre du même auteur, non cité, prenne sa place."""
        with self._verrou:
            self._ecrire([("INSERT OR IGNORE INTO documents SELECT document || ':' || empreinte, '{}', version, empreinte, brut FROM documents WHERE document = ?", [(document,)])])

    def _ecrire(self, ordres: Iterable[tuple[str, Iterable[tuple]]], avec: Callable[[], None] | None = None) -> None:
        """Tout, ou rien. Le verrou est déjà pris."""
        self._base.execute("BEGIN IMMEDIATE")
        try:
            for sql, lignes in ordres:
                self._base.executemany(sql, lignes)
            if avec:
                avec()
        except BaseException:
            self._base.execute("ROLLBACK")
            raise
        self._base.execute("COMMIT")

    def _mandat(self, titulaire: str) -> int:
        ligne = self._base.execute("SELECT mandat FROM mandats WHERE titulaire = ?", (titulaire,)).fetchone()
        return ligne[0] if ligne else 0

    def _plancher(self, titulaire: str, vu: int) -> int:
        """Plus petit mandat encore accepté. Un relais pour panne n'écarte pas le principal : ce qu'il avait publié juste avant et qui
        arrive en retard compte encore, jamais par-dessus un document plus récent."""
        return self._mandat(f"{_AVANT}{titulaire}") if self._mandat(f"{_RELAYE}{titulaire}") == vu else vu

    def recevoir_droits(self, brut: str, confiance: Confiance, maintenant: datetime) -> Droits:
        """Juge un document reçu avec la confiance **en vigueur**, puis le garde."""
        droits = verifier_droits(brut, confiance, maintenant)
        self.accepter_droits(droits, brut, _si_revoque(lambda b: verifier_droits(b, confiance, maintenant)),
                             _signataires_revoques(confiance, maintenant))
        return confirmer(droits, self.identifiants(confiance, maintenant), confiance, self.accords_morts(confiance, maintenant))

    def droits(self, confiance: Confiance, maintenant: datetime) -> list[Droits]:
        """Documents en vigueur, prêts pour ``autoriser_*``. À refaire en même temps que ``identifiants``."""
        vigueur, morts = self.identifiants(confiance, maintenant), self.accords_morts(confiance, maintenant)
        return [confirmer(d, vigueur, confiance, morts) for d in self._droits_verifies(confiance, maintenant)]

    # --- accords retirés : un accord vu, puis absent d'un document suivant, est mort --------------------
    def _noter_accords(self, document: str, presents: Set[str], signataires: Iterable[tuple[str, str]], empreinte: str, revoques: Callable[[str, str], bool]) -> None:
        """Chaque document redit, au nom de ses signataires, le retrait de **tous** les accords qu'il ne contient plus. Le
        successeur d'un contrôleur révoqué reprend donc ses retraits honnêtes avec son premier document."""
        ident, certificats = _certificats(signataires)
        lignes = self._base.execute("SELECT accord, certificats, retrait FROM accords JOIN signataires ON id = signataires "
                                    "WHERE document = ?", (document,)).fetchall()
        connus = {a for a, _, _ in lignes}
        neufs = presents - connus
        if neufs and len(neufs) + len({a for a, c, retrait in lignes if not revoques(c, retrait)}) > MAX_ACCORDS:
            raise ErreurFederation("trop_d_accords", "trop d'accords différents pour ce couple de zones, ou ce document de clés")
        self._base.execute("INSERT OR IGNORE INTO signataires (id, certificats) VALUES (?, ?)", (ident, certificats))
        self._base.executemany("INSERT INTO accords (document, accord, signataires, retrait) VALUES (?, ?, ?, '')",
                               [(document, a, ident) for a in neufs])
        self._base.executemany("INSERT OR REPLACE INTO accords (document, accord, signataires, retrait) VALUES (?, ?, ?, ?)",
                               [(document, a, ident, empreinte) for a in connus - presents])

    def accords_morts(self, confiance: Confiance, maintenant: datetime) -> set[str]:
        """La révocation d'un signataire annule ses retraits : volé, il aurait pu tuer des accords honnêtes."""
        with self._verrou:
            lignes = self._base.execute("SELECT accord, certificats, retrait FROM accords JOIN signataires ON id = signataires "
                                        "WHERE retrait != ''").fetchall()
        revoques = _signataires_revoques(confiance, maintenant)
        return {a for a, c, retrait in lignes if not revoques(c, retrait)}

    def _droits_verifies(self, confiance: Confiance, maintenant: datetime) -> list[Droits]:
        verifies = []
        for brut in self.documents("droits"):
            try:
                verifies.append(verifier_droits(brut, confiance, maintenant))
            except ErreurFederation:
                continue                   # signataire révoqué ou expiré : ce document ne permet plus rien
        return verifies

    def recevoir_attribution(self, brut: str, confiance: Confiance, maintenant: datetime) -> Attribution:
        a = verifier_attribution(brut, confiance, maintenant)
        self.accepter_attribution(a, brut, _si_revoque(lambda b: verifier_attribution(b, confiance, maintenant)))
        return a

    def attributions(self, confiance: Confiance, maintenant: datetime) -> Attributions:
        """En vigueur. Un document qui se contredit avec un autre ne compte pas : ses appareils sont alors refusés."""
        registre = Attributions()
        for brut in self.documents("attributions"):
            try:
                registre = registre.avec(verifier_attribution(brut, confiance, maintenant))
            except ErreurFederation:
                continue
        return registre

    def accepter_droits(self, droits: Droits, brut: str, revoque: Callable[[str], bool] | None = None,
                        revoques: Callable[[str, str], bool] = lambda certificats, document: False) -> None:
        """(mandat, version) ne fait que croître ; deux textes pour un même numéro sont refusés."""
        document = f"droits/{droits.zone}/{droits.avec}"
        self._accepter(document, _titulaires(droits.zone, droits.mandats), droits.version, droits.empreinte, brut,
                       revoque, droits.garde, avec=lambda: self._noter_accords(document, {o.empreinte for o in droits.ouvertures},
                                                                            ((s["organisation"], s["cert_pem"]) for s in lire_document(brut, MAX_DROITS, "droits")[1]), droits.empreinte, revoques))

    def accepter_attribution(self, a: Attribution, brut: str, revoque: Callable[[str], bool] | None = None) -> None:
        self._accepter(f"attributions/{a.zone}/{a.souscontroleur}", _titulaires(a.zone, a.mandats), a.version,
                       a.empreinte, brut, revoque, a.garde)

    def accepter_revocations(self, liste: Revocations, brut: str, revoque: Callable[[str], bool] | None = None,
                            avec: Callable[[], None] | None = None, cite: bool = False) -> None:
        """Une liste publiée au nom d'une zone suit le mandat de cette zone. En son propre nom, un signataire n'en exerce
        aucun : sa liste n'est comparée qu'à elle-même. Ce sont deux documents distincts."""
        document = f"revocations/{liste.organisation}/{liste.signataire}/{liste.pour_zone or ''}"
        if liste.de_panne:
            document += f"/{liste.mandat}"       # un second relais ne fait pas oublier les appareils bloqués pendant le premier
        if liste.tardive:
            # À côté des autres : antidatée par un voleur, elle bloque peut-être trop, mais elle n'efface aucun blocage.
            document += f"/{_TARDIVE}/{liste.empreinte}"
            autres = {d for d, _ in self._sous(document.rpartition("/")[0])} - {document}
            if len(autres) >= MAX_TARDIVES:
                raise ErreurFederation("trop_de_listes", "trop de listes reçues après la fin de cet acte")
            self._accepter(document, {document: 1}, liste.version, liste.empreinte, brut, avec=avec)
            return
        if cite:
            self._accepter(f"{document}:{liste.empreinte}", {}, liste.version, liste.empreinte, brut)
            return
        titulaire = f"{liste.pour_zone}/{liste.organisation}" if liste.pour_zone else document
        separe = "/" if liste.de_panne else ":"
        prefixe = f"{document}{separe}{_ANCIENNE}{separe}"
        with self._verrou:
            gardees = {n: (e, b) for n, e, b in self._base.execute("SELECT document, empreinte, brut FROM documents WHERE document = ? OR substr(document, 1, ?) = ?",
                                                                    (document, len(prefixe), prefixe))}
            place = gardees.pop(document, None)
            derniere = place and lire_revocations(place[1])
            if derniere and (liste.mandat, liste.version) < (derniere.mandat, derniere.version) and not (liste.garde and revoque and revoque(place[1])):
                # Arrivée en retard : ce qu'elle révoque compte autant que si elle était venue à son heure.
                if not contenu(liste) <= contenu(derniere):
                    if f"{prefixe}{liste.empreinte}" not in gardees:
                        if len(gardees) >= MAX_ANCIENNES:
                            raise ErreurFederation("trop_de_listes", "la dernière liste de ce signataire doit d'abord redire tout ce qu'il a révoqué")
                        self._ecrire([("INSERT INTO documents (document, mandats, version, empreinte, brut) VALUES (?, '{}', ?, ?, ?)",
                                       [(f"{prefixe}{liste.empreinte}", liste.version, liste.empreinte, brut)])])
                    return
            nouveau = contenu(liste)
            reprises = [(n,) for n, (_, b) in gardees.items() if contenu(lire_revocations(b)) <= nouveau]
            ancienne = [] if not derniere or contenu(derniere) <= nouveau else [(f"{prefixe}{place[0]}", derniere.version, *place)]
            if len(gardees) - len(reprises) + len(ancienne) > MAX_ANCIENNES:
                raise ErreurFederation("trop_de_listes", "cette liste doit redire tout ce que ce signataire a déjà révoqué")

            def ranger() -> None:
                self._base.executemany("DELETE FROM documents WHERE document = ?", reprises)
                self._base.executemany("INSERT OR IGNORE INTO documents (document, mandats, version, empreinte, brut) VALUES (?, '{}', ?, ?, ?)", ancienne)
            self._accepter(document, {titulaire: liste.mandat}, liste.version, liste.empreinte, brut, revoque, liste.garde, avec=ranger)

    def recevoir_identifiants(self, brut: str, confiance: Confiance, maintenant: datetime) -> Identifiants:
        """Garde le document, puis rend tout ce qui est en vigueur. Contrôleur et secours partagent une même suite de versions
        par zone ; un sous-contrôleur a la sienne, sous le nom de son certificat."""
        d = verifier_identifiants(brut, confiance, maintenant)
        ecarte = _si_revoque(lambda b: verifier_identifiants(b, confiance, maintenant))
        lieu = f"identifiants/{d.organisation}/{d.zone}"
        document = f"{lieu}/{d.signataire if d.groupe else ''}"
        cites = confiance.cites(d.organisation, d.zone)
        if d.laisse and d.empreinte in cites:
            # À côté : les blocages de tous les textes gardés s'ajoutent, il n'a donc rien à remplacer.
            self._accepter(f"{document}:{d.empreinte}", {}, d.version, d.empreinte, brut)
            return self.identifiants(confiance, maintenant)

        def suite(_: str = "") -> None:
            for nom, ancien in self._sous(lieu):
                if nom != document and (d.groupe or ":" not in nom) or ecarte(ancien):       # d'un signataire volé, rien n'est à respecter
                    continue
                try:
                    x = verifier_identifiants(ancien, confiance, maintenant)
                except ErreurFederation:
                    x = lire_identifiants(ancien)
                exiger_suite(lire_identifiants(brut), x)
                if x.laisse and x.empreinte in cites:
                    self._ranger(document)
        if not self.documents(document):
            suite()
        titulaire = document if d.groupe else f"{d.zone}/{d.organisation}"
        self._accepter(document, {titulaire: d.mandat}, d.version, d.empreinte, brut, ecarte, d.garde, suite,
                       avec=(lambda: self._noter_blocages_admis(d, brut)) if self._memoire_blocages and d.groupe is not None and d.brules else None)
        if est_secours(d.signataire, d.organisation):
            # Gardé à part : un contrôleur volé ne le fait pas oublier en publiant ensuite (``_pour_juger``).
            with self._verrou:
                self._ecrire([("INSERT OR REPLACE INTO documents (document, mandats, version, empreinte, brut) VALUES (?, '{}', ?, ?, ?)",
                               [(f"blocages/{d.organisation}/{d.zone}", d.version, d.empreinte, brut)])])
        return self.identifiants(confiance, maintenant)

    def recevoir_reglages(self, brut: str, confiance: Confiance, maintenant: datetime) -> Identifiants:
        """Sans mandat : seul le numéro de version compte. Après le vol d'un secours, la suite prend donc un numéro plus
        grand, ce qui est toujours possible puisqu'il ne dépasse jamais la date."""
        r = verifier_reglages(brut, confiance, maintenant)
        document, vigueur = f"reglages/{r.organisation}/{r.zone}", self.identifiants(confiance, maintenant)
        revoque = _si_revoque(lambda b: verifier_reglages(b, confiance, maintenant))

        def suite(ancien: str) -> None:
            en_place = lire_reglages(ancien)
            # Un secours révoqué a pu nommer un complice : ses administrateurs ne comptent plus, son seuil reste.
            exiger_seuil(r, en_place, frozenset() if revoque(ancien) else vigueur.administrateurs_du_secours(en_place))
        self._accepter(document, {document: 1}, r.version, r.empreinte, brut, revoque, r.garde, suite)
        return self.identifiants(confiance, maintenant)

    def recevoir_configuration(self, brut: str, confiance: Confiance, maintenant: datetime) -> Configuration:
        """Une seule suite de versions par passerelle, quel que soit le contrôleur qui signe. Elle reste en vigueur si son signataire est
        révoqué ou expire, jusqu'à la suivante : la faire tomber couperait tous les membres d'un coup."""
        c, signataire = verifier_configuration(brut, confiance, maintenant)
        document, avant = f"configurations/{c.nom}", list[Configuration]()
        with self._verrou:
            titulaire = f"{c.zone}/{c.organisation}"
            if c.mandat < self._plancher(titulaire, self._mandat(titulaire)):
                raise ErreurFederation("mandat_depasse", "configuration signée sous un mandat qui n'a plus cours")

        def noter() -> None:
            self._base.execute("INSERT INTO configurations (passerelle, recu, version, signataire, empreinte, changements) VALUES (?, ?, ?, ?, ?, ?)", (
                c.nom, l.ecrire_date(maintenant), c.version, signataire, c.empreinte, json.dumps(changements(avant[0] if avant else None, c))))
        self._accepter(document, {document: 1}, c.version, c.empreinte, brut, controle=lambda ancien: avant.append(lire_configuration(ancien)), avec=noter)
        return c

    def journal_des_configurations(self, passerelle: str) -> list[dict[str, Any]]:
        """Du plus ancien au plus récent. Rien n'en est jamais effacé."""
        with self._verrou:
            lignes = self._base.execute("SELECT recu, version, signataire, empreinte, changements FROM configurations WHERE passerelle = ? ORDER BY numero",
                                        (passerelle,)).fetchall()
        return [{"recu": r, "version": v, "signataire": s, "empreinte": e, "changements": json.loads(c)} for r, v, s, e, c in lignes]

    def recevoir_nominations(self, brut: str, confiance: Confiance, maintenant: datetime) -> Identifiants:
        n = verifier_nominations(brut, confiance, maintenant)
        voix, retraits = self._retraits(n, confiance, maintenant)
        self._garder(voix)                       # d'abord : un arrêt brutal ne fait jamais perdre une voix
        self._accepter(f"nominations/{n.organisation}/{n.zone}", {f"{n.zone}/{n.organisation}": n.mandat}, n.version, n.empreinte,
                       brut, _si_revoque(lambda b: verifier_nominations(b, confiance, maintenant)), n.garde)
        self._garder(retraits)                   # ensuite : un document refusé n'enlève rien
        return self.identifiants(confiance, maintenant)

    def recevoir_cles_ordres(self, brut: str, confiance: Confiance, maintenant: datetime) -> Identifiants:
        """Même partage que ``recevoir_identifiants`` : une suite par zone, et une par sous-contrôleur."""
        k = verifier_cles_ordres(brut, confiance, maintenant)
        document = f"cles-ordres/{k.organisation}/{k.zone}/{k.signataire if k.groupe else ''}"
        titulaire = document if k.groupe else f"{k.zone}/{k.organisation}"
        self._accepter(document, {titulaire: k.mandat}, k.version, k.empreinte, brut,
                       _si_revoque(lambda b: verifier_cles_ordres(b, confiance, maintenant)), k.garde,
                       avec=lambda: self._noter_accords(document, {a.empreinte for x in k.accords.values() for a in x}, [(k.organisation, l.lire_objet(brut, MAX_CLES_ORDRES)["cert_pem"])],
                                                        k.empreinte, _signataires_revoques(confiance, maintenant)))
        return self.identifiants(confiance, maintenant)

    def _noter_blocages_admis(self, d: Document, brut: str) -> None:
        """Garde les numéros bloqués et les preuves d'un document de groupe admis, avec la première (mandat, version) qui l'a dit."""
        enveloppe = l.lire_objet(brut, MAX_IDENTIFIANTS)
        cert_pem = enveloppe["cert_pem"]
        cert_id = empreinte(lire_certificat(cert_pem))
        corps = l.lire_objet(enveloppe["corps"], MAX_IDENTIFIANTS)
        self._base.executemany(
            "INSERT INTO blocages_admis (organisation, zone, groupe, certificat, machine, brule, mandat, version, cert_pem) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (organisation, zone, groupe, certificat, machine, brule) DO UPDATE SET "
            "mandat = CASE WHEN excluded.mandat < mandat OR (excluded.mandat = mandat AND excluded.version < version) THEN excluded.mandat ELSE mandat END, "
            "version = CASE WHEN excluded.mandat < mandat OR (excluded.mandat = mandat AND excluded.version < version) THEN excluded.version ELSE version END, "
            "cert_pem = CASE WHEN excluded.mandat < mandat OR (excluded.mandat = mandat AND excluded.version < version) THEN excluded.cert_pem ELSE cert_pem END",
            [(d.organisation, d.zone, d.groupe, cert_id, m, n, d.mandat, d.version, cert_pem) for m, n in d.brules.items()])
        preuves = [
            (d.organisation, d.zone, d.groupe, cert_id, p_obj.empreinte, d.mandat, d.version, json.dumps(raw_p, sort_keys=True))
            for raw_p, p_obj in zip(corps["preuves"], d.preuves, strict=True) if p_obj.machine in d.brules
        ]
        if preuves:
            self._base.executemany(
                "INSERT INTO blocages_preuves (organisation, zone, groupe, certificat, empreinte, mandat, version, brute) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (organisation, zone, groupe, certificat, empreinte) DO UPDATE SET "
                "mandat = CASE WHEN excluded.mandat < mandat OR (excluded.mandat = mandat AND excluded.version < version) THEN excluded.mandat ELSE mandat END, "
                "version = CASE WHEN excluded.mandat < mandat OR (excluded.mandat = mandat AND excluded.version < version) THEN excluded.version ELSE version END",
                preuves)

    def _traces_blocages_admis(self, confiance: Confiance, maintenant: datetime, docs_identifiants: Iterable[str]) -> tuple[Document, ...]:
        """Traces de groupe à retenir quand leur signataire est révoqué ; jamais de suspensions, jamais hors du groupe, et coupées au document gardé."""
        if not self._memoire_blocages:
            return ()
        with self._verrou:
            lignes_brules = self._base.execute(
                "SELECT organisation, zone, groupe, certificat, machine, brule, mandat, version, cert_pem FROM blocages_admis"
            ).fetchall()
            if not lignes_brules:
                return ()
            lignes_preuves = self._base.execute(
                "SELECT organisation, zone, groupe, certificat, mandat, version, brute FROM blocages_preuves"
            ).fetchall()
        gardes_actifs: dict[tuple[str, str, str, str], tuple[int, int]] = {}
        for brut in docs_identifiants:
            try:
                doc = verifier_identifiants(brut, confiance, maintenant)
            except ErreurFederation:
                continue
            if doc.groupe is not None and doc.garde:
                cert_id = empreinte(lire_certificat(l.lire_objet(brut, MAX_IDENTIFIANTS)["cert_pem"]))
                cle = (doc.organisation, doc.zone, doc.groupe, cert_id)
                gardes_actifs[cle] = max((doc.mandat, doc.version), gardes_actifs.get(cle, (0, 0)))
        par_cle: dict[tuple[str, str, str, str], list[tuple[str, int, int, int, str]]] = {}
        for org, zone, groupe, cert_id, machine, brule, mandat, version, cert_pem in lignes_brules:
            par_cle.setdefault((org, zone, groupe, cert_id), []).append((machine, brule, mandat, version, cert_pem))
        preuves_par_cle: dict[tuple[str, str, str, str], list[tuple[int, int, str]]] = {}
        for org, zone, groupe, cert_id, mandat, version, brute in lignes_preuves:
            preuves_par_cle.setdefault((org, zone, groupe, cert_id), []).append((mandat, version, brute))
        traces: list[Document] = []
        for cle, entrees in par_cle.items():
            org, zone, groupe, _ = cle
            cert_pem = entrees[0][4]
            try:
                confiance.verifier(cert_pem, org, maintenant)
                continue
            except ErreurFederation as exc:
                if exc.code not in _ECARTE:
                    continue
            plafond = gardes_actifs.get(cle)
            brules: dict[str, int] = {}
            for machine, brule, mandat, version, _ in entrees:
                if plafond is None or (mandat, version) <= plafond:
                    brules[machine] = max(brule, brules.get(machine, 0))
            if not brules:
                continue
            preuves: list[Preuve] = []
            for mandat, version, brute in preuves_par_cle.get(cle, ()):
                if plafond is None or (mandat, version) <= plafond:
                    try:
                        _, _, p_obj = lire_preuve(json.loads(brute))
                    except (ErreurFederation, ValueError):
                        continue
                    if p_obj.machine in brules:
                        preuves.append(p_obj)
            traces.append(Document(org, zone, groupe, 0, 0, maintenant, brules, tuple(preuves), frozenset(), ""))
        return tuple(traces)

    def identifiants(self, confiance: Confiance, maintenant: datetime) -> Identifiants:
        """Tout ce qui est en vigueur. À refaire au démarrage et après chaque révocation. Note au passage les preuves
        admises, pour qu'elles survivent à la perte de l'administrateur qui les a signées."""
        with self._verrou:
            memoire = self._base.execute("SELECT preuve, portee, nomination, brut FROM preuves_admises "
                                         "JOIN reglages_vus ON empreinte = reglages").fetchall()
            vus = self._base.execute("SELECT nomination, certificats, document FROM nommes JOIN signataires ON id = signataires"
                                     ).fetchall()
        docs_identifiants = self.documents("identifiants")
        traces = self._traces_blocages_admis(confiance, maintenant, docs_identifiants)
        reglages, morts = self.documents("reglages"), self.accords_morts(confiance, maintenant)
        revoques = _signataires_revoques(confiance, maintenant)
        # Une nomination vaut tant qu'un document qui la portait n'est pas tombé avec son signataire. Celle du document en place
        # n'est pas encore dans la table si on la voit pour la première fois : ce qu'elle permet se juge alors sans mémoire.
        tenues = {"", *(n for n, certificats, document in vus if not revoques(certificats, document))}

        def juger_ici() -> Identifiants:
            return en_vigueur(docs_identifiants, reglages, confiance, maintenant,
                              [(p, portee, brut) for p, portee, n, brut in memoire if n in tenues], self.documents("nominations"),
                              self.documents("cles-ordres"), self.documents("attributions"), morts, traces)[0]
        vigueur = juger_ici()
        nommes = [(n, *_certificats([(d.organisation, d.cert_pem)]), d.empreinte) for n, d in vigueur.nommes()]
        if not tenues.issuperset(n for n, *_ in nommes):
            tenues |= {n for n, *_ in nommes}                      # reprise par un autre signataire : ses anciennes preuves reviennent
            vigueur = juger_ici()
        a_retenir = vigueur.a_retenir((o.organisation, d.zone, o) for d in self._droits_verifies(confiance, maintenant)
                                      for o in d.ouvertures)
        with self._verrou:
            self._ecrire([
                ("INSERT OR IGNORE INTO reglages_vus (empreinte, brut) VALUES (?, ?)", [(empreinte_document(b), b) for b in reglages]),
                ("INSERT OR IGNORE INTO preuves_admises (preuve, portee, nomination, reglages) VALUES (?, ?, ?, ?)", a_retenir),
                ("INSERT OR IGNORE INTO signataires (id, certificats) VALUES (?, ?)",
                 [(ident, certificats) for _, ident, certificats, _ in nommes]),
                ("INSERT OR REPLACE INTO nommes (nomination, signataires, document) VALUES (?, ?, ?)",
                 [(n, ident, document) for n, ident, _, document in nommes])])
        return vigueur

    def recevoir_revocations(self, brut: str, locale: Confiance, maintenant: datetime) -> Confiance:
        """Juge et garde une liste reçue, puis rend la confiance à utiliser. ``locale`` : celle du fichier, sans
        aucune liste. La juger avec la confiance déjà réduite ferait dépendre le résultat de l'ordre d'arrivée."""
        return self._recevoir_liste(brut, locale, self.confiance(locale, maintenant), maintenant)

    def recevoir_revocations_de_panne(self, acte: str, liste: str, locale: Confiance, maintenant: datetime) -> Confiance:
        """Liste d'un intérimaire, avec l'acte qui lui donnait le droit de la signer : elle compte aussi chez qui n'a rien reçu à temps.
        Bloquer ne se perd jamais ; tout autre document de l'intérimaire arrivé après l'acte reste refusé."""
        try:
            self.recevoir_relais(acte, locale, maintenant)
        except ErreurFederation:
            pass                                 # terminé ou dépassé : il est rejugé plus bas, pour cette liste seulement
        try:
            return self.recevoir_revocations(liste, locale, maintenant)
        except ErreurFederation as exc:
            if exc.code != "revocations_non_signees":
                raise
        lue, en_vigueur = lire_revocations(liste), self.confiance(locale, maintenant)
        a = verifier_acte(acte, en_vigueur, maintenant, termine=True)
        if (lue.organisation, lue.pour_zone, lue.mandat) != (a.organisation, a.zone, a.mandat) or not a.debut <= lue.emis < a.fin:
            raise ErreurFederation("revocations_hors_relais", "cette liste n'a pas été signée pendant l'acte qui l'accompagne")
        self._non_contredit(a)
        autres = [r for r in en_vigueur.relais if (r.organisation, r.zone, r.mandat) != (a.organisation, a.zone, a.mandat)]
        siennes = frozenset({lue.empreinte}) | frozenset().union(*(r.tardives for r in en_vigueur.relais))
        tardif = Relais(a.organisation, a.zone, a.successeur.nom, a.successeur.adresse, a.mandat, a.fin, a.succession.panne.complet, False,
                        siennes, siennes)
        return self._recevoir_liste(liste, locale, en_vigueur.avec_relais([*autres, tardif]), maintenant, lambda: self._noter_acte(a, acte))

    def _noter_acte(self, a: Acte, brut: str) -> None:
        """Garde un acte terminé, sans lequel sa liste ne se juge plus. Le verrou est déjà pris."""
        lieu, titulaire = f"relais/{a.organisation}/{a.zone}/{a.mandat}", f"{a.zone}/{a.organisation}"
        place = self._base.execute("SELECT version FROM documents WHERE document = ?", (lieu,)).fetchone()
        if place is None or place[0] < a.version:
            self._base.execute("INSERT OR REPLACE INTO documents (document, mandats, version, empreinte, brut) VALUES (?, ?, ?, ?, ?)",
                               (lieu, json.dumps({titulaire: a.mandat}), a.version, a.empreinte, brut))
        vu = self._mandat(titulaire)
        if a.mandat > vu:
            self._base.executemany("INSERT OR REPLACE INTO mandats (titulaire, mandat) VALUES (?, ?)", [
                (f"{_AVANT}{titulaire}", self._plancher(titulaire, vu)), (f"{_RELAYE}{titulaire}", a.mandat), (titulaire, a.mandat)])

    def mandat_du_principal(self, organisation: str, zone: str) -> tuple[int, bool]:
        """(mandat sous lequel il signe maintenant, vrai s'il a été remplacé et doit donc en changer)."""
        with self._verrou:
            vu = self._mandat(f"{zone}/{organisation}")
        remplace = bool(self.documents(f"relais/{organisation}/{zone}/{vu}"))
        return (vu + 1 if remplace else max(vu, 1)), remplace

    def tardives(self) -> frozenset[str]:
        """Empreintes des listes d'intérimaires reçues après leur acte : peut-être antidatées, donc à montrer au principal."""
        return frozenset(d.rpartition("/")[2] for d, _ in self._sous("revocations") if f"/{_TARDIVE}/" in d)

    def _non_contredit(self, a: Acte) -> list[Acte]:
        meme = self._actes(f"/{a.organisation}/{a.zone}/{a.mandat}")
        if any((x.rang, x.debut, x.succession.empreinte) != (a.rang, a.debut, a.succession.empreinte) for x in meme):
            raise ErreurFederation("relais_contradictoire", "ce mandat a déjà été donné par un autre acte")
        return meme

    def _recevoir_liste(self, brut: str, locale: Confiance, en_vigueur: Confiance, maintenant: datetime,
                        avec: Callable[[], None] | None = None) -> Confiance:
        conf = locale.avec_releves(en_vigueur.releves).avec_relais(en_vigueur.relais)
        j = juger(conf, [*self.documents("revocations"), brut], maintenant)
        liste = j.retenues.get(brut)
        if liste is None:
            # La liste d'un secours révoqué est gardée sans agir : elle compte pour juger les autres secours, et la
            # refuser ici ferait dépendre ce jugement de l'ordre d'arrivée.
            liste = verifier_revocations(brut, conf, maintenant)
            if lire_cn(liste.signataire).type is not Type.ADMIN:
                raise j.ecartees[brut]
        cites = conf.cites(liste.organisation, liste.pour_zone)
        for ancienne in j.retenues.values():
            if ancienne.laissee and ancienne.empreinte in cites and ancienne.signataire == liste.signataire:
                self._ranger(f"revocations/{ancienne.organisation}/{ancienne.signataire}/{ancienne.pour_zone}")
        self.accepter_revocations(liste, brut, lambda b: b in j.ecartees and j.ecartees[b].code in _ECARTE, avec,
                                  liste.laissee and liste.empreinte in cites)
        return self.confiance(locale, maintenant)

    def confiance(self, locale: Confiance, maintenant: datetime, sans: Callable[[str], bool] = lambda _: False,
                  sans_vol: Callable[[str, Vol], bool] = lambda _n, _v: False, plus: Iterable[tuple[str, Vol]] = (), rendus: Iterable[Retour] = ()) -> Confiance:
        """Confiance à utiliser : les vols d'abord, puis les listes de révocation. À refaire au démarrage.

        ``sans``, ``sans_vol`` : listes et déclarations à ignorer, pour juger un accusé sans ce qu'il a signé seul.
        ``plus``, ``rendus`` : déclarations et retours supposés admis, pour montrer leur effet avant de les signer."""
        vols = [*((n, v) for n, v in self._vols() if not sans_vol(n, v)), *plus]
        retours = [*(lire_retour(b) for b in self.documents("retours")), *rendus]
        listes, actes = [b for b in self.documents("revocations") if not sans(b)], self._actes()
        relais = self._relais(actes)
        finis = [replace(r, actif=False) for r in relais]          # ce qu'ils ont laissé compte, avant de savoir s'ils agissent encore
        conf, tombes = locale, set[tuple[str, str]]()
        while True:
            conf = appliquer(locale.avec_releves(releves(vols, retours, lambda o, nom: (o, nom) in tombes)).avec_relais(finis),
                             listes, maintenant)[0]
            # Un titulaire révoqué laisse la place au suivant ; il y en a deux au plus par vol, donc la boucle finit.
            neufs = {(v.organisation, nom) for v in conf.releves for nom in v.tenus if conf.groupe_exclu(v.organisation, nom, laissees=False)}
            if neufs <= tombes:
                break
            tombes |= neufs
        arbitres = _si_revoque(lambda a: conf.verifier(a.cert_pem, a.organisation, maintenant))
        return conf.avec_relais(replace(r, actif=r.actif and r.fin > maintenant and not arbitres(a)) for r, a in zip(relais, actes, strict=True))

    # --- panne du principal -----------------------------------------------------------------------------
    def _actes(self, lieu: str = "") -> list[Acte]:
        return [lire_acte(b) for b in self.documents(f"relais{lieu}")]

    def _relais(self, actes: Iterable[Acte]) -> list[Relais]:
        """Un acte vaut tant que son mandat est le dernier vu pour la zone : tout document plus récent du principal y met fin."""
        actes = list(actes)
        if not actes:
            return []
        with self._verrou:
            gardes = frozenset(e for e, in self._base.execute("SELECT empreinte FROM documents"))
            mandats = dict(self._base.execute("SELECT titulaire, mandat FROM mandats"))
        tardives = self.tardives()
        successions = {lire_succession(b).empreinte for b in self.documents("successions")}
        return [Relais(a.organisation, a.zone, a.successeur.nom, a.successeur.adresse, a.mandat, a.fin, a.succession.panne.complet,
                       mandats.get(f"{a.zone}/{a.organisation}") == a.mandat
                       and a.succession.empreinte in successions, gardes, tardives) for a in actes]

    def recevoir_vie(self, brut: str, locale: Confiance, maintenant: datetime) -> Confiance:
        """Signe de vie du principal ou d'un successeur, puis confiance à utiliser. ``locale`` : comme ``recevoir_revocations``."""
        conf, lue = self.confiance(locale, maintenant), lire_vie(brut)
        lieu = f"{lue.organisation}/{lue.zone}"
        en_place = [lire_succession(b) for b in self.documents(f"successions/{lieu}")]
        v = verifier_vie(brut, conf, maintenant, en_place[0] if en_place else None)
        document = f"vies/{lieu}/{v.successeur or ''}"
        with self._verrou:
            depasse = v.successeur is None and v.mandat < self._mandat(f"{v.zone}/{v.organisation}")
        if depasse or v.successeur is None and self.documents(f"relais/{lieu}/{v.mandat}"):
            raise ErreurFederation("mandat_depasse", "ce mandat est celui d'un relais : le principal revient sous un plus grand")
        self._accepter(document, {document if v.successeur else f"{v.zone}/{v.organisation}": v.mandat}, v.version, v.empreinte, brut)
        return self.confiance(locale, maintenant)

    def recevoir_relais(self, brut: str, locale: Confiance, maintenant: datetime) -> Confiance:
        """Juge et garde un acte de relais, puis rend la confiance à utiliser. ``locale`` : comme ``recevoir_revocations``."""
        conf = self.confiance(locale, maintenant)
        a = verifier_acte(brut, conf, maintenant)
        lieu, titulaire = f"{a.organisation}/{a.zone}", f"{a.zone}/{a.organisation}"
        if conf.principal_vole(a.organisation, a.zone):
            raise ErreurFederation("principal_vole", "le vol déclaré dit déjà qui tient le rôle")
        if any(lire_succession(b).version > a.succession.version for b in self.documents(f"successions/{lieu}")):
            raise ErreurFederation("succession_depassee", "une succession plus récente est en vigueur")
        meme = self._non_contredit(a)
        with self._verrou:
            vu = self._mandat(titulaire)
            if a.mandat < vu or a.mandat == vu and not meme:
                raise ErreurFederation("mandat_depasse", "un relais prend un mandat plus grand que tous ceux déjà vus")
            avant = self._plancher(titulaire, vu)
        self._succession(a.texte, conf, self.identifiants(conf, maintenant), maintenant)
        reperes = [(f"{_AVANT}{titulaire}", avant), (f"{_RELAYE}{titulaire}", a.mandat)]
        self._accepter(f"relais/{lieu}/{a.mandat}", {titulaire: a.mandat}, a.version, a.empreinte, brut, avec=lambda: self._base.executemany(
            "INSERT OR REPLACE INTO mandats (titulaire, mandat) VALUES (?, ?)", reperes))
        return self.confiance(locale, maintenant)

    def decider_relais(self, organisation: str, zone: str, moi: str, locale: Confiance, maintenant: datetime,
                       ecoute: datetime) -> tuple[str, str] | None:
        """Chez l'arbitre, à chaque minute : (corps, succession) de l'acte à signer (``panne.signer_acte``), ou ``None``. ``moi`` : CN de
        cette passerelle. ``ecoute`` : depuis quand elle reçoit les signes de vie **sans coupure** ; à remettre à l'heure présente à chaque
        démarrage et à chaque perte du serveur MQTT. Il applique ensuite son propre acte par ``recevoir_relais``."""
        lieu, conf = f"{organisation}/{zone}", self.confiance(locale, maintenant)
        for texte in self.documents(f"successions/{lieu}"):
            s = lire_succession(texte)
            if s.panne is None or s.panne.arbitre != moi or conf.principal_vole(organisation, zone):
                return None
            vies = [replace(lire_vie(b), successeur=document.rsplit("/", 1)[1] or None) for document, b in self._sous(f"vies/{lieu}")]
            exclus = [x.nom for x in (s.primaire, s.secondaire) if x and conf.groupe_exclu(organisation, x.nom)]
            with self._verrou:
                mandat = self._mandat(f"{zone}/{organisation}")
            corps = decider(s, vies, exclus, self._actes(f"/{lieu}"), mandat, maintenant, ecoute)
            return (corps, texte) if corps else None
        return None

    def _vols(self) -> list[tuple[str, Vol]]:
        """(niveau de preuve, déclaration), déjà jugées."""
        return [(document.rsplit("/", 1)[1], lire_vol(brut)) for document, brut in self._sous("vols")]

    def _succession(self, brut: str, confiance: Confiance, vigueur: Identifiants, maintenant: datetime) -> Succession:
        lue = lire_succession(brut)
        document, lieu = f"successions/{lue.organisation}/{lue.zone}", (lue.organisation, lue.zone)
        if brut not in self.documents(document):          # déjà jugée : elle compte encore après la perte de son signataire
            verifier_succession(brut, confiance, maintenant, vigueur.reglages.get(lieu), vigueur.juges(*lieu))
        self._accepter(document, {document: 1}, lue.version, lue.empreinte, brut)
        return lue

    def recevoir_succession(self, brut: str, confiance: Confiance, maintenant: datetime) -> Succession:
        return self._succession(brut, confiance, self.identifiants(confiance, maintenant), maintenant)

    def recevoir_vol(self, brut: str, locale: Confiance, maintenant: datetime) -> Confiance:
        """Juge et garde une déclaration de vol, puis rend la confiance à utiliser. ``locale`` : comme ``recevoir_revocations``."""
        v = lire_vol(brut)
        conf, vigueur, juges, ailleurs = self._juges(v, locale, maintenant)
        en_place = [lire_succession(b) for b in self.documents(f"successions/{v.organisation}/{v.zone}")]
        r = vigueur.reglages.get((v.organisation, v.zone))
        if en_place and en_place[0].version > v.succession.version:
            # Reçu après le vol d'un principal suivant, celui-ci ne dit plus que qui a tenu le rôle : la dernière succession désigne le titulaire. Le
            # primaire seul ne le prouve pas : un voleur le nommerait dans une vieille succession faite exprès.
            if not (v.du_principal and any(x.du_principal and (x.organisation, x.zone) == (v.organisation, v.zone) and x.succession.version > v.succession.version
                                           for _, x in self._vols())) or (niveau := juger_vol(brut, conf, maintenant, r, juges, ailleurs)) != JUGES:
                raise ErreurFederation("succession_depassee", "une succession plus récente est en vigueur")
            verifier_succession(v.texte, locale.avec_releves(x for x in conf.releves if not x.du_principal), maintenant, r, vigueur.juges(v.organisation, v.zone))
        else:
            niveau = juger_vol(brut, conf, maintenant, r, juges, ailleurs)
            self._succession(v.texte, locale.avec_releves(conf.releves), vigueur, maintenant)
        document = f"vols/{v.organisation}/{v.zone}/{v.accuse[1]}/{niveau}"
        reglages = self.documents(f"reglages/{v.organisation}")
        if any(signe_par(b, v.secours) and empreinte_document(b) not in v.gardes for b in reglages):
            raise ErreurFederation("reglages_a_garder",
                                   "des réglages tomberaient avec ce secours, écarté dans toutes les zones : la déclaration doit les garder")
        self._accepter(document, {document: 1}, v.version, v.empreinte, brut)
        return self.confiance(locale, maintenant)

    def _juges(self, v: Vol, locale: Confiance, maintenant: datetime) -> tuple[Confiance, Identifiants, frozenset[str], frozenset[str] | None]:
        """(confiance, réglages et blocages, administrateurs d'ici, administrateurs d'ailleurs), tous relus sans ce que l'accusé a signé seul."""
        role = role_de(v.accuse[0])
        # En mode 2, le primaire seul ne vise aucun secours : leurs listes comptent alors contre lui.
        conf = self.confiance(locale, maintenant, lambda b: signe_par_role(b, v.organisation, role, v.secours),
                              lambda niveau, x: niveau != JUGES and x.organisation == v.organisation and role in {role_de(cn) for cn, _ in x.signataires})
        vigueur = self._pour_juger(conf, v.organisation, role, maintenant)
        return conf, vigueur, vigueur.juges(v.organisation, v.zone) | self._voix(v, conf, maintenant), self._ailleurs(v, conf, vigueur)

    def juges_du_vol(self, v: Vol, locale: Confiance, maintenant: datetime) -> frozenset[str]:
        """Clés d'administrateurs dont la signature peut servir à cette déclaration."""
        _, _, ici, ailleurs = self._juges(v, locale, maintenant)
        return ici | (ailleurs or frozenset())

    def vols(self) -> list[tuple[str, Vol]]:
        return self._vols()

    @staticmethod
    def _ailleurs(v: Vol, confiance: Confiance, vigueur: Identifiants) -> frozenset[str] | None:
        """Administrateurs des autres zones de l'organisation, ou ``None`` s'il ne faut pas de second juge : une seule zone, ou toutes
        le permettent. Une zone dont on ne connaît pas les réglages ne le permet pas."""
        zones = [n for n, z in confiance.zones.items() if v.organisation in z.organisations]
        reglages = [vigueur.reglages.get((v.organisation, z)) for z in zones]
        if len(zones) == 1 or all(r and r.secours_partage == UN_ADMINISTRATEUR for r in reglages):
            return None
        return frozenset().union(*(vigueur.juges(v.organisation, z) for z in zones if z != v.zone))

    def _voix(self, v: Vol, confiance: Confiance, maintenant: datetime) -> frozenset[str]:
        """Administrateurs que l'accusé a retirés seul : ils jugent encore, mais lui seulement. Sans effet sur les droits."""
        lieu, role, cles = f"{v.organisation}/{v.zone}", role_de(v.accuse[0]), set[str]()
        for document, brut in self._sous(f"voix/{lieu}/{v.accuse[1]}"):
            nommes = self._pour_juger(confiance, v.organisation, role, maintenant, [brut]).nommes_juges(v.organisation, v.zone)
            nomination = document.rsplit("/", 1)[1]
            if nomination in nommes and not self.documents(f"retraits/{lieu}/{nomination}"):
                cles.add(nommes[nomination])
        return frozenset(cles)

    def _retraits(self, n: Nominations, confiance: Confiance, maintenant: datetime, avant: list[str] | None = None) -> tuple[
            list[tuple], list[tuple]]:
        """(voix gardées, voix enlevées). Un retrait prouvé par un secours ou par un autre administrateur enlève aussi la voix ; signé par
        le principal seul, il la laisse, même s'il avait d'abord bloqué cet administrateur."""
        lieu, restent = f"{n.organisation}/{n.zone}", {x.empreinte for x in n.nominations}
        notes = {d.rsplit("/", 1)[1] for d, _ in self._sous(f"voix/{lieu}")}
        auteur, voix, retraits = empreinte(lire_certificat(n.cert_pem)), [], []
        nominations, avant = avant, self.documents(f"nominations/{lieu}") if avant is None else avant
        juges = self.identifiants(confiance, maintenant).juges(n.organisation, n.zone)
        nommes = self._pour_juger(confiance, n.organisation, role_de(n.signataire), maintenant, nominations).nommes_juges(n.organisation, n.zone)
        for e in (nommes.keys() | notes) - restent:
            if est_secours(n.signataire, n.organisation) or n.accords & juges - {nommes.get(e)}:
                retraits.append((f"retraits/{lieu}/{e}", n.version, n.empreinte, e))
            elif e in nommes:
                voix += [(f"voix/{lieu}/{auteur}/{e}", n.version, n.empreinte, brut) for brut in avant]
        return voix, retraits

    def recevoir_anciennes_nominations(self, brut: str, confiance: Confiance, maintenant: datetime) -> Identifiants:
        """Nominations remplacées par un document du principal seul : un administrateur qu'il a retiré garde sa voix contre lui, chez ceux
        aussi qui n'avaient pas vu l'ancien texte. Elles ne redonnent aucun droit."""
        n = verifier_nominations(brut, confiance, maintenant)
        lieu = f"{n.organisation}/{n.zone}"
        en_place = [verifier_nominations(b, confiance, maintenant) for b in self.documents(f"nominations/{lieu}")]
        if not en_place or (en_place[0].mandat, en_place[0].version) <= (n.mandat, n.version):
            raise ErreurFederation("nominations_en_vigueur", "aucun document plus récent ne les a encore remplacées")
        self._garder(self._retraits(en_place[0], confiance, maintenant, [brut])[0])
        return self.identifiants(confiance, maintenant)

    def _garder(self, lignes: list[tuple]) -> None:
        with self._verrou:
            self._ecrire([("INSERT OR REPLACE INTO documents (document, mandats, version, empreinte, brut) VALUES (?, '{}', ?, ?, ?)", lignes)])

    def _pour_juger(self, confiance: Confiance, organisation: str, role: str, maintenant: datetime, nominations: list[str] | None = None) -> Identifiants:
        """Administrateurs et réglages, sans les blocages que ce rôle a signés seul, sous n'importe quel certificat. Le dernier blocage signé par un secours compte
        toujours, même si l'accusé a publié ensuite."""
        blocages = [b for b in self.documents("identifiants") if not signe_par_role(b, organisation, role)]
        blocages += [b for b in self.documents("blocages") if b not in blocages]
        return en_vigueur(blocages, self.documents("reglages"), confiance, maintenant, (),
                          self.documents("nominations") if nominations is None else nominations)[0]

    def recevoir_retour(self, brut: str, locale: Confiance, maintenant: datetime) -> Confiance:
        """Le rôle du principal revient à un certificat neuf.

        Une déclaration ou une liste qui garde ce retour ne compte pas contre lui : son signataire se juge tel qu'il était en signant."""
        lu = lire_retour(brut)
        conf = self.confiance(locale, maintenant, lambda b: lu.empreinte in lire_revocations(b).documents_gardes,
                              lambda _, v: not v.du_principal and lu.empreinte in v.gardes)
        document = f"retours/{lu.organisation}/{lu.zone}"
        if brut not in self.documents(document):
            verifier_retour(brut, conf, maintenant, self.identifiants(conf, maintenant).juges(lu.organisation, lu.zone))
        self._accepter(document, {document: 1}, lu.version, lu.empreinte, brut)
        return self.confiance(locale, maintenant)

    def documents(self, genre: str) -> list[str]:
        """Textes complets gardés de ce genre ou à cet emplacement exact, à revérifier au démarrage."""
        return [brut for _, brut in self._sous(genre)]

    def pieces(self) -> list[tuple[str, str, str]]:
        """(emplacement, empreinte du corps, texte) de tout ce qui est gardé, notes internes comprises."""
        with self._verrou:
            return self._base.execute("SELECT document, empreinte, brut FROM documents ORDER BY document").fetchall()

    def _sous(self, lieu: str) -> list[tuple[str, str]]:
        """(emplacement, texte) à ``lieu`` et sous ``lieu/``. Seule recherche par préfixe : exacte, là où LIKE prend « _ » pour un joker
        et ignore la casse. « 0 » suit « / », donc l'intervalle contient tout ``lieu/…`` et rien d'autre."""
        with self._verrou:
            return self._base.execute(
                "SELECT document, brut FROM documents WHERE document = ? OR (document >= ? AND document < ?) ORDER BY document",
                (lieu, f"{lieu}/", f"{lieu}0")).fetchall()
