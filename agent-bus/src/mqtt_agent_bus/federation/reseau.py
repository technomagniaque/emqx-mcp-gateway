"""Passerelle et connecteur branchés sur de vrais serveurs MQTT 5 (paho), en mTLS.

Les retours de paho ne font que remplir une file ; un seul fil de travail juge et écrit. L'accusé MQTT ne part qu'une fois le message écrit
sur le disque : un arrêt brutal fait revenir le message, il ne le perd pas."""
from __future__ import annotations

import hashlib
import json
import logging
import random
import queue
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties
from paho.mqtt.reasoncodes import ReasonCode

from ..addressing import message_topic, parse_address
from ..config import DEFAULT_PREFIX
from ..signature_ordres import SignataireMessages
from . import lecture as l
from .confiance import Confiance
from .connecteur import LOCAL, MONTANT, REFUS, Connecteur
from .enveloppe import PASSAGERS, cle_annoncee, ecrire_pris
from .erreurs import ErreurFederation
from .etat import Etat, Sortie
from .relais import DESCENTE, Passerelle
from .membres import Type, lire_cn
from .mosquitto import REVOQUES, lire_telephone, nom_de_service, nom_de_telephone
from .partage import deposer, ecrire
from .remise import MAX_REMISE

MONTEE, PRESENCE = "federation/v1/montee/", "federation/v1/presence/"
# Dans la zone.
DEPOT, DOCUMENTS = (f"federation/v1/{x}/" for x in ("depot", "documents"))
TOUR, LISTES = 60, 600                 # secondes : état relu et arbitrage ; échange des listes de documents
SESSION = 3600                         # le serveur garde les messages d'un membre brièvement absent
PAS, RENVOI, RENVOI_MAX = 5, 60, 240      # secondes : battement ; premier renvoi sans ``pris``, puis le double à chaque fois
PRESENT, PRESENT_PRIS = "1", "1 pris"  # le second : ce membre dit ``pris``
LISTE_DEMANDEE = '{"v":1,"liste_demandee":true}'
EN_COURS = 200                         # envois sans accusé en même temps
_SANS_LECTEUR = 0x10                   # MQTT 5 : personne n'écoutait ce sujet
Adresse = tuple[str, int]
journal = logging.getLogger(__name__)


def maintenant_utc() -> datetime:
    return datetime.now(timezone.utc)


def contexte_client(ac_pem: str, certificat: str, cle: str) -> ssl.SSLContext:
    """``ac_pem`` : autorité du serveur visé, épinglée. Le nom du serveur se vérifie sur son CN, pas sur l'adresse."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.load_verify_locations(cadata=ac_pem)
    c.load_cert_chain(certificat, cle)
    return c


class _Lien:
    """Une connexion MQTT. ``juger_serveur`` lève si le certificat du serveur n'est pas celui attendu : rien n'est alors lu ni publié."""

    def __init__(self, service: _Service, nom: str, cn: str, adresse: Adresse, tls: ssl.SSLContext, abonnements: list[str],
                 testament: str | None = None, juger_serveur: Callable[[str], None] | None = None, traduire: Callable[[str], str] = str):
        """``traduire`` : de notre sujet à celui du serveur."""
        self._traduire = traduire
        self.nom, self.connecte, self.en_cours = nom, False, dict[int, int]()
        self._service, self._adresse, self._abonnements, self._juger = service, adresse, abonnements, juger_serveur
        self.client = c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cn, protocol=mqtt.MQTTv5, manual_ack=True)
        c.tls_set_context(tls)
        c.reconnect_delay_set(1 + 2 * random.random(), 60)
        c.max_queued_messages_set(4 * EN_COURS)
        if testament:
            c.will_set(testament, b"0", qos=1, retain=True)
        c.on_socket_open = self._socket_ouvert
        c.on_connect, c.on_disconnect, c.on_message, c.on_publish = self._connexion, self._perte, self._message, self._accuse

    def ouvrir(self) -> None:
        duree = Properties(PacketTypes.CONNECT)
        duree.SessionExpiryInterval = SESSION
        self.client.connect_async(*self._adresse, keepalive=30, clean_start=False, properties=duree)
        self.client.loop_start()

    def fermer(self) -> None:
        # Sans ce code, un arrêt propre annule le testament : la présence retenue resterait à « là » pour toujours.
        self.client.disconnect(ReasonCode(PacketTypes.DISCONNECT, identifier=0x04))
        self.client.loop_stop()

    def publier(self, sujet: str, texte: str | bytes, retenu: bool = False) -> int:
        return self.client.publish(self._traduire(sujet), texte, qos=1, retain=retenu).mid

    def _socket_ouvert(self, _c: Any, _u: Any, prise: Any) -> None:
        """TLS est établi, CONNECT n'est pas encore parti : un serveur au mauvais nom n'apprend même pas qui se connecte."""
        if self._juger:
            try:
                self._juger(ssl.DER_cert_to_PEM_cert(prise.getpeercert(True)))
            except ErreurFederation as refus:
                journal.error("%s : serveur refusé (%s)", self.nom, refus.code)
                prise.close()
                raise ConnectionAbortedError("serveur refusé") from refus         # paho réessaiera, avec son délai

    # --- fil réseau de paho : ne fait que transmettre ----------------------------------------------------------------------------
    def _connexion(self, client: mqtt.Client, _u: Any, _f: Any, raison: Any, _p: Any) -> None:
        if raison.is_failure:
            journal.warning("%s : connexion refusée (%s)", self.nom, raison)
            return
        for sujet in self._abonnements:
            client.subscribe(sujet, qos=1)
        self._service.file.put(("connexion", self, None))

    def _perte(self, _c: Any, _u: Any, _f: Any, _r: Any, _p: Any) -> None:
        self._service.file.put(("perte", self, None))

    def _message(self, _c: Any, _u: Any, m: mqtt.MQTTMessage) -> None:
        self._service.file.put(("message", self, m))

    def _accuse(self, _c: Any, _u: Any, mid: int, raison: Any, _p: Any) -> None:
        self._service.file.put(("accuse", self, (mid, raison.value)))


class _Service:
    def __init__(self, etat: Etat, horloge: Callable[[], datetime]):
        self.file: queue.Queue[tuple[str, _Lien | None, Any]] = queue.Queue()
        self._etat, self._horloge, self._liens = etat, horloge, list[_Lien]()
        self._partage: Path | None = None
        self._deposee: Any = None                  # ``Vigueur`` du dernier dépôt
        self._fil = threading.Thread(target=self._travailler, name=type(self).__name__, daemon=True)
        self._arret = threading.Event()
        self._attente: dict[int, tuple[_Lien, str, float, int]] = {}     # numéro -> lien, sujet, prochain envoi, essais
        self._pas = self._tours = self._lu = 0              # ``_lu`` : tout ce qui précède est parti, ou attend un membre absent

    def demarrer(self) -> None:
        self._fil.start()
        threading.Thread(target=self._minuter, name="minuterie", daemon=True).start()
        for lien in self._liens:
            lien.ouvrir()

    def arreter(self) -> None:
        self._arret.set()
        self.file.put(("arret", None, None))
        self._fil.join(10)
        for lien in self._liens:
            lien.fermer()

    def _minuter(self) -> None:
        while not self._arret.wait(PAS):
            self.file.put(("pas", None, None))

    def _travailler(self) -> None:
        while True:
            genre, lien, valeur = self.file.get()
            if genre == "arret":
                return
            try:
                self._evenement(genre, lien, valeur)
                self._vider()
            except Exception:                      # un texte piégé ne doit pas arrêter la passerelle de toutes les zones
                journal.exception("événement %s non traité", genre)

    def _evenement(self, genre: str, lien: _Lien | None, valeur: Any) -> None:
        if genre == "pas":
            self._pas += 1
            self._battement(self._horloge())
            if any(a[2] <= time.monotonic() for a in self._attente.values()):
                self._lu = 0
            if self._pas % max(1, round(TOUR / PAS)):
                return
            self._tours += 1
            self._lu = 0
            self._attente = {n: a for n, a in self._attente.items() if a[2] > time.monotonic() - 2 * TOUR}      # pris ou expirés
            self._tour(self._horloge(), self._tours % (LISTES // TOUR) == 0)
        elif genre == "connexion":
            lien.connecte, self._lu = True, 0
            self._connexion(lien, self._horloge())
        elif genre == "perte":
            lien.connecte, self._lu = False, 0
            self._renvoyer(lambda a: a[0] is lien)
            lien.en_cours.clear()                  # repartiront, peut-être par un autre chemin ; l'anti-rejeu écarte les doubles
            self._perte(lien)
        elif genre == "accuse":
            mid, raison = valeur
            numero = lien.en_cours.pop(mid, None)
            if numero is None:
                return
            if raison == _SANS_LECTEUR:            # annoncé présent, mais il n'écoute pas encore
                if a := self._attente.get(numero):
                    self._attente[numero] = (*a[:2], time.monotonic() + PAS, a[3])
            elif raison < 0x80 and numero in self._attente:
                pass                               # le serveur l'a en mémoire ; seul ``pris`` prouve qu'il est écrit
            elif raison < 0x80:
                self._etat.envoye(numero)
            else:
                journal.error("%s : envoi refusé par le serveur (0x%02x)", lien.nom, raison)
        else:
            self._message(lien, valeur)

    def _message(self, lien: _Lien, m: mqtt.MQTTMessage) -> None:
        try:
            if len(m.payload) <= MAX_REMISE:
                self._lire(lien, m.topic, m.payload.decode("utf-8", "replace"), self._horloge())
        except sqlite3.Error:
            journal.exception("base illisible ou disque plein : message laissé au serveur")
            return
        except Exception:
            lien.client.ack(m.mid, m.qos)          # il échouerait de la même façon à chaque retour
            raise
        lien.client.ack(m.mid, m.qos)

    def _vider(self) -> None:
        """File de sortie, dans l'ordre. Ce qui ne peut pas partir maintenant reste sur le disque jusqu'à sa date de fin."""
        if self._etat.reprise.active:              # file d'avant la restauration : elle attend les documents relus
            return
        partis, maintenant = {n for lien in self._liens for n in lien.en_cours.values()}, self._horloge()
        while len(partis) < EN_COURS and (sorties := self._etat.a_envoyer(maintenant, EN_COURS - len(partis), self._lu)):
            for s in sorties:
                self._lu = s.numero
                _, _, quand, essais = self._attente.get(s.numero, (None, "", 0.0, 0))
                if s.numero not in partis and quand <= time.monotonic() and (chemin := self._chemin(s, maintenant)):
                    lien, sujet, texte = chemin
                    if s.cle and self._dit_pris(sujet):
                        delai = min(RENVOI * 2 ** essais, RENVOI_MAX) * random.uniform(1, 1.5)
                        self._attente[s.numero] = (lien, sujet, time.monotonic() + delai, essais + 1)
                    else:
                        self._attente.pop(s.numero, None)
                    lien.en_cours[lien.publier(sujet, texte)] = s.numero
                    partis.add(s.numero)

    def _renvoyer(self, lesquels: Callable[[tuple[_Lien, str, float, int]], bool]) -> None:
        """Le destinataire est revenu, ou le chemin a changé : ce qui n'est pas ``pris`` repart tout de suite, par lots de ``EN_COURS``."""
        self._attente = {n: (*a[:2], 0.0, a[3]) if lesquels(a) else a for n, a in self._attente.items()}
        self._lu = 0

    def _deposer(self, vigueur: Any, moi: str, maintenant: datetime, autorites: bool = True) -> None:
        """Dépose à chaque document accepté, et chaque minute : ``vigueur`` est relue dans les deux cas."""
        if self._partage is None or self._deposee is vigueur or self._etat.reprise.active:      # rien d'ancien chez ceux qui lisent ce dépôt
            return
        self._deposee = vigueur
        try:
            deposer(self._partage, self._etat, moi.partition("/")[0], vigueur.confiance, maintenant, autorites)
        except OSError as exc:
            journal.error("%s : dépôt impossible (%s) ; ce qui s'en sert ne saura plus rien de neuf", self._partage, exc.strerror)

    def _rester_ferme(self, attend: str) -> None:
        """Au premier battement, puis à chaque échange de listes."""
        if self._pas % max(1, round(LISTES / PAS)) == 1:
            journal.error("reprise après restauration : toujours fermé, attend %s", attend or "un instant de calme")

    def _dit_pris(self, sujet: str) -> bool:
        raise NotImplementedError

    def _tour(self, maintenant: datetime, listes: bool) -> None:
        raise NotImplementedError

    def _battement(self, maintenant: datetime) -> None:
        """Toutes les ``PAS`` secondes."""

    def _connexion(self, lien: _Lien, maintenant: datetime) -> None:
        raise NotImplementedError

    def _perte(self, lien: _Lien) -> None:
        pass

    def _lire(self, lien: _Lien, sujet: str, texte: str, maintenant: datetime) -> None:
        raise NotImplementedError

    def _chemin(self, s: Sortie, maintenant: datetime) -> tuple[_Lien, str, str] | None:
        raise NotImplementedError


class ServicePasserelle(_Service):
    """La passerelle, cliente de son propre serveur MQTT."""

    def __init__(self, passerelle: Passerelle, etat: Etat, adresse: Adresse, tls: ssl.SSLContext, horloge: Callable[[], datetime] = maintenant_utc,
                 locale: Confiance | None = None, voisines: Mapping[str, tuple[Adresse, ssl.SSLContext]] | None = None, partage: Path | None = None,
                 listes: Path | None = None):
        """``partage`` : fichier où déposer les documents signés pour le service d'inscription. ``listes`` : dossier où poser la liste des liens, pour ``entree``. ``voisines`` : par nom qualifié, celles chez qui cette passerelle se connecte, comme un membre ordinaire. Il suffit que l'une des deux
        appelle l'autre : le lien sert dans les deux sens. ``locale`` : pour juger leurs certificats."""
        super().__init__(etat, horloge)
        self._p, self._presents = passerelle, dict[str, bool]()           # présent -> dit ``pris``
        self._partage, self._listes = partage, listes
        cn = passerelle.nom.partition("/")[2]
        self._lien = _Lien(self, passerelle.nom, nom_de_service(cn), adresse, tls, [f"{MONTEE}+", f"{PRESENCE}+"], traduire=self._vers_le_serveur)
        self._cn, self._vers = cn, dict[str, _Lien]()
        for nom, (ou, contexte) in (voisines or {}).items():
            voisine = lire_cn(nom.partition("/")[2], (Type.PASSERELLE,)).cn
            membre = passerelle.table.ligne(voisine)
            # Une configuration signée a pu la retirer depuis : le lien reste alors sans effet, au lieu d'empêcher le démarrage.
            if locale is None or (membre is None or membre.nom != nom) and passerelle.configuration is None:
                raise ErreurFederation("champ_invalide", f"{nom} : pas une passerelle voisine inscrite")
            self._vers[voisine] = _Lien(self, voisine, cn, ou, contexte, [DESCENTE + cn], PRESENCE + cn, _juge(locale, nom, horloge))
        self._liens += [self._lien, *self._vers.values()]
        self._table, self._annonces = passerelle.table, dict[str, str]()          # CN -> dernière présence lue, même d'un non-inscrit

    def _vers_le_serveur(self, sujet: str) -> str:
        """Partout ailleurs, un téléphone est désigné par son CN, comme les autres membres."""
        i = self._p.table.ligne(sujet.removeprefix(DESCENTE))
        return DESCENTE + nom_de_telephone(i.cn, (i.groupe or "").partition("/")[2]) if i and i.type is Type.TELEPHONE else sujet

    def _du_serveur(self, sujet: str) -> str | None:
        """Le même sujet, avec le CN. ``None`` : un téléphone hors de son écoute, ou un nom de l'écoute des téléphones qui n'est pas celui du téléphone
        inscrit, dans son groupe et dans l'organisation de cette passerelle."""
        debut = PRESENCE if sujet.startswith(PRESENCE) else MONTEE
        nom = sujet.removeprefix(debut)
        if "=" not in nom:
            return None if not nom or nom.startswith(f"{Type.TELEPHONE.value}-") else sujet
        if (lu := lire_telephone(nom)) is None:
            return None
        cn, groupe = lu
        i, moi = self._p.table.ligne(cn), self._p.nom.partition("/")[0]
        return debut + cn if i is None or (i.nom, i.groupe) == (f"{moi}/{cn}", f"{moi}/{groupe}") else None

    def _inscrit(self, cn: str) -> bool:
        return self._p.table.ligne(cn) is not None

    def _route(self, cn: str) -> tuple[_Lien, str] | None:
        """Le lien ouvert vers une voisine, sinon notre propre serveur si le membre y est présent."""
        lien = self._vers.get(cn)
        if not self._inscrit(cn):
            return None                            # retiré ou suspendu : ce qui était en file attend, puis expire
        if lien and lien.connecte:
            return lien, MONTEE + self._cn
        return (self._lien, DESCENTE + cn) if self._lien.connecte and cn in self._presents else None

    def _publier(self, envois: list[tuple[str, str]] | tuple[tuple[str, str], ...]) -> None:
        for sujet, texte in envois:
            if route := self._route(sujet.removeprefix(DESCENTE)):       # un absent reçoit tout au prochain échange de listes
                route[0].publier(route[1], texte)

    def _connexion(self, lien: _Lien, maintenant: datetime) -> None:
        if lien is self._lien:
            self._p.coupure(maintenant)
        else:
            lien.publier(PRESENCE + self._cn, PRESENT_PRIS, retenu=True)
            if self._inscrit(lien.nom):
                self._publier(self._p.accueillir(lien.nom, maintenant))
                self._arrive(lien.nom)

    def _perte(self, lien: _Lien) -> None:
        perdus = [lien.nom]
        if lien is self._lien:
            perdus = [*self._presents]
            self._annonces.clear()
            self._presents.clear()                 # les présences retenues reviennent avec l'abonnement
        self._partis(perdus)

    def _battement(self, maintenant: datetime) -> None:
        """Dépose à chaque document accepté, et chaque minute : ``vigueur`` est relue dans les deux cas."""
        if self._etat.reprise.active:
            if not self._p.reprendre(self._voisins()):
                return self._rester_ferme(self._p.attend(self._voisins()))
            self._lu = 0
        if self._deposee is not self._p.vigueur and self._listes and self._p.configuration and (liste := self._p.configuration.liste_des_liens):
            try:
                ecrire(self._listes / REVOQUES, liste)
            except OSError as exc:
                journal.error("%s : liste des liens non posée (%s)", self._listes, exc.strerror)
        if self._partage is None:
            self._deposee = self._p.vigueur
        self._deposer(self._p.vigueur, self._p.nom, maintenant)

    def _voisins(self) -> set[str]:
        """Membres joints qui gardent des documents."""
        return {cn for cn in {*self._presents, *(cn for cn, lien in self._vers.items() if lien.connecte)}
                if (i := self._p.table.ligne(cn)) and i.type is not Type.TELEPHONE}

    def _arrive(self, cn: str) -> None:
        self._p.presences.arrive(self._p.table.membre(cn))
        self._publier(self._p.annoncer())

    def _partis(self, cns: list[str]) -> None:
        """Deux passerelles qui s'appellent mutuellement ont deux liens : la voisine n'est partie qu'une fois les deux perdus."""
        for cn in cns:
            if self._route(cn) is None:
                self._p.presences.parti(cn)
                self._etat.reprise.perdre(cn)
        self._publier(self._p.annoncer())

    def _tour(self, maintenant: datetime, listes: bool) -> None:
        self._p.rafraichir(maintenant)
        if not self._etat.reprise.active:
            self._publier(self._p.arbitrer(maintenant))
        for cn in filter(self._inscrit, {*self._presents, *self._vers}) if listes else ():
            self._publier(self._p.accueillir(cn, maintenant))
        self._publier(self._p.annoncer())

    def _lire(self, lien: _Lien, sujet: str, texte: str, maintenant: datetime) -> None:
        if lien is self._lien:
            if (traduit := self._du_serveur(sujet)) is None:
                journal.info("%s : nom refusé sur cette écoute", sujet)
                return
            sujet = traduit
        self._traiter(lien, sujet, texte, maintenant)

    def _traiter(self, lien: _Lien, sujet: str, texte: str, maintenant: datetime) -> None:
        """``sujet`` : avec le CN de son auteur."""
        if sujet.startswith(PRESENCE):
            cn = sujet.removeprefix(PRESENCE)
            self._annonces[cn] = texte
            if texte not in (PRESENT, PRESENT_PRIS):
                self._presents.pop(cn, None)
                self._partis([cn])
            elif cn not in self._presents:
                try:
                    envois = self._p.accueillir(cn, maintenant)
                except ErreurFederation:
                    return                         # certificat de lien valable, mais plus dans la table des membres
                # Un téléphone l'annonce lui-même ; un connecteur ou une passerelle le dit toujours.
                self._presents[cn] = texte == PRESENT_PRIS or self._p.table.membre(cn).type is not Type.TELEPHONE
                self._renvoyer(lambda a: a[1] == DESCENTE + cn)
                self._publier(envois)
                if cn in self._voisins() and self._etat.reprise.active:
                    self._publier([(DESCENTE + cn, LISTE_DEMANDEE)])      # il est resté relié pendant notre arrêt : il ne la redirait que plus tard
                self._arrive(cn)
            return
        cn = sujet.removeprefix(MONTEE) if lien is self._lien else lien.nom
        r = self._p.traiter(cn, texte, maintenant)
        if r.code:
            journal.info("refus %s pour %s", r.code, cn)
        parle = r.pris and (cn in self._vers or self._presents.get(cn))
        self._publier([*([r.avis] if r.avis else []), *r.envois, *([r.pris] if parle else []), *self._p.annoncer()])
        if self._p.table is not self._table:
            self._nouvelle_table(maintenant)

    def _nouvelle_table(self, maintenant: datetime) -> None:
        """Configuration appliquée en marche. Un membre retiré ou suspendu n'est plus servi ; un nouveau l'est tout de suite s'il est déjà relié."""
        avant, self._table = self._table, self._p.table
        for cn in {*self._presents, *self._vers}:
            if not self._inscrit(cn):
                self._presents.pop(cn, None)
                self._p.presences.parti(cn)
            elif avant.ligne(cn) != self._table.ligne(cn) and self._route(cn):      # d'autres zones : il ne voit plus les mêmes documents
                self._publier(self._p.accueillir(cn, maintenant))
                self._arrive(cn)
        for cn, texte in [*self._annonces.items()]:
            if cn not in self._presents:
                self._traiter(self._lien, PRESENCE + cn, texte, maintenant)
        self._publier(self._p.annoncer())

    def _dit_pris(self, sujet: str) -> bool:
        return sujet.startswith(MONTEE) or self._presents.get(sujet.removeprefix(DESCENTE), False)

    def _chemin(self, s: Sortie, maintenant: datetime) -> tuple[_Lien, str, str] | None:
        route = self._route(s.sujet.removeprefix(DESCENTE))
        return (*route, s.texte) if route else None


def _juge(locale: Confiance, nom: str, horloge: Callable[[], datetime]) -> Callable[[str], None]:
    def juger(cert_pem: str) -> None:
        if locale.verifier_serveur(cert_pem, nom.partition("/")[0], horloge()) != nom:
            raise ErreurFederation("serveur_inattendu", "ce serveur porte le nom d'une autre passerelle")
    return juger


class ServiceConnecteur(_Service):
    """Le connecteur, client du serveur MQTT de sa zone et de chaque passerelle."""

    def __init__(self, connecteur: Connecteur, etat: Etat, locale: Confiance, zone: tuple[Adresse, ssl.SSLContext],
                 passerelles: Mapping[str, tuple[Adresse, ssl.SSLContext]], signataire_bus: SignataireMessages, prefixe: str = DEFAULT_PREFIX,
                 horloge: Callable[[], datetime] = maintenant_utc, partage: Path | None = None):
        """``signataire_bus`` : certificat du connecteur dans sa zone, celui que les hubs déclarent. ``passerelles`` : par nom qualifié. Le premier lien ouvert dans l'ordre de préférence du connecteur sert aux messages ; les documents
        vont à toutes."""
        super().__init__(etat, horloge)
        self._partage = partage
        self._c, self._cn = connecteur, connecteur.nom.partition("/")[2]
        self._bus, self._prefixe = signataire_bus, prefixe
        self._local = _Lien(self, "zone", self._cn, *zone, [f"{DEPOT}+", f"{DOCUMENTS}+"])
        self._vers = {}
        for nom in connecteur.passerelles:
            self._vers[nom] = _Lien(self, nom, self._cn, *passerelles[nom], [DESCENTE + self._cn], PRESENCE + self._cn, _juge(locale, nom, horloge))
        self._liens += [self._local, *self._vers.values()]

    def _connexion(self, lien: _Lien, maintenant: datetime) -> None:
        if lien is not self._local:
            lien.publier(PRESENCE + self._cn, PRESENT_PRIS, retenu=True)
            lien.publier(MONTEE + self._cn, self._c.saluer(lien.nom, maintenant))

    def _perte(self, lien: _Lien) -> None:
        self._c.perdre(lien.nom)

    def _tour(self, maintenant: datetime, listes: bool) -> None:
        self._c.rafraichir(maintenant)
        for lien in self._vers.values() if listes else ():
            if lien.connecte:
                lien.publier(MONTEE + self._cn, self._c.saluer(lien.nom, maintenant))
        self._suites()

    def _lire(self, lien: _Lien, sujet: str, texte: str, maintenant: datetime) -> None:
        if lien is self._local and sujet.startswith(DOCUMENTS):
            cn, code = sujet.removeprefix(DOCUMENTS), None
            for reponse in self._c.recevoir_de_la_zone(cn, texte, maintenant):
                lien.publier(*reponse)
        elif lien is self._local:
            if self._c.confirmer(sujet.removeprefix(DEPOT), texte):
                return
            code = self._c.deposer(texte, maintenant)
            reponse, cle = REFUS + sujet.removeprefix(DEPOT), cle_annoncee(texte)
            if code and code != "rejeu":           # déjà pris en charge : MQTT peut livrer deux fois
                lien.publier(reponse, l.ecrire_json({"v": 1, "code": code, **({"id": cle.rpartition("/")[2]} if cle else {})}))
            if cle and code not in PASSAGERS:
                lien.publier(reponse, ecrire_pris(cle))
        else:
            code = self._c.recevoir(lien.nom, texte, maintenant)
        if code:
            journal.info("refus %s venant de %s", code, sujet)
        self._suites()

    def _dit_pris(self, sujet: str) -> bool:
        return True                                # une passerelle, ou le hub de l'agent

    def _battement(self, maintenant: datetime) -> None:
        if self._c.en_reprise:
            jointes = [nom for nom, lien in self._vers.items() if lien.connecte]
            if self._c.reprendre(jointes, maintenant):
                self._lu = 0
            else:
                self._rester_ferme(self._c.attend(jointes, maintenant))
        self._deposer(self._c.vigueur, self._c.nom, maintenant, autorites=False)
        self._c.echoir([nom for nom, lien in self._vers.items() if lien.connecte], maintenant)
        self._suites()

    def _suites(self) -> None:
        for passerelle, texte in self._c.prendre_envois():
            if self._vers[passerelle].connecte:    # sinon, l'échange de listes à la connexion la rattrape
                self._vers[passerelle].publier(MONTEE + self._cn, texte)
        self._c.garder_alertes(self._horloge())

    def _chemin(self, s: Sortie, maintenant: datetime) -> tuple[_Lien, str, str] | None:
        if s.sujet.startswith(LOCAL):
            return (self._local, *message_de_bus(s, self._cn, self._c.zone, self._bus, self._prefixe, maintenant)) if self._local.connecte else None
        assert s.sujet == MONTANT
        lien = next((x for x in self._vers.values() if x.connecte), None)
        return (lien, MONTEE + self._cn, self._c.preparer(s, lien.nom, maintenant)) if lien else None


def message_de_bus(s: Sortie, cn: str, zone: str, signataire: SignataireMessages, prefixe: str, maintenant: datetime) -> tuple[str, str]:
    """(sujet, texte) d'un message ordinaire du bus, signé par le connecteur (§ 6). ``id`` ne change pas d'un renvoi à l'autre. L'expéditeur affiché
    est le connecteur, jamais l'auteur : son adresse peut exister aussi dans cette zone, et une réponse irait à la mauvaise machine."""
    m = json.loads(s.texte)
    ident = hashlib.sha256(s.cle.encode()).hexdigest()[:32]
    ailleurs = {**m.get("federation", {}), **({"avis": m["avis"]} if "avis" in m else {}), "cle": s.cle}
    corps = {"id": ident, "from": f"connecteur@{zone}/federation", "to": m["vers"], "text": m["texte"], "thread": m.get("fil") or ident,
             "reply_to": m.get("reponse_a"), "data": {"federation": ailleurs, "donnees": m.get("donnees")}, "sent_at": maintenant.isoformat(timespec="seconds")}
    corps["signature"] = signataire.signer(corps, maintenant=maintenant)
    return message_topic(prefixe, parse_address(m["vers"]), cn), l.ecrire_json(corps)
