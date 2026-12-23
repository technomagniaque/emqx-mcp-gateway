"""Service HTTPS de l'inscription (§ 7) : quatre routes, et rien d'exposé d'autre.

Il est joint depuis Internet par des inconnus : chaque connexion a une durée **totale** bornée, leur nombre est limité, le
débit aussi, et rien du corps d'une requête n'entre au journal.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import socketserver
import ssl
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ..federation import lecture as l
from ..federation.erreurs import ErreurFederation
from .service import MAX_REQUETE, Inscription, erreur_publique

_journal = logging.getLogger(__name__)
SANS_CERTIFICAT = "le renouvellement demande le certificat actuel de l'appareil"
STATUTS = {"invitation_inconnue": 404, "preuve_invalide": 403, "attestation_refusee": 403, "appareil_revoque": 403,
           "demande_refusee": 403, "identifiant_suspendu": 403, "aucun_identifiant_libre": 409, "trop_de_demandes": 429}
_LONGUEUR_RE = re.compile(r"[0-9]{1,9}")
_REPIT_S = 1.0                    # pour que l'appareil lise la réponse avant la fermeture


def contexte_tls(cert: str | Path, cle: str | Path, ac_appareils_pem: str) -> ssl.SSLContext:
    """TLS 1.3 seulement. Le certificat client est facultatif, mais s'il est présenté, il vient de cette autorité.
    L'échange hybride X25519MLKEM768 est celui qu'OpenSSL 3.5 propose d'office."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.num_tickets = 0             # pas de reprise de session : le certificat client est revu à chaque connexion
    c.load_cert_chain(cert, cle)
    c.verify_mode = ssl.CERT_OPTIONAL
    c.load_verify_locations(cadata=ac_appareils_pem)
    return c


def origine(adresse: str) -> str:
    """Un abonné IPv6 dispose de tout un /64 : c'est lui que l'on compte. IPv4 écrite en IPv6 : la même adresse."""
    ip = ipaddress.ip_address(adresse.partition("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is None:
            return str(ipaddress.ip_network((ip, 64), strict=False))
        ip = ip.ipv4_mapped
    return str(ip)


class Limite:
    """Seaux à jetons : un par origine, un pour tous. Ils se remplissent en ``periode`` secondes."""

    def __init__(self, par_adresse: int = 30, globale: int = 300, periode: float = 60,
                 temps: Callable[[], float] = time.monotonic, max_adresses: int = 10000):
        self._par_adresse, self._globale, self._periode, self._temps = par_adresse, globale, periode, temps
        self._max = max_adresses
        self._seaux: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._commun = (float(globale), temps())
        self._verrou = threading.Lock()

    def __len__(self) -> int:
        return len(self._seaux)

    def permet(self, adresse: str) -> bool:
        cle = origine(adresse)
        with self._verrou:
            t = self._temps()
            sien = self._remplir(self._seaux.get(cle, (float(self._par_adresse), t)), self._par_adresse, t)
            commun = self._remplir(self._commun, self._globale, t)
            if sien < 1 or commun < 1:
                return False       # rien n'est retiré : une adresse refusée n'use pas la limite des autres
            self._commun = commun - 1, t
            self._seaux[cle] = sien - 1, t
            self._seaux.move_to_end(cle)
            if len(self._seaux) > self._max:
                self._seaux.popitem(last=False)
            return True

    def _remplir(self, seau: tuple[float, float], taille: int, t: float) -> float:
        return min(float(taille), seau[0] + (t - seau[1]) * taille / self._periode)


class Serveur(ThreadingHTTPServer):
    """``delai`` : durée totale d'une connexion, négociation TLS comprise. ``connexions`` : nombre en même temps, dont un
    quart au plus pour une même origine."""

    daemon_threads = True
    block_on_close = False
    request_queue_size = 64

    def __init__(self, adresse: tuple[str, int], service: Inscription, tls: ssl.SSLContext, *,
                 horloge: Callable[[], datetime] = lambda: datetime.now(timezone.utc), limite: Limite | None = None,
                 delai: float = 20.0, connexions: int = 64):
        self.service, self.horloge, self.limite = service, horloge, Limite() if limite is None else limite
        self._tls, self._delai, self._max = tls, delai, connexions
        self._ouvertes: Counter[str] = Counter()
        self._verrou = threading.Lock()
        self.address_family = socket.AF_INET6 if ":" in adresse[0] else socket.AF_INET
        super().__init__(adresse, _Requete)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)       # « :: » écoute aussi en IPv4
        socketserver.TCPServer.server_bind(self)       # sans la recherche DNS inverse de HTTPServer

    def process_request(self, request: Any, client_address: Any) -> None:
        cle = origine(client_address[0])
        with self._verrou:
            admise = self._ouvertes.total() < self._max and self._ouvertes[cle] < max(1, self._max // 4)
            if admise:
                self._ouvertes[cle] += 1
        if not admise:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._liberer(cle)     # aucun fil n'a démarré
            raise

    def _liberer(self, cle: str) -> None:
        with self._verrou:
            self._ouvertes[cle] -= 1
            if not self._ouvertes[cle]:
                del self._ouvertes[cle]

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        # Un délai par lecture laisserait un client tenir la place en envoyant un octet de temps en temps.
        temoin = request.dup()
        minuterie = threading.Timer(self._delai, _couper, [temoin])
        minuterie.daemon = True
        minuterie.start()
        try:
            request = self._tls.wrap_socket(request, server_side=True)
            self.finish_request(request, client_address)
        except OSError as exc:     # dont ssl.SSLError : client absent, ancien TLS, certificat d'une autre autorité
            _journal.debug("connexion de %s abandonnée : %s", client_address[0], type(exc).__name__)
        except Exception:
            _journal.exception("connexion interrompue")
        finally:
            minuterie.cancel()
            self.shutdown_request(request)
            temoin.close()
            self._liberer(origine(client_address[0]))


def _couper(prise: socket.socket) -> None:
    try:
        prise.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass                       # déjà fermée


class _Requete(BaseHTTPRequestHandler):
    server: Serveur
    server_version, sys_version = "inscription", ""

    def do_POST(self) -> None:
        adresse, maintenant = self.client_address[0], self.server.horloge()
        service = self.server.service
        routes: dict[str, Callable[[bytes], dict[str, Any]]] = {
            "/v1/invitation/creer": lambda b: service.inviter(b, maintenant),
            "/v1/invitation/ouvrir": lambda b: service.ouvrir(b, maintenant),
            "/v1/invitation/inscrire": lambda b: service.inscrire(b, maintenant),
            "/v1/renouveler": lambda b: service.renouveler(self._certificat(), b, maintenant)}
        if not self.server.limite.permet(adresse):
            _journal.warning("trop de demandes de %s", adresse)
            self._refuser(429, "trop_de_demandes", "trop de demandes ; réessayer dans une minute")
            return
        route = routes.get(self.path)
        if route is None:
            self._refuser(404, "requete_invalide", "adresse inconnue")
            return
        corps = self._lire_corps()
        if corps is None:
            return
        try:
            self._repondre(200, route(corps))
        except ErreurFederation as exc:
            publique = erreur_publique(exc)
            # Une preuve fausse est peut-être quelqu'un qui essaie des codes.
            niveau = logging.WARNING if exc.code == "preuve_invalide" else logging.INFO
            _journal.log(niveau, "%s refusé à %s : %s", self.path, adresse, exc.code)
            self._repondre(STATUTS.get(publique["erreur"], 400), publique)
        except OSError:
            raise                  # le client est parti
        except Exception:
            _journal.exception("panne pendant %s", self.path)
            self._refuser(500, "erreur_interne", "le service a rencontré une erreur ; réessayer plus tard")

    def _certificat(self) -> str:
        der = self.connection.getpeercert(binary_form=True)       # type: ignore[attr-defined]
        if not der:
            raise ErreurFederation("appareil_revoque", SANS_CERTIFICAT)
        return ssl.DER_cert_to_PEM_cert(der)

    def _lire_corps(self) -> bytes | None:
        """``None`` après un refus déjà envoyé. Une page web ne parle jamais à ce service : « Origin » est refusé."""
        longueurs = self.headers.get_all("Content-Length", [])
        if (self.headers.get_content_type() != "application/json" or "Origin" in self.headers
                or "Transfer-Encoding" in self.headers or len(longueurs) != 1 or not _LONGUEUR_RE.fullmatch(longueurs[0])):
            self._refuser(400, "requete_invalide", "requête HTTP inattendue")
            return None
        longueur = int(longueurs[0])
        if longueur > MAX_REQUETE:
            self._refuser(413, "requete_invalide", "requête trop longue")
            return None
        corps = self.rfile.read(longueur)
        if len(corps) != longueur:
            raise ConnectionError("corps incomplet")
        return corps

    def _refuser(self, statut: int, code: str, message: str) -> None:
        self._repondre(statut, {"erreur": code, "message": message})

    def _repondre(self, statut: int, objet: dict[str, Any]) -> None:
        corps = l.ecrire_json(objet).encode("utf-8")
        self.request_version = self.protocol_version      # une ligne illisible passe pour du HTTP/0.9, sans en-têtes
        self.send_response(statut)
        for nom, valeur in (("Content-Type", "application/json"), ("Content-Length", str(len(corps))),
                            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Connection", "close")):
            self.send_header(nom, valeur)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(corps)
        self._vider()

    def _vider(self) -> None:
        """Fermer avec des octets non lus couperait la connexion avant que le client ait lu la réponse."""
        self.close_connection = True
        self.connection.settimeout(_REPIT_S)
        try:
            for _ in range(8):
                if not self.connection.recv(16384):
                    return
        except OSError:
            pass

    def _methode(self) -> None:
        self._refuser(405, "requete_invalide", "seul POST est admis")

    do_GET = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _methode

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Requête illisible pour ``http.server`` : même forme de réponse, sans rien répéter de ce qui a été reçu."""
        self._refuser(405 if code == 501 else 400, "requete_invalide", "requête HTTP inattendue")

    def log_message(self, format: str, *args: Any) -> None:
        """Le journal de ``http.server`` recopie la ligne reçue : chaque issue est journalisée plus haut, sans elle."""
