"""Programme ``mqtt-agent-bus entree`` : tient à jour ce que le Mosquitto d'une passerelle laisse entrer (contrat § 5).

Il tourne sous le compte de ce Mosquitto, donc sans droit de plus : il pose les listes de révocation déposées, puis fait relire (SIGHUP) ou redémarrer (SIGTERM) ce serveur, que
systemd ou launchd relance. Un rechargement ferme la porte ; seul un redémarrage coupe une connexion déjà ouverte.

Rien n'est cru du dépôt : une liste vaut par sa signature et sa date, et l'ensemble des autorités ne peut que se réduire. Qui écrit dans le dépôt peut au pire fermer une porte.

    dépôt                 écrit par                 ici
    revoques.crl          une personne (liens)      revoques.crl
    telephones.crl        service d'inscription     telephones.crl
    ac-appareils.pem      passerelle                ac-appareils.pem, parmi celles de ac-appareils.origine.pem

``telephones.posee.crl`` : rendu au dépôt une fois la liste en service **et** les connexions d'avant coupées. Le service d'inscription ne redonne un nom qu'ensuite."""
from __future__ import annotations

import hashlib
import logging
import os
import re
import signal
import threading
import time
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import lecture as l
from . import mosquitto as mq
from .administration import remplacer
from .confiance import Confiance
from .enveloppe import TOLERANCE_HORLOGE
from .erreurs import ErreurFederation
from .etat import Etat
from .lancement import _CHEMIN, _Dossier, _champs, _exiger_base, _ouvrir, _port
from .partage import ecrire, lire
from .reseau import maintenant_utc

journal = logging.getLogger(__name__)
PAS, ECART = 5, 60                     # secondes : dépôt regardé ; entre deux redémarrages, au moins
MAX_LISTE = 16 * 1024 * 1024
ORIGINE, FERMEE, ETAT = "ac-appareils.origine.pem", "ac-fermee.pem", "entree-etat.json"
POSEE = "telephones.posee.crl"
_CRL = re.compile(r"-----BEGIN X509 CRL-----\n[A-Za-z0-9+/=\n]+-----END X509 CRL-----\n?")
_SCHEMA = {"v": l.version_1, "depot": _CHEMIN, "port": _port, "telephones": l.facultatif(_port), "final": _CHEMIN}
_SCHEMA_ZONE = {"v": l.version_1, "depot": _CHEMIN, "organisation": l.identifiant, "zone": l.identifiant, "confiance": _CHEMIN, "base": _CHEMIN, "machines": l.quelconque, "coupure": l.booleen}


def porte_fermee() -> tuple[str, str]:
    """(autorité, liste vide), dont la clé est oubliée aussitôt. Sans aucune liste, Mosquitto refuserait de démarrer ; avec celle-ci, il refuse chaque téléphone jusqu'à la première vraie."""
    cle, debut = ec.generate_private_key(ec.SECP256R1()), maintenant_utc() - timedelta(minutes=5)
    nom, fin = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "porte fermee")]), debut + timedelta(days=3650)
    cert = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(debut).not_valid_after(fin).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(cle, hashes.SHA256()))
    crl = x509.CertificateRevocationListBuilder().issuer_name(nom).last_update(debut).next_update(fin).sign(cle, hashes.SHA256())
    return tuple(x.public_bytes(serialization.Encoding.PEM).decode() for x in (cert, crl))


def lire_listes(texte: str, autorites: Iterable[x509.Certificate], maintenant: datetime) -> dict[bytes, tuple[x509.CertificateRevocationList, str]]:
    """Par autorité : sa liste la plus récente, avec son texte. Celles d'une autre autorité, expirées ou datées dans le futur ne comptent pas."""
    trouvees: dict[bytes, tuple[x509.CertificateRevocationList, str]] = {}
    for bloc in _CRL.findall(texte):
        try:
            crl = x509.load_pem_x509_crl(bloc.encode("ascii"))
            ac = next((a for a in autorites if crl.issuer == a.subject and crl.is_signature_valid(a.public_key())), None)      # type: ignore[arg-type]
        except (ValueError, TypeError):
            continue
        if ac is None or crl.next_update_utc is None or crl.next_update_utc <= maintenant or crl.last_update_utc > maintenant + TOLERANCE_HORLOGE:
            continue
        marque = ac.fingerprint(hashes.SHA256())
        if marque not in trouvees or trouvees[marque][0].last_update_utc < crl.last_update_utc:
            trouvees[marque] = crl, bloc
    return trouvees


def series(texte: str) -> set[int]:
    return {r.serial_number for bloc in _CRL.findall(texte) for r in x509.load_pem_x509_crl(bloc.encode("ascii"))}


def _certificats(pem: str) -> dict[bytes, x509.Certificate]:
    return {c.fingerprint(hashes.SHA256()): c for c in x509.load_pem_x509_certificates(pem.encode("ascii"))} if pem.strip() else {}


class Gardien:
    """Un tour toutes les ``PAS`` secondes, sous le compte de Mosquitto, dans son dossier."""

    def __init__(self, dossier: Path):
        self._ici = dossier
        self._arret, self._fil = threading.Event(), threading.Thread(target=self._suivre, name="entree", daemon=True)

    def tour(self) -> None:
        raise NotImplementedError

    def _pid(self) -> tuple[int, int] | None:
        """(processus, quand il a démarré), s'il vit."""
        chemin = self._ici / mq.PID
        try:
            pid, quand = int(chemin.read_text()), chemin.stat().st_mtime_ns
            os.kill(pid, 0)
        except (OSError, ValueError):
            return None
        return (pid, quand) if pid > 1 else None

    def _suivre(self) -> None:
        while not self._arret.is_set():
            try:
                self.tour()
            except Exception:                      # disque plein : les listes en place restent, et leur fin finit par fermer
                journal.exception("tour non fini")
            self._arret.wait(PAS)

    def demarrer(self) -> None:
        self._fil.start()

    def arreter(self) -> None:
        self._arret.set()
        self._fil.join(10)


class Entree(Gardien):
    def __init__(self, dossier: Path, c: dict[str, Any], horloge: Callable[[], datetime] = maintenant_utc):
        super().__init__(dossier)
        self._depot, self._c, self._horloge = dossier / c["depot"], c, horloge
        self._coupe, self._refus = float("-inf"), dict[str, str]()

    # --- poser ce qui est déposé ----------------------------------------------------------------------------
    def _lu(self, nom: str) -> str:
        chemin = self._ici / nom
        return chemin.read_text(encoding="utf-8") if chemin.exists() else ""

    def _depose(self, nom: str) -> str | None:
        try:
            texte, refus = lire(self._depot / nom, MAX_LISTE).decode("ascii"), ""
        except FileNotFoundError:
            return None
        except (ErreurFederation, OSError, UnicodeDecodeError) as exc:
            texte, refus = None, str(exc)
        self._dire(nom, refus)
        return texte

    def _dire(self, nom: str, refus: str) -> None:
        """Une fois par défaut, pas toutes les cinq secondes."""
        if refus and refus != self._refus.get(nom):
            journal.error("%s : %s", self._depot / nom, refus)
        self._refus[nom] = refus

    def _poser(self, nom: str, texte: str) -> bool:
        if texte == self._lu(nom):
            return False
        remplacer(self._ici / nom, texte)
        journal.info("%s : posé", self._ici / nom)
        return True

    def _poser_liste(self, nom: str, autorites: str, maintenant: datetime) -> bool:
        depose = self._depose(nom)
        if depose is None:
            return False
        acs, place = [*_certificats(self._lu(autorites)).values()], self._lu(nom)
        neuves = lire_listes(depose, acs, maintenant)
        if not neuves:
            self._dire(nom, "aucune liste en cours de validité signée par une autorité de cette écoute ; l'ancienne reste")
            return False
        reunies = {**lire_listes(place, acs, maintenant)}
        for marque, (crl, bloc) in neuves.items():
            if marque not in reunies or reunies[marque][0].last_update_utc < crl.last_update_utc:
                reunies[marque] = crl, bloc
        return self._poser(nom, "".join(bloc for _, (_, bloc) in sorted(reunies.items())))

    def _poser_autorites(self) -> bool:
        depose = self._depose(mq.AC_APPAREILS)
        if depose is None:
            return False
        try:
            voulues = _certificats(depose)
        except ValueError:
            self._dire(mq.AC_APPAREILS, "illisible ; les autorités en place restent")
            return False
        origine = _certificats(self._lu(ORIGINE))
        if not voulues.keys() <= origine.keys():
            self._dire(mq.AC_APPAREILS, "une autorité absente au moment de « preparer » : ce dossier est à préparer de nouveau. Les autres comptent")
        restent = [c.public_bytes(serialization.Encoding.PEM).decode() for marque, c in origine.items() if marque in voulues]
        return self._poser(mq.AC_APPAREILS, "".join(restent) or self._lu(FERMEE))

    # --- le faire savoir au serveur --------------------------------------------------------------------------
    def _fichiers(self) -> list[Path]:
        return [p for nom in (mq.CONF, mq.AC_APPAREILS, mq.REVOQUES, mq.TELEPHONES) if (p := self._ici / nom).exists()]

    def _present(self) -> dict[str, Any]:
        """Ce qui demande un redémarrage : autorités, réglages, et chaque numéro révoqué."""
        return {"v": 1, "sommes": {nom: hashlib.sha256(self._lu(nom).encode()).hexdigest() for nom in (mq.CONF, mq.AC_APPAREILS)},
                "series": sorted(f"{s:x}" for nom in (mq.REVOQUES, mq.TELEPHONES) for s in series(self._lu(nom)))}

    def _a_couper(self, present: dict[str, Any]) -> bool:
        try:
            etat = l.lire_objet(self._lu(ETAT), MAX_LISTE)
            return etat["sommes"] != present["sommes"] or not set(present["series"]) <= set(etat["series"])
        except (ErreurFederation, KeyError, TypeError):
            return True

    def tour(self) -> None:
        maintenant = self._horloge()
        change = self._poser_liste(mq.REVOQUES, "ac.pem", maintenant)
        if self._c["telephones"] is not None:
            change = self._poser_liste(mq.TELEPHONES, ORIGINE, maintenant) or change
            change = self._poser_autorites() or change
        if self._lu(mq.REVOQUES) and mq.REVOQUES not in self._lu(mq.CONF):
            # Première liste des liens : le serveur ne la lisait pas encore.
            change = self._poser(mq.CONF, mq.configuration(self._c["port"], self._c["final"], True, self._c["telephones"])) or change
        serveur, present = self._pid(), self._present()
        if serveur is None:
            return                                 # il lira tout à son démarrage
        pid, demarre = serveur
        if self._a_couper(present):
            if demarre <= max(p.stat().st_mtime_ns for p in self._fichiers()):
                if change:
                    os.kill(pid, signal.SIGHUP)    # la porte se ferme tout de suite, même si le redémarrage attend
                if time.monotonic() - self._coupe >= ECART:
                    self._coupe = time.monotonic()
                    journal.warning("Mosquitto redémarre, pour couper les connexions d'avant cette révocation")
                    os.kill(pid, signal.SIGTERM)
                return                             # au tour suivant, le nouveau processus dira que c'est fait
            remplacer(self._ici / ETAT, l.ecrire_json(present))
        elif change:
            os.kill(pid, signal.SIGHUP)
        if self._c["telephones"] is not None and (posee := self._lu(mq.TELEPHONES)) != self._posee():
            ecrire(self._depot / POSEE, posee)

    def _posee(self) -> str | None:
        try:
            return lire(self._depot / POSEE, MAX_LISTE).decode("ascii")
        except (OSError, ErreurFederation, UnicodeDecodeError):
            return None


def preparer(fichier: Path, essai: bool = False) -> Gardien:
    """Le fichier du serveur d'une zone nomme cette zone ; celui d'une passerelle, ses ports."""
    d = _Dossier(fichier.absolute().parent)
    lu = l.lire_objet(d.lire(fichier.name), 65536)
    if "zone" in lu:
        return _de_zone(d, _champs(lu, _SCHEMA_ZONE, str(fichier)), essai)
    c = _champs(lu, _SCHEMA, str(fichier))
    for nom in (mq.CONF, "ac.pem", *((mq.AC_APPAREILS, ORIGINE, FERMEE, mq.TELEPHONES) if c["telephones"] is not None else ())):
        d.lire(nom)
    if not essai and not d.chemin(c["depot"]).is_dir():
        raise ErreurFederation("fichier_illisible", f"{d.chemin(c['depot'])} : dossier de dépôt absent")
    return Entree(d.chemin("."), c)


def _de_zone(d: _Dossier, c: dict[str, Any], essai: bool) -> Gardien:
    from . import entree_zone as ez

    for nom in (mq.CONF, "acl", ez.ACL_ORIGINE, c["confiance"]):
        d.lire(nom)
    c["machines"] = ez.groupes(c["machines"], "machines")
    _exiger_base(d, c)
    locale = Confiance.charger(d.chemin(c["confiance"]))
    locale.exiger_gestion(c["organisation"], c["zone"])
    return ez.EntreeZone(d.chemin("."), c, locale, Etat(":memory:") if essai else _ouvrir(d.chemin(c["base"])))
