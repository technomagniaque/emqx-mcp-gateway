"""Fichier local d'une passerelle ou d'un connecteur, et le service qui en sort. Rien n'est ouvert avant que tout soit jugé.

Passerelle :

    {"v": 1, "organisation": "organisation-a", "confiance": "confiance.json", "base": "/var/lib/…/passerelle.db",
     "identite": {"certificat": "…", "cle": "…"},
     "serveur": {"hote": "::1", "port": 8883, "ac": "…", "certificat": "…", "cle": "…"},
     "membres": [{"nom": "organisation-a/connecteur-zone-a", "zones": ["zone-a"], "groupe": null, "par": null}],
     "gestion": [], "voisines": [{"nom": "organisation-b/passerelle-2", "hote": "…", "port": 8883, "ac": "…", "certificat": "…", "cle": "…"}],
     "inscription": null, "listes": null}

``inscription`` : fichier où déposer ses documents signés pour le service d'inscription de cette machine (``partage.py``), ``null`` sans ce service.
``listes`` : dossier commun où poser, pour ``entree``, la liste des liens reçue dans sa configuration signée, ``null`` sans ce programme.

Connecteur : ``zone`` (serveur MQTT de la zone, même forme que ``serveur``) et ``passerelles`` (même forme que ``voisines``, par ordre de préférence)
remplacent ``serveur``, ``membres``, ``gestion``, ``voisines``, ``inscription`` et ``listes`` ; s'y ajoutent ``prefixe`` et les réglages de la zone, avec leur départ le plus sûr :
``avis_non_lu`` (``true`` : aux zones qui ont un accord dans les deux sens), ``avis_de_relais`` (``["administrateurs", "controleurs"]``), ``presence``
(``"accords"``). ``entree`` : où déposer ses documents signés pour le Mosquitto de la zone (``entree_zone.py``), ``null`` sans ce programme.

Signes de vie, dans le hub du principal ou d'un successeur (``MQTT_AGENT_BUS_SIGNES``) : ``organisation``, ``zone``, ``confiance``, ``base``, ``identite``
(certificat ``controleur-…`` ou ``souscontroleur-…``) et ``retour_du_principal`` (``"automatique"``).

Tous les champs sont obligatoires. Un chemin relatif part du dossier de ce fichier. ``hote`` : un nom, une adresse IPv4 ou IPv6."""
from __future__ import annotations

import fcntl
import logging
import os
import ssl
import subprocess
from pathlib import Path
from typing import Any

from cryptography import x509

from ..signature_ordres import SignataireMessages
from . import disque
from . import lecture as l
from .certificats import Signataire
from .confiance import Confiance
from .configuration import MAX_CONFIGURATION, MAX_MEMBRES, MAX_ZONES, lire_membre
from .connecteur import CONTROLEURS, Connecteur
from .erreurs import ErreurFederation
from .etat import Etat
from .membres import Type
from .liens import PREVENIR, juger_sans_autorite
from .mosquitto import nom_de_service
from .relais import Passerelle
from .signes import Signes
from .reseau import Adresse, ServiceConnecteur, ServicePasserelle, contexte_client, maintenant_utc
from .table import Table

journal = logging.getLogger("mqtt_agent_bus.federation")
MAX_LIENS = 100
_CHEMIN = l.chaine(4096)
_PAIRE = {"certificat": _CHEMIN, "cle": _CHEMIN}


def _port(valeur: Any, nom: str) -> int:
    if not 0 < l.entier_positif(valeur, nom) < 65536:
        raise ErreurFederation("champ_invalide", f"{nom} : de 1 à 65535")
    return valeur


def _choix(code: str, prevu: str) -> l.Validateur:
    """Une seule valeur est codée ; l'autre est réservée, et refusée clairement au lieu d'être ignorée."""
    def lire(valeur: Any, nom: str) -> str:
        if valeur == prevu:
            raise ErreurFederation("reglage_pas_encore_code", f"{nom} : « {prevu} » est prévu mais pas encore codé ; écrire « {code} »")
        if valeur != code:
            raise ErreurFederation("champ_invalide", f"{nom} : la seule valeur possible est « {code} »")
        return code
    return lire


_LIAISON = {"hote": l.chaine(253), "port": _port, "ac": _CHEMIN, **_PAIRE}


def _champs(valeur: Any, schema: dict[str, l.Validateur], nom: str) -> dict[str, Any]:
    """``lire_champs`` tait le nom d'un champ inconnu, qui peut venir du réseau. Ici, c'est une faute de frappe du propriétaire : on la montre."""
    inconnus = sorted(valeur.keys() - schema.keys()) if isinstance(valeur, dict) else []
    if inconnus:
        raise ErreurFederation("champ_invalide", f"{nom} : champ inconnu ({', '.join(repr(x[:40]) for x in inconnus[:5])}) ; "
                                                 f"possibles : {', '.join(schema)}")
    return l.lire_champs(valeur, schema, nom)


def _objet(schema: dict[str, l.Validateur]) -> l.Validateur:
    return lambda valeur, nom: _champs(valeur, schema, nom)


_COMMUN = {"v": l.version_1, "organisation": l.identifiant, "confiance": _CHEMIN, "base": _CHEMIN, "identite": _objet(_PAIRE)}
_NOMMEES = l.liste(_objet({"nom": l.nom_qualifie, **_LIAISON}), MAX_LIENS)
_SCHEMAS = {
    "passerelle": {**_COMMUN, "serveur": _objet(_LIAISON), "membres": l.liste(lire_membre, MAX_MEMBRES), "gestion": l.liste(l.identifiant, MAX_ZONES),
                   "voisines": _NOMMEES, "inscription": l.facultatif(_CHEMIN), "listes": l.facultatif(_CHEMIN)},
    "connecteur": {**_COMMUN, "zone": _objet(_LIAISON), "passerelles": _NOMMEES, "prefixe": l.chaine(200), "avis_non_lu": l.booleen,
                   "avis_de_relais": l.liste(l.identifiant, len(CONTROLEURS)),
                   "presence": _choix("accords", "personne"), "entree": l.facultatif(_CHEMIN)}}
_SIGNES = {"v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "confiance": _CHEMIN, "base": _CHEMIN, "identite": _objet(_PAIRE),
           "retour_du_principal": _choix("automatique", "manuel")}


class _Dossier:
    """Lit les fichiers nommés dans la configuration, et refuse ceux qu'un autre compte pourrait lire (clés) ou écrire (tous)."""

    def __init__(self, dossier: Path):
        self._dossier = dossier

    def chemin(self, nom: str) -> Path:
        return self._dossier / nom

    def lire(self, nom: str, secret: bool = False) -> str:
        chemin = self.chemin(nom)
        try:
            infos = chemin.stat()
            if infos.st_uid not in (0, os.geteuid()):
                raise ErreurFederation("fichier_expose", f"{chemin} : appartient à un autre compte, qui peut le réécrire (chown vers le compte du service ou root)")
            if infos.st_mode & (0o077 if secret else 0o022):
                raise ErreurFederation("fichier_expose", f"{chemin} : " + ("une clé ne doit être lisible que par son propriétaire (chmod 600)" if secret
                                                                           else "un autre compte peut l'écrire (chmod go-w)"))
            return chemin.read_text(encoding="utf-8")
        except OSError as exc:
            raise ErreurFederation("fichier_illisible", f"{chemin} : {exc.strerror}") from exc
        except UnicodeDecodeError as exc:
            raise ErreurFederation("fichier_illisible", f"{chemin} : ce n'est pas du texte") from exc

    def signataire(self, paire: dict[str, Any]) -> Signataire:
        return Signataire(self.lire(paire["certificat"]), self.lire(paire["cle"], secret=True))

    def liaison(self, c: dict[str, Any], cn: str) -> tuple[Adresse, ssl.SSLContext]:
        """Le serveur MQTT lit le nom du client dans ce certificat : un autre nom ouvrirait un lien où tout serait refusé sans explication."""
        if (lu := self.signataire(c).cn) != cn:
            raise ErreurFederation("certificat_du_lien", f"{self.chemin(c['certificat'])} : au nom de {lu}, il faut {cn}")
        try:
            return (c["hote"], c["port"]), contexte_client(self.lire(c["ac"]), str(self.chemin(c["certificat"])), str(self.chemin(c["cle"])))
        except (ssl.SSLError, ValueError) as exc:
            raise ErreurFederation("certificat_du_lien", f"{self.chemin(c['ac'])} : autorité ou certificat refusé par TLS") from exc


def _exiger_disque_local(base: Path) -> None:
    try:
        genre = disque.partage(disque.montages(), base.resolve())
    except (OSError, subprocess.SubprocessError) as exc:
        raise ErreurFederation("fichier_illisible", "impossible de savoir sur quel disque se trouve la base") from exc
    if genre:
        raise ErreurFederation("base_sur_un_partage", f"{base} est sur un partage réseau ({genre}) : la mettre sur un disque de cette machine")


def _reserver(base: Path) -> int:
    """Un seul programme par base. Le verrou tombe avec le programme, même tué ; le fichier vide reste."""
    try:
        fd = os.open(f"{base}.verrou", os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise ErreurFederation("fichier_illisible", f"{base.parent} : {exc.strerror} ; ce dossier doit exister et appartenir à ce compte") from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise ErreurFederation("deja_lance", f"{base} : un autre programme s'en sert déjà ; l'arrêter d'abord") from exc
    return fd


def _ouvrir(base: Path) -> Etat:
    verrou = _reserver(base)
    etat = Etat(base)
    etat.verrou = verrou                           # gardé ouvert aussi longtemps que la base
    return etat


def preparer_signes(fichier: Path) -> Signes:
    """Pour le hub du principal ou d'un successeur, jugé comme le reste."""
    d = _Dossier(fichier.absolute().parent)
    c = _champs(l.lire_objet(d.lire(fichier.name), MAX_CONFIGURATION), _SIGNES, str(fichier))
    _exiger_base(d, c)
    d.lire(c["confiance"])
    locale, identite = Confiance.charger(d.chemin(c["confiance"])), d.signataire(c["identite"])
    if locale.verifier(identite.cert_pem, c["organisation"], maintenant_utc()).membre.type not in (Type.CONTROLEUR, Type.SOUSCONTROLEUR):
        raise ErreurFederation("type_refuse", "identite : il faut le certificat d'un contrôleur ou d'un sous-contrôleur")
    locale.zone(c["zone"])
    return Signes(identite, c["organisation"], c["zone"], _ouvrir(d.chemin(c["base"])), locale)


def _exiger_base(d: _Dossier, c: dict[str, Any]) -> None:
    if c["base"].startswith(":"):
        raise ErreurFederation("champ_invalide", "base : il faut un fichier, sinon l'anti-rejeu s'oublie à chaque arrêt")
    _exiger_disque_local(d.chemin(c["base"]))


def preparer(role: str, fichier: Path, essai: bool = False) -> ServicePasserelle | ServiceConnecteur:
    """Service prêt à démarrer. ``essai`` : tout est jugé, mais la vraie base n'est ni créée ni ouverte."""
    d = _Dossier(fichier.absolute().parent)
    c = _champs(l.lire_objet(d.lire(fichier.name), MAX_CONFIGURATION), _SCHEMAS[role], str(fichier))
    _exiger_base(d, c)
    d.lire(c["confiance"])
    locale, identite, maintenant, organisation = Confiance.charger(d.chemin(c["confiance"])), d.signataire(c["identite"]), maintenant_utc(), c["organisation"]
    attendu = Type.PASSERELLE if role == "passerelle" else Type.CONNECTEUR
    if locale.verifier(identite.cert_pem, organisation, maintenant).membre.type is not attendu:
        raise ErreurFederation("type_refuse", f"identite : il faut le certificat d'un membre de type {role}")

    moi = f"{organisation}/{identite.cn}"

    def lien(x: dict[str, Any], vers: str, membre: str = moi) -> tuple[Adresse, ssl.SSLContext]:
        """``vers`` : la passerelle dont ce certificat ouvre le serveur."""
        chemin = d.chemin(x["certificat"])
        try:
            fin = juger_sans_autorite(d.lire(x["certificat"]), membre, vers, maintenant)
        except ErreurFederation as refus:
            raise ErreurFederation(refus.code, f"{chemin} : {refus.message}") from refus
        if fin - maintenant < PREVENIR:
            journal.warning("%s : ce certificat de lien finit dans %d jours ; en demander un autre (demander-lien)", chemin, (fin - maintenant).days)
        connue = locale.organisations.get(vers.partition("/")[0])
        try:
            autorites = x509.load_pem_x509_certificates(d.lire(x["ac"]).encode())
        except ValueError as exc:
            raise ErreurFederation("certificat_du_lien", f"{d.chemin(x['ac'])} : autorité illisible") from exc
        if connue is None or not set(autorites) <= set(connue.ancres):
            raise ErreurFederation("certificat_du_lien", f"{d.chemin(x['ac'])} : ce n'est pas l'autorité que confiance.json donne à l'organisation de {vers}")
        return d.liaison(x, membre.partition("/")[2])

    def base() -> Etat:
        return Etat(":memory:") if essai else _ouvrir(d.chemin(c["base"]))

    def nommees(nom: str) -> dict[str, tuple[Adresse, ssl.SSLContext]]:
        if len({x["nom"] for x in c[nom]}) != len(c[nom]):
            raise ErreurFederation("identifiant_en_double", f"{nom} : un nom y est deux fois")
        return {x["nom"]: lien(x, x["nom"]) for x in c[nom]}
    if role == "passerelle":
        table, serveur, voisines = Table(c["membres"]), lien(c["serveur"], moi, nom_de_service(moi)), nommees("voisines")
        etat = base()
        return ServicePasserelle(Passerelle(identite, organisation, etat, locale, table, maintenant, c["gestion"]), etat, *serveur, locale=locale, voisines=voisines,
                                 partage=d.chemin(c["inscription"]) if c["inscription"] else None, listes=d.chemin(c["listes"]) if c["listes"] else None)
    if not set(c["avis_de_relais"]) <= set(CONTROLEURS):
        raise ErreurFederation("champ_invalide", f"avis_de_relais : parmi {', '.join(CONTROLEURS)}")
    if "administrateurs" in c["avis_de_relais"]:
        if "controleurs" not in c["avis_de_relais"]:
            raise ErreurFederation("reglage_pas_encore_code", "avis_de_relais : les administrateurs seuls, sur leur téléphone, ce n'est pas encore codé ; "
                                                              "ajouter « controleurs », ou laisser vide")
        journal.warning("avis_de_relais : seuls les contrôleurs sont servis ; la remise aux administrateurs, sur leur téléphone, n'est pas encore codée")
    zone, passerelles = d.liaison(c["zone"], identite.cn), nommees("passerelles")
    bus = SignataireMessages(str(d.chemin(c["zone"]["certificat"])), str(d.chemin(c["zone"]["cle"])))
    etat = base()
    connecteur = Connecteur(identite, organisation, etat, locale, passerelles, maintenant, c["avis_de_relais"], c["avis_non_lu"])
    return ServiceConnecteur(connecteur, etat, locale, zone, passerelles, bus, c["prefixe"], partage=d.chemin(c["entree"]) if c["entree"] else None)
