"""Fichier local d'une passerelle ou d'un connecteur, et le service qui en sort. Rien n'est ouvert avant que tout soit jugé.

Passerelle :

    {"v": 1, "organisation": "organisation-a", "confiance": "confiance.json", "base": "/var/lib/…/passerelle.db",
     "identite": {"certificat": "…", "cle": "…"},
     "serveur": {"hote": "::1", "port": 8883, "ac": "…", "certificat": "…", "cle": "…"},
     "membres": [{"nom": "organisation-a/connecteur-zone-a", "zones": ["zone-a"], "groupe": null, "par": null}],
     "gestion": [], "voisines": [{"nom": "organisation-b/passerelle-2", "hote": "…", "port": 8883, "ac": "…", "certificat": "…", "cle": "…"}]}

Connecteur : ``zone`` (serveur MQTT de la zone, même forme que ``serveur``) et ``passerelles`` (même forme que ``voisines``, par ordre de préférence)
remplacent ``serveur``, ``membres``, ``gestion`` et ``voisines`` ; s'y ajoutent ``prefixe``, ``avis_non_lu`` et ``avis_de_relais``.

Tous les champs sont obligatoires. Un chemin relatif part du dossier de ce fichier. ``hote`` : un nom, une adresse IPv4 ou IPv6."""
from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any

from ..signature_ordres import SignataireMessages
from . import lecture as l
from .certificats import Signataire
from .confiance import Confiance
from .configuration import MAX_CONFIGURATION, MAX_MEMBRES, MAX_ZONES, lire_membre
from .connecteur import CONTROLEURS, Connecteur
from .erreurs import ErreurFederation
from .etat import Etat
from .membres import Type
from .relais import Passerelle
from .reseau import Adresse, ServiceConnecteur, ServicePasserelle, contexte_client, maintenant_utc
from .table import Table

MAX_LIENS = 100
_CHEMIN = l.chaine(4096)
_PAIRE = {"certificat": _CHEMIN, "cle": _CHEMIN}


def _port(valeur: Any, nom: str) -> int:
    if not 0 < l.entier_positif(valeur, nom) < 65536:
        raise ErreurFederation("champ_invalide", f"{nom} : de 1 à 65535")
    return valeur


_LIAISON = {"hote": l.chaine(253), "port": _port, "ac": _CHEMIN, **_PAIRE}


def _objet(schema: dict[str, l.Validateur]) -> l.Validateur:
    return lambda valeur, nom: l.lire_champs(valeur, schema, nom)


_COMMUN = {"v": l.version_1, "organisation": l.identifiant, "confiance": _CHEMIN, "base": _CHEMIN, "identite": _objet(_PAIRE)}
_NOMMEES = l.liste(_objet({"nom": l.nom_qualifie, **_LIAISON}), MAX_LIENS)
_SCHEMAS = {
    "passerelle": {**_COMMUN, "serveur": _objet(_LIAISON), "membres": l.liste(lire_membre, MAX_MEMBRES), "gestion": l.liste(l.identifiant, MAX_ZONES),
                   "voisines": _NOMMEES},
    "connecteur": {**_COMMUN, "zone": _objet(_LIAISON), "passerelles": _NOMMEES, "prefixe": l.chaine(200), "avis_non_lu": l.booleen,
                   "avis_de_relais": l.liste(l.identifiant, len(CONTROLEURS))}}


class _Dossier:
    """Lit les fichiers nommés dans la configuration, et refuse ceux qu'un autre compte pourrait lire (clés) ou écrire (tous)."""

    def __init__(self, dossier: Path):
        self._dossier = dossier

    def chemin(self, nom: str) -> Path:
        return self._dossier / nom

    def lire(self, nom: str, secret: bool = False) -> str:
        chemin = self.chemin(nom)
        try:
            if chemin.stat().st_mode & (0o077 if secret else 0o022):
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


def preparer(role: str, fichier: Path, essai: bool = False) -> ServicePasserelle | ServiceConnecteur:
    """Service prêt à démarrer. ``essai`` : tout est jugé, mais la vraie base n'est ni créée ni ouverte."""
    d = _Dossier(fichier.absolute().parent)
    c = l.lire_champs(l.lire_objet(d.lire(fichier.name), MAX_CONFIGURATION), _SCHEMAS[role], str(fichier))
    if c["base"].startswith(":"):
        raise ErreurFederation("champ_invalide", "base : il faut un fichier, sinon l'anti-rejeu s'oublie à chaque arrêt")
    d.lire(c["confiance"])
    locale, identite, maintenant, organisation = Confiance.charger(d.chemin(c["confiance"])), d.signataire(c["identite"]), maintenant_utc(), c["organisation"]
    attendu = Type.PASSERELLE if role == "passerelle" else Type.CONNECTEUR
    if locale.verifier(identite.cert_pem, organisation, maintenant).membre.type is not attendu:
        raise ErreurFederation("type_refuse", f"identite : il faut le certificat d'un membre de type {role}")

    def lien(x: dict[str, Any]) -> tuple[Adresse, ssl.SSLContext]:
        return d.liaison(x, identite.cn)

    def base() -> Etat:
        return Etat(":memory:" if essai else d.chemin(c["base"]))

    def nommees(nom: str) -> dict[str, tuple[Adresse, ssl.SSLContext]]:
        if len({x["nom"] for x in c[nom]}) != len(c[nom]):
            raise ErreurFederation("identifiant_en_double", f"{nom} : un nom y est deux fois")
        return {x["nom"]: lien(x) for x in c[nom]}
    if role == "passerelle":
        table, serveur, voisines = Table(c["membres"]), lien(c["serveur"]), nommees("voisines")
        etat = base()
        return ServicePasserelle(Passerelle(identite, organisation, etat, locale, table, maintenant, c["gestion"]), etat, *serveur, locale=locale, voisines=voisines)
    if not set(c["avis_de_relais"]) <= set(CONTROLEURS):
        raise ErreurFederation("champ_invalide", f"avis_de_relais : parmi {', '.join(CONTROLEURS)}")
    zone, passerelles = lien(c["zone"]), nommees("passerelles")
    bus = SignataireMessages(str(d.chemin(c["zone"]["certificat"])), str(d.chemin(c["zone"]["cle"])))
    etat = base()
    connecteur = Connecteur(identite, organisation, etat, locale, passerelles, maintenant, c["avis_de_relais"], c["avis_non_lu"])
    return ServiceConnecteur(connecteur, etat, locale, zone, passerelles, bus, c["prefixe"])
