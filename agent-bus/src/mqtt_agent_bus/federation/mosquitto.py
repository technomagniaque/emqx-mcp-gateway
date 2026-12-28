"""Réglages de Mosquitto pour la passerelle et pour le serveur d'une zone. Le nom d'un client est celui de son certificat, jamais un nom déclaré."""
from __future__ import annotations

import re
from collections.abc import Iterable

from cryptography.hazmat.primitives.serialization import Encoding

from ..config import DEFAULT_PREFIX
from .confiance import Organisation
from .remise import MAX_REMISE

_TELEPHONE_RE = re.compile(r"OU=([a-z0-9._-]+),CN=(telephone-[a-z0-9._-]+)")

CONF, PID, AC_APPAREILS, REVOQUES, TELEPHONES = "mosquitto.conf", "mosquitto.pid", "ac-appareils.pem", "revoques.crl", "telephones.crl"


def configuration(port: int, dossier: str, revocations: bool = False, telephones: int | None = None) -> str:
    """``dossier`` : ``ac.pem`` (autorité des membres), ``serveur.pem``, ``serveur.key``, ``acl``, la base du serveur, et ``revoques.crl`` si ``revocations``. Sans adresse, l'écoute vaut
    pour IPv4 et IPv6.

    ``use_username_as_clientid`` : l'identifiant MQTT est celui du certificat, lui aussi. Choisi par le client, il permettrait à un membre de prendre celui d'un autre, de le
    couper et de vider sa file. Un membre n'a donc qu'une connexion par serveur : la seconde remplace la première.

    ``telephones`` : port de l'écoute à part des téléphones, qui n'admet que ``ac-appareils.pem`` (``nom_de_telephone``) et
    exige ``telephones.crl`` : ``entree.py`` tient les deux à jour, et lit ``mosquitto.pid``."""
    return f"""per_listener_settings false
listener {port}
cafile {dossier}/ac.pem
{f"crlfile {dossier}/{REVOQUES}" if revocations else "# aucune liste de révocation"}
certfile {dossier}/serveur.pem
keyfile {dossier}/serveur.key
tls_version tlsv1.3
require_certificate true
use_identity_as_username true
use_username_as_clientid true
allow_anonymous false
acl_file {dossier}/acl
max_packet_size {MAX_REMISE + 4096}
max_queued_messages 1000
max_queued_bytes {4 * MAX_REMISE}
persistent_client_expiration 1d
persistence true
persistence_location {dossier}/
autosave_interval 30
pid_file {dossier}/{PID}
{"" if telephones is None else _ecoute_des_telephones(telephones, dossier)}"""


def _ecoute_des_telephones(port: int, dossier: str) -> str:
    """Le nom y est le sujet **entier** du certificat. Cette autorité est en ligne : avec le CN seul, elle pourrait, volée, donner à un client le nom d'un connecteur
    ou du service. Un sujet entier commence toujours par « OU= » ou « CN= », ce que n'est le CN d'aucun certificat de lien."""
    return f"""
listener {port}
cafile {dossier}/{AC_APPAREILS}
crlfile {dossier}/{TELEPHONES}
certfile {dossier}/serveur.pem
keyfile {dossier}/serveur.key
tls_version tlsv1.3
require_certificate true
use_subject_as_username true
use_username_as_clientid true
"""


def nom_de_telephone(cn: str, groupe: str) -> str:
    """Nom MQTT d'un téléphone sur le serveur de sa passerelle, donc aussi dans ses sujets. ``groupe`` : son ``OU``."""
    return f"OU={groupe},CN={cn}"


def lire_telephone(nom: str) -> tuple[str, str] | None:
    """(CN, groupe) si ``nom`` a exactement la forme que donne notre autorité des appareils."""
    m = _TELEPHONE_RE.fullmatch(nom)
    return (m[2], m[1]) if m else None


def nom_de_service(cn: str) -> str:
    """Nom du service d'une passerelle sur **son** serveur. ``lire_cn`` n'admet pas de ``+`` : aucun membre, d'aucune organisation, ne peut le porter."""
    return f"{cn}+service"


def acl_passerelle(cn: str) -> str:
    """Chaque membre n'écrit et ne lit que sous son propre nom ; seul le service de la passerelle voit tout. Une voisine de même CN n'est qu'un membre."""
    return f"""user {nom_de_service(cn)}
topic read federation/v1/montee/+
topic read federation/v1/presence/+
topic write federation/v1/descente/+

pattern write federation/v1/montee/%u
pattern write federation/v1/presence/%u
pattern read federation/v1/descente/%u
"""


def autorites_zone(hote: Organisation) -> str:
    """``ac.pem`` du serveur d'une zone : les autorités d'**une** organisation, celle qui tient ce serveur. Mosquitto ne lit que le CN, que chaque organisation donne comme elle
    veut : une seconde pourrait y prendre le nom de n'importe quelle machine de la première, et celui du connecteur."""
    return "".join(c.public_bytes(Encoding.PEM).decode("ascii") for c in (*hote.ancres, *hote.ancres_appareils))


def acl_zone(connecteur: str, machines: Iterable[str] = (), prefixe: str = DEFAULT_PREFIX) -> str:
    """Seul le connecteur annonce un refus. ``machines`` : celles qui ont un hub, au certificat ``agent-<machine>`` ; chacune ne lit que
    son courrier. Personne n'écrit dans une boîte sous le nom d'un autre."""
    hubs = "".join(f"""
user agent-{m}
topic read {prefixe}/msg/{m}/#
topic read {prefixe}/msg/*/#
topic read {prefixe}/presence/#
topic write {prefixe}/presence/{m}/#
""" for m in machines)
    return f"""user {connecteur}
topic read federation/v1/depot/+
topic read federation/v1/documents/+
topic write federation/v1/refus/+
topic write federation/v1/remise/+
{hubs}
pattern write federation/v1/depot/%u
pattern write federation/v1/documents/%u
pattern read federation/v1/refus/%u
pattern read federation/v1/remise/%u
pattern write {prefixe}/msg/+/+/+/%u
"""
