"""Réglages de Mosquitto pour la passerelle et pour le serveur d'une zone. Le nom d'un client est celui de son certificat, jamais un nom déclaré."""
from __future__ import annotations

from .remise import MAX_REMISE


def configuration(port: int, dossier: str) -> str:
    """``dossier`` : ``ac.pem`` (autorité des membres), ``serveur.pem``, ``serveur.key``, ``acl``, et la base du serveur. Sans adresse, l'écoute vaut
    pour IPv4 et IPv6."""
    return f"""per_listener_settings false
listener {port}
cafile {dossier}/ac.pem
certfile {dossier}/serveur.pem
keyfile {dossier}/serveur.key
tls_version tlsv1.3
require_certificate true
use_identity_as_username true
allow_anonymous false
acl_file {dossier}/acl
max_packet_size {MAX_REMISE + 4096}
max_queued_messages 1000
max_queued_bytes {4 * MAX_REMISE}
persistent_client_expiration 1d
persistence true
persistence_location {dossier}/
autosave_interval 30
"""


def acl_passerelle(cn: str) -> str:
    """Chaque membre n'écrit et ne lit que sous son propre nom ; seule la passerelle voit tout."""
    return f"""user {cn}
topic read federation/v1/montee/+
topic read federation/v1/presence/+
topic write federation/v1/descente/+

pattern write federation/v1/montee/%u
pattern write federation/v1/presence/%u
pattern read federation/v1/descente/%u
"""


def acl_zone(connecteur: str) -> str:
    """Seul le connecteur annonce une arrivée, un refus ou une alerte. Ce que les autres lisent s'ajoute avec le hub."""
    return f"""user {connecteur}
topic read federation/v1/depot/+
topic write federation/v1/arrivee/{connecteur}
topic write federation/v1/alertes/{connecteur}
topic write federation/v1/refus/+

pattern write federation/v1/depot/%u
pattern read federation/v1/refus/%u
"""
