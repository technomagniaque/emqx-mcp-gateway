"""L'identifiant MQTT d'un membre est celui de son certificat : il ne peut ni couper un autre membre, ni vider sa file. Sur un vrai Mosquitto."""
from __future__ import annotations

import ssl
import time
from datetime import timedelta

import paho.mqtt.client as mqtt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization as se
from cryptography.hazmat.primitives.asymmetric import ec
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties
from test_demandes import lieu, modele  # noqa: F401
from test_liens_mosquitto import banc, pytestmark  # noqa: F401
from test_reseau import attendre

from mqtt_agent_bus.federation import mosquitto
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.inscription.autorite import signer_feuille

B, C = "connecteur-zone-b", "connecteur-zone-c"
SUJET = f"federation/v1/descente/{B}"


def ouvrir(serveur, chemin, identifiant, sujet=None):
    """Client à session gardée, qui annonce l'identifiant de son choix."""
    tls = ssl.create_default_context(cadata=serveur.ac_pem)
    tls.check_hostname = False
    tls.load_cert_chain(chemin)
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=identifiant, protocol=mqtt.MQTTv5)
    c.tls_set_context(tls)
    c.recus, c.coupures, c.prets = [], [], []
    c.on_message = lambda _c, _u, m: c.recus.append(m.payload)
    c.on_disconnect = lambda _c, _u, _f, r, _p: c.coupures.append(r)
    c.on_subscribe = lambda *_: c.prets.append(1)
    c.on_connect = lambda *_: c.subscribe(sujet, qos=1) if sujet else c.prets.append(1)
    p = Properties(PacketTypes.CONNECT)
    p.SessionExpiryInterval = 3600
    c.connect("127.0.0.1", serveur.port, clean_start=False, properties=p)
    c.loop_start()
    assert attendre(lambda: c.prets)
    return c


def tomber(c):
    """Coupure du réseau : pas d'adieu, la session reste."""
    c.loop_stop()
    c.socket().close()


def service(banc, passerelle):  # noqa: F811
    cle = ec.generate_private_key(ec.SECP256R1())
    nom = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, mosquitto.nom_de_service(passerelle))])
    pem = signer_feuille(banc.ac, banc.cle, cle.public_key(), nom, x509.ExtendedKeyUsageOID.CLIENT_AUTH, maintenant_utc(), timedelta(days=1), None)
    chemin = banc.racine / "service.pem"
    chemin.write_text(pem + cle.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()).decode())
    return chemin


def test_prendre_l_identifiant_d_un_autre_ne_donne_rien(banc):  # noqa: F811
    s = banc.serveur("passerelle-p1")
    (_, bon), (_, autre) = banc.lien(B, "passerelle-p1"), banc.lien(C, "passerelle-p1")
    honnete = ouvrir(s, bon, B, SUJET)
    p = ouvrir(s, service(banc, "passerelle-p1"), "service")
    voleur = ouvrir(s, autre, B)
    assert not attendre(lambda: honnete.coupures, 2)
    voleur.disconnect()
    tomber(honnete)
    time.sleep(0.5)
    p.publish(SUJET, "un", qos=1).wait_for_publish(5)
    voleur = ouvrir(s, autre, B)                   # il prend la place pendant l'absence
    p.publish(SUJET, "deux", qos=1).wait_for_publish(5)
    time.sleep(1)
    voleur.disconnect()
    retour = ouvrir(s, bon, B, SUJET)
    assert attendre(lambda: retour.recus == [b"un", b"deux"], 5) and not voleur.recus
    retour.disconnect()
    p.disconnect()


@pytest.mark.parametrize("ligne", ["use_identity_as_username true", "use_username_as_clientid true", "require_certificate true", "allow_anonymous false"])
def test_reglages_dont_tout_depend(ligne):
    assert ligne in mosquitto.configuration(8883, "/x").splitlines()
