"""Ce que fait le vrai Mosquitto d'un certificat de lien, et de sa révocation."""
from __future__ import annotations

import signal
import ssl
import time
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as se
from cryptography.hazmat.primitives.asymmetric import ec
from federation_outils import Autorite
from test_demandes import PHRASE, lieu, modele  # noqa: F401
from test_reseau import Fil, Serveur, attendre, de_serveur, pytestmark  # noqa: F401

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import liens as li
from mqtt_agent_bus.federation import mosquitto
from mqtt_agent_bus.federation.certificats import lire_certificat
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.membres import lire_cn
from mqtt_agent_bus.federation.phrase import ouvrir
from mqtt_agent_bus.federation.reseau import maintenant_utc


class Banc:
    def __init__(self, lieu, racine):  # noqa: F811
        self.racine, (cert, coffre) = racine, ad.lire_autorite(lieu.org, "liens")
        self.ac, self.cle = cert, ouvrir(coffre, PHRASE)
        self.pem = cert.public_bytes(se.Encoding.PEM).decode()
        self.serveurs = []

    def serveur(self, nom, crl=None):
        ac = Autorite("organisation-a")
        s = Serveur(self.racine / nom, NS(pem=self.pem), de_serveur(ac, nom), mosquitto.acl_passerelle(nom))
        self.serveurs.append(s)
        s.ac_pem = ac.pem
        if crl:
            s.eteindre()
            (s.dossier / "crl.pem").write_text(crl)
            with (s.dossier / "mosquitto.conf").open("a") as f:
                f.write(f"crlfile {s.dossier}/crl.pem\n")
            s.allumer()
        return s

    def lien(self, cn, passerelle):
        cle = ec.generate_private_key(ec.SECP256R1())
        pem = li.emettre(self.ac, self.cle, li.Lien(f"organisation-b/{cn}", f"organisation-a/{passerelle}"), cle.public_key(), maintenant_utc())
        chemin = self.racine / f"{cn}-{time.monotonic_ns()}.pem"
        chemin.write_text(pem + cle.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()).decode())
        return pem, chemin

    def service(self, passerelle):
        """Certificat de service, comme l'outil l'émet."""
        cle = ec.generate_private_key(ec.SECP256R1())
        pem = li.emettre(self.ac, self.cle, li.Service(f"organisation-a/{passerelle}"), cle.public_key(), maintenant_utc())
        chemin = self.racine / f"service-{time.monotonic_ns()}.pem"
        chemin.write_text(pem + cle.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()).decode())
        return pem, chemin

    def client(self, serveur, chemin, cn):
        tls = ssl.create_default_context(cadata=serveur.ac_pem)
        tls.check_hostname = False
        tls.load_cert_chain(chemin)
        return Fil(serveur, tls, cn, [] if "+" in cn else [f"federation/v1/descente/{cn}"])

    def liste(self, *pems, vie=timedelta(days=365), depuis=timedelta(minutes=10)):
        t = maintenant_utc()
        c = x509.CertificateRevocationListBuilder().issuer_name(self.ac.subject).last_update(t - depuis).next_update(t - depuis + vie)
        for p in pems:
            c = c.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(lire_certificat(p).serial_number).revocation_date(t).build())
        return c.sign(self.cle, hashes.SHA256()).public_bytes(se.Encoding.PEM).decode()


@pytest.fixture
def banc(lieu, tmp_path):  # noqa: F811
    b = Banc(lieu, tmp_path)
    yield b
    for s in b.serveurs:
        s.eteindre()


def entre(f, delai=3):
    return attendre(lambda: any(not r.is_failure for r in f.raisons), delai)


B, C = "connecteur-zone-b", "connecteur-zone-c"


def recharger(serveur, crl):
    """Attend que le serveur l'ait fait : avant, un client de même nom entrerait encore et prendrait la place de celui qui est ouvert."""
    journal = serveur.dossier / "journal"
    avant = journal.read_text().count("Reloading config")
    (serveur.dossier / "crl.pem").write_text(crl)
    serveur.processus.send_signal(signal.SIGHUP)
    assert attendre(lambda: journal.read_text().count("Reloading config") > avant), journal.read_text()


def refuse(banc, serveur, chemin, cn):
    """Refusé pour son certificat, et non parce que le serveur ne répond plus."""
    avant = (serveur.dossier / "journal").read_text().count("certificate verify failed")
    f = banc.client(serveur, chemin, cn)
    return attendre(lambda: (serveur.dossier / "journal").read_text().count("certificate verify failed") > avant, 5) and not f.raisons


def test_mosquitto_ne_regarde_pas_la_passerelle(banc):
    """Limite connue : une seule autorité ``liens`` par organisation, et Mosquitto n'en lit que le CN. Toutes les passerelles de l'organisation s'ouvrent donc ; seule la
    table des membres de chacune décide de ce qu'elle remet."""
    _, chemin = banc.lien(B, "passerelle-p1")
    for nom in ("passerelle-p1", "passerelle-p2"):
        assert entre(banc.client(banc.serveur(nom), chemin, B))


def test_revoquer_un_lien(banc):
    """Un rechargement ferme la porte sans déranger les autres, mais ne coupe pas ce qui est déjà ouvert ; un redémarrage le coupe."""
    (pem, vole), (_, bon) = banc.lien(B, "passerelle-p1"), banc.lien(C, "passerelle-p1")
    s = banc.serveur("passerelle-p1", banc.liste())
    ouvert, honnete = banc.client(s, vole, B), banc.client(s, bon, C)
    assert entre(ouvert) and entre(honnete)
    recharger(s, banc.liste(pem))
    assert refuse(banc, s, vole, B) and entre(banc.client(s, bon, C))
    assert ouvert.c.is_connected()                 # il lit encore : la table des membres, elle, a déjà cessé de lui remettre quoi que ce soit
    s.eteindre()
    s.allumer()
    assert attendre(lambda: len([r for r in honnete.raisons if not r.is_failure]) == 2) and not ouvert.c.is_connected()
    assert refuse(banc, s, vole, B)


def test_la_liste_de_l_outil_est_acceptee_par_mosquitto(banc):
    (pem, vole), (autre, bon) = banc.lien(B, "passerelle-p1"), banc.lien(C, "passerelle-p1")
    registre = li.inscrire({}, [pem, autre])
    s = banc.serveur("passerelle-p1", li.liste(banc.ac, banc.cle, registre, maintenant_utc()))
    assert entre(banc.client(s, vole, B)) and entre(banc.client(s, bon, C))
    recharger(s, li.liste(banc.ac, banc.cle, li.revoquer(registre, "organisation-b/" + B, maintenant_utc()), maintenant_utc()))
    assert refuse(banc, s, vole, B) and entre(banc.client(s, bon, C))


def test_une_liste_expiree_ferme_la_porte_a_tous(banc):
    """D'où une longue durée, un avertissement bien avant, et une liste neuve qui rouvre sans rien changer d'autre."""
    _, bon = banc.lien(C, "passerelle-p1")
    s = banc.serveur("passerelle-p1", banc.liste(vie=timedelta(minutes=5)))
    assert refuse(banc, s, bon, C)
    recharger(s, banc.liste())
    assert entre(banc.client(s, bon, C))


@pytest.mark.parametrize("chez,pour", [("passerelle-p1", "passerelle-p1"), ("passerelle-p2", "passerelle-p1")])
def test_une_voisine_de_meme_nom_reste_une_voisine(banc, chez, pour):
    """Deux organisations peuvent appeler leur passerelle pareil : le nom qui voit tout n'est donc celui d'aucun lien."""
    s = banc.serveur(chez)
    (_, voisine), (_, membre) = banc.lien(chez, pour), banc.lien(B, "passerelle-p1")
    v, m = banc.client(s, voisine, chez), banc.client(s, membre, B)
    assert entre(v) and entre(m)
    v.c.subscribe([("federation/v1/montee/+", 1), ("federation/v1/presence/+", 1)])
    time.sleep(0.5)
    m.publier(f"federation/v1/montee/{B}", "secret")
    v.publier(f"federation/v1/descente/{B}", "faux")
    time.sleep(1)
    assert not v.recus and not m.recus


def test_le_nom_qui_voit_tout_ne_peut_etre_celui_d_un_lien():
    for nom in ("passerelle-p1", "passerelle-x.y_z-9"):
        noms = [x.removeprefix("user ") for x in mosquitto.acl_passerelle(nom).splitlines() if x.startswith("user ")]
        assert noms == [mosquitto.nom_de_service(nom)] != [nom]
        with pytest.raises(ErreurFederation):
            li.Lien(f"organisation-b/{noms[0]}", "organisation-a/passerelle-p1")
        with pytest.raises(ErreurFederation):
            lire_cn(noms[0])


TOUT = [("federation/v1/montee/+", 1), ("federation/v1/presence/+", 1), ("federation/v1/descente/+", 1)]


@pytest.mark.parametrize("chez,voit", [("passerelle-p1", True), ("passerelle-p2", False)])
def test_un_certificat_de_service_ne_voit_tout_que_chez_lui(banc, chez, voit):
    """Mosquitto le laisse entrer partout où l'on croit la même autorité ; le nom réservé d'une autre passerelle n'y a aucun droit."""
    s, (_, service), (_, membre) = banc.serveur(chez), banc.service("passerelle-p1"), banc.lien(B, "passerelle-p1")
    x, m = banc.client(s, service, "passerelle-p1+service"), banc.client(s, membre, B)
    assert entre(x) and entre(m)
    x.c.subscribe(TOUT)
    time.sleep(0.5)
    m.publier(f"federation/v1/montee/{B}", "secret")
    x.publier(f"federation/v1/descente/{B}", "remis")
    assert attendre(lambda: x.recus and m.recus, 1.5) == voit and bool(x.recus) == bool(m.recus) == voit
    assert x.c.is_connected()                      # il était bien là, à écouter


def test_un_certificat_de_service_vole_se_revoque(banc):
    (pem, vole), (autre, bon) = banc.service("passerelle-p1"), banc.lien(B, "passerelle-p1")
    registre = li.inscrire({}, [pem, autre])
    s = banc.serveur("passerelle-p1", li.liste(banc.ac, banc.cle, li.revoquer(registre, "organisation-a/passerelle-p1+service", maintenant_utc()), maintenant_utc()))
    assert refuse(banc, s, vole, "passerelle-p1+service") and entre(banc.client(s, bon, B)) and entre(banc.client(s, banc.service("passerelle-p1")[1], "passerelle-p1+service"))
