"""Deux zones de deux organisations, une passerelle, trois vrais serveurs Mosquitto, en mTLS. Rien n'est simulé, sauf l'agent et l'hôte."""
from __future__ import annotations

import json
import shutil
import signal
import socket
import ssl
import subprocess
import time
from datetime import timedelta
from types import SimpleNamespace

import paho.mqtt.client as mqtt
import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID
from federation_outils import Autorite, pem_cle

from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto, reseau
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.connecteur import Connecteur
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.relais import Inscrit, Passerelle, Table

pytestmark = pytest.mark.skipif(not shutil.which("mosquitto"), reason="Mosquitto absent : à lancer dans l'image d'essai")
A, B, P = "organisation-a", "organisation-b", "organisation-a/passerelle-1"
REGLE = {"types": ["agent"], "auteurs": ["*"], "groupes": ["*"], "donnees": True, "ordres": False, "sujets": ["questions/*"],
         "signataires_ordres": [], "destinataires": ["*"]}


def attendre(condition, delai=15):
    fin = time.monotonic() + delai
    while time.monotonic() < fin:
        if condition():
            return True
        time.sleep(0.05)
    return False


def de_serveur(ac, cn):
    cert, cle = ac.emettre(cn, eku=ExtendedKeyUsageOID.SERVER_AUTH)
    return SimpleNamespace(cert_pem=cert, cle_pem=pem_cle(cle))


def port_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Serveur:
    def __init__(self, dossier, ac_membres, certificat_serveur, acl):
        dossier.mkdir()
        self.dossier, self.port, self.processus = dossier, port_libre(), None
        for nom, texte in (("ac.pem", ac_membres.pem), ("serveur.pem", certificat_serveur.cert_pem), ("serveur.key", certificat_serveur.cle_pem),
                           ("acl", acl), ("mosquitto.conf", mosquitto.configuration(self.port, dossier))):
            (dossier / nom).write_text(texte)
            (dossier / nom).chmod(0o600)
        self.allumer()

    def allumer(self):
        self.journal = open(self.dossier / "journal", "a")
        self.processus = subprocess.Popen(["mosquitto", "-c", str(self.dossier / "mosquitto.conf")], stdout=self.journal, stderr=self.journal)
        assert attendre(self.repond), (self.dossier / "journal").read_text()

    def repond(self, hote="127.0.0.1"):
        try:
            socket.create_connection((hote, self.port), 1).close()
        except OSError:
            return False
        return True

    def eteindre(self, signal_=signal.SIGTERM):
        self.processus.send_signal(signal_)
        self.processus.wait(10)
        self.journal.close()


class Fil:
    """Client ordinaire : un agent, ou un intrus."""

    def __init__(self, serveur, tls, cn, sujets=()):
        self.recus, self.raisons = [], []
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"essai-{cn}", protocol=mqtt.MQTTv5)
        self.c.tls_set_context(tls)
        self.c.on_message = lambda _c, _u, m: self.recus.append((m.topic, m.payload.decode()))
        self.c.on_connect = lambda c, _u, _f, r, _p: [self.raisons.append(r), *(c.subscribe(s, qos=1) for s in sujets)]
        self.c.connect_async("127.0.0.1", serveur.port)
        self.c.loop_start()

    def publier(self, sujet, texte):
        info = self.c.publish(sujet, texte, qos=1)
        info.wait_for_publish(10)

    def fermer(self):
        self.c.disconnect()
        self.c.loop_stop()


class Reseau:
    def __init__(self, tmp_path):
        self.tmp, self.n = tmp_path, 0
        self.ac = {A: Autorite("AC a"), B: Autorite("AC b")}
        self.lien = Autorite("AC des liens de passerelle-1")
        self.zones_ac = {z: Autorite(f"AC du serveur de {z}") for z in ("zone-a", "zone-b")}
        self.locale = Confiance.lire(l.ecrire_json({
            "v": 1, "organisations": {o: {"ac_pem": ac.pem, "ac_appareils_pem": "", "revoquee": False} for o, ac in self.ac.items()},
            "zones": {f"zone-{x}": {"organisations": [o], "criticite": "standard", "controleurs": {o: f"claude@maitre-{x}/principal"}}
                      for x, o in (("a", A), ("b", B))}, "certificats_revoques": []}))
        self.agents = {x: self.ac[o].signataire(f"agent-serveur-{x}") for x, o in (("a", A), ("b", B))}
        self.controleurs = {x: self.ac[o].signataire(f"controleur-zone-{x}") for x, o in (("a", A), ("b", B))}
        self.identite_p = self.ac[A].signataire("passerelle-1")
        self.serveur_p = Serveur(tmp_path / "passerelle", self.lien, de_serveur(self.ac[A], "passerelle-1"),
                                 mosquitto.acl_passerelle("passerelle-1"))
        self.serveurs = {x: Serveur(tmp_path / f"zone-{x}", self.zones_ac[f"zone-{x}"],
                                    de_serveur(self.zones_ac[f"zone-{x}"], "serveur"),
                                    mosquitto.acl_zone(f"connecteur-zone-{x}")) for x in "ab"}
        self.etats, self.services, self.fils = {}, {}, []
        self.connecteurs = {}

    def tls(self, ac_serveur, emetteur, cn):
        self.n += 1
        s, base = emetteur.signataire(cn), self.tmp / f"{self.n}-{cn}"
        base.with_suffix(".pem").write_text(s.cert_pem)
        base.with_suffix(".key").touch(0o600)
        base.with_suffix(".key").write_text(s.cle_pem)
        return reseau.contexte_client(ac_serveur.pem, str(base.with_suffix(".pem")), str(base.with_suffix(".key")))

    def etat(self, nom):
        self.etats[nom] = Etat(self.tmp / f"{nom}.db")
        return self.etats[nom]

    def passerelle(self):
        etat = self.etat("passerelle")
        table = Table([Inscrit(f"{o}/connecteur-zone-{x}", frozenset({f"zone-{x}"})) for x, o in (("a", A), ("b", B))])
        p = Passerelle(self.identite_p, A, etat, self.locale, table, reseau.maintenant_utc())
        self.demarrer("passerelle", reseau.ServicePasserelle(p, etat, ("127.0.0.1", self.serveur_p.port), self.tls(self.ac[A], self.lien, "passerelle-1")))

    def connecteur(self, x):
        o, cn, etat = A if x == "a" else B, f"connecteur-zone-{x}", self.etat(x)
        c = self.connecteurs[x] = Connecteur(self.ac[o].signataire(cn), o, etat, self.locale, [P], reseau.maintenant_utc())
        ac = self.zones_ac[f"zone-{x}"]
        self.demarrer(x, reseau.ServiceConnecteur(c, etat, self.locale, (("127.0.0.1", self.serveurs[x].port), self.tls(ac, ac, cn)),
                                                  {P: (("127.0.0.1", self.serveur_p.port), self.tls(self.ac[A], self.lien, cn))}))

    def demarrer(self, nom, service):
        self.services[nom] = service
        service.demarrer()

    def arreter(self, nom):
        self.services.pop(nom).arreter()
        self.etats.pop(nom).fermer()

    def droits(self, x, avec, **sens):
        """Signés par le contrôleur de la zone, et donnés à son connecteur avant qu'il démarre."""
        self.n += 1
        corps = l.ecrire_json({"v": 1, "zone": f"zone-{x}", "avec": f"zone-{avec}", "mandats": {A if x == "a" else B: 1}, "version": self.n,
                               "emis": l.ecrire_date(reseau.maintenant_utc()), "sortie": [], "entree": [], "ouvertures": [], **sens})
        texte = d.signer_droits(corps, [(A if x == "a" else B, self.controleurs[x])])
        # Sans réglages, une ouverture que personne n'a prouvée reste fermée : cette zone choisit de s'en passer.
        o = A if x == "a" else B
        reglages = l.ecrire_json({
            "v": 1, "organisation": o, "zone": f"zone-{x}", "version": 1, "emis": l.ecrire_date(reseau.maintenant_utc()), "levee": True,
            "ouverture": "jamais", "nomination": "secours", "seuil": 1, "successeur": "principal", "vol": 1, "secours_partage": "deux_juges",
            "genres": ["telephone"], "administrateurs": {}, "decisions": []})
        etat = Etat(self.tmp / f"{x}.db")
        etat.recevoir_reglages(rg.signer_reglages(reglages, [self.ac[o].signataire(f"admin-{o}")]), self.locale, reseau.maintenant_utc())
        etat.recevoir_droits(texte, self.locale, reseau.maintenant_utc())
        etat.fermer()

    def message(self, ident, texte="bonjour", sujet="questions/materiel"):
        t = reseau.maintenant_utc()
        return e.creer(self.agents["a"], {
            "id": ident, "zone_origine": "zone-a", "organisation": A, "zone_destination": "zone-b", "nature": "donnee", "sujet": sujet,
            "de": "claude@serveur-a", "vers": "claude@serveur-b", "texte": texte, "fil": None, "reponse_a": None, "donnees": None,
            "emis": l.ecrire_date(t), "expire": l.ecrire_date(t + timedelta(minutes=5))})

    def fil(self, serveur, ac_serveur, emetteur, cn, *sujets):
        f = Fil(serveur, self.tls(ac_serveur, emetteur, cn), cn, sujets)
        self.fils.append(f)
        return f

    def agent(self, x, cn, *sujets):
        ac = self.zones_ac[f"zone-{x}"]
        return self.fil(self.serveurs[x], ac, ac, cn, *sujets)

    def prets(self):
        return all(("droits", "zone-a", "zone-b") in lus and ("droits", "zone-b", "zone-a") in lus for lus in (
            {("droits", q.zone, q.avec) for q in self.etats[n].droits(self.locale, reseau.maintenant_utc())} for n in ("a", "b", "passerelle")))

    def fermer(self):
        for f in self.fils:
            f.fermer()
        for nom in list(self.services):
            self.arreter(nom)
        for s in (self.serveur_p, *self.serveurs.values()):
            if s.processus.poll() is None:
                s.eteindre()


@pytest.fixture
def r(tmp_path):
    x = Reseau(tmp_path)
    x.droits("a", "b", sortie=[REGLE])
    x.droits("b", "a", entree=[REGLE])
    acl = x.serveurs["b"].dossier / "acl"
    acl.write_text(acl.read_text() + "\nuser agent-hub\ntopic read federation/v1/arrivee/+\n")
    x.serveurs["b"].processus.send_signal(signal.SIGHUP)
    x.recepteur = x.agent("b", "agent-hub", "federation/v1/arrivee/+")
    x.emetteur = x.agent("a", "agent-serveur-a", "federation/v1/refus/agent-serveur-a")
    x.passerelle()
    x.connecteur("a")
    x.connecteur("b")
    yield x
    x.fermer()


def recus(r):
    return [json.loads(t)["texte"] for _, t in r.recepteur.recus]


def envoyer(r, ident, **kw):
    r.emetteur.publier("federation/v1/depot/agent-serveur-a", r.message(ident, **kw))


def test_message_d_une_zone_a_l_autre(r):
    """Les droits, signés dans chaque zone, font d'abord le tour tout seuls."""
    assert attendre(r.prets)
    envoyer(r, "message-0001", texte="première liaison")
    assert attendre(lambda: r.recepteur.recus)
    m = json.loads(r.recepteur.recus[0][1])
    assert m["texte"] == "première liaison"
    assert m["federation"]["chemin"] == [f"{A}/connecteur-zone-a", P] and m["federation"]["signe_par"] == f"{A}/agent-serveur-a"
    assert attendre(lambda: not any(x.a_envoyer(reseau.maintenant_utc()) for x in r.etats.values()))      # chaque accusé a vidé sa file


def test_refus_revient_a_l_auteur(r):
    assert attendre(r.prets)
    envoyer(r, "message-0001", sujet="autre/chose")
    assert attendre(lambda: r.emetteur.recus)
    assert json.loads(r.emetteur.recus[0][1])["code"]
    assert not r.recepteur.recus


def test_zone_absente_puis_revenue(r):
    assert attendre(r.prets)
    r.arreter("b")
    for n in range(20):
        envoyer(r, f"message-{n:04}", texte=str(n))
    assert attendre(lambda: r.etats["passerelle"].a_envoyer(reseau.maintenant_utc())
                    or not r.etats["a"].a_envoyer(reseau.maintenant_utc()))
    r.connecteur("b")
    assert attendre(lambda: len(recus(r)) >= 20), recus(r)
    time.sleep(0.5)
    assert sorted(map(int, recus(r))) == list(range(20))              # tous, une seule fois


def test_serveur_de_la_passerelle_tue_net(r):
    """SIGKILL pendant l'échange : tout arrive quand même, sans double."""
    assert attendre(r.prets)
    for n in range(30):
        envoyer(r, f"message-{n:04}", texte=str(n))
        if n == 10:
            r.serveur_p.eteindre(signal.SIGKILL)
    time.sleep(1)
    r.serveur_p.allumer()
    attendre(lambda: len(set(recus(r))) >= 30, 40)
    assert sorted(map(int, recus(r))) == list(range(30))


def test_passerelle_redemarree(r):
    assert attendre(r.prets)
    r.arreter("passerelle")
    for n in range(5):
        envoyer(r, f"message-{n:04}", texte=str(n))
    r.passerelle()
    assert attendre(lambda: len(recus(r)) >= 5)
    assert sorted(map(int, recus(r))) == list(range(5))


def test_serveur_tue_pendant_que_la_passerelle_est_arretee(r):
    """Mosquitto avait accusé ces messages, en mémoire seulement : sans ``pris``, ils étaient perdus."""
    assert attendre(r.prets)
    r.arreter("passerelle")
    for n in range(5):
        envoyer(r, f"message-{n:04}", texte=str(n))
    time.sleep(1)
    assert len(r.etats["a"].a_envoyer(reseau.maintenant_utc())) == 5
    r.serveur_p.eteindre(signal.SIGKILL)
    r.serveur_p.allumer()
    r.passerelle()
    assert attendre(lambda: len(recus(r)) >= 5, 30), recus(r)
    assert attendre(lambda: not r.etats["a"].a_envoyer(reseau.maintenant_utc()))
    assert sorted(map(int, recus(r))) == list(range(5))


def test_renvoi_sans_coupure_puis_sans_double(r, monkeypatch):
    """Le premier ``pris`` se perd ; le renvoi en obtient un autre, et le message n'arrive qu'une fois."""
    monkeypatch.setattr(reseau, "RENVOI", 1)
    assert attendre(r.prets)
    etat, vrai, perdus = r.etats["a"], r.etats["a"].pris, []
    monkeypatch.setattr(etat, "pris", lambda sujet, cles: vrai(sujet, cles) if perdus else perdus.append(cles))
    envoyer(r, "message-0001")
    assert attendre(lambda: perdus and not etat.a_envoyer(reseau.maintenant_utc()), 25)
    assert recus(r) == ["bonjour"]


def test_un_membre_ne_lit_ni_n_ecrit_sous_un_autre_nom(r):
    """La règle du serveur, avant toute vérification de signature."""
    assert attendre(r.prets)
    intrus = r.fil(r.serveur_p, r.ac[A], r.lien, "connecteur-zone-c", "federation/v1/descente/+", "federation/v1/montee/+", "federation/v1/presence/+", "#")
    assert attendre(lambda: intrus.raisons)
    avant = len(r.recepteur.recus)
    intrus.publier("federation/v1/montee/connecteur-zone-a", "{}")
    intrus.publier("federation/v1/descente/connecteur-zone-b", "{}")
    envoyer(r, "message-0001")
    assert attendre(lambda: len(r.recepteur.recus) == avant + 1)
    assert intrus.recus == []


def test_certificat_d_une_autre_autorite_refuse(r):
    """Le certificat d'organisation, pourtant juste, n'ouvre pas le serveur de la passerelle : il faut un certificat de lien."""
    intrus = r.fil(r.serveur_p, r.ac[A], r.ac[A], "connecteur-zone-a")
    assert not attendre(lambda: intrus.raisons, 2)
    sans = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    sans.check_hostname = False
    sans.load_verify_locations(cadata=r.ac[A].pem)
    sans.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises((ssl.SSLError, ConnectionError)), socket.create_connection(("127.0.0.1", r.serveur_p.port), 5) as s:
        sans.wrap_socket(s)


def test_serveur_qui_porte_un_autre_nom(tmp_path):
    """Même organisation, vrai certificat, mais ce n'est pas la passerelle attendue : rien ne lui est dit."""
    x = Reseau(tmp_path)
    try:
        x.droits("a", "b", sortie=[REGLE])
        x.serveur_p.eteindre()
        faux = de_serveur(x.ac[A], "passerelle-9")
        (x.serveur_p.dossier / "serveur.pem").write_text(faux.cert_pem)
        (x.serveur_p.dossier / "serveur.key").write_text(faux.cle_pem)
        x.serveur_p.allumer()
        espion = x.fil(x.serveur_p, x.ac[A], x.lien, "passerelle-1", "federation/v1/montee/+", "federation/v1/presence/+")
        assert attendre(lambda: espion.raisons)
        x.connecteur("a")
        time.sleep(3)
        assert not x.services["a"]._vers[P].connecte
        assert [t for _, t in espion.recus if t != "0"] == []
    finally:
        x.fermer()


def test_serveur_remplace_pendant_que_des_messages_attendent(r):
    """Bon émetteur, mauvais nom : la connexion tombe avant CONNECT, donc pas même un nom de client ne sort."""
    assert attendre(r.prets)
    r.arreter("passerelle")
    envoyer(r, "message-0001")
    assert attendre(lambda: r.services["a"]._attente)                      # parti, accusé par le serveur, pas encore ``pris``
    r.serveur_p.eteindre(signal.SIGKILL)
    (r.serveur_p.dossier / "journal").rename(r.serveur_p.dossier / "journal-avant")
    vrais = {n: (r.serveur_p.dossier / n).read_text() for n in ("serveur.pem", "serveur.key")}
    faux = de_serveur(r.ac[A], "passerelle-9")
    (r.serveur_p.dossier / "serveur.pem").write_text(faux.cert_pem)
    (r.serveur_p.dossier / "serveur.key").write_text(faux.cle_pem)
    r.serveur_p.allumer()
    time.sleep(8)
    vu = (r.serveur_p.dossier / "journal").read_text()
    assert "New connection" in vu and "connecteur-zone" not in vu
    r.serveur_p.eteindre()
    for n, texte in vrais.items():
        (r.serveur_p.dossier / n).write_text(texte)
    r.serveur_p.allumer()
    r.passerelle()
    assert attendre(lambda: recus(r) == ["bonjour"], 40)                  # le lien se rétablit seul


def test_echange_de_cles_post_quantique_et_ipv6(r):
    sortie = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{r.serveur_p.port}", "-tls1_3"], input=b"", capture_output=True, timeout=10)
    assert b"Negotiated TLS1.3 group: X25519MLKEM768" in sortie.stdout
    if not socket.has_ipv6 or not _boucle_ipv6():
        pytest.skip("pas d'IPv6 dans ce conteneur")
    assert r.serveur_p.repond("::1")


def _boucle_ipv6():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False
