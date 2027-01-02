"""Essais hostiles et IPv6 de la passerelle, du service d'inscription et des liaisons Mosquitto.

Aucune vraie clé ni aucun vrai hôte : zones jetables et boucles locales IPv6 (``::1``) en conteneur.
"""
from __future__ import annotations

import http.client
import json
import shutil
import signal
import socket
import ssl
import subprocess
import threading
import time
from datetime import timedelta

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID
from federation_outils import Autorite, pem_cle
from test_federation import MAINTENANT as T_REF
from test_relais import A, B, CONNECTEUR_A, CONNECTEUR_B, Monde
from test_reseau import P, REGLE, Hub, Reseau, Serveur, attendre, de_serveur, envoyer, recus

from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import lancement as la
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto, preparer as pr, reseau
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.connecteur import Connecteur
from mqtt_agent_bus.federation.enveloppe import MAX_ENVELOPPE
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.relais import Inscrit, Passerelle, Table
from mqtt_agent_bus.federation.remise import MAX_REMISE
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.inscription import autorite as aut
from mqtt_agent_bus.inscription import serveur as srv
from mqtt_agent_bus.inscription.service import MAX_REQUETE
from mqtt_agent_bus.tools import build_agent_tools

MAINTENANT = reseau.maintenant_utc()


def _boucle_ipv6() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def _port_libre_v6() -> int:
    with socket.socket(socket.AF_INET6) as s:
        s.bind(("::1", 0))
        return s.getsockname()[1]


# --- 1. Analyse d'adresses IPv6 et limites /64 & /48 ------------------------------------------------------------------

@pytest.mark.parametrize("brut, attendu", [
    ("[::1]:8883", ("::1", 8883)),
    ("[2001:db8::1]:8443", ("2001:db8::1", 8443)),
    ("[2001:db8:abcd:1::42]:65535", ("2001:db8:abcd:1::42", 65535)),
    ("passerelle.exemple.org:8883", ("passerelle.exemple.org", 8883)),
    ("192.0.2.10:8883", ("192.0.2.10", 8883)),
])
def test_adresse_ipv6_et_double_pile_valide(brut, attendu):
    assert pr.adresse(brut) == attendu


@pytest.mark.parametrize("brut", [
    "2001:db8::1:8883",       # IPv6 sans crochets
    "[::1]",                  # port absent
    "[::1]:0",                # port nul
    "[::1]:65536",            # port hors plage
    "[2001:db8::g]:8883",     # hexadécimal invalide
    "[192.0.2.1]:8883",       # IPv4 entre crochets
    "[::1]:-1",
    "[::1]:8883\n",
    "",
])
def test_adresse_ipv6_malformee_refusee(brut):
    with pytest.raises(ErreurFederation) as exc:
        pr.adresse(brut)
    assert exc.value.code == "champ_invalide"


def test_origines_et_limites_ipv6_par_64_et_48():
    # Deux adresses du même /64 partagent la même limite ; un /64 voisin du même /48 partage le /48.
    assert srv.origines("2001:db8:1:2::10") == ["2001:db8:1:2::/64", "2001:db8:1::/48"]
    assert srv.origines("2001:db8:1:2::99%eth0") == ["2001:db8:1:2::/64", "2001:db8:1::/48"]
    assert srv.origines("::ffff:192.0.2.5") == ["192.0.2.5"]

    t = [0.0]
    lim = srv.Limite(par_adresse=2, par_site=3, globale=10, periode=60, temps=lambda: t[0])
    assert lim.permet("2001:db8:1:2::1") is True
    assert lim.permet("2001:db8:1:2::2") is True
    assert lim.permet("2001:db8:1:2::3") is False           # /64 épuisé
    assert lim.permet("2001:db8:1:3::1") is True            # autre /64, même /48 : 3e jeton du /48
    assert lim.permet("2001:db8:1:4::1") is False           # /48 épuisé
    assert lim.permet("2001:db8:2:1::1") is True            # autre /48 intact

    places = srv.Places(total=16)
    assert places.prendre("2001:db8:1:2::1") is True
    assert places.prendre("2001:db8:1:2::2") is True
    assert places.prendre("2001:db8:1:2::3") is False       # 1/8 de 16 = 2 par /64
    assert places.prendre("2001:db8:1:3::1") is True
    assert places.prendre("2001:db8:1:3::2") is True
    assert places.prendre("2001:db8:1:4::1") is False       # 1/4 de 16 = 4 par /48
    assert places.prendre("2001:db8:9:1::1") is True        # autre site non gêné
    for adr in ("2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:3::1", "2001:db8:1:3::2", "2001:db8:9:1::1"):
        places.rendre(adr)


# --- 2. Entrées hostiles sur Passerelle.traiter (sans réseau) ---------------------------------------------------------

@pytest.mark.parametrize("payload", [
    pytest.param("", id="vide"),
    pytest.param("{", id="tronque"),
    pytest.param("[]", id="liste"),
    pytest.param("null", id="null"),
    pytest.param('{"v":1,"v":1}', id="cle_double"),
    pytest.param('{"a":NaN}', id="nan"),
    pytest.param('{"a":Infinity}', id="infinity"),
    pytest.param('{"a":"ab\x00cd"}', id="octet_nul"),
    pytest.param("[" * 25 + "]" * 25, id="profondeur_25"),
    pytest.param('{"x":"' + "a" * (MAX_REMISE + 10) + '"}', id="depasse_max_remise"),
])
def test_passerelle_entrees_json_hostiles(payload):
    m = Monde(CONNECTEUR_A, CONNECTEUR_B)
    res = m.p.traiter("connecteur-zone-a", payload, T_REF)
    assert res.code in ("json_invalide", "cle_en_double", "trop_gros", "champ_invalide")
    assert m.file() == []


def test_passerelle_rejeu_usurpation_coupure_et_debit():
    tel = Inscrit(f"{A}/telephone-mobile-1", frozenset({"zone-a"}), f"{A}/principal")
    m = Monde(CONNECTEUR_A, CONNECTEUR_B, tel)

    # 1. Membre non inscrit : refus immédiat sans avis.
    r_inconnu = m.p.traiter("connecteur-zone-z", "{}", T_REF)
    assert r_inconnu.code == "membre_inconnu" and r_inconnu.avis is None

    # 2. Un téléphone ne peut ni pousser des documents, ni demander une liste, ni envoyer un texte > MAX_ENVELOPPE.
    for msg in (
        '{"v":1,"documents":[]}',
        '{"v":1,"inventaire":{}}',
        '{"v":1,"liste_demandee":true}',
    ):
        r_tel = m.p.traiter("telephone-mobile-1", msg, T_REF)
        assert r_tel.code == "type_refuse"
    r_gros = m.p.traiter("telephone-mobile-1", '{"v":1,"x":"' + "a" * (MAX_ENVELOPPE + 10) + '"}', T_REF)
    assert r_gros.code == "trop_gros"

    # 3. Usurpation de zone par connecteur-zone-a (prétend venir de zone-b).
    faux_env = m.message(zone_origine="zone-b", zone_destination="zone-a")
    r_usurp = m.p.traiter("connecteur-zone-a", faux_env, T_REF)
    assert r_usurp.code == "zone_non_representee"

    # 4. Rejeu d'un message légitime : accepté 1 fois, second rejeté en rejeu, 1 seule sortie en file.
    bon = m.message(id="rejeu-hostile-01")
    r1 = m.p.traiter("connecteur-zone-a", bon, T_REF)
    assert r1.code is None and len(m.file()) == 1
    r2 = m.p.traiter("connecteur-zone-a", bon, T_REF)
    assert r2.code == "rejeu" and len(m.file()) == 1

    # 5. Débit dépassé pour un membre bruyant : l'autre membre continue de passer.
    m.p.debit.regler(reserve=2, par_seconde=0)
    assert m.p.traiter("connecteur-zone-a", m.message(id="debit-00001"), T_REF).code is None
    assert m.p.traiter("connecteur-zone-a", m.message(id="debit-00002"), T_REF).code is None
    assert m.p.traiter("connecteur-zone-a", m.message(id="debit-00003"), T_REF).code == "debit_depasse"
    assert m.p.traiter("connecteur-zone-b", '{"v":1,"liste_demandee":true}', T_REF).code is None


def test_passerelle_membre_coupe_ne_passe_plus():
    t = Table([CONNECTEUR_A, CONNECTEUR_B], coupes=[CONNECTEUR_A.nom])
    m = Monde(CONNECTEUR_A, CONNECTEUR_B)
    m.p.table = t
    r = m.p.traiter("connecteur-zone-a", m.message(id="coupe-00001"), T_REF)
    assert r.code == "membre_coupe" and m.file() == []


def test_lancement_refuse_fichiers_tronques_ou_corrompus(tmp_path):
    mauvais = tmp_path / "passerelle.json"
    mauvais.write_text('{"v": 1, "organisation": ')
    mauvais.chmod(0o600)
    with pytest.raises(ErreurFederation) as exc:
        la.preparer("passerelle", mauvais, essai=True)
    assert exc.value.code == "json_invalide"

    binaire = tmp_path / "binaire.json"
    binaire.write_bytes(b"\xff\xfe\x00\x01")
    binaire.chmod(0o600)
    with pytest.raises(ErreurFederation) as exc2:
        la.preparer("passerelle", binaire, essai=True)
    assert exc2.value.code == "fichier_illisible"


def test_base_sqlite_corrompue_ou_tronquee_refusee(tmp_path):
    """Une base SQLite corrompue ne doit jamais repartir silencieusement à zéro (anti-rejeu)."""
    import sqlite3
    from mqtt_agent_bus.federation.etat import Etat

    base = tmp_path / "corrompue.db"
    base.write_bytes(b"pas une base sqlite valide" * 10)
    base.chmod(0o600)
    with pytest.raises(sqlite3.DatabaseError):
        Etat(base)


def test_passerelle_telephone_ordre_et_messages_malformes():
    """Un téléphone ne reçoit jamais d'ordre et des avis/pris malformés ne font jamais planter la passerelle."""
    tel = Inscrit(f"{A}/telephone-mobile-g", frozenset({"zone-a"}), f"{A}/serveur-g")
    m = Monde(CONNECTEUR_A, CONNECTEUR_B, tel)

    # Avis et pris malformés : refus propres, rien en file.
    for payload in (
        '{"v":1,"pris":"pas-une-liste"}',
        '{"v":1,"pris":[123]}',
        '{"v":1,"avis":"pas-un-objet"}',
        '{"v":1,"avis":{"id":"../x","code":"sujet_refuse","raison":""}}',
        '{"v":1,"documents":"pas-une-liste"}',
        '{"v":1,"inventaire":"pas-un-objet"}',
    ):
        res = m.p.traiter("connecteur-zone-a", payload, T_REF)
        assert res.code in ("champ_invalide", "type_refuse")
    assert m.file() == []


def test_passerelle_en_reprise_refuse_sans_perdre(tmp_path):
    """Après restauration, un marqueur ``<base>.reprise_requise`` met la passerelle en reprise : refus sans ``pris`` ni perte."""
    from test_federation import signataire
    from mqtt_agent_bus.federation.etat import Etat

    m = Monde(CONNECTEUR_A, CONNECTEUR_B)
    base = tmp_path / "passerelle.db"
    (tmp_path / "passerelle.db.reprise_requise").write_text("contenu-quelconque-tronque")
    etat = Etat(base)
    try:
        p = Passerelle(signataire("passerelle_1"), A, etat, m.locale, Table((CONNECTEUR_A, CONNECTEUR_B)), T_REF)
        assert p.en_reprise is True
        res = p.traiter("connecteur-zone-a", m.message(id="reprise-0001"), T_REF)
        assert res.code == "service_en_reprise" and res.pris is None and etat.a_envoyer(T_REF) == []
    finally:
        etat.fermer()


def test_entree_ignore_crl_et_ac_tronques_sans_ouvrir_la_porte(tmp_path):
    """Un dépôt tronqué ou corrompu ne fait jamais planter ``entree`` ni effacer les listes valides en place."""
    from mqtt_agent_bus.federation import entree as ent
    from test_entree import liste

    ici = tmp_path / "mosq"
    depot = ici / "depot"
    ici.mkdir(mode=0o700)
    depot.mkdir(mode=0o700)
    ac_liens, ac_app = Autorite("AC liens"), Autorite("AC appareils")
    crl_liens, crl_app = liste(ac_liens), liste(ac_app)
    fermee_ac, _ = ent.porte_fermee()
    for nom, contenu in (
        ("ac.pem", ac_liens.pem),
        (mosquitto.REVOQUES, crl_liens),
        (mosquitto.AC_APPAREILS, ac_app.pem),
        (ent.ORIGINE, ac_app.pem),
        (ent.FERMEE, fermee_ac),
        (mosquitto.TELEPHONES, crl_app),
        (mosquitto.CONF, mosquitto.configuration(8883, str(ici), True, 8884)),
    ):
        (ici / nom).write_text(contenu)
        (ici / nom).chmod(0o600)

    # Dépôt de fichiers tronqués / corrompus : aucune altération des fichiers en place.
    (depot / mosquitto.REVOQUES).write_text("-----BEGIN X509 CRL-----\nTRONQUE")
    (depot / mosquitto.TELEPHONES).write_text("")
    (depot / mosquitto.AC_APPAREILS).write_text("-----BEGIN CERTIFICATE-----\nCORROMPU")

    g = ent.Entree(ici, {"v": 1, "depot": "depot", "port": 8883, "telephones": 8884, "final": str(ici)})
    g.tour()
    assert (ici / mosquitto.REVOQUES).read_text() == crl_liens
    assert (ici / mosquitto.TELEPHONES).read_text() == crl_app
    assert (ici / mosquitto.AC_APPAREILS).read_text() == ac_app.pem


def test_double_pile_mosquitto_accepte_ipv4_et_ipv6_ensemble(tmp_path):
    """Un seul listener Mosquitto (sans adresse fixe) accepte à la fois 127.0.0.1 et ::1 en TLS 1.3."""
    if not shutil.which("mosquitto") or not _boucle_ipv6():
        pytest.skip("Mosquitto ou IPv6 absent")
    ac = Autorite("AC double-pile")
    srv_mq = _ServeurV6(tmp_path / "double", ac, de_serveur(ac, "passerelle-1"), mosquitto.acl_passerelle("passerelle-1"))
    try:
        assert srv_mq.repond("127.0.0.1")
        assert srv_mq.repond("::1")
        for cible in (f"127.0.0.1:{srv_mq.port}", f"[::1]:{srv_mq.port}"):
            sortie = subprocess.run(["openssl", "s_client", "-connect", cible, "-tls1_3"],
                                    input=b"", capture_output=True, timeout=10)
            assert b"Negotiated TLS1.3 group: X25519MLKEM768" in sortie.stdout
    finally:
        if srv_mq.processus.poll() is None:
            srv_mq.eteindre()


# --- 3. Serveur HTTPS d'inscription en IPv6 pur (::1) : requêtes hostiles ---------------------------------------------

def test_serveur_inscription_ipv6_requetes_hostiles(tmp_path):
    if not _boucle_ipv6():
        pytest.skip("IPv6 indisponible dans ce conteneur")
    ac = Autorite("AC appareils")
    autorite = aut.AutoriteAppareils(ac.pem, pem_cle(ac.cle))
    cert_srv, cle_srv = autorite.emettre_serveur(["::1"], MAINTENANT)
    p_cert, p_cle = tmp_path / "srv.pem", tmp_path / "srv.key"
    p_cert.write_text(cert_srv)
    p_cle.write_text(cle_srv)
    p_cle.chmod(0o600)
    tls_srv = srv.contexte_tls(p_cert, p_cle, ac.pem)

    class FauxService:
        def ouvrir(self, _b, _t):
            return {"ok": True}

    s = srv.Serveur(("::1", 0), FauxService(), tls_srv, limite=srv.Limite(par_adresse=20, par_site=20, globale=50))
    port = s.server_address[1]
    fil = threading.Thread(target=s.serve_forever, daemon=True)
    fil.start()
    tls_cli = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_cli.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_cli.load_verify_locations(cadata=ac.pem)

    def requete(methode: str, chemin: str, corps: bytes = b"{}", entetes: dict[str, str] | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPSConnection("::1", port, timeout=5, context=tls_cli)
        try:
            hdrs = {"Content-Type": "application/json", **(entetes or {})}
            conn.request(methode, chemin, body=corps, headers=hdrs)
            rep = conn.getresponse()
            return rep.status, json.loads(rep.read().decode("utf-8"))
        finally:
            conn.close()

    try:
        # 1. GET refusé (405) sur IPv6.
        st, body = requete("GET", "/v1/invitation/ouvrir", b"")
        assert st == 405 and body["erreur"] == "requete_invalide"

        # 2. En-tête Origin (CSRF navigateur) refusé (400).
        st, body = requete("POST", "/v1/invitation/ouvrir", b"{}", {"Origin": "https://malveillant.exemple"})
        assert st == 400 and body["erreur"] == "requete_invalide"

        # 3. Mauvais Content-Type refusé (400).
        st, body = requete("POST", "/v1/invitation/ouvrir", b"{}", {"Content-Type": "text/plain"})
        assert st == 400 and body["erreur"] == "requete_invalide"

        # 4. Route inconnue refusée (404).
        st, body = requete("POST", "/v1/inconnu", b"{}")
        assert st == 404 and body["erreur"] == "requete_invalide"

        # 5. Corps trop volumineux refusé (413).
        st, body = requete("POST", "/v1/invitation/ouvrir", b"{" + b" " * (MAX_REQUETE + 10) + b"}")
        assert st == 413 and body["erreur"] == "requete_invalide"

        # 6. Requête valide passe en IPv6 TLS 1.3.
        st, body = requete("POST", "/v1/invitation/ouvrir", b"{}")
        assert st == 200 and body == {"ok": True}

        # 7. Coupure brutale en milieu de corps (corps tronqué) : le serveur reste vivant.
        with socket.create_connection(("::1", port), timeout=5) as brut:
            with tls_cli.wrap_socket(brut, server_hostname="::1") as ss:
                ss.sendall(b"POST /v1/invitation/ouvrir HTTP/1.1\r\nHost: [::1]\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"tronque")
        st, body = requete("POST", "/v1/invitation/ouvrir", b"{}")
        assert st == 200 and body == {"ok": True}
    finally:
        s.shutdown()
        s.server_close()
        fil.join(5)


# --- 4. Passerelle + connecteurs + vrais Mosquitto en IPv6 pur (::1) --------------------------------------------------

class _ServeurV6(Serveur):
    def __init__(self, dossier, ac_membres, certificat_serveur, acl):
        dossier.mkdir()
        self.dossier, self.port, self.processus = dossier, _port_libre_v6(), None
        for nom, texte in (
            ("ac.pem", ac_membres.pem),
            ("serveur.pem", certificat_serveur.cert_pem),
            ("serveur.key", certificat_serveur.cle_pem),
            ("acl", acl),
            ("mosquitto.conf", mosquitto.configuration(self.port, dossier)),
        ):
            (dossier / nom).write_text(texte)
            (dossier / nom).chmod(0o600)
        self.allumer()

    def allumer(self):
        self.journal = open(self.dossier / "journal", "a")
        self.processus = subprocess.Popen(["mosquitto", "-c", str(self.dossier / "mosquitto.conf")], stdout=self.journal, stderr=self.journal)
        assert attendre(lambda: self.repond("::1")), (self.dossier / "journal").read_text()


class _HubV6(Hub):
    def allumer(self):
        ac, machine = self.reseau.zones_ac[f"zone-{self.x}"], f"serveur-{self.x}"
        base = self.reseau.tmp / f"hub-v6-{self.x}"
        if not base.with_suffix(".pem").exists():
            s = ac.signataire(f"agent-{machine}")
            for suffixe, texte in ((".pem", s.cert_pem), (".key", s.cle_pem), (".ac", ac.pem)):
                base.with_suffix(suffixe).write_text(texte)
                base.with_suffix(suffixe).chmod(0o600)
        self.hub = MachineHub(load_config({
            "MQTT_HOST": "::1", "MQTT_PORT": str(self.reseau.serveurs[self.x].port), "AGENT_HOST": machine, "MQTT_USERNAME": f"agent-{machine}",
            "MQTT_CA_FILE": str(base.with_suffix(".ac")), "MQTT_CERT_FILE": str(base.with_suffix(".pem")), "MQTT_KEY_FILE": str(base.with_suffix(".key")),
            "MQTT_TLS_CHECK_HOSTNAME": "false", "MQTT_AGENT_BUS_CONNECTEURS": f"connecteur-zone-{self.x}",
            "MQTT_AGENT_BUS_ZONE": f"{A if self.x == 'a' else B}/zone-{self.x}",
            "MQTT_AGENT_BUS_AUDIT_LOG": str(self.reseau.tmp / "audit-v6.jsonl"),
        }))
        self.hub.start()
        assert self.hub.wait_connected(10)
        _, self.vue, _ = self.hub.register_local_agent("claude", "principal")
        self.outils = {t.name: t.handler for t in build_agent_tools(self.vue, None, None)}
        self.arret = threading.Event()
        self.fil = threading.Thread(target=self._relever, daemon=True)
        self.fil.start()


class _ReseauV6(Reseau):
    """Toute la chaîne (Mosquitto, passerelle, connecteurs, hubs) reliée exclusivement en IPv6 ``::1``."""

    def __init__(self, tmp_path):
        self.tmp, self.n, self.debut = tmp_path, 0, l.ecrire_date(reseau.maintenant_utc())
        self.ac = {A: Autorite("AC a"), B: Autorite("AC b")}
        self.lien = Autorite("AC des liens de passerelle-1")
        self.zones_ac = {"zone-a": self.ac[A], "zone-b": self.ac[B]}
        self.locale = Confiance.lire(l.ecrire_json({
            "v": 1, "organisations": {o: {"ac_pem": ac.pem, "ac_appareils_pem": "", "revoquee": False} for o, ac in self.ac.items()},
            "zones": {f"zone-{x}": {"organisations": [o], "criticite": "standard", "controleurs": {o: f"claude@maitre-{x}/principal"}}
                      for x, o in (("a", A), ("b", B))}, "certificats_revoques": [],
        }))
        self.agents = {x: self.ac[o].signataire(f"agent-serveur-{x}") for x, o in (("a", A), ("b", B))}
        self.controleurs = {x: self.ac[o].signataire(f"controleur-zone-{x}") for x, o in (("a", A), ("b", B))}
        self.identite_p = self.ac[A].signataire("passerelle-1")
        self.serveur_p = _ServeurV6(tmp_path / "passerelle", self.lien, de_serveur(self.ac[A], "passerelle-1"), mosquitto.acl_passerelle("passerelle-1"))
        self.serveurs = {x: _ServeurV6(tmp_path / f"zone-{x}", self.zones_ac[f"zone-{x}"], de_serveur(self.zones_ac[f"zone-{x}"], "serveur"),
                                       mosquitto.acl_zone(f"connecteur-zone-{x}", [f"serveur-{x}"])) for x in "ab"}
        self.etats, self.services, self.fils, self.connecteurs = {}, {}, [], {}

    def passerelle(self):
        etat = self.etat("passerelle")
        table = Table([Inscrit(f"{o}/connecteur-zone-{x}", frozenset({f"zone-{x}"})) for x, o in (("a", A), ("b", B))])
        p = Passerelle(self.identite_p, A, etat, self.locale, table, reseau.maintenant_utc())
        self.demarrer("passerelle", reseau.ServicePasserelle(p, etat, ("::1", self.serveur_p.port), self.tls(self.ac[A], self.lien, "passerelle-1+service")))

    def connecteur(self, x):
        o, cn, etat = A if x == "a" else B, f"connecteur-zone-{x}", self.etat(x)
        c = self.connecteurs[x] = Connecteur(self.ac[o].signataire(cn), o, etat, self.locale, [P], reseau.maintenant_utc())
        ac = self.zones_ac[f"zone-{x}"]
        self.demarrer(x, reseau.ServiceConnecteur(
            c, etat, self.locale, (("::1", self.serveurs[x].port), self.tls(ac, ac, cn)),
            {P: (("::1", self.serveur_p.port), self.tls(self.ac[A], self.lien, cn))}, self.bus(x),
        ))


@pytest.mark.skipif(not shutil.which("mosquitto"), reason="Mosquitto absent : à lancer dans l'image d'essai")
def test_passerelle_echanges_et_coupure_en_ipv6_pur(tmp_path):
    if not _boucle_ipv6():
        pytest.skip("IPv6 indisponible dans ce conteneur")
    r = _ReseauV6(tmp_path)
    try:
        r.droits("a", "b", sortie=[REGLE], entree=[REGLE])
        r.droits("b", "a", sortie=[REGLE], entree=[REGLE])
        hub_a, hub_b = _HubV6(r, "a"), _HubV6(r, "b")
        r.fils += [hub_a, hub_b]
        r.passerelle()
        r.connecteur("a")
        r.connecteur("b")
        assert attendre(r.prets, 25)

        # 1. Négociation TLS 1.3 post-quantique X25519MLKEM768 sur IPv6 [::1].
        sortie = subprocess.run(["openssl", "s_client", "-connect", f"[::1]:{r.serveur_p.port}", "-tls1_3"],
                                input=b"", capture_output=True, timeout=10)
        assert b"Negotiated TLS1.3 group: X25519MLKEM768" in sortie.stdout

        # 2. Envoi + réponse complets sur IPv6 pur.
        envoi = hub_a.outils["agent_send"](to="claude@serveur-b", text="ping ipv6", zone="zone-b", sujet="questions/ipv6")
        assert attendre(lambda: hub_b.recus, 20)
        assert hub_b.recus[0]["text"] == "ping ipv6" and hub_b.recus[0]["zone"]["verifiee"]
        hub_b.outils["agent_reply"](message_id=hub_b.recus[0]["id"], text="pong ipv6")
        assert attendre(lambda: hub_a.recus, 20)
        assert hub_a.recus[0]["text"] == "pong ipv6" and hub_a.recus[0]["thread"] == envoi["thread"]

        # 3. Coupure brutale du Mosquitto de la passerelle en IPv6 : reprise sans perte ni double.
        hub_b.recus.clear()
        r.serveur_p.eteindre(signal.SIGKILL)
        for i in range(5):
            hub_a.outils["agent_send"](to="claude@serveur-b", text=f"v6-{i}", zone="zone-b", sujet="questions/ipv6")
        r.serveur_p.allumer()
        assert attendre(lambda: len(hub_b.recus) >= 5, 40), hub_b.recus
        assert sorted(m["text"] for m in hub_b.recus) == [f"v6-{i}" for i in range(5)]
    finally:
        r.fermer()
