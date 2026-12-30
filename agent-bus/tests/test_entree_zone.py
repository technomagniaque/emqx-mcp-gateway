"""Vrai Mosquitto d'une zone : une machine bloquée se tait et n'entend plus rien, même déjà reliée, et rien d'autre ne bouge."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import paho.mqtt.client as mqtt
import pytest

from federation_outils import pem_cle
from inscription_outils import ORG, ZONE, Essai
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_inscription_lancement import ICI
from test_reseau import Fil, attendre, de_serveur, port_libre

from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import entree as en
from mqtt_agent_bus.federation import entree_zone as ez
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto as mq
from mqtt_agent_bus.federation import partage, reseau
from mqtt_agent_bus.federation.certificats import empreinte
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.revocations import signer_revocations

pytestmark = pytest.mark.skipif(not shutil.which("mosquitto"), reason="mosquitto absent")
MACHINES, INVITEES = {"poste-a": "principal", "poste-b": "principal", "serveur-g": "principal", "poste-g": "serveur-g"}, {"ia-g1": "serveur-g", "ia-p1": "principal"}
DU_GROUPE = ("ia-g1", "poste-g")                    # invité, et certifié hors ligne


class Zone:
    def __init__(self, tmp, coupure=False):
        """``coupure`` : un blocage redémarre Mosquitto (``test_entree_zone_coupure.py``) ; sans elle, on voit ce que font les règles seules."""
        self.e, self.tmp, self.connecteur, self.ici, self.n, self.fils = Essai(), tmp, Etat(":memory:"), tmp / "mosquitto", 0, []
        self.ici.mkdir()
        self.port, self.invites, self.depot = port_libre(), port_libre(), tmp / "documents.json"
        s = de_serveur(self.e.racine, "serveur-zone-a")
        regles = mq.acl_zone("connecteur-zone-a", MACHINES, invitees=INVITEES)
        for nom, texte in {"ac.pem": self.e.racine.pem, mq.AC_APPAREILS: self.e.appareils.pem, en.FERMEE: en.porte_fermee()[0], "serveur.pem": s.cert_pem, "serveur.key": s.cle_pem, "acl": regles,
                           mq.CONF: mq.configuration(self.port, str(self.ici), appareils=self.invites), **ez.fichiers(self.depot, ORG, ZONE, self.e.texte_confiance, regles, MACHINES | INVITEES)}.items():
            (self.ici / nom).write_text(texte)
            (self.ici / nom).chmod(0o600)
        if "coupure" in (c := json.loads((self.ici / "entree.json").read_text())):
            (self.ici / "entree.json").write_text(json.dumps({**c, "coupure": coupure}))
        with open(self.ici / "journal", "a") as j:
            self.p = subprocess.Popen(["mosquitto", "-c", str(self.ici / mq.CONF)], stdout=j, stderr=j)
        self.attribuer(1)
        self.g = en.preparer(self.ici / "entree.json")
        assert attendre(lambda: self.g._pid())
        self.tour()

    def attribuer(self, version, agents=DU_GROUPE):
        texte = l.ecrire_json({"v": 1, "zone": ZONE, "souscontroleur": f"{ORG}/serveur-g", "mandats": {ORG: 1}, "version": version, "emis": l.ecrire_date(ICI()), "telephones": [],
                               "agents": list(agents)})
        self.connecteur.recevoir_attribution(at.signer_attribution(texte, [(ORG, self.e.controleur)]), self.e.confiance, ICI())
        self.deposer()

    def relancer(self):
        self.g._etat.fermer()
        os.close(self.g._etat.verrou)
        self.g = en.preparer(self.ici / "entree.json")

    def fermees(self):
        return set(re.findall(r"^user agent-(\S+)\ntopic deny #$", (self.ici / "acl").read_text(), re.M))

    def tour(self):
        self.g.tour()
        time.sleep(0.4)                             # le signal est traité entre deux tours de Mosquitto

    def deposer(self, quand=None):
        quand = quand or ICI()                      # l'heure du début de l'essai
        partage.deposer(self.depot, self.connecteur, ORG, self.connecteur.confiance(self.e.confiance, quand), quand, autorites=False)

    def bloquer(self, version, brules=(), suspendus=(), groupe=None, qui=None):
        corps = l.ecrire_json({"v": 1, "organisation": ORG, "zone": ZONE, "groupe": groupe, "mandat": 1, "version": version, "emis": l.ecrire_date(ICI()), "brules": dict(brules),
                               "preuves": [], "suspendus": list(suspendus)})
        self.connecteur.recevoir_identifiants(idf.signer_identifiants(corps, qui or self.e.controleur), self.e.confiance, ICI())
        self.deposer()

    def agent(self, machine, ac=None, port=None, cn=None, exiger=True, genre=Fil):
        self.n += 1
        groupe = INVITEES.get(machine)
        cert, cle = (ac or (self.e.appareils if groupe else self.e.racine)).emettre(cn or f"agent-{machine}", groupes=[groupe or MACHINES.get(machine, "principal")])
        a, b = self.tmp / f"{self.n}.pem", self.tmp / f"{self.n}.key"
        a.write_text(cert)
        b.write_text(pem_cle(cle))
        f = genre(NS(port=port or (self.invites if groupe else self.port)), reseau.contexte_client(self.e.racine.pem, str(a), str(b)), machine, [f"agents/msg/{machine}/#", "agents/msg/*/#"])
        self.fils.append(f)
        assert attendre(lambda: f.raisons, 15 if exiger else 1.5) or not exiger
        time.sleep(0.3)
        return f

    def ecrire(self, de, machine, vers, texte):
        de.c.publish(f"agents/msg/{vers}/claude/*/agent-{machine}", texte, qos=1)
        time.sleep(0.4)

    def fermer(self):
        for f in self.fils:
            f.fermer()
        self.g._etat.fermer()
        self.p.terminate()
        self.p.wait(10)


@pytest.fixture
def z(tmp_path):
    x = Zone(tmp_path)
    yield x
    x.fermer()


def textes(f):
    return [t for _, t in f.recus]


@pytest.mark.parametrize("m", ["poste-a", "ia-p1"])
def test_bloquee_en_pleine_connexion(z, m):
    """Certifiée hors ligne ou invitée ; reliée de nouveau, elle n'obtient rien non plus."""
    a, b = z.agent(m), z.agent("poste-b")
    z.ecrire(b, "poste-b", m, "avant")
    z.ecrire(a, m, "poste-b", "réponse")
    assert textes(a) == ["avant"] and textes(b) == ["réponse"]
    z.bloquer(1, {m: 1})
    z.tour()
    z.ecrire(b, "poste-b", m, "après")
    z.ecrire(b, "poste-b", "*", "à tous")
    z.ecrire(a, m, "poste-b", "de la bloquée")
    a2 = z.agent(m)
    z.ecrire(b, "poste-b", m, "encore")
    assert textes(a) == ["avant"] and not textes(a2)
    assert "à tous" in textes(b) and "de la bloquée" not in textes(b) and len(b.raisons) == 1


def test_chaque_autorite_a_son_ecoute(z):
    """L'autorité en ligne, volée, n'entre que chez les invités, et n'y peut prendre ni le connecteur, ni une machine certifiée hors ligne."""
    connecteur, a, b = z.agent("connecteur", cn="connecteur-zone-a"), z.agent("poste-a"), z.agent("poste-b")
    connecteur.c.subscribe("federation/v1/depot/+", 1)
    for ac, port in ((z.e.appareils, z.port), (z.e.racine, z.invites), (z.e.autre, z.invites), (z.e.autre, z.port)):
        assert not z.agent("ia-p1", ac, port, exiger=False).raisons
    for cn, m in (("connecteur-zone-a", "poste-a"), ("agent-poste-a", "poste-a")):
        intrus = z.agent(m, z.e.appareils, z.invites, cn=cn)
        intrus.c.subscribe([("federation/v1/depot/+", 1), ("agents/msg/#", 1), ("agents/presence/#", 1)])
        time.sleep(0.3)
        z.ecrire(b, "poste-b", "poste-a", f"pour a, {cn}")
        z.ecrire(intrus, m, "poste-b", "faux")
        intrus.c.publish("federation/v1/refus/agent-poste-b", "faux", qos=1)
        b.c.publish("federation/v1/depot/agent-poste-b", "dépôt", qos=1)
        time.sleep(0.4)
        assert not intrus.recus and "faux" not in textes(b)
    assert len(a.recus) == 2 and textes(connecteur) == ["dépôt"] * 2 and len(connecteur.raisons) == len(a.raisons) == 1


def test_autorite_des_appareils_revoquee(z):
    corps = l.ecrire_json({"v": 1, "organisation": ORG, "mandat": 1, "version": 1, "emis": l.ecrire_date(ICI()), "revoques": [empreinte(z.e.appareils.cert)], "groupes": [], "pour_zone": None,
                           "documents_gardes": []})
    z.connecteur.recevoir_revocations(signer_revocations(corps, z.e.secours), z.e.confiance, ICI())
    z.deposer()
    z.tour()
    assert z.p.wait(10) == 0 and (z.ici / mq.AC_APPAREILS).read_text() == (z.ici / en.FERMEE).read_text()
    with open(z.ici / "journal", "a") as j:
        z.p = subprocess.Popen(["mosquitto", "-c", str(z.ici / mq.CONF)], stdout=j, stderr=j)
    assert attendre(lambda: z.g._pid()) and z.agent("poste-a").raisons and not z.agent("ia-p1", exiger=False).raisons


def test_suspension_reversible_et_remplacante(z):
    a, b = z.agent("poste-a"), z.agent("poste-b")
    z.bloquer(1, suspendus=["poste-a"])
    z.tour()
    z.ecrire(b, "poste-b", "poste-a", "un")
    z.bloquer(2)
    z.tour()
    z.ecrire(b, "poste-b", "poste-a", "deux")
    assert textes(a) == ["deux"] and (z.ici / "acl").read_text() == (z.ici / "acl.origine").read_text()
    z.bloquer(3, {"poste-a": 2})
    z.tour()
    assert (z.ici / "acl").read_text().startswith("user agent-poste-a\ntopic deny #\n\nuser agent-poste-a.r2\ntopic deny #\n\nuser connecteur-zone-a\n")


def test_un_sous_controleur_n_arrete_que_ses_agents(z):
    z.bloquer(1, {"poste-a": 1, "ia-g1": 1}, groupe="serveur-g", qui=z.e.chef_g)
    z.tour()
    regles = (z.ici / "acl").read_text()
    assert "user agent-ia-g1\ntopic deny #" in regles and "user agent-poste-a\ntopic deny #" not in regles


def test_groupe_revoque(z):
    corps = l.ecrire_json({"v": 1, "organisation": ORG, "mandat": 1, "version": 1, "emis": l.ecrire_date(ICI()), "revoques": [], "groupes": ["serveur-g"], "pour_zone": None, "documents_gardes": []})
    z.connecteur.recevoir_revocations(signer_revocations(corps, z.e.secours), z.e.confiance, ICI())
    z.deposer()
    z.tour()
    regles = (z.ici / "acl").read_text()
    assert all(f"user agent-{m}\ntopic deny #" in regles for m in (*DU_GROUPE, "serveur-g")) and regles.count("deny") == 4 and "user OU=serveur-g,CN=agent-ia-g1\ntopic deny #" in regles


def test_le_depot_ne_rouvre_rien(z, caplog):
    ancien = z.depot.read_text()
    z.bloquer(1, {"poste-a": 1})
    z.tour()
    ferme = (z.ici / "acl").read_text()
    falsifie = json.loads(z.depot.read_text())
    falsifie["lots"] = [x.replace("poste-a", "poste-x") for x in falsifie["lots"]]
    for texte in (ancien, l.ecrire_json(falsifie), "", "{}"):
        z.depot.write_text(texte)
        z.tour()
        assert (z.ici / "acl").read_text() == ferme
    z.g._etat.fermer()
    import os
    os.close(z.g._etat.verrou)
    z.depot.write_text(ancien)
    z.g = en.preparer(z.ici / "entree.json")                 # relancé : les numéros vus sont sur le disque
    z.tour()
    assert (z.ici / "acl").read_text() == ferme


def test_base_restauree_ne_leve_aucun_refus(z):
    z.bloquer(1, suspendus=["poste-a"])
    z.tour()
    ferme, vieux = (z.ici / "acl").read_text(), z.depot.read_text()
    z.g._etat.fermer()
    os.close(z.g._etat.verrou)
    (z.ici / "entree.db").rename(z.ici / "perdue.db")                   # la base revient à avant la suspension
    marqueur = z.ici / "entree.db.reprise_requise"
    marqueur.mkdir()                                                     # même impossible à lire ou à effacer, il ferme
    z.depot.write_text(vieux.replace('"lots":[', '"lots":[],"x":['))
    z.g = en.preparer(z.ici / "entree.json")
    z.tour()
    assert z.fermees() == {"poste-a", *DU_GROUPE} and "user agent-poste-a\ntopic deny #" in ferme
    z.g._depot.emis = datetime.now(timezone.utc) + timedelta(seconds=5)
    z.tour()
    assert marqueur.exists() and z.g._etat.reprise.active
    marqueur.rmdir()
    marqueur.write_text("")
    z.bloquer(2)
    z.g._depot._marque = None
    z.tour()
    z.g._depot.emis = datetime.now(timezone.utc) + timedelta(seconds=5)
    z.tour()
    assert not marqueur.exists()
    z.g._tours = 0
    z.tour()
    assert (z.ici / "acl").read_text() == (z.ici / "acl.origine").read_text()          # la levée de la suspension est connue


def test_vieux_depot_dit_mais_ne_ferme_pas_la_zone(z, caplog):
    z.g._horloge = lambda: ICI() + timedelta(minutes=11)
    z.tour()
    z.tour()
    assert caplog.text.count("plus de 10 minutes") == 1 and "deny" not in (z.ici / "acl").read_text()


def test_fichier_refuse(z):
    c = json.loads((z.ici / "entree.json").read_text())
    for change in ({"zone": "zone-b"}, {"zone": "zone-x"}, {"base": ":memory:"}, {"port": 1}, {"machines": []}, {"machines": {"ia-g1": "pas un groupe"}}, {"machines": {"pas une machine": "serveur-g"}}):
        (z.ici / "e2.json").write_text(json.dumps({**c, **change}))
        (z.ici / "e2.json").chmod(0o600)
        with pytest.raises(ErreurFederation):
            en.preparer(z.ici / "e2.json", essai=True)


class Lent(Fil):
    """Garde sa session quand il part : ses messages l'attendent sur le serveur."""

    def __init__(self, serveur, tls, cn, sujets=()):
        self.recus, self.raisons = [], []
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"essai-{cn}", protocol=mqtt.MQTTv5)
        self.c.tls_set_context(tls)
        self.c.on_message = lambda _c, _u, m: self.recus.append((m.topic, m.payload.decode()))
        self.c.on_connect = lambda c, _u, _f, r, _p: [self.raisons.append(r), *(c.subscribe(s, qos=1) for s in sujets)]
        garder = mqtt.Properties(mqtt.PacketTypes.CONNECT)
        garder.SessionExpiryInterval = 3600
        self.preparer()
        self.c.connect_async("127.0.0.1", serveur.port, clean_start=False, properties=garder)
        self.c.loop_start()

    def preparer(self):
        pass


@pytest.mark.parametrize("m", DU_GROUPE)
def test_la_liste_d_un_groupe_ferme_aussi_la_lecture(z, m):
    """Invité ou certifié hors ligne, déjà relié : hors de la liste, plus rien ; remis dedans, il revient. Les autres ne sont pas coupés."""
    a, b = z.agent(m), z.agent("poste-b")
    z.ecrire(b, "poste-b", m, "avant")
    assert textes(a) == ["avant"]
    z.attribuer(2, [x for x in DU_GROUPE if x != m])
    z.tour()
    z.ecrire(b, "poste-b", m, "après")
    z.ecrire(b, "poste-b", "*", "à tous")
    z.ecrire(a, m, "poste-b", "du retiré")
    a.fermer()                                      # un seul nom, une seule connexion : les deux se couperaient l'une l'autre
    a2 = z.agent(m)
    z.ecrire(b, "poste-b", m, "encore")
    assert textes(a) == ["avant"] and not textes(a2) and "du retiré" not in textes(b) and len(b.raisons) == 1 and z.fermees() == {m}
    z.attribuer(3)
    z.tour()
    z.ecrire(b, "poste-b", m, "revenu")
    assert "revenu" in textes(a2) and not z.fermees()


def test_un_message_retenu_ne_se_lit_plus(z):
    b = z.agent("poste-b")
    for sujet in ("agents/msg/*/claude/*/agent-poste-b", "agents/msg/ia-g1/claude/*/agent-poste-b"):
        b.c.publish(sujet, "retenu", qos=1, retain=True)
    time.sleep(0.4)
    assert textes(z.agent("ia-g1")) == ["retenu"] * 2
    z.attribuer(2, ["poste-g"])
    z.tour()
    assert not textes(z.agent("ia-g1"))


def test_une_session_gardee_ne_rend_pas_sa_file(z):
    """Parti en gardant sa session : ce qui l'attendait au moment du retrait ne lui est jamais remis."""
    a, b = z.agent("ia-g1", genre=Lent), z.agent("poste-b")
    a.fermer()
    z.ecrire(b, "poste-b", "ia-g1", "en attente")
    z.attribuer(2, ["poste-g"])
    z.tour()
    assert not textes(z.agent("ia-g1", genre=Lent))


def test_une_session_gardee_rend_sa_file_sans_retrait(z):
    """Témoin du précédent : sans retrait, la file arrive bien."""
    a, b = z.agent("ia-g1", genre=Lent), z.agent("poste-b")
    a.fermer()
    z.ecrire(b, "poste-b", "ia-g1", "en attente")
    assert textes(z.agent("ia-g1", genre=Lent)) == ["en attente"]


class SansAccuse(Lent):
    """Reçoit sans accuser réception : Mosquitto s'arrête à 20 messages, les suivants attendent chez lui."""

    def __init__(self, *a):
        self.mids = []
        super().__init__(*a)

    def preparer(self):
        self.c.manual_ack_set(True)
        self.c.on_message = lambda _c, _u, m: (self.recus.append((m.topic, m.payload.decode())), self.mids.append(m.mid))

    def accuser(self):
        for _ in range(5):
            mids, self.mids = self.mids, []
            for mid in mids:
                self.c.ack(mid, 1)
            time.sleep(0.3)


@pytest.mark.parametrize("arret", ["retrait", "blocage"])
def test_rien_d_ecrit_apres_l_arret_n_arrive_meme_en_retard(z, arret):
    """Limite écrite au contrat : un client encore relié peut recevoir ce qui l'attendait déjà. Jamais ce qui est écrit après, et plus rien dès que sa connexion est coupée."""
    a, temoin, b = z.agent("ia-g1", genre=SansAccuse), z.agent("ia-p1"), z.agent("poste-b")
    for i in range(30):
        b.c.publish("agents/msg/ia-g1/claude/*/agent-poste-b", f"avant {i}", qos=1)
    assert attendre(lambda: len(a.recus) == 20)
    if arret == "retrait":
        z.attribuer(2, ["poste-g"])
    else:
        z.bloquer(1, {"ia-g1": 1})
    z.tour()
    z.ecrire(b, "poste-b", "ia-g1", "après")
    z.ecrire(b, "poste-b", "*", "après, à tous")
    a.accuser()
    assert "après, à tous" in textes(temoin)
    assert set(textes(a)) <= {f"avant {i}" for i in range(30)}
    print("reçus en tout :", len(a.recus))


@pytest.mark.parametrize("arret", ["retrait", "blocage"])
def test_connexion_coupee_la_file_est_perdue(z, arret):
    a, b = z.agent("ia-g1", genre=SansAccuse), z.agent("poste-b")
    for i in range(30):
        b.c.publish("agents/msg/ia-g1/claude/*/agent-poste-b", f"avant {i}", qos=1)
    assert attendre(lambda: len(a.recus) == 20)
    if arret == "retrait":
        z.attribuer(2, ["poste-g"])
    else:
        z.bloquer(1, {"ia-g1": 1})
    z.tour()
    a.fermer()
    assert not textes(z.agent("ia-g1", genre=Lent))


def test_sans_liste_le_groupe_reste_ferme(z, tmp_path):
    """Dès le dossier préparé, avant le premier tour, puis après un redémarrage sans aucun document."""
    assert set(re.findall(r"^user agent-(\S+)\ntopic deny #$", ez.fichiers(z.depot, ORG, ZONE, z.e.texte_confiance, (z.ici / "acl.origine").read_text(), MACHINES | INVITEES)["acl"], re.M)) == {*DU_GROUPE}
    z.g._etat.fermer()
    os.close(z.g._etat.verrou)
    (z.ici / "entree.db").rename(z.ici / "perdue.db")
    z.depot.rename(tmp_path / "ailleurs.json")
    z.g = en.preparer(z.ici / "entree.json")
    z.tour()
    assert z.fermees() == {*DU_GROUPE}
    z.deposer()
    z.tour()
    assert not z.fermees()


def test_une_ancienne_liste_ne_rend_rien(z):
    ancien = z.depot.read_text()
    z.attribuer(2, ["poste-g"])
    z.tour()
    z.depot.write_text(ancien)
    z.tour()
    assert z.fermees() == {"ia-g1"}
    z.relancer()
    z.tour()
    assert z.fermees() == {"ia-g1"}


def test_base_restauree_le_groupe_attend_un_depot_neuf(z):
    """Tout le dossier revient à avant le retrait, règles comprises : la vieille liste ne prouve plus rien."""
    vieux, regles = z.depot.read_text(), (z.ici / "acl").read_text()
    z.attribuer(2, ["poste-g"])
    z.tour()
    z.g._etat.fermer()
    os.close(z.g._etat.verrou)
    for p in z.ici.glob("entree.db*"):
        p.rename(z.ici / f"perdue-{p.name}")
    z.depot.write_text(vieux)
    (z.ici / "acl").write_text(regles)
    (z.ici / "entree.db.reprise_requise").write_text("")
    z.g = en.preparer(z.ici / "entree.json")
    z.tour()
    assert z.fermees() == {*DU_GROUPE}
    time.sleep(1.1)                                 # un dépôt se date à la seconde : celui-ci est plus récent que la restauration
    z.deposer(datetime.now(timezone.utc))
    z.tour()
    assert z.fermees() == {"ia-g1"}


def test_le_groupe_ecrit_ici_doit_etre_celui_de_la_liste():
    """Même règle qu'à la passerelle : dans la liste sans l'avoir dit, ou d'un autre groupe, il est fermé. Une remplaçante suit son nom d'origine, avec tous ses numéros."""
    e = Essai()
    def fermees(blocages=(), **machines):
        machines = {k.replace("_", "-").replace("-r2", ".r2"): v for k, v in machines.items()}
        i = NS(blocages=lambda o, z: list(blocages), suspendus=lambda o, z: [])
        return ez.refusees(ZONE, e.confiance, e.attributions, i, ORG, machines)
    assert fermees(ia_g1="serveur-g", ia_p1="principal", serveur_g="principal") == set()
    assert fermees(ia_g1="principal") == fermees(ia_g1="serveur-h") == {"ia-g1"}
    assert fermees(ia_x_r2="serveur-g") == {"ia-x", "ia-x.r2"}                          # même sans connaître encore le remplacement
    assert fermees([("ia-g1", None, 1, 2)], ia_g1_r2="serveur-g") == {"ia-g1"}
    assert fermees([("ia-x", None, 1, 2)], ia_x_r2="serveur-g") == {"ia-x", "ia-x.r2"} == fermees([("ia-x", None, 1, 2)], ia_x="serveur-g")
