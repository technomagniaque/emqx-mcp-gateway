"""Vrai Mosquitto d'une zone : une machine bloquée se tait et n'entend plus rien, même déjà reliée, et rien d'autre ne bouge."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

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
MACHINES, INVITEES = ("poste-a", "poste-b", "serveur-g"), {"ia-g1": "serveur-g", "ia-p1": "principal"}


class Zone:
    def __init__(self, tmp):
        self.e, self.tmp, self.connecteur, self.ici, self.n, self.fils = Essai(), tmp, Etat(":memory:"), tmp / "mosquitto", 0, []
        self.ici.mkdir()
        self.port, self.invites, self.depot = port_libre(), port_libre(), tmp / "documents.json"
        s = de_serveur(self.e.racine, "serveur-zone-a")
        regles = mq.acl_zone("connecteur-zone-a", MACHINES, invitees=INVITEES)
        for nom, texte in {"ac.pem": self.e.racine.pem, mq.AC_APPAREILS: self.e.appareils.pem, en.FERMEE: en.porte_fermee()[0], "serveur.pem": s.cert_pem, "serveur.key": s.cle_pem, "acl": regles,
                           mq.CONF: mq.configuration(self.port, str(self.ici), appareils=self.invites), **ez.fichiers(self.depot, ORG, ZONE, self.e.texte_confiance, regles)}.items():
            (self.ici / nom).write_text(texte)
            (self.ici / nom).chmod(0o600)
        with open(self.ici / "journal", "a") as j:
            self.p = subprocess.Popen(["mosquitto", "-c", str(self.ici / mq.CONF)], stdout=j, stderr=j)
        texte = l.ecrire_json({"v": 1, "zone": ZONE, "souscontroleur": f"{ORG}/serveur-g", "mandats": {ORG: 1}, "version": 1, "emis": l.ecrire_date(ICI()), "telephones": [], "agents": ["ia-g1"]})
        self.connecteur.recevoir_attribution(at.signer_attribution(texte, [(ORG, self.e.controleur)]), self.e.confiance, ICI())
        self.deposer()
        self.g = en.preparer(self.ici / "entree.json")
        assert attendre(lambda: self.g._pid())
        self.tour()

    def tour(self):
        self.g.tour()
        time.sleep(0.4)                             # le signal est traité entre deux tours de Mosquitto

    def deposer(self):
        partage.deposer(self.depot, self.connecteur, ORG, self.connecteur.confiance(self.e.confiance, ICI()), ICI(), autorites=False)

    def bloquer(self, version, brules=(), suspendus=(), groupe=None, qui=None):
        corps = l.ecrire_json({"v": 1, "organisation": ORG, "zone": ZONE, "groupe": groupe, "mandat": 1, "version": version, "emis": l.ecrire_date(ICI()), "brules": dict(brules),
                               "preuves": [], "suspendus": list(suspendus)})
        self.connecteur.recevoir_identifiants(idf.signer_identifiants(corps, qui or self.e.controleur), self.e.confiance, ICI())
        self.deposer()

    def agent(self, machine, ac=None, port=None, cn=None, exiger=True):
        self.n += 1
        groupe = INVITEES.get(machine)
        cert, cle = (ac or (self.e.appareils if groupe else self.e.racine)).emettre(cn or f"agent-{machine}", groupes=[groupe or "principal"])
        a, b = self.tmp / f"{self.n}.pem", self.tmp / f"{self.n}.key"
        a.write_text(cert)
        b.write_text(pem_cle(cle))
        f = Fil(NS(port=port or (self.invites if groupe else self.port)), reseau.contexte_client(self.e.racine.pem, str(a), str(b)), machine, [f"agents/msg/{machine}/#", "agents/msg/*/#"])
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
    assert all(f"user agent-{m}\ntopic deny #" in regles for m in ("ia-g1", "serveur-g")) and regles.count("deny") == 3 and "user OU=serveur-g,CN=agent-ia-g1\ntopic deny #" in regles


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
    assert (z.ici / "acl").read_text() == ferme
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
    from datetime import timedelta
    z.g._horloge = lambda: ICI() + timedelta(minutes=11)
    z.tour()
    z.tour()
    assert caplog.text.count("plus de 10 minutes") == 1 and "deny" not in (z.ici / "acl").read_text()


def test_fichier_refuse(z):
    c = json.loads((z.ici / "entree.json").read_text())
    for change in ({"zone": "zone-b"}, {"zone": "zone-x"}, {"base": ":memory:"}, {"port": 1}):
        (z.ici / "e2.json").write_text(json.dumps({**c, **change}))
        (z.ici / "e2.json").chmod(0o600)
        with pytest.raises(ErreurFederation):
            en.preparer(z.ici / "e2.json", essai=True)
