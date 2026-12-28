"""Vrai Mosquitto d'une zone : une machine bloquée se tait et n'entend plus rien, même déjà reliée, et rien d'autre ne bouge."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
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
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.revocations import signer_revocations

pytestmark = pytest.mark.skipif(not shutil.which("mosquitto"), reason="mosquitto absent")
MACHINES = ("poste-a", "poste-b", "ia-g1", "serveur-g")


class Zone:
    def __init__(self, tmp):
        self.e, self.tmp, self.connecteur, self.ici, self.n, self.fils = Essai(), tmp, Etat(":memory:"), tmp / "mosquitto", 0, []
        self.ici.mkdir()
        self.port, self.depot = port_libre(), tmp / "documents.json"
        s = de_serveur(self.e.racine, "serveur-zone-a")
        regles = mq.acl_zone("connecteur-zone-a", MACHINES)
        for nom, texte in {"ac.pem": self.e.racine.pem + self.e.appareils.pem, "serveur.pem": s.cert_pem, "serveur.key": s.cle_pem, "acl": regles,
                           mq.CONF: mq.configuration(self.port, str(self.ici)), **ez.fichiers(self.depot, ORG, ZONE, self.e.texte_confiance, regles)}.items():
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

    def agent(self, machine, ac=None):
        self.n += 1
        cert, cle = (ac or self.e.appareils).emettre(f"agent-{machine}")
        a, b = self.tmp / f"{self.n}.pem", self.tmp / f"{self.n}.key"
        a.write_text(cert)
        b.write_text(pem_cle(cle))
        f = Fil(NS(port=self.port), reseau.contexte_client(self.e.racine.pem, str(a), str(b)), machine, [f"agents/msg/{machine}/#", "agents/msg/*/#"])
        self.fils.append(f)
        assert attendre(lambda: f.raisons)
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


@pytest.mark.parametrize("hors_ligne", [False, True])
def test_bloquee_en_pleine_connexion(z, hors_ligne):
    """Quelle que soit l'autorité qui l'a certifiée ; reliée de nouveau, elle n'obtient rien non plus."""
    a, b = z.agent("poste-a", z.e.racine if hors_ligne else None), z.agent("poste-b")
    z.ecrire(b, "poste-b", "poste-a", "avant")
    assert textes(a) == ["avant"]
    z.bloquer(1, {"poste-a": 1})
    z.tour()
    z.ecrire(b, "poste-b", "poste-a", "après")
    z.ecrire(b, "poste-b", "*", "à tous")
    z.ecrire(a, "poste-a", "poste-b", "de la bloquée")
    a2 = z.agent("poste-a")
    z.ecrire(b, "poste-b", "poste-a", "encore")
    assert textes(a) == ["avant"] and not textes(a2)
    assert "à tous" in textes(b) and "de la bloquée" not in textes(b) and len(b.raisons) == 1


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
    assert all(f"user agent-{m}\ntopic deny #" in regles for m in ("ia-g1", "serveur-g")) and regles.count("deny") == 2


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
