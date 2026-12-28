"""Deux organisations, chacune sa passerelle et son serveur MQTT ; passerelle-1 appelle passerelle-2. Quatre vrais Mosquitto."""
from __future__ import annotations

import json
import shutil
import signal
import time
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest
from federation_outils import Autorite
from test_connecteur import P2, avis
from test_federation import MAINTENANT
from test_relais import A, B, CONNECTEUR_A, CONNECTEUR_B, VOISINE, Monde
from test_reseau import REGLE, Hub, Reseau, Serveur, attendre, de_serveur, envoyer, recus

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import connecteur, mosquitto, reseau
from mqtt_agent_bus.federation.connecteur import Connecteur
from mqtt_agent_bus.federation.relais import Inscrit, Passerelle, Table
from mqtt_agent_bus.federation.configuration import signer_configuration
from mqtt_agent_bus.federation.remise import inventaire

reel = pytest.mark.skipif(not shutil.which("mosquitto"), reason="Mosquitto absent : à lancer dans l'image d'essai")
P1, P3 = f"{A}/passerelle-1", f"{B}/passerelle-3"


class Deux(Reseau):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.lien2, self.identite_p2 = Autorite("AC des liens de passerelle-2"), self.ac[B].signataire("passerelle-2")
        self.serveur_p2 = Serveur(tmp_path / "passerelle2", self.lien2, de_serveur(self.ac[B], "passerelle-2"), mosquitto.acl_passerelle("passerelle-2"))

    def passerelle(self):
        etat = self.etat("passerelle")
        table = Table([Inscrit(f"{A}/connecteur-zone-a", frozenset({"zone-a"})), Inscrit(P2, frozenset({"zone-b"}))])
        p = Passerelle(self.identite_p, A, etat, self.locale, table, reseau.maintenant_utc(), ["zone-a"])
        self.demarrer("passerelle", reseau.ServicePasserelle(
            p, etat, ("127.0.0.1", self.serveur_p.port), self.tls(self.ac[A], self.lien, "passerelle-1+service"), locale=self.locale,
            voisines={P2: (("127.0.0.1", self.serveur_p2.port), self.tls(self.ac[B], self.lien2, "passerelle-1"))}))

    def voisines_de_2(self):
        return {}

    def passerelle2(self, vers_b=f"{B}/connecteur-zone-b"):
        etat = self.etat("passerelle2")
        table = Table([Inscrit(vers_b, frozenset({"zone-b"})), Inscrit(P1, frozenset({"zone-a"}))])
        p = Passerelle(self.identite_p2, B, etat, self.locale, table, reseau.maintenant_utc())
        self.demarrer("passerelle2", reseau.ServicePasserelle(
            p, etat, ("127.0.0.1", self.serveur_p2.port), self.tls(self.ac[B], self.lien2, "passerelle-2+service"), locale=self.locale, voisines=self.voisines_de_2()))

    def chez_b(self):
        return P2, self.serveur_p2, self.lien2

    def connecteur(self, x):
        if x == "a":
            return super().connecteur(x)
        etat, cn, ac = self.etat("b"), "connecteur-zone-b", self.zones_ac["zone-b"]
        nom, serveur, lien = self.chez_b()
        c = Connecteur(self.ac[B].signataire(cn), B, etat, self.locale, [nom], reseau.maintenant_utc())
        self.demarrer("b", reseau.ServiceConnecteur(c, etat, self.locale, (("127.0.0.1", self.serveurs["b"].port), self.tls(ac, ac, cn)),
                                                    {nom: (("127.0.0.1", serveur.port), self.tls(self.ac[B], lien, cn))}, self.bus("b")))

    def prets(self):
        return super().prets() and len({q.zone for q in self.etats["passerelle2"].droits(self.locale, reseau.maintenant_utc())}) == 2

    def fermer(self):
        super().fermer()
        if self.serveur_p2.processus.poll() is None:
            self.serveur_p2.eteindre()


class Mutuel(Deux):
    """Chacune appelle l'autre : deux liens ouverts en même temps."""

    def voisines_de_2(self):
        return {P1: (("127.0.0.1", self.serveur_p.port), self.tls(self.ac[A], self.lien, "passerelle-2"))}


class Chaine(Deux):
    """zone-a, passerelle-1, passerelle-2, passerelle-3, zone-b."""

    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.lien3, self.identite_p3 = Autorite("AC des liens de passerelle-3"), self.ac[B].signataire("passerelle-3")
        self.serveur_p3 = Serveur(tmp_path / "passerelle3", self.lien3, de_serveur(self.ac[B], "passerelle-3"), mosquitto.acl_passerelle("passerelle-3"))

    def voisines_de_2(self):
        return {P3: (("127.0.0.1", self.serveur_p3.port), self.tls(self.ac[B], self.lien3, "passerelle-2"))}

    def chez_b(self):
        return P3, self.serveur_p3, self.lien3

    def passerelle2(self):
        etat = self.etat("passerelle3")
        table = Table([Inscrit(f"{B}/connecteur-zone-b", frozenset({"zone-b"})), Inscrit(P2, frozenset({"zone-a"}))])
        p = Passerelle(self.identite_p3, B, etat, self.locale, table, reseau.maintenant_utc())
        self.demarrer("passerelle3", reseau.ServicePasserelle(p, etat, ("127.0.0.1", self.serveur_p3.port), self.tls(self.ac[B], self.lien3, "passerelle-3+service")))
        super().passerelle2(P3)

    def fermer(self):
        super().fermer()
        self.serveur_p3.eteindre()


@pytest.fixture
def r(tmp_path, request):
    x = getattr(request, "param", Deux)(tmp_path)
    x.droits("a", "b", sortie=[REGLE])
    x.droits("b", "a", entree=[{**REGLE, "sujets": ["questions/materiel"]}])
    x.recepteur, x.hub_a = Hub(x, "b"), Hub(x, "a")
    x.fils += [x.recepteur, x.hub_a]
    # Une machine n'a qu'une connexion : un second client au même certificat couperait son hub. Tout part donc par lui.
    x.emetteur = NS(publier=lambda sujet, texte: x.hub_a.hub._client.publish(sujet, texte, qos=1).wait_for_publish(10))
    x.passerelle2()
    x.passerelle()
    x.connecteur("a")
    x.connecteur("b")
    yield x
    x.fermer()


@reel
@pytest.mark.parametrize("r, chemin", [(Deux, [P1, P2]), (Mutuel, [P1, P2]), (Chaine, [P1, P2, P3])], indirect=["r"])
def test_d_une_passerelle_a_l_autre(r, chemin):
    """Les documents font le tour des deux passerelles, puis le message suit ; chaque file se vide."""
    assert attendre(r.prets, 25)
    envoyer(r, "message-0001")
    assert attendre(lambda: r.recepteur.recus)
    assert r.recepteur.recus[0]["zone"]["chemin"] == [f"{A}/connecteur-zone-a", *chemin]
    time.sleep(1)
    assert len(r.recepteur.recus) == 1
    assert attendre(lambda: not any(x.a_envoyer(reseau.maintenant_utc()) for x in r.etats.values()))


@reel
def test_voisine_tuee_puis_revenue(r):
    assert attendre(r.prets, 25)
    r.arreter("passerelle2")
    for n in range(5):
        envoyer(r, f"message-{n:04}", texte=str(n))
    time.sleep(1)
    r.serveur_p2.eteindre(signal.SIGKILL)
    r.serveur_p2.allumer()
    r.passerelle2()
    assert attendre(lambda: len(recus(r)) >= 5, 40), recus(r)
    assert attendre(lambda: not r.etats["passerelle"].a_envoyer(reseau.maintenant_utc()))
    assert sorted(map(int, recus(r))) == list(range(5))


@reel
def test_refus_de_la_voisine_rendu_a_l_auteur(r):
    """passerelle-1 n'est pas encore au courant d'une règle retirée ; la voisine refuse, et l'auteur l'apprend."""
    assert attendre(r.prets, 25)
    p1 = r.services["passerelle"]._p
    p1._entrer = lambda *a: None
    r.services["passerelle2"]._p._entrer = _refuser
    envoyer(r, "message-0001")
    assert attendre(lambda: r.hub_a.recus)
    m = r.hub_a.recus[0]
    assert m["to"] == "claude@serveur-a" and m["zone"]["verifiee"] and m["zone"]["avis"]["code"] == "sujet_refuse" and m["zone"]["avis"]["definitif"]
    assert not r.recepteur.recus


def _refuser(*_a):
    raise l.ErreurFederation("sujet_refuse", "essai")


def test_avis_seulement_de_la_passerelle_a_qui_le_message_est_confie():
    autre = Inscrit(f"{B}/passerelle-3", frozenset({"zone-b"}))
    m = Monde(CONNECTEUR_A, VOISINE, autre)
    m.deposer("connecteur-zone-a", m.message(id="message-un"))
    [(vers, _)] = m.file()
    assert vers == "passerelle-2"
    r = m.p.traiter("passerelle-3", avis("message-un"), MAINTENANT)
    assert (r.code, r.avis) == ("avis_sans_objet", None) and len(m.file()) == 1
    for cn, code in (("connecteur-zone-a", "type_refuse"), ("passerelle-2", None), ("passerelle-2", "avis_sans_objet")):
        r = m.p.traiter(cn, avis("message-un"), MAINTENANT)
        assert (r.code, r.avis, r.pris) == (code, None, None)                 # jamais de réponse à un avis
    [_, (cn, texte)] = m.file()
    assert cn == "connecteur-zone-a" and json.loads(texte)["avis"]["code"] == "destinataire_refuse" and "consignes" not in texte
    assert m.p.traiter("passerelle-2", avis(None), MAINTENANT).avis is None


def test_voisine_non_inscrite_refusee():
    m = Monde(CONNECTEUR_A, CONNECTEUR_B)
    with pytest.raises(l.ErreurFederation):
        reseau.ServicePasserelle(m.p, m.etat, ("::1", 1), None, locale=m.locale, voisines={P2: (("::1", 2), None)})




def test_moitie_d_accord_montree_a_la_passerelle_mais_pas_a_la_zone():
    m = Monde(CONNECTEUR_A, CONNECTEUR_B, VOISINE, Inscrit(f"{B}/passerelle-3", frozenset({"zone-c"})), droits=("sortie",))
    vus = {cn: {lieu for lieu in m.p._visibles(m.p.table.membre(cn), inventaire(m.etat, MAINTENANT)) if "zone-a" in lieu}
           for cn in ("connecteur-zone-b", "passerelle-2", "passerelle-3")}
    assert vus == {"connecteur-zone-b": set(), "passerelle-2": {"droits/zone-a/zone-b"}, "passerelle-3": set()}


@reel
@pytest.mark.parametrize("r", [Mutuel], indirect=True)
def test_un_des_deux_liens_tombe(r):
    """Le serveur de passerelle-2 meurt : passerelle-1 passe par le sien, où passerelle-2 est encore connectée."""
    assert attendre(r.prets, 25)
    r.serveur_p2.eteindre(signal.SIGKILL)
    envoyer(r, "message-0001")
    assert attendre(lambda: r.etats["b"] and not r.etats["passerelle"].a_envoyer(reseau.maintenant_utc())
                    and r.etats["passerelle2"].a_envoyer(reseau.maintenant_utc()), 20)
    r.serveur_p2.allumer()
    assert attendre(lambda: recus(r) == ["bonjour"], 40)


@reel
@pytest.mark.parametrize("r", [Chaine], indirect=True)
def test_avis_remonte_toute_la_chaine(r):
    assert attendre(r.prets, 25)
    for nom in ("passerelle", "passerelle2"):
        r.services[nom]._p._entrer = lambda *a: None
    r.services["passerelle3"]._p._entrer = _refuser
    envoyer(r, "message-0001")
    assert attendre(lambda: r.hub_a.recus) and r.hub_a.recus[0]["zone"]["avis"]["code"] == "sujet_refuse"


@reel
@pytest.mark.parametrize("r", [Deux, Mutuel, Chaine], indirect=True)
def test_presence_de_l_autre_zone(r):
    def vue(x):
        return r.services[x]._c.zones_presentes
    assert attendre(lambda: vue("a") == {"zone-b": True} and vue("b") == {"zone-a": True}, 25)
    r.services.pop("b").arreter()                                      # arrêt propre, sans testament du serveur
    assert attendre(lambda: vue("a") == {"zone-b": False}, 10)
    r.connecteur("b")
    assert attendre(lambda: vue("a") == {"zone-b": True}, 20)
    r.serveur_p2.eteindre(signal.SIGKILL)
    if not isinstance(r, Mutuel):                                      # avec deux liens, l'autre passerelle reste reliée par le second
        assert attendre(lambda: vue("a") == {"zone-b": False}, 20)
    r.serveur_p.eteindre(signal.SIGKILL)
    assert attendre(lambda: vue("a") == {"zone-b": None}, 20)          # plus personne pour le dire : inconnu, pas absent
    r.serveur_p2.allumer()
    r.serveur_p.allumer()
    assert attendre(lambda: vue("a") == {"zone-b": True} and vue("b") == {"zone-a": True}, 40)


@reel
@pytest.mark.parametrize("r", [Deux, Mutuel], indirect=True)
def test_configuration_appliquee_en_marche(r):
    """Le contrôleur suspend la voisine, puis la rétablit, puis la retire : sans redémarrage, et même après un redémarrage."""
    def configurer(version, membres=("connecteur-zone-a", "passerelle-2"), coupures=()):
        noms = {"connecteur-zone-a": (f"{A}/connecteur-zone-a", "zone-a"), "passerelle-2": (P2, "zone-b")}
        corps = json.dumps({"v": 1, "organisation": A, "passerelle": "passerelle-1", "zone": "zone-a", "mandat": 1, "version": version,
                            "emis": reseau.l.ecrire_date(reseau.maintenant_utc()), "coupures": list(coupures), "limites": {"reserve": 1000, "par_seconde": 30}, "liste_des_liens": None,
                            "membres": [{"nom": noms[m][0], "zones": [noms[m][1]], "groupe": None, "par": None} for m in membres]})
        s = r.services["a"]
        assert s._c.publier("configuration", signer_configuration(corps, r.ac[A].signataire("controleur-zone-a")), reseau.maintenant_utc()) is None
        s._suites()

    def vue():
        return r.services["a"]._c.zones_presentes.get("zone-b")          # absente tant que les droits lus en base ne sont pas en mémoire
    assert attendre(r.prets, 25) and attendre(lambda: vue() is True, 20)
    configurer(1, coupures=[P2])
    assert attendre(lambda: vue() is False, 15)
    envoyer(r, "message-0001")
    time.sleep(3)
    assert recus(r) == []
    configurer(2)
    assert attendre(lambda: vue() is True, 15)
    envoyer(r, "message-0002")
    assert attendre(lambda: "message-0002" in str(r.recepteur.recus), 20)
    configurer(3, ["connecteur-zone-a"])
    assert attendre(lambda: vue() is False, 15)
    r.services.pop("passerelle").arreter()
    r.passerelle()                                                     # le fichier local nomme encore la voisine : la configuration signée passe avant
    assert attendre(lambda: r.services["a"]._c.zones_presentes == {"zone-b": False}, 20)
    assert r.services["passerelle"]._p.configuration.version == 3


@reel
@pytest.mark.parametrize("r", [Deux, Chaine], indirect=True)
def test_message_jamais_lu_l_auteur_l_apprend(r, monkeypatch):
    monkeypatch.setattr(connecteur, "GRACE", timedelta(seconds=1))
    assert attendre(r.prets, 25)
    r.recepteur.lire = False
    fin = reseau.maintenant_utc() + timedelta(seconds=8)
    envoyer(r, "message-0001", expire=reseau.l.ecrire_date(fin))
    assert attendre(lambda: r.recepteur.vue.read_inbox(peek=True), 8)
    assert attendre(lambda: r.hub_a.recus, 25) and reseau.maintenant_utc() > fin
    assert r.hub_a.recus[0]["zone"]["avis"]["code"] == "non_lu"
    r.recepteur.lire = True                                            # lu trop tard : pas d'autre avis
    time.sleep(6)
    assert len(r.hub_a.recus) == 1
