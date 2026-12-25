"""Un téléphone rattaché à une autre passerelle de son organisation que les connecteurs. Vrais Mosquitto."""
from __future__ import annotations

import json
import shutil
from datetime import timedelta

import pytest
from federation_outils import Autorite
from test_reseau import A, B, REGLE, Fil, Hub, Reseau, Serveur, attendre, de_serveur

from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto, reseau
from mqtt_agent_bus.federation.relais import DESCENTE, MONTEE, Inscrit, Passerelle, Table

pytestmark = pytest.mark.skipif(not shutil.which("mosquitto"), reason="Mosquitto absent : à lancer dans l'image d'essai")
P1, P2, MOBILE = f"{A}/passerelle-1", f"{A}/passerelle-2", "telephone-mobile-x"
REGLE_T = {**REGLE, "types": ["agent", "telephone"]}


class Monde(Reseau):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.lien2 = Autorite("AC des liens de passerelle-2")
        self.serveur_p2 = Serveur(tmp_path / "passerelle2", self.lien2, de_serveur(self.ac[A], "passerelle-2"), mosquitto.acl_passerelle("passerelle-2"))
        self.telephone = self.ac[A].signataire(MOBILE)

    def passerelle(self):
        """Connecteurs chez passerelle-1, téléphone chez passerelle-2, qui appelle passerelle-1."""
        def servir(nom, serveur, lien, table, voisines):
            etat, cn = self.etat(nom), "passerelle-1" if nom == "passerelle" else "passerelle-2"
            p = Passerelle(self.ac[A].signataire(cn), A, etat, self.locale, Table(table), reseau.maintenant_utc())
            self.demarrer(nom, reseau.ServicePasserelle(p, etat, ("127.0.0.1", serveur.port), self.tls(self.ac[A], lien, cn + "+service"), locale=self.locale,
                                                        voisines=voisines))
        a, b, groupe = frozenset({"zone-a"}), frozenset({"zone-b"}), f"{A}/principal"
        servir("passerelle", self.serveur_p, self.lien, [
            Inscrit(f"{A}/connecteur-zone-a", a), Inscrit(f"{B}/connecteur-zone-b", b), Inscrit(P2, a), Inscrit(f"{A}/{MOBILE}", a, groupe, P2)], {})
        servir("passerelle2", self.serveur_p2, self.lien2, [Inscrit(P1, a | b), Inscrit(f"{A}/{MOBILE}", a, groupe)],
               {P1: (("127.0.0.1", self.serveur_p.port), self.tls(self.ac[A], self.lien, "passerelle-2"))})

    def prets(self):
        lus = {(q.zone, q.avec) for q in self.etats["passerelle2"].droits(self.locale, reseau.maintenant_utc())}
        return super().prets() and {("zone-a", "zone-b"), ("zone-b", "zone-a"), ("zone-a", "zone-a")} <= lus

    def fermer(self):
        super().fermer()
        self.serveur_p2.eteindre()


@pytest.fixture
def r(tmp_path):
    x = Monde(tmp_path)
    x.droits("a", "b", sortie=[REGLE_T], entree=[REGLE_T])
    x.droits("a", "a", sortie=[REGLE_T])
    x.droits("b", "a", sortie=[REGLE_T], entree=[REGLE_T])
    x.hubs = {k: Hub(x, k) for k in "ab"}
    x.fils += x.hubs.values()
    x.mobile = Fil(x.serveur_p2, x.tls(x.ac[A], x.lien2, MOBILE), MOBILE, [DESCENTE + MOBILE])
    x.fils.append(x.mobile)
    x.passerelle()
    x.connecteur("a")
    x.connecteur("b")
    assert attendre(lambda: x.mobile.raisons)
    x.mobile.c.publish(reseau.PRESENCE + MOBILE, "1", qos=1, retain=True)
    yield x
    x.fermer()


def enveloppes(r):
    return [json.loads(t) for _, t in r.mobile.recus if "corps" in json.loads(t)]


@pytest.mark.parametrize("x", ["a", "b"])
def test_question_au_telephone_et_sa_reponse(r, x):
    """Depuis sa propre zone, puis depuis une autre."""
    assert attendre(r.prets, 25)
    r.hubs["b"].outils["agent_send"](to="agent@mobile-x", text="d'accord ?", zone="zone-a", sujet="questions/x") if x == "b" else \
        r.hubs["a"].hub._raw_publish("federation/v1/depot/agent-serveur-a", creer(r, r.agents["a"], "claude@serveur-a", "agent@mobile-x", "zone-a"), 1, False, [])
    assert attendre(lambda: enveloppes(r)), r.hubs[x].recus
    recu = r.mobile.recus[-1][1]
    m = e.verifier(recu, r.locale, r.services["passerelle2"]._p.vigueur.identifiants, moi=f"{A}/{MOBILE}", deposant=P2,
                   maintenant=reseau.maintenant_utc(), zone="zone-a")
    assert [s.nom for s in m.chemin] == [f"{A if x == 'a' else B}/connecteur-zone-{x}", P1, P2]
    r.mobile.publier(MONTEE + MOBILE, creer(r, r.telephone, "agent@mobile-x", f"claude@serveur-{x}/principal", f"zone-{x}", "oui"))
    assert attendre(lambda: r.hubs[x].recus)
    z = r.hubs[x].recus[0]
    assert z["text"] == "oui" and z["zone"]["verifiee"] and z["zone"]["chemin"] == [P2, P1] and z["zone"]["signe_par"] == f"{A}/{MOBILE}"


def creer(r, signataire, de, vers, zone, texte="d'accord ?"):
    r.n += 1
    t = reseau.maintenant_utc()
    return e.creer(signataire, {
        "id": f"message-{r.n:04}", "zone_origine": "zone-a", "organisation": A, "zone_destination": zone, "nature": "donnee", "sujet": "questions/x",
        "de": de, "vers": vers, "texte": texte, "fil": None, "reponse_a": None, "donnees": None,
        "emis": l.ecrire_date(t), "expire": l.ecrire_date(t + timedelta(minutes=5))}).encode()
