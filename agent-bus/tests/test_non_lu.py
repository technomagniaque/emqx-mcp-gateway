"""Avis ``non_lu`` : un message arrivé dans l'autre zone, expiré sans qu'aucun agent ne l'ait lu."""
import json
from datetime import timedelta

import pytest
from test_connecteur import P1, Zone
from test_federation import MAINTENANT
from test_hub_zones import Banc
from test_relais import CONNECTEUR_A, CONNECTEUR_B, MOBILE_G, regle

from mqtt_agent_bus import hub
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation.connecteur import LOCAL, Connecteur
from mqtt_agent_bus.federation.relais import DESCENTE

FIN = MAINTENANT + timedelta(minutes=5)          # ``expire`` des messages de ``Monde``
APRES = FIN + timedelta(seconds=31)


class Chaine:
    """zone-a -> passerelle -> zone-b, chacun avec sa base."""

    def __init__(self, mutuel=True, **kw):
        self.a, self.p, self.b = Zone(), Zone(), Zone("b")
        if mutuel:
            for z in (self.a, self.p, self.b):
                z.droits("zone-b", "zone-a", entree=[regle()], sortie=[regle()])
                z.droits("zone-a", "zone-b", entree=[regle()], sortie=[regle()])
        z = self.b
        z.c = Connecteur(z.c._signataire, "organisation-b", z.etat, z.locale, (P1,), MAINTENANT, **kw)
        self.a.c.rafraichir(MAINTENANT)

    def envoyer(self, **kw):
        assert self.a.c.deposer(self.a.depot(vers="claude@serveur-b", **kw), MAINTENANT) is None
        montant = self.a.c.preparer(self.a.sorties()[-1], P1, MAINTENANT)
        assert self.p.p.traiter("connecteur-zone-a", montant, MAINTENANT).code is None
        assert self.b.c.recevoir(P1, self.p.sorties()[-1].texte, MAINTENANT) is None
        assert "pris" in self.b.c.prendre_envois()[0][1]

    def echoir(self, quand=APRES, jointes=(P1,)):
        self.b.c.echoir(jointes, quand)
        return self.b.c.prendre_envois()


def test_avis_jusqu_a_l_auteur_une_seule_fois():
    c = Chaine()
    c.envoyer(id="message-perdu", fil="fil-7")
    assert c.echoir(FIN) == [] and c.echoir(FIN + timedelta(seconds=30)) == []                  # un « pris » peut encore être en route
    [(passerelle, texte)] = c.echoir()
    assert passerelle == P1 and json.loads(texte) == {"v": 1, "avis": {"id": "message-perdu", "code": "non_lu", "raison": ""}}     # ni pourquoi, ni quand
    assert c.echoir() == []
    assert c.p.p.traiter("connecteur-zone-b", texte, APRES).code is None
    [s] = [s for s in c.p.etat.a_envoyer(APRES) if s.sujet == DESCENTE + "connecteur-zone-a"]
    assert c.a.c.recevoir(P1, s.texte, APRES) is None
    [m] = [json.loads(x.texte) for x in c.a.etat.a_envoyer(APRES) if x.sujet.startswith(LOCAL)]
    assert m["vers"] == "claude@serveur-a" and m["avis"] == {"id": "message-perdu", "code": "non_lu", "passerelle": P1, "definitif": True}
    assert "non remis" not in m["texte"] and "lecture" in m["texte"]
    assert c.p.p.traiter("connecteur-zone-b", texte, APRES).code == "avis_sans_objet"


def test_message_lu_aucun_avis():
    c = Chaine()
    c.envoyer()
    [s] = c.b.sorties()
    assert c.b.c.confirmer("agent-serveur-b", json.dumps({"v": 1, "pris": [s.cle]}))
    assert c.echoir() == []


def test_un_autre_message_entre_temps_n_efface_pas_l_avis():
    c = Chaine()
    c.envoyer(id="message-perdu")
    tard = FIN + timedelta(seconds=10)
    c.b.etat.marquer(_autre(c, tard), tard)
    assert len(c.echoir()) == 1


def _autre(c, quand):
    return e.lire_message(c.a.message(id="message-autre", expire=e.l.ecrire_date(quand + timedelta(minutes=2))))


def test_passerelle_injoignable_l_avis_attend_puis_s_oublie():
    c = Chaine()
    c.envoyer(id="message-perdu")
    assert c.echoir(jointes=()) == [] and len(c.echoir()) == 1
    c.envoyer(id="message-perdu-2")
    tard = FIN + timedelta(seconds=121)
    c.b.etat.marquer(_autre(c, tard), tard)
    assert c.echoir(tard) == []                                                                 # l'auteur est déjà oublié sur le chemin


@pytest.mark.parametrize("kw", [{"mutuel": False}, {"avis_non_lu": False}])
def test_discret(kw):
    c = Chaine(**kw)
    if "mutuel" in kw:
        c.b.droits("zone-b", "zone-a", entree=[regle()])
        c.b.etat._base.execute("DELETE FROM documents WHERE document = 'droits/zone-a/zone-b'")
        c.b.c.rafraichir(MAINTENANT)
        assert ("zone-b", "zone-a") in c.b.c.vigueur.droits and ("zone-a", "zone-b") not in c.b.c.vigueur.droits
    c.envoyer()
    assert c.echoir() == []


@pytest.mark.parametrize("kw, quand", [({"avis_non_lu": False}, APRES), ({}, FIN + timedelta(seconds=121))])
def test_ce_qui_ne_sera_jamais_dit_est_efface_sans_attendre_un_autre_message(kw, quand):
    """Muette, la zone l'efface tout de suite. Passerelle injoignable, deux minutes après ``expire`` : l'auteur est oublié sur le chemin."""
    c = Chaine(**kw)
    c.envoyer()
    assert c.echoir(quand - timedelta(seconds=2), jointes=()) == [] and len(c.b.etat.expires(quand)) == 1
    assert c.echoir(quand, jointes=()) == [] and c.b.etat.expires(quand) == []
    assert c.echoir(quand) == []


def test_dans_une_meme_zone_toujours():
    p, a = Zone(), Zone()
    depot = p.message(qui="telephone_g", de="agent@mobile-g", saut=None, zones=("zone-a", "zone-a"), vers="claude@serveur-a", id="message-du-tel")
    assert p.p.traiter("telephone-mobile-g", depot, MAINTENANT).code is None
    a.c = Connecteur(a.c._signataire, "organisation-a", a.etat, a.locale, (P1,), MAINTENANT, avis_non_lu=False)
    assert a.c.recevoir(P1, p.sorties()[0].texte, MAINTENANT) is None
    a.c.prendre_envois()
    a.c.echoir([P1], APRES)
    [(_, texte)] = a.c.prendre_envois()
    assert p.p.traiter("connecteur-zone-a", texte, APRES).code is None
    [s] = [s for s in p.etat.a_envoyer(APRES) if s.sujet == DESCENTE + "telephone-mobile-g"]
    assert json.loads(s.texte)["avis"]["code"] == "non_lu"


def test_un_avis_local_expire_n_en_produit_pas_un_autre():
    c = Chaine()
    c.a.c.deposer(c.a.depot(id="message-refuse"), MAINTENANT)
    c.a.c.recevoir(P1, json.dumps({"v": 1, "avis": {"id": "message-refuse", "code": "sujet_refuse", "raison": ""}}), MAINTENANT)
    assert c.a.etat.a_envoyer(MAINTENANT)[-1].cle == "avis/organisation-a/zone-a/message-refuse"
    c.a.c.echoir([P1], MAINTENANT + timedelta(days=1))
    assert c.a.c.prendre_envois() == []


@pytest.mark.parametrize("qui, code, attendu", [
    ("connecteur-zone-b", "sujet_refuse", "type_refuse"), ("connecteur-zone-b", "rejeu", "type_refuse"),
    ("telephone-mobile-g", "non_lu", "type_refuse"), ("connecteur-zone-a", "non_lu", "avis_sans_objet")])
def test_un_connecteur_ne_dit_que_non_lu_et_seulement_du_sien(qui, code, attendu):
    c = Chaine()
    c.envoyer(id="message-perdu")
    assert {CONNECTEUR_A.cn, CONNECTEUR_B.cn, MOBILE_G.cn} >= {qui}
    avis = json.dumps({"v": 1, "avis": {"id": "message-perdu", "code": code, "raison": ""}})
    assert c.p.p.traiter(qui, avis, APRES).code == attendu
    assert c.p.p.traiter("connecteur-zone-b", avis.replace(code, "non_lu"), APRES).code is None  # l'essai refusé n'a rien consommé


# ------------------------------------------------------------ boîte pleine du hub
def _remplir(b, n):
    for i in range(n):
        b.hub.deliver_to_agent(b.vue._state, {"id": f"local-{i}"})


def _boite(b):
    return [m["id"] for m in b.vue.read_inbox(limit=9999, peek=True)]


def test_boite_pleine_le_message_d_ailleurs_attend_sans_rien_chasser(tmp_path):
    b = Banc(tmp_path)
    _remplir(b, hub.INBOX_MAX)
    b.recevoir(ident="ailleurs", cle="o/z/ailleurs")
    assert "ailleurs" not in _boite(b) and "local-0" in _boite(b)
    b.vue.read_inbox(limit=1)
    b.recevoir(ident="ailleurs", cle="o/z/ailleurs")                    # le renvoi du connecteur
    assert _boite(b)[-1] == "ailleurs" and b.pris() == []
    b.vue.read_inbox(limit=9999)
    assert b.pris() == [["o/z/ailleurs"]]


def test_chasse_par_un_message_local_il_revient(tmp_path):
    b = Banc(tmp_path)
    b.recevoir(ident="ailleurs", cle="o/z/ailleurs")
    _remplir(b, hub.INBOX_MAX)
    assert "ailleurs" not in _boite(b) and b.pris() == []
    b.vue.read_inbox(limit=1)
    b.recevoir(ident="ailleurs", cle="o/z/ailleurs")
    assert _boite(b).count("ailleurs") == 1
    b.recevoir(ident="ailleurs", cle="o/z/ailleurs")
    assert _boite(b).count("ailleurs") == 1


def test_message_local_chasse_ne_revient_pas(tmp_path):
    b = Banc(tmp_path)
    _remplir(b, hub.INBOX_MAX + 1)
    assert "local-0" not in _boite(b)
    b.hub.deliver_to_agent(b.vue._state, {"id": "local-0"})
    assert "local-0" not in _boite(b)


def test_zone_non_verifiee_traite_comme_un_message_local(tmp_path):
    b = Banc(tmp_path)
    _remplir(b, hub.INBOX_MAX)
    b.hub.deliver_to_agent(b.vue._state, {"id": "x", "zone": {"verifiee": False}})
    assert _boite(b)[-1] == "x"
