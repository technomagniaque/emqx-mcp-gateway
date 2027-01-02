"""Dépôts des agents vers une autre zone, sans réseau."""
import json
from datetime import timedelta

import pytest
from federation_outils import DEBUT, Autorite

from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation.depots import MAX_DEPOTS, SANS_REPONSE, Depots
from mqtt_agent_bus.federation.erreurs import ErreurFederation


A = "organisation-a"


class Banc:
    def __init__(self):
        self.t = DEBUT + timedelta(days=1)
        self.d = Depots(f"{A}/zone-a", Autorite("ac").signataire("agent-serveur-a"), lambda: self.t)

    def creer(self, **kw):
        return self.d.creer(**{"agent": "claude@serveur-a/x", "vers": "claude@serveur-b", "zone": "zone-b", "sujet": "questions/x", "texte": "t", **kw})

    def dire(self, **objet):
        return self.d.reponse(json.dumps({"v": 1, **objet}))


@pytest.fixture
def b():
    return Banc()


def test_renvoi_s_espace_puis_pris_l_arrete(b):
    ident, texte = b.creer()
    instants = []
    for s in range(0, 600, 10):
        if b.d.a_renvoyer():
            instants.append(s)
        b.t += timedelta(seconds=10)
    assert instants == [60, 180, 420]
    _, autre = b.creer()
    b.dire(pris=[e.cle_annoncee(autre)])
    assert b.d.a_renvoyer(tous=True) == []             # l'un est pris, l'autre a expiré
    assert [(n.id, n.code) for n in b.d.echus()] == [(ident, SANS_REPONSE)] and b.d.echus() == []


def test_refus_definitif_une_fois(b):
    ident, _ = b.creer()
    n = b.dire(code="sujet_refuse", id=ident)
    assert n.agent == "claude@serveur-a/x" and n.definitif and b.dire(code="sujet_refuse", id=ident) is None
    assert b.d.a_renvoyer(tous=True) == []


def test_refus_passager_garde_le_message_et_annonce_la_fin(b):
    ident, texte = b.creer()
    assert not b.dire(code="droits_absents", id=ident).definitif and b.dire(code="droits_absents", id=ident) is None
    assert b.d.a_renvoyer(tous=True) == [texte]
    b.t += timedelta(minutes=10)
    assert [n.code for n in b.d.echus()] == ["expire"]


@pytest.mark.parametrize("texte", ["", "[]", "{", '{"v":1}', '{"v":1,"code":"x","id":"inconnu-1"}', '{"v":1,"pris":[3]}', '{"v":1,"pris":["a/b/inconnu"]}'])
def test_reponse_illisible_ou_etrangere_ne_change_rien(b, texte):
    _, garde = b.creer()
    assert b.d.reponse(texte) is None and b.d.a_renvoyer(tous=True) == [garde]


def test_vers_un_telephone_de_sa_propre_zone(b):
    """La passerelle seule sait où est ce téléphone, et juge les droits internes de la zone."""
    _, texte = b.creer(zone="zone-a", vers="agent@mobile-1")
    m = e.lire_message(texte)
    assert (m.zone_origine, m.zone_destination, m.nature) == ("zone-a", "zone-a", "donnee") and b.d.a_renvoyer(tous=True) == [texte]


@pytest.mark.parametrize("faux", [{"vers": "claude@*"}, {"vers": "*"}, {"sujet": ""}, {"zone": "../b"}, {"texte": "x" * 70_000}])
def test_envoi_refuse(b, faux):
    with pytest.raises(ErreurFederation):
        b.creer(**faux)
    assert b.d.a_renvoyer(tous=True) == []


def test_borne(b):
    b.d._depots = {str(i): None for i in range(MAX_DEPOTS)}
    with pytest.raises(ErreurFederation, match="connecteur"):
        b.creer()


def test_refus_definitif_annonce_meme_apres_un_refus_passager(b):
    ident, texte = b.creer()
    assert not b.dire(code="droits_absents", id=ident).definitif
    n = b.dire(code="sujet_refuse", id=ident)
    assert n and n.definitif and n.code == "sujet_refuse" and b.dire(code="sujet_refuse", id=ident) is None
    b.dire(pris=[e.cle_annoncee(texte)])
    b.t += timedelta(minutes=10)
    assert b.d.echus() == [] and b.d.a_renvoyer(tous=True) == []


def test_sans_fil_l_enveloppe_porte_son_identifiant(b):
    ident, texte = b.creer()
    assert e.lire_message(texte).fil == ident and e.lire_message(b.creer(fil="fil-1")[1]).fil == "fil-1"
