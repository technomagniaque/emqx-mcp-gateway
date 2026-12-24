"""``pris`` : l'accusé du destinataire lui-même, seul à vider la file de l'émetteur."""
from __future__ import annotations

import json
import sqlite3
from datetime import timedelta

import pytest
from test_connecteur import P1, P2, Zone, arriver
from test_federation import MAINTENANT
from test_relais import CONNECTEUR_A, CONNECTEUR_B, Monde

from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation.connecteur import MONTANT
from mqtt_agent_bus.federation.relais import DESCENTE


def pris(*cles, **change):
    return json.dumps({"v": 1, "pris": list(cles), **change})


def cle(texte):
    return e.lire_message(texte).cle_rejeu


def test_accepte_rejoue_ou_refuse_donne_pris():
    """Un refus est définitif lui aussi : le renvoyer jusqu'à son expiration ne servirait à rien."""
    m = Monde()
    bon, mauvais = m.message(), m.message(sujet="autre/chose")
    for texte, code in ((bon, None), (bon, "rejeu"), (mauvais, "sujet_refuse")):
        r = m.p.traiter("connecteur-zone-a", texte, MAINTENANT)
        assert r.code == code and r.pris == (DESCENTE + "connecteur-zone-a", pris(cle(texte)).replace(" ", ""))
    assert m.p.traiter("connecteur-zone-a", "{}", MAINTENANT).pris is None


def test_pas_de_pris_si_l_ecriture_echoue(monkeypatch):
    m = Monde()
    monkeypatch.setattr(m.etat, "marquer", lambda *a, **k: (_ for _ in ()).throw(sqlite3.OperationalError("disk full")))
    with pytest.raises(sqlite3.Error):
        m.p.traiter("connecteur-zone-a", m.message(), MAINTENANT)


def test_seul_le_destinataire_vide_sa_file():
    m = Monde(CONNECTEUR_A, CONNECTEUR_B)
    un, deux = m.message(), m.message()
    for t in (un, deux):
        m.deposer("connecteur-zone-a", t)
    for cn, cles in (("connecteur-zone-a", [cle(un)]), ("connecteur-zone-b", ["message-0001"]), ("connecteur-zone-b", ["inconnu"])):
        r = m.p.traiter(cn, pris(*cles), MAINTENANT)
        assert (r.code, r.avis, r.envois, r.pris) == (None, None, (), None) and len(m.file()) == 2
    m.p.traiter("connecteur-zone-b", pris(cle(un)), MAINTENANT)
    assert [cle(t) for _, t in m.file()] == [cle(deux)]


@pytest.mark.parametrize("texte", [pris(), pris(*["x"] * 101), pris(1), pris(""), pris("x" * 301), '{"v":1,"pris":"x"}', pris("x", autre=1), pris("x", v=2)])
def test_forme_stricte(texte):
    m = Monde()
    assert m.p.traiter("connecteur-zone-b", texte, MAINTENANT).code
    z = Zone()
    assert z.c.recevoir(P1, texte, MAINTENANT)


def test_une_passerelle_ne_vide_que_ce_qu_elle_a_recu():
    z = Zone()
    assert z.c.deposer(z.message(saut=None), MAINTENANT) is None
    [s] = [x for x in z.sorties() if x.sujet == MONTANT]
    z.c.preparer(s, P1, MAINTENANT)
    assert z.c.recevoir(P2, pris(s.cle), MAINTENANT) is None and z.sorties() == [s]
    assert z.c.recevoir(P1, pris(s.cle), MAINTENANT) is None and z.sorties() == []


def test_le_connecteur_dit_pris_a_la_passerelle_qui_a_remis():
    source, z = Zone(), Zone("b")
    texte = arriver(source)
    for code in (None, "rejeu"):
        assert z.c.recevoir(P1, texte, MAINTENANT) == code
        assert [(p, json.loads(t)["pris"]) for p, t in z.c.prendre_envois()] == [(P1, [cle(texte)])]


def test_renvoi_tardif_accepte_jusqu_a_la_fin_et_jamais_oublie():
    """Le premier saut garde sa date. Tant qu'un message peut encore être accepté, sa trace existe : jamais deux fois."""
    for minutes, code in ((5, None), (7, None), (7.05, "expire")):         # expire à 5 min, 2 min d'écart d'horloge permises
        m = Monde()
        assert m.p.traiter("connecteur-zone-a", m.message(), MAINTENANT + timedelta(minutes=minutes)).code == code
    m = Monde()
    texte, fin = m.message(), MAINTENANT + timedelta(minutes=7)
    assert m.p.traiter("connecteur-zone-a", texte, MAINTENANT).code is None
    autre = m.message(emis="2026-12-22T15:01:00Z", expire="2026-12-22T15:10:00Z")
    assert m.p.traiter("connecteur-zone-a", autre, fin).code is None                        # ce passage efface les traces périmées
    assert m.p.traiter("connecteur-zone-a", texte, fin).code == "rejeu"


def test_un_renvoi_refuse_plus_tard_n_annonce_pas_un_echec():
    """Droits retirés entre l'acceptation et le renvoi : le message est bien parti, l'auteur ne doit pas lire « non remis »."""
    m = Monde()
    texte = m.message()
    m.deposer("connecteur-zone-a", texte)
    m.droits("zone-a", "zone-b")
    assert m.deposer("connecteur-zone-a", texte) == ("droits_refuses", "rejeu")
