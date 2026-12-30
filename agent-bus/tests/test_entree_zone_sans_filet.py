"""La coupure d'un blocage dans les cas rares : arrêt au mauvais moment, plusieurs blocages de suite, horloge changée, vraie file d'attente."""
from __future__ import annotations

import os
import signal
import time

import pytest
from inscription_outils import ORG
from test_entree_zone import ICI, Zone, pytestmark, textes  # noqa: F401
from test_entree_zone_coupure import coupures, regler, relever, s  # noqa: F401
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_reseau import attendre

from mqtt_agent_bus.federation import entree as en
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto as mq
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat
from mqtt_agent_bus.federation.revocations import signer_revocations


class Tue(BaseException):
    """Le programme s'arrête net, à la place du signal."""


def revoquer(s, *certificats, groupes=()):  # noqa: F811
    corps = l.ecrire_json({"v": 1, "organisation": ORG, "mandat": 1, "version": 1, "emis": l.ecrire_date(ICI()), "revoques": [empreinte(c) for c in certificats], "groupes": list(groupes),
                           "pour_zone": None, "documents_gardes": []})
    s.connecteur.recevoir_revocations(signer_revocations(corps, s.e.secours), s.e.confiance, ICI())
    s.deposer()


def coupee(s, version=1, brules=None, **plus):  # noqa: F811
    """Un premier blocage, coupé et noté."""
    s.bloquer(version, brules or {"poste-a": 1}, **plus)
    s.tour()
    relever(s)
    s.tour()
    assert coupures(s) == 1
    s.signaux.clear()


def une_minute(s):  # noqa: F811
    s.plus_tard(en.ECART + 1)
    s.tour()


def tuer_au(s, monkeypatch, voulu):  # noqa: F811
    """``entree`` meurt au moment d'envoyer ``voulu``, puis repart."""
    normal = os.kill

    def kill(pid, sig):
        if sig == voulu:
            raise Tue
        normal(pid, sig)
    with monkeypatch.context() as m:
        m.setattr(os, "kill", kill)
        with pytest.raises(Tue):
            s.g.tour()
    s.relancer()


# --- tué au mauvais moment

@pytest.mark.parametrize("sig,apres", [(signal.SIGHUP, ["SIGHUP", "SIGTERM"]), (signal.SIGTERM, ["SIGHUP", "SIGTERM"])])
def test_tue_avant_un_signal_il_le_redonne(s, monkeypatch, sig, apres):  # noqa: F811
    s.bloquer(1, {"poste-a": 1})
    tuer_au(s, monkeypatch, sig)
    s.signaux.clear()
    s.tour()
    assert s.signaux == apres and "poste-a" in s.fermees()


def test_tue_apres_la_coupure_il_ne_coupe_pas_deux_fois(s):  # noqa: F811
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    s.relancer()
    relever(s)
    s.tour()
    une_minute(s)
    assert coupures(s) == 1


def test_tue_avant_l_arret_du_a_une_autorite(s, monkeypatch):  # noqa: F811
    revoquer(s, s.e.appareils.cert)
    tuer_au(s, monkeypatch, signal.SIGTERM)
    s.signaux.clear()
    s.tour()
    une_minute(s)
    assert coupures(s) == 1


# --- plusieurs causes

def test_autorite_et_blocage_dans_le_meme_tour(s):  # noqa: F811
    revoquer(s, s.e.appareils.cert)
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert coupures(s) == 1 and "poste-a" in s.fermees()
    relever(s)
    s.tour()
    une_minute(s)
    assert coupures(s) == 1 and s.p.poll() is None


def test_groupe_revoque_coupe_une_fois(s):  # noqa: F811
    revoquer(s, groupes=["serveur-g"])
    s.tour()
    assert coupures(s) == 1 and {"serveur-g", "ia-g1"} <= s.fermees()
    relever(s)
    s.tour()
    une_minute(s)
    assert coupures(s) == 1


def test_plusieurs_blocages_dans_la_minute_une_coupure_aucun_perdu(s):  # noqa: F811
    coupee(s)
    vus = {"poste-a": 1}
    for version, m in enumerate(("poste-b", "ia-p1", "ia-g1"), 2):
        vus[m] = 1
        s.bloquer(version, vus)
        s.tour()
        assert not coupures(s) and vus.keys() <= s.fermees()
    une_minute(s)
    assert coupures(s) == 1
    relever(s)
    s.tour()
    une_minute(s)
    assert coupures(s) == 1


def test_un_blocage_arrive_pendant_le_redemarrage(s):  # noqa: F811
    """Lu une fois le serveur revenu : la première coupure ne vaut pas pour lui."""
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    relever(s)
    s.bloquer(2, {"poste-a": 1, "poste-b": 1})
    s.tour()
    une_minute(s)
    assert coupures(s) == 2 and "poste-b" in s.fermees()


def test_serveur_arrete_quand_le_blocage_arrive(s):  # noqa: F811
    s.p.terminate()
    assert s.p.wait(10) is not None
    s.signaux.clear()                               # l'arrêt fait par l'essai
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    relever(s)
    s.tour()
    une_minute(s)
    assert not coupures(s) and "poste-a" in s.fermees()


# --- ce qui n'est pas un blocage de plus

def test_repris_par_le_controleur_ne_coupe_pas_encore(s):  # noqa: F811
    coupee(s, brules={"ia-g1": 1}, groupe="serveur-g", qui=s.e.chef_g)
    s.bloquer(1, {"ia-g1": 1})
    une_minute(s)
    assert not coupures(s) and "ia-g1" in s.fermees()


def test_un_blocage_hors_de_son_groupe_ne_coupe_personne(s):  # noqa: F811
    s.bloquer(1, {"poste-a": 1, "inconnue": 1}, groupe="serveur-g", qui=s.e.chef_g)
    s.tour()
    assert not coupures(s) and "poste-a" not in s.fermees()


def test_blocage_tombe_puis_redit_coupe_de_nouveau(s):  # noqa: F811
    """Entre les deux, la machine a pu se relier et prendre du retard."""
    coupee(s)
    revoquer(s, lire_certificat(s.e.controleur.cert_pem))
    une_minute(s)
    assert "poste-a" not in s.fermees()
    s.signaux.clear()
    s.bloquer(2, {"poste-a": 1}, qui=s.e.racine.signataire("controleur-zone-a"))
    une_minute(s)
    assert "poste-a" in s.fermees() and coupures(s) == 1


# --- dates des fichiers

def test_depot_refait_a_l_identique_juste_apres_la_coupure(s):  # noqa: F811
    """Le connecteur le refait chaque minute."""
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    relever(s)
    s.deposer()
    une_minute(s)
    assert coupures(s) == 1


def test_horloge_reculee_ne_redemarre_pas_sans_fin(s):  # noqa: F811
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    for f in (s.ici / "acl", s.depot):
        os.utime(f, (time.time() + 3600,) * 2)
    relever(s)
    for _ in range(3):
        une_minute(s)
    assert coupures(s) == 1


def test_serveur_demarre_avec_une_horloge_en_avance(s):  # noqa: F811
    os.utime(s.ici / mq.PID, (time.time() + 3600,) * 2)
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert coupures(s) == 1


@pytest.mark.parametrize("texte", ["", "[]", "{}", '{"v":1,"blocages":[],"groupes":[{}]}', '{"v":1,"blocages":{"%s//poste-a":"1"},"groupes":[]}' % ORG])
def test_memoire_abimee_on_coupe_une_fois(s, texte):  # noqa: F811
    (s.ici / en.ETAT).write_text(texte)
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert coupures(s) == 1
    relever(s)
    s.tour()
    une_minute(s)
    assert coupures(s) == 1


# --- la vraie file d'attente

@pytest.mark.parametrize("coupure", [True, False])
def test_ce_qui_attendait_une_machine_en_retard(s, coupure):  # noqa: F811
    if not coupure:
        regler(s, False)
    a, b = s.agent("poste-a"), s.agent("poste-b")
    a.c.loop_stop()
    for i in range(200):
        b.publier("agents/msg/poste-a/claude/*/agent-poste-b", f"{i}")
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert coupures(s) == coupure
    if coupure:
        relever(s)
    a.c.loop_start()
    assert attendre(lambda: len(a.raisons) > 1 if coupure else len(a.recus) == 200, 20)
    time.sleep(1)
    assert "poste-a" in s.fermees() and (len(a.recus) < 200) == coupure, len(a.recus)
