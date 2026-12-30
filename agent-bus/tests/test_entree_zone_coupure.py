"""Un blocage redémarre le Mosquitto de la zone : c'est le seul moyen de vider ce qui attend une machine en retard. Une fois par minute au plus, jamais pour un retrait."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import time

import pytest
from inscription_outils import ORG, ZONE
from test_entree_zone import INVITEES, MACHINES, Zone, pytestmark, z  # noqa: F401
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_reseau import attendre

from mqtt_agent_bus.federation import entree as en
from mqtt_agent_bus.federation import entree_zone as ez
from mqtt_agent_bus.federation import mosquitto as mq


@pytest.fixture
def s(tmp_path, monkeypatch):
    """Ce que ``entree`` envoie à Mosquitto, dans l'ordre ; les signaux partent pour de vrai."""
    z = Zone(tmp_path, coupure=True)  # noqa: F811
    z.signaux, vrai, avance = [], os.kill, [0.0]
    monkeypatch.setattr(os, "kill", lambda pid, sig: (sig and z.signaux.append(signal.Signals(sig).name), vrai(pid, sig))[1])
    monotone = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: monotone() + avance[0])
    z.plus_tard = lambda secondes: avance.__setitem__(0, avance[0] + secondes)
    yield z
    z.fermer()


def coupures(z):  # noqa: F811
    return z.signaux.count("SIGTERM")


def relever(z):  # noqa: F811
    """Ce que fait systemd : relancer le serveur arrêté."""
    assert z.p.wait(10) is not None
    ancien = z.g._pid()
    assert ancien is None
    with open(z.ici / "journal", "a") as j:
        z.p = subprocess.Popen(["mosquitto", "-c", str(z.ici / mq.CONF)], stdout=j, stderr=j)
    assert attendre(lambda: z.g._pid())


def regler(z, coupure):  # noqa: F811
    c = json.loads((z.ici / "entree.json").read_text())
    (z.ici / "entree.json").write_text(json.dumps({**c, "coupure": coupure}))
    z.relancer()
    z.tour()


def test_un_blocage_redemarre_la_porte_deja_fermee(s):
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert "poste-a" in s.fermees() and coupures(s) == 1
    relever(s)
    s.tour()
    s.tour()
    assert coupures(s) == 1 and s.p.poll() is None


def test_une_fois_par_minute_au_plus_mais_la_porte_se_ferme_tout_de_suite(s):
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    relever(s)
    s.tour()
    s.signaux.clear()
    s.bloquer(2, {"poste-a": 1, "poste-b": 1})
    s.tour()
    assert s.signaux == ["SIGHUP"] and "poste-b" in s.fermees()
    s.plus_tard(en.ECART + 1)
    s.tour()
    assert coupures(s) == 1
    relever(s)
    s.tour()
    assert coupures(s) == 1


def test_une_coupure_due_survit_a_l_arret_d_entree(s):
    """Tué entre la fermeture et la coupure : sinon, elle ne viendrait jamais."""
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    relever(s)
    s.tour()
    s.bloquer(2, {"poste-a": 1, "poste-b": 1})
    s.tour()
    s.signaux.clear()
    s.relancer()
    s.plus_tard(en.ECART + 1)
    s.tour()
    assert coupures(s) == 1


def test_le_serveur_reparti_tout_seul_n_est_pas_coupe_encore(s):
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    relever(s)
    s.tour()
    s.bloquer(2, {"poste-a": 1, "poste-b": 1})
    s.tour()
    s.p.terminate()
    relever(s)
    s.signaux.clear()
    s.plus_tard(en.ECART + 1)
    s.tour()
    assert not coupures(s)


def test_relancer_entree_ne_coupe_personne(s):
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    relever(s)
    s.tour()
    s.signaux.clear()
    s.relancer()
    s.plus_tard(en.ECART + 1)
    s.tour()
    assert not coupures(s) and "poste-a" in s.fermees()


@pytest.mark.parametrize("cas", ["retrait", "suspension", "rien"])
def test_pas_de_coupure_sans_blocage(s, cas):
    if cas == "retrait":
        s.attribuer(2, agents=["poste-g"])
    elif cas == "suspension":
        s.bloquer(1, suspendus=["poste-a"])
    s.tour()
    assert not coupures(s) and s.p.poll() is None and (cas == "rien") == (not s.fermees())


def test_lever_une_suspension_apres_un_blocage_ne_coupe_pas(s):
    s.bloquer(1, {"poste-a": 1}, suspendus=["poste-b"])
    s.tour()
    relever(s)
    s.tour()
    s.signaux.clear()
    s.plus_tard(en.ECART + 1)
    s.bloquer(2, {"poste-a": 1})
    s.tour()
    assert s.signaux == ["SIGHUP"] and s.fermees() >= {"poste-a"} and "poste-b" not in s.fermees()


def test_une_machine_deja_retiree_puis_bloquee_coupe(s):
    """Retirée d'abord, volée ensuite : les règles changent peu, la coupure est due quand même."""
    s.attribuer(2, agents=["poste-g"])
    s.tour()
    assert not coupures(s)
    s.bloquer(1, {"ia-g1": 1})
    s.tour()
    assert coupures(s) == 1


def test_autre_choix_ne_pas_couper_mais_le_dire(s, caplog):
    regler(s, False)
    s.signaux.clear()
    caplog.clear()
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert "poste-a" in s.fermees() and s.signaux == ["SIGHUP"] and s.p.poll() is None
    assert "poste-a" in caplog.text and "ce qui l'attendait déjà" in caplog.text


@pytest.mark.parametrize("valeur", ["oui", 1, None])
def test_reglage_mal_ecrit_refuse(z, valeur):  # noqa: F811
    c = json.loads((z.ici / "entree.json").read_text())
    (z.ici / "faux.json").write_text(json.dumps({**c, "coupure": valeur}))
    with pytest.raises(Exception, match="coupure : "):
        en.preparer(z.ici / "faux.json", essai=True)


@pytest.mark.parametrize("mots,voulu", [({}, True), ({"coupure": False}, False)])
def test_preparer_ecrit_le_choix(tmp_path, mots, voulu):
    f = ez.fichiers(tmp_path / "d.json", ORG, ZONE, "{}", "", MACHINES | INVITEES, **mots)
    assert json.loads(f["entree.json"])["coupure"] is voulu


# --- les blocages d'un sous-contrôleur bloqué

@pytest.mark.parametrize("ordre", ["chef_d_abord", "chef_ensuite"])
def test_les_blocages_d_un_sous_controleur_bloque_comptent_toujours(s, ordre):
    """Un blocage ne se rouvre jamais tout seul, quel que soit l'ordre d'arrivée."""
    gestes = [lambda: s.bloquer(1, {"serveur-g": 1}), lambda: s.bloquer(1, {"ia-g1": 1}, groupe="serveur-g", qui=s.e.chef_g)]
    for geste in gestes if ordre == "chef_d_abord" else gestes[::-1]:
        geste()
    s.tour()
    assert {"serveur-g", "ia-g1"} <= s.fermees()


def test_repris_par_le_controleur_le_blocage_reste(s):
    """Ce que la machine volée avait d'honnête : le contrôleur le reprend dans son document, et rien ne se rouvre."""
    s.bloquer(1, {"ia-g1": 1}, groupe="serveur-g", qui=s.e.chef_g)
    s.bloquer(1, {"serveur-g": 1, "ia-g1": 1})
    s.tour()
    assert {"serveur-g", "ia-g1"} <= s.fermees()
