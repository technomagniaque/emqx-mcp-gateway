"""Base restaurée : fermé aux messages jusqu'à ce que tous les documents des autres membres aient été relus."""
from __future__ import annotations

import hashlib
import os
import shutil

import pytest

from test_reseau import A, B, P, REGLE, Hub, Reseau, attendre, envoyer, recus

from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import reseau
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.reprise import Reprise


def sha(t):
    return hashlib.sha256(t.encode()).hexdigest()


def liste(*textes):
    return {f"droits/{t}": ("0" * 64, sha(t)) for t in textes}


@pytest.mark.parametrize("poser", [lambda p: p.write_text("{}"), lambda p: p.write_bytes(b"\xff\x00"), lambda p: p.touch(0o000), lambda p: p.symlink_to("nulle-part"), lambda p: p.mkdir()],
                         ids=["ordinaire", "abime", "illisible", "lien mort", "dossier"])
def test_la_presence_seule_compte(tmp_path, poser):
    base = tmp_path / "x.db"
    assert not Reprise(base).active and not Reprise(":memory:").active
    poser(tmp_path / "x.db.reprise_requise")
    assert Reprise(base).active and Etat(base).reprise.active


def test_ce_qu_elle_attend(tmp_path):
    marqueur = tmp_path / "x.db.reprise_requise"
    marqueur.touch()
    r = Reprise(tmp_path / "x.db")
    for _ in range(5):
        assert not r.avancer([], []) and "aucun voisin" in r.attend([], [])
    r.noter_liste("a", liste("un", "deux"))
    assert "la liste de b" in r.attend(["a", "b"], []) and "2 document(s) de a" in r.attend(["a"], [])
    r.noter_documents([("droits", "un")])                    # refusé ou non, il a été jugé
    assert not r.avancer(["a"], [sha("deux")])               # un seul moment de calme : un autre voisin arrive peut-être
    r.noter_liste("b", liste("trois"))
    assert not r.avancer(["a", "b"], [sha("deux")]) and not r.avancer(["a"], [sha("deux")])
    r.perdre("a")
    assert not r.avancer(["a"], [sha("deux")]) and marqueur.exists()
    assert Reprise(tmp_path / "x.db").active                 # arrêté au milieu
    r.noter_liste("a", liste("un"))
    assert not r.avancer(["a"], []) and r.avancer(["a"], []) and not r.active and not marqueur.exists() and not r.avancer(["a"], [])


def test_marqueur_impossible_a_effacer(tmp_path):
    (tmp_path / "x.db.reprise_requise").mkdir()
    r = Reprise(tmp_path / "x.db")
    r.noter_liste("a", {})
    assert not r.avancer(["a"], []) and not r.avancer(["a"], []) and r.active


@pytest.fixture
def r(tmp_path):
    if not shutil.which("mosquitto"):
        pytest.skip("mosquitto absent")
    x = Reseau(tmp_path)
    x.droits("a", "b", sortie=[REGLE], entree=[REGLE])
    x.droits("b", "a", sortie=[REGLE], entree=[REGLE])
    x.recepteur = Hub(x, "b")
    x.fils.append(x.recepteur)
    x.emetteur = x.agent("a", "agent-serveur-a", "federation/v1/refus/agent-serveur-a")
    x.passerelle()
    x.connecteur("a")
    x.connecteur("b")
    assert attendre(x.prets, 25)
    yield x
    x.fermer()


def oublier(r, nom):
    """Sauvegarde la plus ancienne possible : une base vide."""
    r.arreter(nom)
    for suite in ("", "-wal", "-shm"):
        if (p := r.tmp / f"{nom}.db{suite}").exists():
            p.rename(r.tmp / f"perdue-{nom}{suite}")
    marqueur = r.tmp / f"{nom}.db.reprise_requise"
    marqueur.touch()
    return marqueur


def test_passerelle_restauree(r, caplog):
    """Personne de joignable : elle reste fermée, et le dit. Les connecteurs revenus, elle relit tout, puis le message en attente passe."""
    marqueur = oublier(r, "passerelle")
    r.arreter("a")
    r.arreter("b")
    r.passerelle()
    p = r.services["passerelle"]
    assert attendre(lambda: "aucun voisin joignable" in caplog.text, 15) and marqueur.exists() and p._p.en_reprise
    r.connecteur("a")
    r.connecteur("b")
    envoyer(r, "message-0001")
    assert attendre(lambda: p._p.traiter("connecteur-zone-a", e_message(r), reseau.maintenant_utc()).code == "service_en_reprise" or not p._p.en_reprise, 5)
    assert attendre(lambda: not marqueur.exists(), 40), caplog.text[-2000:]
    assert {(q.zone, q.avec) for q in r.etats["passerelle"].droits(r.locale, reseau.maintenant_utc())} == {("zone-a", "zone-b"), ("zone-b", "zone-a")}
    assert attendre(lambda: recus(r), 120)                    # refus passager : le connecteur la représente après une minute


def e_message(r):
    from datetime import timedelta
    t = reseau.maintenant_utc()
    corps = {"id": "message-9999", "zone_origine": "zone-a", "organisation": A, "zone_destination": "zone-b", "nature": "donnee", "sujet": "questions/x", "de": "claude@serveur-a",
             "vers": "claude@serveur-b", "texte": "x", "fil": None, "reponse_a": None, "donnees": None, "emis": reseau.l.ecrire_date(t), "expire": reseau.l.ecrire_date(t + timedelta(minutes=5))}
    return e.ajouter_saut(e.creer(r.agents["a"], corps), r.ac[A].signataire("connecteur-zone-a"), A, P, t)


def test_passerelle_restauree_connecteurs_toujours_relies(r):
    """Ils n'ont pas vu l'arrêt : elle leur demande leur liste au lieu d'attendre dix minutes."""
    marqueur = oublier(r, "passerelle")
    r.passerelle()
    assert attendre(lambda: not marqueur.exists(), 40)
    envoyer(r, "message-0001")
    assert attendre(lambda: recus(r), 30)


@pytest.mark.parametrize("x", ["a", "b"])
def test_connecteur_restaure(r, x):
    marqueur = oublier(r, x)
    r.arreter("passerelle")
    r.connecteur(x)
    c = r.services[x]._c
    assert c.deposer(e_message(r), reseau.maintenant_utc()) == "service_en_reprise" and "service_en_reprise" in e.PASSAGERS
    r.passerelle()
    assert attendre(lambda: not marqueur.exists(), 40)
    envoyer(r, "message-0001")
    assert attendre(lambda: recus(r), 30) and B and os.path.exists(r.tmp / f"{x}.db")
