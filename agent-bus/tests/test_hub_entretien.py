"""Une tâche d'entretien en panne ne prive jamais les autres agents de la machine."""
import logging
import sqlite3
from types import SimpleNamespace

import pytest
from test_hub_zones import Banc

from mqtt_agent_bus import hub as module

TACHES = ["sweep_idle", "_suivre_depots", "_suivre_signes", "refresh_exported_presences", "publish_local_agent_presence"]


@pytest.fixture
def b(tmp_path, monkeypatch):
    b = Banc(tmp_path)
    b.agent("deux")
    b.faits = {t: 0 for t in TACHES}
    b.pannes = set()
    monkeypatch.setattr(module, "PRESENCE_REFRESH_SEC", 0)

    def compter(nom):
        def tache(*a, **k):
            b.faits[nom] += 1
            if nom in b.pannes:
                raise sqlite3.OperationalError("database or disk is full")
        return tache
    for nom in TACHES:
        monkeypatch.setattr(b.hub.server_mux if hasattr(b.hub.server_mux, nom) else b.hub, nom, compter(nom))
    return b


def tours(b, n):
    reste = iter([False] * n + [True])
    b.hub._stopping = SimpleNamespace(wait=lambda s: next(reste), is_set=lambda: False)
    b.hub._maintenance_loop()


def dits(caplog):
    return [r.levelname for r in caplog.records if "entretien" in r.getMessage()]


@pytest.mark.parametrize("en_panne", TACHES)
def test_une_tache_en_panne_n_arrete_pas_les_autres(b, caplog, en_panne):
    b.pannes.add(en_panne)
    caplog.set_level(logging.INFO)
    tours(b, 3)
    assert b.faits == {t: 6 if t == "publish_local_agent_presence" else 3 for t in TACHES}      # deux agents
    assert dits(caplog) == ["ERROR"] * (2 if en_panne == "publish_local_agent_presence" else 1)
    b.pannes.clear()
    caplog.clear()
    tours(b, 3)
    assert dits(caplog) == ["INFO"] * (2 if en_panne == "publish_local_agent_presence" else 1)


@pytest.mark.parametrize("en_panne", ["publish_all_presences", "publish_local_agent_presence", "_suivre_depots", "connecte", "_suivre_signes"])
def test_une_panne_a_la_connexion_n_arrete_pas_le_reste(b, monkeypatch, en_panne):
    """Une exception ici tuerait le fil réseau : le hub resterait muet sans le dire."""
    faits = []

    def noter(nom):
        def tache(*a, **k):
            faits.append(nom)
            if nom == en_panne:
                raise sqlite3.OperationalError("disk I/O error")
        return tache
    b.hub._signes = SimpleNamespace(connecte=noter("connecte"))
    monkeypatch.setattr(b.hub.server_mux, "publish_all_presences", noter("publish_all_presences"))
    for nom in ("publish_local_agent_presence", "_suivre_depots", "_suivre_signes"):
        monkeypatch.setattr(b.hub, nom, noter(nom))
    b.hub._on_connect(None, None, None, 0, None)
    attendus = ["publish_all_presences", *["publish_local_agent_presence"] * 2, "_suivre_depots", "connecte"]
    # Sans ``connecte``, l'ancien ``a_jour`` serait cru : aucun signe ne part à ce tour.
    assert faits == attendus + ([] if en_panne == "connecte" else ["_suivre_signes"])
