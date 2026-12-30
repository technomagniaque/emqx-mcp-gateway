"""Suite des essais de coupure et de fermeture : levée puis nouveau blocage, serveur reparti pendant un retrait, groupe sans liste, mémoire et base restaurée."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import signal
import time
from datetime import datetime, timezone

import pytest
from inscription_outils import ORG, ZONE
from test_entree_zone import ICI, Zone, pytestmark, textes, z  # noqa: F401
from test_entree_zone_coupure import coupures, regler, relever, s  # noqa: F401
from test_entree_zone_sans_filet import coupee, revoquer, tuer_au, une_minute
from test_inscription_serveur import horloge_reelle  # noqa: F401

from mqtt_agent_bus.federation import entree as en
from mqtt_agent_bus.federation import entree_zone as ez
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto as mq
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.preuves import preuve


def rendre(s, version, machine, brule, valable, groupe=None, qui=None, brules=None):  # noqa: F811
    """Un numéro remis en service, avec l'accord du secours ; les accords des autres machines sont recopiés, comme le fait ``bloquer``."""
    texte = l.ecrire_json({"v": 1, "organisation": ORG, "zone": ZONE, "machine": machine, "brule": brule, "valable": valable})
    s.accords = [*getattr(s, "accords", []), hashlib.sha256(texte.encode()).hexdigest()]
    commun = {"v": 1, "organisation": ORG, "zone": ZONE, "emis": l.ecrire_date(ICI())}
    reglages = l.ecrire_json({**commun, "version": len(s.accords), "levee": True, "ouverture": "sensible", "nomination": "secours", "seuil": 1, "successeur": "principal_et_administrateur", "vol": 1,
                              "secours_partage": "deux_juges", "genres": ["phrase"], "administrateurs": {"cle-bureau": {"genre": "phrase", "cle": "0" * 64, "groupe": None}}, "decisions": s.accords})
    s.connecteur.recevoir_reglages(rg.signer_reglages(reglages, [s.e.secours]), s.e.confiance, ICI())
    s.preuves = {**getattr(s, "preuves", {}), (groupe, machine): preuve(texte)}
    corps = l.ecrire_json({**commun, "groupe": groupe, "mandat": 1, "version": version, "brules": brules or {machine: brule},
                           "preuves": [p for (g, _), p in s.preuves.items() if g == groupe], "suspendus": []})
    s.connecteur.recevoir_identifiants(idf.signer_identifiants(corps, qui or s.e.controleur), s.e.confiance, ICI())
    s.deposer()


def remise(s):  # noqa: F811
    """Le serveur revient, la machine aussi, et une minute passe."""
    s.tour()
    if s.p.poll() is not None:
        relever(s)
    s.tour()
    une_minute(s)
    s.signaux.clear()


# --- une levée, puis un nouveau blocage

@pytest.mark.parametrize("premier", ["controleur", "sous_controleur"])
def test_rebloquee_par_l_autre_signataire_apres_une_levee(s, premier):  # noqa: F811
    """Rendue, elle s'est reliée et a pris du retard : le blocage suivant, au même numéro, la ferme ; il doit aussi vider sa file."""
    chef, principal = {"groupe": "serveur-g", "qui": s.e.chef_g}, {}
    un, deux = (principal, chef) if premier == "controleur" else (chef, principal)
    coupee(s, 1, {"ia-g1": 1}, **un)
    rendre(s, 2, "ia-g1", 1, 1, **un)
    s.tour()
    remise(s)
    assert "ia-g1" not in s.fermees()
    s.bloquer(1, {"ia-g1": 1}, **deux)
    s.tour()
    assert "ia-g1" in s.fermees() and coupures(s) == 1


def test_rebloquee_par_le_meme_signataire_apres_une_levee(s):  # noqa: F811
    coupee(s, 1, {"poste-a": 1})
    rendre(s, 2, "poste-a", 1, 1)
    s.tour()
    remise(s)
    assert "poste-a" not in s.fermees()
    s.bloquer(3, {"poste-a": 2})
    s.tour()
    assert "poste-a" in s.fermees() and coupures(s) == 1


def test_une_levee_ou_une_remplacante_ne_coupe_pas(s):  # noqa: F811
    coupee(s, 1, {"poste-a": 1, "poste-b": 1})
    s.plus_tard(61)
    rendre(s, 2, "poste-a", 1, 1, brules={"poste-a": 1, "poste-b": 1})
    s.tour()
    assert not coupures(s) and "poste-a" not in s.fermees()
    rendre(s, 3, "poste-b", 1, 2, brules={"poste-a": 1, "poste-b": 1})
    s.tour()
    une_minute(s)
    assert not coupures(s) and "poste-b" in s.fermees() and not {"poste-a", "poste-b.r2"} & s.fermees()


@pytest.mark.parametrize("premier", ["controleur", "sous_controleur"])
def test_rebloquee_au_numero_2_par_l_autre_signataire(s, premier):  # noqa: F811
    """La levée rend le premier numéro, le remplaçant reste refusé : rebloquer au même numéro 2 referme le premier, donc coupe."""
    chef, principal = {"groupe": "serveur-g", "qui": s.e.chef_g}, {}
    un, deux = (principal, chef) if premier == "controleur" else (chef, principal)
    coupee(s, 1, {"ia-g1": 2}, **un)
    s.plus_tard(61)
    rendre(s, 2, "ia-g1", 2, 1, **un)
    s.tour()
    assert not coupures(s) and "ia-g1" not in s.fermees() and "ia-g1.r2" in s.fermees()
    remise(s)
    s.bloquer(1, {"ia-g1": 2}, **deux)
    s.tour()
    assert "ia-g1" in s.fermees() and coupures(s) == 1


def test_remplacante_bloquee_et_premier_numero_rendu_d_un_seul_coup(s):  # noqa: F811
    """Deux documents entre deux tours : la remplaçante encore reliée vient d'être refusée, la levée ne le cache pas."""
    coupee(s, 1, {"poste-a": 1})
    rendre(s, 2, "poste-a", 1, 2)
    s.tour()
    remise(s)
    assert "poste-a.r2" not in s.fermees()
    rendre(s, 3, "poste-a", 2, 1)
    s.tour()
    assert "poste-a.r2" in s.fermees() and "poste-a" not in s.fermees() and coupures(s) == 1


# --- le serveur repart pendant le retrait d'une autorité

@pytest.mark.parametrize("etat", ["en_marche", "arrete"])
def test_serveur_reparti_pendant_le_retrait_d_une_autorite(s, monkeypatch, etat):  # noqa: F811
    """Relevé juste avant l'écriture du fichier, il a lu l'ancienne liste d'autorités : il repart encore une fois."""
    revoquer(s, s.e.appareils.cert)
    vrai = ez.remplacer
    if etat == "arrete":
        s.p.terminate()
        s.p.wait(10)

    def remplacer(chemin, texte):
        if chemin.name == mq.AC_APPAREILS:
            if etat == "en_marche":
                s.p.terminate()
            relever(s)
        vrai(chemin, texte)
    monkeypatch.setattr(ez, "remplacer", remplacer)
    try:
        s.g.tour()
    except OSError:                                  # le programme note l'erreur et refait un tour
        pass
    s.tour()
    une_minute(s)
    assert s.p.wait(5) is not None


# --- un groupe révoqué

def test_groupe_revoque_sans_liste_en_vigueur(s):  # noqa: F811
    """Sans liste, ses machines sont déjà fermées ; son sous-contrôleur, lui, ne l'est que par la révocation."""
    s.g._etat.fermer()
    os.close(s.g._etat.verrou)
    (s.ici / "entree.db").rename(s.ici / "perdue.db")
    s.connecteur = Etat(":memory:")
    s.deposer()
    s.g = en.preparer(s.ici / "entree.json")
    s.tour()
    assert "serveur-g" not in s.fermees()
    revoquer(s, groupes=["serveur-g"])
    s.tour()
    assert "serveur-g" in s.fermees()
    une_minute(s)
    assert coupures(s) == 1


# --- disque plein

def test_disque_plein_la_porte_se_ferme_et_la_coupure_vient_ensuite(s, monkeypatch):  # noqa: F811
    s.bloquer(1, {"poste-a": 1})
    vrai, plein = ez.remplacer, [True]

    def remplacer(chemin, texte):
        if plein[0] and chemin.name == ez.ETAT:
            raise OSError(errno.ENOSPC, "plein")
        vrai(chemin, texte)
    monkeypatch.setattr(ez, "remplacer", remplacer)
    with pytest.raises(OSError):
        s.g.tour()
    assert s.signaux[:1] == ["SIGHUP"] and "poste-a" in s.fermees()
    plein[0] = False
    s.tour()
    assert coupures(s) == 1


# --- ce que la mémoire de la coupure garde

@pytest.mark.parametrize("abime", [{"blocages": {f"{ORG}/poste-a": "1"}}, {"blocages": {f"{ORG}/poste-a": True}}, {"blocages": [f"{ORG}/poste-a"]}, {"a_couper": ["x", 1]}, {"a_couper": [1]}, {"a_couper": 5}])
def test_memoire_mal_formee_comptee_vide(s, abime):  # noqa: F811
    coupee(s)
    s.plus_tard(en.ECART + 1)
    chemin = s.ici / en.ETAT
    chemin.write_text(json.dumps({**json.loads(chemin.read_text()), **abime}))
    s.tour()
    assert coupures(s) == 1


def test_memoire_abimee_refaite_meme_sans_blocage(s, caplog):  # noqa: F811
    (s.ici / en.ETAT).write_text("abîmé")
    s.tour()
    caplog.clear()
    s.tour()
    assert "mal formé" not in caplog.text and not coupures(s)


def test_un_seul_signal_par_fermeture(s):  # noqa: F811
    s.bloquer(1, suspendus=["poste-a"])
    for _ in range(3):
        s.tour()
    assert s.signaux == ["SIGHUP"]


def test_un_blocage_juste_apres_un_retrait_d_autorite_attend_la_minute(s):  # noqa: F811
    revoquer(s, s.e.appareils.cert)
    s.tour()
    relever(s)
    s.tour()
    s.signaux.clear()
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert "poste-a" in s.fermees() and not coupures(s)
    une_minute(s)
    assert coupures(s) == 1


def test_reparti_sous_le_meme_numero_de_processus(s, monkeypatch):  # noqa: F811
    """Dans un conteneur, le serveur a toujours le même : seule la date de son fichier le distingue."""
    s.bloquer(1, {"poste-a": 1})
    tuer_au(s, monkeypatch, signal.SIGTERM)
    os.utime(s.ici / mq.PID)
    s.signaux.clear()
    s.tour()
    une_minute(s)
    assert not coupures(s)


def test_base_restauree_un_blocage_deja_coupe_ne_coupe_pas_encore(s):  # noqa: F811
    vieille = {p.name: p.read_bytes() for p in s.ici.glob("entree.db*")}
    vieux = s.depot.read_text()
    revoquer(s, groupes=["serveur-g"])
    coupee(s, 1, {"poste-a": 2})
    s.g._etat.fermer()
    os.close(s.g._etat.verrou)
    for p in s.ici.glob("entree.db*"):
        p.rename(s.ici / f"perdue-{p.name}")
    for nom, octets in vieille.items():
        (s.ici / nom).write_bytes(octets)
    neuf = s.depot.read_text()
    s.depot.write_text(vieux)
    (s.ici / "entree.db.reprise_requise").write_text("")
    s.g = en.preparer(s.ici / "entree.json")
    s.tour()
    s.plus_tard(en.ECART + 1)
    s.tour()
    assert s.g._etat.reprise.active and {"poste-a", "ia-g1"} <= s.fermees()
    time.sleep(1.1)
    s.depot.write_text(neuf)
    s.deposer(datetime.now(timezone.utc))
    s.tour()
    une_minute(s)
    assert not s.g._etat.reprise.active and not coupures(s) and {"poste-a", "serveur-g"} <= s.fermees()


# --- « ne pas couper » n'empêche pas de retirer une autorité

@pytest.mark.parametrize("avec_blocage", [False, True])
def test_sans_coupure_l_autorite_retiree_coupe_quand_meme(s, monkeypatch, avec_blocage):  # noqa: F811
    regler(s, False)
    revoquer(s, s.e.appareils.cert)
    tuer_au(s, monkeypatch, signal.SIGTERM)
    if avec_blocage:
        s.bloquer(1, {"poste-a": 1})
    s.signaux.clear()
    s.tour()
    une_minute(s)
    assert coupures(s) == 1


def test_sans_coupure_le_dire_une_fois(s, caplog):  # noqa: F811
    regler(s, False)
    s.bloquer(1, {"poste-a": 1})
    s.tour()
    assert "ce qui l'attendait déjà" in caplog.text
    caplog.clear()
    s.tour()
    s.relancer()
    s.tour()
    assert "ce qui l'attendait déjà" not in caplog.text and not coupures(s)
