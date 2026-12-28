"""``admin attribuer`` : de la liste signée par le contrôleur à l'invitation faite par le sous-contrôleur, avec l'outil seul."""
from __future__ import annotations

import re

import pytest

from inscription_outils import ORG, ZONE
from test_demandes import admin
from test_inscription_lancement import ICI
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_inviter import b, inviter, lu  # noqa: F401

from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import deposer
from mqtt_agent_bus.federation.etat import Etat


def attribuer(b, *mots, chef="serveur-g", identite=False):  # noqa: F811
    return admin("attribuer", ZONE, chef, *mots, "--dossier", b.tmp / "zone", *(["--identite", b.tmp / "principal"] if identite else []))


def signer(b, capsys, *mots, chef="serveur-g"):  # noqa: F811
    capsys.readouterr()
    assert attribuer(b, *mots, "--voir", chef=chef) == 0
    dit = capsys.readouterr().out
    assert attribuer(b, "--confirmer", re.search(r"--confirmer (\w{64})", dit)[1], chef=chef, identite=True) == 0
    return dit


def document(b, version, chef="serveur-g"):  # noqa: F811
    return b.tmp / "zone" / "documents" / f"attributions-{chef}-{version}.json"


def test_de_la_liste_a_l_invitation(b, capsys):  # noqa: F811
    """Sans terminal, puisque rien n'y touche une phrase ni une clé d'ordres."""
    b.terminal = False
    dit = signer(b, capsys, "--telephone", "mobile-n1", "--telephone", "mobile-n2", "--agent", "ia-n1")
    assert "AJOUTÉ téléphone mobile-n1" in dit and "AJOUTÉ agent ia-n1" in dit and "neutres" in dit
    dit = signer(b, capsys, "--retirer", "mobile-n1", "--retirer", "ia-n1")
    assert "RETIRÉ téléphone mobile-n1" in dit and "RETIRÉ agent ia-n1" in dit and "mobile-n2" not in dit
    lue = at.verifier_attribution(document(b, 2).read_text(), b.e.confiance, ICI())
    assert (lue.telephones, lue.agents, lue.version, lue.souscontroleur) == (("mobile-n2",), (), 2, f"{ORG}/serveur-g")
    assert deposer.LIRE["attributions"](document(b, 2).read_text())
    b.passerelle = Etat(":memory:")
    for v in (1, 2):
        b.passerelle.recevoir_attribution(document(b, v).read_text(), b.e.confiance, ICI())
    import os
    b.s.arreter()
    for suite in ("", ".documents"):
        os.rename(b.tmp / f"inscription.db{suite}", b.tmp / f"ancienne.db{suite}")
    b.deposer()
    b.s = b.service()
    b.terminal = True
    assert inviter(b, "--genre", "claude", qui="chef", machine=None) == 0
    assert b.e.ouvrir(lu(capsys.readouterr().out)[0], ICI())["machine"] == "mobile-n2"
    assert admin("montrer", b.tmp / "zone") == 0


def test_un_nom_change_de_groupe_en_deux_temps(b, capsys):  # noqa: F811
    signer(b, capsys, "--telephone", "mobile-n1")
    capsys.readouterr()
    assert attribuer(b, "--telephone", "mobile-n1", "--voir", chef="serveur-h") == 78 and "identifiant_en_double" in capsys.readouterr().err
    signer(b, capsys, "--retirer", "mobile-n1")
    signer(b, capsys, "--telephone", "mobile-n1", chef="serveur-h")
    assert document(b, 1, "serveur-h").exists()


@pytest.mark.parametrize("mots, code", [
    (["--retirer", "mobile-z"], "identifiant_inconnu"), (["--telephone", "serveur-a"], "machine_du_controleur"), (["--agent", "serveur-g"], "identifiant_en_double"),
    (["--telephone", "Mobile"], "champ_invalide"), (["--telephone", "mobile-g.r2"], "champ_invalide"), (["--telephone", "x-1", "--agent", "x-1"], "identifiant_en_double"), ([], "rien")])
def test_refus(b, capsys, mots, code):  # noqa: F811
    signer(b, capsys, "--telephone", "mobile-n1")
    capsys.readouterr()
    assert attribuer(b, *mots, "--voir") == 78 and code in capsys.readouterr().err and not document(b, 2).exists()


def test_signe_seulement_ce_qui_a_ete_montre(b, capsys):  # noqa: F811
    assert attribuer(b, "--telephone", "mobile-n1", "--voir") == 0
    vu = re.search(r"--confirmer (\w{64})", capsys.readouterr().out)[1]
    assert attribuer(b, "--confirmer", "0" * 64, identite=True) == 78 and attribuer(b, "--confirmer", vu) == 78
    assert attribuer(b, "--telephone", "x", "--confirmer", vu, identite=True) == 78
    assert admin("attribuer", ZONE, "serveur-g", "--confirmer", vu, "--dossier", b.tmp / "zone", "--identite", b.tmp / "chef") == 78          # un sous-contrôleur ne se sert pas lui-même
    assert not document(b, 1).exists() and attribuer(b, "--confirmer", vu, identite=True) == 0
    capsys.readouterr()
    assert attribuer(b, "--confirmer", vu, identite=True) == 78 and "vue_depassee" in capsys.readouterr().err
