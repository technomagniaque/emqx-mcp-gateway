"""``demander-lien --organisation`` : la demande de lien part avec celle du membre, en un seul voyage hors ligne. Rien n'y est prouvé : ``installer-lien`` rejuge tout."""
from __future__ import annotations

import json
import shutil

import pytest
from test_demandes import PHRASE, admin, lieu, modele, noms  # noqa: F401
from test_liens_admin import CONNECTEUR, P1, certifier, installer, l2, paire, rangement  # noqa: F401

ORG = ("--organisation", "organisation-a")


@pytest.fixture
def neuf(l2):  # noqa: F811
    """Une machine de plus : son connecteur est demandé, pas encore certifié."""
    assert admin("demander", "connecteur", "zone-c", "--dossier", l2.racine / "neuf") == 0
    l2.neuf, l2.usb = l2.racine / "neuf", l2.racine / "usb-neuf"
    return l2


def refuse(capsys, code, *mots):
    capsys.readouterr()
    assert admin(*mots) == 78
    dit = capsys.readouterr()
    assert dit.err.startswith(f"{code} : ") and not dit.out
    return dit.err


def lien(x, *mots, dossier=None, passerelle=P1):
    return ("demander-lien", passerelle, "--dossier", dossier or x.neuf, *mots)


def voyage(x, membre=True):
    """Un seul voyage : le membre et son lien, certifiés le même jour."""
    if membre:
        shutil.copytree(x.neuf / "a-certifier", x.usb)
        x.phrases = [PHRASE]
        assert admin("certifier", x.usb, "--autorites", x.org) == 0
    for p in (x.neuf / "liens-a-certifier").iterdir():
        shutil.copy(p, x.liens)
    x.phrases = [PHRASE]
    assert certifier(x) == 0


def test_un_seul_voyage(neuf, capsys):
    capsys.readouterr()
    assert admin(*lien(neuf, *ORG)) == 0
    dit = capsys.readouterr().out
    assert "organisation-a/connecteur-zone-c vers " + P1 in dit and "pas encore prouvé" in dit and "installer-lien" in dit and "PRIVATE" not in dit
    voyage(neuf)
    assert installer(neuf, "neuf") == 78                       # d'abord le certificat du membre
    assert not (rangement(neuf, "neuf", "organisation-a/connecteur-zone-c") / "actuel").exists()
    assert admin("installer", neuf.usb, "--dossier", neuf.neuf) == 0 and installer(neuf, "neuf") == 0
    assert noms(rangement(neuf, "neuf", "organisation-a/connecteur-zone-c") / "actuel") == ["lien.cle", "lien.crt", "serveur-ac.crt"]


def test_le_service_d_une_passerelle(l2):  # noqa: F811
    """Elle attend deux certificats (le sien et celui de son serveur) : c'est un seul membre."""
    l2.neuf, l2.usb, p9 = l2.racine / "neuf", l2.racine / "usb-neuf", "organisation-a/passerelle-p9"
    assert admin("demander", "passerelle", "p9", "--adresse", "127.0.0.1", "--dossier", l2.neuf) == 0
    assert admin(*lien(l2, *ORG, passerelle=p9)) == 0
    voyage(l2)
    assert admin("installer", l2.usb, "--dossier", l2.neuf) == 0 and installer(l2, "neuf") == 0
    assert "membres-ac.crt" in noms(rangement(l2, "neuf", p9 + "+service", p9) / "actuel")


def test_une_autre_organisation_que_la_vraie_n_entre_pas(neuf, capsys):
    """Une faute de frappe : signée quand même, elle ne sert à rien ici. Les deux commandes ont prévenu avant."""
    capsys.readouterr()
    assert admin(*lien(neuf, "--organisation", "organisation-x")) == 0
    assert "AUTRE organisation" in capsys.readouterr().out
    voyage(neuf)
    assert "AUTRE organisation" in capsys.readouterr().out
    assert admin("installer", neuf.usb, "--dossier", neuf.neuf) == 0
    capsys.readouterr()
    assert installer(neuf, "neuf") == 78 and "lien_d_un_autre_membre" in capsys.readouterr().err
    assert not list((neuf.neuf / "liens").glob("*/actuel")) and not list((neuf.neuf / "liens").glob("*/*/lien.crt"))


def test_membre_de_la_meme_organisation_sans_avertissement(neuf, capsys):
    capsys.readouterr()
    assert admin(*lien(neuf, *ORG)) == 0
    voyage(neuf)
    assert "AUTRE organisation" not in capsys.readouterr().out


def test_ce_qui_est_installe_l_emporte(l2, capsys):  # noqa: F811
    d = l2.racine / "connecteur"
    refuse(capsys, "organisation_differente", *lien(l2, "--organisation", "organisation-b", dossier=d))
    assert not (d / "liens").exists() and not (d / "liens-a-certifier").exists()
    assert admin(*lien(l2, *ORG, dossier=d)) == 0
    assert "pas encore prouvé" not in capsys.readouterr().out and rangement(l2, "connecteur", CONNECTEUR).exists()


def test_un_agent_deja_installe_prouve_l_organisation(l2, capsys):  # noqa: F811
    """Le connecteur attend encore, mais l'autorité est déjà là : elle seule compte."""
    d, usb = l2.racine / "mixte", l2.racine / "usb-mixte"
    assert admin("demander", "agent", "poste-m", "--dossier", d) == 0
    shutil.copytree(d / "a-certifier", usb)
    l2.phrases = [PHRASE]
    assert admin("certifier", usb, "--autorites", l2.org) == 0 and admin("installer", usb, "--dossier", d) == 0
    assert admin("demander", "connecteur", "zone-m", "--dossier", d) == 0
    refuse(capsys, "organisation_differente", *lien(l2, "--organisation", "organisation-b", dossier=d))
    assert admin(*lien(l2, *ORG, dossier=d)) == 0


def test_sans_organisation_on_dit_quoi_faire(neuf, capsys):
    assert "--organisation" in refuse(capsys, "fichier_illisible", *lien(neuf))
    assert not (neuf.neuf / "liens").exists()


@pytest.mark.parametrize("cas", ["vide", "agent", "deux", "sans_demande", "autre_cle", "nom"])
def test_refuse_sans_rien_ecrire(l2, capsys, cas):  # noqa: F811
    d, mots = l2.racine / "neuf", ORG
    d.mkdir()
    if cas == "agent":
        assert admin("demander", "agent", "poste-m", "--dossier", d) == 0
    elif cas != "vide":
        assert admin("demander", "connecteur", "zone-c", "--dossier", d) == 0
    demande = d / "a-certifier" / "connecteur-zone-c.demande"
    if cas == "deux":
        assert admin("demander", "connecteur", "zone-d", "--dossier", d) == 0
    elif cas == "sans_demande":
        demande.rename(l2.racine / "partie.demande")
    elif cas == "autre_cle":
        assert admin("demander", "connecteur", "zone-c", "--dossier", l2.racine / "autre") == 0
        demande.write_text((l2.racine / "autre" / "a-certifier" / demande.name).read_text())
    elif cas == "nom":
        mots = ("--organisation", "../Organisation A")
    refuse(capsys, {"autre_cle": "cle_refusee", "nom": "champ_invalide"}.get(cas, "fichier_illisible"), *lien(l2, *mots, dossier=d))
    assert not (d / "liens").exists() and not (d / "liens-a-certifier").exists()


def test_etat_en_json(neuf, l2, capsys):  # noqa: F811
    for d, membre, prouvee in ((neuf.neuf, "organisation-a/connecteur-zone-c", False), (l2.racine / "connecteur", CONNECTEUR, True)):
        capsys.readouterr()
        assert admin(*lien(neuf, *ORG, "--etat", dossier=d)) == 0
        dit = capsys.readouterr().out
        lu = json.loads(dit)
        assert dit.count("\n") == 1 and set(lu) == {"v", "membre", "passerelle", "empreinte", "a_porter", "organisation_prouvee"}
        assert (lu["v"], lu["membre"], lu["passerelle"], lu["organisation_prouvee"]) == (1, membre, P1, prouvee)
        assert lu["a_porter"] == str(d / "liens-a-certifier") and lu["empreinte"]
