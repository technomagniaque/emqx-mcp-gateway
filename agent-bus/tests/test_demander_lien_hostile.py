"""``demander-lien --organisation`` : chaque garde a son essai, et un refus ne laisse aucune trace dans le dossier du membre."""
from __future__ import annotations

import json
import shutil

import pytest
from test_demander_lien_avant import ORG, lien, neuf, refuse, voyage  # noqa: F401
from test_demandes import PHRASE, admin, csr, lieu, modele  # noqa: F401
from test_liens_admin import CONNECTEUR, P1, certifier, installer, l2, paire, rangement, registres  # noqa: F401

X = ("--organisation", "organisation-x")


def tout(d):
    """Chaque chemin, son genre et son contenu : ce qui ne doit pas bouger après un refus."""
    return {str(p.relative_to(d)): p.readlink() if p.is_symlink() else p.read_bytes() if p.is_file() else None for p in d.rglob("*")}


def refuse_sans_trace(capsys, code, d, *mots):
    avant = tout(d)
    dit = refuse(capsys, code, *mots)
    assert tout(d) == avant
    return dit


def certifie(x, d, usb):
    shutil.copytree(d / "a-certifier", usb)
    x.phrases = [PHRASE]
    assert admin("certifier", usb, "--autorites", x.org) == 0 and admin("installer", usb, "--dossier", d) == 0


@pytest.fixture
def mixte(l2):  # noqa: F811
    """L'autorité est installée avec un agent ; le connecteur du même dossier attend encore."""
    d = l2.racine / "mixte"
    assert admin("demander", "agent", "poste-m", "--dossier", d) == 0
    certifie(l2, d, l2.racine / "usb-mixte")
    assert admin("demander", "connecteur", "zone-m", "--dossier", d) == 0
    l2.mixte = d
    return l2


# --- le membre en attente

def test_la_demande_du_serveur_seule_ne_fait_pas_un_membre(l2, capsys):  # noqa: F811
    d = l2.racine / "neuf"
    assert admin("demander", "passerelle", "p9", "--adresse", "127.0.0.1", "--dossier", d) == 0
    (d / "a-certifier" / "passerelle-p9.demande").rename(l2.racine / "partie.demande")
    refuse_sans_trace(capsys, "fichier_illisible", d, *lien(l2, *ORG, dossier=d))


def test_un_connecteur_et_une_passerelle_en_attente(neuf, capsys):  # noqa: F811
    assert admin("demander", "passerelle", "p9", "--adresse", "127.0.0.1", "--dossier", neuf.neuf) == 0
    dit = refuse_sans_trace(capsys, "fichier_illisible", neuf.neuf, *lien(neuf, *ORG))
    assert "connecteur-zone-c" in dit and "passerelle-p9" in dit


def test_un_agent_en_attente_a_cote_ne_gene_pas(neuf, capsys):  # noqa: F811
    assert admin("demander", "agent", "poste-c", "--dossier", neuf.neuf) == 0
    capsys.readouterr()
    assert admin(*lien(neuf, *ORG)) == 0 and "organisation-a/connecteur-zone-c vers" in capsys.readouterr().out


def test_la_cle_du_membre_partie(neuf, capsys):  # noqa: F811
    (neuf.neuf / "connecteur-zone-c.cle").rename(neuf.racine / "partie.cle")
    refuse_sans_trace(capsys, "fichier_illisible", neuf.neuf, *lien(neuf, *ORG))


def test_la_cle_du_membre_lisible_par_d_autres(neuf, capsys):  # noqa: F811
    (neuf.neuf / "connecteur-zone-c.cle").chmod(0o644)
    refuse_sans_trace(capsys, "fichier_expose", neuf.neuf, *lien(neuf, *ORG))


@pytest.mark.parametrize("texte,code", [("pas une demande", None), ("é" * 10, "fichier_illisible"), ("A" * 200_000, None)], ids=["autre", "accents", "enorme"])
def test_une_demande_illisible_a_cote_d_une_bonne(neuf, capsys, texte, code):  # noqa: F811
    """Jamais ignorée : on ne choisit pas à la place de la personne."""
    (neuf.neuf / "a-certifier" / "autre.demande").write_text(texte, encoding="utf-8")
    avant = tout(neuf.neuf)
    capsys.readouterr()
    assert admin(*lien(neuf, *ORG)) == 78
    dit = capsys.readouterr()
    assert not dit.out and " : " in dit.err and "Traceback" not in dit.err and tout(neuf.neuf) == avant
    assert code is None or dit.err.startswith(code)


def test_une_demande_deposee_par_un_autre_sous_un_faux_nom_de_fichier(neuf, capsys):  # noqa: F811
    """Le nom vient de la demande, jamais du fichier ; sans sa clé ici, elle ne donne pas de membre."""
    (neuf.neuf / "a-certifier" / "connecteur-zone-c.demande").write_text(csr("connecteur-zone-z"))
    refuse_sans_trace(capsys, "fichier_illisible", neuf.neuf, *lien(neuf, *ORG))


def test_un_certificat_de_membre_sans_autorite_ne_prouve_rien(l2, capsys):  # noqa: F811
    """``organisation.crt`` parti : la demande restée là vaut comme avant l'installation, et l'outil ne dit pas « prouvé »."""
    d = l2.racine / "connecteur"
    (d / "organisation.crt").rename(l2.racine / "partie.crt")
    refuse_sans_trace(capsys, "fichier_illisible", d, *lien(l2, dossier=d))
    assert admin(*lien(l2, *ORG, "--etat", dossier=d)) == 0
    assert json.loads(capsys.readouterr().out)["organisation_prouvee"] is False


# --- l'autorité installée

def test_deux_membres_installes(l2, capsys):  # noqa: F811
    d = l2.racine / "connecteur"
    assert admin("demander", "connecteur", "zone-d", "--dossier", d) == 0
    shutil.rmtree(l2.racine / "usb-connecteur")
    certifie(l2, d, l2.racine / "usb-connecteur")
    for mots in ((), ORG):
        dit = refuse_sans_trace(capsys, "fichier_illisible", d, *lien(l2, *mots, dossier=d))
        assert "connecteur-zone-a" in dit and "connecteur-zone-d" in dit


@pytest.mark.parametrize("nom", ["", "../Organisation A", "organisation-a/x", "organisation-a+service", "Organisation-A", "a" * 200, "organisation-a\n", " organisation-a "])
def test_nom_mal_ecrit_dit_mal_ecrit_meme_avec_une_autorite(l2, capsys, nom):  # noqa: F811
    d = l2.racine / "connecteur"
    refuse_sans_trace(capsys, "champ_invalide", d, *lien(l2, "--organisation", nom, dossier=d))


def test_autorite_installee_et_membre_en_attente_c_est_prouve(mixte, capsys):
    capsys.readouterr()
    assert admin(*lien(mixte, *ORG, "--etat", dossier=mixte.mixte)) == 0
    lu = json.loads(capsys.readouterr().out)
    assert lu["membre"] == "organisation-a/connecteur-zone-m" and lu["organisation_prouvee"] is True


def test_autorite_installee_sans_organisation_le_nom_est_propose(mixte, capsys):
    assert "--organisation organisation-a" in refuse_sans_trace(capsys, "fichier_illisible", mixte.mixte, *lien(mixte, dossier=mixte.mixte))


@pytest.mark.parametrize("contenu", ["", "pas un certificat"])
def test_autorite_abimee(neuf, capsys, contenu):  # noqa: F811
    """Un fichier abîmé n'est pas « rien d'installé »."""
    (neuf.neuf / "organisation.crt").write_text(contenu)
    avant = tout(neuf.neuf)
    capsys.readouterr()
    assert admin(*lien(neuf, *ORG)) == 78 and not capsys.readouterr().out and tout(neuf.neuf) == avant


# --- les avertissements et la ligne de JSON

def test_une_voisine_prouvee_n_est_pas_une_faute_de_frappe(l2, capsys):  # noqa: F811
    d = l2.racine / "voisine"
    capsys.readouterr()
    assert admin(*lien(l2, dossier=d)) == 0
    dit = capsys.readouterr()
    assert "organisation-b/passerelle-p1 vers " + P1 in dit.out and "ATTENTION" not in dit.out + dit.err


def test_etat_garde_l_avertissement_hors_du_json(neuf, capsys):  # noqa: F811
    capsys.readouterr()
    assert admin(*lien(neuf, *X, "--etat")) == 0
    dit = capsys.readouterr()
    assert dit.out.count("\n") == 1 and json.loads(dit.out)["membre"] == "organisation-x/connecteur-zone-c"
    assert "AUTRE organisation" in dit.err and "PRIVATE" not in dit.out + dit.err


def test_etat_et_refus_rien_sur_la_sortie_standard(neuf, capsys):  # noqa: F811
    refuse_sans_trace(capsys, "fichier_illisible", neuf.neuf, *lien(neuf, "--etat"))


def test_certifier_previent_avant_le_oui(neuf, capsys):  # noqa: F811
    """Refusé à la question : l'avertissement a été vu, et le nom n'est pas pris au registre."""
    assert admin(*lien(neuf, *X)) == 0
    for p in (neuf.neuf / "liens-a-certifier").iterdir():
        shutil.copy(p, neuf.liens)
    neuf.oui = "non"
    capsys.readouterr()
    avant = tout(neuf.org), tout(neuf.copie), tout(neuf.liens)
    assert certifier(neuf) != 0
    assert "membre d'une AUTRE organisation" in capsys.readouterr().out
    assert (tout(neuf.org), tout(neuf.copie), tout(neuf.liens)) == avant


# --- jugé après l'identité, toujours avant d'écrire

@pytest.mark.parametrize("passerelle", ["passerelle-p1", "organisation-a/connecteur-zone-a", "organisation-a/passerelle-p1+service", "../x/passerelle-p1", ""])
def test_mauvaise_passerelle(neuf, capsys, passerelle):  # noqa: F811
    avant = tout(neuf.neuf)
    capsys.readouterr()
    assert admin(*lien(neuf, *ORG, passerelle=passerelle)) == 78
    dit = capsys.readouterr()
    assert not dit.out and "Traceback" not in dit.err and tout(neuf.neuf) == avant


def test_demande_deja_en_attente(neuf, capsys):  # noqa: F811
    assert admin(*lien(neuf, *ORG)) == 0
    refuse_sans_trace(capsys, "demande_en_attente", neuf.neuf, *lien(neuf, *ORG))
    assert admin(*lien(neuf, *ORG, "--refaire")) == 0
    voyage(neuf)
    assert admin("installer", neuf.usb, "--dossier", neuf.neuf) == 0 and installer(neuf, "neuf") == 0


def test_apres_une_faute_de_frappe_le_bon_nom_passe_encore(neuf, capsys):  # noqa: F811
    """La demande fautive n'est pas portée : le bon nom se demande sans --refaire, et le registre ne connaît que lui."""
    assert admin(*lien(neuf, *X)) == 0
    fautives = list((neuf.neuf / "liens-a-certifier").iterdir())
    assert admin(*lien(neuf, *ORG)) == 0
    for p in fautives:
        p.rename(neuf.racine / p.name)
    voyage(neuf)
    assert set(registres(neuf)[0]) == {"organisation-a/connecteur-zone-c"}
    assert admin("installer", neuf.usb, "--dossier", neuf.neuf) == 0 and installer(neuf, "neuf") == 0


def test_ce_qui_est_installe_garde_son_lien(l2, capsys):  # noqa: F811
    """Un refus ne touche pas au lien déjà demandé."""
    d = l2.racine / "connecteur"
    assert admin(*lien(l2, dossier=d)) == 0 and rangement(l2, "connecteur", CONNECTEUR).exists()
    refuse_sans_trace(capsys, "organisation_differente", d, *lien(l2, *X, "--refaire", dossier=d))
