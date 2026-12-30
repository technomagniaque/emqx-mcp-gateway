"""Un sous-contrôleur bloque et remplace dans son groupe, et là seulement. Le juge est celui de la passerelle : tout le dossier y est rejoué."""
from __future__ import annotations

import json
import shutil

import pytest
from test_bloquer import bloquer, empreinte
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_remplacer import accorder, fichiers, remplacer
from test_revoquer import revoquer
from test_voler import identite

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.identifiants import signer_identifiants
from mqtt_agent_bus.federation.rejeu import Rejeu
from mqtt_agent_bus.federation.reseau import maintenant_utc

G = ("--groupe", "serveur-g")


@pytest.fixture
def g(z, capsys):  # noqa: F811
    """Deux groupes : serveur-g (mobile-g, ia-g) et serveur-h (mobile-h)."""
    for nom in "gh":
        identite(z, "souscontroleur", f"serveur-{nom}", nom)
    for chef, noms in (("serveur-g", ("--telephone", "mobile-g", "--agent", "ia-g")), ("serveur-h", ("--telephone", "mobile-h"))):
        attribuer(z, capsys, chef, *noms)
    return z


def attribuer(g, capsys, chef, *mots):
    capsys.readouterr()
    base = ("attribuer", "zone-a", chef, "--dossier", g.z)
    assert admin(*base, *mots, "--voir") == 0
    dit = capsys.readouterr().out
    assert (vues.FILE_EN_COURS in dit) == ("--retirer" in mots)
    assert admin(*base, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", g.racine / "c") == 0


def signer(g, capsys, *mots, groupe=G, qui="g"):
    capsys.readouterr()
    assert bloquer(g, *mots, *groupe, "--voir") == 0
    dit = capsys.readouterr().out
    assert bloquer(g, *groupe, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", g.racine / qui) == 0
    return dit


def principal(g, capsys, *mots):
    return signer(g, capsys, *mots, groupe=(), qui="c")


def finir(g, capsys, *groupe, qui="g"):
    capsys.readouterr()
    assert remplacer(g, *groupe, "--accord", fichiers(g, "accord")[-1], "--voir") == 0
    dit = capsys.readouterr().out
    assert remplacer(g, *groupe, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", g.racine / qui) == 0
    return dit


def numero(g, machine, groupe="serveur-g", refuses=()):
    """Comme une passerelle neuve qui reçoit tout le dossier."""
    r = Rejeu([g.z], maintenant_utc())
    try:
        assert {p.name for p, e in r.refus.items() if e.code != "document_ancien"} == set(refuses)
        return r.etat.identifiants(r.confiance, maintenant_utc()).numero("zone-a", f"organisation-a/{groupe}", machine)
    finally:
        r.fermer()


def refuse(g, capsys, code, *mots, commande=bloquer):
    capsys.readouterr()
    assert commande(g, *mots) == 78
    assert code in capsys.readouterr().err


def document(g, version, brules, chef="g", **plus):
    """Ce qu'un sous-contrôleur signerait sans l'outil."""
    c = {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": f"serveur-{chef}", "mandat": 1, "version": version, "emis": l.ecrire_date(maintenant_utc()),
         "brules": brules, "preuves": [], "suspendus": [], **plus}
    signataire = vues.controleur(g.racine / chef, "zone-a")
    (g.z / "documents" / f"identifiants-serveur-{chef}-{version}.json").write_text(signer_identifiants(l.ecrire_json(c), signataire))


def test_un_sous_controleur_bloque_dans_son_groupe(g, capsys):
    principal(g, capsys, "mobile-z")
    signer(g, capsys, "mobile-g")
    assert numero(g, "mobile-g") is None and numero(g, "ia-g") == 1 and numero(g, "mobile-z", "principal") is None
    signer(g, capsys, "ia-g")                                               # sa propre suite de versions, qui n'oublie rien
    assert numero(g, "mobile-g") is None and numero(g, "ia-g") is None
    assert sorted(p.name for p in (g.z / "documents").glob("identifiants-*")) == ["identifiants-1.json", "identifiants-serveur-g-1.json", "identifiants-serveur-g-2.json"]
    refuse(g, capsys, "rien_a_changer", "mobile-g", *G, "--voir")


def test_jamais_hors_de_son_groupe_ni_lui_meme(g, capsys):
    for nom, code in (("mobile-h", "hors_du_groupe"), ("mobile-z", "hors_du_groupe"), ("serveur-h", "hors_du_groupe"), ("serveur-g", "sous_controleur_lui_meme"),
                      ("serveur-g.r2", "sous_controleur_lui_meme"), ("serveur-a", "hors_du_groupe")):
        refuse(g, capsys, code, "mobile-g", nom, *G, "--voir")
    principal(g, capsys, "mobile-h")
    for nom, code in (("mobile-h", "hors_du_groupe"), ("serveur-g", "sous_controleur_lui_meme")):
        refuse(g, capsys, code, nom, *G, "--voir", commande=remplacer)
    principal(g, capsys, "serveur-g")
    refuse(g, capsys, "sous_controleur_arrete", "serveur-g", *G, "--voir", commande=remplacer)
    assert not fichiers(g, "remplacement") and not list((g.z / "documents").glob("identifiants-serveur-g-*"))


def test_chacun_ne_signe_que_sa_part(g, capsys):
    """Ni le contrôleur ni un autre sous-contrôleur pour ce groupe, ni ce sous-contrôleur pour toute la zone."""
    assert bloquer(g, "mobile-g", *G, "--voir") == 0
    vue = empreinte(capsys)
    for qui in "ch":
        refuse(g, capsys, "identite_absente", *G, "--confirmer", vue, "--identite", g.racine / qui)
    assert bloquer(g, "mobile-g", "--voir") == 0
    refuse(g, capsys, "identifiants_non_signes", "--confirmer", empreinte(capsys), "--identite", g.racine / "g")
    assert not list((g.z / "documents").glob("identifiants-*"))


def test_une_vue_modifiee_hors_du_groupe_ne_se_signe_pas(g, capsys):
    assert bloquer(g, "mobile-g", *G, "--voir") == 0
    vue = g.z / "a-confirmer" / "identifiants-serveur-g.json"
    base, corps = vues.lire(vue, 1 << 20)
    corps = corps.replace("mobile-g", "mobile-h")
    vue.write_text(l.ecrire_json({"base": base, "corps": corps}))
    refuse(g, capsys, "hors_du_groupe", *G, "--confirmer", vues.sha(corps), "--identite", g.racine / "g")


def test_une_machine_retiree_de_la_liste_n_est_plus_a_lui(g, capsys):
    attribuer(g, capsys, "serveur-g", "--retirer", "mobile-g")
    refuse(g, capsys, "hors_du_groupe", "mobile-g", *G, "--voir")
    assert vues.FILE_EN_COURS in signer(g, capsys, "ia-g")


def test_un_sous_controleur_bloque_ou_suspendu_n_agit_plus(g, capsys):
    assert bloquer(g, "mobile-g", *G, "--voir") == 0
    vue = empreinte(capsys)
    principal(g, capsys, "serveur-g")
    refuse(g, capsys, "sous_controleur_arrete", "mobile-g", *G, "--voir")
    refuse(g, capsys, "sous_controleur_arrete", *G, "--confirmer", vue, "--identite", g.racine / "g")
    signer(g, capsys, "mobile-h", groupe=("--groupe", "serveur-h"), qui="h")


def test_un_sous_controleur_revoque_n_agit_plus(g, capsys):
    """Ni par l'outil, ni avec un texte signé sans lui ; et ce qu'il avait bloqué se bloque par le contrôleur."""
    assert bloquer(g, "mobile-g", *G, "--voir") == 0
    vue = empreinte(capsys)
    g.terminal = True
    assert revoquer(g, g.racine / "g" / "souscontroleur-serveur-g.crt") == 0
    g.terminal = False
    refuse(g, capsys, "certificat_revoque", *G, "--confirmer", vue, "--identite", g.racine / "g")
    document(g, 1, {"mobile-g": 1})
    assert numero(g, "mobile-g", refuses=["identifiants-serveur-g-1.json"]) == 1
    principal(g, capsys, "mobile-g")
    assert numero(g, "mobile-g", refuses=["identifiants-serveur-g-1.json"]) is None


def test_ce_qu_il_signerait_sans_l_outil_n_agit_pas_ailleurs(g, capsys):
    """La passerelle juge chacun dans le groupe de son certificat : lui-même est du groupe principal."""
    principal(g, capsys, "serveur-g")
    document(g, 1, {"mobile-h": 1, "mobile-z": 1, "serveur-g": 1, "serveur-h": 1}, suspendus=["mobile-h", "serveur-h"])
    assert numero(g, "mobile-h", "serveur-h") == 1 and numero(g, "mobile-z", "principal") == 1 and numero(g, "serveur-h", "principal") == 1 and numero(g, "serveur-g", "principal") is None


def test_remplacer_dans_son_groupe_avec_un_administrateur(g, capsys):
    signer(g, capsys, "ia-g")
    assert remplacer(g, "ia-g", *G, "--voir") == 0 and accorder(g) == 0
    dit = finir(g, capsys, *G)
    assert "demander agent ia-g.r2 --groupe serveur-g" in dit and "--machine ia-g.r2=serveur-g" in dit
    assert numero(g, "ia-g") == 2
    signer(g, capsys, "ia-g.r2")
    assert numero(g, "ia-g") is None
    refuse(g, capsys, "accord_depasse", *G, "--accord", fichiers(g, "accord")[-1], "--voir", commande=remplacer)


def test_un_accord_pour_une_machine_d_ailleurs_n_entre_pas(g, capsys):
    principal(g, capsys, "mobile-h")
    signer(g, capsys, "ia-g")
    assert remplacer(g, "mobile-h", "--voir") == 0 and accorder(g) == 0
    refuse(g, capsys, "hors_du_groupe", *G, "--accord", fichiers(g, "accord")[-1], "--voir", commande=remplacer)
    assert "mobile-h.r2" in finir(g, capsys, qui="c") and numero(g, "mobile-h", "serveur-h") == 2


def responsable(g):
    fiche = json.loads(g.fiche[1].read_text())
    for a in fiche.values():
        a["groupe"] = "serveur-g"
    g.fiche[1].write_text(json.dumps(fiche))
    avant, g.terminal = g.terminal, True
    assert regler(g, "--administrateur", g.fiche[1]) == 0
    g.terminal = avant


@pytest.mark.parametrize("groupe,qui", [(G, "g"), ((), "c")])
def test_le_responsable_du_groupe_suffit_dans_son_groupe(g, capsys, groupe, qui):
    responsable(g)
    principal(g, capsys, "mobile-h", "serveur-g")
    assert remplacer(g, "mobile-h", "--voir") == 0 and accorder(g, 1) == 78 and "hors_du_groupe" in capsys.readouterr().err
    assert remplacer(g, "serveur-g", "--voir") == 0 and accorder(g, 1) == 78 and "hors_du_groupe" in capsys.readouterr().err
    assert remplacer(g, "serveur-g", "--voir") == 0 and accorder(g) == 0 and finir(g, capsys, qui="c")
    assert not fichiers(g, "accord")[1:]
    signer(g, capsys, "mobile-g", groupe=(), qui="c")
    if groupe:                                                              # le nouveau sous-contrôleur, à son nouveau nom
        identite(g, "souscontroleur", "serveur-g.r2", "g2")
        qui = "g2"
    assert remplacer(g, "mobile-g", *groupe, "--voir") == 0 and accorder(g, 1) == 0
    finir(g, capsys, *groupe, qui=qui)
    assert numero(g, "mobile-g") == 2


def test_une_levee_d_un_document_compte_pour_l_autre(g, capsys):
    """Le numéro mort est déjà 1 : bloquer de nouveau à 1 laisserait passer la machine volée une seconde fois."""
    for un, qui, autre, lui in ((G, "g", (), "c"), ((), "c", G, "g")):
        nom = "mobile-g" if un else "ia-g"
        signer(g, capsys, nom, groupe=un, qui=qui)
        assert remplacer(g, nom, *un, "--lever", "--voir") == 0 and accorder(g) == 0
        finir(g, capsys, *un, qui=qui)
        assert numero(g, nom) == 1
        signer(g, capsys, nom, groupe=autre, qui=lui)
        assert numero(g, nom) is None


def test_le_controleur_reprend_un_blocage_du_groupe(g, capsys):
    """Le sien tient même si le sous-contrôleur est révoqué ensuite."""
    signer(g, capsys, "mobile-g")
    assert "même sans" in principal(g, capsys, "mobile-g")
    refuse(g, capsys, "rien_a_changer", "mobile-g", "--voir")
    (g.z / "documents" / "identifiants-serveur-g-1.json").unlink()
    assert numero(g, "mobile-g") is None


def test_un_document_de_groupe_abime_n_empeche_pas_le_controleur_de_bloquer(g, capsys):
    (g.z / "documents" / "identifiants-serveur-g-1.json").write_text("{}")
    assert "identifiants-serveur-g" in principal(g, capsys, "mobile-g") and json.loads(json.loads((g.z / "documents" / "identifiants-1.json").read_text())["corps"])["brules"] == {"mobile-g": 1}


def test_dans_le_dossier_du_sous_controleur(g, capsys):
    """Sa copie : la confiance, les réglages et sa liste. Sans la liste, il ne bloque rien, et on lui dit quoi copier."""
    vrai, g.z = g.z, g.racine / "chez-g"
    (g.z / "documents").mkdir(parents=True)
    shutil.copy(vrai / "confiance.json", g.z)
    shutil.copy(vrai / "documents" / "reglages-1.json", g.z / "documents")
    refuse(g, capsys, "hors_du_groupe", "mobile-g", *G, "--voir")
    shutil.copy(vrai / "documents" / "attributions-serveur-g-1.json", g.z / "documents")
    signer(g, capsys, "mobile-g")
    shutil.copy(g.z / "documents" / "identifiants-serveur-g-1.json", vrai / "documents")
    g.z = vrai
    assert numero(g, "mobile-g") is None
