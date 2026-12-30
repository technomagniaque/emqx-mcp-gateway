"""Remplacer une machine bloquée : le contrôleur prépare, un administrateur prouve, et l'outil ne signe que ce que les passerelles suivront."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from test_bloquer import GROUPE, bloquer, corps, empreinte, numero, publier, signer
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import z  # noqa: F401

from mqtt_agent_bus.federation.bloquer import Signes
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.demandes import ROLES, identites
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.identifiants import en_vigueur
from mqtt_agent_bus.federation.numeros import Preuve
from mqtt_agent_bus.federation.remplacer import certificat_a_faire, textes
from mqtt_agent_bus.federation.reseau import maintenant_utc


def remplacer(z, *mots):  # noqa: F811
    return admin("remplacer", "zone-a", *mots, "--dossier", z.z)


def fichiers(z, genre):  # noqa: F811
    return sorted((z.z / "a-confirmer").glob(f"{genre}-*.json"), key=lambda p: p.stat().st_mtime_ns)


def accorder(z, cle=0):  # noqa: F811
    z.terminal = True
    fin = admin("accorder", fichiers(z, "remplacement")[-1], "--cle", z.cle[cle], "--dossier", z.z)
    z.terminal = False
    return fin


def finir(z, capsys):  # noqa: F811
    capsys.readouterr()
    assert remplacer(z, "--accord", fichiers(z, "accord")[-1], "--voir") == 0
    dit = capsys.readouterr().out
    assert remplacer(z, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", z.racine / "c") == 0
    return dit


def test_la_remplacante_reprend_les_droits_avec_la_preuve_d_un_administrateur(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g", "mobile-h")
    assert remplacer(z, "mobile-g", "--voir") == 0 and "sans effet d'ici là" in capsys.readouterr().out
    assert numero(z, 1, "mobile-g") is None and accorder(z) == 0
    assert "mobile-g.r2, qui reprend tous ses droits" in capsys.readouterr().out
    assert "mobile-g.r2" in finir(z, capsys)
    assert numero(z, 2, "mobile-g") == 2 and numero(z, 2, "mobile-h") is None and corps(z, 2)["brules"] == {"mobile-g": 1, "mobile-h": 1}
    assert remplacer(z, "--accord", fichiers(z, "accord")[-1], "--voir") == 78 and "rien_a_changer" in capsys.readouterr().err
    assert remplacer(z, "mobile-g", "--voir") == 78 and "rien_a_changer" in capsys.readouterr().err
    signer(z, capsys, "mobile-g.r2")                                        # volée à son tour : l'ancienne preuve ne sert plus
    assert numero(z, 3, "mobile-g") is None
    assert remplacer(z, "--accord", fichiers(z, "accord")[-1], "--voir") == 78 and "accord_depasse" in capsys.readouterr().err
    assert remplacer(z, "mobile-g", "--voir") == 0 and accorder(z) == 0 and "mobile-g.r3" in finir(z, capsys) and numero(z, 4, "mobile-g") == 3


def test_lever_un_vol_puis_le_declarer_de_nouveau(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g")
    assert remplacer(z, "mobile-g", "--lever", "--voir") == 0 and accorder(z) == 0
    assert "seulement si vous l'avez de nouveau en main" in finir(z, capsys) and numero(z, 2, "mobile-g") == 1
    signer(z, capsys, "mobile-g")
    assert numero(z, 3, "mobile-g") is None
    assert remplacer(z, "mobile-g", "--voir") == 0 and accorder(z) == 0 and "mobile-g.r3" in finir(z, capsys)
    assert remplacer(z, "mobile-g", "--lever", "--voir") == 78 and "deja_remplacee" in capsys.readouterr().err


def test_refus(z, capsys):  # noqa: F811
    nom = next(iter(json.loads(z.fiche[0].read_text())))
    signer(z, capsys, "mobile-g")
    for mots, dit in ((("mobile-x", "--voir"), "machine_non_bloquee"), (("mobile-g.r2", "--voir"), "champ_invalide"), ((nom, "--voir"), "nom_de_cle"), (("--voir",), "champ_invalide"),
                      (("--confirmer", "0" * 64, "--lever", "--identite", z.racine / "c"), "champ_invalide")):
        assert remplacer(z, *mots) == 78 and dit in capsys.readouterr().err
    assert not fichiers(z, "remplacement")


def test_seul_un_administrateur_en_regle_autorise(z, capsys):  # noqa: F811
    """Ni une autre clé, ni un administrateur bloqué, ni un agent sans terminal ; et un accord donné avant le blocage de son auteur ne sert plus."""
    signer(z, capsys, "mobile-g")
    assert remplacer(z, "mobile-g", "--voir") == 0
    assert admin("accorder", fichiers(z, "remplacement")[-1], "--cle", z.cle[0], "--dossier", z.z) == 78 and "terminal_requis" in capsys.readouterr().err
    assert accorder(z, 1) == 78 and "administrateur_inconnu" in capsys.readouterr().err and not fichiers(z, "accord")
    assert accorder(z) == 0
    signer(z, capsys, next(iter(json.loads(z.fiche[0].read_text()))))
    assert remplacer(z, "--accord", fichiers(z, "accord")[-1], "--voir") == 78 and "accord_sans_effet" in capsys.readouterr().err
    assert accorder(z) == 78 and "administrateur_inconnu" in capsys.readouterr().err


def test_une_demande_depassee_ne_se_signe_pas(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g")
    assert remplacer(z, "mobile-g", "--voir") == 0
    publier(z, 2, {"mobile-g": 2})
    assert accorder(z) == 78 and "accord_depasse" in capsys.readouterr().err


def test_un_accord_falsifie_ou_d_une_autre_zone(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g")
    assert remplacer(z, "mobile-g", "--voir") == 0 and accorder(z) == 0
    f = fichiers(z, "accord")[-1]
    f.write_text(f.read_text().replace("mobile-g", "mobile-h"))
    assert remplacer(z, "--accord", f, "--voir") == 78 and "signature_invalide" in capsys.readouterr().err
    assert bloquer(z, "mobile-h", "--voir") == 0 and empreinte(capsys)


def test_le_nouveau_certificat_a_faire_signer_est_dit(z, capsys):  # noqa: F811
    """Le document ne suffit pas : la remplaçante n'entre qu'avec un certificat à son nouveau nom. Une levée n'en demande pas."""
    signer(z, capsys, "mobile-g", "mobile-h")
    assert remplacer(z, "mobile-g", "--voir") == 0 and accorder(z) == 0
    dit = finir(z, capsys)
    assert "nouveau certificat" in dit and "invitation" in dit
    assert "« demander agent mobile-g.r2 »" in dit and "--machine mobile-g.r2" in dit         # un nom ne dit pas si c'est un téléphone ou un ordinateur
    assert remplacer(z, "mobile-h", "--lever", "--voir") == 0 and accorder(z) == 0
    assert "nouveau certificat" not in finir(z, capsys)


def test_deux_remplacements_en_meme_temps(z, capsys):  # noqa: F811
    """Deux accords séparés entrent dans un seul document ; montrés l'un après l'autre, le second ne s'écrit pas par-dessus le premier."""
    signer(z, capsys, "mobile-g", "mobile-h")
    for nom in ("mobile-g", "mobile-h"):
        assert remplacer(z, nom, "--voir") == 0 and accorder(z) == 0
    un, deux = fichiers(z, "accord")
    capsys.readouterr()
    vues = []
    for f in (un, deux):
        assert remplacer(z, "--accord", f, "--voir") == 0
        vues.append(empreinte(capsys))
    assert remplacer(z, "--confirmer", vues[0], "--identite", z.racine / "c") == 78          # une autre vue l'a remplacée
    assert remplacer(z, "--confirmer", vues[1], "--identite", z.racine / "c") == 0
    assert remplacer(z, "--confirmer", vues[1], "--identite", z.racine / "c") == 78 and not (z.z / "documents" / "identifiants-3.json").exists()
    capsys.readouterr()
    assert remplacer(z, "--accord", un, "--voir") == 0
    assert remplacer(z, "--confirmer", empreinte(capsys), "--identite", z.racine / "c") == 0
    assert numero(z, 3, "mobile-g") == numero(z, 3, "mobile-h") == 2


def test_deux_accords_dans_un_seul_document(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g", "mobile-h")
    for nom in ("mobile-g", "mobile-h"):
        assert remplacer(z, nom, "--voir") == 0 and accorder(z) == 0
    un, deux = fichiers(z, "accord")
    capsys.readouterr()
    assert remplacer(z, "--accord", un, "--accord", deux, "--voir") == 0
    assert remplacer(z, "--confirmer", empreinte(capsys), "--identite", z.racine / "c") == 0
    assert numero(z, 2, "mobile-g") == numero(z, 2, "mobile-h") == 2


def test_la_commande_annoncee_pour_un_agent_est_acceptee_par_l_outil():
    dit = certificat_a_faire(Preuve(machine=ROLES["agent"] + "a", brule=1, valable=2, empreinte=""))
    role, nom = dit.split("« demander ")[1].split(" »")[0].split()
    assert identites(role, nom)[0].cn == ROLES["agent"] + "a.r2"


def test_rien_de_bloque_dans_ce_dossier(z, capsys):  # noqa: F811
    assert remplacer(z, "mobile-g", "--voir") == 78 and "machine_non_bloquee" in capsys.readouterr().err


def test_une_remplacante_apres_une_levee(z, capsys):  # noqa: F811
    """La machine retrouvée ne convient finalement plus : la remplaçante l'emporte, sans nouveau blocage."""
    signer(z, capsys, "mobile-g")
    for mots in (("--lever",), ()):
        assert remplacer(z, "mobile-g", *mots, "--voir") == 0 and accorder(z) == 0
        finir(z, capsys)
    assert numero(z, 3, "mobile-g") == 2


def test_options_contradictoires(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g")
    assert remplacer(z, "mobile-g", "--voir") == 0 and accorder(z) == 0
    f = fichiers(z, "accord")[-1]
    capsys.readouterr()
    for mots in (("--accord", f, "--lever", "--voir"), ("mobile-g", "--accord", f, "--voir"), ("--accord", f, "--confirmer", "0" * 64, "--identite", z.racine / "c")):
        assert remplacer(z, *mots) == 78 and "champ_invalide" in capsys.readouterr().err


@pytest.mark.parametrize("levee, bloque, lever, code", [(False, 1, False, None), (False, 1, True, "levee_interdite"), (True, 9999, True, None), (True, 9999, False, "numero_epuise")])
def test_lever_interdit_ou_dernier_numero(levee, bloque, lever, code):
    juge = SimpleNamespace(est_une_cle=lambda *_: False, numero=lambda *_: None, reglages={("organisation-a", "zone-a"): SimpleNamespace(levee=levee)})
    deja = Signes(brules={"mobile-g": bloque})
    if code is None:
        (texte,) = textes(["mobile-g"], lever, deja, juge, "organisation-a", "zone-a")
        assert json.loads(texte)["valable"] == (1 if lever else 2)
    else:
        with pytest.raises(ErreurFederation) as e:
            textes(["mobile-g"], lever, deja, juge, "organisation-a", "zone-a")
        assert e.value.code == code


@pytest.fixture
def deux(z, capsys):  # noqa: F811
    """Deux administrateurs de toute la zone ; leurs noms."""
    z.terminal = True
    assert regler(z, "--administrateur", z.fiche[1]) == 0, capsys.readouterr().err
    z.terminal = False
    z.noms = [next(iter(json.loads(f.read_text()))) for f in z.fiche]
    capsys.readouterr()
    return z


def juges(z, *versions):  # noqa: F811
    """Ce que décide une passerelle neuve, puis une passerelle qui a vu ces versions l'une après l'autre."""
    d, c, retenues = z.z / "documents", Confiance.charger(z.z / "confiance.json"), set()
    reglages = [max(d.glob("reglages-*.json")).read_text()]
    for v in versions:
        lu = [(d / f"identifiants-{v}.json").read_text()]
        neuve, _ = en_vigueur(lu, reglages, c, maintenant_utc())
        ancienne, _ = en_vigueur(lu, reglages, c, maintenant_utc(), memoire=retenues)
        retenues |= {(e, portee, reglages[0]) for e, portee, _, _ in ancienne.a_retenir()}
    return [i.numero("zone-a", GROUPE, "mobile-g") for i in (neuve, ancienne)]


@pytest.mark.parametrize("lever, valable", [((), 2), (("--lever",), 1)])
def test_l_administrateur_qui_a_accorde_est_bloque_un_autre_reprend(deux, capsys, lever, valable):
    """Une passerelle neuve n'écoute plus son accord ; un second administrateur signe le même texte, et la machine rentre partout."""
    signer(deux, capsys, "mobile-g")
    assert remplacer(deux, "mobile-g", *lever, "--voir") == 0 and accorder(deux) == 0
    finir(deux, capsys)
    assert bloquer(deux, deux.noms[0], "--voir") == 0
    dit = capsys.readouterr().out
    nom = "mobile-g.r2" if valable == 2 else "mobile-g"
    ligne = next(x for x in dit.splitlines() if "passerelle neuve" in x)
    assert f"{nom} " in ligne and "l'ont déjà vu" in ligne and "remplacer zone-a mobile-g" + ("" if valable == 2 else " --lever") + " --voir" in dit
    assert bloquer(deux, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", deux.racine / "c") == 0
    assert juges(deux, 2, 3) == [None, valable]
    assert remplacer(deux, "mobile-g", *lever, "--voir") == 0 and accorder(deux) == 78 and accorder(deux, 1) == 0
    finir(deux, capsys)
    assert juges(deux, 2, 3, 4) == [valable, valable] and len(corps(deux, 4)["preuves"]) == 2
    assert remplacer(deux, "--accord", fichiers(deux, "accord")[-1], "--voir") == 78 and "rien_a_changer" in capsys.readouterr().err


def test_lever_apres_un_remplacement_dont_l_accord_est_mort(deux, capsys):
    """Une passerelle qui a vu le remplacement le garde : une levée donnerait deux machines vivantes, l'une ici, l'autre là."""
    signer(deux, capsys, "mobile-g")
    assert remplacer(deux, "mobile-g", "--voir") == 0 and accorder(deux) == 0
    finir(deux, capsys)
    signer(deux, capsys, deux.noms[0])
    assert remplacer(deux, "mobile-g", "--lever", "--voir") == 78 and "deja_remplacee" in capsys.readouterr().err


def test_une_levee_et_un_remplacement_accordes_ensemble(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g")
    for mots in (("--lever",), ()):
        assert remplacer(z, "mobile-g", *mots, "--voir") == 0 and accorder(z) == 0
    levee, remplacement = fichiers(z, "accord")
    capsys.readouterr()
    assert remplacer(z, "--accord", levee, "--accord", remplacement, "--voir") == 78 and "accord_sans_effet" in capsys.readouterr().err


def test_rebloquer_une_machine_dont_la_levee_est_morte(deux, capsys):
    """La levée vaut encore chez les passerelles qui l'ont vue : « déjà bloqué » serait faux."""
    signer(deux, capsys, "mobile-g")
    assert remplacer(deux, "mobile-g", "--lever", "--voir") == 0 and accorder(deux) == 0
    finir(deux, capsys)
    signer(deux, capsys, deux.noms[0])
    assert juges(deux, 2, 3) == [None, 1]
    signer(deux, capsys, "mobile-g")
    assert juges(deux, 2, 3, 4) == [None, None] and corps(deux, 4)["brules"]["mobile-g"] == 2


def test_un_accord_d_avance_se_voit(z, capsys):  # noqa: F811
    """La copie de l'administrateur peut être en retard : on ne refuse pas, on le dit avant le oui."""
    signer(z, capsys, "mobile-g")
    assert remplacer(z, "mobile-g", "--voir") == 0
    capsys.readouterr()
    assert accorder(z) == 0 and "ne connaît pas ce blocage" not in capsys.readouterr().out
    d = z.z / "a-confirmer" / "remplacement-main.json"
    d.write_text(fichiers(z, "remplacement")[-1].read_text().replace("mobile-g", "mobile-h"))
    assert accorder(z) == 0
    dit = capsys.readouterr().out
    assert "ne connaît pas ce blocage" in dit and "annoncé la perte" in dit
