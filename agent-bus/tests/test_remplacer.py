"""Remplacer une machine bloquée : le contrôleur prépare, un administrateur prouve, et l'outil ne signe que ce que les passerelles suivront."""
from __future__ import annotations

import json

import pytest
from test_bloquer import bloquer, corps, empreinte, numero, publier, signer
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401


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
