"""Bloquer par l'outil : un agent suffit, tout de suite ; rien ne se débloque par oubli, et une machine revenue après une levée se bloque vraiment."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from test_demandes import PHRASE, admin, code, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401

from mqtt_agent_bus.federation import bloquer as bl
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.identifiants import en_vigueur, octets_autorisation, signer_identifiants
from mqtt_agent_bus.federation.preuves import preuve
from mqtt_agent_bus.federation.reseau import maintenant_utc

GROUPE = "organisation-a/principal"


def bloquer(z, *mots):  # noqa: F811
    return admin("bloquer", "zone-a", *mots, "--dossier", z.z)


def empreinte(capsys):
    return capsys.readouterr().out.rsplit("--confirmer ", 1)[1].split()[0]


def signer(z, capsys, *machines):  # noqa: F811
    capsys.readouterr()
    assert bloquer(z, *machines, "--voir") == 0
    assert bloquer(z, "--confirmer", empreinte(capsys), "--identite", z.racine / "c") == 0


def numero(z, version, origine):  # noqa: F811
    """Seul numéro valable, jugé comme par une passerelle."""
    d, c = z.z / "documents", Confiance.charger(z.z / "confiance.json")
    i, ecartes = en_vigueur([(d / f"identifiants-{version}.json").read_text()], [(d / "reglages-1.json").read_text()], c, maintenant_utc())
    assert not ecartes
    return i.numero("zone-a", GROUPE, origine)


def publier(z, version, brules, *preuves, suspendus=()):  # noqa: F811
    """Un document que ``remplacer`` ou une levée aurait signé ; chaque preuve : (machine, brule, valable), signée par l'administrateur."""
    cle, faites = ph.ouvrir(z.cle[0].read_text(), PHRASE), []
    for machine, brule, valable in preuves:
        t = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "machine": machine, "brule": brule, "valable": valable})
        faites.append(preuve(t, cle.public_key(), cle.sign(octets_autorisation(t), ec.ECDSA(hashes.SHA256()))))
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": None, "mandat": 1, "version": version, "emis": l.ecrire_date(maintenant_utc()),
                           "brules": brules, "preuves": faites, "suspendus": list(suspendus)})
    (z.z / "documents" / f"identifiants-{version}.json").write_text(signer_identifiants(corps, vues.controleur(z.racine / "c", "zone-a")))


def corps(z, version):  # noqa: F811
    return json.loads(json.loads((z.z / "documents" / f"identifiants-{version}.json").read_text())["corps"])


def test_un_agent_bloque_sans_l_accord_de_personne(z, capsys):  # noqa: F811
    assert not z.terminal
    signer(z, capsys, "mobile-g", "mobile-h")
    assert numero(z, 1, "mobile-g") is None and numero(z, 1, "mobile-h") is None and numero(z, 1, "mobile-i") == 1
    signer(z, capsys, "mobile-i")
    assert corps(z, 2)["brules"] == {"mobile-g": 1, "mobile-h": 1, "mobile-i": 1}
    capsys.readouterr()
    assert bloquer(z, "mobile-g", "--voir") == 78 and "rien_a_changer" in capsys.readouterr().err


def test_une_machine_revenue_apres_une_levee_se_bloque_vraiment(z, capsys):  # noqa: F811
    """Le numéro mort est déjà 1 : répondre « déjà bloqué » laisserait passer la machine volée une seconde fois."""
    publier(z, 1, {"mobile-g": 1}, ("mobile-g", 1, 1))
    assert numero(z, 1, "mobile-g") == 1
    signer(z, capsys, "mobile-g")
    assert numero(z, 2, "mobile-g") is None and corps(z, 2)["brules"] == {"mobile-g": 2}
    publier(z, 3, {"mobile-g": 2}, ("mobile-g", 1, 1))
    assert numero(z, 3, "mobile-g") is None                                 # la vieille levée, recopiée, ne sert plus


def test_un_remplacant_se_bloque_par_son_nom_entier(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-g": 1}, ("mobile-g", 1, 2), suspendus=["mobile-h"])
    assert numero(z, 1, "mobile-g") == 2
    assert bloquer(z, "mobile-g", "--voir") == 78 and "donner son nom entier" in capsys.readouterr().out
    signer(z, capsys, "mobile-g.r2")
    assert numero(z, 2, "mobile-g") is None
    neuf, vieux = corps(z, 2), corps(z, 1)
    assert neuf["brules"] == {"mobile-g": 2} and neuf["preuves"] == vieux["preuves"] and neuf["suspendus"] == ["mobile-h"]


def test_rien_ne_se_debloque_par_oubli(z, capsys):  # noqa: F811
    """Une version signée qui a perdu un blocage ne fait pas foi : le plus grand numéro de toutes est repris."""
    publier(z, 1, {"mobile-g": 3})
    publier(z, 2, {})
    signer(z, capsys, "mobile-h")
    assert corps(z, 3)["brules"] == {"mobile-g": 3, "mobile-h": 1}


@pytest.mark.parametrize("nom,bloque,leve,attendu", [("m", 0, False, 1), ("m", 1, False, None), ("m", 1, True, 2), ("m", 2, True, 3), ("m.r2", 1, False, 2), ("m.r2", 1, True, 2),
                                                     ("m.r2", 2, True, None), ("m.r3", 1, False, "identifiant_inconnu"), ("m.r2", 0, False, "identifiant_inconnu"),
                                                     ("m", 9999, True, "numero_epuise"), ("m", 9999, False, None), ("m.r1", 0, False, "champ_invalide"), ("M", 0, False, "champ_invalide")])
def test_numero_a_bloquer(nom, bloque, leve, attendu):
    if isinstance(attendu, str):
        assert code(lambda: bl.numero_a_bloquer(nom, bloque, leve)) == attendu
    else:
        assert bl.numero_a_bloquer(nom, bloque, leve) == attendu


def test_refus_sans_rien_signer(z, capsys, monkeypatch):  # noqa: F811
    for mots, dit in ((("serveur-a", "--voir"), "machine_du_controleur"), (("--voir",), "champ_invalide"), (("mobile-g.r5", "--voir"), "identifiant_inconnu"),
                      (("--confirmer", "0" * 64), "champ_invalide")):
        assert bloquer(z, *mots) == 78 and dit in capsys.readouterr().err
    c = ("--identite", z.racine / "c")
    assert bloquer(z, "mobile-g", "--voir") == 0
    vue = empreinte(capsys)
    assert bloquer(z, "--confirmer", "0" * 64, *c) == 78 and "empreinte_differente" in capsys.readouterr().err
    assert bloquer(z, "mobile-g", "--confirmer", vue, *c) == 78 and "champ_invalide" in capsys.readouterr().err
    vrai = maintenant_utc()
    with monkeypatch.context() as m:
        m.setattr(bl, "maintenant_utc", lambda: vrai + timedelta(hours=25))
        assert bloquer(z, "--confirmer", vue, *c) == 78 and "vue_depassee" in capsys.readouterr().err
    publier(z, 1, {"mobile-h": 1})
    assert bloquer(z, "--confirmer", vue, *c) == 78 and "vue_depassee" in capsys.readouterr().err
    assert [p.name for p in (z.z / "documents").glob("identifiants-*")] == ["identifiants-1.json"]


def test_ce_qui_est_montre(z, capsys):  # noqa: F811
    admin_ = z.fiche[0]
    nom = next(iter(json.loads(admin_.read_text())))
    assert bloquer(z, nom, "mobile-g", "--voir") == 0
    dit = capsys.readouterr().out
    lignes = dit.splitlines()
    assert "aussi un administrateur" in lignes[next(i for i, x in enumerate(lignes) if x.startswith(f"   {nom} :")) + 1]
    assert dit.count("aussi un administrateur") == 1 and "mobile-g.r2" in dit and "pour toujours" in dit and "manque" not in dit
    publier(z, 3, {"mobile-g": 1})
    assert bloquer(z, "mobile-h", "--voir") == 0 and "il manque 2 version(s)" in capsys.readouterr().out


def test_un_document_d_ailleurs_est_refuse(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-g": 1})
    d = z.z / "documents"
    (d / "identifiants-2.json").write_text((d / "identifiants-1.json").read_text())
    assert bloquer(z, "mobile-h", "--voir") == 78 and "document_deplace" in capsys.readouterr().err


def test_deux_noms_de_la_meme_machine_annoncent_le_bon_remplacant(z, capsys):  # noqa: F811
    assert bloquer(z, "mobile-g", "mobile-g.r2", "--voir") == 0
    dit = capsys.readouterr().out
    assert dit.count("mobile-g.r3") == 2 and "passeront à mobile-g.r2" not in dit


def test_une_copie_en_retard_ne_peut_pas_se_voir_donc_elle_se_dit(z, capsys):  # noqa: F811
    """S'il manque les dernières versions, rien ne le montre ici : la passerelle ignorerait ce blocage, et la machine marcherait encore."""
    publier(z, 1, {"mobile-h": 1})
    assert bloquer(z, "mobile-g", "--voir") == 0
    vue = empreinte(capsys)
    assert bloquer(z, "--confirmer", vue, "--identite", z.racine / "c") == 0
    dit = capsys.readouterr().out
    assert "version 2 ou plus" in dit and "ignorée" in dit and "vérifier après le dépôt" in dit
