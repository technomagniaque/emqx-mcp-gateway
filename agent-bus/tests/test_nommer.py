"""``nommer-successeur`` : le principal nomme, un administrateur confirme, et une nomination inachevée ne se dit jamais finie. Identités fictives."""
from __future__ import annotations

import json

import pytest
from test_bloquer import empreinte, publier, signer  # noqa: F401
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import z  # noqa: F401

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.documents import comptent, en_vigueur
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import signer_revocations

G, H, K = (f"claude@serveur-{x}" for x in "ghk")


def nommer(z, *mots):  # noqa: F811
    return admin("nommer-successeur", "zone-a", "--dossier", z.z, *mots)


def confirmer(z, capsys):  # noqa: F811
    return nommer(z, "--confirmer", empreinte(capsys), "--identite", z.racine / "c")


def accorder(z, version, cle=0):  # noqa: F811
    z.terminal = True
    code = admin("accorder", z.z / "documents" / f"succession-{version}.json", "--dossier", z.z, "--cle", z.cle[cle])
    z.terminal = False
    return code


def poser(z, capsys, version, *mots):  # noqa: F811
    assert nommer(z, *mots, "--voir") == 0 and confirmer(z, capsys) == 0 and accorder(z, version) == 0
    return capsys.readouterr().out


def jugee(z, version):  # noqa: F811
    """Comme une passerelle neuve."""
    confiance, t = Confiance.charger(z.z / "confiance.json"), maintenant_utc()
    r = en_vigueur(z.z, "zone-a", confiance, t)[0]
    s = rv.verifier_succession((z.z / "documents" / f"succession-{version}.json").read_text(), confiance, t, r, comptent(r))
    return tuple(x and x.nom for x in (s.primaire, s.secondaire))


def test_nommer_puis_accorder(z, capsys):  # noqa: F811
    assert nommer(z, "--primaire", G, "--secondaire", H, "--voir") == 0
    dit = capsys.readouterr().out
    assert "serveur-g" in dit and "serveur-h" in dit and "aussitôt" in dit
    assert nommer(z, "--primaire", G, "--secondaire", H, "--voir") == 0 and confirmer(z, capsys) == 0
    dit = capsys.readouterr().out
    assert "pas encore en vigueur" in dit and "accorder" in dit
    with pytest.raises(rv.ErreurFederation, match="confirme"):
        jugee(z, 1)
    assert accorder(z, 1) == 0
    dit = capsys.readouterr().out
    assert jugee(z, 1) == ("serveur-g", "serveur-h")
    assert "PAS TERMINÉE" in dit and "seuil=2" in dit and "demander secours" in dit
    assert accorder(z, 1) == 78 and "deja_accorde" in capsys.readouterr().err


def test_une_coupure_pendant_l_accord_ne_le_bloque_pas(z, capsys):  # noqa: F811
    """Le reste d'un accord interrompu ne doit pas empêcher de le refaire."""
    assert nommer(z, "--primaire", G, "--voir") == 0 and confirmer(z, capsys) == 0
    (z.z / "documents" / ".succession-1.json.neuf").write_text("{")
    assert accorder(z, 1) == 0, capsys.readouterr().err
    assert jugee(z, 1) == ("serveur-g", None)


def test_terminee_une_fois_le_seuil_a_deux(z, capsys):  # noqa: F811
    z.terminal = True
    assert regler(z, "--regler", "seuil=2") == 0
    assert admin("accorder", z.z / "documents" / "reglages-2.json", "--dossier", z.z, "--cle", z.cle[0]) == 0    # le seuil attend lui-même une seconde clé
    z.terminal = False
    assert "PAS TERMINÉE" not in poser(z, capsys, 1, "--primaire", G)


def test_changer_et_retirer(z, capsys):  # noqa: F811
    """Ce qui n'est pas cité ne change pas ; retirer aussi demande un accord."""
    poser(z, capsys, 1, "--primaire", G, "--secondaire", H)
    assert nommer(z, "--retirer", "primaire", "--voir") == 78 and "champ_invalide" in capsys.readouterr().err
    poser(z, capsys, 2, "--secondaire", K)
    assert jugee(z, 2) == ("serveur-g", "serveur-k")
    poser(z, capsys, 3, "--primaire", K, "--retirer", "secondaire")
    assert jugee(z, 3) == ("serveur-k", None)
    assert nommer(z, "--retirer", "primaire", "--voir") == 0
    assert "PERSONNE" in capsys.readouterr().out
    assert nommer(z, "--primaire", K, "--voir") == 78 and "rien_a_changer" in capsys.readouterr().err


def test_une_version_sans_accord_ne_compte_pas(z, capsys):  # noqa: F811
    poser(z, capsys, 1, "--primaire", G)
    assert nommer(z, "--primaire", H, "--voir") == 0 and confirmer(z, capsys) == 0
    capsys.readouterr()
    poser(z, capsys, 3, "--secondaire", K)
    assert jugee(z, 3) == ("serveur-g", "serveur-k")
    assert accorder(z, 2) == 78 and "document_depasse" in capsys.readouterr().err


def test_principal_seul_averti_et_au_terminal(z, capsys):  # noqa: F811
    z.terminal = True
    assert regler(z, "--regler", "successeur=principal") == 0
    z.terminal = False
    capsys.readouterr()
    assert nommer(z, "--primaire", G, "--voir") == 0
    vu = capsys.readouterr().out
    assert "complice" in vu and "avant" in vu
    e = vu.split("--confirmer ")[1].split()[0]
    assert nommer(z, "--confirmer", e, "--identite", z.racine / "c") == 78 and "terminal" in capsys.readouterr().err
    assert not list((z.z / "documents").glob("succession-*"))
    z.terminal = True
    assert nommer(z, "--confirmer", e, "--identite", z.racine / "c") == 0
    assert "en vigueur" in capsys.readouterr().out and jugee(z, 1) == ("serveur-g", None)


@pytest.mark.parametrize("mots", [(), ("--secondaire", G), ("--primaire", G, "--secondaire", G), ("--primaire", "serveur-g"), ("--primaire", "claude@serveur-a"),
                                  ("--primaire", "claude@admin-1"), ("--primaire", G, "--retirer", "primaire"), ("--retirer", "primaire")])
def test_refus_sans_rien_ecrire(z, capsys, mots):  # noqa: F811
    """Dont la machine du principal (serveur-a) et un administrateur ; sans nom, l'outil n'en propose aucun."""
    assert nommer(z, *mots, "--voir") == 78
    assert "serveur-g" not in capsys.readouterr().err or G in mots
    assert not (z.z / "a-confirmer" / "succession.json").exists()


def test_machine_bloquee(z, capsys):  # noqa: F811
    signer(z, capsys, "serveur-g")
    assert nommer(z, "--primaire", G, "--voir") == 78 and "identifiant_perime" in capsys.readouterr().err


def test_accord_d_un_inconnu_ou_texte_change(z, capsys):  # noqa: F811
    assert nommer(z, "--primaire", G, "--voir") == 0 and confirmer(z, capsys) == 0
    assert accorder(z, 1, cle=1) == 78 and "administrateur_inconnu" in capsys.readouterr().err
    chemin = z.z / "documents" / "succession-1.json"
    d = json.loads(chemin.read_text())
    chemin.write_text(json.dumps({**d, "corps": d["corps"].replace("serveur-g", "serveur-h")}))
    assert accorder(z, 1) == 78 and "signature" in capsys.readouterr().err


def test_successeur_revoque(z, capsys):  # noqa: F811
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "revoques": [],
                           "groupes": ["serveur-g"], "pour_zone": "zone-a", "documents_gardes": []})
    liste = z.z / "documents" / "revocations-1.json"
    liste.write_text(signer_revocations(corps, vues.controleur(z.racine / "c", "zone-a")))
    assert nommer(z, "--primaire", G, "--voir") == 78 and "certificat_revoque" in capsys.readouterr().err
    assert nommer(z, "--primaire", H, "--voir") == 0
    liste.write_text(liste.read_text().replace("serveur-g", "serveur-k"))      # texte changé : pas comptée, et c'est dit
    capsys.readouterr()
    assert nommer(z, "--primaire", G, "--voir") == 0 and "pas comptée" in capsys.readouterr().out


def test_successeur_declare_vole(z, capsys):  # noqa: F811
    """Y compris entre --voir et --confirmer, et avant l'accord."""
    poser(z, capsys, 1, "--primaire", G)
    succession = (z.z / "documents" / "succession-1.json").read_text()
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": l.ecrire_date(maintenant_utc()),
                           "succession": rv.empreinte_du_corps(succession), "accuse": {"cn": "souscontroleur-serveur-h", "certificat": "0" * 64}, "secours": [], "documents_gardes": []})
    vol = rv.signer_vol(corps, succession, [vues.controleur(z.racine / "c", "zone-a")])
    assert nommer(z, "--secondaire", H, "--voir") == 0
    e, chemin = empreinte(capsys), z.z / "documents" / "vol-1.json"
    chemin.write_text(vol)
    assert nommer(z, "--confirmer", e, "--identite", z.racine / "c") == 78 and "volé" in capsys.readouterr().err
    assert nommer(z, "--secondaire", H, "--voir") == 78 and nommer(z, "--secondaire", K, "--voir") == 0


def test_relais_recopie_et_montre(z, capsys):  # noqa: F811
    """Aucune option ne le change encore ; il disparaît avec le dernier successeur, et c'est dit."""
    panne = {"arbitre": "passerelle-p1", "delai": 600, "duree": 3600, "pouvoirs": "limite"}
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": l.ecrire_date(maintenant_utc()),
                           "primaire": {"nom": "serveur-g", "adresse": G}, "secondaire": None, "panne": panne})
    (z.z / "documents" / "succession-1.json").write_text(rv.signer_succession(corps, vues.controleur(z.racine / "c", "zone-a")))
    assert accorder(z, 1) == 0
    dit = poser(z, capsys, 2, "--secondaire", H)
    lue = rv.lire_succession((z.z / "documents" / "succession-2.json").read_text())
    assert lue.panne == rv.lire_succession((z.z / "documents" / "succession-1.json").read_text()).panne and lue.panne
    assert "recopié tel quel : après 600 s" in dit and "limités" in dit
    capsys.readouterr()
    assert nommer(z, "--retirer", "primaire", "--retirer", "secondaire", "--voir") == 0
    assert "retiré avec le dernier successeur" in capsys.readouterr().out


def test_vue_depassee_ou_secours_a_la_place_d_un_administrateur(z, capsys):  # noqa: F811
    assert nommer(z, "--primaire", G, "--voir") == 0
    ancienne = empreinte(capsys)
    poser(z, capsys, 1, "--primaire", H)
    assert nommer(z, "--confirmer", ancienne, "--identite", z.racine / "c") == 78 and "empreinte_differente" in capsys.readouterr().err
    assert nommer(z, "--secondaire", K, "--voir") == 0 and confirmer(z, capsys) == 0
    z.terminal = True
    assert admin("accorder", z.z / "documents" / "succession-2.json", "--dossier", z.z, "--secours", z.racine / "s1") == 78
    assert "champ_invalide" in capsys.readouterr().err


def test_blocage_oublie_ou_suspension(z, capsys):  # noqa: F811
    """Une version qui oublie un blocage ne rend pas la machine nommable ; une machine suspendue non plus."""
    publier(z, 1, {"serveur-g": 1})
    publier(z, 2, {}, suspendus=["serveur-h"])
    for adresse in (G, H):
        assert nommer(z, "--primaire", adresse, "--voir") == 78 and "identifiant_perime" in capsys.readouterr().err
    assert nommer(z, "--primaire", K, "--voir") == 0


def avec_relais(z, pouvoirs, secondaire=None):  # noqa: F811
    """Première succession, avec un relais que l'outil ne sait pas encore écrire ; un administrateur l'accepte."""
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": l.ecrire_date(maintenant_utc()),
                           "primaire": {"nom": "serveur-g", "adresse": G}, "secondaire": secondaire and {"nom": "serveur-h", "adresse": secondaire},
                           "panne": {"arbitre": "passerelle-p1", "delai": 600, "duree": 3600, "pouvoirs": pouvoirs}})
    (z.z / "documents" / "succession-1.json").write_text(rv.signer_succession(corps, vues.controleur(z.racine / "c", "zone-a")))
    assert accorder(z, 1) == 0


def test_retirer_le_secondaire_garde_le_relais(z, capsys):  # noqa: F811
    avec_relais(z, "limite", H)
    assert "après 600 s" in poser(z, capsys, 2, "--retirer", "secondaire")
    assert rv.lire_succession((z.z / "documents" / "succession-2.json").read_text()).panne


@pytest.mark.parametrize(("pouvoirs", "seul"), [("complet", False), ("limite", True)])
def test_relais_complet_demande_toujours_un_administrateur(z, capsys, pouvoirs, seul):  # noqa: F811
    """Même si le réglage laisse le principal nommer seul."""
    avec_relais(z, pouvoirs)
    z.terminal = True
    assert regler(z, "--regler", "successeur=principal") == 0
    z.terminal = False
    capsys.readouterr()
    assert nommer(z, "--secondaire", H, "--voir") == 0
    vu = capsys.readouterr().out
    assert ("complice" in vu) is seul and ("complets" in vu) is not seul
    fin, sorti = nommer(z, "--confirmer", vu.rsplit("--confirmer ", 1)[1].split()[0], "--identite", z.racine / "c"), capsys.readouterr()
    assert (fin, "terminal" in sorti.err) == ((78, True) if seul else (0, False)) and ("pas encore en vigueur" in sorti.out) is not seul


def test_ce_qui_change_est_dit(z, capsys):  # noqa: F811
    z.terminal = True
    assert regler(z, "--regler", "successeur=principal") == 0
    capsys.readouterr()
    assert nommer(z, "--primaire", G, "--voir") == 0
    vu = capsys.readouterr().out
    assert f"primaire : serveur-g ({G}) (avant : personne)" in vu and "secondaire : PERSONNE (inchangé)" in vu and "retiré avec" not in vu
    assert nommer(z, "--confirmer", vu.rsplit("--confirmer ", 1)[1].split()[0], "--identite", z.racine / "c") == 0
    capsys.readouterr()
    assert nommer(z, "--primaire", H, "--voir") == 0
    e = empreinte(capsys)
    assert nommer(z, "--confirmer", e, "--identite", z.racine / "c") == 0
    assert f"primaire : serveur-h ({H}) (avant : serveur-g)" in capsys.readouterr().out      # redit au terminal, avant le « oui »


def test_demande_mal_faite(z, capsys):  # noqa: F811
    """Le motif compte : « rien à changer » laisserait croire que tout est en place."""
    for mots in ((), ("--primaire", G, "--retirer", "primaire")):
        assert nommer(z, *mots, "--voir") == 78 and "champ_invalide" in capsys.readouterr().err
    assert nommer(z, "--primaire", G, "--voir") == 0
    e, c = empreinte(capsys), ("--identite", z.racine / "c")
    for mots in ((), (*c, "--primaire", G), (*c, "--secondaire", H), (*c, "--retirer", "secondaire")):
        assert nommer(z, "--confirmer", e, *mots) == 78 and "champ_invalide" in capsys.readouterr().err
