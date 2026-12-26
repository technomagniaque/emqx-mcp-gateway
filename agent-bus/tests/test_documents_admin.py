"""Réglages d'une zone par l'outil : jugés comme par un service, rien de perdu d'une version à l'autre, rien d'écrasé."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
from test_demandes import PHRASE, admin, lieu, modele, porter  # noqa: F401
from test_zones_admin import ZONE

from mqtt_agent_bus.federation import documents as do
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.reglages import verifier_reglages
from mqtt_agent_bus.federation.reseau import maintenant_utc


@pytest.fixture
def zone(lieu):  # noqa: F811
    """Une zone neuve, deux secours numérotés et deux administrateurs à phrase."""
    d = lieu.racine
    lieu.phrases = [PHRASE] * 99
    assert admin("creer-zone", "zone-a", "--autorites", lieu.org, *ZONE, "--dossier", d / "z") == 0
    for n in ("1", "2"):
        assert admin("demander", "secours", "organisation-a", "--numero", n, "--dossier", d / f"s{n}") == 0
        porter(lieu, d / f"s{n}")
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 0
    for n in ("1", "2"):
        assert admin("installer", lieu.usb, "--dossier", d / f"s{n}") == 0
        assert admin("creer-cle", f"admin-{n}", "--genre", "phrase", "--dossier", d / f"adm{n}") == 0
    lieu.z = d / "z"
    lieu.fiche = [d / f"adm{n}" / f"administrateur-admin-{n}.json" for n in "12"]
    lieu.cle = [d / f"adm{n}" / f"administrateur-admin-{n}.cle" for n in "12"]
    return lieu


def regler(z, *plus, secours="s1"):
    return admin("reglages", "zone-a", "--dossier", z.z, "--secours", z.racine / secours, *plus)


def lu(z, version):
    return verifier_reglages((z.z / "documents" / f"reglages-{version}.json").read_text(), Confiance.charger(z.z / "confiance.json"), maintenant_utc())


PREMIER = ("--regler", "genres=phrase")


def test_premiers_reglages_les_plus_surs(zone, capsys):
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0
    r = lu(zone, 1)
    assert (r.version, r.levee, r.ouverture, r.nomination, r.seuil, r.successeur, r.vol, r.secours_partage) == (
        1, True, "sensible", "secours", 1, "principal_et_administrateur", 1, "deux_juges")
    assert r.genres == {"phrase"} and set(r.administrateurs) == {"admin-1"}
    dit = capsys.readouterr().out
    assert json.loads(zone.fiche[0].read_text())["admin-1"]["cle"][:4] in dit and "admin-1" in dit


def test_une_version_garde_tout_ce_qu_on_ne_change_pas(zone, capsys):
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER, "--regler", "vol=2") == 0
    avant = (zone.z / "documents" / "reglages-1.json").read_bytes()
    capsys.readouterr()
    assert regler(zone, "--administrateur", zone.fiche[1]) == 0
    dit = capsys.readouterr().out
    assert "admin-2 devient administrateur de toute la zone" in dit and "vol :" not in dit                                    # seulement ce qui change
    r = lu(zone, 2)
    assert set(r.administrateurs) == {"admin-1", "admin-2"} and r.vol == 2 and r.genres == {"phrase"}
    assert (zone.z / "documents" / "reglages-1.json").read_bytes() == avant
    assert regler(zone, "--retirer-administrateur", "admin-1") == 0 and set(lu(zone, 3).administrateurs) == {"admin-2"}
    assert regler(zone) == 78 and "rien_a_changer" in capsys.readouterr().err


@pytest.mark.parametrize("plus,dit", [(("--regler", "vol=9"), "champ_invalide"), (("--regler", "decisions=x"), "champ_invalide"), (("--regler", "seuil"), "champ_invalide"),
                                      (("--regler", "genres=telephone"), "genre_non_admis"), (("--retirer-administrateur", "inconnu"), "administrateur_inconnu"),
                                      (("--administrateur", "FICHE"), "deja_present"), (("--regler", "levee=peut-être"), "champ_invalide")])
def test_refus_avant_la_phrase(zone, capsys, plus, dit):
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0
    zone.phrases = []
    capsys.readouterr()
    assert regler(zone, *(zone.fiche[0] if x == "FICHE" else x for x in plus)) == 78 and dit in capsys.readouterr().err
    assert len(list((zone.z / "documents").iterdir())) == 1


def test_reponse_non_ou_sans_terminal(zone, capsys):
    zone.oui = "non"
    assert regler(zone, *PREMIER) == 78 and not (zone.z / "documents").exists()
    zone.oui, zone.terminal = "oui", False
    capsys.readouterr()
    assert regler(zone, *PREMIER) == 78 and "terminal_requis" in capsys.readouterr().err


def test_seuil_a_deux_un_administrateur_complete(zone, capsys):
    """La version qui attend une seconde clé n'est pas en vigueur : la suivante repart de la dernière qui l'est."""
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0
    assert regler(zone, "--regler", "seuil=2") == 0
    dit = capsys.readouterr().out
    assert "accorder" in dit and do.en_vigueur(zone.z, "zone-a", Confiance.charger(zone.z / "confiance.json"), maintenant_utc())[0].version == 1
    doc = zone.z / "documents" / "reglages-2.json"
    assert admin("accorder", doc, "--cle", zone.cle[1], "--dossier", zone.z) == 78 and "administrateur_inconnu" in capsys.readouterr().err
    assert admin("accorder", doc, "--cle", zone.cle[0], "--dossier", zone.z) == 0
    dit = capsys.readouterr().out
    assert "(seuil : 2)" in dit and "en vigueur" in dit
    assert do.en_vigueur(zone.z, "zone-a", Confiance.charger(zone.z / "confiance.json"), maintenant_utc())[0].version == 2
    assert admin("accorder", doc, "--cle", zone.cle[0], "--dossier", zone.z) == 78 and "deja_accorde" in capsys.readouterr().err
    assert regler(zone, "--regler", "vol=3") == 0                                                      # seuil 2 : ce qui suit attend aussi
    assert do.en_vigueur(zone.z, "zone-a", Confiance.charger(zone.z / "confiance.json"), maintenant_utc())[0].version == 2
    zone.terminal = False
    assert admin("accorder", zone.z / "documents" / "reglages-3.json", "--cle", zone.cle[0], "--dossier", zone.z) == 78


def test_seuil_a_deux_un_second_secours_complete(zone):
    assert regler(zone, *PREMIER) == 0 and regler(zone, "--regler", "seuil=2") == 0
    doc = zone.z / "documents" / "reglages-2.json"
    assert admin("accorder", doc, "--secours", zone.racine / "s1", "--dossier", zone.z) == 78          # le même ne compte pas deux fois
    assert admin("accorder", doc, "--secours", zone.racine / "s2", "--dossier", zone.z) == 0
    assert lu(zone, 2).secours == {"admin-organisation-a-1", "admin-organisation-a-2"}


def test_document_change_en_route(zone, capsys):
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0 and regler(zone, "--regler", "seuil=2") == 0
    doc = zone.z / "documents" / "reglages-2.json"
    doc.write_text(doc.read_text().replace('\\"vol\\":1', '\\"vol\\":3'))
    capsys.readouterr()
    assert admin("accorder", doc, "--cle", zone.cle[0], "--dossier", zone.z) == 78 and "signature_invalide" in capsys.readouterr().err


def test_relire_apres_la_fin_du_secours(zone):
    """Dans trois ans, un nouveau secours doit pouvoir repartir de ces réglages ; un document daté dans le futur reste refusé."""
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0
    c, apres = Confiance.charger(zone.z / "confiance.json"), maintenant_utc()
    assert do.en_vigueur(zone.z, "zone-a", c, apres + timedelta(days=1100))[0].version == 1
    with pytest.raises(ErreurFederation, match="futur|pas encore valide"):
        do.en_vigueur(zone.z, "zone-a", c, apres - timedelta(hours=2))


def test_une_version_depassee_ne_s_accorde_plus(zone, capsys):
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0 and regler(zone, "--regler", "seuil=2") == 0
    assert regler(zone, "--regler", "vol=3") == 0                                                      # la 2 attend encore : la 3 repart de la 1
    doc, avant = zone.z / "documents" / "reglages-2.json", (zone.z / "documents" / "reglages-2.json").read_bytes()
    capsys.readouterr()
    assert admin("accorder", doc, "--cle", zone.cle[0], "--dossier", zone.z) == 78 and "document_depasse" in capsys.readouterr().err
    assert doc.read_bytes() == avant


def test_fichier_renomme_refuse(zone, capsys):
    assert regler(zone, *PREMIER) == 0
    d = zone.z / "documents"
    (d / "reglages-1.json").rename(d / "reglages-7.json")
    capsys.readouterr()
    assert regler(zone, "--regler", "vol=2") == 78 and "document_deplace" in capsys.readouterr().err


def test_un_administrateur_de_groupe_ne_vaut_pas_pour_la_zone(zone, capsys):
    fiche = json.loads(zone.fiche[1].read_text())
    fiche["admin-2"]["groupe"] = "serveur-b"
    zone.fiche[1].write_text(json.dumps(fiche))
    assert regler(zone, "--administrateur", zone.fiche[1], *PREMIER) == 0
    dit = capsys.readouterr().out
    assert "groupe serveur-b" in dit and "aucun administrateur de toute la zone" in dit and "genres : phrase)" in dit
    assert regler(zone, "--administrateur", zone.fiche[0], "--regler", "seuil=2", "--regler", "levee=non") == 0
    dit = capsys.readouterr().out
    assert "levee : non)" in dit and "seuil : 2)" in dit and "ATTENTION" not in dit and "pas encore en vigueur" in dit
    doc = zone.z / "documents" / "reglages-2.json"
    for cle in zone.cle:                           # le second est d'un groupe ; le premier n'est nommé que dans la version à accorder
        assert admin("accorder", doc, "--cle", cle, "--dossier", zone.z) == 78 and "administrateur_inconnu" in capsys.readouterr().err
    assert admin("accorder", doc, "--secours", zone.racine / "s2", "--dossier", zone.z) == 0 and lu(zone, 2).levee is False
    assert regler(zone, "--regler", "seuil=1", "--regler", "levee=oui", secours="s2") == 0 and lu(zone, 3).levee is True
    assert admin("accorder", zone.z / "documents" / "reglages-1.json", "--secours", zone.racine / "s2", "--dossier", zone.z) == 78


AFFAIBLIT = ("vol=2", "vol=3", "ouverture=jamais", "nomination=principal_et_administrateur", "successeur=principal", "secours_partage=un_administrateur",
             "genres=telephone,cle_materielle,phrase")


@pytest.mark.parametrize("regle", AFFAIBLIT)
def test_un_affaiblissement_se_voit(regle):
    """Dans un sens il est marqué, dans l'autre non ; et le code reste entre parenthèses."""
    depart = do.nouveaux_reglages(None, "organisation-a", "zone-a", 1, maintenant_utc())
    apres = do.nouveaux_reglages(depart, "organisation-a", "zone-a", 2, maintenant_utc(), [regle])
    (ligne,), (retour,) = do.differences(depart, apres), do.differences(apres, depart)
    nom, _, valeur = regle.partition("=")
    assert ligne.startswith("ATTENTION, moins sûr qu'avant : ") and f"({nom} : {valeur.replace(',', ', ')})" in ligne
    assert "ATTENTION" not in retour and f"({nom} : " in retour
    assert "ATTENTION" in "".join(do.differences(None, apres))                                         # premiers réglages : comparés au départ le plus sûr


def test_chaque_valeur_permise_a_sa_phrase():
    from mqtt_agent_bus.federation import reglages as rg
    permises = {"levee": (True, False), "ouverture": rg.OUVERTURES, "nomination": rg.NOMINATIONS, "seuil": rg.SEUILS, "successeur": rg.SUCCESSEURS, "vol": rg.VOLS,
                "secours_partage": rg.SECOURS_PARTAGE}
    assert {c: set(v) for c, v in permises.items()} == {c: set(do.CLAIR[c][1]) for c in permises} and set(do.GENRES_CLAIRS) == set(rg.GENRES)
    assert set(do.CLAIR) == set(do.REGLABLES) - {"genres"}


def test_une_coupure_pendant_l_accord_ne_le_bloque_pas(zone, capsys):
    """Le reste d'un accord interrompu ne doit pas empêcher de le refaire."""
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0 and regler(zone, "--regler", "seuil=2") == 0
    d = zone.z / "documents"
    (d / ".reglages-2.json.neuf").write_text("{")
    assert admin("accorder", d / "reglages-2.json", "--dossier", zone.z, "--cle", zone.cle[0]) == 0, capsys.readouterr().err
    assert lu(zone, 2).seuil == 2 and not list(d.glob(".reglages-2.json-*"))
