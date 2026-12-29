"""``configuration`` : la table d'une passerelle, montrée en entier avant d'être signée. Un agent peut tenir le contrôleur, sans terminal."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest
from federation_outils import Autorite
from test_bloquer import empreinte
from test_configuration import signee
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_federation import MAINTENANT, _marque, confiance

from mqtt_agent_bus.federation import configuration as cf
from mqtt_agent_bus.federation import configuration_admin as ca
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.reseau import maintenant_utc

A = "organisation-a"


def membre(cn, *zones, groupe=None, par=None):
    return {"nom": f"{A}/{cn}", "zones": list(zones), "groupe": groupe, "par": par}


CONNECTEUR = membre("connecteur-zone-a", "zone-a")
VOISINE = {"nom": "organisation-b/passerelle-2", "zones": ["zone-b"], "groupe": None, "par": None}


def configurer(z, *mots, zone_="zone-a", passerelle="passerelle-1"):  # noqa: F811
    return admin("configuration", zone_, passerelle, *mots, "--dossier", z.z)


def table(z, *membres, coupures=(), reserve=1000, **plus):  # noqa: F811
    f = z.racine / "table.json"
    f.write_text(json.dumps({"membres": list(membres), "coupures": list(coupures), "limites": {"reserve": reserve, "par_seconde": 30}, **plus}))
    return f


def signer(z, capsys, *membres, **kw):  # noqa: F811
    capsys.readouterr()
    assert configurer(z, "--voir", "--table", table(z, *membres, **kw)) == 0
    dit = capsys.readouterr().out
    assert configurer(z, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", z.racine / "c") == 0
    return dit


def lue(z, version):  # noqa: F811
    """Jugée comme par la passerelle."""
    brut = (z.z / "documents" / f"configuration-passerelle-1-{version}.json").read_text()
    return cf.verifier_configuration(brut, Confiance.charger(z.z / "confiance.json"), maintenant_utc())[0]


def test_premiere_puis_ce_qui_change(z, capsys):  # noqa: F811
    dit = signer(z, capsys, CONNECTEUR)
    assert "AJOUTÉ organisation-a/connecteur-zone-a, pour zone-a" in dit and "C'est la première" in dit
    assert "configuration_acceptee" in capsys.readouterr().out and lue(z, 1).version == 1
    dit = signer(z, capsys, CONNECTEUR, VOISINE, membre("passerelle-3", "zone-c"), coupures=["organisation-b/passerelle-2"], reserve=500)
    for mot in ("AJOUTÉ organisation-b/passerelle-2, pour zone-b", "AJOUTÉ organisation-a/passerelle-3", "COUPÉ organisation-b/passerelle-2", "500 messages", "avant : 1000"):
        assert mot in dit
    assert "connecteur-zone-a" not in dit and "première" not in dit and lue(z, 2).coupures == {"organisation-b/passerelle-2"}
    dit = signer(z, capsys, CONNECTEUR, {**VOISINE, "zones": ["zone-b", "zone-d"]}, reserve=500)
    for mot in ("RETIRÉ organisation-a/passerelle-3", "MODIFIÉ organisation-b/passerelle-2, pour zone-b, zone-d", "avant : organisation-b/passerelle-2, pour zone-b\n", "RÉTABLI organisation-b/passerelle-2"):
        assert mot in dit
    assert "LIMITES" not in dit and lue(z, 3).reserve == 500
    assert configurer(z, "--voir", "--table", table(z, CONNECTEUR, {**VOISINE, "zones": ["zone-b", "zone-d"]}, reserve=500)) == 78 and "rien_a_changer" in capsys.readouterr().err


def test_plus_de_cent_changements_sont_tous_montres(z, capsys):  # noqa: F811
    """Le journal de la passerelle en garde cent ; ce qu'on signe se voit en entier."""
    dit = signer(z, capsys, CONNECTEUR, *(membre(f"passerelle-x{n}", f"zone-x{n}") for n in range(130)))
    assert dit.count("AJOUTÉ") == 131


@pytest.mark.parametrize("change, code", [
    ({"membres": [VOISINE]}, "passerelle_fermee"), ({"coupures": [CONNECTEUR["nom"]]}, "passerelle_fermee"), ({"membres": [{**CONNECTEUR, "nom": "organisation-b/connecteur-zone-a"}]}, "passerelle_fermee"),
    ({"membres": [CONNECTEUR, membre("passerelle-1", "zone-a")]}, "champ_invalide"), ({"limites": {"reserve": 1, "par_seconde": 1}}, "champ_invalide"),
    ({"version": 9}, "champ_invalide"), ({"mandat": 2}, "champ_invalide")])
def test_table_refusee_et_rien_d_ecrit(z, capsys, change, code):  # noqa: F811
    assert configurer(z, "--voir", "--table", brute(z, {"membres": [CONNECTEUR]} | change)) == 78
    assert code in capsys.readouterr().err and not list((z.z / "a-confirmer").glob("configuration-*"))


def brute(z, change):  # noqa: F811
    f = z.racine / "table.json"
    f.write_text(json.dumps({"coupures": [], "limites": {"reserve": 1000, "par_seconde": 30}, **change}))
    return f


def test_on_ne_signe_que_ce_qui_a_ete_montre(z, capsys):  # noqa: F811
    assert configurer(z, "--voir", "--table", table(z, CONNECTEUR)) == 0
    vue = empreinte(capsys)
    assert configurer(z, "--confirmer", "0" * 64, "--identite", z.racine / "c") == 78 and "empreinte_differente" in capsys.readouterr().err
    assert configurer(z, "--confirmer", vue) == 78 and "champ_invalide" in capsys.readouterr().err
    assert configurer(z, "--confirmer", vue, "--table", z.racine / "table.json", "--identite", z.racine / "c") == 78 and "champ_invalide" in capsys.readouterr().err
    assert configurer(z, "--voir") == 78 and "champ_invalide" in capsys.readouterr().err
    assert configurer(z, "--voir", "--table", z.racine / "table.json", passerelle="mobile-1") == 78
    assert configurer(z, "--confirmer", vue, "--identite", z.racine / "c") == 0
    assert configurer(z, "--confirmer", vue, "--identite", z.racine / "c") == 78 and "vue_depassee" in capsys.readouterr().err


def test_une_vue_d_une_autre_passerelle(z, capsys):  # noqa: F811
    assert configurer(z, "--voir", "--table", table(z, CONNECTEUR)) == 0
    vue, d = empreinte(capsys), z.z / "a-confirmer"
    (d / "configuration-passerelle-2.json").write_text((d / "configuration-passerelle-1.json").read_text())
    assert configurer(z, "--confirmer", vue, "--identite", z.racine / "c", passerelle="passerelle-2") == 78 and "document_deplace" in capsys.readouterr().err


def test_versions_manquantes_ou_deplacees(z, capsys):  # noqa: F811
    signer(z, capsys, CONNECTEUR)
    signer(z, capsys, CONNECTEUR, VOISINE)
    d = z.z / "documents"
    (d / "configuration-passerelle-1-1.json").rename(z.racine / "ailleurs.json")
    assert "il manque 1 version" in signer(z, capsys, CONNECTEUR) and lue(z, 3).version == 3
    (d / "configuration-passerelle-1-4.json").write_text((d / "configuration-passerelle-1-2.json").read_text())
    assert configurer(z, "--voir", "--table", table(z, CONNECTEUR)) == 78 and "document_deplace" in capsys.readouterr().err


def test_signataire_revoque_tout_est_a_relire(z, capsys, monkeypatch, tmp_path):  # noqa: F811
    """Après un vol, la version en place vaut encore à la passerelle : la même table se signe de nouveau, une fois relue en entier."""
    (tmp_path / "documents").mkdir()
    (tmp_path / "documents" / "configuration-passerelle-1-1.json").write_text(signee(1))
    assert not ca.signes(tmp_path, "passerelle-1", A, confiance(), MAINTENANT).revoquees
    (tmp_path / "documents" / "configuration-passerelle-1-2.json").write_text(signee(2, qui="admin_a"))     # un autre, en règle, a signé la suite
    sans = confiance().avec_revocations(A, "admin-organisation-a", [_marque("controleur_a")])
    assert ca.signes(tmp_path, "passerelle-1", A, sans, MAINTENANT).revoquees == (1,)
    signer(z, capsys, CONNECTEUR, VOISINE)
    vrai = ca.signes
    monkeypatch.setattr(ca, "signes", lambda *a: replace(vrai(*a), revoquees=(1,)))
    capsys.readouterr()
    assert configurer(z, "--voir", "--table", table(z, CONNECTEUR, VOISINE)) == 0
    dit = capsys.readouterr().out
    assert "À RELIRE EN ENTIER" in dit and "connecteur-zone-a" in dit and "organisation-b/passerelle-2" in dit


def test_une_signature_fausse_n_est_pas_a_relire_mais_refusee(z, capsys):  # noqa: F811
    signer(z, capsys, CONNECTEUR)
    f = z.z / "documents" / "configuration-passerelle-1-1.json"
    f.write_text(f.read_text().replace("1000", "1001"))
    assert configurer(z, "--voir", "--table", table(z, CONNECTEUR, VOISINE)) == 78 and "signature_invalide" in capsys.readouterr().err


def test_membre_montre_en_entier():
    """Ses zones, son groupe et par où il passe : ce qu'on ne voit pas, on le signerait sans le savoir."""
    i = ca.Inscrit(nom="organisation-b/passerelle-1", zones=frozenset({"zone-c", "zone-b"}), groupe="g", par="organisation-b/passerelle-2")
    assert ca.membre_en_clair(i) == "organisation-b/passerelle-1, pour zone-b, zone-c, groupe g ; il n'entre pas ici, on le joint par organisation-b/passerelle-2"
    assert ca.membre_en_clair(ca.Inscrit(nom="organisation-b/passerelle-1", zones=frozenset(), groupe=None, par=None)) == "organisation-b/passerelle-1, pour aucune zone"


def test_liste_des_liens_portee_par_la_configuration(z, capsys):  # noqa: F811
    """Seule, elle ne change rien d'autre ; la version suivante la recopie ; un texte qui n'est pas une liste est refusé."""
    from test_entree import liste
    ac = Autorite("organisation-a liens")
    signer(z, capsys, CONNECTEUR, VOISINE)
    f = z.racine / "revoques.crl"
    f.write_text(liste(ac, ac.pem))
    assert configurer(z, "--voir", "--liste", f) == 0
    dit = capsys.readouterr().out
    assert "LISTE DES LIENS : 1 lien(s) révoqué(s)" in dit and "organisation-a liens" in dit and "AJOUTÉ" not in dit and "RETIRÉ" not in dit
    assert configurer(z, "--confirmer", dit.split("--confirmer ")[1].split()[0], "--identite", z.racine / "c") == 0
    assert lue(z, 2).liste_des_liens == f.read_text() and lue(z, 2).membres == lue(z, 1).membres
    assert "LISTE" not in signer(z, capsys, CONNECTEUR) and lue(z, 3).liste_des_liens == f.read_text()
    f.write_text("rien")
    assert configurer(z, "--voir", "--liste", f) == 78 and "champ_invalide" in capsys.readouterr().err


def test_liste_sans_premiere_table(z, capsys):  # noqa: F811
    from test_entree import liste
    f = z.racine / "revoques.crl"
    f.write_text(liste(Autorite("liens")))
    assert configurer(z, "--voir", "--liste", f) == 78 and "--table" in capsys.readouterr().err


def test_la_passerelle_la_pose_pour_entree(tmp_path):
    """À chaque configuration, et chaque minute si le dossier commun s'est vidé."""
    from types import SimpleNamespace as NS

    from mqtt_agent_bus.federation import reseau
    s = object.__new__(reseau.ServicePasserelle)
    s._partage, s._listes, s._deposee, s._etat = None, tmp_path, None, NS(reprise=NS(active=False))
    s._p = NS(nom="organisation-a/passerelle-1", vigueur=object(), configuration=None)
    s._battement(None)
    assert not list(tmp_path.iterdir())
    s._p.vigueur, s._p.configuration = object(), NS(liste_des_liens="LISTE")
    s._battement(None)
    f = tmp_path / "revoques.crl"
    assert f.read_text() == "LISTE" and f.stat().st_mode & 0o777 == 0o640
    f.unlink()
    s._battement(None)
    assert not f.exists()
    s._p.vigueur = object()                                            # relue chaque minute
    s._battement(None)
    assert f.read_text() == "LISTE"


def test_le_nom_dans_une_liste_ne_commande_pas_le_terminal(z, capsys):  # noqa: F811
    from test_entree import liste
    signer(z, capsys, CONNECTEUR)
    f = z.racine / "revoques.crl"
    f.write_text(liste(Autorite("liens\033[2J\r\u202e")))
    assert configurer(z, "--voir", "--liste", f) == 0
    assert all(x.isprintable() for x in capsys.readouterr().out.split("\n"))
