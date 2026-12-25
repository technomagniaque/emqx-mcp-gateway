"""Droits par l'outil : un agent peut tenir le contrôleur, mais il ne signe que le texte vu, et n'ouvre rien sans un administrateur."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
from test_demandes import admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import PREMIER, regler, zone  # noqa: F401

from mqtt_agent_bus.federation import droits_admin as da
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.droits import confirmer, verifier_droits
from mqtt_agent_bus.federation.numeros import Identifiants
from mqtt_agent_bus.federation.reglages import verifier_reglages
from mqtt_agent_bus.federation.reseau import maintenant_utc


def regle(sujet="questions/*", **plus):
    return {"types": ["agent"], "auteurs": ["organisation-a/agent-serveur-a"], "groupes": ["organisation-a/principal"], "donnees": True, "ordres": False,
            "sujets": [sujet], "signataires_ordres": [], "destinataires": ["claude@*"], **plus}


@pytest.fixture
def z(zone):  # noqa: F811
    """La zone a ses réglages et son contrôleur ; à partir d'ici, plus de terminal : c'est un agent qui travaille."""
    assert regler(zone, "--administrateur", zone.fiche[0], *PREMIER) == 0
    assert admin("demander", "controleur", "zone-a", "--dossier", zone.racine / "c") == 0
    usb = zone.racine / "usb2"
    usb.mkdir()
    zone.usb = usb
    porter(zone, zone.racine / "c")
    assert admin("certifier", usb, "--autorites", zone.org) == 0 and admin("installer", usb, "--dossier", zone.racine / "c") == 0
    zone.terminal, zone.regles = False, zone.racine / "regles.json"
    zone.vue = zone.z / "a-confirmer" / "droits-zone-b.json"
    return zone


def droits(z, *plus, sortie=None, entree=()):
    if sortie is not None:
        z.regles.write_text(json.dumps({"sortie": list(sortie), "entree": list(entree)}))
        plus = ("--regles", z.regles, *plus)
    return admin("droits", "zone-a", "--avec", "zone-b", "--dossier", z.z, *plus)


def signer(z, capsys, **k):
    """``--voir`` puis ``--confirmer``, comme un agent : l'empreinte vient de ce qui a été montré."""
    capsys.readouterr()
    accords = k.pop("accords", ())
    assert droits(z, "--voir", *(x for a in accords for x in ("--accord", a)), **k) == 0
    dit = capsys.readouterr().out
    assert droits(z, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", z.racine / "c") == 0
    return dit, capsys.readouterr().out


def lu(z, version):
    c = Confiance.charger(z.z / "confiance.json")
    d = verifier_droits((z.z / "documents" / f"droits-zone-b-{version}.json").read_text(), c, maintenant_utc())
    r = verifier_reglages((z.z / "documents" / "reglages-1.json").read_text(), c, maintenant_utc())
    return confirmer(d, Identifiants(reglages=[r]), c)


def accorder(z, cle=0):
    z.terminal = True
    fin = admin("accorder", z.vue, "--cle", z.cle[cle], "--dossier", z.z)
    z.terminal = False
    return fin


def accords(z):
    return sorted((z.z / "a-confirmer").glob("accord-*.json"))


def test_un_agent_propose_un_administrateur_ouvre(z, capsys):
    dit, fait = signer(z, capsys, sortie=[regle()])
    assert "ajout" in dit and "questions/*" in dit and "attend l'accord" in dit and "attend l'accord" in fait
    assert not lu(z, 1).sortie and len(lu(z, 1).en_attente) == 1                                       # signé, sans effet
    assert droits(z, "--voir", sortie=[regle()]) == 78                                                 # rien de neuf
    assert droits(z, "--voir", sortie=[regle(), regle("alertes")]) == 0
    capsys.readouterr()
    assert accorder(z) == 0
    dit = capsys.readouterr().out
    assert "zone-a vers zone-b" in dit and "questions/*" in dit and "alertes" in dit and len(accords(z)) == 1
    dit, fait = signer(z, capsys, sortie=[regle(), regle("alertes")], accords=accords(z))
    assert "attend l'accord" not in dit + fait and len(lu(z, 2).sortie) == 2 and not lu(z, 2).en_attente


def test_les_accords_suivent_leur_regle(z, capsys):
    """Gardée, elle reste ouverte sans nouvel accord ; retirée puis remise, elle en redemande un."""
    assert droits(z, "--voir", sortie=[regle(), regle("alertes")]) == 0 and accorder(z) == 0
    signer(z, capsys, sortie=[regle(), regle("alertes")], accords=accords(z))
    dit, _ = signer(z, capsys, sortie=[regle()])
    assert "retrait" in dit and "alertes" in dit and "questions" not in dit.split("empreinte")[0] and [r.sujets for r in lu(z, 2).sortie] == [("questions/*",)]
    dit, _ = signer(z, capsys, sortie=[regle(), regle("alertes")])
    assert "attend l'accord" in dit and len(lu(z, 3).sortie) == 1


def test_ne_signe_que_ce_qui_a_ete_vu(z, capsys):
    assert droits(z, "--voir", sortie=[regle()]) == 0
    e = capsys.readouterr().out.rsplit("--confirmer ", 1)[1].split()[0]
    confirme = ("--identite", z.racine / "c")
    assert droits(z, "--confirmer", "0" * 64, *confirme) == 78 and "empreinte_differente" in capsys.readouterr().err
    vue = z.vue.read_text()
    z.vue.write_text(vue.replace("questions", "secretes"))
    assert droits(z, "--confirmer", e, *confirme) == 78 and "empreinte_differente" in capsys.readouterr().err
    z.vue.write_text(vue)
    assert droits(z, "--confirmer", e, *confirme) == 0
    assert droits(z, "--confirmer", e, *confirme) == 78 and "vue_depassee" in capsys.readouterr().err   # la version en vigueur a bougé
    assert len(list((z.z / "documents").glob("droits-*"))) == 1


def test_une_vue_ancienne_est_a_refaire(z, capsys, monkeypatch):
    assert droits(z, "--voir", sortie=[regle()]) == 0
    e = capsys.readouterr().out.rsplit("--confirmer ", 1)[1].split()[0]
    monkeypatch.setattr(da, "maintenant_utc", lambda: maintenant_utc() + timedelta(hours=25))
    assert droits(z, "--confirmer", e, "--identite", z.racine / "c") == 78 and "vue_depassee" in capsys.readouterr().err


@pytest.mark.parametrize("cas,dit", [("ordre_sans_nom", "champ_invalide"), ("champ_inconnu", "champ_invalide"), ("sans_entree", "champ_invalide"), ("pas_json", "json_invalide")])
def test_regles_refusees(z, capsys, cas, dit):
    texte = {"ordre_sans_nom": json.dumps({"sortie": [regle(signataires_ordres=["*"])], "entree": []}), "champ_inconnu": json.dumps({"sortie": [regle(tout=True)], "entree": []}),
             "sans_entree": json.dumps({"sortie": []}), "pas_json": "{"}[cas]
    z.regles.write_text(texte)
    capsys.readouterr()
    assert droits(z, "--voir", "--regles", z.regles) == 78 and dit in capsys.readouterr().err and not z.vue.exists()


def test_accord_d_un_autre_ou_pour_autre_chose(z, capsys):
    assert droits(z, "--voir", sortie=[regle()]) == 0
    capsys.readouterr()
    assert admin("accorder", z.vue, "--cle", z.cle[0], "--dossier", z.z) == 78 and "terminal_requis" in capsys.readouterr().err
    assert accorder(z, cle=1) == 78 and "administrateur_inconnu" in capsys.readouterr().err and not accords(z)
    assert accorder(z) == 0
    capsys.readouterr()
    assert droits(z, "--voir", "--accord", accords(z)[0], sortie=[regle("autre")]) == 78 and "accord_sans_regle" in capsys.readouterr().err
    texte = accords(z)[0].read_text()
    accords(z)[0].write_text(texte.replace("questions", "secretes"))
    assert droits(z, "--voir", "--accord", accords(z)[0], sortie=[regle("secretes/*")]) == 78 and "signature_invalide" in capsys.readouterr().err


def test_cle_du_controleur_exposee_ou_absente(z, capsys):
    assert droits(z, "--voir", sortie=[regle()]) == 0
    e = capsys.readouterr().out.rsplit("--confirmer ", 1)[1].split()[0]
    assert droits(z, "--confirmer", e, "--identite", z.racine / "s1") == 78
    (z.racine / "c" / "controleur-zone-a.cle").chmod(0o644)
    capsys.readouterr()
    assert droits(z, "--confirmer", e, "--identite", z.racine / "c") == 78 and "fichier_expose" in capsys.readouterr().err
