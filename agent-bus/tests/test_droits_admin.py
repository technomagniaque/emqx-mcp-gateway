"""Droits par l'outil : un agent peut tenir le contrôleur, mais il ne signe que le texte vu, et n'ouvre rien sans un administrateur."""
from __future__ import annotations

import itertools
import json
import random
import time
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest
from test_demandes import admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import PREMIER, regler, zone  # noqa: F401

from mqtt_agent_bus.federation import droits_admin as da
from mqtt_agent_bus.federation.adresses import Adresse
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.droits import _obstacle, confirmer, verifier_droits
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.lecture import ecrire_date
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
    assert ("nouveau : agent-serveur-a de organisation-a, dans zone-a, pourra écrire à claude@* dans zone-b, sur les sujets questions/…, sans pouvoir donner d'ordre, "
            "seulement si l'auteur est du groupe principal de organisation-a, ou sans groupe, comme un contrôleur") in dit and "attend l'accord" in dit and "attend l'accord" in fait
    assert not lu(z, 1).sortie and len(lu(z, 1).en_attente) == 1                                       # signé, sans effet
    assert droits(z, "--voir", sortie=[regle()]) == 78                                                 # rien de neuf
    assert droits(z, "--voir", sortie=[regle(), regle("alertes")]) == 0
    capsys.readouterr()
    assert accorder(z) == 0
    dit = capsys.readouterr().out
    assert "dans zone-a, pourra" in dit and "questions/…" in dit and "alertes" in dit and len(accords(z)) == 1
    dit, fait = signer(z, capsys, sortie=[regle(), regle("alertes")], accords=accords(z))
    assert "attend l'accord" not in dit + fait and len(lu(z, 2).sortie) == 2 and not lu(z, 2).en_attente


def test_les_accords_suivent_leur_regle(z, capsys):
    """Gardée, elle reste ouverte sans nouvel accord ; retirée puis remise, elle en redemande un."""
    assert droits(z, "--voir", sortie=[regle(), regle("alertes")]) == 0 and accorder(z) == 0
    signer(z, capsys, sortie=[regle(), regle("alertes")], accords=accords(z))
    dit, _ = signer(z, capsys, sortie=[regle()])
    assert "ne pourra plus écrire" in dit and "alertes" in dit and "questions" not in dit.split("empreinte")[0] and [r.sujets for r in lu(z, 2).sortie] == [("questions/*",)]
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


@pytest.mark.parametrize("sens,plus,dit", [
    ("sortie", dict(auteurs=["*"], groupes=["*"], destinataires=["*"], sujets=["*"]), "tous les agents de zone-a pourront écrire à tout le monde dans zone-b, sur tous les sujets, sans pouvoir donner d'ordre"),
    ("entree", dict(auteurs=["*"], groupes=["*"], destinataires=["claude@serveur-a"]), "tous les agents de zone-b pourront écrire à claude@serveur-a dans zone-a, sur les sujets questions/…, sans pouvoir donner d'ordre"),
    ("entree", dict(types=["controleur"], auteurs=["*"], groupes=[], ordres=True, signataires_ordres=["organisation-b/controleur-zone-b"]),
     "tous les contrôleurs de zone-b pourront écrire et DONNER DES ORDRES (signés par controleur-zone-b de organisation-b)"),
    ("sortie", dict(auteurs=[]), "sans effet"), ("sortie", dict(types=["controleur"]), "sans effet"), ("sortie", dict(sujets=[]), "sans effet"),
    ("sortie", dict(destinataires=[]), "sans effet"), ("sortie", dict(donnees=False), "sans effet"),
    ("sortie", dict(types=["agent", "telephone"], auteurs=["*"], groupes=["organisation-a/equipe-1"]), "tous les agents et téléphones de zone-a pourront écrire à claude@* dans zone-b, sur les sujets questions/…, sans pouvoir donner d'ordre, "
     "seulement si l'auteur est du groupe equipe-1 de organisation-a, ou sans groupe, comme un contrôleur")])
def test_une_regle_en_clair(sens, plus, dit):
    corps = {"v": 1, "zone": "zone-a", "avec": "zone-b", "emis": "2026-01-01T00:00:00Z"}
    r = da.lire_accord(da._texte(corps, "organisation-a", sens, regle(**plus)))[2].regle
    assert dit in da.en_clair(corps, sens, r)


def test_un_accord_retire_puis_redonne_est_refuse(z, capsys):
    """La passerelle tient un accord retiré pour mort : l'outil ne doit pas l'annoncer bon. Un nouvel accord, lui, rouvre."""
    deux = [regle(), regle("alertes")]
    assert droits(z, "--voir", sortie=deux) == 0 and accorder(z) == 0
    vieux = accords(z)
    signer(z, capsys, sortie=deux, accords=vieux)
    signer(z, capsys, sortie=[regle()])
    capsys.readouterr()
    assert droits(z, "--voir", "--accord", vieux[0], sortie=deux) == 78 and "accord_retire" in capsys.readouterr().err
    assert droits(z, "--voir", sortie=deux) == 0 and "attend l'accord" in capsys.readouterr().out
    donne = max(json.loads(o["texte"])["emis"] for o in json.loads(vieux[0].read_text())["accords"])
    while ecrire_date(maintenant_utc()) <= donne:  # deux accords de la même seconde auraient le même texte ; un humain est plus lent
        time.sleep(0.05)
    assert accorder(z) == 0
    (neuf,) = set(accords(z)) - set(vieux)
    dit, fait = signer(z, capsys, sortie=deux, accords=[neuf])
    assert "attend l'accord" not in dit + fait and "manque" not in dit and len(lu(z, 3).sortie) == 2
    signer(z, capsys, sortie=[regle()])                                      # mort dans une version, il le reste dans toutes les suivantes
    capsys.readouterr()
    assert droits(z, "--voir", "--accord", vieux[0], sortie=deux) == 78 and "accord_retire" in capsys.readouterr().err


def test_une_version_absente_du_dossier_est_dite(z, capsys):
    signer(z, capsys, sortie=[regle()])
    signer(z, capsys, sortie=[regle("alertes")])
    (z.z / "documents" / "droits-zone-b-1.json").rename(z.racine / "ailleurs.json")
    capsys.readouterr()
    assert droits(z, "--voir", sortie=[regle()]) == 0
    dit = capsys.readouterr().out
    assert "manque 1 version" in dit and "accord retiré" in dit


@pytest.mark.parametrize("types,signataires,dit", [
    (["telephone"], [], "DONNER DES ORDRES (signés par les téléphones permis par cette règle, à leur propre contrôleur)"),
    (["controleur", "telephone"], ["organisation-a/controleur-zone-a"],
     "DONNER DES ORDRES (signés par controleur-zone-a de organisation-a, et les téléphones permis par cette règle, à leur propre contrôleur)"),
    (["agent"], [], "sans que personne puisse donner d'ordre")])
def test_qui_ordonne_est_dit(types, signataires, dit):
    corps = {"v": 1, "zone": "zone-a", "avec": "zone-a", "emis": "2026-01-01T00:00:00Z"}
    brute = regle("ordres", types=types, auteurs=["*"], ordres=True, signataires_ordres=signataires)
    clair = da.en_clair(corps, "sortie", da.lire_accord(da._texte(corps, "organisation-a", "sortie", brute))[2].regle)
    assert dit in clair and "personne, sauf" not in clair


NOMS = {"agent": "agent-serveur", "controleur": "controleur-zone", "souscontroleur": "souscontroleur-serveur", "telephone": "telephone-tel"}


def au_hasard(tire, sens):
    """(règle brute, corps) ; ``interne`` : la zone avec elle-même."""
    o = "b" if sens == "entree" else "a"

    def quelques(choix, vide=0.2):
        return [] if tire.random() < vide else tire.sample(choix, tire.randint(1, min(2, len(choix))))
    types = tire.sample(sorted(NOMS), tire.randint(1, 3))
    brute = regle(types=types, auteurs=tire.choice([["*"], [f"organisation-{o}/{NOMS[t]}-{o}" for t in quelques(types, 0.1)]]),
                  groupes=tire.choice([["*"], [], ["organisation-a/bureau"], ["organisation-a/principal"], ["organisation-a/bureau", "organisation-a/principal"]]),
                  donnees=tire.random() < 0.6, ordres=tire.random() < 0.6, sujets=quelques(["*", "questions/*", "alertes"], 0.1),
                  signataires_ordres=[f"organisation-{o}/controleur-zone-{o}"] if "controleur" in types and tire.random() < 0.5 else [],
                  destinataires=quelques(["*", "claude@*", "claude@serveur-a"], 0.1))
    if not brute["ordres"]:
        brute["signataires_ordres"] = []
    return brute, {"v": 1, "zone": "zone-a", "avec": "zone-a" if sens == "interne" else "zone-b", "emis": "2026-01-01T00:00:00Z"}


@pytest.mark.parametrize("sens", ["entree", "sortie", "interne"])
def test_la_phrase_ne_dit_jamais_plus_ferme_que_la_passerelle(sens):
    """Chaque règle tirée au hasard est jugée par le vrai juge ; ce qu'il laisse passer, la phrase ne doit pas le nier."""
    tire, passes, vides, o = random.Random(20261224), 0, 0, "b" if sens == "entree" else "a"
    ecrit = "sortie" if sens == "interne" else sens
    for _ in range(3000):
        brute, corps = au_hasard(tire, sens)
        try:
            r = da.lire_accord(da._texte(corps, "organisation-a", ecrit, brute))[2].regle
        except ErreurFederation:
            continue                                # règle que le contrat refuse d'écrire
        dit = da.en_clair(corps, ecrit, r)
        vides += "sans effet" in dit
        for type_, nature, auteur, dest, sujet in itertools.product(r.types, ("message", "ordre"), (None, "principal", "bureau"), (None, "principal", "bureau"), ("questions/x", "alertes")):
            nom = f"organisation-{o}/{NOMS[type_.value]}-{o}"
            e = NS(message=NS(nature=nature, sujet=sujet, zone_origine=f"zone-{o}"), origine=f"serveur-{o}",
                   auteur=NS(groupe=auteur and f"organisation-{o}/{auteur}", organisation=f"organisation-{o}"))
            chez = None if sens == "sortie" else dest and f"organisation-a/{dest}"
            if _obstacle((r,), e, "zone-a", corps["avec"], type_, nom, Adresse("claude", "serveur-a", None), chez):
                continue
            passes += 1
            vu = f"{brute}\n{nature} de {nom} ({auteur}) à {chez}\n{dit}"
            assert "sans effet" not in dit, vu
            assert nature != "ordre" or "DONNER DES ORDRES" in dit, vu
            assert nature != "ordre" or type_.value != "telephone" or "les téléphones permis" in dit, vu
            assert nature != "message" or "écrire" in dit, vu
            if "*" not in r.groupes and None in ((auteur, chez) if sens == "interne" else (chez,) if sens == "entree" else (auteur,)):
                assert "sans groupe" in dit, vu
    assert passes > 1000 and vides > 100           # l'essai a vraiment vu les deux cas


@pytest.mark.parametrize("sens,avec,groupes,dit", [
    ("entree", "zone-b", [], "seulement si le destinataire est sans groupe, comme un contrôleur"),
    ("entree", "zone-b", ["organisation-a/bureau"], "seulement si le destinataire est du groupe bureau de organisation-a, ou sans groupe, comme un contrôleur"),
    ("sortie", "zone-b", ["organisation-a/bureau"], "seulement si l'auteur est du groupe bureau de organisation-a, ou sans groupe, comme un contrôleur"),
    ("sortie", "zone-a", ["organisation-a/bureau"], "seulement si l'auteur et le destinataire sont chacun du groupe bureau de organisation-a, ou sans groupe, comme un contrôleur")])
def test_a_qui_s_appliquent_les_groupes(sens, avec, groupes, dit):
    corps = {"v": 1, "zone": "zone-a", "avec": avec, "emis": "2026-01-01T00:00:00Z"}
    brute = regle(auteurs=["*"], groupes=groupes)
    assert da.en_clair(corps, sens, da.lire_accord(da._texte(corps, "organisation-a", sens, brute))[2].regle).endswith(dit)
