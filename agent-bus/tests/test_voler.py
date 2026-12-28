"""``declarer-vol`` : le principal est volé, un humain le prouve, le primaire prend la suite. Chaque résultat est rejugé par un ``Etat`` neuf, sans l'outil. Identités fictives."""
from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest
from test_bloquer import GROUPE, bloquer, corps, publier, signer
from test_configuration_admin import CONNECTEUR, configurer, table
from test_demandes import admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import accorder as accorder_d
from test_droits_admin import droits, regle, z  # noqa: F401
from test_nommer import G, H, nommer, poser

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.certificats import lire_certificat
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.droits import confirmer
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.identifiants import signer_identifiants
from mqtt_agent_bus.federation.reseau import maintenant_utc


def identite(z, role, nom, dossier):  # noqa: F811
    """Clé et certificat neufs, par le chemin normal."""
    avant, z.terminal = z.terminal, True
    z.usb = z.racine / f"usb-{dossier}"
    z.usb.mkdir()
    assert admin("demander", role, nom, "--dossier", z.racine / dossier) == 0
    porter(z, z.racine / dossier)
    assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / dossier) == 0
    z.terminal = avant


@pytest.fixture
def v(z, capsys):  # noqa: F811
    """Zone avec un primaire et un secondaire, confirmés par l'administrateur."""
    identite(z, "souscontroleur", "serveur-g", "g")
    identite(z, "souscontroleur", "serveur-h", "h")
    poser(z, capsys, 1, "--primaire", G, "--secondaire", H)
    z.terminal = True
    return z


def declarer(v, *mots, accuse="controleur-zone-a"):
    return admin("declarer-vol", "zone-a", accuse, "--dossier", v.z, *mots)


def attente(v):
    return max((v.z / "a-confirmer").glob("vol-*.json"), key=lambda p: p.stat().st_mtime_ns)


def prouver(v, *qui, fichier=None):
    return admin("accorder", fichier or attente(v), "--dossier", v.z, *qui)


def voler(v, *mots, qui=None):
    """Déclaration complète, par l'administrateur."""
    assert declarer(v, *mots) == 0 and prouver(v, *(qui or ("--cle", v.cle[0]))) == 0


def lire(v, nom):
    return (v.z / "documents" / f"{nom}.json").read_text()


def neuf(v, *noms, e=None):
    """Une passerelle neuve qui reçoit ces documents, dans cet ordre ; aucun refus toléré."""
    locale, t, e = Confiance.charger(v.z / "confiance.json"), maintenant_utc(), e or Etat(":memory:")
    for nom in noms:
        c, genre = e.confiance(locale, t), nom.partition("-")[0]
        recevoir = getattr(e, {"droits": "recevoir_droits", "configuration": "recevoir_configuration"}.get(genre, f"recevoir_{genre}"))
        recevoir(lire(v, nom), locale if genre in ("vol", "revocations", "retour") else c, t)
    return e, e.confiance(locale, t), t


def titulaire(c):
    [r] = [r for r in c.releves if r.du_principal]
    return r.titulaire, r.complet


def test_un_administrateur_suffit_et_le_primaire_prend_la_suite(v, capsys):
    capsys.readouterr()
    assert declarer(v) == 0
    dit = capsys.readouterr().out
    assert "POUR TOUJOURS" in dit and "serveur-g" in dit and "aussitôt" in dit and "rien n'est signé" in dit
    assert not list((v.z / "documents").glob("vol-*"))
    assert prouver(v, "--cle", v.cle[0]) == 0
    dit = capsys.readouterr().out
    assert "POUR TOUJOURS" in dit and "déposer" in dit
    _, c, _ = neuf(v, "reglages-1", "vol-1")                      # la passerelle n'avait jamais vu la succession : la déclaration l'apporte
    assert titulaire(c) == ("serveur-g", True)
    assert declarer(v) == 78 and "deja_declare" in capsys.readouterr().err


def test_deux_secours_l_un_apres_l_autre(v, capsys):
    assert declarer(v) == 0 and prouver(v, "--secours", v.racine / "s1") == 0
    dit = capsys.readouterr().out
    assert "ne suffit pas encore" in dit and not list((v.z / "documents").glob("vol-*"))
    assert prouver(v, "--secours", v.racine / "s1") == 78 and "deja_accorde" in capsys.readouterr().err
    assert prouver(v, "--secours", v.racine / "s2") == 0
    assert titulaire(neuf(v, "reglages-1", "vol-1")[1]) == ("serveur-g", True)


@pytest.mark.parametrize(("vol", "complet"), [(1, None), (2, False), (3, True)])
def test_le_primaire_seul_selon_le_reglage(v, capsys, vol, complet):
    if vol > 1:
        assert regler(v, "--regler", f"vol={vol}") == 0
    assert declarer(v) == 0
    capsys.readouterr()
    assert prouver(v, "--identite", v.racine / "g") == 0
    dit = capsys.readouterr().out
    if complet is None:
        assert "ne suffit pas encore" in dit and not list((v.z / "documents").glob("vol-*"))
        return
    assert ("limités" in dit) is not complet
    assert titulaire(neuf(v, "reglages-2", "vol-1")[1]) == ("serveur-g", complet)


def test_l_accuse_ne_signe_pas_sa_propre_declaration(v, capsys):
    assert declarer(v) == 0
    assert prouver(v, "--identite", v.racine / "c") == 78 and "signataire_refuse" in capsys.readouterr().err
    assert prouver(v, "--identite", v.racine / "h") == 78                  # le secondaire n'est pas juge
    assert prouver(v, "--cle", v.cle[1]) == 78 and "administrateur_inconnu" in capsys.readouterr().err


def test_un_successeur_vole_demande_un_secours_et_un_administrateur(v, capsys):
    crt = v.racine / "g" / "souscontroleur-serveur-g.crt"
    assert declarer(v, accuse="serveur-g") == 78 and "certificat_introuvable" in capsys.readouterr().err
    assert declarer(v, "--certificat", crt, "--viser-le-secours", accuse="serveur-g") == 78
    assert declarer(v, "--certificat", v.racine / "h" / "souscontroleur-serveur-h.crt", accuse="serveur-g") == 78
    assert declarer(v, "--certificat", crt, accuse="serveur-g") == 0 and prouver(v, "--cle", v.cle[0], "--certificat", crt) == 0
    assert "ne suffit pas encore" in capsys.readouterr().out
    assert prouver(v, "--secours", v.racine / "s2", "--certificat", crt) == 0
    assert nommer(v, "--primaire", G, "--voir") == 78
    voler(v)                                                              # puis le principal : le secondaire prend la suite
    assert titulaire(neuf(v, "reglages-1", "vol-1", "vol-2")[1]) == ("serveur-h", True)


def test_le_voleur_a_bloque_l_administrateur(v, capsys):
    """Règle de l'accusé : son blocage ne fait pas taire le juge ; le garder ensuite est un choix explicite."""
    signer(v, capsys, "admin-1", "mobile-g")
    capsys.readouterr()
    assert declarer(v) == 78
    dit = capsys.readouterr()
    assert "choix_requis" in dit.err and "admin-1" in dit.err and "--blocages" in dit.err
    for choix, garde in (("garder", True), ("laisser", False)):
        assert declarer(v, "--blocages", choix) == 0
        d = json.loads(json.loads(attente(v).read_text())["corps"])["documents_gardes"]
        assert (rv.empreinte_du_corps(lire(v, "identifiants-1")) in d) is garde
    dit = capsys.readouterr().out
    assert "mobile-g" in dit and "ne sera plus bloqué" in dit
    assert prouver(v, "--cle", v.cle[0]) == 0
    e, c, t = neuf(v, "reglages-1", "identifiants-1", "vol-1")
    assert not e.identifiants(c, t).brule("zone-a", GROUPE, "admin-1")


def test_un_successeur_bloque_demande_aussi_un_choix(v, capsys):
    publier(v, 1, {}, suspendus=["serveur-g"])
    assert declarer(v) == 78 and "choix_requis" in capsys.readouterr().err


def test_blocages_gardes_d_office_et_disparus_montres(v, capsys):
    publier(v, 1, {"mobile-g": 1, "mobile-k": 1}, suspendus=["mobile-h"])
    publier(v, 2, {"mobile-g": 1, "mobile-k": 1})                         # le voleur en réactive un…
    publier(v, 3, {"mobile-g": 1})                                        # … puis en efface un : toute passerelle qui a la version 2 refuse celle-ci
    capsys.readouterr()
    voler(v)
    dit = capsys.readouterr().out
    assert re.search(r"mobile-k.*disparu", dit) and re.search(r"mobile-h.*réactivé", dit) and "identifiants-3.json (identifiant_oublie" in dit
    e, c, t = neuf(v, "reglages-1", "vol-1", "identifiants-2")            # arrivé après le vol, il compte encore
    i = e.identifiants(c, t)
    assert i.brule("zone-a", GROUPE, "mobile-g") == i.brule("zone-a", GROUPE, "mobile-k") == 1
    with pytest.raises(ErreurFederation, match="certificat_revoque"):
        neuf(v, "identifiants-3", e=e)
    voit_la_3, _, _ = neuf(v, "reglages-1", "identifiants-3")             # une autre n'avait que la dernière : la version gardée y reprend sa place
    e, c, t = neuf(v, "vol-1", "identifiants-2", e=voit_la_3)
    assert e.identifiants(c, t).brule("zone-a", GROUPE, "mobile-k") == 1


def test_les_droits_tombent_sauf_choix_et_l_accord_se_voit(v, capsys):
    v.terminal = False
    assert droits(v, "--voir", sortie=[regle(), regle("alertes")]) == 0 and accorder_d(v) == 0
    [accord] = (v.z / "a-confirmer").glob("accord-*.json")
    v.terminal = False
    capsys.readouterr()
    assert droits(v, "--voir", "--accord", accord, sortie=[regle(), regle("alertes")]) == 0
    assert droits(v, "--confirmer", capsys.readouterr().out.rsplit("--confirmer ", 1)[1].split()[0], "--identite", v.racine / "c") == 0
    v.terminal = True
    capsys.readouterr()
    assert declarer(v) == 0
    dit = capsys.readouterr().out
    assert "zone-b" in dit and "COUPÉS" in dit and dit.count("accord encore bon") == 2
    e = rv.empreinte_du_corps(lire(v, "droits-zone-b-1"))
    assert e in dit and declarer(v, "--garder", e) == 0 and "COUPÉS" not in capsys.readouterr().out
    assert declarer(v, "--garder", "0" * 64) == 78 and "document_inconnu" in capsys.readouterr().err
    vieille = min((v.z / "a-confirmer").glob("vol-*.json"), key=lambda p: p.stat().st_mtime_ns)
    assert prouver(v, "--cle", v.cle[0]) == 0
    assert prouver(v, "--cle", v.cle[0], fichier=vieille) == 78 and "deja_declare" in capsys.readouterr().err
    e, c, t = neuf(v, "reglages-1", "vol-1", "droits-zone-b-1")
    assert not confirmer(e.droits(c, t)[0], e.identifiants(c, t), c).en_attente


# --- après le vol : le primaire travaille, et une passerelle qui a tout vu du voleur le suit
def confirme(capsys):
    dit = capsys.readouterr().out
    return dit, dit.rsplit("--confirmer ", 1)[1].split()[0]


def test_le_primaire_reprend_tout_malgre_un_grand_mandat_du_voleur(v, capsys):
    """Le voleur a publié sous le plus grand mandat possible, chez une passerelle, avant la déclaration."""
    maintenant = maintenant_utc() - timedelta(seconds=5)
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": None, "mandat": int(maintenant.timestamp()), "version": 9,
                           "emis": l.ecrire_date(maintenant), "brules": {"mobile-g": 1}, "preuves": [], "suspendus": []})
    du_voleur = signer_identifiants(texte, vues.controleur(v.racine / "c", "zone-a"))
    publier(v, 1, {"mobile-k": 1}, suspendus=["mobile-h"])
    publier(v, 2, {"mobile-k": 1})
    vue = Etat(":memory:")
    neuf(v, "reglages-1", "identifiants-1", "identifiants-2", e=vue)
    with pytest.raises(ErreurFederation, match="identifiant_oublie"):
        vue.recevoir_identifiants(du_voleur, Confiance.charger(v.z / "confiance.json"), maintenant)
    abusee = Etat(":memory:")                                             # celle-ci n'avait rien : elle l'a cru
    abusee.recevoir_identifiants(du_voleur, Confiance.charger(v.z / "confiance.json"), maintenant)
    voler(v)
    v.terminal, g = False, v.racine / "g"
    capsys.readouterr()
    assert bloquer(v, "mobile-m", "--suspendre", "mobile-h", "--voir") == 0
    dit, e = confirme(capsys)
    assert "À RELIRE EN ENTIER" in dit and "de nouveau suspendu" in dit
    assert bloquer(v, "--confirmer", e, "--identite", v.racine / "c") == 78 and "certificat_revoque" in capsys.readouterr().err
    assert bloquer(v, "--confirmer", e, "--identite", v.racine / "h") == 78              # le secondaire n'a pas le rôle
    assert bloquer(v, "--confirmer", e, "--identite", g) == 0
    assert droits(v, "--voir", sortie=[regle()]) == 0 and droits(v, "--confirmer", confirme(capsys)[1], "--identite", g) == 0
    assert configurer(v, "--voir", "--table", table(v, CONNECTEUR)) == 0 and configurer(v, "--confirmer", confirme(capsys)[1], "--identite", g) == 0
    [un] = {json.loads(json.loads(lire(v, "identifiants-3"))["corps"])["mandat"], json.loads(json.loads(lire(v, "droits-zone-b-1"))["corps"])["mandats"]["organisation-a"],
            json.loads(json.loads(lire(v, "configuration-passerelle-1-1"))["corps"])["mandat"]}
    assert un >= int(maintenant.timestamp())
    for passerelle in (vue, abusee, None):
        e, c, t = neuf(v, "reglages-1", "vol-1", "identifiants-3", "droits-zone-b-1", "configuration-passerelle-1-1", e=passerelle)
        i = e.identifiants(c, t)
        assert i.brule("zone-a", GROUPE, "mobile-k") == i.brule("zone-a", GROUPE, "mobile-m") == 1 and i.suspendu("zone-a", GROUPE, "mobile-h") and len(e.droits(c, t)) == 1


def test_le_voleur_publie_apres_la_declaration(v, capsys):
    """Son texte copié dans le dossier suffit : le mandat passe au-dessus."""
    voler(v)
    v.terminal = False
    assert bloquer(v, "mobile-m", "--voir") == 0 and bloquer(v, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "g") == 0
    m = corps(v, 1)["mandat"]
    texte = l.ecrire_json({**corps(v, 1), "mandat": m + 5, "version": 2, "brules": {"mobile-m": 1, "mobile-x": 1}})
    (v.z / "documents" / "identifiants-2.json").write_text(signer_identifiants(texte, vues.controleur(v.racine / "c", "zone-a")))
    c = vues.confiance_du_dossier(v.z, maintenant_utc())
    futur = l.date_utc("2030-01-01T00:00:00Z", "x")
    assert vues.mandat(v.z, c, "organisation-a", "zone-a", 1, futur) == int(futur.timestamp())
    assert vues.mandat(v.z, c, "organisation-a", "zone-c", 7, futur) == 7


def test_remplacer_apres_le_vol(v, capsys):
    publier(v, 1, {"mobile-g": 1})
    voler(v)
    capsys.readouterr()
    assert admin("remplacer", "zone-a", "mobile-g", "--dossier", v.z, "--voir") == 0
    [demande] = (v.z / "a-confirmer").glob("remplacement-*.json")
    assert admin("accorder", demande, "--dossier", v.z, "--cle", v.cle[0]) == 0
    [accord] = (v.z / "a-confirmer").glob("accord-*.json")
    capsys.readouterr()
    assert admin("remplacer", "zone-a", "--accord", accord, "--dossier", v.z, "--voir") == 0
    assert admin("remplacer", "zone-a", "--dossier", v.z, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "g") == 0
    e, c, t = neuf(v, "reglages-1", "vol-1", "identifiants-2")
    assert e.identifiants(c, t).nom_en_vigueur("zone-a", GROUPE, "mobile-g") == "mobile-g.r2"


# --- le primaire volé à son tour, déclarations complétées, secours
def test_le_primaire_devenu_principal_est_vole_a_son_tour(v, capsys):
    voler(v)
    v.terminal = False
    assert bloquer(v, "mobile-m", "--voir") == 0 and bloquer(v, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "g") == 0
    v.terminal = True
    capsys.readouterr()
    assert declarer(v, accuse="serveur-g") == 0                           # il a signé ici : son certificat est reconnu
    dit = capsys.readouterr().out
    assert "restent bloqués mobile-m" in dit
    assert prouver(v, "--secours", v.racine / "s1") == 0 and prouver(v, "--cle", v.cle[0]) == 0
    e, c, t = neuf(v, "reglages-1", "vol-1", "vol-2", "identifiants-1")   # avant que serveur-h ait signé quoi que ce soit
    assert titulaire(c) == ("serveur-h", True) and e.identifiants(c, t).brule("zone-a", GROUPE, "mobile-m") == 1
    v.terminal = False
    capsys.readouterr()
    assert bloquer(v, "mobile-n", "--voir") == 0
    dit, e = confirme(capsys)
    assert "mobile-m" in dit and bloquer(v, "--confirmer", e, "--identite", v.racine / "h") == 0
    e, c, t = neuf(v, "reglages-1", "vol-1", "identifiants-1", "vol-2", "identifiants-2")
    assert titulaire(c) == ("serveur-h", True) and e.identifiants(c, t).brule("zone-a", GROUPE, "mobile-m") == 1


def test_un_administrateur_complete_la_declaration_du_primaire(v, capsys):
    assert regler(v, "--regler", "vol=2") == 0
    voler(v, qui=("--identite", v.racine / "g"))
    voler(v)
    assert titulaire(neuf(v, "reglages-2", "vol-1", "vol-2")[1]) == ("serveur-g", True)


def test_secours_vise_ses_reglages_restent(v, capsys):
    assert regler(v, "--regler", "levee=non") == 0                        # deux versions : seule la dernière est gardée, la première tombe
    capsys.readouterr()
    assert declarer(v, "--viser-le-secours") == 0
    dit = capsys.readouterr().out
    assert "1 certificat(s) écarté(s)" in dit and "reglages, version 2" in dit
    assert prouver(v, "--secours", v.racine / "s1") == 78 and "signataire_refuse" in capsys.readouterr().err
    assert prouver(v, "--cle", v.cle[0]) == 0
    e, c, t = neuf(v, "reglages-1", "reglages-2", "vol-1")
    assert e.identifiants(c, t).juges("organisation-a", "zone-a")
    v.terminal = False
    assert bloquer(v, "mobile-m", "--voir") == 0                          # l'outil lit encore les réglages
    v.terminal = True
    assert regler(v, "--regler", "levee=oui") == 78 and regler(v, "--regler", "levee=oui", secours="s2") == 0


def test_secours_partage(v, capsys):
    c = json.loads((v.z / "confiance.json").read_text())
    c["zones"]["zone-c"] = json.loads(json.dumps(c["zones"]["zone-a"]))
    (v.z / "confiance.json").write_text(json.dumps(c))
    assert declarer(v, "--viser-le-secours") == 78 and "zone_manquante" in capsys.readouterr().err
    assert declarer(v) == 0                                               # sans viser le secours, rien à attendre
    assert "zone-a, zone-c" in capsys.readouterr().out
    autre = v.racine / "zc"
    (autre / "documents").mkdir(parents=True)
    (autre / "confiance.json").write_text(json.dumps(c))
    assert admin("reglages", "zone-c", "--dossier", autre, "--secours", v.racine / "s1", "--administrateur", v.fiche[1], "--regler", "genres=phrase") == 0
    assert declarer(v, "--viser-le-secours", "--autre-zone", autre) == 0
    p = attente(v)
    assert len(json.loads(json.loads(p.read_text())["corps"])["documents_gardes"]) == 2
    capsys.readouterr()
    assert admin("accorder", p, "--dossier", v.z, "--autre-zone", autre, "--cle", v.cle[0]) == 0
    assert "second_juge_manquant" in capsys.readouterr().out and not list((v.z / "documents").glob("vol-*"))
    assert admin("accorder", p, "--dossier", v.z, "--autre-zone", autre, "--cle", v.cle[1]) == 0
    assert list((v.z / "documents").glob("vol-*"))


# --- principal renouvelé, textes et certificats que l'accordant ne connaît pas, horloge du voleur en avance
def renouveler(v):
    identite(v, "controleur", "zone-a", "c2")
    return v.racine / "c2" / "controleur-zone-a.crt"


def test_ce_que_bloquait_l_ancien_certificat_reste_et_se_voit(v, capsys):
    """Personne n'accuse ce certificat-là : ses blocages comptent encore, même non cités, sauf contre un successeur."""
    publier(v, 1, {"mobile-k": 1, "serveur-g": 1})
    neuf_crt = renouveler(v)
    capsys.readouterr()
    assert declarer(v, "--certificat", neuf_crt, "--blocages", "laisser") == 0
    dit = capsys.readouterr().out
    reste = dit.split("Ce qui TOMBE")[0]
    assert "restent bloqués mobile-k" in reste and "NON CITÉ" in reste and "SANS EFFET sur serveur-g" in reste and rv.empreinte_du_corps(lire(v, "identifiants-1")) in dit


def reecrire(v, **change):
    """Un préparateur malhonnête : texte refait, nom de fichier compris."""
    p = attente(v)
    d = json.loads(p.read_text())
    c = {**json.loads(d["corps"]), **change}
    d["corps"] = l.ecrire_json(c)
    neuf_ = p.with_name(f"vol-{vues.sha(d['corps'])[:16]}.json")
    neuf_.write_text(l.ecrire_json(d))
    return neuf_


@pytest.mark.parametrize(("change", "refus"), [({"documents_gardes": ["a" * 64]}, "garde_inconnue"), ({"secours": ["b" * 64]}, "secours_inconnu"),
                                               ({"accuse": {"cn": "controleur-zone-a", "certificat": "c" * 64}}, "certificat_introuvable")])
def test_un_texte_qui_cite_l_inconnu_ne_se_signe_pas(v, capsys, monkeypatch, change, refus):
    assert declarer(v) == 0
    p = reecrire(v, **change)
    monkeypatch.setattr("mqtt_agent_bus.federation.documents.ouvrir_cle", lambda *a: pytest.fail("clé ouverte"))
    assert prouver(v, "--cle", v.cle[0], fichier=p) == 78 and refus in capsys.readouterr().err
    assert not list((v.z / "documents").glob("vol-*"))


def test_l_accordant_montre_le_certificat_d_un_successeur_muet(v, capsys):
    crt = v.racine / "g" / "souscontroleur-serveur-g.crt"
    assert declarer(v, "--certificat", crt, accuse="serveur-g") == 0
    assert prouver(v, "--cle", v.cle[0]) == 78 and "certificat_introuvable" in capsys.readouterr().err
    autre = v.racine / "h" / "souscontroleur-serveur-h.crt"
    assert prouver(v, "--cle", v.cle[0], "--certificat", autre) == 78 and "certificat_inattendu" in capsys.readouterr().err
    assert prouver(v, "--cle", v.cle[0], "--certificat", crt) == 0


def test_dit_d_ou_vient_le_certificat_puis_une_seconde_declaration(v, capsys):
    publier(v, 1, {"mobile-k": 1})
    neuf_crt = renouveler(v)                                              # il n'a encore rien signé : l'outil ne peut pas le deviner
    capsys.readouterr()
    assert declarer(v) == 0
    dit = capsys.readouterr().out
    assert re.search(r"trouvé dans \w+-1\.json, du ", dit) and "valable du" in dit and "renouvelé depuis" in dit
    assert prouver(v, "--cle", v.cle[0]) == 0
    assert declarer(v, "--certificat", neuf_crt) == 0 and prouver(v, "--cle", v.cle[0], "--certificat", neuf_crt) == 0
    e, c, t = neuf(v, "reglages-1", "vol-1", "vol-2", "identifiants-1")
    assert titulaire_unique(c) == "serveur-g" and e.identifiants(c, t).brule("zone-a", GROUPE, "mobile-k") == 1
    for crt in (neuf_crt, v.racine / "c" / "controleur-zone-a.crt"):
        with pytest.raises(ErreurFederation, match="certificat_revoque"):
            c.verifier(crt.read_text(), "organisation-a", t)


def titulaire_unique(c):
    [nom] = {r.titulaire for r in c.releves if r.du_principal}
    return nom


def test_horloge_du_voleur_en_avance(v, capsys):
    voler(v)
    capsys.readouterr()
    v.terminal = False
    assert bloquer(v, "mobile-m", "--voir") == 0 and "en avance" in capsys.readouterr().out         # texte du voleur inconnu : le dire
    t = maintenant_utc() + timedelta(seconds=110)
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": None, "mandat": int(t.timestamp()), "version": 1,
                           "emis": l.ecrire_date(t), "brules": {"mobile-g": 1}, "preuves": [], "suspendus": []})
    (v.z / "documents" / "identifiants-1.json").write_text(signer_identifiants(texte, vues.controleur(v.racine / "c", "zone-a")))
    assert bloquer(v, "mobile-m", "--voir") == 78
    dit = capsys.readouterr().err
    assert "horloge_en_avance" in dit and re.search(r"attendre \d+ s", dit)
    c = vues.confiance_du_dossier(v.z, maintenant_utc())
    apres = t + timedelta(seconds=1)
    assert vues.mandat(v.z, c, "organisation-a", "zone-a", 1, apres) == int(t.timestamp()) + 1


# --- cas hostiles
def test_sans_terminal_ni_succession(z, capsys):  # noqa: F811
    assert declarer(z) == 78 and "terminal_requis" in capsys.readouterr().err
    z.terminal = True
    assert declarer(z) == 78 and "succession_absente" in capsys.readouterr().err


def test_un_agent_ne_signe_pas(v, capsys):
    assert declarer(v) == 0
    v.terminal = False
    assert prouver(v, "--cle", v.cle[0]) == 78 and "terminal_requis" in capsys.readouterr().err
    v.terminal, v.oui = True, "non"
    avant = attente(v).read_text()
    assert prouver(v, "--cle", v.cle[0]) == 78 and attente(v).read_text() == avant and not list((v.z / "documents").glob("vol-*"))


@pytest.mark.parametrize("change", [{"documents_gardes": ["a" * 64]}, {"accuse": {"cn": "souscontroleur-serveur-g", "certificat": "b" * 64}}])
def test_texte_change_en_route(v, capsys, change):
    assert declarer(v) == 0
    p = attente(v)
    d = json.loads(p.read_text())
    p.write_text(l.ecrire_json({**d, "corps": l.ecrire_json({**json.loads(d["corps"]), **change})}))
    assert prouver(v, "--cle", v.cle[0]) == 78 and "empreinte_differente" in capsys.readouterr().err


def test_signature_fausse_glissee_dans_le_fichier(v, capsys):
    assert declarer(v) == 0 and prouver(v, "--secours", v.racine / "s1") == 0
    p = attente(v)
    d = json.loads(p.read_text())
    d["signatures"][0]["sig"] = json.loads(json.loads(json.dumps(lire(v, "succession-1"))))["signatures"][0]["sig"]
    p.write_text(l.ecrire_json(d))
    assert prouver(v, "--cle", v.cle[0]) == 78 and "signature_invalide" in capsys.readouterr().err
    assert not list((v.z / "documents").glob("vol-*"))


def test_succession_remplacee_entre_temps(v, capsys):
    assert declarer(v) == 0
    v.terminal = False
    poser(v, capsys, 2, "--retirer", "secondaire")
    v.terminal = True
    assert prouver(v, "--cle", v.cle[0]) == 78 and "vue_depassee" in capsys.readouterr().err


def test_complice_nomme_par_le_principal_seul(z, capsys):  # noqa: F811
    identite(z, "souscontroleur", "serveur-h", "h")
    z.terminal = True
    assert regler(z, "--regler", "successeur=principal") == 0
    z.terminal = True
    assert nommer(z, "--primaire", H, "--voir") == 0 and nommer(z, "--confirmer", confirme(capsys)[1], "--identite", z.racine / "c") == 0
    z.terminal = True
    assert declarer(z) == 0 and "SEUL" in capsys.readouterr().out


def test_coupure_pendant_l_ecriture(v, monkeypatch, capsys):
    assert declarer(v) == 0
    vrai = vues.ranger
    monkeypatch.setattr(vues, "ranger", lambda *a: (_ for _ in ()).throw(OSError(28, "plein", "x")))
    assert prouver(v, "--cle", v.cle[0]) != 0 and not list((v.z / "documents").glob("vol-*"))
    monkeypatch.setattr(vues, "ranger", vrai)
    assert prouver(v, "--cle", v.cle[0]) == 0


def test_accuse_impossible(v, capsys):
    for nom in ("mobile-g", "serveur-k", "controleur-zone-b"):
        assert declarer(v, accuse=nom) == 78 and "accuse_inconnu" in capsys.readouterr().err
    assert prouver(v, "--identite", v.racine / "g", fichier=v.z / "documents" / "reglages-1.json") == 78


def refuse(v, nom, source, **change):
    """Un texte que la passerelle refuse : contenu changé, certificat d'une autre autorité au même nom."""
    from federation_outils import Autorite
    d = json.loads(lire(v, source))
    c = json.loads(d["corps"]) | change
    d["corps"] = json.dumps(c, separators=(",", ":"))
    for s in d["signatures"]:
        s["cert_pem"] = Autorite("autre").signataire(rv._noms([lire_certificat(s["cert_pem"])])[0][0]).cert_pem
    (v.z / "documents" / f"{nom}.json").write_text(json.dumps(d))


def test_l_accuse_ne_se_choisit_pas_dans_un_texte_refuse(v, capsys):
    refuse(v, "succession-x", "succession-1", version=7)
    assert declarer(v) == 0, capsys.readouterr().err


def test_une_zone_ne_se_dit_pas_presente_par_un_texte_refuse(v, capsys):
    c = json.loads((v.z / "confiance.json").read_text())
    c["zones"]["zone-c"] = json.loads(json.dumps(c["zones"]["zone-a"]))
    (v.z / "confiance.json").write_text(json.dumps(c))
    source = max((v.z / "documents").glob("reglages-*.json")).stem
    refuse(v, "reglages-x", source, zone="zone-c")
    assert declarer(v, "--viser-le-secours") == 78 and "zone_manquante" in capsys.readouterr().err


def test_le_mandat_apres_un_vol_ignore_un_texte_refuse(v):
    voler(v)
    maintenant = maintenant_utc()
    present = int(maintenant.timestamp())
    source = max((v.z / "documents").glob("reglages-*.json")).stem
    refuse(v, "reglages-x", source, mandat=present + 10**6)
    assert vues.mandat(v.z, vues.confiance_du_dossier(v.z, maintenant), "organisation-a", "zone-a", 1, maintenant) <= present + 1
