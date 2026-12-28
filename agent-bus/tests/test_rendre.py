"""``rendre`` : le rôle revient à un certificat neuf, vu en entier par qui le signe, et accepté par une vraie passerelle."""
from __future__ import annotations

import itertools
import json
import time
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from test_bloquer import GROUPE, bloquer
from test_demandes import PHRASE, lieu, modele  # noqa: F401
from test_documents_admin import admin, regler, zone  # noqa: F401
from test_droits_admin import droits, regle, z  # noqa: F401
from test_gardes import poser
from test_retraits import liste, marque, revoque
from test_voler import confirme, declarer, lire, neuf, prouver, renouveler, v, voler  # noqa: F401
from test_voler import attente as vol_prepare

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import demandes as de
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.droits import signer_droits
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.inscription.autorite import signer_feuille


def rendre(v, crt, *mots):  # noqa: F811
    return admin("rendre", "zone-a", "--dossier", v.z, "--certificat", crt, *mots)


def prepare(v):  # noqa: F811
    return max((v.z / "a-confirmer").glob("retour-*.json"), key=lambda p: p.stat().st_mtime_ns)


def signer(v, crt, *qui, fichier=None):  # noqa: F811
    return admin("accorder", fichier or prepare(v), "--dossier", v.z, "--certificat", crt, *qui)


def tout_rendre(v, crt, *mots, qui=None):  # noqa: F811
    assert rendre(v, crt, *mots) == 0 and signer(v, crt, *(qui or ("--identite", v.racine / "g"))) == 0


def gardes(p):
    return json.loads(json.loads(p.read_text())["corps"])["documents_gardes"]


def seconde_suivante():
    depart = int(time.time())
    while int(time.time()) == depart:
        time.sleep(0.02)


@pytest.fixture
def vole(v, capsys):  # noqa: F811
    voler(v)
    v.neuf = renouveler(v)
    capsys.readouterr()
    return v


def test_le_successeur_rend_le_role_et_le_principal_publie_aussitot(vole, capsys):
    assert bloquer(vole, "mobile-k", "--voir") == 0 and bloquer(vole, "--confirmer", confirme(capsys)[1], "--identite", vole.racine / "g") == 0
    e = liste(vole, "p", "g", "h", mandat=int(time.time()))
    assert rendre(vole, vole.neuf) == 0
    dit = capsys.readouterr().out
    reste = dit.split("Ce qui TOMBE")[0]
    assert "mobile-k" in reste and e in reste and marque(vole, "c2") in dit and "serveur-g" in dit and not (vole.z / "documents" / "retour-1.json").exists()
    assert set(gardes(prepare(vole))) == {e, rv.empreinte_du_corps(lire(vole, "identifiants-1"))}
    assert signer(vole, vole.neuf, "--identite", vole.racine / "g") == 0
    dit = capsys.readouterr().out
    assert "TOUT DE SUITE" in dit and "nommer-successeur" in dit
    seconde_suivante()
    assert bloquer(vole, "mobile-m", "--voir") == 0 and bloquer(vole, "--confirmer", confirme(capsys)[1], "--identite", vole.racine / "c2") == 0
    retour = json.loads(json.loads(lire(vole, "retour-1"))["corps"])
    premier = json.loads(json.loads(lire(vole, "identifiants-2"))["corps"])
    assert premier["mandat"] > l.date_utc(retour["emis"], "emis").timestamp() and premier["brules"] == {"mobile-k": 1, "mobile-m": 1}
    e, c, t = neuf(vole, "reglages-1", "vol-1", "identifiants-1", "revocations-p", "retour-1", "identifiants-2")
    assert e.identifiants(c, t).brule("zone-a", GROUPE, "mobile-m") == 1 and revoque(vole, c)


def test_tous_les_ordres_d_arrivee(vole):
    """Une passerelle neuve, qui représente les textes refusés : même fin dans tous les ordres, et rien de cité ne se perd."""
    poser(vole, 1, "g", "mobile-k", mandat=int(time.time()))
    liste(vole, "p", "g", "h", mandat=int(time.time()))
    tout_rendre(vole, vole.neuf)
    seconde_suivante()
    poser(vole, 2, "c2", "mobile-k", "mobile-m", mandat=int(time.time()))
    recevoir = {"vol-1": Etat.recevoir_vol, "retour-1": Etat.recevoir_retour, "revocations-p": Etat.recevoir_revocations, "identifiants-1": Etat.recevoir_identifiants,
                "identifiants-2": Etat.recevoir_identifiants}
    textes, locale, t = {n: lire(vole, n) for n in recevoir}, Confiance.charger(vole.z / "confiance.json"), maintenant_utc()
    for ordre in itertools.permutations(recevoir):
        e = Etat(":memory:")
        e.recevoir_reglages(lire(vole, "reglages-1"), locale, t)
        attente = []
        for nom in ordre:
            attente.append(nom)
            for x in list(attente) * len(attente):
                if x in attente:
                    try:
                        recevoir[x](e, textes[x], e.confiance(locale, t) if x.startswith("identifiants") else locale, t)
                        attente.remove(x)
                    except ErreurFederation:
                        pass
        c = e.confiance(locale, t)
        i = e.identifiants(c, t)
        assert c.histoire("organisation-a", "zone-a").rendu == marque(vole, "c2") and revoque(vole, c), (ordre, attente)
        assert i.brule("zone-a", GROUPE, "mobile-k") == i.brule("zone-a", GROUPE, "mobile-m") == 1, (ordre, attente)
        e.fermer()


@pytest.mark.parametrize("qui", [("s1", "s2"), ("cle", "s1")])
def test_sans_le_successeur_il_faut_deux_signatures(vole, capsys, qui):
    mots = [("--cle", vole.cle[0]) if q == "cle" else ("--secours", vole.racine / q) for q in qui]
    assert rendre(vole, vole.neuf) == 0 and signer(vole, vole.neuf, *mots[0]) == 0
    assert "ne suffit pas encore" in capsys.readouterr().out and not (vole.z / "documents" / "retour-1.json").exists()
    assert signer(vole, vole.neuf, *mots[0]) == 78 and "deja_accorde" in capsys.readouterr().err
    assert signer(vole, vole.neuf, *mots[1]) == 0 and (vole.z / "documents" / "retour-1.json").exists()


def test_qui_ne_peut_pas_signer(vole, capsys):
    assert rendre(vole, vole.neuf) == 0
    for mots, refus in ((("--identite", vole.racine / "h"), "signataire_refuse"), (("--identite", vole.racine / "c"), "certificat_revoque"),
                        (("--identite", vole.racine / "c2"), "signataire_refuse"), (("--cle", vole.cle[1]), "administrateur_inconnu")):
        capsys.readouterr()
        assert signer(vole, vole.neuf, *mots) == 78 and refus in capsys.readouterr().err, mots
    assert not (vole.z / "documents" / "retour-1.json").exists()


def test_le_certificat_vole_ou_d_un_autre_ne_reprend_rien(vole, capsys):
    for crt, refus in ((vole.racine / "c" / "controleur-zone-a.crt", "certificat_revoque"), (vole.racine / "g" / "souscontroleur-serveur-g.crt", "certificat_inattendu")):
        assert rendre(vole, crt) == 78 and refus in capsys.readouterr().err
    assert not list((vole.z / "a-confirmer").glob("retour-*.json"))


def test_sans_vol_il_n_y_a_rien_a_rendre(v, capsys):  # noqa: F811
    assert rendre(v, renouveler(v)) == 78 and "retour_sans_vol" in capsys.readouterr().err


def test_une_cle_volee_dans_un_certificat_neuf_est_refusee(vole, capsys, monkeypatch):
    from mqtt_agent_bus.federation import rendre as re_
    assert rendre(vole, vole.neuf) == 0
    monkeypatch.setattr(re_, "empreinte_cle", lambda cle: "meme-cle")
    assert rendre(vole, vole.neuf) == 78 and "cle_deja_volee" in capsys.readouterr().err
    assert signer(vole, vole.neuf, "--identite", vole.racine / "g") == 78 and "cle_deja_volee" in capsys.readouterr().err


def test_un_agent_ne_rend_rien(vole):
    assert rendre(vole, vole.neuf) == 0
    vole.terminal = False
    assert rendre(vole, vole.neuf) == 78 and signer(vole, vole.neuf, "--identite", vole.racine / "g") == 78
    assert not (vole.z / "documents" / "retour-1.json").exists()


@pytest.mark.parametrize("vise", ["admin-1", "serveur-h"])
def test_un_juge_bloque_pendant_l_interim_demande_un_choix(vole, capsys, vise):
    e = poser(vole, 1, "g", vise, "mobile-k", mandat=int(time.time()))
    assert rendre(vole, vole.neuf) == 78
    dit = capsys.readouterr().err
    assert "choix_requis" in dit and vise in dit and e in dit
    assert rendre(vole, vole.neuf, "--blocages", "garder") == 0 and gardes(prepare(vole)) == [e]
    assert rendre(vole, vole.neuf, "--blocages", "laisser") == 0 and gardes(prepare(vole)) == [] and "NON CITÉ" in capsys.readouterr().out


def test_les_droits_de_l_interim_tombent_sauf_choix(vole, capsys):
    assert droits(vole, "--voir", sortie=[regle()]) == 0 and droits(vole, "--confirmer", confirme(capsys)[1], "--identite", vole.racine / "g") == 0
    e = rv.empreinte_du_corps(lire(vole, "droits-zone-b-1"))
    capsys.readouterr()
    assert rendre(vole, vole.neuf) == 0
    assert e in capsys.readouterr().out.split("Ce qui TOMBE")[1] and gardes(prepare(vole)) == []
    seconde_suivante()
    tout_rendre(vole, vole.neuf, "--garder", e)
    p, c, t = neuf(vole, "reglages-1", "vol-1", "droits-zone-b-1", "retour-1")
    assert len(p.droits(c, t)) == 1


def test_un_texte_modifie_ou_depasse_ne_se_signe_pas(vole, capsys):
    assert rendre(vole, vole.neuf) == 0
    p = prepare(vole)
    d = json.loads(p.read_text())
    for change, refus in (({"documents_gardes": ["a" * 64]}, "garde_inconnue"), ({"certificat": "b" * 64}, "certificat_inattendu"), ({"version": 2}, "vue_depassee")):
        corps = l.ecrire_json({**json.loads(d["corps"]), **change})
        faux = p.with_name(f"retour-{vues.sha(corps)[:16]}.json")
        faux.write_text(l.ecrire_json({**d, "corps": corps}))
        capsys.readouterr()
        assert signer(vole, vole.neuf, "--identite", vole.racine / "g", fichier=faux) == 78 and refus in capsys.readouterr().err, change
    assert rendre(vole, vole.neuf, "--garder", "a" * 64) == 78 and "document_inconnu" in capsys.readouterr().err
    assert signer(vole, vole.neuf, "--identite", vole.racine / "g", fichier=p) == 0
    assert signer(vole, vole.neuf, "--identite", vole.racine / "g", fichier=p) == 78 and "vue_depassee" in capsys.readouterr().err     # rejoué
    assert rendre(vole, vole.neuf) == 78 and "deja_rendu" in capsys.readouterr().err


def test_une_coupure_n_ecrit_rien_a_moitie(vole, monkeypatch):
    from mqtt_agent_bus.federation import rendre as re_
    assert rendre(vole, vole.neuf) == 0
    vrai = vues.ranger
    monkeypatch.setattr(re_.vues, "ranger", lambda *a: (_ for _ in ()).throw(OSError("coupure")))
    assert signer(vole, vole.neuf, "--identite", vole.racine / "g") != 0
    assert not (vole.z / "documents" / "retour-1.json").exists()
    monkeypatch.setattr(re_.vues, "ranger", vrai)
    assert signer(vole, vole.neuf, "--identite", vole.racine / "g") == 0


def test_le_premier_texte_attend_la_seconde_suivante(vole):
    tout_rendre(vole, vole.neuf)
    borne = int(l.date_utc(json.loads(json.loads(lire(vole, "retour-1"))["corps"])["emis"], "emis").timestamp())
    c = vues.confiance_du_dossier(vole.z, maintenant_utc())
    quand = lambda s: l.date_utc("2030-01-01T00:00:00Z", "x").fromtimestamp(s, maintenant_utc().tzinfo)  # noqa: E731
    with pytest.raises(ErreurFederation, match="attendre 1 s"):
        vues.mandat(vole.z, c, "organisation-a", "zone-a", 1, quand(borne))
    assert vues.mandat(vole.z, c, "organisation-a", "zone-a", 1, quand(borne + 1)) == borne + 1


# --- après le retour : le successeur, puis le principal rendu, sont volés à leur tour
@pytest.mark.parametrize(("choix", "tient"), [("garder", "c2"), ("laisser", "h")])
def test_accuser_celui_qui_a_rendu_le_role_demande_un_choix(vole, capsys, choix, tient):
    tout_rendre(vole, vole.neuf)
    g = vole.racine / "g" / "souscontroleur-serveur-g.crt"
    capsys.readouterr()
    assert declarer(vole, "--certificat", g, accuse="serveur-g") == 78
    dit = capsys.readouterr().err
    assert "choix_requis" in dit and "SEUL" in dit and marque(vole, "c2")[:24] in dit and "serveur-h" in dit
    assert declarer(vole, "--certificat", g, "--retour", choix, accuse="serveur-g") == 0
    p = vol_prepare(vole)
    assert prouver(vole, "--secours", vole.racine / "s1", "--certificat", g, fichier=p) == 0
    assert prouver(vole, "--secours", vole.racine / "s2", "--certificat", g, fichier=p) == 0
    _, c, _ = neuf(vole, "reglages-1", "vol-1", "retour-1", "vol-2")
    h = c.histoire("organisation-a", "zone-a")
    assert (h.rendu == marque(vole, "c2")) if tient == "c2" else (h.rendu is None and h.titulaire == "serveur-h")


def test_le_principal_rendu_est_vole_a_son_tour(vole, capsys):
    tout_rendre(vole, vole.neuf)
    voler(vole, "--certificat", vole.neuf, qui=("--certificat", vole.neuf, "--cle", vole.cle[0]))
    capsys.readouterr()
    assert rendre(vole, vole.neuf) == 78 and "certificat_revoque" in capsys.readouterr().err
    for ordre in itertools.permutations(("vol-1", "retour-1", "vol-2")):
        e, c, t = neuf(vole, "reglages-1")
        for nom in (*ordre, *ordre, *ordre):
            try:
                (Etat.recevoir_vol if nom.startswith("vol") else Etat.recevoir_retour)(e, lire(vole, nom), Confiance.charger(vole.z / "confiance.json"), t)
            except ErreurFederation:
                pass
        h = e.confiance(Confiance.charger(vole.z / "confiance.json"), t).histoire("organisation-a", "zone-a")
        assert h.rendu is None and h.titulaire == "serveur-g", ordre


# --- le certificat présenté, fabriqué pour de vrai par l'autorité de l'essai ------------------------------------------------------
def forger(v, nom, zone="zone-a", duree=timedelta(days=30), cle=None):  # noqa: F811
    """Certificat de contrôleur signé par l'autorité ; ``cle`` : dossier dont la clé est reprise."""
    [i] = de.identites("controleur", zone)
    publique = de._cle_locale(v.racine / cle, "controleur-zone-a") if cle else ec.generate_private_key(ec.SECP256R1()).public_key()
    ac, privee = ad.ouvrir_autorite(v.org, "organisation", PHRASE)
    chemin = v.racine / f"{nom}.crt"
    chemin.write_text(signer_feuille(ac, privee, publique, i.sujet, i.usage, maintenant_utc(), duree))
    return chemin


def refus(v, capsys, crt, *mots):  # noqa: F811
    capsys.readouterr()
    avant = sorted(v.z.rglob("retour-*"))
    assert rendre(v, crt, *mots) == 78 and sorted(v.z.rglob("retour-*")) == avant
    return capsys.readouterr().err


def test_une_vraie_cle_volee_dans_un_vrai_certificat_neuf(vole, capsys):
    assert rendre(vole, forger(vole, "sain")) == 0                                       # le même certificat, avec une clé neuve, passe
    assert "cle_deja_volee" in refus(vole, capsys, forger(vole, "repris", cle="c"))


def test_un_certificat_expire_ou_d_une_autre_zone_ne_reprend_rien(vole, capsys):
    vieux = forger(vole, "vieux", duree=timedelta(seconds=2))
    time.sleep(3)
    assert "expir" in refus(vole, capsys, vieux)
    assert "certificat_inattendu" in refus(vole, capsys, forger(vole, "zone-b", zone="zone-b"))


def test_un_certificat_revoque_par_une_liste_ne_reprend_rien_meme_deja_prepare(vole, capsys):
    assert rendre(vole, vole.neuf) == 0
    p = prepare(vole)
    liste(vole, "p", "g", "c2", mandat=int(time.time()))
    assert "certificat_revoque" in refus(vole, capsys, vole.neuf)
    assert signer(vole, vole.neuf, "--identite", vole.racine / "g", fichier=p) == 78 and "certificat_revoque" in capsys.readouterr().err
    assert not (vole.z / "documents" / "retour-1.json").exists()


def test_un_interim_limite_ne_rend_le_role_qu_avec_un_administrateur(v, capsys):  # noqa: F811
    assert regler(v, "--regler", "vol=2") == 0
    voler(v, qui=("--identite", v.racine / "g"))
    crt = renouveler(v)
    capsys.readouterr()
    assert rendre(v, crt) == 0 and "pouvoirs limités" in capsys.readouterr().out
    assert signer(v, crt, "--identite", v.racine / "g") == 0
    assert "ne suffit pas encore" in capsys.readouterr().out and not (v.z / "documents" / "retour-1.json").exists()
    assert signer(v, crt, "--cle", v.cle[0]) == 0
    _, c, t = neuf(v, "reglages-2", "vol-1", "retour-1")
    assert c.role(c.verifier(crt.read_text(), "organisation-a", t), "zone-a") == "complet"


def deux_zones(v):  # noqa: F811
    c = json.loads((v.z / "confiance.json").read_text())
    c["zones"]["zone-c"] = json.loads(json.dumps(c["zones"]["zone-a"]))
    (v.z / "confiance.json").write_text(json.dumps(c))
    autre = v.racine / "zc"
    (autre / "documents").mkdir(parents=True)
    (autre / "confiance.json").write_text(json.dumps(c))
    assert admin("reglages", "zone-c", "--dossier", autre, "--secours", v.racine / "s1", "--administrateur", v.fiche[1], "--regler", "genres=phrase") == 0
    return autre


def test_dans_une_organisation_de_plusieurs_zones_seule_la_zone_rendue_change(v, capsys):  # noqa: F811
    deux_zones(v)
    voisin = forger(v, "voisin", zone="zone-c")
    voler(v)
    crt = renouveler(v)
    tout_rendre(v, crt)
    for noms in (("reglages-1", "vol-1"), ("reglages-1", "vol-1", "retour-1")):
        _, c, t = neuf(v, *noms)
        roles = [c.role(c.verifier(x.read_text(), "organisation-a", t), z) for x in (crt, voisin) for z in ("zone-a", "zone-c")]
        assert roles == ["complet" if "retour-1" in noms else None, None, None, "complet"]


def test_un_vol_qui_vise_le_secours_se_rend_avec_l_autre_zone(v, capsys):  # noqa: F811
    autre = deux_zones(v)
    assert declarer(v, "--viser-le-secours", "--autre-zone", autre) == 0
    p = vol_prepare(v)
    for cle in v.cle:
        assert admin("accorder", p, "--dossier", v.z, "--autre-zone", autre, "--cle", cle) == 0
    crt = renouveler(v)
    dit = refus(v, capsys, crt)
    assert "vol_non_prouve" in dit and "autre-zone" in dit                                       # elle manque : l'outil le dit, il ne nie pas le vol
    assert rendre(v, crt, "--autre-zone", autre) == 0 and f"--autre-zone {autre}" in capsys.readouterr().out
    assert signer(v, crt, "--autre-zone", autre, "--identite", v.racine / "g") == 0
    assert (v.z / "documents" / "retour-1.json").exists()


def par_l_interimaire(v, capsys, quoi):  # noqa: F811
    """Un document que le successeur signe pendant l'intérim : (nom du fichier, commande, jugement)."""
    if quoi == "droits":
        assert droits(v, "--voir", sortie=[regle()]) == 0 and droits(v, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "g") == 0
        return "droits-zone-b", lambda *m: droits(v, *m), lambda: droits(v, "--voir", sortie=[regle()])
    from test_configuration_admin import CONNECTEUR, configurer, table
    t = table(v, CONNECTEUR)
    assert configurer(v, "--voir", "--table", t) == 0 and configurer(v, "--confirmer", confirme(capsys)[1], "--identite", v.racine / "g") == 0
    return "configuration-passerelle-1", lambda *m: configurer(v, *m), lambda: configurer(v, "--voir", "--table", t)


@pytest.mark.parametrize("quoi", ["droits", "configuration"])
def test_un_texte_d_interim_tombe_n_arrete_pas_la_suite(vole, capsys, quoi):
    """Admis à sa date, tombé au retour du rôle : le principal le relit et signe la version suivante."""
    nom, commande, voir = par_l_interimaire(vole, capsys, quoi)
    seconde_suivante()
    tout_rendre(vole, vole.neuf)
    seconde_suivante()
    capsys.readouterr()
    assert voir() == 0, capsys.readouterr().err
    assert commande("--confirmer", confirme(capsys)[1], "--identite", vole.racine / "c2") == 0, capsys.readouterr().err
    p, c, t = neuf(vole, "reglages-1", "vol-1", f"{nom}-1", "retour-1", f"{nom}-2")
    if quoi == "droits":
        assert len(p.droits(c, t)) == 1
    p.fermer()


@pytest.mark.parametrize("quoi", ["droits", "configuration"])
def test_un_texte_jamais_admis_arrete_toujours(vole, capsys, quoi):
    nom, _, voir = par_l_interimaire(vole, capsys, quoi)
    seconde_suivante()
    tout_rendre(vole, vole.neuf)
    f = vole.z / "documents" / f"{nom}-1.json"
    d = json.loads(f.read_text())
    d["corps"] = d["corps"].replace('"version":1', '"version":2')
    f.with_name(f"{nom}-2.json").write_text(json.dumps(d))
    capsys.readouterr()
    assert voir() == 78


def test_un_texte_signe_par_le_successeur_apres_le_retour_arrete_toujours(vole, capsys):
    """Signature vraie, mais il n'avait plus le rôle : aucune passerelle ne l'a jamais admis."""
    nom, _, voir = par_l_interimaire(vole, capsys, "droits")
    seconde_suivante()
    tout_rendre(vole, vole.neuf)
    seconde_suivante()
    c = json.loads(json.loads(lire(vole, f"{nom}-1"))["corps"])
    maintenant = maintenant_utc()
    c |= {"version": 2, "emis": l.ecrire_date(maintenant), "mandats": {o: int(maintenant.timestamp()) if o == "organisation-a" else m for o, m in c["mandats"].items()}}
    (vole.z / "documents" / f"{nom}-2.json").write_text(signer_droits(l.ecrire_json(c), [("organisation-a", vues.controleur(vole.racine / "g", "zone-a"))]))
    capsys.readouterr()
    assert voir() == 78 and "droits_non_signes" in capsys.readouterr().err
