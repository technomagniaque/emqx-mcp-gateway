"""Un retrait (révocation, blocage) ne tombe pas parce que le rôle change de mains : les textes d'un intérim après le retour du principal, chez de vrais ``Etat``, dans tous les ordres."""
from __future__ import annotations

import itertools
import json
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_gardes import bloques, poser
from test_documents_admin import admin  # noqa: F401
from test_voler import attente, declarer, lire, neuf, prouver, renouveler, v, voler  # noqa: F401

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import revocations as rvc
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.confiance import Confiance, Exclusions, _ecarte
from mqtt_agent_bus.federation.droits import signer_droits
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.membres import lire_cn
from mqtt_agent_bus.federation.remise import inventaire, visibles
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import signer_revocations

H = "souscontroleur-serveur-h"


def pem(v, par):  # noqa: F811
    nom = {"c": "controleur-zone-a", "c2": "controleur-zone-a", "g": "souscontroleur-serveur-g", "h": H}[par]
    return (v.racine / par / f"{nom}.crt").read_text()


def marque(v, par):  # noqa: F811
    return rv.signataires(json.dumps({"cert_pem": pem(v, par)}))[0][1]


def liste(v, nom, par, *vises, mandat, version=1, a=None):  # noqa: F811
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": mandat, "version": version, "emis": l.ecrire_date(a or maintenant_utc()), "pour_zone": "zone-a",
                           "revoques": [marque(v, x) for x in vises], "groupes": [], "documents_gardes": []})
    (v.z / "documents" / f"revocations-{nom}.json").write_text(signer_revocations(texte, vues.controleur(v.racine / par, "zone-a")))
    return vues.sha(texte)


def rendre(v, *gardes, version=1, a=None):  # noqa: F811
    a = a or maintenant_utc()
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": version, "emis": l.ecrire_date(a), "certificat": marque(v, "c2"),
                           "documents_gardes": sorted(gardes)})
    (v.z / "documents" / f"retour-{version}.json").write_text(rv.signer_retour(texte, [vues.controleur(v.racine / "g", "zone-a")]))
    return int(a.timestamp())


def accuser(v, *gardes, version=2):  # noqa: F811
    """Vol du successeur, prouvé par un secours et un administrateur."""
    crt = v.racine / "g" / "souscontroleur-serveur-g.crt"
    assert declarer(v, "--certificat", crt, "--blocages", "laisser", "--retour", "laisser", accuse="serveur-g") == 0
    p = attente(v)
    d = json.loads(p.read_text())
    corps = l.ecrire_json({**json.loads(d["corps"]), "documents_gardes": sorted(gardes)})
    p = p.with_name(f"vol-{vues.sha(corps)[:16]}.json")
    p.write_text(l.ecrire_json({**d, "corps": corps}))
    for qui in (("--secours", v.racine / "s1"), ("--cle", v.cle[0])):
        assert prouver(v, *qui, "--certificat", crt, fichier=p) == 0


def droits(v, nom, par, mandat):  # noqa: F811
    """Un premier texte, d'un autre genre, qui fait seulement monter le mandat."""
    (v.z / "documents" / f"droits-{nom}.json").write_text(signer_droits(l.ecrire_json({
        "v": 1, "zone": "zone-a", "avec": "zone-b", "mandats": {"organisation-a": mandat}, "version": 1, "emis": l.ecrire_date(maintenant_utc() + timedelta(seconds=60)), "sortie": [],
        "entree": [], "ouvertures": []}), [("organisation-a", vues.controleur(v.racine / par, "zone-a"))]))


def revoque(v, c, par="h"):  # noqa: F811
    try:
        c.verifier(pem(v, par), "organisation-a", maintenant_utc())
    except ErreurFederation as exc:
        return exc.code == "certificat_revoque"
    return False


def vue(v, e):  # noqa: F811
    t = maintenant_utc()
    return e.confiance(Confiance.charger(v.z / "confiance.json"), t), t


@pytest.fixture
def interim(v):  # noqa: F811
    """Principal volé il y a longtemps ; le successeur a révoqué h et bloqué mobile-m, sous son mandat."""
    voler(v)
    renouveler(v)
    v.m = int(maintenant_utc().timestamp()) - 50
    v.liste = liste(v, "g1", "g", "h", mandat=v.m)
    v.bloc = poser(v, 2, "g", "mobile-m", mandat=v.m)
    return v


DEBUT = "reglages-1", "vol-1"


@pytest.mark.parametrize("cite", [False, True])
def test_les_retraits_de_l_interim_restent_apres_le_retour(interim, cite):
    v = interim  # noqa: F811
    rendre(v, *((v.liste, v.bloc) if cite else ()))
    for ordre in itertools.permutations(["revocations-g1", "identifiants-2", "retour-1"]):
        e, c, t = neuf(v, *DEBUT, *ordre)
        assert revoque(v, c) and bloques(e, c, t, "mobile-m") == [True], ordre
        assert c.role(c.verifier(pem(v, "c2"), "organisation-a", t), "zone-a") == "complet"


def test_une_liste_de_l_interim_n_ecarte_jamais_le_principal_rendu(interim):
    v = interim  # noqa: F811
    liste(v, "g1", "g", "c2", "h", mandat=v.m)
    rendre(v)
    _, c, _ = neuf(v, *DEBUT, "revocations-g1", "retour-1")
    assert revoque(v, c) and not revoque(v, c, "c2")


@pytest.mark.parametrize("garde", [False, True])
@pytest.mark.parametrize("avec_retour", [False, True])
def test_signataire_vole_ensuite(interim, garde, avec_retour):
    v = interim  # noqa: F811
    rendre(v)
    accuser(v, *([v.liste, v.bloc] if garde else []))
    for ordre in itertools.permutations(["revocations-g1", "identifiants-2", *(["retour-1"] if avec_retour else [])]):
        e = neuf(v, *DEBUT, *ordre, "vol-2")[0]
        c, t = vue(v, e)
        assert (revoque(v, c), *bloques(e, c, t, "mobile-m")) == (garde, garde), ordre


def test_l_ancien_successeur_ne_publie_plus(interim):
    """Après le premier texte du principal rendu, rien de lui ne passe ; avant, rien qui puisse passer devant le principal."""
    v = interim  # noqa: F811
    r = rendre(v)
    droits(v, "p", "c2", r + 1)
    vieux = maintenant_utc() - timedelta(seconds=40)
    for i, (mandat, avant, apres) in enumerate([(v.m, None, "mandat_depasse"), (r, None, "mandat_depasse"), (r + 1, "revocations_non_signees", "revocations_non_signees"),
                                                (r + 60, "revocations_non_signees", "revocations_non_signees")]):
        a = maintenant_utc() + timedelta(seconds=70) if mandat > r else maintenant_utc()
        for emis in (a, vieux) if mandat == v.m else (a,):
            liste(v, "neuve", "g", "c", mandat=mandat, version=5 + i, a=emis)
            for premier, attendu in ((False, avant), (True, apres)):
                e = neuf(v, *DEBUT, "retour-1", *(["droits-p"] if premier else []))[0]
                if attendu:
                    with pytest.raises(ErreurFederation, match=attendu):
                        neuf(v, "revocations-neuve", e=e)
                else:
                    neuf(v, "revocations-neuve", e=e)
                    neuf(v, "droits-p", e=e)                               # le principal n'est jamais enfermé dehors
    poser(v, 3, "g", "mobile-m", "mobile-g", mandat=r)
    e = neuf(v, *DEBUT, "retour-1", "droits-p")[0]
    with pytest.raises(ErreurFederation, match="mandat_depasse"):
        neuf(v, "identifiants-3", e=e)


def test_le_principal_rendu_n_oublie_aucun_blocage(interim):
    v = interim  # noqa: F811
    r = rendre(v)
    d = v.z / "documents"
    poser(v, 1, "c2", "mobile-g", mandat=r)
    (d / "identifiants-1.json").rename(d / "identifiants-oubli.json")
    poser(v, 1, "c2", "mobile-g", "mobile-m", mandat=r)
    e = neuf(v, *DEBUT, "identifiants-2", "retour-1")[0]
    with pytest.raises(ErreurFederation, match="identifiant_oublie"):
        neuf(v, "identifiants-oubli", e=e)
    e, c, t = neuf(v, "identifiants-1", e=e)
    assert bloques(e, c, t, "mobile-m", "mobile-g") == [True, True]


def test_cite_par_le_retour_il_arrive_meme_apres_le_premier_texte(interim):
    v = interim  # noqa: F811
    liste(v, "g0", "g", "c", mandat=v.m)                                  # une version plus ancienne, seule reçue d'abord
    v.liste = liste(v, "g1", "g", "h", mandat=v.m, version=2)
    r = rendre(v, v.liste, v.bloc)
    poser(v, 1, "g", "mobile-g", mandat=v.m)
    droits(v, "p", "c2", r + 1)
    v.bloc = poser(v, 2, "g", "mobile-g", "mobile-m", mandat=v.m)
    rendre(v, v.liste, v.bloc)
    for deja in ((), ("revocations-g0", "identifiants-1")):
        e, c, t = neuf(v, *DEBUT, *deja, "retour-1", "droits-p", "revocations-g1", "identifiants-2")
        assert revoque(v, c) and bloques(e, c, t, "mobile-m", "mobile-g") == [True, True]


def test_tous_les_ordres_sans_rien_perdre(interim):
    """Vol, retraits, retour, premier texte du principal, vol du successeur. Une passerelle retente ce qu'elle a refusé ; un retrait compté dès que son auteur est connu ne se perd jamais."""
    v = interim  # noqa: F811
    r = rendre(v, v.liste, v.bloc)
    accuser(v, v.liste, v.bloc, rv.empreinte_du_corps(lire(v, "retour-1")))
    droits(v, "p", "c2", r + 1)
    for ordre in itertools.permutations(["vol-1", "revocations-g1", "identifiants-2", "retour-1", "droits-p", "vol-2"]):
        e, attente, vu = neuf(v, "reglages-1")[0], [], [False, False]
        for nom in ordre:
            attente.append(nom)
            while True:
                avant = len(attente)
                for x in list(attente):
                    try:
                        neuf(v, x, e=e)
                        attente.remove(x)
                    except ErreurFederation:
                        pass
                    c, t = vue(v, e)
                    ici = [revoque(v, c), *bloques(e, c, t, "mobile-m")]
                    assert all(b or not a for a, b in zip(vu, ici, strict=True)), (ordre, x, vu, ici)
                    vu = ici
                if len(attente) == avant:
                    break
        assert vu == [True, True] and not attente, (ordre, attente)
        assert c.role(c.verifier(pem(v, "c2"), "organisation-a", t), "zone-a") == "complet"




# --- plusieurs vols, plusieurs titulaires (banc ``Monde``) ---------------------------------------------------------------------
from test_releve import COMPLICE as ENCORE  # noqa: E402
from federation_outils import DEBUT as NAISSANCE
from test_releve import AC, ADMIN, CERTS, DATE, MAINTENANT, MAITRE, NEUF, PRIMAIRE, S1, SECONDAIRE, Monde, code_de  # noqa: E402
from test_releve import Z as ZONE  # noqa: E402

from mqtt_agent_bus.federation import identifiants as idf  # noqa: E402

TARD = l.ecrire_date(MAINTENANT + timedelta(seconds=60))
BORNE = int(l.date_utc(DATE, "emis").timestamp())
AUTRE = CERTS["souscontroleur-machine-d"]


def bloc(m, qui, *noms, mandat=1, suspendus=(), groupe=None):
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": ZONE, "groupe": groupe, "mandat": mandat, "version": m.suite(), "emis": TARD if mandat > BORNE else DATE,
                           "brules": dict.fromkeys(noms, 1), "suspendus": sorted(suspendus), "preuves": []})
    return idf.signer_identifiants(corps, qui)


def exclusion(m, qui, *vises, mandat=1, **champs):
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": mandat, "version": m.suite(), "emis": TARD if mandat > BORNE else DATE, "revoques": [rv.signataires(json.dumps({"cert_pem": x.cert_pem}))[0][1]
                           for x in vises], "groupes": [], "pour_zone": ZONE, "documents_gardes": [], **champs})
    return signer_revocations(corps, qui)


def recevoir(m, *textes):
    for t in textes:
        if "brules" in json.loads(json.loads(t)["corps"]):
            m.etat.recevoir_identifiants(t, m.conf, MAINTENANT)
        else:
            m.conf = m.etat.recevoir_revocations(t, m.locale, MAINTENANT)


def brule(m, *noms):
    v = m.etat.identifiants(m.conf, MAINTENANT)
    return [v.brule(ZONE, "organisation-a", n) == 1 for n in noms]


def second_vol(m, gardes=(), primaire="machine-c"):
    """NEUF, rétabli, nomme un autre successeur, puis il est volé à son tour."""
    m.succession = m.succeder(qui=NEUF, primaire=primaire, secondaire=None)
    m.voler(admin=ADMIN, accuse=(MAITRE, NEUF), gardes=[m.reglages, *map(rv.empreinte_du_corps, gardes)])


@pytest.mark.parametrize("primaire", ["machine-c", "machine-b"])
@pytest.mark.parametrize("cite", [False, True])
def test_second_vol(primaire, cite):
    m = Monde(secondaire=False)
    m.voler(admin=ADMIN)
    textes = exclusion(m, CERTS[PRIMAIRE], AUTRE), bloc(m, CERTS[PRIMAIRE], "agent-x")
    recevoir(m, *textes)
    m.rendre([PRIMAIRE])
    second_vol(m, textes if cite else (), primaire)
    assert m.role(f"souscontroleur-{primaire}") == "complet"
    assert not m.vivant("souscontroleur-machine-d") and brule(m, "agent-x") == [True]


def test_principal_retabli_qui_renouvelle():
    m = Monde()
    m.voler(admin=ADMIN)
    m.rendre([PRIMAIRE])
    recevoir(m, exclusion(m, NEUF, AUTRE), bloc(m, NEUF, "agent-x"))
    m.rendre([NEUF], neuf=ENCORE)
    assert (m.role(NEUF), m.role(ENCORE)) == (None, "complet")
    assert not m.vivant("souscontroleur-machine-d") and brule(m, "agent-x") == [True]


@pytest.mark.parametrize("cite", [False, True])
def test_retraits_du_principal_accuse(cite):
    m = Monde()
    textes = exclusion(m, CERTS[MAITRE], AUTRE), bloc(m, CERTS[MAITRE], "agent-x")
    recevoir(m, *textes)
    m.voler(admin=ADMIN, gardes=[m.reglages, *(map(rv.empreinte_du_corps, textes) if cite else ())])
    assert m.vivant("souscontroleur-machine-d") is not cite and brule(m, "agent-x") == [cite]


@pytest.mark.parametrize("groupe", [False, True])
def test_un_ancien_titulaire_n_arrete_pas_le_successeur_en_place(groupe):
    """Un autre certificat du principal, volé mais pas encore déclaré, vise celui qui a pris le rôle."""
    m = Monde()
    m.voler(admin=ADMIN)
    recevoir(m, exclusion(m, NEUF, AUTRE, *(() if groupe else (CERTS[PRIMAIRE],)), groupes=["machine-b"] if groupe else []), bloc(m, NEUF, "machine-b", "agent-x", suspendus=["machine-c"]))
    assert m.role(PRIMAIRE) == "complet" and not m.vivant("souscontroleur-machine-d")
    v = m.etat.identifiants(m.conf, MAINTENANT)
    assert brule(m, "machine-b", "agent-x") == [False, True] and not v.suspendu(ZONE, "organisation-a", "machine-c")
    recevoir(m, bloc(m, CERTS[PRIMAIRE], "agent-x", mandat=BORNE + 1))             # il n'a pas à se bloquer lui-même
    assert brule(m, "machine-b", "agent-x") == [False, True]


def test_un_texte_non_cite_ne_fait_pas_oublier_un_texte_cite():
    for ordre in itertools.permutations(["cite", "liste", "autre", "vol"]):
        m = Monde(secondaire=False)
        m.voler(admin=ADMIN)
        m.rendre([PRIMAIRE])
        textes = {"cite": bloc(m, NEUF, "agent-x", mandat=2, suspendus=["agent-y"]), "liste": exclusion(m, NEUF, AUTRE, mandat=2), "autre": bloc(m, CERTS[PRIMAIRE], "agent-z", mandat=3)}
        succession = m.succession = m.succeder(qui=NEUF, primaire="machine-c", secondaire=None)
        vol = m.texte_vol(admin=ADMIN, accuse=(MAITRE, NEUF), succession=succession, gardes=[m.reglages, *(rv.empreinte_du_corps(textes[x]) for x in ("cite", "liste"))])
        refus = []
        for x in ordre:
            try:
                if x == "vol":
                    m.conf = m.etat.recevoir_vol(vol, m.locale, MAINTENANT)
                else:
                    recevoir(m, textes[x])
            except ErreurFederation as exc:
                refus.append((x, exc.code))
        for x, _ in list(refus):                                                   # une passerelle retente ce qu'elle a refusé
            if x != "autre":
                recevoir(m, textes[x])
        assert brule(m, "agent-x") == [True] and not m.vivant("souscontroleur-machine-d"), (ordre, refus)
        assert m.etat.identifiants(m.conf, MAINTENANT).suspendu(ZONE, "organisation-a", "agent-y"), (ordre, refus)
        if ordre.index("autre") > ordre.index("cite"):
            assert ("autre", "identifiant_oublie") in refus, (ordre, refus)
        with pytest.raises(ErreurFederation, match="identifiant_oublie"):
            recevoir(m, bloc(m, CERTS[SECONDAIRE], "agent-z", mandat=BORNE + 1))
        recevoir(m, bloc(m, CERTS[SECONDAIRE], "agent-x", "agent-z", mandat=BORNE + 1))
        assert not m.etat.identifiants(m.conf, MAINTENANT).suspendu(ZONE, "organisation-a", "agent-y")        # le titulaire lève une suspension


def test_un_texte_cite_reste_quand_son_auteur_en_publie_un_autre():
    m = Monde()
    m.voler(admin=ADMIN)
    cites = exclusion(m, CERTS[PRIMAIRE], AUTRE), bloc(m, CERTS[PRIMAIRE], "agent-x", suspendus=["agent-y"])
    recevoir(m, *cites)
    m.rendre([PRIMAIRE], gardes=list(map(rv.empreinte_du_corps, cites)))
    recevoir(m, exclusion(m, CERTS[PRIMAIRE], mandat=2), bloc(m, CERTS[PRIMAIRE], "agent-x", mandat=2))
    assert not m.vivant("souscontroleur-machine-d") and m.etat.identifiants(m.conf, MAINTENANT).suspendu(ZONE, "organisation-a", "agent-y")


@pytest.mark.parametrize("accuse", [None, "avant", "apres"])
def test_qui_a_tenu_le_role(accuse):
    """Le secondaire ne l'a jamais tenu tant que le primaire va bien ; accusé avant le vol, le primaire ne l'a jamais tenu ; accusé après, tous les deux."""
    m = Monde()
    def accuser():
        m.voler(["admin-organisation-a-2"], admin=ADMIN, accuse=(PRIMAIRE, CERTS[PRIMAIRE]))
    if accuse == "avant":
        accuser()
    m.voler(admin=ADMIN)
    if accuse == "apres":
        accuser()
    tenus = m.conf.histoire("organisation-a", ZONE).tenus
    assert set(tenus) == {None: {"machine-b"}, "avant": {"machine-c"}, "apres": {"machine-b", "machine-c"}}[accuse]


def test_une_liste_laissee_ne_change_pas_qui_a_tenu():
    m = Monde()
    m.voler(admin=ADMIN)
    m.rendre([PRIMAIRE])
    second_vol(m, primaire="machine-e")                                            # b et c ne sont plus nommés
    avant = m.conf.histoire("organisation-a", ZONE).tenus
    recevoir(m, exclusion(m, ENCORE, CERTS[PRIMAIRE], groupes=["machine-b"]))
    assert m.conf.histoire("organisation-a", ZONE).tenus == avant and not m.vivant(PRIMAIRE)


def test_une_liste_laissee_ne_garde_ni_ne_leve_rien():
    m = Monde()
    m.voler(admin=ADMIN)
    m.conf = m.etat.recevoir_revocations(exclusion(m, NEUF, listes_levees=["ab" * 32], documents_gardes=["cd" * 32]), m.locale, MAINTENANT)
    assert all(not x.gardes for (_, s, z), x in m.conf.listes.items() if z and z.startswith(ZONE))


def test_interim_limite_reste_limite_apres_le_retour():
    m = Monde(vol=2)
    m.voler([PRIMAIRE])
    recevoir(m, exclusion(m, CERTS[PRIMAIRE], AUTRE))
    m.rendre([PRIMAIRE], admin=ADMIN)
    assert m.conf.histoire("organisation-a", ZONE).tenus == {"machine-b": "limite"} and m.vivant("souscontroleur-machine-d")
    assert code_de(lambda: recevoir(m, bloc(m, CERTS[PRIMAIRE], "agent-x"))) == "identifiants_non_signes"


@pytest.mark.parametrize(("mandat", "attendu"), [(BORNE, None), (BORNE + 1, ["identifiants_non_signes", "revocations_non_signees"])])
def test_borne_du_dernier_changement_de_mains(mandat, attendu):
    m = Monde()
    m.voler(admin=ADMIN)
    for texte in (exclusion(m, NEUF, AUTRE, mandat=mandat), bloc(m, NEUF, "agent-x", mandat=mandat)):
        if attendu:
            assert code_de(lambda t=texte: recevoir(m, t)) == attendu["revoques" in json.loads(json.loads(texte)["corps"])]
        else:
            recevoir(m, texte)


def test_une_ouverture_n_est_pas_elargie():
    """Citée, mais signée après le vol par un certificat du principal qui n'a jamais eu le rôle : elle ne compte pas."""
    m = Monde()
    for quand, attendu in ((BORNE, True), (BORNE + 1, False)):
        m.voler(admin=ADMIN, gardes=[m.reglages, "ab" * 32]) if attendu else None
        cert = m.conf.verifier(NEUF.cert_pem, "organisation-a", MAINTENANT, "ab" * 32)
        assert m.conf.signe_pour(cert, ZONE, quand) is attendu
    b = m.conf.verifier(CERTS[SECONDAIRE].cert_pem, "organisation-a", MAINTENANT, "ab" * 32)
    assert not m.conf.signe_pour(b, ZONE, 1)


def test_le_secondaire_qui_a_tenu_le_role_le_reste_dans_la_table():
    """Primaire révoqué par un secours : le secondaire tient le rôle. Un second vol, avec un autre successeur, ne l'efface pas."""
    m = Monde()
    m.voler(admin=ADMIN)
    m.revoquer("admin-organisation-a-2", groupes=["machine-b"])
    assert m.role(SECONDAIRE) == "complet"
    recevoir(m, exclusion(m, CERTS[SECONDAIRE], AUTRE), bloc(m, CERTS[SECONDAIRE], "agent-x"))
    m.rendre([SECONDAIRE])
    second_vol(m, primaire="machine-e")
    assert not m.vivant("souscontroleur-machine-d") and brule(m, "agent-x") == [True]


def test_l_outil_garde_une_liste_du_principal_vole(v, capsys):  # noqa: F811
    e = liste(v, "p", "c", "h", mandat=1)
    capsys.readouterr()
    assert declarer(v) == 0
    dit = capsys.readouterr().out.split("Ce qui TOMBE")
    assert "--garder" in dit[1] and e in dit[1]
    assert declarer(v, "--garder", e) == 0
    assert e in capsys.readouterr().out.split("Ce qui TOMBE")[0]
    p = next(p for p in (v.z / "a-confirmer").glob("vol-*.json") if e in p.read_text())
    assert prouver(v, "--cle", v.cle[0], fichier=p) == 0
    c = neuf(v, "reglages-1", "revocations-p", "vol-1")[1]
    assert revoque(v, c)


# --- le premier vol reçu après le second ----------------------------------------------------------------------------------------
def deux_vols(**reglages):
    """Textes d'une zone au complet, faits dans l'ordre, puis une passerelle neuve qui a les seuls réglages."""
    m = Monde(secondaire=False, **reglages)
    vol_1 = m.texte_vol(admin=ADMIN)
    m.conf = m.etat.recevoir_vol(vol_1, m.locale, MAINTENANT)
    textes = {"vol-1": vol_1, "liste": exclusion(m, CERTS[PRIMAIRE], AUTRE), "bloc": bloc(m, CERTS[PRIMAIRE], "agent-x")}
    recevoir(m, textes["liste"], textes["bloc"])
    m.rendre([PRIMAIRE])
    textes["retour"] = m.etat.documents("retours")[0]
    textes["succession-2"] = m.succeder(qui=NEUF, primaire="machine-c", secondaire=None)
    textes["vol-2"] = m.texte_vol(admin=ADMIN, accuse=(MAITRE, NEUF), succession=textes["succession-2"],
                                  gardes=[m.reglages, *(rv.empreinte_du_corps(textes[x]) for x in ("liste", "bloc", "retour"))])
    textes["premier"] = exclusion(m, CERTS[SECONDAIRE], mandat=BORNE + 1)
    return m, textes


def donner(m, nom, texte):
    if nom.startswith("vol"):
        m.conf = m.etat.recevoir_vol(texte, m.locale, MAINTENANT)
    elif nom == "retour":
        m.conf = m.etat.recevoir_retour(texte, m.locale, MAINTENANT)
    elif nom.startswith("succession"):
        m.etat.recevoir_succession(texte, m.conf, MAINTENANT)
    else:
        recevoir(m, texte)


def passerelle_neuve(m):
    from mqtt_agent_bus.federation.etat import Etat
    n = Monde.__new__(Monde)
    n.locale = n.conf = m.locale
    n.etat, n.n = Etat(":memory:"), 10_000
    n.etat.recevoir_reglages(m.etat.documents("reglages")[0], n.conf, MAINTENANT)
    return n


def test_tous_les_ordres_de_deux_vols():
    m, textes = deux_vols()
    for ordre in itertools.permutations(["vol-1", "liste", "bloc", "retour", "vol-2", "premier"]):
        n, attente = passerelle_neuve(m), []
        for nom in ordre:
            attente.append(nom)
            while True:
                avant = len(attente)
                for x in list(attente):
                    try:
                        donner(n, x, textes[x])
                        attente.remove(x)
                    except ErreurFederation:
                        pass
                if len(attente) == avant:
                    break
        assert set(attente) <= {"retour"}, (ordre, attente)
        assert not n.vivant("souscontroleur-machine-d") and brule(n, "agent-x") == [True] and n.role(SECONDAIRE) == "complet", ordre


def test_un_vol_ancien_ne_change_que_l_histoire():
    m, textes = deux_vols()
    n = passerelle_neuve(m)
    donner(n, "succession-2", textes["succession-2"])
    assert code_de(lambda: donner(n, "vol-1", textes["vol-1"])) == "succession_depassee"          # aucun vol plus récent
    donner(n, "vol-2", textes["vol-2"])
    avant = n.conf.histoire("organisation-a", ZONE), n.etat.documents("successions"), n.etat.documents("reglages")
    donner(n, "vol-1", textes["vol-1"])
    v = n.conf.histoire("organisation-a", ZONE)
    assert (v.titulaire, v.nommes, n.etat.documents("successions"), n.etat.documents("reglages")) == (avant[0].titulaire, avant[0].nommes, *avant[1:])
    assert set(v.tenus) == {"machine-b", "machine-c"} and n.role(SECONDAIRE) == "complet"


@pytest.mark.parametrize("mode", [2, 3])
def test_un_ancien_titulaire_ne_se_fabrique_pas(mode):
    """Une vieille succession faite par un voleur : son complice, seul, ne se dit pas ancien titulaire ; un administrateur ne prouve que ce qu'il signe."""
    m, textes = deux_vols(vol=mode, successeur="principal")
    n = passerelle_neuve(m)
    donner(n, "vol-2", textes["vol-2"])
    faux = Monde(vol=mode, successeur="principal")
    faux.n = 0
    vieille = faux.texte_succession(qui=ENCORE, primaire="machine-d", secondaire=None, accord=False)
    seul = faux.texte_vol(qui=["souscontroleur-machine-d"], accuse=(MAITRE, ENCORE), succession=vieille, gardes=[])
    assert code_de(lambda: donner(n, "vol", seul)) == "succession_depassee"
    assert set(n.conf.histoire("organisation-a", ZONE).tenus) == {"machine-c"}


# --- l'outil : ce qu'un ancien certificat du principal laisse derrière lui -------------------------------------------------------
def nom_admin(v):  # noqa: F811
    return next(iter(json.loads(json.loads(lire(v, "reglages-1"))["corps"])["administrateurs"])).split(".")[0]


def _complice(v, *noms, version=1):  # noqa: F811
    """Le principal « c2 » est volé ; « c », un autre certificat du principal que personne n'accuse encore, bloque ces noms."""
    crt = renouveler(v)
    voler(v, "--certificat", crt, qui=("--certificat", crt, "--cle", v.cle[0]))
    return poser(v, version, "c", *noms)


@pytest.mark.parametrize("commande", ["bloquer", "remplacer"])
@pytest.mark.parametrize("vise", ["ADMIN", "serveur-h"])
def test_un_juge_bloque_par_un_ancien_titulaire_demande_un_choix(v, capsys, commande, vise):  # noqa: F811
    nom = nom_admin(v) if vise == "ADMIN" else vise
    _complice(v, nom, "mobile-k")
    capsys.readouterr()
    mots = ("mobile-m",) if commande == "bloquer" else ("mobile-k",)
    assert admin(commande, "zone-a", *mots, "--voir", "--dossier", v.z) != 0
    dit = capsys.readouterr()
    dit = dit.out + dit.err
    assert "choix_requis" in dit and nom in dit and "--certificat" in dit and "mobile-k est" not in dit


def test_un_blocage_ordinaire_ne_demande_rien(v, capsys):  # noqa: F811
    _complice(v, "mobile-k")
    assert admin("bloquer", "zone-a", "mobile-m", "--voir", "--dossier", v.z) == 0


def test_on_peut_reprendre_ces_blocages_en_connaissance_de_cause(v, capsys):  # noqa: F811
    _complice(v, "serveur-h")
    base = ("zone-a", "--reprendre-les-blocages", "--dossier", v.z)
    capsys.readouterr()
    assert admin("bloquer", *base, "mobile-m", "--voir") == 0
    e = capsys.readouterr().out.rsplit("--confirmer ", 1)[1].split()[0]
    assert admin("bloquer", "zone-a", "--confirmer", e, "--identite", v.racine / "g", "--dossier", v.z) != 0       # l'option se redit en signant
    assert admin("bloquer", *base, "--confirmer", e, "--identite", v.racine / "g") == 0
    assert admin("bloquer", "zone-a", "mobile-n", "--voir", "--dossier", v.z) == 0                                 # le titulaire a signé la suite


def test_accuser_d_abord_libere_l_administrateur(v, capsys):  # noqa: F811
    _complice(v, nom_admin(v))
    voler(v, "--certificat", v.racine / "c" / "controleur-zone-a.crt", "--blocages", "laisser")
    capsys.readouterr()
    assert admin("bloquer", "zone-a", "mobile-m", "--voir", "--dossier", v.z) == 0


def test_la_declaration_cite_d_office_les_retraits_d_un_autre(v, capsys):  # noqa: F811
    crt = renouveler(v)
    autre = liste(v, "p", "c", "h", mandat=1)
    capsys.readouterr()
    assert declarer(v, "--certificat", crt) != 0                             # elle écarterait le secondaire
    dit = capsys.readouterr()
    assert "choix_requis" in dit.out + dit.err and marque(v, "h") in dit.out + dit.err       # inconnu de ce dossier : montré, jamais supposé sans danger
    assert declarer(v, "--certificat", crt, "--blocages", "garder") == 0
    assert json.loads(json.loads(attente(v).read_text())["corps"])["documents_gardes"].count(autre) == 1
    capsys.readouterr()
    assert declarer(v, "--certificat", crt, "--blocages", "laisser") == 0
    assert autre not in json.loads(json.loads(attente(v).read_text())["corps"])["documents_gardes"]
    assert "NON CITÉ" in capsys.readouterr().out


def test_une_liste_de_l_accuse_n_est_jamais_citee_d_office(v, capsys):  # noqa: F811
    e = liste(v, "p", "c", "h", mandat=1)
    assert declarer(v) == 0
    assert e not in json.loads(json.loads(attente(v).read_text())["corps"])["documents_gardes"]


def test_citer_nommement_une_liste_est_deja_un_choix(v):  # noqa: F811
    crt = renouveler(v)
    assert declarer(v, "--certificat", crt, "--garder", liste(v, "p", "c", "h", mandat=1)) == 0


def test_un_blocage_antidate_ne_fait_pas_oublier_le_vol(v, capsys):  # noqa: F811
    """Daté d'avant la déclaration et la succession : l'outil voit toujours le vol, et demande encore un choix."""
    _complice(v, nom_admin(v))
    p = v.z / "documents" / "identifiants-1.json"
    corps = {**json.loads(json.loads(p.read_text())["corps"]), "emis": l.ecrire_date(maintenant_utc() - timedelta(seconds=90))}
    p.write_text(idf.signer_identifiants(l.ecrire_json(corps), vues.controleur(v.racine / "c", "zone-a")))
    capsys.readouterr()
    assert admin("bloquer", "zone-a", "mobile-m", "--voir", "--dossier", v.z) != 0 and "choix_requis" in capsys.readouterr().err
    crt = v.racine / "c" / "controleur-zone-a.crt"
    voler(v, "--certificat", crt, "--blocages", "laisser", qui=("--cle", v.cle[0]))
    assert admin("bloquer", "zone-a", "mobile-m", "--voir", "--dossier", v.z) == 0


def test_un_vol_illisible_ici_arrete_l_outil(v, capsys):  # noqa: F811
    _complice(v, "mobile-k")
    (v.z / "documents" / "succession-1.json").unlink()
    (v.z / "documents" / "reglages-1.json").rename(v.racine / "reglages-1.json")
    capsys.readouterr()
    for option in ((), ("--reprendre-les-blocages",)):
        assert admin("bloquer", "zone-a", "mobile-m", "--voir", *option, "--dossier", v.z) != 0 and "vol_non_prouve" in capsys.readouterr().err


# --- un autre certificat du même rôle ne fait taire personne ----------------------------------------------------------------------
def _pas_a_pas(m, gestes):
    """Essaie chaque geste, puis de nouveau ceux qui ont été refusés, tant qu'un autre passe. Rend ceux qui restent."""
    attente = []
    for nom in gestes:
        attente.append(nom)
        while [x for x in list(attente) if _passe(m, x, gestes[x]) and not attente.remove(x)]:
            pass
    return attente


def _passe(m, nom, texte):
    try:
        donner(m, nom, texte)
    except ErreurFederation:
        return False
    return True


@pytest.mark.parametrize("vise", ["mobile-a1", "mobile-x"])
def test_le_blocage_d_un_autre_certificat_du_principal_n_empeche_pas_la_declaration(vise):
    """Dans tous les ordres avec le premier texte du successeur. « mobile-a1 » est l'administrateur."""
    m = Monde()
    textes = {"bloc": bloc(m, ENCORE, vise), "vol": m.texte_vol(admin=ADMIN), "premier": bloc(m, CERTS[PRIMAIRE], vise, "agent-x", mandat=BORNE + 1)}
    for ordre in itertools.permutations(textes):
        n = passerelle_neuve(m)
        n.etat.recevoir_succession(m.succession, n.conf, MAINTENANT)
        assert set(_pas_a_pas(n, {x: textes[x] for x in ordre})) <= {"bloc"}, ordre
        assert n.role(PRIMAIRE) == "complet" and brule(n, vise, "agent-x") == [True, True], ordre


def test_une_liste_d_un_autre_certificat_n_ecarte_pas_le_primaire_qui_declare():
    m = Monde(vol=3)
    recevoir(m, exclusion(m, ENCORE, CERTS[PRIMAIRE]))
    m.voler([PRIMAIRE])
    assert m.role(PRIMAIRE) == "complet"


def test_le_blocage_du_successeur_compte_contre_le_principal_et_l_inverse():
    """Seul le rôle accusé est mis de côté : un blocage fait par un autre compte toujours."""
    m = Monde()
    recevoir(m, bloc(m, ENCORE, "mobile-a1"))
    assert code_de(lambda: m.voler([S1], admin=ADMIN, accuse=(PRIMAIRE, CERTS[PRIMAIRE]))) == "vol_non_prouve"


def test_par_la_vraie_remise_la_declaration_passe_dans_tous_les_ordres():
    from mqtt_agent_bus.federation.remise import Registre, inventaire
    m = Monde()
    vol, blocage, cotes = m.texte_vol(admin=ADMIN), bloc(m, ENCORE, "mobile-a1"), []
    for nom, texte in (("vol", vol), ("bloc", blocage)):                  # deux passerelles, chacune n'a vu que l'un des deux
        n = passerelle_neuve(m)
        n.etat.recevoir_succession(m.succession, n.conf, MAINTENANT)
        donner(n, nom, texte)
        cotes += [(p.genre, p.texte) for p in inventaire(n.etat, MAINTENANT).values()]
    pieces = cotes
    for ordre in itertools.permutations(dict.fromkeys(pieces)):
        n = passerelle_neuve(m)
        registre = Registre(n.etat, n.locale)
        for d in ordre:
            registre.recevoir("membre", [d], MAINTENANT)
        n.conf = n.etat.confiance(n.locale, MAINTENANT)
        assert n.role(PRIMAIRE) == "complet" and brule(n, "mobile-a1") == [True], [g for g, _ in ordre]


# --- les trois fonctions qui décident, une condition à la fois ----------------------------------------------------------------------
TEXTE = "e" * 64


def _ouvre(m, qui, mandat=1, texte=TEXTE):
    cert = m.conf.sans_revocation().verifier(qui.cert_pem, "organisation-a", MAINTENANT)
    return m.conf.ouvre(replace(cert, document=texte), ZONE, mandat)


def test_une_ouverture_citee_du_premier_successeur_reste_apres_un_second_vol():
    m = Monde()
    m.voler(admin=ADMIN)
    m.rendre([PRIMAIRE])
    m.succession = m.succeder(qui=NEUF, primaire="machine-c", secondaire=None)
    m.voler(admin=ADMIN, accuse=(MAITRE, NEUF), gardes=[m.reglages, TEXTE])
    assert _ouvre(m, CERTS[PRIMAIRE], BORNE + 5) and not _ouvre(m, CERTS[PRIMAIRE], BORNE + 5, "f" * 64)
    assert _ouvre(m, NEUF, BORNE + 5)                                 # l'accusé, cité par sa propre déclaration, même après le premier vol
    assert not _ouvre(m, ENCORE, BORNE + 5) and _ouvre(m, ENCORE)      # un autre certificat du principal : d'avant le premier vol seulement


def test_le_primaire_seul_ne_garde_que_les_ouvertures_de_l_accuse():
    m = Monde(vol=2)
    m.voler([PRIMAIRE], gardes=[m.reglages, TEXTE])
    assert m.role(PRIMAIRE) == "limite"
    assert _ouvre(m, CERTS[MAITRE]) and not _ouvre(m, ENCORE)


def test_un_groupe_n_est_exclu_que_par_une_liste_de_son_organisation_qui_agit():
    m = Monde()
    m.voler(admin=ADMIN)
    recevoir(m, exclusion(m, ENCORE, groupes=["machine-b", "machine-z"]))
    c = m.conf
    exclu = lambda nom, org="organisation-a", conf=c, **k: conf.groupe_exclu(org, nom, **k)  # noqa: E731
    assert exclu("machine-z") and not exclu("machine-z", laissees=False) and not exclu("machine-z", "organisation-b")
    assert not exclu("machine-b")                                      # il succède : un ancien titulaire ne l'arrête pas
    muettes = Confiance(c.organisations, c.zones, c.revoques, {k: replace(x, agit=False) for k, x in c.listes.items()}, c.releves, c.relais)
    assert not exclu("machine-z", conf=muettes)


def test_qui_garde_les_documents_d_un_revoque():
    m = Monde()
    garde = lambda qui, zone=ZONE: m.conf.garde_des_documents(m.conf.verifier(CERTS[qui].cert_pem, "organisation-a", MAINTENANT), zone, 1)  # noqa: E731
    assert garde(S1) and garde(S1, None) and garde(MAITRE) and not garde(MAITRE, None) and not garde(PRIMAIRE)


def test_le_vol_d_un_successeur_ne_date_pas_celui_du_principal():
    m = Monde()
    m.voler(admin=ADMIN, gardes=[m.reglages, TEXTE])
    m.voler([S1], admin=ADMIN, accuse=(PRIMAIRE, CERTS[PRIMAIRE]), gardes=[TEXTE])
    assert _ouvre(m, ENCORE) and not _ouvre(m, ENCORE, BORNE + 5)


# --- qu'une liste n'écarte que ce qu'elle nomme, et que chaque question se limite à sa zone et à son organisation ------------------------
def _membre(cn, marque_="a" * 64, groupe=None):
    return SimpleNamespace(membre=lire_cn(cn), empreinte=marque_, ou=groupe, ac_appareils=frozenset())


def test_une_liste_n_ecarte_que_ce_qu_elle_nomme():
    nommee, vide = "a" * 64, frozenset()
    limitee = Exclusions(frozenset({nommee}), vide, limitee=True)
    d_un_groupe = Exclusions(frozenset({nommee}), vide)
    for liste, auteur, zone_ in ((limitee, "souscontroleur-machine-b", ZONE), (d_un_groupe, "souscontroleur-machine-c", None)):
        assert _ecarte(_membre("agent-machine-e", nommee, "machine-c"), auteur, zone_, liste)
        assert not _ecarte(_membre("agent-machine-e", "b" * 64, "machine-c"), auteur, zone_, liste)
    assert not _ecarte(_membre("agent-machine-e", nommee, "machine-d"), "souscontroleur-machine-c", None, d_un_groupe)


def test_un_agent_n_est_pas_le_sous_controleur_du_meme_nom():
    exclu, epargne = Exclusions(frozenset(), frozenset({"machine-b"})), Exclusions(frozenset({"a" * 64}), frozenset(), epargnes=frozenset({"machine-b"}))
    assert _ecarte(_membre("souscontroleur-machine-b"), MAITRE, ZONE, exclu) and not _ecarte(_membre("agent-machine-b"), MAITRE, ZONE, exclu)
    assert not _ecarte(_membre("souscontroleur-machine-b"), MAITRE, ZONE, epargne) and _ecarte(_membre("agent-machine-b"), MAITRE, ZONE, epargne)
    m = Monde()
    m.voler(admin=ADMIN)
    cert = m.conf.verifier(CERTS[PRIMAIRE].cert_pem, "organisation-a", MAINTENANT)
    assert m.conf.a_tenu(cert, ZONE) == "complet" and m.conf.a_tenu(replace(cert, cn="agent-machine-b"), ZONE) is None


def test_un_vol_ne_parle_que_de_sa_zone_et_de_son_organisation():
    m = Monde()
    assert m.conf.epargnes("organisation-a", ZONE) == frozenset()
    m.voler(admin=ADMIN, gardes=[m.reglages, TEXTE])
    c = m.conf
    assert c.histoire("organisation-a", ZONE) and not c.histoire("organisation-a", "zone-z") and not c.histoire("organisation-b", ZONE)
    assert TEXTE in c.cites("organisation-a", ZONE) and TEXTE in c.cites("organisation-a")
    assert not c.cites("organisation-a", "zone-z") and not c.cites("organisation-b", ZONE)


def test_le_bon_nom_dans_une_autre_organisation_ne_signe_rien():
    m = Monde()
    cert = m.conf.verifier(CERTS[MAITRE].cert_pem, "organisation-a", MAINTENANT)
    autre = replace(cert, organisation="organisation-z")
    assert m.conf.signe_pour(cert, ZONE, 1) and m.conf.revoque_pour(cert, ZONE, 1)
    assert not m.conf.signe_pour(autre, ZONE, 1) and not m.conf.revoque_pour(autre, ZONE, 1)


# --- ce qui reste à côté, et ce que chaque document doit reprendre -------------------------------------------------------------
def _a_cote(m, genre):
    return [nom for nom, _, _ in m.etat.pieces() if nom.startswith(genre) and ":" in nom]


def test_la_zone_et_un_groupe_ne_se_doivent_rien():
    m = Monde()
    recevoir(m, bloc(m, AUTRE, "mobile-x", mandat=5, groupe="machine-d"), bloc(m, CERTS[MAITRE], "agent-x"))        # ni son mandat, ni ses blocages
    m.voler(admin=ADMIN)
    cite = bloc(m, CERTS[PRIMAIRE], "agent-y", "agent-x")
    m.rendre([PRIMAIRE], gardes=[rv.empreinte_du_corps(cite)])
    recevoir(m, cite, bloc(m, AUTRE, "mobile-x", mandat=6, groupe="machine-d"))
    assert _a_cote(m, "identifiants/") and brule(m, "agent-x", "agent-y") == [True, True]


def test_une_suspension_citee_du_secours_se_leve_encore():
    m = Monde()
    cite = bloc(m, CERTS[S1], "agent-x", suspendus=["agent-y"])
    recevoir(m, cite)
    m.voler(admin=ADMIN, gardes=[m.reglages, rv.empreinte_du_corps(cite)])
    recevoir(m, cite, bloc(m, CERTS[PRIMAIRE], "agent-x", mandat=BORNE + 1))
    assert not m.etat.identifiants(m.conf, MAINTENANT).suspendu(ZONE, "organisation-a", "agent-y") and brule(m, "agent-x") == [True]


def test_le_secours_n_est_jamais_un_ancien_titulaire():
    m = Monde()
    m.voler(admin=ADMIN)
    assert not idf.verifier_identifiants(bloc(m, CERTS[S1], "machine-b"), m.conf, MAINTENANT).laisse
    assert idf.verifier_identifiants(bloc(m, NEUF, "machine-b"), m.conf, MAINTENANT).laisse


def test_le_document_d_un_groupe_ne_leve_pas_une_suspension_de_la_zone():
    m = Monde()
    m.voler(admin=ADMIN)
    recevoir(m, bloc(m, NEUF, "agent-x", suspendus=["agent-y"]), bloc(m, AUTRE, "mobile-x", groupe="machine-d"))
    assert m.etat.identifiants(m.conf, MAINTENANT).suspendu(ZONE, "organisation-a", "agent-y")


def test_un_ancien_titulaire_ne_remplit_pas_la_base():
    m = Monde()
    m.voler(admin=ADMIN)
    for _ in range(3):
        recevoir(m, bloc(m, NEUF, "agent-x"), exclusion(m, NEUF, AUTRE))
    assert not _a_cote(m, "identifiants/") and not _a_cote(m, "revocations/")


def test_une_liste_citee_du_titulaire_reste_definitive():
    m = Monde()
    m.voler(admin=ADMIN)
    cite = exclusion(m, CERTS[PRIMAIRE], AUTRE, mandat=BORNE + 1)
    recevoir(m, cite)
    m.voler([S1], admin=ADMIN, accuse=(SECONDAIRE, CERTS[SECONDAIRE]), gardes=[m.reglages, rv.empreinte_du_corps(cite)])
    recevoir(m, cite)
    assert not m.vivant("souscontroleur-machine-d")
    recevoir(m, exclusion(m, CERTS[PRIMAIRE], mandat=BORNE + 1))
    assert not m.vivant("souscontroleur-machine-d")


def test_le_successeur_en_titre_exclut_un_groupe():
    m = Monde()
    m.voler(admin=ADMIN)
    recevoir(m, exclusion(m, CERTS[PRIMAIRE], groupes=["machine-d"], mandat=BORNE + 1))
    assert m.role("souscontroleur-machine-d") == "groupe_revoque"


def test_le_principal_rendu_garde_et_leve():
    m = Monde()
    m.voler(admin=ADMIN)
    laissee = exclusion(m, CERTS[PRIMAIRE], AUTRE)
    recevoir(m, laissee)
    m.rendre([PRIMAIRE])
    assert not m.vivant("souscontroleur-machine-d")
    levee = exclusion(m, NEUF, listes_levees=[rv.empreinte_du_corps(laissee)], documents_gardes=["cd" * 32])
    lue = rvc.verifier_revocations(levee, m.conf, MAINTENANT)
    assert lue.documents_gardes and lue.listes_levees and not lue.laissee
    recevoir(m, levee)
    assert m.vivant("souscontroleur-machine-d")


def test_deux_secours_ont_chacun_leur_mandat():
    m = Monde()
    recevoir(m, exclusion(m, CERTS[S1], AUTRE, mandat=5, pour_zone=None), exclusion(m, CERTS["admin-organisation-a-2"], CERTS[SECONDAIRE], pour_zone=None))
    assert not m.vivant("souscontroleur-machine-d") and not m.vivant(SECONDAIRE)


# --- une révocation est définitive -------------------------------------------------------------------------------------------------
SIGNATAIRES = {"secours": (CERTS[S1], None), "principal": (CERTS[MAITRE], ZONE), "sous-controleur": (AUTRE, None)}
APPAREILS = [AC.signataire(f"agent-appareil-{n}", groupes=["machine-d"]) for n in "abc"]


def _code(action):
    try:
        action()
    except ErreurFederation as exc:
        return exc.code
    return None


def _coupes(conf, *certs, quand=MAINTENANT):
    return [_code(lambda c=c: conf.verifier(c.cert_pem, "organisation-a", quand)) for c in certs]


@pytest.mark.parametrize("qui", SIGNATAIRES)
def test_une_revocation_est_definitive_dans_tous_les_ordres(qui, tmp_path):
    signataire, zone_ = SIGNATAIRES[qui]
    m, groupe = Monde(), [] if qui == "sous-controleur" else ["machine-c"]
    textes = [exclusion(m, signataire, *vises, pour_zone=zone_, **plus) for vises, plus in (
        (APPAREILS[:1], {}), (APPAREILS[1:2], {"groupes": groupe}), ((), {}), (APPAREILS[2:], {"mandat": 2}))]
    vus = set()
    for n, ordre in enumerate(itertools.permutations(textes)):
        chemin = tmp_path / f"{n}.sqlite"
        etat = Etat(chemin)
        for t in ordre:
            _code(lambda t=t: etat.recevoir_revocations(t, m.locale, MAINTENANT))
        relu = Etat(chemin)                                                     # après un redémarrage
        autre = Etat(tmp_path / f"{n}-autre.sqlite")                            # un membre neuf, servi par celui-ci
        for piece in reversed(list(inventaire(relu, MAINTENANT).values())):
            autre.recevoir_revocations(piece.texte, m.locale, MAINTENANT)
        for e in (relu, autre):
            conf = e.confiance(m.locale, MAINTENANT)
            assert _coupes(conf, *APPAREILS) == ["certificat_revoque"] * 3, ordre
            assert not groupe or _coupes(conf, CERTS[SECONDAIRE]) == ["groupe_revoque"]
        vus.add(tuple(sorted(x[:2] for x in relu.pieces())))
        assert relu.pieces() == autre.pieces()
    assert len(vus) == 1


def test_une_liste_complete_remplace_les_anciennes_et_passe_toujours(monkeypatch):
    monkeypatch.setattr("mqtt_agent_bus.federation.etat.MAX_ANCIENNES", 2)
    m = Monde()
    recevoir(m, *(exclusion(m, CERTS[MAITRE], c) for c in APPAREILS))
    assert len(_a_cote(m, "revocations/")) == 2
    tardive = exclusion(m, CERTS[MAITRE], CERTS[SECONDAIRE])
    assert code_de(lambda: recevoir(m, exclusion(m, CERTS[MAITRE]))) == "trop_de_listes" and len(_a_cote(m, "revocations/")) == 2
    assert _coupes(m.conf, *APPAREILS) == ["certificat_revoque"] * 3
    recevoir(m, exclusion(m, CERTS[MAITRE], *APPAREILS))
    assert not _a_cote(m, "revocations/")
    recevoir(m, tardive)
    assert _coupes(m.conf, *APPAREILS, CERTS[SECONDAIRE]) == ["certificat_revoque"] * 4


def test_une_revocation_dure_plus_que_le_certificat_qui_l_a_signee():
    m, jour = Monde(), timedelta(days=1)
    bref = AC.signataire(S1, duree=MAINTENANT - NAISSANCE + jour)
    recevoir(m, exclusion(m, bref, *APPAREILS, pour_zone=None, groupes=["machine-c"], documents_gardes=["cd" * 32]))
    assert m.conf.listes["organisation-a", S1, None].gardes
    apres = m.etat.confiance(m.locale, MAINTENANT + 2 * jour)
    assert _coupes(apres, *APPAREILS, CERTS[SECONDAIRE], quand=MAINTENANT + 2 * jour) == ["certificat_revoque"] * 3 + ["groupe_revoque"]
    assert not apres.listes["organisation-a", S1, None].gardes                    # garder un document ouvre : cela s'arrête avec le signataire


def test_ce_qu_un_ancien_certificat_a_revoque_tombe_quand_il_est_revoque():
    m = Monde()
    recevoir(m, exclusion(m, CERTS[MAITRE], APPAREILS[0]), exclusion(m, NEUF, APPAREILS[1]))
    assert _coupes(m.conf, *APPAREILS[:2]) == ["certificat_revoque"] * 2
    recevoir(m, exclusion(m, CERTS[S1], CERTS[MAITRE], pour_zone=None))
    assert _coupes(m.conf, *APPAREILS[:2]) == [None, "certificat_revoque"]


def test_les_anciennes_listes_voyagent_avec_leur_zone():
    m = Monde()
    recevoir(m, *(exclusion(m, CERTS[MAITRE], c) for c in APPAREILS[:2]), exclusion(m, CERTS[S1], APPAREILS[2], pour_zone=None), exclusion(m, CERTS[S1], pour_zone=None))
    pieces = inventaire(m.etat, MAINTENANT)
    listes = {x for x in pieces if x.startswith("revocations/")}
    assert len(listes) == 4 and listes <= visibles(pieces, [ZONE], ["organisation-a"], m.conf).keys()
    assert not visibles(pieces, ["zone-z"], ["organisation-z"], m.conf)


@pytest.mark.parametrize("genre", ["secours", "principal", "sous-controleur"])
def test_revoquer_un_certificat_expire_arrete_ses_listes_antidatees(genre):
    """Sa clé retrouvée plus tard peut encore écarter, jamais ouvrir ; le révoquer y met fin."""
    m, jour = Monde(), timedelta(days=1)
    cn, zone_ = {"secours": (S1, None), "principal": (MAITRE, ZONE), "sous-controleur": ("souscontroleur-machine-d", None)}[genre]
    vieux, tard = AC.signataire(cn, duree=MAINTENANT - NAISSANCE + jour), MAINTENANT + 2 * jour
    conf = m.etat.recevoir_revocations(exclusion(m, vieux, APPAREILS[0], pour_zone=zone_), m.locale, tard)
    assert _coupes(conf, APPAREILS[0], quand=tard) == ["certificat_revoque"]
    for juge in ("admin-organisation-a-2", "admin-organisation-a-3"):               # deux secours en valent un
        conf = m.etat.recevoir_revocations(exclusion(m, CERTS[juge], vieux, pour_zone=None), m.locale, tard)
    assert _coupes(conf, APPAREILS[0], quand=tard) == [None]


def test_une_base_de_la_version_precedente_se_relit_sans_perte(tmp_path):
    """Elle ne tenait que la dernière liste de chaque signataire, sous le même nom."""
    m, chemin = Monde(), tmp_path / "e.sqlite"
    brut = exclusion(m, CERTS[MAITRE], APPAREILS[0])
    base = Etat(chemin)._base
    base.execute("INSERT INTO documents (document, mandats, version, empreinte, brut) VALUES (?, ?, ?, ?, ?)",
                 (f"revocations/organisation-a/{MAITRE}/{ZONE}", json.dumps({f"{ZONE}/organisation-a": 1}), json.loads(json.loads(brut)["corps"])["version"], rv.empreinte_du_corps(brut), brut))
    base.execute("INSERT INTO mandats (titulaire, mandat) VALUES (?, 1)", (f"{ZONE}/organisation-a",))
    etat = Etat(chemin)
    assert _coupes(etat.confiance(m.locale, MAINTENANT), APPAREILS[0]) == ["certificat_revoque"]
    assert _coupes(etat.recevoir_revocations(exclusion(m, CERTS[MAITRE], APPAREILS[1]), m.locale, MAINTENANT), *APPAREILS[:2]) == ["certificat_revoque"] * 2


@pytest.mark.parametrize("redit", [True, False])
def test_le_certificat_revoque_d_un_signataire_reste_dans_la_liste_meme_expire(redit):
    """Pourquoi l'outil ne l'enlève jamais : un membre neuf qui ne le verrait pas révoqué accepterait ses listes antidatées."""
    m, jour = Monde(), timedelta(days=1)
    vieux, tard = AC.signataire("souscontroleur-machine-d", duree=MAINTENANT - NAISSANCE + jour), MAINTENANT + 2 * jour
    textes = [exclusion(m, CERTS[S1], *([vieux] if redit else []), pour_zone=None), exclusion(m, vieux, APPAREILS[0], pour_zone=None)]
    for ordre in itertools.permutations(textes):
        etat = Monde().etat
        for t in ordre:
            _code(lambda t=t: etat.recevoir_revocations(t, m.locale, tard))
        assert _coupes(etat.confiance(m.locale, tard), APPAREILS[0], quand=tard) == [None if redit else "certificat_revoque"]


def _une(n, *revoques, qui=MAITRE, mandat=1, **champs):
    return rvc.Revocations("organisation-a", mandat, n, MAINTENANT, revoques, (), ZONE, (f"garde-{n}",), f"e{n}", signataire=qui, **champs)


def _rend(*listes, agit=lambda x: True):
    return {x.empreinte: (sorted(x.revoques), x.documents_gardes, x.ancienne) for x in rvc._acquises(listes, agit)}


def test_ce_qui_s_ajoute_a_la_derniere_liste():
    assert _rend(_une(1, "a", "b"), _une(2, "b")) == {"e2": (["b"], ("garde-2",), False), "e1": (["a"], ("garde-2",), True)}
    assert _rend(_une(9, "a"), _une(1, "b", mandat=2))["e1"] == (["b"], ("garde-1",), False)        # le mandat compte avant la version
    assert _rend(_une(1, "a", laissee=True), _une(2, "b")) == {"e2": (["b"], ("garde-2",), False)}  # le principal rendu n'hérite pas de l'ancien


@pytest.mark.parametrize("deux", [
    [_une(1, "a", qui=PRIMAIRE, laissee=True), _une(2, "b", qui=PRIMAIRE, laissee=True)], [_une(1, "a", tardive=True), _une(2, "b", tardive=True)],
    [_une(1, "a", mandat=2, de_panne=True), _une(2, "b", mandat=3, de_panne=True)], [_une(1, "a"), _une(2, "b")]],
    ids=["laissées", "tardives", "deux relais", "l'une n'agit pas"])
def test_des_listes_qui_ne_se_remplacent_pas(deux):
    une_seule_agit = not (deux[0].laissee or deux[0].tardive or deux[0].de_panne)       # les autres se séparent sans cela
    assert _rend(*deux, agit=lambda x: x.empreinte == "e2" or not une_seule_agit) == {"e1": (["a"], ("garde-1",), False), "e2": (["b"], ("garde-2",), False)}


def _derniere(m):
    (texte,) = [b for d, _, b in m.etat.pieces() if d == f"revocations/organisation-a/{MAITRE}/{ZONE}"]
    return texte


def test_un_mandat_plus_grand_passe_avant_une_version_plus_grande():
    m = Monde()
    recevoir(m, exclusion(m, CERTS[MAITRE], APPAREILS[0], version=9))
    nouvelle = exclusion(m, CERTS[MAITRE], APPAREILS[1], mandat=2, version=1)
    recevoir(m, nouvelle)
    assert _derniere(m) == nouvelle and _coupes(m.conf, *APPAREILS[:2]) == ["certificat_revoque"] * 2


def test_les_listes_en_retard_ont_aussi_une_borne(monkeypatch):
    monkeypatch.setattr("mqtt_agent_bus.federation.etat.MAX_ANCIENNES", 2)
    m = Monde()
    a, b, c, vide = (exclusion(m, CERTS[MAITRE], *x) for x in ([APPAREILS[0]], [APPAREILS[1]], [APPAREILS[2]], []))
    recevoir(m, vide, a, a, b)                                                      # la même deux fois : sans effet
    assert len(_a_cote(m, "revocations/")) == 2
    assert code_de(lambda: recevoir(m, c)) == "trop_de_listes" and len(_a_cote(m, "revocations/")) == 2
    suivante = exclusion(m, CERTS[MAITRE], APPAREILS[0], APPAREILS[2])              # redit a : sa place se libère
    recevoir(m, suivante)
    assert _derniere(m) == suivante and len(_a_cote(m, "revocations/")) == 1
    recevoir(m, exclusion(m, CERTS[MAITRE], APPAREILS[1]))                          # b s'efface, « suivante » passe à côté
    assert len(_a_cote(m, "revocations/")) == 1 and _coupes(m.conf, *APPAREILS) == ["certificat_revoque"] * 3


def test_une_place_liberee_sert_a_la_liste_remplacee(monkeypatch):
    monkeypatch.setattr("mqtt_agent_bus.federation.etat.MAX_ANCIENNES", 1)
    m = Monde()
    recevoir(m, *(exclusion(m, CERTS[MAITRE], x) for x in (APPAREILS[0], APPAREILS[1], APPAREILS[0])))
    assert len(_a_cote(m, "revocations/")) == 1 and _coupes(m.conf, *APPAREILS[:2]) == ["certificat_revoque"] * 2


def test_un_certificat_pas_encore_valide_ne_revoque_rien():
    m, bientot = Monde(), timedelta(minutes=1)
    futur = AC.signataire(S1, debut=MAINTENANT + bientot)
    liste_ = exclusion(m, futur, APPAREILS[0], pour_zone=None, emis=l.ecrire_date(MAINTENANT + bientot))
    assert code_de(lambda: recevoir(m, liste_)) == "certificat_expire"
