"""Un retrait (révocation, blocage) ne tombe pas parce que le rôle change de mains : les textes d'un intérim après le retour du principal, chez de vrais ``Etat``, dans tous les ordres."""
from __future__ import annotations

import itertools
import json
from datetime import timedelta

import pytest
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_gardes import bloques, poser
from test_voler import lire, neuf, renouveler, v, voler  # noqa: F401

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.droits import signer_droits
from mqtt_agent_bus.federation.erreurs import ErreurFederation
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
    from test_voler import attente, declarer, prouver
    crt = v.racine / "g" / "souscontroleur-serveur-g.crt"
    assert declarer(v, "--certificat", crt, "--blocages", "laisser", accuse="serveur-g") == 0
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


