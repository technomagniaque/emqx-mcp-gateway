"""Mémoire durable, altérations systématiques et neutralité du code livré."""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
import random
import re
import sqlite3
import stat
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from federation_outils import Autorite
from test_federation_vecteurs import REGLAGES as REGLAGES_LUS
from test_federation_vecteurs import AVEC_CLES, GROUPE_G, MAINTENANT, TELEPHONES_ATTRIBUES, V, confiance, depot, droits_de

from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import cles_ordres as co
from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import invitation as i
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.adresses import lire_adresse, lire_motif
from mqtt_agent_bus.federation.certificats import Signataire, empreinte, lire_certificat
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.membres import Type, exiger_nom_creable, lire_cn
from mqtt_agent_bus.federation.numeros import Administrateur, Document, Identifiants, Preuve
from mqtt_agent_bus.federation.preuves import empreinte_cle, preuve

RACINE = Path(__file__).parents[1]


def signataire(nom):
    x = V["identites"][nom]
    return Signataire(x["cert_pem"], x["cle_privee_jetable_pem"])


def cas(nom):
    return next(c for c in V["enveloppes"] if c["nom"] == nom)


def verifier(brut, c, conf=None):
    return e.verifier(brut, conf or confiance(), AVEC_CLES, moi=c["moi"], deposant=c["deposant"], maintenant=MAINTENANT)


def code_de(action):
    with pytest.raises(ErreurFederation) as refus:
        action()
    return refus.value.code


def test_anti_rejeu_survit_au_redemarrage(tmp_path):
    c = cas("transit_un_saut")
    message = verifier(c["enveloppe"], c).message
    base = tmp_path / "etat.sqlite"
    etat = Etat(base)
    etat.marquer(message, MAINTENANT)
    etat.fermer()
    assert stat.S_IMODE(base.stat().st_mode) == 0o600
    etat = Etat(base)
    assert code_de(lambda: etat.marquer(message, MAINTENANT)) == "rejeu"


def test_rejeu_impossible_jusqu_a_la_derniere_seconde_acceptee():
    """La mémoire ne doit jamais oublier un message encore acceptable."""
    c = cas("transit_un_saut")
    message = verifier(c["enveloppe"], c).message
    etat = Etat(":memory:")
    etat.marquer(message, MAINTENANT)
    limite = message.expire + e.TOLERANCE_HORLOGE
    e.verifier(c["enveloppe"], confiance(), Identifiants(), moi=c["moi"], deposant=c["deposant"], maintenant=limite)
    assert code_de(lambda: etat.marquer(message, limite)) == "rejeu"


def _droits(version, sujets=("*",), mandat=1, avec="zone-b", qui="controleur_a", auteurs=("*",), groupes=("*",)):
    texte = l.ecrire_json({"v": 1, "zone": "zone-a", "avec": avec, "mandats": {"organisation-a": mandat}, "version": version,
                           "emis": l.ecrire_date(MAINTENANT), "entree": [], "ouvertures": [], "sortie": [
                               {"types": ["agent"], "auteurs": list(auteurs), "groupes": list(groupes), "donnees": True, "ordres": False,
                                "signataires_ordres": [], "sujets": list(sujets), "destinataires": ["*"]}]})
    brut = d.signer_droits(texte, [("organisation-a", signataire(qui))])
    return d.verifier_droits(brut, confiance(), MAINTENANT), brut


def test_droits_jamais_en_arriere(tmp_path):
    etat = Etat(tmp_path / "e.sqlite")
    etat.accepter_droits(*_droits(4))
    etat.accepter_droits(*_droits(4))
    etat.fermer()
    etat = Etat(tmp_path / "e.sqlite")
    assert code_de(lambda: etat.accepter_droits(*_droits(3))) == "document_ancien"
    assert code_de(lambda: etat.accepter_droits(*_droits(4, ["autre"]))) == "document_contradictoire"
    etat.accepter_droits(*_droits(5))
    assert [d.verifier_droits(b, confiance(), MAINTENANT).version for b in etat.documents("droits")] == [5]


def _liste(version, qui="admin_a", mandat=1, revoques=("ab" * 32,), groupes=(), conf=None, gardes=()):
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": mandat, "version": version,
                           "emis": l.ecrire_date(MAINTENANT), "revoques": list(revoques), "groupes": list(groupes),
                           "pour_zone": signataire(qui).cn.removeprefix("controleur-") if "controleur_a" == qui[:12] else None,
                           "documents_gardes": list(gardes)})
    brut = r.signer_revocations(texte, signataire(qui))
    return r.verifier_revocations(brut, conf or confiance(), MAINTENANT), brut


def test_revocations_gardees_au_redemarrage(tmp_path):
    etat = Etat(tmp_path / "e.sqlite")
    etat.accepter_revocations(*_liste(2))
    etat.fermer()
    etat = Etat(tmp_path / "e.sqlite")
    assert code_de(lambda: etat.accepter_revocations(*_liste(1))) == "document_ancien"
    gardee = r.verifier_revocations(etat.documents("revocations")[0], confiance(), MAINTENANT)
    assert gardee.revoques == ("ab" * 32,) and etat.documents("droits") == []


def test_un_ancien_mandat_ne_publie_plus_rien(tmp_path):
    """Barrière contre deux contrôleurs simultanés, même pour un document encore jamais vu."""
    etat = Etat(tmp_path / "e.sqlite")
    etat.accepter_droits(*_droits(9))
    etat.accepter_droits(*_droits(1, mandat=2))              # nouveau mandat : nouvelle suite de versions
    etat.fermer()
    etat = Etat(tmp_path / "e.sqlite")
    assert code_de(lambda: etat.accepter_droits(*_droits(10))) == "mandat_depasse"
    assert code_de(lambda: etat.accepter_droits(*_droits(1, avec="zone-c"))) == "mandat_depasse"
    assert code_de(lambda: etat.accepter_revocations(*_liste(1, "controleur_a"))) == "mandat_depasse"
    assert code_de(lambda: etat.accepter_attribution(*_attribution(1))) == "mandat_depasse"
    # Le secours et un sous-contrôleur n'exercent pas le mandat de la zone : ils révoquent toujours.
    etat.accepter_revocations(*_liste(1, "admin_a"))
    etat.accepter_revocations(*_liste(1, "souscontroleur_g"))
    etat.accepter_revocations(*_liste(1, "controleur_a", mandat=2))
    etat.accepter_attribution(*_attribution(1, mandat=2))
    assert [len(etat.documents(g)) for g in ("droits", "attributions", "revocations")] == [1, 1, 3]


def test_chaque_organisation_d_une_zone_a_son_mandat(tmp_path):
    """Un relais chez l'une ne bloque pas les documents de l'autre."""
    def droits(version, a, b):
        texte = l.ecrire_json({"v": 1, "zone": "zone-ab", "avec": "zone-a", "version": version, "sortie": [], "entree": [], "ouvertures": [],
                               "mandats": {"organisation-a": a, "organisation-b": b}, "emis": l.ecrire_date(MAINTENANT)})
        brut = d.signer_droits(texte, [("organisation-a", signataire("controleur_ab_de_a")),
                                       ("organisation-b", signataire("controleur_ab_de_b"))])
        return d.verifier_droits(brut, confiance(), MAINTENANT), brut
    etat = Etat(tmp_path / "e.sqlite")
    etat.accepter_droits(*droits(5, 2, 1))
    assert code_de(lambda: etat.accepter_droits(*droits(6, 1, 1))) == "mandat_depasse"
    assert code_de(lambda: etat.accepter_droits(*droits(6, 1, 2))) == "mandat_depasse"
    assert code_de(lambda: etat.accepter_droits(*droits(4, 2, 1))) == "document_ancien"
    etat.accepter_droits(*droits(1, 2, 2))
    assert etat._mandat("zone-ab/organisation-b") == 2


def test_un_document_deja_garde_peut_etre_recu_de_nouveau_sous_un_mandat_suivant(tmp_path):
    """Le serveur MQTT redonne les documents retenus à chaque connexion."""
    etat = Etat(tmp_path / "e.sqlite")
    etat.accepter_droits(*(ancien := _droits(3)))
    etat.accepter_droits(*_droits(1, mandat=2, avec="zone-c"))
    etat.accepter_droits(*ancien)
    assert len(etat.documents("droits")) == 2


def test_echec_d_ecriture_ne_laisse_pas_un_mandat_a_moitie(tmp_path):
    etat = Etat(tmp_path / "e.sqlite")
    droits, _ = _droits(1, mandat=7)
    with pytest.raises(sqlite3.Error):
        etat.accepter_droits(droits, None)                   # texte manquant : la seconde écriture échoue
    assert etat._mandat("zone-a/organisation-a") == 0
    etat.accepter_droits(*_droits(1))


def _attribution(version, mandat=1, telephones=("mobile-g",)):
    texte = l.ecrire_json({"v": 1, "zone": "zone-a", "souscontroleur": "organisation-a/serveur-g",
                           "mandats": {"organisation-a": mandat}, "version": version,
                           "emis": l.ecrire_date(MAINTENANT), "telephones": list(telephones), "agents": []})
    brut = at.signer_attribution(texte, [("organisation-a", signataire("controleur_a"))])
    return at.verifier_attribution(brut, confiance(), MAINTENANT), brut


def _marque(nom):
    return confiance().verifier(V["identites"][nom]["cert_pem"], "organisation-a", MAINTENANT).empreinte


def _refus_de(conf, nom):
    try:
        conf.verifier(V["identites"][nom]["cert_pem"], "organisation-a", MAINTENANT)
    except ErreurFederation as exc:
        return exc.code
    return None


def test_la_liste_d_un_signataire_revoque_cesse_aussitot_d_agir():
    """Un sous-contrôleur ou un contrôleur volé coupe des membres honnêtes ; sa révocation les rétablit."""
    _, par_chef = _liste(1, "souscontroleur_g", revoques=[_marque("telephone_g")])
    conf, ecartees = r.appliquer(confiance(), [par_chef], MAINTENANT)
    assert _refus_de(conf, "telephone_g") == "certificat_revoque" and ecartees == {}
    _, par_controleur = _liste(1, "controleur_a", revoques=[_marque("souscontroleur_g"), _marque("serveur_a")])
    conf, ecartees = r.appliquer(confiance(), [par_chef, par_controleur], MAINTENANT)
    assert _refus_de(conf, "telephone_g") is None and _refus_de(conf, "serveur_a") == "certificat_revoque"
    assert {b: x.code for b, x in ecartees.items()} == {par_chef: "certificat_revoque"}
    _, par_secours = _liste(1, "admin_a", revoques=[_marque("controleur_a")])
    conf, ecartees = r.appliquer(confiance(), [par_chef, par_controleur, par_secours], MAINTENANT)
    assert _refus_de(conf, "serveur_a") is None and _refus_de(conf, "controleur_a") == "certificat_revoque"
    assert _refus_de(conf, "telephone_g") == "certificat_revoque" and len(ecartees) == 1


@pytest.mark.parametrize("inverse", [False, True])
def test_deux_controleurs_qui_se_revoquent_restent_revoques(tmp_path, inverse):
    """Même résultat dans les deux ordres d'arrivée et après un redémarrage ; seul le secours tranche."""
    a, b = "controleur_a", "controleur_ab_de_a"
    listes = [_liste(1, a, revoques=[_marque(b), _marque("agent_revoque")])[1],
              _liste(1, b, revoques=[_marque(a), _marque("serveur_a")])[1]]
    etat, locale = Etat(tmp_path / "e.sqlite"), confiance()
    for brut in reversed(listes) if inverse else listes:
        conf = etat.recevoir_revocations(brut, locale, MAINTENANT)
    etat.fermer()
    etat = Etat(tmp_path / "e.sqlite")
    for c in (conf, r.appliquer(locale, etat.documents("revocations"), MAINTENANT)[0]):
        assert {_refus_de(c, x) for x in (a, b, "agent_revoque", "serveur_a")} == {"certificat_revoque"}
    conf = etat.recevoir_revocations(_liste(1, "admin_a", revoques=[_marque(b)])[1], locale, MAINTENANT)
    assert [_refus_de(conf, x) for x in (a, b, "serveur_a")] == [None, "certificat_revoque", None]


def test_liste_d_un_souscontroleur_deja_revoque_refusee(tmp_path):
    etat = Etat(tmp_path / "e.sqlite")
    etat.recevoir_revocations(_liste(1, "controleur_a", revoques=(), groupes=["serveur-g"])[1], confiance(), MAINTENANT)
    par_chef = _liste(1, "souscontroleur_g", revoques=[_marque("telephone_g")])[1]
    assert code_de(lambda: etat.recevoir_revocations(par_chef, confiance(), MAINTENANT)) == "groupe_revoque"
    assert len(etat.documents("revocations")) == 1


def test_les_droits_en_vigueur_survivent_a_un_nouveau_mandat(tmp_path):
    """Le mandat juge un document nouveau, jamais un document déjà accepté : sinon un relais éteindrait la zone au
    redémarrage suivant."""
    etat = Etat(tmp_path / "e.sqlite")
    etat.accepter_droits(*_droits(1))
    etat.recevoir_revocations(_liste(1, "controleur_a", mandat=2)[1], confiance(), MAINTENANT)
    etat.fermer()
    etat = Etat(tmp_path / "e.sqlite")
    [brut] = etat.documents("droits")
    droits = d.verifier_droits(brut, confiance(), MAINTENANT)
    etat.accepter_droits(droits, brut)
    c = cas("transit_un_saut")
    d.autoriser_sortie(replace(droits, confirmes=True), verifier(c["enveloppe"], c))
    assert code_de(lambda: d.autoriser_sortie(droits, verifier(c["enveloppe"], c))) == "droits_non_confirmes"
    assert code_de(lambda: etat.accepter_droits(*_droits(2))) == "mandat_depasse"


def test_origine_non_verifiee_n_appartient_a_aucun_groupe():
    v = replace(verifier(cas("transit_un_saut")["enveloppe"], cas("transit_un_saut")), auteur=None)
    assert code_de(lambda: at.Attributions().controler_auteur(v)) == "origine_non_verifiee"


def test_un_controleur_vole_ne_revoque_pas_le_secours():
    secours = V["identites"]["admin_a"]["cert_pem"]
    marque = Confiance.lire(V["confiances"]["complete"]).verifier(secours, "organisation-a", MAINTENANT).empreinte
    par_controleur = confiance().avec_revocations("organisation-a", "controleur-zone-a", [marque])
    assert par_controleur.verifier(secours, "organisation-a", MAINTENANT).cn == "admin-organisation-a"
    assert _refus_de(confiance().avec_revocations("organisation-a", "admin-organisation-a", [marque]), "admin_a") is None


def _emis(autorite, cn):
    """Certificat émis pour l'essai par une des autorités jetables."""
    return Autorite.relire(*V["autorites_jetables"][autorite].values()).signataire(cn)


APPAREILS = "appareils-organisation-a"
HORS_LIGNE_SEULEMENT = ["controleur-zone-a", "souscontroleur-serveur-g", "connecteur-zone-a", "passerelle-1", "admin-organisation-a",
                        "admin-organisation-a-2", "robot-x"]


@pytest.mark.parametrize("cn", HORS_LIGNE_SEULEMENT)
def test_l_autorite_des_appareils_n_emet_que_des_appareils(cn):
    faux = _emis(APPAREILS, cn)
    assert code_de(lambda: confiance().verifier(faux.cert_pem, "organisation-a", MAINTENANT)) == "autorite_non_permise"


@pytest.mark.parametrize("autorite", [APPAREILS, "organisation-a"])
def test_les_deux_autorites_emettent_des_appareils(autorite):
    for cn in ("agent-serveur-z", "telephone-mobile-z", "telephone-mobile-z-ordres"):
        assert confiance().verifier(_emis(autorite, cn).cert_pem, "organisation-a", MAINTENANT).cn == cn


def test_autorite_des_appareils_volee_ne_signe_aucun_document():
    """Reglages, droits et listes de révocation d'un faux secours ou d'un faux contrôleur."""
    secours, chef = _emis(APPAREILS, "admin-organisation-a-2"), _emis(APPAREILS, "controleur-zone-a")
    reglages = json.loads(REGLAGES["complets"])["corps"]
    droits = json.loads(OUVERTURES["autre_zone"])["corps"]
    for faux in (secours, chef):
        assert code_de(lambda: d.verifier_droits(d.signer_droits(droits, [("organisation-a", faux)]), confiance(), MAINTENANT)) \
            == "autorite_non_permise"
        liste = json.loads(_liste(1, "admin_a")[1])["corps"]
        assert code_de(lambda: r.verifier_revocations(r.signer_revocations(liste, faux), confiance(), MAINTENANT)) \
            == "autorite_non_permise"
    assert code_de(lambda: rg.verifier_reglages(rg.signer_reglages(reglages, [secours]), confiance(), MAINTENANT)) == "autorite_non_permise"


def _marque_ac(nom):
    return empreinte(lire_certificat(V["autorites_jetables"][nom]["cert_pem"]))


@pytest.mark.parametrize("qui, effet", [("admin_a", True), ("controleur_a", True), ("souscontroleur_g", False)])
def test_revoquer_l_autorite_des_appareils(qui, effet):
    """Le secours ou le contrôleur coupe d'un coup tout ce qu'elle a émis, même jamais vu ; un sous-contrôleur, rien."""
    listes = [_liste(1, qui, revoques=[_marque_ac(APPAREILS)])[1]]
    conf = r.appliquer(confiance(), listes, MAINTENANT)[0]
    for cert in (V["identites"]["telephone_g"]["cert_pem"], _emis(APPAREILS, "agent-jamais-vu").cert_pem):
        if effet:
            assert code_de(lambda: conf.verifier(cert, "organisation-a", MAINTENANT)) == "certificat_revoque"
        else:
            conf.verifier(cert, "organisation-a", MAINTENANT)
    conf.verifier(V["identites"]["serveur_a"]["cert_pem"], "organisation-a", MAINTENANT)      # émis hors ligne


@pytest.mark.parametrize("qui", ["admin_a", "controleur_a"])
def test_une_liste_signee_ne_touche_pas_l_autorite_hors_ligne(qui):
    """Sinon, un seul signataire volé couperait toute l'organisation, secours compris."""
    conf = r.appliquer(confiance(), [_liste(1, qui, revoques=[_marque_ac("organisation-a")])[1]], MAINTENANT)[0]
    for nom in ("serveur_a", "controleur_a", "admin_a", "telephone_a"):
        conf.verifier(V["identites"][nom]["cert_pem"], "organisation-a", MAINTENANT)


def test_autorite_des_appareils_revoquee_dans_le_fichier_local():
    conf = confiance("ac_appareils_revoquee")
    assert code_de(lambda: conf.verifier(V["identites"]["telephone_a"]["cert_pem"], "organisation-a", MAINTENANT)) == "certificat_revoque"
    conf.verifier(V["identites"]["serveur_a"]["cert_pem"], "organisation-a", MAINTENANT)


def test_autorite_renouvelee_avec_la_meme_cle_revoquee_quand_meme():
    """La clé volée est la même : révoquer l'un des deux certificats suffit."""
    ancienne = Autorite.relire(*V["autorites_jetables"][APPAREILS].values())
    bis = Autorite("AC jetable appareils organisation-a", cle=ancienne.cle)
    texte = json.loads(V["confiances"]["complete"])
    texte["organisations"]["organisation-a"]["ac_appareils_pem"] += bis.pem
    cert = V["identites"]["telephone_a"]["cert_pem"]
    for marque in (_marque_ac(APPAREILS), empreinte(bis.cert)):
        liste = _liste(1, "admin_a", revoques=[marque])[1]
        for conf in (Confiance.lire(json.dumps({**texte, "certificats_revoques": [marque]})),
                     r.appliquer(Confiance.lire(json.dumps(texte)), [liste], MAINTENANT)[0]):
            assert code_de(lambda: conf.verifier(cert, "organisation-a", MAINTENANT)) == "certificat_revoque"


def _par_ordres(tmp_path, listes):
    """Confiance finale pour chaque ordre d'arrivée, avant et après redémarrage."""
    for n, ordre in enumerate(itertools.permutations(listes)):
        etat = Etat(tmp_path / f"{n}.sqlite")
        for brut in ordre:
            try:
                conf = etat.recevoir_revocations(brut, confiance(), MAINTENANT)
            except ErreurFederation:
                conf = r.appliquer(confiance(), etat.documents("revocations"), MAINTENANT)[0]
        etat.fermer()
        etat = Etat(tmp_path / f"{n}.sqlite")
        yield conf
        yield r.appliquer(confiance(), etat.documents("revocations"), MAINTENANT)[0]


def test_un_secours_vole_n_ecarte_personne_seul(tmp_path):
    """Le n° 3 est volé : il nomme les deux autres et un agent honnête. Les deux autres le révoquent."""
    a, b, c = "admin_a_1", "admin_a_2", "admin_a_3"
    listes = [_liste(1, a, revoques=[_marque(c)])[1], _liste(1, b, revoques=[_marque(c)])[1],
              _liste(1, c, revoques=[_marque(a), _marque(b), _marque("serveur_a")])[1]]
    for conf in _par_ordres(tmp_path, listes):
        assert [_refus_de(conf, x) for x in (a, b, c, "serveur_a")] == [None, None, "certificat_revoque", None]
    seul = r.appliquer(confiance(), listes[1:], MAINTENANT)[0]      # une seule voix contre lui : il agit encore
    assert [_refus_de(seul, x) for x in (b, c, "serveur_a")] == [None, None, "certificat_revoque"]


def test_le_secours_sans_numero_compte_comme_un_autre(tmp_path):
    listes = [_liste(1, q, revoques=[_marque("admin_a_1")])[1] for q in ("admin_a", "admin_a_2")]
    for conf in _par_ordres(tmp_path, listes):
        assert _refus_de(conf, "admin_a_1") == "certificat_revoque"


def test_secours_croises_meme_resultat_dans_tous_les_ordres(tmp_path):
    """1 et 3 nomment 2 ; 1 et 2 nomment 3 : jugés ensemble, 2 et 3 sont révoqués et 1 reste."""
    listes = [_liste(1, "admin_a_1", revoques=[_marque("admin_a_2"), _marque("admin_a_3")])[1],
              _liste(1, "admin_a_2", revoques=[_marque("admin_a_3"), _marque("serveur_a")])[1],
              _liste(1, "admin_a_3", revoques=[_marque("admin_a_2"), _marque("agent_revoque")])[1]]
    for conf in _par_ordres(tmp_path, listes):
        assert [_refus_de(conf, x) for x in ("admin_a_1", "admin_a_2", "admin_a_3", "serveur_a", "agent_revoque")] == [
            None, "certificat_revoque", "certificat_revoque", None, None]


def test_deux_noms_pas_deux_certificats():
    """Une même clé de secours, avec deux certificats ou deux listes, ne fait toujours qu'une voix."""
    marque = _marque("admin_a_2")
    conf = confiance().avec_revocations("organisation-a", "admin-organisation-a-1", [marque])
    conf = conf.avec_revocations("organisation-a", "admin-organisation-a-1", [marque], pour_zone="zone-a")
    assert _refus_de(conf, "admin_a_2") is None
    conf = conf.avec_revocations("organisation-a", "controleur-zone-a", [marque], pour_zone="zone-a")
    assert _refus_de(conf, "admin_a_2") is None


# --- principal volé, documents gardés --------------------------------------------------------------
def _secours_garde(*gardes, qui="admin_a", version=1):
    return _liste(version, qui, revoques=[_marque("controleur_a")], gardes=gardes)[1]


@pytest.mark.parametrize("secours_d_abord", [False, True])
def test_principal_vole_documents_honnetes_gardes(tmp_path, secours_d_abord):
    """Un seul texte révoque le principal et garde ses documents : aucun moment sans droits, même au redémarrage."""
    (droits, bon), (attribution, liste_g) = _droits(3), _attribution(1)
    revocation, brut_revocation = _liste(1, "controleur_a", revoques=[_marque("agent_revoque")])
    secours = _secours_garde(droits.empreinte, attribution.empreinte, revocation.empreinte)
    etat = Etat(tmp_path / "e.sqlite")
    conf = etat.recevoir_revocations(secours, confiance(), MAINTENANT) if secours_d_abord else confiance()
    etat.recevoir_droits(bon, conf, MAINTENANT)
    etat.recevoir_attribution(liste_g, conf, MAINTENANT)
    conf = etat.recevoir_revocations(brut_revocation, confiance(), MAINTENANT)
    if not secours_d_abord:
        conf = etat.recevoir_revocations(secours, confiance(), MAINTENANT)
    etat.fermer()
    etat = Etat(tmp_path / "e.sqlite")
    relue = r.appliquer(confiance(), etat.documents("revocations"), MAINTENANT)[0]
    for c in (conf, relue):
        assert d.verifier_droits(etat.documents("droits")[0], c, MAINTENANT).garde
        assert at.verifier_attribution(etat.documents("attributions")[0], c, MAINTENANT).garde
        # Sa liste d'avant le vol agit encore : un appareil volé qu'il avait révoqué ne revient pas.
        assert _refus_de(c, "agent_revoque") == _refus_de(c, "controleur_a") == "certificat_revoque"
        assert code_de(lambda: etat.recevoir_droits(_droits(4)[1], c, MAINTENANT)) == "certificat_revoque"


def test_document_du_voleur_remplace_par_le_document_garde(tmp_path):
    """Le voleur a publié plus haut, en version et en mandat : le document gardé reprend sa place, une seule fois."""
    etat, (droits, bon) = Etat(tmp_path / "e.sqlite"), _droits(3)
    etat.recevoir_droits(bon, confiance(), MAINTENANT)
    etat.recevoir_droits(_droits(9, ["vol"], mandat=5)[1], confiance(), MAINTENANT)
    assert code_de(lambda: etat.recevoir_droits(bon, confiance(), MAINTENANT)) == "mandat_depasse"
    conf = etat.recevoir_revocations(_secours_garde(droits.empreinte), confiance(), MAINTENANT)
    assert etat.recevoir_droits(bon, conf, MAINTENANT).version == 3
    assert etat.documents("droits") == [bon] and etat._mandat("zone-a/organisation-a") == 5
    # Un document neuf, signé par une clé saine, n'est pas délogé par le document gardé qu'on rejouerait.
    neuf = _droits(1, mandat=6, qui="admin_a")[1]
    etat.recevoir_droits(neuf, conf, MAINTENANT)
    assert code_de(lambda: etat.recevoir_droits(bon, conf, MAINTENANT)) == "mandat_depasse"
    assert etat.documents("droits") == [neuf]


def test_liste_du_voleur_remplacee_par_la_liste_gardee(tmp_path):
    """Une liste vide ne rouvre rien, et la liste gardée par le secours reprend sa place."""
    etat = Etat(tmp_path / "e.sqlite")
    bonne, brut = _liste(1, "controleur_a", revoques=[_marque("agent_revoque")])
    etat.recevoir_revocations(brut, confiance(), MAINTENANT)
    conf = etat.recevoir_revocations(_liste(2, "controleur_a", revoques=())[1], confiance(), MAINTENANT)
    assert _refus_de(conf, "agent_revoque") == "certificat_revoque"
    etat.recevoir_revocations(_secours_garde(bonne.empreinte), confiance(), MAINTENANT)
    conf = etat.recevoir_revocations(brut, confiance(), MAINTENANT)
    assert _refus_de(conf, "agent_revoque") == "certificat_revoque"
    assert brut in etat.documents("revocations") and not any("ancienne" in x[0] for x in etat.pieces())


def test_garde_seulement_si_tous_les_secours_le_disent(tmp_path):
    droits, brut = _droits(3)
    un, deux = _secours_garde(droits.empreinte, qui="admin_a_1"), _secours_garde(qui="admin_a_2")
    for conf in _par_ordres(tmp_path, [un, deux]):
        assert code_de(lambda: d.verifier_droits(brut, conf, MAINTENANT)) == "certificat_revoque"
    accord = _secours_garde(droits.empreinte, qui="admin_a_2", version=2)
    assert d.verifier_droits(brut, r.appliquer(confiance(), [un, accord], MAINTENANT)[0], MAINTENANT).garde


def test_document_garde_reste_soumis_a_tout_le_reste():
    droits, brut = _droits(3)
    conf = r.appliquer(confiance(), [_secours_garde(droits.empreinte)], MAINTENANT)[0]
    assert code_de(lambda: d.verifier_droits(brut, conf, MAINTENANT + timedelta(days=800))) == "certificat_expire"
    objet = json.loads(brut)
    objet["signatures"][0]["sig"] = json.loads(_droits(4)[1])["signatures"][0]["sig"]
    assert code_de(lambda: d.verifier_droits(json.dumps(objet), conf, MAINTENANT)) == "signature_invalide"
    # Le fichier de confiance local prime sur le secours.
    locale = Confiance.lire(json.dumps({**json.loads(V["confiances"]["complete"]),
                                       "certificats_revoques": [_marque("controleur_a")]}))
    conf = r.appliquer(locale, [_secours_garde(droits.empreinte)], MAINTENANT)[0]
    assert code_de(lambda: d.verifier_droits(brut, conf, MAINTENANT)) == "certificat_revoque"


# --- identifiants : mémoire durable -----------------------------------------------------------------
PREUVES = {x["nom"]: x["preuve"] for x in V["preuves"]}
REGLAGES = {x["nom"]: x["document"] for x in V["reglages"]}
NOMINATIONS = {x["nom"]: x["document"] for x in V["nominations"]}
G_ = "organisation-a/serveur-g"


def _identifiants(version, brules=(), preuves=(), suspendus=(), qui="controleur_a", groupe=None, mandat=1):
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": groupe, "mandat": mandat,
                           "version": version, "emis": l.ecrire_date(MAINTENANT), "brules": dict(brules),
                           "preuves": [PREUVES[p] for p in preuves], "suspendus": list(suspendus)})
    brut = idf.signer_identifiants(texte, signataire(qui))
    return idf.verifier_identifiants(brut, confiance(), MAINTENANT), brut


def _reglages(version, *qui, administrateurs=None, decisions=(), base="complets", seuil=1, accords=()):
    corps = {**json.loads(json.loads(REGLAGES[base])["corps"]), "version": version, "decisions": list(decisions), "seuil": seuil}
    if administrateurs is not None:
        corps["administrateurs"] = administrateurs
    texte = l.ecrire_json(corps)
    return rg.signer_reglages(texte, [signataire(q) for q in qui or ("admin_a",)], [
        (lire_certificat(s.cert_pem).public_key(), s.signer(rg.octets_accord(texte))) for s in map(signataire, accords)])


class Memoire:
    """État durable d'une passerelle, qui redémarre à chaque demande."""

    def __init__(self, chemin, conf=None):
        self.chemin, self.conf = chemin, conf or confiance()

    def _avec(self, action):
        etat = Etat(self.chemin)
        try:
            return action(etat)
        finally:
            etat.fermer()

    def identifiants(self, *a, **k):
        return self._avec(lambda e: e.recevoir_identifiants(_identifiants(*a, **k)[1], self.conf, MAINTENANT))

    def reglages(self, *a, **k):
        return self._avec(lambda e: e.recevoir_reglages(_reglages(*a, **k), self.conf, MAINTENANT))

    def nominations(self, nom, version=1, qui="controleur_a"):
        corps = {**json.loads(json.loads(NOMINATIONS[nom])["corps"]), "version": version}
        brut = nm.signer_nominations(l.ecrire_json(corps), signataire(qui))
        return self._avec(lambda e: e.recevoir_nominations(brut, self.conf, MAINTENANT))

    def revoquer(self, liste):
        self.conf = self._avec(lambda e: e.recevoir_revocations(liste, confiance(), MAINTENANT))

    def numero(self, machine="mobile-g", groupe=G_):
        return self._avec(lambda e: e.identifiants(self.conf, MAINTENANT)).numero("zone-a", groupe, machine)


@pytest.fixture
def memoire(tmp_path):
    return Memoire(tmp_path / "e.sqlite")


def test_un_blocage_ne_s_oublie_pas(memoire):
    memoire.identifiants(1, {"mobile-g": 2})
    for brules in ({}, {"mobile-g": 1}, {"autre": 2}):
        assert code_de(lambda: memoire.identifiants(2, brules, ["vol_leve"])) == "identifiant_oublie"
        assert code_de(lambda: memoire.identifiants(1, brules, mandat=2, qui="admin_a")) == "identifiant_oublie"
    memoire.identifiants(2, {"mobile-g": 3})
    assert memoire.numero() is None


def test_suspension_reversible_et_groupe_separe(memoire):
    def recevoir(*a, **k):
        return memoire.identifiants(*a, **k).suspendu("zone-a", G_, "mobile-g")
    chef = {"qui": "souscontroleur_g", "groupe": "serveur-g"}
    assert recevoir(1, suspendus=["mobile-g"]) and recevoir(1, **chef)       # il ne réactive pas ce que le principal suspend
    assert not recevoir(2)
    assert recevoir(2, suspendus=["mobile-g"], **chef) and not recevoir(3, **chef)


@pytest.mark.parametrize("reglages_d_abord", [True, False])
def test_preuve_et_reglages_dans_les_deux_ordres(memoire, reglages_d_abord):
    actions = [lambda: memoire.reglages(1), lambda: memoire.identifiants(1, {"mobile-g": 1}, ["remplacement"])]
    actions[not reglages_d_abord]()
    assert memoire.numero() == (1 if reglages_d_abord else None)
    actions[reglages_d_abord]()
    assert memoire.numero() == 2


@pytest.mark.parametrize("perte", ["bloque", "suspendu", "retire", "genre_refuse"])
def test_administrateur_perdu(memoire, perte):
    """Ce qu'il a déjà autorisé tient, même après un redémarrage ; plus rien de neuf n'est accepté de sa clé."""
    memoire.reglages(1)
    memoire.identifiants(1, {"mobile-g": 1}, ["remplacement"])
    brules, suspendus = {"mobile-g": 1}, []
    if perte == "bloque":
        brules["mobile-a"] = 1
    elif perte == "suspendu":
        suspendus = ["mobile-a"]
    elif perte == "retire":
        memoire.reglages(2, administrateurs={})
    else:
        corps = {**json.loads(json.loads(REGLAGES["cles_seulement"])["corps"]), "version": 2}
        memoire._avec(lambda e: e.recevoir_reglages(rg.signer_reglages(l.ecrire_json(corps), [signataire("admin_a")]),
                                                    memoire.conf, MAINTENANT))
    memoire.identifiants(2, brules, ["remplacement"], suspendus)
    assert memoire.numero() == 2
    memoire.identifiants(3, {**brules, "mobile-g": 2}, ["remplacement", "deuxieme_remplacement"], suspendus)
    assert memoire.numero() is None                                # preuve jamais vue avant, et l'ancienne ne vaut plus
    empreinte = hashlib.sha256(PREUVES["deuxieme_remplacement"]["texte"].encode()).hexdigest()
    memoire.reglages(5, decisions=[empreinte], administrateurs={})
    assert memoire.numero() == 3                                   # le secours la reprend à son compte


def _yubikey(nom="mobile_g_remplace_par_yubikey"):
    return json.loads(json.loads(next(x["document"] for x in V["identifiants"] if x["nom"] == nom))["corps"])["preuves"]


def test_preuve_d_un_responsable_perdu_garde_sa_portee(memoire, monkeypatch):
    """Son sous-contrôleur la fait admettre dans son groupe ; après sa perte, la recopier pour toute la zone ne l'étend pas."""
    monkeypatch.setitem(PREUVES, "du_responsable", _yubikey("serveur_a_remplace_par_yubikey")[0])
    memoire.reglages(1, base="responsable_du_groupe_g")
    memoire.identifiants(1, {"serveur-a": 1}, ["du_responsable"], qui="souscontroleur_g", groupe="serveur-g")
    assert memoire.numero("serveur-a") == 2 and memoire.numero("serveur-a", "organisation-a/principal") == 1
    memoire.reglages(2, administrateurs={})
    memoire.identifiants(1, {"serveur-a": 1}, ["du_responsable"])
    assert memoire.numero("serveur-a") == 2 and memoire.numero("serveur-a", "organisation-a/principal") is None


def test_nomination_a_deux_dans_la_duree(memoire, monkeypatch):
    monkeypatch.setitem(PREUVES, "du_nomme", _yubikey()[0])
    memoire.nominations("cle_c")
    memoire.identifiants(1, {"mobile-g": 1}, ["du_nomme"])
    assert memoire.numero() is None                                # réglages encore inconnus
    memoire.reglages(1, base="nomination_a_deux")
    assert memoire.numero() == 2
    # L'administrateur qui l'a accepté est perdu : le nommé reste, même pour une preuve jamais vue.
    memoire.identifiants(2, {"mobile-g": 1, "mobile-a": 1}, ["du_nomme"])
    memoire.nominations("cle_c", 2)
    assert memoire.numero() == 2
    lieu = ("organisation-a", "zone-a")
    assert len(memoire._avec(lambda e: e.identifiants(memoire.conf, MAINTENANT))._cles[lieu]) == 1
    memoire.nominations("vide", 3)
    assert memoire._avec(lambda e: e.identifiants(memoire.conf, MAINTENANT))._cles[lieu] == {}


def test_nomme_perdu_avec_le_controleur_qui_a_signe(memoire):
    """Contrôleur et administrateur volés ensemble nomment un complice : révoquer le contrôleur le retire."""
    lieu = ("organisation-a", "zone-a")
    memoire.reglages(1, base="nomination_a_deux")
    assert len(memoire.nominations("cle_c")._cles[lieu]) == 2
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1])
    assert len(memoire._avec(lambda e: e.identifiants(memoire.conf, MAINTENANT))._cles[lieu]) == 1
    assert code_de(lambda: memoire.nominations("cle_c", 2)) == "certificat_revoque"
    assert len(memoire.nominations("cle_c", 2, "admin_a")._cles[lieu]) == 2


def test_nomination_jamais_vue_apres_la_perte_de_l_administrateur(memoire):
    memoire.reglages(1, base="nomination_a_deux")
    memoire.identifiants(1, {"mobile-a": 1})
    assert memoire.nominations("cle_c")._cles["organisation-a", "zone-a"] == {}


def test_nominations_jamais_en_arriere(memoire):
    memoire.nominations("cle_c", 3)
    assert code_de(lambda: memoire.nominations("cle_c", 2)) == "document_ancien"
    assert code_de(lambda: memoire.nominations("vide", 3)) == "document_contradictoire"


def test_retour_au_reglage_du_secours_retire_les_nommes(memoire):
    lieu = ("organisation-a", "zone-a")
    memoire.reglages(1, base="nomination_a_deux")
    memoire.nominations("cle_c")
    assert len(memoire.reglages(2, base="nomination_par_le_secours")._cles[lieu]) == 1


OUVERTURES = {x["nom"]: x["document"] for x in V["ouvertures"]}


def _ouverts(memoire, version, *accords, qui="controleur_a"):
    """Reçoit un document à une règle vers zone-b, puis redémarre : la règle compte-t-elle ?"""
    corps = json.loads(json.loads(OUVERTURES["autre_zone"])["corps"])
    corps |= {"version": version, "ouvertures": [corps["ouvertures"][0] for _ in accords]}
    brut = d.signer_droits(l.ecrire_json(corps), [("organisation-a", signataire(qui))])
    recu = memoire._avec(lambda e: e.recevoir_droits(brut, memoire.conf, MAINTENANT))
    [relu] = memoire._avec(lambda e: e.droits(memoire.conf, MAINTENANT))
    assert recu == relu and recu.confirmes
    return bool(relu.sortie)


def _encore_ouverts(memoire):
    return [bool(x.sortie) for x in memoire._avec(lambda e: e.droits(memoire.conf, MAINTENANT))]


def test_droit_ouvert_dans_les_deux_ordres(memoire):
    assert not _ouverts(memoire, 1, "accord")                      # aucun administrateur encore connu
    memoire.reglages(1)
    assert _encore_ouverts(memoire) == [True]
    assert not _ouverts(memoire, 2)                                # le contrôleur recopie la règle sans l'accord


def _accord(emis=-7200, par="telephone_a_ordres"):
    """Accord pour la même règle, donné à une autre date."""
    ancien = json.loads(json.loads(json.loads(OUVERTURES["autre_zone"])["corps"])["ouvertures"][0]["texte"])
    texte = l.ecrire_json({**ancien, "emis": l.ecrire_date(MAINTENANT + timedelta(seconds=emis))})
    s = signataire(par)
    return preuve(texte, lire_certificat(s.cert_pem).public_key(), s.signer(d.octets_ouverture(texte)))


def _publier(memoire, version, *accords, qui="controleur_a", mandat=1):
    """Comme ``_ouverts``, avec les accords donnés ; rend aussi le texte publié."""
    corps = json.loads(json.loads(OUVERTURES["autre_zone"])["corps"])
    corps |= {"version": version, "ouvertures": list(accords), "mandats": {"organisation-a": mandat}}
    brut = d.signer_droits(l.ecrire_json(corps), [("organisation-a", signataire(qui))])
    memoire._avec(lambda e: e.recevoir_droits(brut, memoire.conf, MAINTENANT))
    return brut


def test_accord_retire_par_omission(memoire):
    """Un contrôleur volé ne remet pas une règle retirée ; un nouvel accord, si."""
    memoire.reglages(1)
    ancien, nouveau = _accord(), _accord(-3601)
    _publier(memoire, 1, ancien)
    assert _encore_ouverts(memoire) == [True]
    _publier(memoire, 2)
    for version, qui in ((3, "controleur_a"), (4, "admin_a")):     # le secours non plus : l'accord est mort, pas la règle
        _publier(memoire, version, ancien, qui=qui)
        assert _encore_ouverts(memoire) == [False]
    _publier(memoire, 5, ancien, nouveau)
    assert _encore_ouverts(memoire) == [True]


def test_accord_retire_avant_les_reglages(memoire):
    _publier(memoire, 1, _accord())
    _publier(memoire, 2)
    _publier(memoire, 3, _accord())
    memoire.reglages(1)
    assert _encore_ouverts(memoire) == [False]                     # resigner le même texte ne donne pas un nouvel accord


@pytest.mark.parametrize("revocation_d_abord", [True, False])
def test_retraits_d_un_controleur_revoque_annules(memoire, revocation_d_abord):
    """Le voleur omet un accord honnête : révoqué, il n'a rien tué, quel que soit l'ordre d'arrivée."""
    memoire.reglages(1)
    accord, liste = _accord(), _liste(1, "admin_a", revoques=[_marque("controleur_a")])[1]
    _publier(memoire, 1, accord)
    _publier(memoire, 2)
    actions = [lambda: memoire.revoquer(liste), lambda: _publier(memoire, 3, accord, qui="admin_a")]
    actions[not revocation_d_abord]()
    if not revocation_d_abord:
        assert _encore_ouverts(memoire) == [False]
    actions[revocation_d_abord]()
    assert _encore_ouverts(memoire) == [True]


def test_le_signataire_suivant_reprend_les_retraits(memoire):
    """Rien à faire dans l'outil : son premier document redit tous les retraits, même anciens."""
    memoire.reglages(1)
    accord = _accord()
    _publier(memoire, 1, accord)
    _publier(memoire, 2)
    _publier(memoire, 3, qui="admin_a")
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1])
    _publier(memoire, 4, accord, qui="admin_a")
    assert _encore_ouverts(memoire) == [False]


def test_retraits_d_un_document_garde(memoire):
    memoire.reglages(1)
    accord = _accord()
    _publier(memoire, 1, accord)
    honnete = _publier(memoire, 2)
    _publier(memoire, 3, accord)
    empreinte = d.verifier_droits(honnete, memoire.conf, MAINTENANT).empreinte
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")], gardes=[empreinte])[1])
    _publier(memoire, 4, accord, qui="admin_a")
    assert _encore_ouverts(memoire) == [False]


def test_retrait_apres_l_expiration_du_signataire(memoire):
    """Une expiration n'est pas une révocation."""
    memoire.reglages(1)
    accord = _accord()
    _publier(memoire, 1, accord)
    _publier(memoire, 2)
    plus_tard = MAINTENANT + timedelta(days=900)
    assert memoire._avec(lambda e: e.accords_morts(memoire.conf, plus_tard)) == {hashlib.sha256(accord["texte"].encode()).hexdigest()}


def test_passerelle_qui_n_a_jamais_vu_l_accord(memoire):
    """Limite écrite au contrat."""
    memoire.reglages(1)
    _publier(memoire, 2)
    _publier(memoire, 3, _accord())
    assert _encore_ouverts(memoire) == [True]


def test_nombre_d_accords_retenus_borne(memoire, monkeypatch):
    """Un contrôleur volé ne remplit pas le disque, et n'empêche plus rien une fois révoqué. Retirer marche toujours."""
    monkeypatch.setattr("mqtt_agent_bus.federation.etat.MAX_ACCORDS", 3)
    memoire.reglages(1)
    _publier(memoire, 1, *(_accord(-n) for n in (4000, 4001, 4002)))
    assert code_de(lambda: _publier(memoire, 2, _accord(-4003))) == "trop_d_accords"
    _publier(memoire, 2)
    assert code_de(lambda: _publier(memoire, 3, _accord(-4003))) == "trop_d_accords"
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1])
    _publier(memoire, 3, _accord(-4003), qui="admin_a")
    assert _encore_ouverts(memoire) == [True]


@pytest.mark.parametrize("suite", ["garde", "secours", "nouveau_controleur", "sans_lui"])
@pytest.mark.parametrize("revocation_d_abord", [True, False])
def test_signatures_d_un_nomme_tombent_avec_sa_nomination(memoire, monkeypatch, suite, revocation_d_abord):
    """Complice nommé par un contrôleur et un administrateur volés : révoquer le contrôleur retire aussi ce qu'il a signé."""
    monkeypatch.setitem(PREUVES, "du_nomme", _yubikey()[0])
    memoire.reglages(1, base="nomination_a_deux")
    memoire.nominations("cle_c")
    memoire.identifiants(1, {"mobile-g": 1}, ["du_nomme"])
    memoire.nominations("cle_c_nommee_par_un_nomme", 2)            # mobile-z, puis un accord de sa main
    accord = _accord(par="telephone_g_ordres")
    _publier(memoire, 1, accord)
    assert _encore_ouverts(memoire) == [True] and memoire.numero() == 2   # sorti du document, un nommé garde ses preuves
    empreinte = nm.verifier_nominations(memoire._avec(lambda e: e.documents("nominations"))[0], memoire.conf, MAINTENANT).empreinte
    liste = _liste(1, "admin_a", revoques=[_marque("controleur_a")], gardes=[empreinte] if suite == "garde" else [])[1]
    actions = [lambda: memoire.revoquer(liste), lambda: (_publier(memoire, 2, accord, qui="admin_a"),
                                                         memoire.identifiants(2, {"mobile-g": 1}, ["du_nomme"], qui="admin_a"))]
    for action in actions if revocation_d_abord else actions[::-1]:
        action()
    # Le document gardé porte aussi la nomination de cle-c, au même texte, déjà admise.
    assert (_encore_ouverts(memoire), memoire.numero()) == (([True], 2) if suite == "garde" else ([False], None))
    if suite != "garde":
        nom = "vide" if suite == "sans_lui" else "cle_c_nommee_par_un_nomme"
        qui = "controleur_a_suivant" if suite == "nouveau_controleur" else "admin_a"
        neuf = Autorite.relire(*V["autorites_jetables"]["organisation-a"].values()).signataire("controleur-zone-a")
        monkeypatch.setitem(V["identites"], "controleur_a_suivant", {
            "organisation": "organisation-a", "cn": neuf.cn, "cert_pem": neuf.cert_pem, "cle_privee_jetable_pem": neuf.cle_pem})
        memoire.nominations(nom, 3, qui)
        assert (_encore_ouverts(memoire), memoire.numero()) == (([False], None) if suite == "sans_lui" else ([True], 2))
        # Le nommé repris puis perdu : ses signatures restent, comme celles de tout administrateur.
        memoire.identifiants(3, {"mobile-g": 1, "mobile-z": 1}, qui="admin_a")
        assert _encore_ouverts(memoire) == [suite != "sans_lui"]


def test_nomination_reprise_alors_que_le_nomme_est_bloque(memoire, monkeypatch):
    """Ses anciennes preuves comptent dès la réception, sans attendre un redémarrage."""
    monkeypatch.setitem(PREUVES, "du_nomme", _yubikey()[0])
    memoire.reglages(1, base="nomination_a_deux")
    memoire.nominations("cle_c")
    memoire.identifiants(1, {"mobile-g": 1}, ["du_nomme"])
    memoire.identifiants(2, {"mobile-g": 1, "cle-c": 1}, ["du_nomme"], qui="admin_a")
    assert memoire.numero() == 2
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1])
    assert memoire.numero() is None
    assert memoire.nominations("cle_c", 2, "admin_a").numero("zone-a", "organisation-a/serveur-g", "mobile-g") == 2


# --- clé d'ordres d'un téléphone -----------------------------------------------------------------------
CLES = {c["nom"]: c["document"] for c in V["cles_ordres"]}
ORDRES = {c["nom"]: c for c in V["enveloppes"] if c["nom"].startswith("depot_ordre_a_son_") and c["attendu"]["valide"]}
ORDRE_A, ORDRE_G = ORDRES["depot_ordre_a_son_controleur"]["enveloppe"], ORDRES["depot_ordre_a_son_souscontroleur"]["enveloppe"]


def _cles(*noms, attribues=TELEPHONES_ATTRIBUES):
    return Identifiants(reglages=REGLAGES_LUS, cles_ordres=[co.verifier_cles_ordres(CLES[n], confiance(), MAINTENANT) for n in noms],
                        telephones_attribues=attribues)


def _resigner(brut, groupe):
    """Même ordre, signé par une clé neuve que l'autorité des appareils certifie au même nom."""
    env = json.loads(brut)
    cn = lire_certificat(env["signature"]["cert_pem"]).subject.rfc4514_string().split("CN=")[1].split(",")[0]
    appareils = V["autorites_jetables"]["appareils-organisation-a"]
    faux = Autorite.relire(*appareils.values()).signataire(cn, groupes=[groupe])
    env["signature"] = {"cert_pem": faux.cert_pem, "sig": base64.b64encode(faux.signer(e.octets_message(env["corps"]))).decode()}
    return l.ecrire_json(env)


@pytest.mark.parametrize("brut,groupe", [(ORDRE_A, "principal"), (ORDRE_G, "serveur-g")], ids=["controleur", "souscontroleur"])
def test_ordre_signe_par_une_cle_inconnue(brut, groupe):
    depot(brut, confiance())
    assert code_de(lambda: depot(_resigner(brut, groupe), confiance())) == "cle_ordres_inconnue"
    assert code_de(lambda: depot(brut, confiance(), Identifiants())) == "cle_ordres_inconnue"      # aucun document


@pytest.mark.parametrize("brut,noms,permis", [
    (ORDRE_A, ["ancienne_cle"], False), (ORDRE_A, ["vide"], False), (ORDRE_A, ["zone_ab"], False), (ORDRE_A, ["groupe_g"], False),
    (ORDRE_A, ["zone_a_par_le_secours"], True), (ORDRE_G, ["zone_a"], False), (ORDRE_G, ["zone_a_par_le_secours"], True),
    (ORDRE_G, ["zone_a", "groupe_g"], True), (ORDRE_G, ["nom_d_un_remplacant"], False),
    (ORDRE_G, ["groupe_g_autre_cle_par_le_controleur", "groupe_g"], False)])        # celle du contrôleur l'emporte
def test_quel_document_compte(brut, noms, permis):
    for ordre in (noms, noms[::-1]):
        if permis:
            depot(brut, confiance(), _cles(*ordre))
        else:
            assert code_de(lambda: depot(brut, confiance(), _cles(*ordre))) == "cle_ordres_inconnue"


def test_souscontroleur_ne_nomme_que_dans_son_groupe():
    corps = {**json.loads(json.loads(CLES["groupe_g"])["corps"]), "cles": json.loads(json.loads(CLES["zone_a"])["corps"])["cles"]}
    corps["cles"] = {m: {**x, "accords": []} for m, x in corps["cles"].items()}
    document = co.verifier_cles_ordres(co.signer_cles_ordres(l.ecrire_json(corps), signataire("souscontroleur_g")), confiance(), MAINTENANT)
    assert code_de(lambda: depot(ORDRE_A, confiance(), Identifiants(reglages=REGLAGES_LUS,
        cles_ordres=[document], telephones_attribues=[("zone-a", "organisation-a/serveur-g", "mobile-a")]))) == "cle_ordres_inconnue"


def test_souscontroleur_ne_compte_que_pour_sa_liste():
    for attribues in ((), [("zone-a", "organisation-a/serveur-h", "mobile-g")], [("zone-ab", "organisation-a/serveur-g", "mobile-g")]):
        assert code_de(lambda: depot(ORDRE_G, confiance(), _cles("groupe_g", attribues=attribues))) == "cle_ordres_inconnue"
    depot(ORDRE_G, confiance(), _cles("zone_a_par_le_secours", attribues=()))        # le contrôleur n'en dépend pas


def test_nombre_de_telephones(monkeypatch):
    monkeypatch.setattr(co, "MAX_TELEPHONES", 1)
    co.verifier_cles_ordres(CLES["zone_a"], confiance(), MAINTENANT)
    assert code_de(lambda: co.verifier_cles_ordres(CLES["zone_a_par_le_secours"], confiance(), MAINTENANT)) == "champ_invalide"


def test_desaccord_signale():
    def desaccords(*noms, **k):
        return _cles(*noms, **k).desaccords_de_cles()
    lui = ("organisation-a", "zone-a", "mobile-g", "controleur-zone-a", "souscontroleur-serveur-g")
    assert desaccords("groupe_g_autre_cle_par_le_controleur", "groupe_g") == [lui]
    assert desaccords("groupe_g", "zone_a_par_le_secours") == desaccords("groupe_g", "zone_a") == []
    assert desaccords("groupe_g_autre_cle_par_le_controleur", "groupe_g", attribues=()) == []      # document ignoré


def test_souscontroleur_reinscrit_un_telephone_que_le_controleur_nomme_encore(memoire):
    def recevoir(nom):
        return memoire._avec(lambda x: x.recevoir_cles_ordres(CLES[nom], memoire.conf, MAINTENANT))
    memoire._avec(lambda x: x.recevoir_attribution(GROUPE_G[0], memoire.conf, MAINTENANT))
    memoire._avec(lambda x: x.recevoir_reglages(REGLAGES["complets"], memoire.conf, MAINTENANT))
    recevoir("groupe_g_autre_cle_par_le_controleur")               # l'ancienne clé, version 2
    x = recevoir("groupe_g")
    with pytest.raises(ErreurFederation, match="doit retirer") as refus:
        depot(ORDRE_G, memoire.conf, x)
    assert refus.value.code == "cle_ordres_inconnue"
    with pytest.raises(ErreurFederation) as refus:
        depot(_resigner(ORDRE_G, "serveur-g"), memoire.conf, x)
    assert "doit retirer" not in refus.value.message                # une clé que personne n'a retenue
    x = recevoir("groupe_g_retire_par_le_controleur")              # version 3, sans ce téléphone
    depot(ORDRE_G, memoire.conf, x)
    assert x.desaccords_de_cles() == []


def test_donnees_d_un_telephone_sans_cle_d_ordres_connue():
    """Limite écrite au contrat : seuls les ordres sont protégés."""
    c = next(c for c in V["enveloppes"] if c["reception"] == "depot" and c["attendu"]["valide"]
             and "telephone-" in (c["telephone"] or "") and json.loads(json.loads(c["enveloppe"])["corps"])["nature"] == "donnee")
    depot(c["enveloppe"], confiance(), Identifiants())


def test_cles_ordres_gardees_et_revoquees(memoire):
    def lire(f=None):
        return memoire._avec(lambda x: f(x) if f else x.identifiants(memoire.conf, MAINTENANT))

    def recevoir(nom):
        return lire(lambda x: x.recevoir_cles_ordres(CLES[nom], memoire.conf, MAINTENANT))
    [reglages] = [c["document"] for c in V["reglages"] if c["nom"] == "complets"]
    signe = rg.signer_reglages(json.loads(reglages)["corps"], [signataire("admin_a_2")])      # pas par celui dont la révocation vient plus bas
    lire(lambda x: x.recevoir_reglages(signe, memoire.conf, MAINTENANT))
    recevoir("zone_a")
    recevoir("groupe_g")
    assert code_de(lambda: depot(ORDRE_G, memoire.conf, lire())) == "cle_ordres_inconnue"     # pas encore attribué
    lire(lambda x: x.recevoir_attribution(GROUPE_G[0], memoire.conf, MAINTENANT))
    for brut in (ORDRE_A, ORDRE_G):
        depot(brut, memoire.conf, lire())
    assert code_de(lambda: recevoir("ancienne_cle")) == "document_contradictoire"
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1])
    assert code_de(lambda: depot(ORDRE_A, memoire.conf, lire())) == "cle_ordres_inconnue"     # tombe avec son signataire
    assert code_de(lambda: depot(ORDRE_G, memoire.conf, lire())) == "cle_ordres_inconnue"     # la liste d'attribution aussi
    corps = l.ecrire_json({**json.loads(json.loads(GROUPE_G[0])["corps"]), "version": 2})
    reprise = at.signer_attribution(corps, [("organisation-a", signataire("admin_a"))])
    lire(lambda x: x.recevoir_attribution(reprise, memoire.conf, MAINTENANT))
    depot(ORDRE_G, memoire.conf, lire())                                                      # le document du groupe a tenu
    recevoir("zone_a_par_le_secours")                                                         # le secours la reprend
    depot(ORDRE_A, memoire.conf, lire())
    assert code_de(lambda: recevoir("vide")) == "certificat_revoque"


def test_accord_de_cle_retire_ou_vu_avant(memoire):
    """Comme pour un droit : retiré, un accord est mort, même remis ; perdre l'administrateur ne coupe pas ce qu'il avait accordé et que l'on avait vu."""
    def lire(f=None):
        return memoire._avec(lambda x: f(x) if f else x.identifiants(memoire.conf, MAINTENANT))

    def recevoir(version, cles):
        corps = {**json.loads(json.loads(CLES["zone_a"])["corps"]), "version": version, "cles": cles}
        return lire(lambda x: x.recevoir_cles_ordres(co.signer_cles_ordres(l.ecrire_json(corps), signataire("controleur_a")), memoire.conf, MAINTENANT))
    [complets] = [c["document"] for c in V["reglages"] if c["nom"] == "complets"]
    [bloque] = [c["document"] for c in V["identifiants"] if c["nom"] == "bureau_bloque"]
    seul = json.loads(json.loads(CLES["accord_d_un_seul"])["corps"])["cles"]
    recevoir(1, seul)
    assert code_de(lambda: depot(ORDRE_A, memoire.conf, lire())) == "cle_ordres_inconnue"     # sans réglages, aucun administrateur
    lire(lambda x: x.recevoir_reglages(complets, memoire.conf, MAINTENANT))
    depot(ORDRE_A, memoire.conf, lire())
    lire(lambda x: x.recevoir_identifiants(bloque, memoire.conf, MAINTENANT))
    depot(ORDRE_A, memoire.conf, lire())                                                      # admis avant ce blocage
    recevoir(2, {})
    for version, cles in ((3, seul), (4, json.loads(json.loads(CLES["zone_a"])["corps"])["cles"])):          # même texte d'accord, un autre signataire ou non
        assert code_de(lambda: depot(ORDRE_A, memoire.conf, recevoir(version, cles))) == "cle_ordres_inconnue"


A_DEUX_CLES = {"secours": {"qui": ("admin_a", "admin_a_2")}, "administrateur": {"accords": ["telephone_a_ordres"]}}
UN_SEUL = "seuil_non_atteint"


def _regler(memoire, version, qui=(), **k):
    return memoire.reglages(version, *qui, **k)


@pytest.mark.parametrize("cles", A_DEUX_CLES.values(), ids=A_DEUX_CLES)
def test_seuil_de_deux_cles(memoire, cles):
    memoire.reglages(1)
    assert code_de(lambda: memoire.reglages(2, seuil=2)) == UN_SEUL         # le monter prouve que la deuxième clé existe
    _regler(memoire, 2, seuil=2, **cles)
    for seuil in (1, 2):                                                    # le retour à 1 aussi
        assert code_de(lambda: memoire.reglages(3, seuil=seuil)) == UN_SEUL
        assert code_de(lambda: memoire.reglages(3, "admin_a_2", seuil=seuil)) == UN_SEUL
    _regler(memoire, 3, seuil=1, **cles)
    memoire.reglages(4)


@pytest.mark.parametrize("accord", ["telephone_g_ordres", "controleur_a"])
def test_accord_d_un_inconnu_ne_compte_pas(memoire, accord):
    _regler(memoire, 1, ("admin_a", "admin_a_2"), seuil=2)
    assert code_de(lambda: memoire.reglages(2, seuil=2, accords=[accord])) == UN_SEUL
    # Même s'il se nomme lui-même dans le nouveau document : ce sont les réglages en place qui jugent.
    cle = empreinte_cle(lire_certificat(signataire(accord).cert_pem).public_key())
    lui = {"mobile-z": {"genre": "telephone", "groupe": None, "cle": cle}}
    assert code_de(lambda: memoire.reglages(2, seuil=2, accords=[accord], administrateurs=lui)) == UN_SEUL


def test_ni_un_responsable_ni_un_nomme_ne_completent_un_secours(memoire):
    _regler(memoire, 1, ("admin_a", "admin_a_2"), seuil=2, base="nomination_a_deux_et_responsable")
    assert code_de(lambda: memoire.reglages(2, seuil=2, accords=["telephone_g_ordres"])) == UN_SEUL
    _regler(memoire, 2, ("admin_a", "admin_a_2"), seuil=2, base="nomination_a_deux")
    memoire.nominations("cle_c_nommee_par_un_nomme")               # telephone_g_ordres y est nommé à deux
    assert code_de(lambda: memoire.reglages(3, seuil=2, accords=["telephone_g_ordres"])) == UN_SEUL
    memoire.reglages(3, seuil=2, accords=["telephone_a_ordres"])


def test_administrateur_bloque_ne_complete_plus_un_secours(memoire):
    _regler(memoire, 1, ("admin_a", "admin_a_2"), seuil=2)
    memoire.identifiants(1, {"mobile-a": 1})
    assert code_de(lambda: memoire.reglages(2, seuil=2, accords=["telephone_a_ordres"])) == UN_SEUL
    # Bloqué par un contrôleur volé, il compte de nouveau dès que ce contrôleur est révoqué ; un secours y suffit.
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1])
    memoire.reglages(2, seuil=2, accords=["telephone_a_ordres"])


def test_seuil_garde_apres_la_revocation_de_ses_signataires(memoire):
    """Cercle : un secours volé révoque le principal, puis essaie de faire redescendre le seuil. Et un secours révoqué
    n'a plus d'administrateurs, mais son seuil reste."""
    _regler(memoire, 1, ("admin_a", "admin_a_2"), seuil=2)
    memoire.revoquer(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1])
    for seuil in (1, 2):
        assert code_de(lambda: memoire.reglages(2, seuil=seuil)) == UN_SEUL
    for qui in ("admin_a_1", "admin_a_3"):
        memoire.revoquer(_liste(1, qui, revoques=[_marque("admin_a")])[1])
    vigueur = memoire._avec(lambda e: e.identifiants(memoire.conf, MAINTENANT))
    assert not vigueur.reglages                                    # les réglages sont tombés
    for accords in ([], ["telephone_a_ordres"]):
        assert code_de(lambda: memoire.reglages(2, "admin_a_1", accords=accords)) == UN_SEUL
    memoire.reglages(2, "admin_a_1", "admin_a_3")


def test_un_controleur_ne_monte_pas_le_seuil(memoire):
    memoire.reglages(1)
    assert code_de(lambda: memoire.reglages(2, "controleur_a", seuil=2)) == "reglages_non_signes"
    assert code_de(lambda: memoire.reglages(2, "controleur_a", "admin_a", seuil=2)) == "reglages_non_signes"


def test_passerelle_neuve_croit_les_premiers_reglages(memoire):
    """Limite écrite au contrat : les réglages en vigueur s'échangent avec ``confiance.json``."""
    memoire.reglages(3)
    assert memoire._avec(lambda e: e.identifiants(memoire.conf, MAINTENANT)).reglages


@pytest.mark.parametrize("perte", ["bloque", "retire"])
def test_droit_ouvert_avant_la_perte_de_l_administrateur(memoire, perte):
    memoire.reglages(1)
    assert _ouverts(memoire, 1, "accord")
    if perte == "bloque":
        memoire.identifiants(1, {"mobile-a": 1})
    else:
        memoire.reglages(2, administrateurs={})
    assert _encore_ouverts(memoire) == [True] and _ouverts(memoire, 2, "accord")
    memoire.revoquer(_liste(1, "controleur_a", revoques=[], mandat=2)[1])
    assert _encore_ouverts(memoire) == [True]


def test_droit_jamais_vu_apres_la_perte_de_l_administrateur(memoire):
    memoire.reglages(1)
    memoire.identifiants(1, {"mobile-a": 1})
    assert not _ouverts(memoire, 1, "accord")


def test_droits_d_un_controleur_revoque_ne_permettent_plus_rien(memoire):
    memoire.reglages(1)
    assert _ouverts(memoire, 1, "accord")
    marque = confiance().verifier(signataire("controleur_a").cert_pem, "organisation-a", MAINTENANT).empreinte
    memoire.revoquer(_liste(1, "admin_a", revoques=[marque])[1])
    assert _encore_ouverts(memoire) == []


def test_droit_ouvert_par_un_administrateur_que_nommait_un_secours_revoque(memoire):
    memoire._avec(lambda e: e.recevoir_reglages(_reglages(1, "admin_a_2"), memoire.conf, MAINTENANT))
    assert _ouverts(memoire, 1, "accord")
    marque = confiance().verifier(signataire("admin_a_2").cert_pem, "organisation-a", MAINTENANT).empreinte
    for qui in ("admin_a", "admin_a_1"):
        memoire.revoquer(_liste(1, qui, revoques=[marque])[1])
    assert _encore_ouverts(memoire) == [False]


def test_passerelle_neuve_apres_la_perte_d_un_administrateur(memoire):
    memoire.reglages(1)
    memoire.identifiants(1, {"mobile-g": 1, "mobile-a": 1}, ["remplacement"])
    assert memoire.numero() is None


def _secours_revoque(gardes=()):
    """Deux autres secours révoquent « admin_a »."""
    return [_liste(1, q, revoques=[_marque("admin_a")], gardes=gardes)[1] for q in ("admin_a_2", "admin_a_3")]


def test_secours_revoque_tout_ce_qu_il_a_permis_tombe(memoire):
    """Le voleur d'un secours nomme son propre administrateur et remet en service une machine volée."""
    memoire.reglages(1)
    memoire.identifiants(1, {"mobile-g": 1}, ["remplacement"])
    assert memoire.numero() == 2
    for liste in _secours_revoque():
        memoire.revoquer(liste)
    assert memoire.numero() is None
    memoire.reglages(2, "admin_a_2", administrateurs={})           # des réglages honnêtes ne ressuscitent pas ses preuves
    assert memoire.numero() is None
    memoire.reglages(3, "admin_a_2")
    assert memoire.numero() == 2                                   # le même administrateur, nommé par un secours valable


def test_secours_revoque_reglages_honnetes_gardes(memoire):
    honnetes = _reglages(1)
    memoire._avec(lambda e: e.recevoir_reglages(honnetes, memoire.conf, MAINTENANT))
    memoire.identifiants(1, {"mobile-g": 1}, ["remplacement"])
    memoire.reglages(9, administrateurs={})                        # le voleur retire l'administrateur
    for liste in _secours_revoque([rg.empreinte_document(honnetes)]):
        memoire.revoquer(liste)
    assert code_de(lambda: memoire.reglages(10)) == "certificat_revoque"
    memoire._avec(lambda e: e.recevoir_reglages(honnetes, memoire.conf, MAINTENANT))
    assert memoire.numero() == 2


def test_reglages_jamais_en_arriere(memoire):
    memoire.reglages(3)
    assert code_de(lambda: memoire.reglages(2)) == "document_ancien"
    assert code_de(lambda: memoire.reglages(3, administrateurs={})) == "document_contradictoire"
    memoire.reglages(4, "admin_a_2")                               # même suite pour tous les secours


@pytest.mark.parametrize("par", ["controleur_a", "admin_a"])
def test_vols_declares_par_un_souscontroleur_revoque(tmp_path, par):
    """Gardé, son document continue d'agir ; tout autre document de lui est refusé."""
    etat, chef = Etat(tmp_path / "e.sqlite"), {"qui": "souscontroleur_g", "groupe": "serveur-g"}
    honnete, brut = _identifiants(1, {"mobile-g": 1}, **chef)
    etat.recevoir_identifiants(brut, confiance(), MAINTENANT)
    etat.recevoir_identifiants(_identifiants(9, {"mobile-g": 8, "ia-g": 4}, **chef)[1], confiance(), MAINTENANT)
    conf = etat.recevoir_revocations(_liste(1, par, revoques=[_marque("souscontroleur_g")], gardes=[honnete.empreinte])[1],
                                     confiance(), MAINTENANT)
    assert etat.identifiants(conf, MAINTENANT).documents == ()
    assert etat.recevoir_identifiants(brut, conf, MAINTENANT).brule("zone-a", G_, "mobile-g") == 1
    suivant = _identifiants(10, {"mobile-g": 1}, **chef)[1]
    assert code_de(lambda: etat.recevoir_identifiants(suivant, conf, MAINTENANT)) == "certificat_revoque"
    sans = r.appliquer(confiance(), [_liste(1, par, revoques=[_marque("souscontroleur_g")])[1]], MAINTENANT)[0]
    assert idf.en_vigueur([brut], [], sans, MAINTENANT)[0].documents == ()


def test_un_controleur_ne_garde_pas_les_documents_d_un_controleur():
    droits, brut = _droits(3)
    liste = _liste(1, "controleur_a", revoques=[_marque("controleur_a")], gardes=[droits.empreinte])[1]
    conf = r.appliquer(confiance(), [liste], MAINTENANT)[0]
    assert code_de(lambda: d.verifier_droits(brut, conf, MAINTENANT)) == "certificat_revoque"


def test_faux_vols_d_un_principal_vole_abandonnes(memoire):
    """Le voleur bloque des machines honnêtes : le document suivant n'a pas à les reprendre."""
    memoire.identifiants(5, {"serveur-x": 6})
    memoire.revoquer(_secours_garde())
    memoire.identifiants(1, {"mobile-g": 1}, qui="admin_a", mandat=2)
    assert memoire.numero("serveur-x") == 1 and memoire.numero() is None


@pytest.mark.parametrize("fin", ["r0", "r1", "r02", "r10000", "r2.r3", "r00002"])
def test_fins_reservees_refusees_partout(fin):
    nom = f"mobile-g.{fin}"
    for lecture in (lambda: l.machine(nom, "x"), lambda: l.machine_origine(nom, "x"), lambda: lire_adresse(f"agent@{nom}", "x"),
                    lambda: lire_motif(f"agent@{nom}", "x"), lambda: lire_cn(f"telephone-{nom}")):
        assert code_de(lecture) == "champ_invalide"


def test_noms_ordinaires_et_noms_avec_numero():
    for nom in ("serveur.rack2", "pc.r2d2", "x.r", "r2", "x-r2"):
        assert l.separer_numero(nom) == (nom, 1) and l.machine_origine(nom, "x") == nom
    assert l.separer_numero("mobile-g.r9999") == ("mobile-g", 9999) and lire_cn("telephone-mobile-g.r2-ordres").nom == "mobile-g.r2"
    for lecture in (lambda: lire_motif("agent@mobile-g.r2", "x"), lambda: _droits(1, avec="zone-b", auteurs=[
            "organisation-a/telephone-mobile-g.r2"]), lambda: _droits(1, groupes=["organisation-a/serveur-g.r2"]),
            lambda: Confiance.lire(V["confiances"]["complete"].replace("claude@serveur-a", "claude@serveur-a.r2")),
            lambda: _liste(1, "admin_a", groupes=["serveur-g.r2"])):
        assert code_de(lecture) == "champ_invalide"


@pytest.mark.parametrize("type_, longueur", [(Type.TELEPHONE, 41), (Type.AGENT, 52), (Type.SOUSCONTROLEUR, 43)])
def test_le_dernier_remplacant_tient_dans_un_certificat(type_, longueur):
    nom = "a" * longueur
    assert exiger_nom_creable(nom, type_, "x") == nom
    cn = f"{type_.value}-{nom}.r9999" + ("-ordres" if type_ is Type.TELEPHONE else "")
    assert len(cn) == 64 and lire_cn(cn).nom == f"{nom}.r9999"
    Autorite("ac").signataire(cn)
    assert code_de(lambda: exiger_nom_creable(nom + "a", type_, "x")) == "champ_invalide"


def test_nom_valable_dit_seulement_a_qui_peut_ecrire():
    c = {x["nom"]: x for x in V["numeros"]}
    documents = {x["nom"]: x["document"] for x in V["identifiants"]}
    vigueur = idf.en_vigueur([documents["serveur_b_remplace"]], [REGLAGES["b"]], confiance(), MAINTENANT)[0]
    for nom, dit in (("destinataire_etranger_vole", True), ("destinataire_vole_sans_droit_de_lui_ecrire", False)):
        env = depot(c[nom]["enveloppe"], confiance(), vigueur)
        with pytest.raises(ErreurFederation) as refus:
            d.autoriser_sortie(droits_de("zone-a", "zone-b", ["organisation-a"]), env)
        assert ("serveur-b.r2" in str(refus.value)) is dit
    vigueur = idf.en_vigueur([documents["mobile_g_remplace"]], [REGLAGES["complets"]], confiance(), MAINTENANT)[0]
    with pytest.raises(ErreurFederation) as refus:                 # l'auteur périmé est peut-être le voleur
        depot(c["ancien_refuse"]["enveloppe"], confiance(), vigueur)
    assert ".r2" not in str(refus.value)


def test_destinataire_jamais_juge_refuse_a_l_arrivee():
    env = depot(next(x for x in V["numeros"] if x["nom"] == "sans_document")["enveloppe"], confiance())
    assert code_de(lambda: d.autoriser_interne(droits_de("zone-a", "zone-a", ["organisation-a"]), env)) == "destinataire_non_juge"


def test_zone_a_deux_laissee_passer_en_route():
    c = next(x for x in V["numeros"] if x["nom"] == "destinataire_d_une_zone_a_deux_non_tranche")
    vole = next(x["document"] for x in V["identifiants"] if x["nom"] == "ab_bloque_selon_a")
    env = depot(c["enveloppe"], confiance(), idf.en_vigueur([vole], [], confiance(), MAINTENANT)[0])
    d.autoriser_sortie(droits_de("zone-a", "zone-ab", ["organisation-a"]), env)


def test_listes_de_revocation_s_additionnent():
    vole = V["identites"]["agent_revoque"]["cert_pem"]
    marque = confiance().verifier(vole, "organisation-a", MAINTENANT).empreinte
    conf = confiance().avec_revocations("organisation-a", "admin-organisation-a", [marque])
    conf = conf.avec_revocations("organisation-a", "controleur-zone-a", [])
    assert code_de(lambda: conf.verifier(vole, "organisation-a", MAINTENANT)) == "certificat_revoque"


@pytest.mark.parametrize("cn", ["agent-", "agent", "robot-x", "Agent-x", "telephone-x-ordres-ordres", "agent-x/y",
                                "agent-x\n", ""])
def test_cn_hors_liste_refuse(cn):
    with pytest.raises(ErreurFederation):
        lire_cn(cn)


def test_longueur_des_noms():
    """Une machine a 64 caractères au plus (limite des adresses) ; une zone ou une passerelle, 48."""
    assert lire_cn("telephone-" + "x" * 64).nom == "x" * 64
    for cn in ("telephone-" + "x" * 65, "connecteur-" + "x" * 49):
        assert code_de(lambda cn=cn: lire_cn(cn)) == "champ_invalide"


def test_adresse_incomplete_refusee():
    """Contrôle doublé, gardé exprès : sans le test de forme de ``_lire``, ``_segment`` refuserait la partie
    vide (test par mutation : c'est le seul contrôle dont la suppression ne se voit pas)."""
    for texte in ("claude", "claude@", "@serveur-b", "claude@serveur-b/"):
        assert code_de(lambda texte=texte: lire_adresse(texte, "vers")) == "champ_invalide"


def test_les_deux_cles_d_un_telephone_sont_le_meme_membre():
    transport, ordres = lire_cn("telephone-x"), lire_cn("telephone-x-ordres")
    assert transport.cn == ordres.cn == "telephone-x" and ordres.cle_ordres and not transport.cle_ordres


def test_preavis_de_60_jours_avant_la_fin_des_signatures():
    droits, _ = _droits(1)
    assert not droits.a_resigner(MAINTENANT)
    assert not droits.a_resigner(droits.fin_signatures - timedelta(days=60))
    assert droits.a_resigner(droits.fin_signatures - timedelta(days=59, hours=23))


def test_aucune_alteration_d_un_caractere_n_est_acceptee_avec_un_autre_sens():
    """Change un caractère tous les 7 : refus, ou contenu strictement identique."""
    c = cas("transit_un_saut")
    conf, brut = confiance(), c["enveloppe"]
    original = verifier(brut, c, conf)
    refus = 0
    for position in range(0, len(brut), 7):
        altere = brut[:position] + ("A" if brut[position] != "A" else "B") + brut[position + 1:]
        try:
            v = verifier(altere, c, conf)
        except ErreurFederation:
            refus += 1
            continue
        assert (v.message, v.chemin, v.auteur.nom) == (original.message, original.chemin, original.auteur.nom)
    assert refus > len(brut) / 7 * 0.85        # le reste : retours à la ligne et bits sans effet des PEM


def test_certificat_a_courbe_inconnue_refuse_sans_planter():
    """Trouvé par le test d'altération : l'exception de la bibliothèque traversait tout le vérificateur."""
    import base64
    x = V["identites"]["serveur_a"]["cert_pem"]
    der = base64.b64decode("".join(x.splitlines()[1:-1]))
    p256 = bytes.fromhex("06082a8648ce3d030107")
    assert der.count(p256) == 1
    mauvais = base64.encodebytes(der.replace(p256, p256[:-1] + b"\x47")).decode()
    pem = f"-----BEGIN CERTIFICATE-----\n{mauvais}-----END CERTIFICATE-----\n"
    o = json.loads(cas("transit_un_saut")["enveloppe"])
    o["signature"]["cert_pem"] = pem
    c = cas("transit_un_saut")
    assert code_de(lambda: verifier(json.dumps(o), c)) == "certificat_non_reconnu"


def test_message_trop_long_refuse_a_l_envoi():
    champs = json.loads(json.loads(cas("transit_un_saut")["enveloppe"])["corps"])
    del champs["v"]
    champs["texte"] = "é" * 31000
    assert code_de(lambda: e.creer(signataire("serveur_a"), champs)) == "trop_gros"


def test_saut_qui_ferait_depasser_la_taille_refuse():
    champs = json.loads(json.loads(cas("transit_un_saut")["enveloppe"])["corps"])
    del champs["v"]
    marge = e.MAX_ENVELOPPE - len(e.creer(signataire("serveur_a"), {**champs, "texte": ""}).encode())
    env = e.creer(signataire("serveur_a"), {**champs, "texte": "x" * (marge - 100)})
    with pytest.raises(ErreurFederation, match="60 Kio"):
        e.ajouter_saut(env, signataire("connecteur_a"), "organisation-a", "organisation-a/passerelle-1", MAINTENANT)


def test_neuvieme_saut_refuse_a_l_ecriture():
    env = cas("transit_un_saut")["enveloppe"]
    for _ in range(7):
        env = e.ajouter_saut(env, signataire("passerelle_1"), "organisation-a", "organisation-a/passerelle-1", MAINTENANT)
    assert code_de(lambda: e.ajouter_saut(env, signataire("passerelle_1"), "organisation-a",
                                          "organisation-a/passerelle-1", MAINTENANT)) == "trop_de_sauts"


def test_origine_non_verifiee_n_a_aucun_droit():
    c = cas("d_une_autre_zone_origine_inconnue")
    v = e.verifier(c["enveloppe"], confiance(c["confiance"]), Identifiants(), zone="zone-a", moi=c["moi"],
                          deposant=c["deposant"], maintenant=MAINTENANT)
    conf = confiance()
    droits = d.verifier_droits(V["documents_droits"]["b_depuis_a"], conf, MAINTENANT)
    inverse = replace(droits, zone="zone-a", avec="zone-b", confirmes=True)
    assert v.auteur is None and code_de(lambda: d.autoriser_entree(
        inverse, v)) == "origine_non_verifiee"


def test_creer_refuse_une_diffusion():
    champs = json.loads(json.loads(cas("transit_un_saut")["enveloppe"])["corps"])
    del champs["v"]
    assert code_de(lambda: e.creer(signataire("serveur_a"), {**champs, "vers": "claude@*"})) == "destinataire_joker"


def test_cle_privee_d_un_autre_certificat_refusee():
    a, b = V["identites"]["serveur_a"], V["identites"]["serveur_b"]
    assert code_de(lambda: Signataire(a["cert_pem"], b["cle_privee_jetable_pem"])) == "cle_refusee"


def test_confiance_absente_est_une_erreur(tmp_path):
    assert code_de(lambda: Confiance.charger(tmp_path / "absent.json")) == "confiance_illisible"


def test_texte_non_utf8_refuse():
    assert code_de(lambda: l.lire_objet(b'{"a":"\xff"}', 100)) == "json_invalide"
    assert code_de(lambda: l.lire_objet('{"a":"\ud83d"}', 100)) == "json_invalide"


def test_code_et_lien_aller_retour():
    code = i.nouveau_code()
    assert i.normaliser_code(i.afficher_code(code).lower()) == code
    lien = i.lire_lien(i.creer_lien("https://[2001:db8::1]:8443", code, "ab" * 32))
    assert (lien.serveur, lien.code, lien.empreinte_ac) == ("https://[2001:db8::1]:8443", code, "ab" * 32)


def test_page_d_invitation_sur_un_autre_site():
    """La page n'est qu'une porte d'entrée : l'adresse de la passerelle et le code sont lus après le « # »."""
    lien = i.creer_lien("https://passerelle.exemple.org:8443", "ABCDEFGHJKMNPQRS", page="https://invitation.exemple.com")
    assert lien.startswith("https://invitation.exemple.com/join#d=")
    assert i.lire_lien(lien).serveur == "https://passerelle.exemple.org:8443"
    assert code_de(lambda: i.creer_lien("https://a.exemple.org", "ABCDEFGHJKMNPQRS", page="http://b.exemple.org")) == "requete_invalide"


def test_aucune_adresse_privee_ni_nom_reel_dans_le_produit():
    """Produit pour tous. Un dépôt public ne contient pas la liste des noms à éviter : ce serait les publier. Elle se
    donne, si on l'a, par ``AGENTBUS_MOTIFS_INTERDITS`` (fichier, une expression par ligne)."""
    motifs = [r"\b192\.168\.\d", r"\b10\.\d+\.\d+\.\d", r"\b172\.(?:1[6-9]|2\d|3[01])\.\d", r"\.(?:lan|local)\b"]
    if liste := os.environ.get("AGENTBUS_MOTIFS_INTERDITS"):
        motifs += [m for m in Path(liste).read_text(encoding="utf-8").splitlines() if m.strip()]
    interdits = re.compile("|".join(motifs), re.I)
    fichiers = [f for d in ("src/mqtt_agent_bus/federation", "src/mqtt_agent_bus/inscription", "deploy/passerelle",
                            "tests/vecteurs") for f in (RACINE / d).rglob("*") if f.suffix != ".pyc" and f.is_file()]
    trouves = [f"{f.name}:{n}" for f in fichiers
               for n, ligne in enumerate(f.read_text(encoding="utf-8").splitlines(), 1) if interdits.search(ligne)]
    assert len(fichiers) > 8 and trouves == []


# --- numéros : les tables rendent la même chose que la règle écrite naïvement ----------------------------------
def _numero_naif(documents, reglages, groupe, machine):
    """La règle du contrat, relue dans tous les documents."""
    organisation, _, nom = groupe.partition("/")

    def miens(g):
        return [x for x in documents if x.organisation == organisation and x.groupe in (None, g)]

    def mort(g, m):
        return max([x.brules.get(m, 0) for x in miens(g)], default=0)
    n = mort(nom, machine)
    suspendu = any(machine in x.suspendus for x in miens(nom))
    if not n:
        return 1, suspendu
    portees = {a.cle: a.groupe for m, a in reglages.administrateurs.items() if mort(a.groupe or "principal", m) == 0
               and not any(m in x.suspendus for x in miens(a.groupe or "principal")) and a.groupe in (None, nom)}

    def valables(numero, du_controleur):
        """Accords donnés à ce numéro : au nom du contrôleur (son document, et un accord pour toute la zone), ou du groupe."""
        return [p.valable for x in miens(nom) for p in x.preuves if (p.machine, p.brule) == (machine, numero) and p.cle in portees
                and (p.valable != 1 or reglages.levee) and (x.groupe is None and portees[p.cle] is None) == du_controleur]
    remplacantes = [v for v in valables(n, True) + valables(n, False) if v > 1]
    if remplacantes:
        return max(remplacantes), suspendu
    if valables(n, True):
        return 1, suspendu
    # Une levée du groupe ne touche pas au blocage du contrôleur, que lui seul lève.
    du_controleur = max([x.brules.get(machine, 0) for x in documents if x.organisation == organisation and x.groupe is None], default=0)
    libre = not du_controleur or set(valables(du_controleur, True)) == {1}
    return (1 if valables(n, False) and libre else None), suspendu


def test_tables_des_numeros_comparees_a_la_regle_naive():
    hasard = random.Random(7)
    base = rg.verifier_reglages(REGLAGES["complets"], confiance(), MAINTENANT)
    bonne = base.administrateurs["mobile-a"].cle
    machines, vus = ["mobile-a", "m1", "m2", "m3"], set()
    for _ in range(3000):
        documents = []
        for groupe in hasard.sample([None, "g1", "g2", "g3"], hasard.randrange(5)):
            preuves = tuple(Preuve(m, n, hasard.choice([1, n + 1]), "0" * 64, hasard.choice([bonne, "e" * 64, "f" * 64, None]))
                            for m in machines for n in (1, 2) if hasard.random() < 0.6)
            documents.append(Document("organisation-a", "zone-a", groupe, 1, 1, MAINTENANT,
                                      {m: hasard.choice([1, 2]) for m in machines if hasard.random() < 0.3}, preuves,
                                      frozenset(m for m in machines if hasard.random() < 0.1), "0" * 64))
        reglages = replace(base, levee=hasard.random() < 0.7, administrateurs={
            "mobile-a": Administrateur("telephone", bonne), "m3": Administrateur("telephone", "e" * 64, hasard.choice(["g1", "g2"]))})
        x = Identifiants(documents, [reglages])
        for m in machines:
            avis = {}
            for g in ("principal", "g1", "g2", "g3"):
                groupe = f"organisation-a/{g}"
                avis[groupe] = _numero_naif(documents, reglages, groupe, m)
                assert (x.numero("zone-a", groupe, m), x.suspendu("zone-a", groupe, m)) == avis[groupe]
                vus.add(avis[groupe])
            # Les groupes écartés ne changent jamais le verdict.
            reduits = x.groupes_possibles("zone-a", ["organisation-a"], m + ".r2")
            assert {avis[g] for g in reduits} == set(avis.values())
    assert vus == {(n, s) for n in (1, 2, 3, None) for s in (True, False)}


def test_un_message_ne_coute_pas_plus_cher_avec_cent_groupes():
    """Un sous-contrôleur volé remplit son document de preuves sans valeur : personne d'autre ne ralentit."""
    class Compte(tuple):
        lectures = 0

        def __iter__(self):
            Compte.lectures += 1
            return super().__iter__()
    preuves = [Preuve(f"m{n}", 1, 2, "0" * 64, "f" * 64) for n in range(200)]
    documents = [Document("organisation-a", "zone-a", f"g{k}", 1, 1, MAINTENANT, {f"m{n}": 1 for n in range(200)}, Compte(preuves),
                          frozenset(), "0" * 64) for k in range(100)]
    x = Identifiants(documents, [rg.verifier_reglages(REGLAGES["complets"], confiance(), MAINTENANT)])
    avant = Compte.lectures
    assert x.groupes_possibles("zone-a", ["organisation-a"], "sain") == ["organisation-a/principal"]
    for groupe in x.groupes_possibles("zone-a", ["organisation-a"], "m7"):
        x.juger("zone-a", "m7", [groupe], trancher=False)
    assert avant > 0 and Compte.lectures == avant


@pytest.mark.parametrize("blocage, raison", [({}, None), ({"suspendus": True}, "identifiant_suspendu"),
                                             ({"brules": True}, "identifiant_perime")])
def test_un_telephone_bloque_refuse_ce_qui_lui_est_destine(blocage, raison):
    """Aucun droit n'est jugé chez un téléphone : personne d'autre ne lèverait ce refus après ``verifier``."""
    c = next(x for x in V["enveloppes"] if x["reception"] == "chemin" and "telephone-" in x["moi"] and x["attendu"]["valide"])
    machine = c["moi"].partition("telephone-")[2]
    document = Document(c["moi"].partition("/")[0], c["zone"], None, 1, 1, MAINTENANT,
                        {machine: 1} if blocage.get("brules") else {}, (),
                        frozenset({machine} if blocage.get("suspendus") else ()), "0" * 64)

    def lire():
        return e.verifier(c["enveloppe"], confiance(c["confiance"]), Identifiants([document]), zone=c["zone"], moi=c["moi"],
                          deposant=c["deposant"], maintenant=l.date_utc(c["maintenant"], ""))
    if raison is None:
        assert lire().message
    else:
        assert code_de(lire) == raison


@pytest.mark.parametrize("valeur", ["organisation-a", "organisation-a/", "/x", "organisation-a/x/y", "organisation-a/*", None, 3])
def test_nom_qualifie_refuse(valeur):
    assert code_de(lambda: l.nom_qualifie(valeur, "x")) == "champ_invalide"


def test_nombre_d_administrateurs_borne():
    def table(n):
        return {f"mobile-{k}": {"genre": "telephone", "cle": f"{k:064x}", "groupe": None} for k in range(n)}
    assert len(rg._administrateurs(table(rg.MAX_ADMINISTRATEURS), "x")) == rg.MAX_ADMINISTRATEURS
    for valeur in (table(rg.MAX_ADMINISTRATEURS + 1), [], None):
        assert code_de(lambda: rg._administrateurs(valeur, "x")) == "champ_invalide"
