"""Envoi et réponse d'un agent vers un téléphone de sa propre zone : droits internes et absence de boucle."""
from __future__ import annotations

import json
import shutil
import time
from datetime import timedelta

import pytest
from test_federation import MAINTENANT, signataire
from test_relais import A, AILLEURS, CONNECTEUR_A, MOBILE_G, SOEUR, Monde, regle
from federation_outils import Autorite
from test_telephone_ailleurs import MOBILE, NOM, P1, P2, Monde as MondeReel, REGLE_T, creer, enveloppes
from test_reseau import Hub, attendre

from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation import reseau
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.connecteur import Connecteur
from mqtt_agent_bus.federation.depots import Depots
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.relais import MONTEE, Inscrit, Passerelle, Table


# --- 1. Droits internes et boucles (sans réseau) ----------------------------------------------------------------------

def test_agent_vers_telephone_meme_zone_passe_par_droits_internes():
    """Un agent de zone-a peut déposer vers un téléphone de zone-a ; la passerelle juge ``droits(zone-a, zone-a)``."""
    m = Monde(CONNECTEUR_A, MOBILE_G, droits=())
    dep = Depots(f"{A}/zone-a", signataire("serveur_a"), lambda: MAINTENANT)
    _, brut_depot = dep.creer("claude@serveur-a", "agent@mobile-g", "zone-a", "questions/x", "bonjour")

    # Sans document de droits internes (zone-a, zone-a) : refus passager droits_absents.
    env_p = e.ajouter_saut(brut_depot, signataire("connecteur_a"), A, m.p.nom, MAINTENANT)
    r_sans = m.p.traiter("connecteur-zone-a", env_p, MAINTENANT)
    assert r_sans.code == "droits_absents" and r_sans.pris is None and m.file() == []

    # Avec droits internes autorisant ce sujet vers mobile-g : remis au téléphone, jamais renvoyé au connecteur.
    m.droits("zone-a", "zone-a", sortie=[regle(sujets=["questions/*"], destinataires=["*@mobile-g", "*@serveur-g"])])
    r_ok = m.p.traiter("connecteur-zone-a", env_p, MAINTENANT)
    assert r_ok.code is None and r_ok.pris is not None
    assert [(cn, e.lire_message(t).texte) for cn, t in m.file()] == [("telephone-mobile-g", "bonjour")]

    # Sujet interdit par les droits internes : refus définitif sujet_refuse.
    _, brut_interdit = dep.creer("claude@serveur-a", "agent@mobile-g", "zone-a", "autre/sujet", "refuse")
    env_interdit = e.ajouter_saut(brut_interdit, signataire("connecteur_a"), A, m.p.nom, MAINTENANT)
    r_refus = m.p.traiter("connecteur-zone-a", env_interdit, MAINTENANT)
    assert r_refus.code == "sujet_refuse" and r_refus.pris is not None and len(m.file()) == 1


def test_agent_vers_agent_meme_zone_refuse_sans_boucle():
    """Si un agent écrit à un autre agent (ou à lui-même) avec ``zone == self.zone``, la passerelle coupe en ``zone_identique``."""
    m = Monde(CONNECTEUR_A, MOBILE_G, droits=("interne",))
    dep = Depots(f"{A}/zone-a", signataire("serveur_a"), lambda: MAINTENANT)

    for cible in ("claude@serveur-autre", "claude@serveur-a"):
        _, brut = dep.creer("claude@serveur-a", cible, "zone-a", "questions/x", "boucle ?")
        env_p = e.ajouter_saut(brut, signataire("connecteur_a"), A, m.p.nom, MAINTENANT)
        res = m.p.traiter("connecteur-zone-a", env_p, MAINTENANT)
        assert res.code == "zone_identique"
        assert res.pris is not None                 # définitif : le connecteur ne le renvoie plus
        assert res.avis is not None and json.loads(res.avis[1])["avis"]["code"] == "zone_identique"
    assert m.file() == []                           # rien n'est renvoyé au connecteur ni ailleurs


def test_connecteur_refuse_aussi_un_rebond_agent_vers_agent():
    """Défense en profondeur : même si une passerelle renvoyait un message agent->agent au connecteur, il le rejette en ``zone_identique``."""
    m = Monde(CONNECTEUR_A, MOBILE_G, droits=("interne",))
    etat_c = Etat(":memory:")
    try:
        c = Connecteur(signataire("connecteur_a"), A, etat_c, m.locale, [m.p.nom], MAINTENANT)
        dep = Depots(f"{A}/zone-a", signataire("serveur_a"), lambda: MAINTENANT)
        _, brut = dep.creer("claude@serveur-a", "claude@serveur-autre", "zone-a", "questions/x", "rebond")
        # Le connecteur accepte le dépôt (seule la passerelle a la table des téléphones).
        assert c.deposer(brut, MAINTENANT) is None
        env_p = e.ajouter_saut(brut, signataire("connecteur_a"), A, m.p.nom, MAINTENANT)
        # Même si une passerelle malveillante ajoutait un saut retour vers le connecteur : refus zone_identique.
        retour = e.ajouter_saut(env_p, signataire("passerelle_1"), A, c.nom, MAINTENANT)
        assert c.recevoir(m.p.nom, retour, MAINTENANT) == "zone_identique"
        assert not [s for s in etat_c.a_envoyer(MAINTENANT) if s.sujet.startswith("zone/")]
    finally:
        etat_c.fermer()


def test_telephone_ne_recoit_jamais_d_ordre_de_sa_zone():
    """``Depots`` ne crée que ``nature='donnee'`` ; un agent ne donne jamais d'ordre à un téléphone."""
    dep = Depots(f"{A}/zone-a", signataire("serveur_a"), lambda: MAINTENANT)
    _, brut = dep.creer("claude@serveur-a", "agent@mobile-g", "zone-a", "questions/x", "donnee seulement")
    assert e.lire_message(brut).nature == "donnee"


def test_telephone_bloque_ou_suspendu_dans_sa_zone_refuse():
    """Bloquer ou suspendre un téléphone coupe immédiatement les envois d'un agent de sa propre zone."""
    for champ, attendu in (({"brules": {"mobile-g": 1}, "suspendus": []}, "identifiant_perime"),
                           ({"brules": {}, "suspendus": ["mobile-g"]}, "identifiant_suspendu")):
        m = Monde(CONNECTEUR_A, MOBILE_G, droits=("interne",))
        corps = l.ecrire_json({
            "v": 1, "organisation": A, "zone": "zone-a", "groupe": None, "mandat": 1, "version": 1,
            "emis": l.ecrire_date(MAINTENANT), "preuves": [], **champ,
        })
        m.etat.recevoir_identifiants(idf.signer_identifiants(corps, signataire("controleur_a")), m.locale, MAINTENANT)
        m.p.rafraichir(MAINTENANT)
        dep = Depots(f"{A}/zone-a", signataire("serveur_a"), lambda: MAINTENANT)
        _, brut = dep.creer("claude@serveur-a", "agent@mobile-g", "zone-a", "questions/x", "coupe ?")
        env_p = e.ajouter_saut(brut, signataire("connecteur_a"), A, m.p.nom, MAINTENANT)
        res = m.p.traiter("connecteur-zone-a", env_p, MAINTENANT)
        assert res.code == attendu and m.file() == []


def test_cloisonnement_groupe_mon_groupe_dans_sa_zone():
    """Avec une règle interne restreinte à ``@mon-groupe`` d'un groupe donné, un agent hors de ce groupe est refusé."""
    m = Monde(CONNECTEUR_A, MOBILE_G, droits=())
    m.droits("zone-a", "zone-a", sortie=[regle(groupes=[f"{A}/serveur-g"], destinataires=["@mon-groupe"])])
    dep = Depots(f"{A}/zone-a", signataire("serveur_a"), lambda: MAINTENANT)
    _, brut = dep.creer("claude@serveur-a", "agent@mobile-g", "zone-a", "questions/x", "hors groupe")
    env_p = e.ajouter_saut(brut, signataire("connecteur_a"), A, m.p.nom, MAINTENANT)
    res = m.p.traiter("connecteur-zone-a", env_p, MAINTENANT)
    assert res.code in ("groupe_refuse", "destinataire_refuse", "heritage_refuse") and m.file() == []


def test_multi_passerelle_par_sans_ping_pong():
    """Téléphone rattaché à ``passerelle-2`` via ``par`` : part vers ``passerelle-2``, et un rebond vers ``passerelle-1`` est coupé en boucle."""
    ac = Autorite("AC a")
    conf = Confiance.lire(l.ecrire_json({
        "v": 1, "organisations": {A: {"ac_pem": ac.pem, "ac_appareils_pem": "", "revoquee": False}},
        "zones": {"zone-a": {"organisations": [A], "criticite": "standard", "controleurs": {A: "claude@maitre-a/principal"}}},
        "certificats_revoques": [],
    }))
    etat = Etat(":memory:")
    try:
        reg_corps = l.ecrire_json({
            "v": 1, "organisation": A, "zone": "zone-a", "version": 1, "emis": l.ecrire_date(MAINTENANT),
            "levee": True, "ouverture": "jamais", "nomination": "secours", "seuil": 1, "successeur": "principal",
            "vol": 1, "secours_partage": "deux_juges", "genres": ["telephone"], "administrateurs": {}, "decisions": [],
        })
        etat.recevoir_reglages(rg.signer_reglages(reg_corps, [ac.signataire(f"admin-{A}")]), conf, MAINTENANT)
        dr_corps = l.ecrire_json({
            "v": 1, "zone": "zone-a", "avec": "zone-a", "mandats": {A: 1}, "version": 1,
            "emis": l.ecrire_date(MAINTENANT), "sortie": [regle()], "entree": [], "ouvertures": [],
        })
        etat.recevoir_droits(d.signer_droits(dr_corps, [(A, ac.signataire("controleur-zone-a"))]), conf, MAINTENANT)
        tel_par = Inscrit(f"{A}/telephone-mobile-1", frozenset({"zone-a"}), f"{A}/principal", SOEUR.nom)
        p1 = Passerelle(ac.signataire("passerelle-1"), A, etat, conf, Table([CONNECTEUR_A, SOEUR, tel_par]), MAINTENANT)
        dep = Depots(f"{A}/zone-a", ac.signataire("agent-serveur-a"), lambda: MAINTENANT)
        _, brut = dep.creer("claude@serveur-a", "agent@mobile-1", "zone-a", "questions/x", "via passerelle 2")
        env_p1 = e.ajouter_saut(brut, ac.signataire("connecteur-zone-a"), A, p1.nom, MAINTENANT)

        r1 = p1.traiter("connecteur-zone-a", env_p1, MAINTENANT)
        assert r1.code is None
        sorties = etat.a_envoyer(MAINTENANT)
        assert len(sorties) == 1 and sorties[0].sujet.endswith("/passerelle-2")

        # Si passerelle-2 (certificat légitime de la même organisation) renvoyait l'enveloppe à passerelle-1 : refus boucle.
        retour = e.ajouter_saut(sorties[0].texte, ac.signataire("passerelle-2"), A, p1.nom, MAINTENANT)
        r_boucle = p1.traiter("passerelle-2", retour, MAINTENANT)
        assert r_boucle.code == "boucle"
        assert len(etat.a_envoyer(MAINTENANT)) == 1
    finally:
        etat.fermer()


# --- 2. Bout en bout avec vrais Mosquitto : téléphone -> agent -> agent_reply, puis agent -> agent refusé -------------

@pytest.mark.skipif(not shutil.which("mosquitto"), reason="Mosquitto absent : à lancer dans l'image d'essai")
def test_reponse_agent_reply_au_telephone_de_sa_propre_zone_et_refus_agent_agent(tmp_path):
    r = MondeReel(tmp_path)
    try:
        r.droits("a", "a", sortie=[REGLE_T])
        r.droits("a", "b", sortie=[REGLE_T], entree=[REGLE_T])
        r.droits("b", "a", sortie=[REGLE_T], entree=[REGLE_T])
        r.hubs = {"a": Hub(r, "a")}
        r.fils.append(r.hubs["a"])
        r.mobile = r.appareil(MOBILE)
        r.passerelle()
        r.connecteur("a")
        assert attendre(lambda: r.mobile.raisons)
        r.mobile.c.publish(f"federation/v1/presence/{NOM}", "1", qos=1, retain=True)
        assert attendre(lambda: ("zone-a", "zone-a") in {(q.zone, q.avec) for q in r.etats["passerelle2"].droits(r.locale, reseau.maintenant_utc())}, 25)

        # 1. Le téléphone écrit à l'agent de sa propre zone (zone-a).
        r.mobile.publier(MONTEE + NOM, creer(r, r.telephone, "agent@mobile-x", "claude@serveur-a/principal", "zone-a", "bonjour depuis mobile"))
        assert attendre(lambda: r.hubs["a"].recus, 20)
        recu_agent = r.hubs["a"].recus[0]
        assert recu_agent["text"] == "bonjour depuis mobile" and recu_agent["zone"]["verifiee"] and recu_agent["zone"]["zone_origine"] == "zone-a"

        # 2. L'agent répond directement via agent_reply (qui utilise zone='zone-a' dans Depots).
        r.hubs["a"].outils["agent_reply"](message_id=recu_agent["id"], text="bien reçu dans zone-a")
        assert attendre(lambda: enveloppes(r), 20), r.hubs["a"].recus
        brut_mobile = r.mobile.recus[-1][1]
        verifie = e.verifier(brut_mobile, r.locale, r.services["passerelle2"]._p.vigueur.identifiants,
                             moi=f"{A}/{MOBILE}", deposant=P2, maintenant=reseau.maintenant_utc(), zone="zone-a")
        assert verifie.message.texte == "bien reçu dans zone-a"
        assert [s.nom for s in verifie.chemin] == [f"{A}/connecteur-zone-a", P1, P2]

        # 3. Envoi d'un agent vers un autre agent en passant zone='zone-a' : avis zone_identique, aucune boucle.
        r.hubs["a"].recus.clear()
        envoi_faux = r.hubs["a"].outils["agent_send"](to="claude@serveur-inconnu", text="pas un telephone", zone="zone-a", sujet="questions/x")
        assert attendre(lambda: any("avis" in m.get("zone", {}) for m in r.hubs["a"].recus), 20), r.hubs["a"].recus
        avis_recus = [m for m in r.hubs["a"].recus if "avis" in m.get("zone", {})]
        assert avis_recus[0]["zone"]["avis"]["code"] == "zone_identique"
        assert avis_recus[0]["zone"]["avis"]["definitif"] is True
        assert avis_recus[0]["zone"]["avis"]["id"] == envoi_faux["id"]
        time.sleep(0.5)
        assert len(avis_recus) == 1
    finally:
        r.fermer()
