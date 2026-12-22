"""Mémoire durable, altérations systématiques et neutralité du code livré."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from test_federation_vecteurs import MAINTENANT, V, confiance

from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import invitation as i
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.adresses import lire_adresse
from mqtt_agent_bus.federation.certificats import Signataire
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.membres import lire_cn

RACINE = Path(__file__).parents[1]


def signataire(nom):
    x = V["identites"][nom]
    return Signataire(x["cert_pem"], x["cle_privee_jetable_pem"])


def cas(nom):
    return next(c for c in V["enveloppes"] if c["nom"] == nom)


def verifier(brut, c, conf=None):
    return e.verifier(brut, conf or confiance(), moi=c["moi"], deposant=c["deposant"], maintenant=MAINTENANT)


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
    e.verifier(c["enveloppe"], confiance(), moi=c["moi"], deposant=c["deposant"], maintenant=limite)
    assert code_de(lambda: etat.marquer(message, limite)) == "rejeu"


def _droits(version, sujets=("*",), mandat=1, avec="zone-b"):
    texte = l.ecrire_json({"v": 1, "zone": "zone-a", "avec": avec, "mandats": {"organisation-a": mandat}, "version": version,
                           "emis": l.ecrire_date(MAINTENANT), "entree": [], "sortie": [
                               {"types": ["agent"], "auteurs": ["*"], "groupes": ["*"], "donnees": True, "ordres": False,
                                "sujets": list(sujets), "destinataires": ["*"]}]})
    brut = d.signer_droits(texte, [("organisation-a", signataire("controleur_a"))])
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


def _liste(version, qui="admin_a", mandat=1, revoques=("ab" * 32,), groupes=(), conf=None):
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": mandat, "version": version,
                           "emis": l.ecrire_date(MAINTENANT), "revoques": list(revoques), "groupes": list(groupes)})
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
        texte = l.ecrire_json({"v": 1, "zone": "zone-ab", "avec": "zone-a", "version": version, "sortie": [], "entree": [],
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
    d.autoriser_sortie(droits, verifier(c["enveloppe"], c))
    assert code_de(lambda: etat.accepter_droits(*_droits(2))) == "mandat_depasse"


def test_origine_non_verifiee_n_appartient_a_aucun_groupe():
    v = replace(verifier(cas("transit_un_saut")["enveloppe"], cas("transit_un_saut")), auteur=None)
    assert code_de(lambda: at.Attributions().controler_auteur(v)) == "origine_non_verifiee"


def test_un_controleur_vole_ne_revoque_pas_le_secours():
    secours = V["identites"]["admin_a"]["cert_pem"]
    marque = Confiance.lire(V["confiances"]["complete"]).verifier(secours, "organisation-a", MAINTENANT).empreinte
    par_controleur = confiance().avec_revocations("organisation-a", "controleur-zone-a", [marque])
    assert par_controleur.verifier(secours, "organisation-a", MAINTENANT).cn == "admin-organisation-a"
    par_secours = confiance().avec_revocations("organisation-a", "admin-organisation-a", [marque])
    assert code_de(lambda: par_secours.verifier(secours, "organisation-a", MAINTENANT)) == "certificat_revoque"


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
    v = e.verifier(c["enveloppe"], confiance(c["confiance"]), zone="zone-a", moi=c["moi"],
                          deposant=c["deposant"], maintenant=MAINTENANT)
    conf = confiance()
    droits = d.verifier_droits(V["documents_droits"]["b_depuis_a"], conf, MAINTENANT)
    inverse = replace(droits, zone="zone-a", avec="zone-b")
    assert v.auteur is None and code_de(lambda: d.autoriser_entree(
        inverse, v, groupe_destinataire=None)) == "origine_non_verifiee"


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
