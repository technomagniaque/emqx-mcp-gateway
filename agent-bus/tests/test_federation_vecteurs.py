"""Vecteurs partagés avec l'application Android : chaque cas valide passe, chaque cas hostile est refusé
**pour la raison annoncée**."""
from __future__ import annotations

import base64
import hmac
import json
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.x509.oid import NameOID

from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import confiance_appareil as ca
from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import cles_ordres as co
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import invitation as i
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation.certificats import lire_certificat
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.numeros import Identifiants
from mqtt_agent_bus.federation.reglages import verifier_reglages
from mqtt_agent_bus.federation.revocations import appliquer, verifier_revocations

V = json.loads((Path(__file__).parent / "vecteurs" / "federation-v1.json").read_text(encoding="utf-8"))
MAINTENANT = l.date_utc(V["maintenant"], "maintenant")


def cas(section):
    return pytest.mark.parametrize("c", section, ids=[c["nom"] for c in section])


def juger(attendu, action):
    """Renvoie le résultat d'un cas valide, ou contrôle le code du refus."""
    if attendu["valide"]:
        return action()
    with pytest.raises(ErreurFederation) as refus:
        action()
    assert refus.value.code == attendu["code"], refus.value
    return None


def confiance(nom="complete"):
    return Confiance.lire(V["confiances"][nom])


@cas(V["lecture_json"])
def test_lecture_json(c):
    juger(c["attendu"], lambda: l.lire_objet(c["texte"], 4096))


@cas(V["confiances_refusees"])
def test_confiance_refusee(c):
    juger(c["attendu"], lambda: Confiance.lire(c["texte"]))


@cas(V["droits"])
def test_document_de_droits(c):
    juger(c["attendu"], lambda: d.verifier_droits(c["document"], confiance(), MAINTENANT))


@cas(V["revocations"])
def test_liste_de_revocation(c):
    liste = juger(c["attendu"], lambda: verifier_revocations(c["document"], confiance(), MAINTENANT))
    if liste:
        assert liste.silencieuse(MAINTENANT) is c["silencieuse"]


# Clés d'ordres que les contrôleurs des vecteurs ont retenues : celles des téléphones a et g.
CLES_ORDRES = [c["document"] for c in V["cles_ordres"] if c["nom"] in ("zone_a", "zone_ab", "groupe_g")]
TELEPHONES_ATTRIBUES = [("zone-a", "organisation-a/serveur-g", "mobile-g")]
# Une clé ne compte qu'accordée : les administrateurs de ces réglages l'ont fait.
REGLAGES = [verifier_reglages(c["document"], confiance(), MAINTENANT) for c in V["reglages"] if c["nom"] in ("complets", "zone_a_deux")]
AVEC_CLES = Identifiants(reglages=REGLAGES, cles_ordres=[co.verifier_cles_ordres(x, confiance(), MAINTENANT) for x in CLES_ORDRES],
                         telephones_attribues=TELEPHONES_ATTRIBUES)
GROUPE_G = [c["document"] for c in V["attributions"] if c["nom"] == "groupe_g"]


def _verifier(c, conf):
    a = {"maintenant": l.date_utc(c["maintenant"], "maintenant")}
    if c["reception"] == "depot":
        return e.verifier_depot(c["enveloppe"], conf, AVEC_CLES, zone=c["zone"], telephone=c["telephone"], **a)
    return e.verifier(c["enveloppe"], conf, AVEC_CLES, moi=c["moi"], deposant=c["deposant"], zone=c["zone"],
                      vers_telephone=c["vers_telephone"], **a)


@cas(V["enveloppes"])
def test_enveloppe(c):
    conf = confiance(c["confiance"])
    if c["revocations"]:
        document = next(r["document"] for r in V["revocations"] if r["nom"] == c["revocations"])
        conf, ecartees = appliquer(conf, [document], MAINTENANT)
        assert ecartees == {}
    etat = Etat(":memory:")
    for cle in c["deja_vus"]:
        etat._base.execute("INSERT INTO vus VALUES (?, ?)", (cle, 2**40))

    def tout():
        verifiee = _verifier(c, conf)
        etat.marquer(verifiee.message, MAINTENANT)
        return verifiee
    verifiee = juger(c["attendu"], tout)
    if verifiee:
        assert (verifiee.auteur is not None) is c["attendu"].get("origine_verifiee", True)
        assert verifiee.message.texte.startswith("Bonjour, « ça » marche ? 🙂\n")


def depot(enveloppe, conf, identifiants=AVEC_CLES):
    corps = json.loads(json.loads(enveloppe)["corps"])
    auteur = lire_certificat(json.loads(enveloppe)["signature"]["cert_pem"])
    cn = auteur.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value.removesuffix("-ordres")
    return e.verifier_depot(enveloppe, conf, identifiants, zone=corps["zone_origine"], maintenant=MAINTENANT,
                            telephone=f"{corps['organisation']}/{cn}" if cn.startswith("telephone-") else None)


@cas(V["attributions"])
def test_document_d_attribution(c):
    juger(c["attendu"], lambda: at.verifier_attribution(c["document"], confiance(), MAINTENANT))


@cas(V["appartenances"])
def test_appartenance(c):
    conf, documents = confiance(), {x["nom"]: x["document"] for x in V["attributions"]}
    env = depot(c["enveloppe"], conf)

    def tout():
        registre = at.Attributions()
        for nom in c["attributions"]:
            registre = registre.avec(at.verifier_attribution(documents[nom], conf, MAINTENANT))
        registre.controler_auteur(env)
        return registre, registre.situer(env, conf, Identifiants(), c["groupe_inscrit"]).groupe_destinataire
    resultat = juger(c["attendu"], tout)
    if resultat:
        assert resultat[1] == c["attendu"]["groupe_destinataire"]


@cas(V["autorisations"])
def test_autorisation(c):
    conf = confiance()
    # « jamais » : cette section juge les règles elles-mêmes ; l'accord exigé est jugé dans « ouvertures ».
    vigueur = idf.en_vigueur([], [x["document"] for x in V["reglages"] if x["nom"] in ("ouverture_jamais", "ouverture_jamais_b")],
                             conf, MAINTENANT)[0]
    env = depot(c["enveloppe"], conf)
    situee = replace(env, groupe_destinataire=c["groupe_destinataire"], situe=True)

    def document(nom):
        return None if nom == "absent" else d.confirmer(d.verifier_droits(V["documents_droits"][nom], conf, MAINTENANT), vigueur, conf)

    def tout():
        if c["sortie"]:
            d.autoriser_sortie(document(c["sortie"]), env)
        if c["entree"]:
            d.autoriser_entree(document(c["entree"]), situee)
        if c["interne"]:
            d.autoriser_interne(document(c["interne"]), situee)
        return True
    juger(c["attendu"], tout)


@cas(V["identifiants"])
def test_document_d_identifiants(c):
    juger(c["attendu"], lambda: idf.verifier_identifiants(c["document"], confiance(), MAINTENANT))


@cas(V["preuves"])
def test_preuve_d_administrateur(c):
    juger(c["attendu"], lambda: idf.lire_preuve(c["preuve"]))


@cas(V["reglages"])
def test_document_de_reglages(c):
    juger(c["attendu"], lambda: rg.verifier_reglages(c["document"], confiance(), MAINTENANT))


@cas(V["cles_ordres"])
def test_document_de_cles_ordres(c):
    juger(c["attendu"], lambda: co.verifier_cles_ordres(c["document"], confiance(), MAINTENANT))


@cas(V["nominations"])
def test_document_de_nominations(c):
    juger(c["attendu"], lambda: nm.verifier_nominations(c["document"], confiance(), MAINTENANT))


def nominations_de(c):
    choisies = [x["document"] for x in V["nominations"] if x["nom"] in c["nominations"]]
    assert len(choisies) == len(c["nominations"])
    return choisies


def droits_de(zone, avec, orgs):
    """Tout est permis sur « questions/* », pour isoler ce que jugent les numéros."""
    regle = {"types": ["agent", "controleur", "souscontroleur", "telephone"], "auteurs": ["*"], "groupes": ["*"], "donnees": True,
             "ordres": True, "sujets": ["questions/*"], "destinataires": ["*"],
             "signataires_ordres": ["organisation-a/controleur-zone-a"]}
    return replace(d.lire_corps_droits(l.ecrire_json({"v": 1, "zone": zone, "avec": avec, "mandats": {o: 1 for o in orgs}, "version": 1,
                                              "emis": l.ecrire_date(MAINTENANT), "sortie": [regle], "entree": [] if zone == avec else [regle],
                                              "ouvertures": []})), confirmes=True)


@cas(V["ouvertures"])
def test_ouverture_d_un_droit(c):
    conf = confiance()
    vigueur, ecartes = idf.en_vigueur([x["document"] for x in V["identifiants"] if x["nom"] in c["identifiants"]],
                                      [x["document"] for x in V["reglages"] if x["nom"] in c["reglages"]], conf, MAINTENANT,
                                      nominations=nominations_de(c), cles_ordres=CLES_ORDRES, attributions=GROUPE_G)
    assert ecartes == {} and len(vigueur.reglages) == len(c["reglages"]) and len(vigueur.documents) == len(c["identifiants"])
    droits = juger(c["attendu"], lambda: d.verifier_droits(c["document"], conf, MAINTENANT))
    if droits:
        assert not droits.confirmes
        apres = d.confirmer(droits, vigueur, conf)
        for sens in ("sortie", "entree"):
            compte = c["attendu"][sens]
            regles = getattr(droits, sens)
            assert getattr(apres, sens) == tuple(r for r, oui in zip(regles, compte, strict=True) if oui)
            assert {r for s, r in apres.en_attente if s == sens} == {r for r, oui in zip(regles, compte, strict=True) if not oui}


@cas(V["cles_accordees"])
def test_cle_d_ordres_accordee(c):
    [document] = [x["document"] for x in V["cles_ordres"] if x["nom"] == c["document"]]
    vigueur, ecartes = idf.en_vigueur([x["document"] for x in V["identifiants"] if x["nom"] in c["identifiants"]], [x["document"] for x in V["reglages"] if x["nom"] in c["reglages"]],
                                      confiance(), MAINTENANT, cles_ordres=[document])
    assert ecartes == {} and len(vigueur.reglages) == len(c["reglages"]) and len(vigueur.documents) == len(c["identifiants"])
    juger({"valide": c["compte"], "code": "cle_ordres_inconnue"}, lambda: vigueur.exiger_cle_ordres("zone-a", c["machine"], c["groupe"], c["cle"]))


@cas(V["numeros"])
def test_numero(c):
    conf = confiance()
    documents = {x["nom"]: x["document"] for x in V["identifiants"]}
    reglages = [x["document"] for x in V["reglages"] if x["nom"] in c["reglages"]]
    assert len(reglages) == len(c["reglages"])
    groupe_g = next(x["document"] for x in V["attributions"] if x["nom"] == "groupe_g")
    attribuees = at.Attributions().avec(at.verifier_attribution(groupe_g, conf, MAINTENANT))
    for ordre in (c["identifiants"], c["identifiants"][::-1]):
        vigueur, ecartes = idf.en_vigueur([documents[n] for n in ordre], reglages, conf, MAINTENANT, nominations=nominations_de(c), cles_ordres=CLES_ORDRES, attributions=GROUPE_G)
        assert ecartes == {}

        def tout():
            env = depot(c["enveloppe"], conf, vigueur)
            m = env.message
            if m.zone_origine == "zone-a":
                attribuees.controler_auteur(env)
            env = attribuees.situer(env, conf, vigueur, c["groupe_inscrit"])
            droits = droits_de(m.zone_destination, m.zone_origine, conf.zone(m.zone_destination).organisations)
            (d.autoriser_interne if c["sens"] == "interne" else d.autoriser_entree)(droits, env)
            return True
        juger(c["attendu"], tout)


def test_octets_signes():
    o = V["octets_signes"]
    sig = base64.b64decode(o["signature_origine"])
    assert e.octets_message(o["corps"]) == base64.b64decode(o["octets_message_b64"])
    assert e.octets_saut(o["corps"], sig, o["saut"]) == base64.b64decode(o["octets_saut_b64"])


def test_temoin_d_invitation():
    """La clé du témoin vient du même secret que K, mais la passerelle ne peut pas la calculer depuis K."""
    n = V["invitation"]
    cle = i.deriver_temoin(n["code"])
    assert cle.hex() == n["cle_temoin_hex"] != n["cle_hex"]
    assert base64.b64encode(i.temoin_appareil(cle, n["corps"])).decode() == n["temoin"]
    assert i.temoin_appareil(cle, n["corps"]) != i.preuve_appareil(cle, n["corps"])


def test_preuves_d_invitation():
    n = V["invitation"]
    identifiant, cle = i.deriver_cle(n["code"])
    assert (identifiant, cle.hex()) == (n["identifiant"], n["cle_hex"])
    assert i.preuve_serveur(cle, n["corps"]) == base64.b64decode(n["preuve_serveur"])
    assert i.preuve_appareil(cle, n["corps"]) == base64.b64decode(n["preuve_appareil"])
    assert n["preuve_serveur"] != n["preuve_appareil"]


@cas(V["invitation"]["saisies"])
def test_saisie_du_code(c):
    code = juger(c["attendu"], lambda: i.normaliser_code(c["saisie"]))
    assert code == c["attendu"].get("code") if c["attendu"]["valide"] else code is None


@cas(V["invitation"]["liens"])
def test_lien_d_invitation(c):
    lien = juger(c["attendu"], lambda: i.lire_lien(c["lien"]))
    if lien:
        assert lien.code == V["invitation"]["code"]


def test_sceau_de_confiance():
    c = V["confiance_appareil"]
    k2 = bytes.fromhex(c["cle_temoin_hex"])
    assert c["cle_temoin_hex"] == V["invitation"]["cle_temoin_hex"] and c["cle_hex"] == V["invitation"]["cle_hex"]
    assert i.sceau_confiance(k2, c["organisation"], c["controleur_groupe"], c["confiance"]) == base64.b64decode(c["sceau"])
    assert hmac.digest(k2, base64.b64decode(c["octets_scelles_b64"]), "sha256") == base64.b64decode(c["sceau"])


@cas(V["confiance_appareil"]["reponses"])
def test_confiance_remise_a_un_appareil(c):
    juger(c["attendu"], lambda: ca.verifier_ouverture(c["corps"], bytes.fromhex(V["confiance_appareil"]["cle_temoin_hex"])))


@cas(V["confiance_appareil"]["certificats"])
def test_certificat_remis_a_un_appareil(c):
    conf = Confiance.lire(V["confiance_appareil"]["confiance"])
    juger(c["attendu"], lambda: ca.verifier_certificat(c["cert_pem"], conf, c["organisation"], c["controleur_groupe"], MAINTENANT))


@cas(V["serveurs_mqtt"])
def test_serveur_mqtt(c):
    conf = Confiance.lire(V["confiances"][c["confiance"]])
    assert juger(c["attendu"], lambda: conf.verifier_serveur(c["cert_pem"], c["organisation"], MAINTENANT)) == c["attendu"].get("nom")


def jouer(c, fin, identites):
    """Textes reçus dans l'ordre, chacun à son heure, puis rôles relus à ``fin`` avec une confiance refaite."""
    etat, locale = Etat(":memory:"), confiance()
    conf = locale
    try:
        for t in c["textes"]:
            recu = l.date_utc(t["recu"], "recu") if "recu" in t else MAINTENANT
            recevoir = getattr(etat, f"recevoir_{t['genre']}")
            selon = locale if t["genre"] in ("vol", "retour", "revocations", "vie", "relais") else conf
            rendu = juger({"valide": t["refus"] is None, "code": t["refus"]}, lambda r=recevoir, t=t, s=selon, q=recu: r(t["document"], s, q))
            if isinstance(rendu, Confiance):
                conf = rendu
        conf = etat.confiance(locale, fin)
    finally:
        etat.fermer()
    for nom, attendu in c["roles"].items():
        x = identites[nom]
        try:
            role = conf.role(conf.verifier(x["cert_pem"], x["organisation"], fin), c["zone"])
        except ErreurFederation as exc:
            role = exc.code
        assert role == attendu, nom


@cas(V["vols"]["cas"])
def test_vol_du_principal(c):
    jouer(c, MAINTENANT, {**V["identites"], "neuf": V["vols"]["nouveau_principal"]})


@cas(V["pannes"]["cas"])
def test_panne_du_principal(c):
    jouer(c, l.date_utc(c["fin"], "fin"), V["identites"])
