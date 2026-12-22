"""Mémoire durable, altérations systématiques et neutralité du code livré."""
from __future__ import annotations

import json
import re
import stat
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from test_federation_vecteurs import MAINTENANT, V, confiance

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


def _droits(version, sujets=("*",)):
    texte = l.ecrire_json({"v": 1, "zone": "zone-a", "avec": "zone-b", "version": version,
                           "emis": l.ecrire_date(MAINTENANT), "entree": [], "sortie": [
                               {"types": ["agent"], "auteurs": ["*"], "donnees": True, "ordres": False,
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


def test_revocations_gardees_au_redemarrage(tmp_path):
    def liste(version):
        texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "version": version,
                               "emis": l.ecrire_date(MAINTENANT), "revoques": ["ab" * 32]})
        brut = r.signer_revocations(texte, signataire("admin_a"))
        return r.verifier_revocations(brut, confiance(), MAINTENANT), brut
    etat = Etat(tmp_path / "e.sqlite")
    etat.accepter_revocations(*liste(2))
    etat.fermer()
    etat = Etat(tmp_path / "e.sqlite")
    assert code_de(lambda: etat.accepter_revocations(*liste(1))) == "document_ancien"
    gardee = r.verifier_revocations(etat.documents("revocations")[0], confiance(), MAINTENANT)
    assert gardee.revoques == ("ab" * 32,) and etat.documents("droits") == []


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


def test_rien_du_homelab_dans_le_produit():
    """Produit pour tous : aucun nom, adresse ni autorité de l'infrastructure de son auteur."""
    interdits = re.compile(r"homelab|apart-lab|agy-cli|pixel|ffjd|etienne|étienne|technomagniaque|etituxedo|"
                           r"192\.168\.(?:0|1|5)\.|sn\.mynetname", re.I)
    fichiers = [*(RACINE / "src/mqtt_agent_bus/federation").rglob("*.py"),
                *(RACINE / "deploy/passerelle").rglob("*"), *(RACINE / "tests/vecteurs").glob("*")]
    trouves = [f"{f.name}:{n}" for f in fichiers if f.is_file()
               for n, ligne in enumerate(f.read_text(encoding="utf-8").splitlines(), 1) if interdits.search(ligne)]
    assert len(fichiers) > 8 and trouves == []
