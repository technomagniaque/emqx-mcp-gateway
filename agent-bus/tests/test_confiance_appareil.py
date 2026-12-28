"""La confiance d'un appareil vient de celui qui l'invite, jamais de la passerelle."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID as U
from federation_outils import MAINTENANT, Autorite
from inscription_outils import ORG, ZONE, Essai, b64

from mqtt_agent_bus.federation import confiance_appareil as ca
from mqtt_agent_bus.federation import invitation as inv
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.inscription.service import signer_demande


@pytest.fixture
def e():
    return Essai()


def code_de(action):
    with pytest.raises(ErreurFederation) as refus:
        action()
    return refus.value.code


def rendu(e, i):
    """(corps d'``ouvrir``, K2)"""
    public, _ = inv.deriver_cle(inv.normaliser_code(i["code"]))
    r = e.service.ouvrir(l.ecrire_json({"v": 2, "id": public, "nonce": b64(b"n" * 32)}), MAINTENANT)
    return json.loads(r["corps"]), inv.deriver_temoin(inv.normaliser_code(i["code"]))


def juger(corps, k2, **plus):
    return ca.verifier_ouverture(l.ecrire_json({**corps, **plus}), k2)


def test_l_appareil_distingue_les_deux_autorites(e):
    conf = juger(*rendu(e, e.inviter()))
    vraie, _ = e.racine.emettre("passerelle-1")
    assert conf.verifier(vraie, ORG, MAINTENANT).cn == "passerelle-1"
    fausse, _ = e.appareils.emettre("passerelle-1")
    assert code_de(lambda: conf.verifier(fausse, ORG, MAINTENANT)) == "autorite_non_permise"
    assert list(conf.zones) == [ZONE] and list(conf.organisations) == [ORG]


def test_agent_et_sous_controleur_aussi(e):
    juger(*rendu(e, e.inviter(type="agent", identifiant="ia-a1")))
    juger(*rendu(e, e.inviter_g()))


@pytest.mark.parametrize("champ", ["confiance", "sceau", "controleur_groupe"])
def test_champ_obligatoire(e, champ):
    corps, k2 = rendu(e, e.inviter())
    del corps[champ]
    assert code_de(lambda: juger(corps, k2)) == "champ_invalide"
    demande = json.loads(e.demande())
    texte = json.loads(demande["corps"])
    del texte[champ]
    assert code_de(lambda: e.service.inviter(signer_demande(l.ecrire_json(texte), e.controleur), MAINTENANT)) == "champ_invalide"


def test_passerelle_volee(e):
    """Elle connaît K et tout ce qui passe par elle, pas K2."""
    corps, k2 = rendu(e, e.inviter())
    objet = json.loads(corps["confiance"])
    faux = Autorite("fausse")
    objet["organisations"][ORG]["ac_pem"] = faux.pem
    change = l.ecrire_json(objet)
    k = inv.deriver_cle(inv.normaliser_code(e.code))[1]
    for sceau in (corps["sceau"], b64(inv.sceau_confiance(k, ORG, None, change)), b64(inv.preuve_serveur(k, change)), b64(bytes(32))):
        assert code_de(lambda s=sceau: juger(corps, k2, confiance=change, sceau=s)) == "sceau_invalide"
    # Ni un témoin que l'appareil a fait, ni le sceau d'une autre invitation.
    assert code_de(lambda: juger(corps, k2, sceau=b64(inv.temoin_appareil(k2, corps["confiance"])))) == "sceau_invalide"
    autre, _ = rendu(e, e.inviter(identifiant="mobile-a2"))
    assert code_de(lambda: juger(corps, k2, sceau=autre["sceau"])) == "sceau_invalide"


def test_annonces_de_la_passerelle(e):
    corps, k2 = rendu(e, e.inviter())
    for plus in ({"zone": "zone-b"}, {"criticite": "critique"}, {"controleur": "claude@ailleurs"}, {"ca_pem": Autorite("x").pem},
                 {"ca_pem": e.racine.pem}):
        assert code_de(lambda p=plus: juger(corps, k2, **p)) == "confiance_incoherente"
    assert code_de(lambda: juger(corps, k2, organisation="organisation-b")) == "sceau_invalide"


def test_zone_a_deux():
    """L'organisation de l'appareil est scellée : la passerelle ne le fait pas passer chez l'autre."""
    a, b, ligne_a, ligne_b = (Autorite(n) for n in "abcd")
    entiere = l.ecrire_json({
        "v": 1, "certificats_revoques": ["ab" * 32],
        "organisations": {o: {"ac_pem": x.pem, "ac_appareils_pem": y.pem, "revoquee": False}
                          for o, x, y in (("org-a", a, ligne_a), ("org-b", b, ligne_b), ("org-c", Autorite("e"), Autorite("f")))},
        "zones": {"zone-ab": {"organisations": ["org-a", "org-b"], "criticite": "standard",
                              "controleurs": {"org-a": "claude@s", "org-b": "claude@s"}},
                  "zone-c": {"organisations": ["org-c"], "criticite": "standard", "controleurs": {}}}})
    texte = ca.reduire(entiere, "zone-ab")
    lue = json.loads(texte)
    assert set(lue["organisations"]) == {"org-a", "org-b"} and lue["certificats_revoques"] == ["ab" * 32]
    k2 = b"k" * 32
    corps = {"organisation": "org-a", "zone": "zone-ab", "criticite": "standard", "controleur": "claude@s", "controleur_groupe": None, "ca_pem": ligne_a.pem,
             "confiance": texte, "sceau": ca.sceller(k2, "org-a", None, texte)}
    juger(corps, k2)
    assert code_de(lambda: juger(corps, k2, organisation="org-b", ca_pem=ligne_b.pem)) == "sceau_invalide"
    assert code_de(lambda: ca.reduire(entiere, "zone-x")) == "zone_inconnue"
    assert code_de(lambda: ca.lire(entiere)) == "champ_invalide"
    de_trop = {**json.loads(entiere), "zones": lue["zones"]}
    assert code_de(lambda: ca.lire(l.ecrire_json(de_trop))) == "champ_invalide"
    hors = l.ecrire_json({**json.loads(entiere), "certificats_revoques": [f"{n:064x}" for n in range(1000)]})
    assert code_de(lambda: ca.reduire(hors, "zone-ab")) == "confiance_trop_grande"


def _autre(e, **champs):
    objet = json.loads(ca.reduire(e.texte_confiance, ZONE))
    objet["organisations"][ORG].update(champs)
    return l.ecrire_json(objet)


def test_un_sous_controleur_vole_ne_change_pas_les_autorites(e):
    """Il scelle avec son propre code ; la passerelle compare donc à la confiance de l'organisation."""
    for confiance in (_autre(e, ac_pem=Autorite("fausse").pem), _autre(e, ac_appareils_pem="")):
        assert code_de(lambda c=confiance: e.inviter_g(confiance=c)) == "demande_refusee"
    z = json.loads(ca.reduire(e.texte_confiance, ZONE))
    z["zones"][ZONE]["controleurs"] = {ORG: "claude@ailleurs"}
    assert code_de(lambda: e.inviter(confiance=l.ecrire_json(z))) == "demande_refusee"
    assert code_de(lambda: e.inviter(confiance=ca.reduire(e.texte_confiance, "zone-b"))) == "demande_refusee"
    e.inviter_g()


def test_confiance_changee_entre_temps(e):
    """L'invitation tombe : l'appareil commencerait avec une confiance périmée."""
    i = e.inviter()
    objet = json.loads(e.texte_confiance)
    objet["zones"][ZONE]["controleurs"] = {ORG: "claude@serveur-neuf"}
    e.confiance = type(e.confiance).lire(l.ecrire_json(objet))
    assert code_de(lambda: e.ouvrir(i["code"])) == "invitation_inconnue"
    e.service.suivre_revocations(MAINTENANT)
    assert ("invitation_annulee", {"zone": ZONE, "groupe": "principal", "machine": "mobile-a1"}) in e.registre.journal()


def test_rien_ne_reste_apres_la_fin(e):
    i = e.inviter()
    e.inscrire(i["code"])
    with e.registre.transaction(MAINTENANT + timedelta(hours=2)) as r:
        ligne = r.invitation_connue(i["code"][:4])
    assert ligne["cle"] is None and ligne["confiance"] is None and ligne["sceau"] is None


def test_serveur_mqtt_de_la_passerelle(e):
    conf = juger(*rendu(e, e.inviter()))
    bon, _ = e.racine.emettre("passerelle-1", eku=U.SERVER_AUTH)
    assert conf.verifier_serveur(bon, ORG, MAINTENANT) == f"{ORG}/passerelle-1"
    assert code_de(lambda: conf.verifier(bon, ORG, MAINTENANT)) == "certificat_invalide"         # il ne signe aucun saut
    for pem, code in ((e.racine.emettre("passerelle-1")[0], "certificat_invalide"),
                      (e.appareils.emettre("passerelle-1", eku=U.SERVER_AUTH)[0], "certificat_non_reconnu"),
                      (e.racine.emettre("connecteur-zone-a", eku=U.SERVER_AUTH)[0], "type_refuse"),
                      (e.autre.emettre("passerelle-1", eku=U.SERVER_AUTH)[0], "certificat_non_reconnu")):
        assert code_de(lambda p=pem: conf.verifier_serveur(p, ORG, MAINTENANT)) == code
    coupee = conf.avec_revocations(ORG, f"admin-{ORG}", [empreinte(lire_certificat(bon))])
    assert code_de(lambda: coupee.verifier_serveur(bon, ORG, MAINTENANT)) == "certificat_revoque"


def _avec(texte, **champs):
    return l.ecrire_json({**json.loads(texte), **champs})


def test_revocations_de_la_passerelle_jamais_oubliees(e):
    """La confiance remise en contient au moins autant : un sous-contrôleur volé ne cache pas une révocation à ses appareils."""
    un, deux = "ab" * 32, "cd" * 32
    e.texte_confiance = _avec(e.texte_confiance, certificats_revoques=[un])
    e.confiance = type(e.confiance).lire(e.texte_confiance)
    entiere = ca.reduire(e.texte_confiance, ZONE)
    assert code_de(lambda: e.inviter_g(confiance=_avec(entiere, certificats_revoques=[]))) == "demande_refusee"
    assert code_de(lambda: e.inviter_g(confiance=_avec(entiere, certificats_revoques=[deux]))) == "demande_refusee"
    i = e.inviter_g(confiance=_avec(entiere, certificats_revoques=[deux, un]))      # le contrôleur peut en savoir plus
    e.ouvrir(i["code"])
    e.confiance = type(e.confiance).lire(_avec(e.texte_confiance, certificats_revoques=[un, "ef" * 32]))
    assert code_de(lambda: e.ouvrir(i["code"])) == "invitation_inconnue"


def test_autorite_des_appareils_suivante_connue_d_avance(e):
    """Deux autorités épinglées dès le départ : le service passe à la seconde sans réinviter personne."""
    suivante = Autorite("appareils a, suivante")
    objet = json.loads(e.texte_confiance)
    objet["organisations"][ORG]["ac_appareils_pem"] += suivante.pem
    e.texte_confiance = l.ecrire_json(objet)
    e.confiance = type(e.confiance).lire(e.texte_confiance)
    i = e.inviter()
    conf = juger(*rendu(e, i))
    ancien = e.inscrire(i["code"])["certificats"]["tls"]
    premiere, e.appareils = e.appareils, suivante
    e.service = e.demarrer()
    plus_tard = MAINTENANT + timedelta(days=50)
    neuf = e.renouveler(ancien, quand=plus_tard)
    for pem in neuf["certificats"].values():
        lu = conf.verifier(pem, ORG, plus_tard)
        assert lu.ac_appareils == {empreinte(suivante.cert)}
    assert neuf["ca_pem"] == suivante.pem
    juger(*rendu(e, e.inviter(identifiant="mobile-a2")))
    # La première volée et révoquée : tout ce qu'elle a émis tombe, pas ce que la suivante a émis.
    coupee = conf.avec_revocations(ORG, f"admin-{ORG}", [empreinte(premiere.cert)])
    assert code_de(lambda: coupee.verifier(ancien, ORG, MAINTENANT)) == "certificat_revoque"
    coupee.verifier(neuf["certificats"]["tls"], ORG, plus_tard)


def test_l_appareil_apprend_qui_dirige_son_groupe(e):
    """Sous sceau : la passerelle ne peut ni le changer, ni le taire, ni le remplacer par « personne »."""
    corps, k2 = rendu(e, e.inviter_g())
    assert corps["controleur_groupe"] == "claude@serveur-g"
    conf = juger(corps, k2)
    for faux in ("claude@serveur-h", "codex@serveur-g", "claude@serveur-g/x", None):
        assert code_de(lambda f=faux: juger(corps, k2, controleur_groupe=f)) == "sceau_invalide"
    principal, k2p = rendu(e, e.inviter())
    assert principal["controleur_groupe"] is None
    assert code_de(lambda: juger(principal, k2p, controleur_groupe="claude@serveur-g")) == "sceau_invalide"
    pem = e.inscrire(e.inviter_g()["code"])["certificats"]["tls"]
    assert ca.verifier_certificat(pem, conf, ORG, "claude@serveur-g", MAINTENANT).groupe == f"{ORG}/serveur-g"
    for chef in ("claude@serveur-h", None):
        assert code_de(lambda c=chef: ca.verifier_certificat(pem, conf, ORG, c, MAINTENANT)) == "confiance_incoherente"


@pytest.mark.parametrize("chef", ["", "claude", "claude@", "*@serveur-g", "claude@*", "claude@serveur-g\n", "claude@serveur-g\nx", "claude@serveur-g.r2", 7, ["claude@serveur-g"]])
def test_controleur_de_groupe_mal_ecrit(e, chef):
    """Refusé avant le sceau, des deux côtés : une chaîne vide se scellerait comme ``null``."""
    corps, k2 = rendu(e, e.inviter())
    attendu = "destinataire_joker" if "*" in str(chef) else "champ_invalide"
    assert code_de(lambda: juger(corps, k2, controleur_groupe=chef)) == attendu
    assert code_de(lambda: inv.sceau_confiance(k2, ORG, chef, corps["confiance"])) == attendu
    demande = json.loads(e.demande(qui=e.chef_g, groupe="serveur-g", identifiant=None))
    texte = l.ecrire_json({**json.loads(demande["corps"]), "controleur_groupe": chef})
    assert code_de(lambda: e.service.inviter(signer_demande(texte, e.chef_g), MAINTENANT)) == attendu


def test_le_controleur_annonce_dirige_bien_ce_groupe(e):
    for plus in ({"controleur_groupe": "claude@serveur-h"}, {"controleur_groupe": None}):
        assert code_de(lambda p=plus: e.inviter_g(**p)) == "confiance_incoherente"
    assert code_de(lambda: e.inviter(controleur_groupe="claude@serveur-g")) == "confiance_incoherente"


def test_ancien_sceau_refuse(e):
    corps, k2 = rendu(e, e.inviter())
    ancien = inv._preuve(k2, b"agentbus-confiance-v1\n", f"{ORG}\n{corps['confiance']}")
    assert code_de(lambda: juger(corps, k2, sceau=b64(ancien))) == "sceau_invalide"
