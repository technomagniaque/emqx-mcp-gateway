"""Inviter, s'inscrire, renouveler, révoquer : cas permis et hostiles, sans réseau."""
from __future__ import annotations

import base64
import json
import stat
import threading
from dataclasses import replace
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

import attestation_outils as o
from federation_outils import MAINTENANT, Autorite, pem_cle
from inscription_outils import JOUR, ORG, SERVEUR, ZONE, Essai, android, b64, csr
from mqtt_agent_bus.federation import invitation as inv
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.certificats import lire_certificat
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.inscription import service as s
from mqtt_agent_bus.inscription.autorite import AutoriteAppareils
from mqtt_agent_bus.inscription.registre import Registre


@pytest.fixture
def e():
    return Essai()


def code_de(f):
    with pytest.raises(ErreurFederation) as exc:
        f()
    return exc.value.code


def marque(e, pem):
    return e.confiance.verifier(pem, ORG, MAINTENANT).empreinte


# --- parcours normal -----------------------------------------------------------------------------
def test_telephone_du_groupe_principal(e):
    i = e.inviter()
    lien = inv.lire_lien(i["lien"])
    assert inv.afficher_code(lien.code) == i["code"] and lien.empreinte_ac == lire_certificat(e.appareils.pem).fingerprint(
        hashes.SHA256()).hex()
    assert i.keys() == {"machine", "expire", "ac", "code", "lien"} and i["machine"] == "mobile-a1"
    ouverture = e.ouvrir(i["code"])
    assert (ouverture["machine"], ouverture["attestations"], ouverture["roles"]) == ("mobile-a1", ["android"], ["tls", "ordres"])
    assert ouverture["controleur"] == "claude@serveur-a" and ouverture["nom_zone"] == "Zone A"
    r = e.inscrire(i["code"])
    tls, ordres = (e.confiance.verifier(r["certificats"][x], ORG, MAINTENANT) for x in ("tls", "ordres"))
    assert (tls.cn, ordres.cn) == ("telephone-mobile-a1", "telephone-mobile-a1-ordres")
    assert tls.groupe == ordres.groupe == f"{ORG}/principal"
    assert tls.cle == e.cle_tls.public_key() and ordres.cle == e.cle_ordres.public_key()
    assert r["machine"] == "mobile-a1" and l.date_utc(r["expire"], "") == MAINTENANT + 90 * JOUR


def test_souscontroleur_recoit_un_identifiant_de_sa_liste(e):
    assert [e.inviter_g()["machine"], e.inviter_g()["machine"]] == ["mobile-g1", "mobile-g2"]
    assert code_de(e.inviter_g) == "aucun_identifiant_libre"
    assert e.inviter_g(type="agent")["machine"] == "ia-g1"


def test_agent_sans_attestation(e):
    i = e.inviter_g(type="agent")
    ouverture = e.ouvrir(i["code"])
    assert ouverture["attestations"] == [] and ouverture["roles"] == ["tls"]
    r = e.inscrire(i["code"], e.corps_agent(ouverture))
    cert = e.confiance.verifier(r["certificats"]["tls"], ORG, MAINTENANT)
    assert (cert.cn, cert.groupe, list(r["certificats"])) == ("agent-ia-g1", f"{ORG}/serveur-g", ["tls"])


def test_contenu_du_certificat_choisi_par_l_autorite(e):
    c = lire_certificat(e.inscrire(e.inviter()["code"])["certificats"]["tls"])
    ext = {type(x.value): x.value for x in c.extensions}
    assert not ext[x509.BasicConstraints].ca and list(ext[x509.ExtendedKeyUsage]) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert ext[x509.KeyUsage].digital_signature and not ext[x509.KeyUsage].key_cert_sign
    assert "choisi" not in c.subject.rfc4514_string()


# --- inviter -------------------------------------------------------------------------------------
def test_qui_peut_inviter(e):
    e.inviter(e.secours)
    e.inviter(groupe="serveur-g", identifiant="mobile-g2")
    assert code_de(lambda: e.inviter(e.chef_g, identifiant="mobile-x")) == "demande_refusee"
    assert code_de(lambda: e.inviter(e.chef_g, groupe="serveur-h", identifiant=None)) == "demande_refusee"
    for cn in ("agent-serveur-g", "telephone-serveur-g", "controleur-zone-b", "connecteur-zone-a", "passerelle-p1"):
        qui = e.racine.signataire(cn)
        assert code_de(lambda: e.inviter(qui, groupe="serveur-g", identifiant=None)) == "demande_refusee", cn
    assert code_de(lambda: e.inviter(e.autre.signataire("controleur-zone-a"))) == "certificat_non_reconnu"
    assert code_de(lambda: e.inviter(zone="zone-b")) == "organisation_hors_zone"


@pytest.mark.parametrize("identifiant", [None, "principal", "mobile-a-ordres", "serveur-g"])
def test_identifiant_reserve_ou_absent(e, identifiant):
    assert code_de(lambda: e.inviter(identifiant=identifiant)) == "requete_invalide"


def test_identifiant_deja_confie_ou_occupe(e):
    assert code_de(lambda: e.inviter(identifiant="mobile-g1")) == "identifiant_non_attribue"
    assert code_de(lambda: e.inviter_g(identifiant="mobile-h1")) == "aucun_identifiant_libre"
    assert code_de(lambda: e.inviter_g(identifiant="ia-g1")) == "aucun_identifiant_libre"      # autre type
    e.inviter()
    assert code_de(e.inviter) == "aucun_identifiant_libre"                                     # déjà invité
    assert code_de(lambda: e.inviter(type="agent")) == "aucun_identifiant_libre"               # tous types confondus


def test_demande_rejouee_ancienne_ou_future(e):
    brut = e.demande()
    e.service.inviter(brut, MAINTENANT)
    assert code_de(lambda: e.service.inviter(brut, MAINTENANT)) == "demande_refusee"
    for ecart in (-600, 121):
        quand = MAINTENANT + timedelta(seconds=ecart)
        assert code_de(lambda: e.service.inviter(e.demande(quand=quand), MAINTENANT)) == "demande_refusee"
    e.service.inviter(e.demande(quand=MAINTENANT + timedelta(seconds=120), identifiant="mobile-a2"), MAINTENANT)


def test_rejeu_encore_refuse_au_dernier_instant(e):
    brut = e.demande(duree_s=300)
    e.service.inviter(brut, MAINTENANT)
    assert code_de(lambda: e.service.inviter(brut, MAINTENANT + timedelta(seconds=599))) == "demande_refusee"
    assert code_de(lambda: e.service.inviter(brut, MAINTENANT + timedelta(seconds=600))) == "demande_refusee"


def test_demande_modifiee(e):
    brut = json.loads(e.demande())
    brut["corps"] = brut["corps"].replace("mobile-a1", "mobile-a9")
    assert code_de(lambda: e.service.inviter(json.dumps(brut), MAINTENANT)) == "signature_invalide"


@pytest.mark.parametrize("champs", [{"duree_s": 299}, {"duree_s": 604801}, {"type": "controleur"}, {"type": "souscontroleur"},
                                    {"proprietaire": "x" * 81}, {"groupe": "Groupe G"}, {"v": 2}, {"role": "x"}])
def test_demande_hors_limites(e, champs):
    assert code_de(lambda: e.inviter(**champs)) in ("champ_invalide", "version_inconnue")


def test_groupe_revoque_n_invite_plus(e):
    e.revoquer(groupes=["serveur-g"])
    assert code_de(e.inviter_g) == "groupe_revoque"
    assert code_de(lambda: e.inviter(groupe="serveur-g", identifiant="mobile-g1")) == "demande_refusee"


def test_deux_invitations_n_ont_jamais_le_meme_identifiant_public(e):
    i = e.inviter(code="AAAA" + "B" * 12)
    autre = {"identifiant": "mobile-a2"}
    assert code_de(lambda: e.inviter(code="AAAA" + "C" * 12, **autre)) == "code_deja_pris"
    e.inscrire(i["code"])
    # Le contrôleur éteint doit retrouver l'inscription sous ce même identifiant : il reste pris sept jours de plus.
    for quand in (MAINTENANT, MAINTENANT + timedelta(hours=1), MAINTENANT + timedelta(hours=1, days=7, seconds=-1)):
        assert code_de(lambda: e.inviter(code="AAAA" + "C" * 12, quand=quand, **autre)) == "code_deja_pris"
    e.inviter(code="AAAA" + "C" * 12, quand=MAINTENANT + timedelta(hours=1, days=7), **autre)


@pytest.mark.parametrize("champs", [{"invitation": "AAA"}, {"invitation": "AAAO"}, {"invitation": "aaaa"}, {"invitation": None},
                                    {"cle": b64(b"k" * 31)}, {"cle": None}, {"cle": "k"}])
def test_identifiant_public_ou_cle_mal_formes(e, champs):
    assert code_de(lambda: e.inviter(**champs)) in ("champ_invalide", "requete_invalide")


# --- le contrôleur récupère ce que l'appareil a signé ------------------------------------------------
def test_le_controleur_recupere_la_demande_et_son_temoin(e):
    i = e.inviter()
    assert code_de(lambda: e.recuperer(i)) == "pas_encore_inscrit"
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    e.inscrire(i["code"], corps)
    r = e.recuperer(i)
    assert json.loads(r["corps"]) == corps
    code = inv.normaliser_code(i["code"])
    assert base64.b64decode(r["temoin"]) == inv.temoin_appareil(inv.deriver_temoin(code), r["corps"])
    # Contrôleur éteint pendant l'inscription : il la retrouve jusqu'à sept jours après la fin de l'invitation.
    fin = MAINTENANT + timedelta(hours=1, days=7)
    assert e.recuperer(i, quand=fin - timedelta(seconds=1)) == r == e.recuperer(i, e.secours)
    assert code_de(lambda: e.recuperer(i, quand=fin)) == "invitation_inconnue"


def test_qui_recupere(e):
    i = e.inviter_g()
    e.inscrire(i["code"])
    e.recuperer(i, e.chef_g)
    j = e.inviter()
    e.inscrire(j["code"])
    assert code_de(lambda: e.recuperer(j, e.chef_g)) == "demande_refusee"
    assert code_de(lambda: e.recuperer(i, e.racine.signataire("souscontroleur-serveur-h"))) == "demande_refusee"
    assert code_de(lambda: e.recuperer(i, e.autre.signataire("controleur-zone-a"))) == "certificat_non_reconnu"
    assert code_de(lambda: e.recuperer(i, zone="zone-b")) == "organisation_hors_zone"
    assert code_de(lambda: e.recuperer({"code": "ZZZZ"})) == "invitation_inconnue"
    for ecart in (-600, 121):
        assert code_de(lambda: e.recuperer(i, emis=l.ecrire_date(MAINTENANT + timedelta(seconds=ecart)))) == "demande_refusee"
    # Une demande d'invitation n'est pas une demande de récupération.
    assert code_de(lambda: e.service.recuperer(e.demande(), MAINTENANT)) == "signature_invalide"


def annuler(e, i, qui=None, quand=MAINTENANT, **plus):
    return e.service.annuler(s.signer_annulation(l.ecrire_json({"v": 1, "zone": ZONE, "invitation": i["code"][:4], "emis": l.ecrire_date(quand), **plus}), qui or e.controleur), quand)


def test_annuler_une_invitation(e):
    """Tout de suite, et son nom redevient libre ; ni un autre groupe, ni une demande faite pour autre chose."""
    i = e.inviter_g()
    for qui, code in ((e.racine.signataire("souscontroleur-serveur-h"), "demande_refusee"), (e.autre.signataire("controleur-zone-a"), "certificat_non_reconnu")):
        assert code_de(lambda q=qui: annuler(e, i, q)) == code
    assert code_de(lambda: annuler(e, i, zone="zone-b")) == "organisation_hors_zone"
    assert code_de(lambda: annuler(e, i, emis=l.ecrire_date(MAINTENANT - timedelta(seconds=600)))) == "demande_refusee"
    recuperation = s.signer_recuperation(l.ecrire_json({"v": 1, "zone": ZONE, "invitation": i["code"][:4], "emis": l.ecrire_date(MAINTENANT)}), e.chef_g)
    assert code_de(lambda: e.service.annuler(recuperation, MAINTENANT)) == "signature_invalide"
    requete = e.requete(i["code"], e.corps_telephone(e.ouvrir(i["code"])))
    assert annuler(e, i, e.chef_g) == {"etat": "annulee", "machine": "mobile-g1"}
    assert code_de(lambda: e.ouvrir(i["code"])) == code_de(lambda: e.service.inscrire(requete, MAINTENANT)) == code_de(lambda: annuler(e, i)) == "invitation_inconnue"
    assert e.inviter_g()["machine"] == "mobile-g1"


def test_annuler_trop_tard(e):
    """L'appareil a déjà ses certificats : l'outil doit le dire, pas faire croire que la porte est fermée."""
    i = e.inviter()
    requete = e.requete(i["code"], e.corps_telephone(e.ouvrir(i["code"])))
    r = e.service.inscrire(requete, MAINTENANT)
    assert annuler(e, i) == {"etat": "utilisee", "machine": "mobile-a1"}
    assert e.service.inscrire(requete, MAINTENANT) == r and e.recuperer(i)


def test_rien_a_recuperer_apres_une_revocation(e):
    i = e.inviter()
    r = e.inscrire(i["code"])
    e.revoquer(marque(e, r["certificats"]["tls"]))
    e.service.suivre_revocations(MAINTENANT)
    assert code_de(lambda: e.recuperer(i)) == "invitation_inconnue"
    j = e.inviter(identifiant="mobile-a2")
    e.inscrire(j["code"])
    e.revoquer(lire_certificat(e.controleur.cert_pem).fingerprint(hashes.SHA256()).hex())
    assert code_de(lambda: e.recuperer(j, e.secours)) == "invitation_inconnue"      # signée par un certificat volé


@pytest.mark.parametrize("temoin", [None, "", b64(b"t" * 31), "absent"])
def test_temoin_obligatoire(e, temoin):
    i = e.inviter()
    brut = json.loads(e.requete(i["code"], e.corps_telephone(e.ouvrir(i["code"]))))
    brut = {c: v for c, v in brut.items() if c != "temoin"} | ({} if temoin == "absent" else {"temoin": temoin})
    assert code_de(lambda: e.service.inscrire(json.dumps(brut), MAINTENANT)) == "champ_invalide"


def test_ni_cle_ni_temoin_au_journal(e, caplog):
    caplog.set_level(0)
    i = e.inviter()
    cle = b64(inv.deriver_cle(inv.normaliser_code(i["code"]))[1])
    e.inscrire(i["code"])
    temoin = e.recuperer(i)["temoin"]
    assert not any(x in caplog.text + json.dumps(e.registre.journal()) for x in (cle, temoin))


def test_page_du_lien_jamais_la_passerelle():
    """Un script de cette page lirait le code après le « # »."""
    code = "ABCD" * 4
    assert inv.creer_lien(SERVEUR, code).startswith("https://invitation.invalid/join#d=")
    assert inv.lire_lien(inv.creer_lien(SERVEUR, code)).serveur == SERVEUR
    hote = SERVEUR.removeprefix("https://").rpartition(":")[0]
    for page in (SERVEUR, f"https://{hote}", f"https://{hote}:9443"):
        assert code_de(lambda: inv.creer_lien(SERVEUR, code, page=page)) == "requete_invalide"
    assert inv.creer_lien(SERVEUR, code, page="https://pages.exemple.com").startswith("https://pages.exemple.com/join#d=")


# --- ouvrir et s'inscrire --------------------------------------------------------------------------
def test_invitation_inconnue_expiree_ou_utilisee_sans_distinction(e):
    assert code_de(lambda: e.ouvrir("ZZZZ-ZZZZ-ZZZZ-ZZZZ")) == "invitation_inconnue"
    i = e.inviter(duree_s=300)
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    tard = MAINTENANT + timedelta(seconds=300)
    assert code_de(lambda: e.ouvrir(i["code"], tard)) == "invitation_inconnue"
    assert code_de(lambda: e.inscrire(i["code"], corps, tard)) == "invitation_inconnue"
    j = e.inviter(quand=tard)                                    # l'identifiant réservé est de nouveau libre
    e.inscrire(j["code"], quand=tard)
    assert code_de(lambda: e.inscrire(j["code"], quand=tard)) == "invitation_inconnue"


def test_le_defi_ne_change_pas_a_chaque_ouverture(e):
    """Sinon un inconnu qui devine l'identifiant public ferait échouer l'inscription en cours."""
    i = e.inviter()
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    e.ouvrir(i["code"])
    e.inscrire(i["code"], corps)


def test_preuve_fausse_ne_brule_pas_le_code(e):
    i = e.inviter()
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    faux = i["code"][:5] + "ZZZZ-ZZZZ-ZZZZ"
    for _ in range(5):
        assert code_de(lambda: e.inscrire(faux, corps)) == "preuve_invalide"
    e.inscrire(i["code"], corps)


def test_preuve_jugee_avant_le_contenu(e):
    i = e.inviter()
    faux = i["code"][:5] + "ZZZZ-ZZZZ-ZZZZ"
    assert code_de(lambda: e.service.inscrire(e.requete(faux, {"id": i["code"][:4], "n'importe": "quoi"}), MAINTENANT)) \
        == "preuve_invalide"


def test_reponse_perdue_la_meme_demande_recoit_la_meme_reponse(e):
    i = e.inviter()
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    assert e.inscrire(i["code"], corps) == e.inscrire(i["code"], corps)
    assert code_de(lambda: e.inscrire(i["code"], {**corps, "appareil": {"nom": "autre"}})) == "invitation_inconnue"
    assert [x for x, _ in e.registre.journal()] == ["invitation", "inscription"]


def test_deux_appareils_en_meme_temps_un_seul_inscrit(tmp_path):
    e = Essai(tmp_path / "r.sqlite")
    i = e.inviter()
    ouverture = e.ouvrir(i["code"])
    requetes = [e.requete(i["code"], e.corps_telephone(ouverture)) for _ in range(6)]
    issues, depart = [], threading.Barrier(len(requetes))

    def lancer(brut):
        depart.wait()
        try:
            issues.append(e.service.inscrire(brut, MAINTENANT)["machine"])
        except ErreurFederation as exc:
            issues.append(exc.code)
    fils = [threading.Thread(target=lancer, args=(r,)) for r in requetes]
    [f.start() for f in fils]
    [f.join() for f in fils]
    assert sorted(issues) == ["invitation_inconnue"] * 5 + ["mobile-a1"]
    assert len(e.registre.membres_actifs()) == 1


def _defaut(e, ouverture, nom):
    c, autre = e.corps_telephone(ouverture), ec.generate_private_key(ec.SECP256R1())
    tls, ordres = c["cles"]
    defi = b"\x07" * 32
    return {
        "autre_defi": lambda: {**c, "defi": b64(defi)},
        "attestation_d_un_autre_defi": lambda: {**c, "cles": [{**tls, "attestation": android(e.telephone.chaine(
            o.description("tls", defi=defi), cle=e.cle_tls))}, ordres]},
        "csr_d_une_autre_cle": lambda: {**c, "cles": [{**tls, "csr_pem": csr(autre)}, ordres]},
        "sans_attestation": lambda: {**c, "cles": [{**tls, "attestation": None}, ordres]},
        "attestation_vide": lambda: {**c, "cles": [{**tls, "attestation": android(None)}, ordres]},
        "attestation_apple": lambda: {**c, "cles": [{**tls, "attestation": {**tls["attestation"], "genre": "apple"}}, ordres]},
        "attestation_inconnue": lambda: {**c, "cles": [{**tls, "attestation": {**tls["attestation"], "genre": "autre"}}, ordres]},
        "attestation_sans_genre": lambda: {**c, "cles": [{**tls, "attestation": {"donnees": "x"}}, ordres]},
        "attestation_ancien_champ": lambda: {**c, "cles": [
            {"role": "tls", "csr_pem": tls["csr_pem"], "attestation_pem": tls["attestation"]["donnees"]}, ordres]},
        "cle_d_ordres_absente": lambda: {**c, "cles": [tls]},
        "aucune_cle": lambda: {**c, "cles": []},
        "cles_inversees": lambda: {**c, "cles": [ordres, tls]},
        "deux_fois_tls": lambda: {**c, "cles": [tls, tls]},
        "meme_cle_pour_les_deux": lambda: e.corps_telephone(ouverture, autre, autre),
        "attestation_tls_comme_ordres": lambda: {**c, "cles": [tls, {**ordres, "attestation": tls["attestation"]}]},
        "csr_pour_la_cle_d_ordres": lambda: {**c, "cles": [tls, {**ordres, "csr_pem": csr(e.cle_ordres)}]},
        "role_faux": lambda: {**c, "cles": [{**tls, "role": "ordres"}, ordres]},
        "champ_inconnu": lambda: {**c, "type": "controleur"},
        "nom_trop_long": lambda: {**c, "appareil": {"nom": "x" * 81}},
    }[nom]()


@pytest.mark.parametrize("nom,code", [
    ("autre_defi", "requete_invalide"), ("attestation_d_un_autre_defi", "attestation_refusee"),
    ("csr_d_une_autre_cle", "cle_refusee"), ("sans_attestation", "champ_invalide"),
    ("attestation_vide", "attestation_refusee"), ("attestation_apple", "attestation_non_prise_en_charge"),
    ("attestation_inconnue", "champ_invalide"), ("attestation_sans_genre", "champ_invalide"),
    ("attestation_ancien_champ", "champ_invalide"),
    ("cle_d_ordres_absente", "cle_refusee"), ("aucune_cle", "cle_refusee"), ("cles_inversees", "champ_invalide"),
    ("deux_fois_tls", "champ_invalide"), ("meme_cle_pour_les_deux", "cle_refusee"),
    ("attestation_tls_comme_ordres", "attestation_refusee"), ("csr_pour_la_cle_d_ordres", "champ_invalide"),
    ("role_faux", "requete_invalide"), ("champ_inconnu", "champ_invalide"), ("nom_trop_long", "champ_invalide")])
def test_inscription_refusee_sans_bruler_le_code(e, nom, code):
    i = e.inviter()
    ouverture = e.ouvrir(i["code"])
    mauvais = _defaut(e, ouverture, nom)
    assert code_de(lambda: e.inscrire(i["code"], mauvais)) == code
    e.inscrire(i["code"])


def _csr_abimee():
    texte = csr(ec.generate_private_key(ec.SECP256R1())).splitlines()
    ligne = list(texte[-3])
    ligne[10] = "A" if ligne[10] != "A" else "B"
    return "\n".join([*texte[:-3], "".join(ligne), *texte[-2:]])


@pytest.mark.parametrize("fabrique", [
    lambda: csr(ec.generate_private_key(ec.SECP384R1())), lambda: csr(rsa.generate_private_key(65537, 2048)),
    lambda: "", lambda: None, lambda: "é", lambda: "A" * 5000, _csr_abimee,
    lambda: x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(
        ed25519.Ed25519PrivateKey.generate(), None).public_bytes(o.serialization.Encoding.PEM).decode()])
def test_demande_de_certificat_refusee(e, fabrique):
    i = e.inviter_g(type="agent")
    corps = e.corps_agent(e.ouvrir(i["code"]))
    corps["cles"][0]["csr_pem"] = fabrique()
    assert code_de(lambda: e.inscrire(i["code"], corps)) == "cle_refusee"


def test_attestation_non_admise_pour_un_agent(e):
    i = e.inviter_g(type="agent")
    corps = e.corps_agent(e.ouvrir(i["code"]))
    corps["cles"][0]["attestation"] = {"genre": "android", "donnees": ""}
    assert code_de(lambda: e.inscrire(i["code"], corps)) == "champ_invalide"


def test_droit_retire_entre_l_invitation_et_l_inscription(e):
    i = e.inviter(groupe="serveur-g", identifiant="mobile-g1")     # signée par le contrôleur, que rien ne touche ici
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    e.attribuer("serveur-g", telephones=[], agents=[], version=2)
    assert code_de(lambda: e.inscrire(i["code"], corps)) == "identifiant_non_attribue"
    e.attribuer("serveur-g", telephones=["mobile-g1"], agents=[], version=3)
    e.revoquer(groupes=["serveur-g"])
    assert code_de(lambda: e.inscrire(i["code"], corps)) == "groupe_revoque"
    assert e.registre.membres_actifs() == []                      # rien d'écrit à moitié


# --- renouveler, révoquer ----------------------------------------------------------------------------
def test_renouvellement_avec_les_memes_cles(e):
    r = e.inscrire(e.inviter()["code"])["certificats"]
    assert e.renouveler(r["tls"])["certificats"] == r             # trop tôt : les mêmes certificats
    quand = MAINTENANT + 60 * JOUR
    n = e.renouveler(r["tls"], quand=quand)
    assert l.date_utc(n["expire"], "") == quand + 90 * JOUR
    for role in ("tls", "ordres"):
        ancien, nouveau = lire_certificat(r[role]), lire_certificat(n["certificats"][role])
        assert ancien.public_key() == nouveau.public_key() and ancien.subject == nouveau.subject
        assert ancien.serial_number != nouveau.serial_number
    assert e.renouveler(r["tls"], quand=quand) == n               # réponse perdue : la même
    assert e.renouveler(n["certificats"]["tls"], ["ordres"], quand)["certificats"] == {"ordres": n["certificats"]["ordres"]}


def test_renouvellement_refuse(e):
    r = e.inscrire(e.inviter()["code"])["certificats"]
    assert code_de(lambda: e.renouveler(r["ordres"])) == "appareil_revoque"         # la clé d'ordres n'ouvre pas de connexion
    assert code_de(lambda: e.renouveler(e.chef_g.cert_pem)) == "appareil_revoque"   # inconnu du registre
    assert code_de(lambda: e.renouveler(r["tls"], quand=MAINTENANT + 91 * JOUR)) == "appareil_revoque"
    for roles in ([], ["tls", "tls"], ["tls", "ordres", "tls"], ["admin"]):
        assert code_de(lambda: e.renouveler(r["tls"], roles)) in ("champ_invalide", "requete_invalide")
    agent = e.inviter_g(type="agent")
    a = e.inscrire(agent["code"], e.corps_agent(e.ouvrir(agent["code"])))["certificats"]
    assert code_de(lambda: e.renouveler(a["tls"], ["ordres"])) == "requete_invalide"


@pytest.mark.parametrize("revoque", ["ancien_tls", "ancien_ordres", "nouveau_tls"])
def test_un_seul_certificat_revoque_suffit(e, revoque):
    """Un voleur renouvelle juste avant la révocation : l'autre certificat ne le sauve pas."""
    r = e.inscrire(e.inviter()["code"])["certificats"]
    quand = MAINTENANT + 60 * JOUR
    n = e.renouveler(r["tls"], quand=quand)["certificats"]
    e.revoquer(marque(e, r["tls"]) if revoque == "ancien_tls" else marque(e, r["ordres"]) if revoque == "ancien_ordres"
               else e.confiance.verifier(n["tls"], ORG, quand).empreinte)
    for pem in (r["tls"], n["tls"]):
        assert code_de(lambda: e.renouveler(pem, quand=quand)) == "appareil_revoque"
    # Les trois autres empreintes, redemandées à chaque appel tant que la liste en vigueur ne les contient pas : un arrêt
    # du programme entre les deux ne doit pas laisser vivre le certificat renouvelé par le voleur.
    restantes = e.service.suivre_revocations(quand)
    assert len(set(restantes)) == 3 and e.service.suivre_revocations(quand) == restantes
    e.revoquer(*restantes, par="controleur-zone-a")
    assert e.service.suivre_revocations(quand) == []


def test_identifiant_libere_par_une_revocation(e):
    r = e.inscrire(e.inviter()["code"])["certificats"]
    assert code_de(e.inviter) == "aucun_identifiant_libre"
    e.revoquer(marque(e, r["tls"]))
    e.service.suivre_revocations(MAINTENANT)
    numeros = {lire_certificat(p).serial_number for p in r.values()}
    for e.fermes in (set(), set([*numeros][:1])):                 # il peut encore se connecter, au moins avec un de ses certificats
        assert code_de(e.inviter) == "nom_a_liberer"
    e.fermes = numeros
    n = e.inscrire(e.inviter()["code"])["certificats"]
    assert code_de(lambda: e.renouveler(r["tls"])) == "appareil_revoque"
    assert e.renouveler(n["tls"])["machine"] == "mobile-a1"


def test_nom_a_liberer_saute_ou_attendu(e):
    """Sans nom demandé, le suivant de la liste ; et tout se libère à la fin des certificats, même si aucune liste n'est jamais posée."""
    r = e.inscrire(e.inviter_g()["code"])["certificats"]
    e.revoquer(marque(e, r["tls"]))
    e.service.suivre_revocations(MAINTENANT)
    assert e.inviter_g()["machine"] == "mobile-g2" and code_de(e.inviter_g) == "aucun_identifiant_libre"
    assert e.inviter_g(quand=MAINTENANT + 91 * JOUR)["machine"] == "mobile-g1"


def test_la_reponse_gardee_disparait_avec_la_revocation(e):
    i = e.inviter()
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    r = e.inscrire(i["code"], corps)
    e.revoquer(marque(e, r["certificats"]["tls"]))
    e.service.suivre_revocations(MAINTENANT)
    assert code_de(lambda: e.inscrire(i["code"], corps)) == "invitation_inconnue"


def test_groupe_revoque_membres_et_invitations(e):
    r = e.inscrire(e.inviter_g()["code"])["certificats"]
    i, autre = e.inviter_g(), e.inviter()
    e.revoquer(groupes=["serveur-g"])
    assert code_de(lambda: e.renouveler(r["tls"])) == "appareil_revoque"
    assert e.service.suivre_revocations(MAINTENANT) == []          # le groupe révoqué couvre déjà tous ses certificats
    assert code_de(lambda: e.ouvrir(i["code"])) == "invitation_inconnue"
    e.ouvrir(autre["code"])


def test_identifiant_retire_de_la_liste(e):
    r = e.inscrire(e.inviter_g()["code"])["certificats"]
    i = e.inviter_g()
    e.attribuer("serveur-g", telephones=[], agents=[], version=2)
    assert code_de(lambda: e.renouveler(r["tls"])) == "appareil_revoque"
    e.service.suivre_revocations(MAINTENANT)
    assert code_de(lambda: e.ouvrir(i["code"])) == "invitation_inconnue"


@pytest.mark.parametrize("suivi", [False, True])
@pytest.mark.parametrize("qui", ["controleur", "secours", "chef_g"])
def test_invitation_annulee_avec_le_certificat_qui_l_a_signee(e, qui, suivi):
    """Un voleur du principal se prépare des invitations, puis entre après la déclaration du vol."""
    signataire = getattr(e, qui)
    i = e.inviter_g(duree_s=604800) if qui == "chef_g" else e.inviter(signataire, duree_s=604800)
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    if qui == "secours":
        e.confiance.revoques |= {marque(e, signataire.cert_pem)}
    else:
        e.revoquer(marque(e, signataire.cert_pem))
    if suivi:
        e.service.suivre_revocations(MAINTENANT)
        assert e.registre.journal()[-1][0] == "invitation_annulee"
    tard = MAINTENANT + 6 * JOUR
    assert code_de(lambda: e.ouvrir(i["code"], tard)) == "invitation_inconnue"
    assert code_de(lambda: e.inscrire(i["code"], corps, tard)) == "invitation_inconnue"
    assert e.registre.membres_actifs() == []


def test_principal_restaure_sous_le_meme_nom(e):
    """Même nom, nouveau certificat : ses invitations valent, celles du certificat volé non."""
    volee = e.inviter(identifiant="mobile-a1")
    e.revoquer(marque(e, e.controleur.cert_pem))
    e.controleur = e.racine.signataire("controleur-zone-a")
    bonne = e.inviter(identifiant="mobile-a2")
    assert code_de(lambda: e.ouvrir(volee["code"])) == "invitation_inconnue"
    e.inscrire(bonne["code"])


def test_invitation_garde_sa_valeur_si_le_certificat_du_signataire_expire(e):
    e.controleur = e.racine.signataire("controleur-zone-a", duree=22 * JOUR)
    i = e.inviter(duree_s=604800)
    e.service.suivre_revocations(MAINTENANT + 2 * JOUR)
    e.inscrire(i["code"], quand=MAINTENANT + 2 * JOUR)


def test_appareils_inscrits_par_un_certificat_vole(e):
    """Pour la revue par un humain ; rien n'est révoqué d'office."""
    vole = marque(e, e.controleur.cert_pem)
    e.inscrire(e.inviter()["code"])
    e.inscrire(e.inviter(e.secours, identifiant="mobile-a2")["code"])
    assert [m["identifiant"] for m in e.registre.membres_invites_par(vole)] == ["mobile-a1"]


def test_une_anomalie_n_arrete_pas_le_suivi_des_autres(e):
    """L'ancre d'un ancien intermédiaire est retirée : ses membres sont signalés, les autres suivis quand même."""
    e.inscrire(e.inviter()["code"])
    ancienne, e.appareils = e.appareils, Autorite("appareils a bis")
    orgs = e.confiance.organisations
    orgs[ORG] = replace(orgs[ORG], ancres_appareils=(*orgs[ORG].ancres_appareils, e.appareils.cert))
    e.service = e.demarrer()
    texte = json.loads(e.texte_confiance)                          # le contrôleur épingle aussi la nouvelle
    texte["organisations"][ORG]["ac_appareils_pem"] += e.appareils.pem
    e.texte_confiance = json.dumps(texte)
    r = e.inscrire(e.inviter(identifiant="mobile-a2")["code"])["certificats"]
    e.revoquer(marque(e, r["tls"]))
    orgs[ORG] = replace(orgs[ORG], ancres_appareils=tuple(a for a in orgs[ORG].ancres_appareils if a != ancienne.cert))
    e.service.suivre_revocations(MAINTENANT)
    assert e.service.suivre_revocations(MAINTENANT) == [marque(e, r["ordres"])]
    signal = ("anomalie", {"zone": "zone-a", "machine": "mobile-a1", "raison": "certificat_non_reconnu"})
    assert e.registre.journal().count(signal) == 1                 # deux passages, un seul signalement
    assert [m["identifiant"] for m in e.registre.membres_actifs()] == ["mobile-a1"]


def test_le_service_refuse_une_autorite_mal_rangee(e):
    """Rangée avec l'autorité hors ligne, la sienne pourrait émettre un contrôleur : il ne démarre pas."""
    orgs = e.confiance.organisations
    bonne = orgs[ORG]
    orgs[ORG] = replace(bonne, ancres=(*bonne.ancres, e.appareils.cert), ancres_appareils=())
    with pytest.raises(ValueError, match="hors ligne"):
        e.demarrer()
    orgs[ORG] = replace(bonne, ancres_appareils=())
    with pytest.raises(ValueError, match="pas épinglée"):
        e.demarrer()
    orgs[ORG] = replace(bonne, ancres=(*bonne.ancres, e.appareils.cert))
    with pytest.raises(ValueError, match="hors ligne"):
        e.demarrer()
    orgs[ORG] = bonne
    e.demarrer()


def test_un_telephone_ne_prend_pas_le_nom_de_la_machine_du_controleur(e):
    assert code_de(lambda: e.inviter(identifiant="serveur-a")) == "requete_invalide"
    e.attribuer("serveur-g", telephones=["serveur-a"], agents=[], version=2)
    assert code_de(e.inviter_g) == "aucun_identifiant_libre"
    e.attribuer("serveur-g", telephones=[], agents=["serveur-a"], version=3)
    assert code_de(lambda: e.inviter_g(type="agent")) == "aucun_identifiant_libre"
    e.attribuer("serveur-g", telephones=[], agents=[], version=4)
    e.inviter(identifiant="serveur-a", type="agent")               # l'agent de cette machine, lui, existe bien


# --- identifiants volés, levés, suspendus ---------------------------------------------------------------
def test_telephone_vole_puis_remplace_sans_refaire_les_droits(e):
    vole = e.inscrire(e.inviter_g(identifiant="mobile-g1")["code"])["certificats"]
    e.declarer({"mobile-g1": 2})
    # Avant même le passage du suivi, le voleur ne renouvelle rien.
    assert code_de(lambda: e.renouveler(vole["tls"])) == "appareil_revoque"
    assert set(e.service.suivre_revocations(MAINTENANT)) == {marque(e, x) for x in vole.values()}
    nouveau = e.inviter_g(identifiant="mobile-g1")                 # l'attribution n'a pas changé
    assert nouveau["machine"] == "mobile-g1.r2"
    r = e.inscrire(nouveau["code"])
    tls = e.confiance.verifier(r["certificats"]["tls"], ORG, MAINTENANT)
    assert (r["machine"], tls.cn, tls.groupe) == ("mobile-g1.r2", "telephone-mobile-g1.r2", f"{ORG}/serveur-g")
    assert e.confiance.verifier(r["certificats"]["ordres"], ORG, MAINTENANT).cn == "telephone-mobile-g1.r2-ordres"
    assert e.renouveler(r["certificats"]["tls"])["certificats"] == r["certificats"]
    assert code_de(lambda: e.inviter_g(identifiant="mobile-g1")) == "aucun_identifiant_libre"
    assert code_de(lambda: e.inviter(identifiant="mobile-a1.r2")) == "champ_invalide"      # jamais choisi à la main


def test_vol_sans_remplacant_autorise(e):
    """Bloquer agit tout de suite ; réinscrire attend la preuve."""
    r = e.inscrire(e.inviter()["code"])["certificats"]
    e.declarer(bloques={"mobile-a1": 1})
    assert code_de(lambda: e.renouveler(r["tls"])) == "appareil_revoque"
    assert len(e.service.suivre_revocations(MAINTENANT)) == 2
    assert code_de(e.inviter) == "aucun_identifiant_libre"
    e.declarer({"mobile-a1": 2})
    assert e.inviter()["machine"] == "mobile-a1.r2"


def test_nom_d_une_cle_d_administrateur_jamais_inscrit(e):
    e.declarer()
    assert code_de(lambda: e.inviter(identifiant="cle-bureau")) == "aucun_identifiant_libre"


def test_vol_declare_entre_l_invitation_et_l_inscription(e):
    i = e.inviter()
    corps = e.corps_telephone(e.ouvrir(i["code"]))
    e.declarer({"mobile-a1": 2})
    assert code_de(lambda: e.inscrire(i["code"], corps)) == "identifiant_perime"
    e.service.suivre_revocations(MAINTENANT)
    assert code_de(lambda: e.ouvrir(i["code"])) == "invitation_inconnue"
    assert e.inviter()["machine"] == "mobile-a1.r2"


def test_vol_leve_le_remplacant_tombe(e):
    e.declarer({"mobile-a1": 2})
    r = e.inscrire(e.inviter()["code"])["certificats"]
    e.declarer(leves={"mobile-a1": 2})
    assert len(e.service.suivre_revocations(MAINTENANT)) == 2
    assert code_de(lambda: e.renouveler(r["tls"])) == "appareil_revoque"
    assert e.inviter()["machine"] == "mobile-a1"


def test_suspension_garde_l_identifiant_et_les_cles(e):
    r = e.inscrire(e.inviter_g()["code"])["certificats"]
    e.declarer(suspendus=["mobile-g1"])
    assert e.service.suivre_revocations(MAINTENANT) == []
    assert code_de(lambda: e.renouveler(r["tls"])) == "identifiant_suspendu"
    assert code_de(lambda: e.inviter_g(identifiant="mobile-g1")) == "aucun_identifiant_libre"
    e.declarer()
    e.service.suivre_revocations(MAINTENANT)
    assert e.renouveler(r["tls"])["certificats"] == r


def test_suspension_plus_longue_que_les_certificats(e):
    """L'identifiant reste réservé, pendant et après : jamais donné d'office à un autre, seulement s'il est demandé."""
    e.attribuer("serveur-g", telephones=[], agents=["ia-g1", "ia-g2"], version=2)

    def inviter(quand=MAINTENANT, **plus):
        return e.inviter_g(quand=quand, type="agent", **plus)

    def inscrire(i, quand=MAINTENANT):
        e.inscrire(i["code"], e.corps_agent(e.ouvrir(i["code"], quand)), quand)
    inscrire(inviter())
    e.declarer(suspendus=["ia-g1"])
    e.service.suivre_revocations(MAINTENANT)
    tard = MAINTENANT + 100 * JOUR
    assert inviter(tard)["machine"] == "ia-g2"
    assert code_de(lambda: inviter(tard, identifiant="ia-g1")) == "aucun_identifiant_libre"
    e.declarer()
    e.service.suivre_revocations(tard)
    assert code_de(lambda: inviter(tard)) == "aucun_identifiant_libre"
    i = inviter(tard, identifiant="ia-g1")
    assert i["machine"] == "ia-g1"
    inscrire(i, tard)
    tres_tard = tard + 100 * JOUR                                  # la réservation ne survit pas au retour du téléphone
    e.service.suivre_revocations(tres_tard)
    assert inviter(tres_tard)["machine"] == "ia-g1"


def test_souscontroleur_vole_ou_suspendu_n_invite_plus(e):
    i = e.inviter_g()
    e.declarer(suspendus=["serveur-g"])
    assert code_de(e.inviter_g) == "identifiant_suspendu"
    e.ouvrir(i["code"])                                            # suspendre arrête ses ordres, pas son groupe
    e.declarer({"serveur-g": 2})
    assert code_de(e.inviter_g) == "identifiant_perime"
    assert code_de(lambda: e.ouvrir(i["code"])) == "invitation_inconnue"
    e.chef_g = e.racine.signataire("souscontroleur-serveur-g.r2")
    assert e.inviter_g(identifiant="mobile-g2")["machine"] == "mobile-g2"


def test_nom_trop_long_pour_un_futur_remplacant(e):
    assert code_de(lambda: e.inviter(identifiant="a" * 42)) == "champ_invalide"
    e.declarer({"a" * 41: 9999})
    r = e.inscrire(e.inviter(identifiant="a" * 41)["code"])
    assert len(e.confiance.verifier(r["certificats"]["ordres"], ORG, MAINTENANT).cn) == 64


# --- secrets, fichiers, démarrage -----------------------------------------------------------------------
def test_ni_code_ni_cle_gardes_apres_usage(tmp_path):
    chemin = tmp_path / "r.sqlite"
    e = Essai(chemin)
    assert stat.S_IMODE(chemin.stat().st_mode) == 0o600
    i = e.inviter(proprietaire="téléphone de test", duree_s=300)
    code = inv.normaliser_code(i["code"])
    cle = inv.deriver_cle(code)[1]
    r = e.inscrire(i["code"])
    assert "téléphone de test" not in json.dumps([r, e.registre.journal()], ensure_ascii=False)
    with e.registre.transaction(MAINTENANT + timedelta(seconds=300)):
        pass
    e.registre.fermer()
    octets = chemin.read_bytes()
    assert code[4:].encode() not in octets and cle not in octets


def test_registre_garde_apres_un_redemarrage(tmp_path):
    e = Essai(tmp_path / "r.sqlite")
    brut, i = e.demande(identifiant="mobile-a2"), e.inviter()
    e.service.inviter(brut, MAINTENANT)
    r = e.inscrire(i["code"])["certificats"]
    e.registre.fermer()
    e.registre = Registre(tmp_path / "r.sqlite")
    e.service = e.demarrer()
    assert e.renouveler(r["tls"])["certificats"] == r
    assert code_de(lambda: e.service.inviter(brut, MAINTENANT)) == "demande_refusee"


def test_autorite_non_epinglee_refusee_au_demarrage(e):
    inconnue = Autorite("inconnue")
    with pytest.raises(ValueError):
        e.demarrer(autorite=AutoriteAppareils(inconnue.pem, pem_cle(inconnue.cle)))
    assert code_de(lambda: AutoriteAppareils(e.appareils.pem, pem_cle(inconnue.cle))) == "cle_refusee"


@pytest.mark.parametrize("cn", ["controleur-zone-a", "souscontroleur-x", "admin-organisation-a", "connecteur-zone-a"])
def test_l_autorite_n_emet_que_des_telephones_et_des_agents(e, cn):
    a = AutoriteAppareils(e.appareils.pem, pem_cle(e.appareils.cle))
    with pytest.raises(ValueError):
        a.emettre(ec.generate_private_key(ec.SECP256R1()).public_key(), cn, "principal", MAINTENANT)


def test_certificat_jamais_plus_long_que_son_autorite(e):
    a = AutoriteAppareils(e.appareils.pem, pem_cle(e.appareils.cle))
    quand = a.cert.not_valid_after_utc - JOUR
    c = lire_certificat(a.emettre(ec.generate_private_key(ec.SECP256R1()).public_key(), "agent-x", "principal", quand))
    assert c.not_valid_after_utc == a.cert.not_valid_after_utc


def test_erreurs_publiques_sans_detail():
    assert s.erreur_publique(ErreurFederation("groupe_revoque", "détail interne"))["erreur"] == "appareil_revoque"
    r = s.erreur_publique(ErreurFederation("identifiant_non_attribue", "détail interne"))
    assert r["erreur"] == "requete_invalide" and "interne" not in r["message"]
    assert s.erreur_publique(ErreurFederation("preuve_invalide", "x")) == {"erreur": "preuve_invalide", "message": "x"}


def test_l_autorite_ne_signe_qu_une_cle_p256(e):
    a = AutoriteAppareils(e.appareils.pem, pem_cle(e.appareils.cle))
    for cle in (ec.generate_private_key(ec.SECP384R1()), rsa.generate_private_key(65537, 2048)):
        assert code_de(lambda: a.emettre(cle.public_key(), "agent-x", "principal", MAINTENANT)) == "cle_refusee"
