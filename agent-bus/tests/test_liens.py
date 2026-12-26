"""Certificats de lien : ils ouvrent la porte d'une seule passerelle, à un seul membre, et ne prouvent jamais une identité."""
from __future__ import annotations

import ipaddress
import json
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID
from test_demandes import code, lieu, modele  # noqa: F401

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import demandes as dm
from mqtt_agent_bus.federation import liens as li
from mqtt_agent_bus.federation.certificats import lire_certificat, verifier_feuille
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.phrase import ouvrir
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.inscription.autorite import signer_feuille
from test_demandes import PHRASE

MEMBRE, PASSERELLE = "organisation-b/connecteur-zone-b", "organisation-a/passerelle-p1"


@pytest.fixture
def ac(lieu):  # noqa: F811
    cert, coffre = ad.lire_autorite(lieu.org, "liens")
    return cert, ouvrir(coffre, PHRASE)


def neuve():
    return ec.generate_private_key(ec.SECP256R1()).public_key()


def emettre(ac, membre=MEMBRE, passerelle=PASSERELLE, quand=None):
    return li.emettre(*ac, li.Lien(membre, passerelle), neuve(), quand or maintenant_utc())


def test_le_certificat_dit_pour_qui_et_pour_quelle_passerelle(ac):
    pem = emettre(ac)
    cert = lire_certificat(pem)
    assert li.lire_lien(pem) == li.Lien(MEMBRE, PASSERELLE) and cert.subject.rfc4514_string() == "CN=connecteur-zone-b"     # Mosquitto ne lit que le CN
    li.juger(pem, ac[0], MEMBRE, PASSERELLE, maintenant_utc())
    assert timedelta(days=360) < cert.not_valid_after_utc - maintenant_utc() <= li.VIE < dm.VIE


@pytest.mark.parametrize("membre,passerelle,dit", [
    (MEMBRE, "organisation-a/passerelle-p2", "lien_d_une_autre_passerelle"), (MEMBRE, "organisation-c/passerelle-p1", "lien_d_une_autre_passerelle"),
    ("organisation-c/connecteur-zone-b", PASSERELLE, "lien_d_un_autre_membre"), ("organisation-b/connecteur-zone-c", PASSERELLE, "lien_d_un_autre_membre")])
def test_ailleurs_ou_pour_un_autre_il_est_refuse(ac, membre, passerelle, dit):
    with pytest.raises(ErreurFederation, match=dit):
        li.juger(emettre(ac), ac[0], membre, passerelle, maintenant_utc())


def test_expire_ou_d_une_autre_autorite(ac, lieu):  # noqa: F811
    with pytest.raises(ErreurFederation, match="certificat_expire"):
        li.juger(emettre(ac), ac[0], MEMBRE, PASSERELLE, maintenant_utc() + li.VIE + timedelta(days=1))
    autre = ad.lire_autorite(lieu.org, "organisation")
    vrai = li.Lien(MEMBRE, PASSERELLE)
    faux = signer_feuille(autre[0], ouvrir(autre[1], PHRASE), neuve(), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, vrai.cn)]), x509.ExtendedKeyUsageOID.CLIENT_AUTH,
                          maintenant_utc(), li.VIE, x509.SubjectAlternativeName([x509.UniformResourceIdentifier(vrai.champ)]))
    with pytest.raises(ErreurFederation):
        li.juger(faux, ac[0], MEMBRE, PASSERELLE, maintenant_utc())


def test_un_lien_n_est_pas_un_membre_et_un_membre_n_est_pas_un_lien(ac, lieu):  # noqa: F811
    organisation, coffre = ad.lire_autorite(lieu.org, "organisation")
    lien = emettre(ac, "organisation-a/connecteur-zone-a")
    with pytest.raises(ErreurFederation):
        verifier_feuille(lien, "organisation-a", (organisation,), (), frozenset(), maintenant_utc())
    (i,) = dm.identites("connecteur", "zone-a")
    membre = dm.certifier(organisation, ouvrir(coffre, PHRASE), [(i, neuve())], maintenant_utc())[i.nom]
    verifier_feuille(membre, "organisation-a", (organisation,), (), frozenset(), maintenant_utc())
    for autorite in (ac[0], organisation):         # même avec la mauvaise autorité en main, il lui manque le champ
        with pytest.raises(ErreurFederation):
            li.juger(membre, autorite, "organisation-a/connecteur-zone-a", PASSERELLE, maintenant_utc())


@pytest.mark.parametrize("membre,passerelle", [
    ("organisation-b/agent-x", PASSERELLE), ("organisation-b/telephone-x", PASSERELLE), ("organisation-b/controleur-zone-b", PASSERELLE), ("connecteur-zone-b", PASSERELLE),
    (MEMBRE, "organisation-a/connecteur-p1"), (MEMBRE, "passerelle-p1"), (PASSERELLE, PASSERELLE), ("organisation-b/connecteur-a:b", PASSERELLE)])
def test_liens_impossibles(membre, passerelle):
    with pytest.raises(ErreurFederation):
        li.Lien(membre, passerelle)


@pytest.mark.parametrize("champs", [
    [], ["agentbus-lien:v1:" + MEMBRE], ["agentbus-lien:v2:" + MEMBRE + ":" + PASSERELLE], ["agentbus-lien:v1:" + MEMBRE + ":" + PASSERELLE] * 2,
    ["agentbus-lien:v1:organisation-b/connecteur-autre:" + PASSERELLE]])
def test_champ_absent_double_ou_contraire_au_nom(ac, champs):
    san = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(c) for c in champs]) if champs else None
    nom = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "connecteur-zone-b")])
    pem = signer_feuille(*ac, neuve(), nom, x509.ExtendedKeyUsageOID.CLIENT_AUTH, maintenant_utc(), li.VIE, san)
    with pytest.raises(ErreurFederation, match="lien_refuse"):
        li.lire_lien(pem)


def test_registre_un_nom_n_est_donne_qu_a_un_seul_membre(ac):
    r = li.inscrire({}, [emettre(ac)])
    r2 = li.inscrire(r, [emettre(ac), emettre(ac, passerelle="organisation-a/passerelle-p2"), emettre(ac, "organisation-c/connecteur-zone-c")])
    assert li.lire_registre(li.ecrire_registre(r2)) == r2 and [len(r2[m]) for m in sorted(r2)] == [3, 1] and len(r[MEMBRE]) == 1
    intrus = emettre(ac, "organisation-c/connecteur-zone-b", "organisation-a/passerelle-p2")                    # le même CN, d'une autre organisation
    for registre, pems in ((r, [intrus]), ({}, [emettre(ac), intrus]), (li.revoquer(r, MEMBRE, maintenant_utc()), [intrus])):
        with pytest.raises(ErreurFederation, match="nom_deja_donne"):
            li.inscrire(registre, pems)


def test_la_liste_nomme_tous_les_liens_revoques_et_eux_seuls(ac):
    p2 = "organisation-a/passerelle-p2"
    pems = [emettre(ac), emettre(ac, passerelle=p2), emettre(ac), emettre(ac, "organisation-c/connecteur-zone-c")]
    r, t = li.inscrire({}, pems), maintenant_utc()
    vide = x509.load_pem_x509_crl(li.liste(*ac, r, t).encode())
    assert not list(vide) and vide.is_signature_valid(ac[0].public_key())
    assert vide.next_update_utc == ac[0].not_valid_after_utc                                           # une liste expirée fermerait la porte à tous

    def dans(registre):
        crl = x509.load_pem_x509_crl(li.liste(*ac, registre, t).encode())
        return [crl.get_revoked_certificate_by_serial_number(lire_certificat(p).serial_number) is not None for p in pems]
    un = li.revoquer(r, MEMBRE, t, p2)
    assert dans(un) == [False, True, False, False]
    tous = li.revoquer(li.lire_registre(li.ecrire_registre(un)), MEMBRE, t + timedelta(hours=1))
    assert dans(tous) == [True, True, True, False] and [e.revoque for e in tous[MEMBRE] if e.passerelle == p2] == [t.replace(microsecond=0)]
    assert dans(li.inscrire(tous, [emettre(ac)])) == [True, True, True, False]                         # un lien neuf ne pardonne pas les anciens


def test_revoquer_ce_qui_n_existe_pas_se_dit(ac):
    r, t = li.inscrire({}, [emettre(ac)]), maintenant_utc()
    for membre, passerelle in (("organisation-c/connecteur-zone-c", None), (MEMBRE, "organisation-a/passerelle-p2")):
        with pytest.raises(ErreurFederation, match="lien_inconnu"):
            li.revoquer(r, membre, t, passerelle)
    with pytest.raises(ErreurFederation, match="lien_inconnu"):
        li.revoquer(li.revoquer(r, MEMBRE, t), MEMBRE, t)


BON = '{"passerelle":"organisation-a/passerelle-p1","serie":"1f","fin":"2027-01-01T00:00:00Z","revoque":null}'


@pytest.mark.parametrize("liens", [
    '"organisation-b/connecteur-x":[' + BON + '],"organisation-c/connecteur-x":[' + BON.replace("1f", "2f") + "]", '"organisation-b/connecteur-x":[]', '"organisation-b/agent-x":[' + BON + "]",
    '"organisation-b/connecteur-x":[' + BON + "," + BON + "]", '"organisation-b/connecteur-x":[' + BON.replace("1f", "xx") + "]", '"organisation-b/connecteur-x":[' + BON.replace(',"revoque":null', "") + "]"])
def test_registre_abime_refuse(liens):
    li.lire_registre('{"v":1,"liens":{"organisation-b/connecteur-x":[' + BON + "]}}")
    for texte in ('{"v":1,"liens":{' + liens + "}}", "", "{}", '{"v":2,"liens":{}}'):
        with pytest.raises(ErreurFederation):
            li.lire_registre(texte)


def test_un_registre_trop_grand_n_est_pas_ecrit(monkeypatch, ac):
    """Écrit, il ne se relirait plus, et les deux copies seraient perdues ensemble."""
    r = li.inscrire({}, [emettre(ac)])
    monkeypatch.setattr(li, "MAX_REGISTRE", len(li.ecrire_registre(r)) - 1)
    with pytest.raises(ErreurFederation):
        li.ecrire_registre(r)


SERVICE = PASSERELLE + "+service"


def test_certificat_de_service_inscrit_et_revocable_comme_un_lien(ac):
    pem = li.emettre(*ac, li.Service(PASSERELLE), neuve(), maintenant_utc())
    assert lire_certificat(pem).subject.rfc4514_string() == "CN=passerelle-p1\\+service" and li.lire_lien(pem) == li.Service(PASSERELLE)
    li.juger(pem, ac[0], SERVICE, PASSERELLE, maintenant_utc())
    r = li.inscrire({}, [pem, emettre(ac)])
    assert li.lire_registre(li.ecrire_registre(r)) == r and set(r) == {SERVICE, MEMBRE}
    crl = x509.load_pem_x509_crl(li.liste(*ac, li.revoquer(r, SERVICE, maintenant_utc()), maintenant_utc()).encode())
    assert [x.serial_number for x in crl] == [lire_certificat(pem).serial_number]


def test_ni_un_lien_pour_un_service_ni_l_inverse(ac):
    voisine = "organisation-b/passerelle-p1"
    service, lien = li.emettre(*ac, li.Service(PASSERELLE), neuve(), maintenant_utc()), emettre(ac, voisine)
    for pem, membre, passerelle in ((service, voisine, PASSERELLE), (service, PASSERELLE, PASSERELLE), (lien, SERVICE, PASSERELLE),
                                    (service, "organisation-a/passerelle-p2+service", "organisation-a/passerelle-p2"), (service, SERVICE, "organisation-a/passerelle-p2")):
        with pytest.raises(ErreurFederation):
            li.juger(pem, ac[0], membre, passerelle, maintenant_utc())
    for nom in ("organisation-a/connecteur-p1", "passerelle-p1", SERVICE, "organisation-a/" + "passerelle-" + "x" * 46):
        with pytest.raises(ErreurFederation):
            li.Service(nom)
    li.Service("organisation-a/passerelle-" + "x" * 45)


@pytest.mark.parametrize("cn,champ", [
    ("passerelle-p1", "agentbus-service:v1:" + PASSERELLE), ("passerelle-p1+service", f"agentbus-lien:v1:organisation-b/passerelle-p1:{PASSERELLE}"),
    ("passerelle-p1+service", "agentbus-service:v1:organisation-a/passerelle-p2"), ("passerelle-p1+service", f"agentbus-service:v1:{PASSERELLE}:{PASSERELLE}")])
def test_service_au_champ_contraire_au_nom(ac, cn, champ):
    nom, san = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)]), x509.SubjectAlternativeName([x509.UniformResourceIdentifier(champ)])
    with pytest.raises(ErreurFederation):
        li.lire_lien(signer_feuille(*ac, neuve(), nom, x509.ExtendedKeyUsageOID.CLIENT_AUTH, maintenant_utc(), li.VIE, san))


def test_l_autorite_d_une_organisation_n_ouvre_que_ses_passerelles(ac):
    """Un lien pour la passerelle d'une autre n'ouvrirait rien ; un service, lui, prendrait un nom qui n'est pas à elle."""
    for x in (li.Lien(MEMBRE, "organisation-c/passerelle-p1"), li.Service("organisation-b/passerelle-p1")):
        with pytest.raises(ErreurFederation, match="passerelle_etrangere"):
            li.emettre(*ac, x, neuve(), maintenant_utc())


def test_une_passerelle_au_nom_trop_long_est_refusee_des_la_demande():
    """Son certificat de service ne tiendrait pas dans les 64 caractères d'un CN : mieux vaut le dire avant de la créer."""
    dm.identites("passerelle", "x" * 45, adresses=["p.example"])
    with pytest.raises(ErreurFederation, match="champ_invalide"):
        dm.identites("passerelle", "x" * 46, adresses=["p.example"])


def fait_main(sujet, champ=None):
    cle = ec.generate_private_key(ec.SECP256R1())
    nom, t = x509.Name(sujet), maintenant_utc()
    c = x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key()).serial_number(5).not_valid_before(t).not_valid_after(t + timedelta(days=1))
    return (c.add_extension(x509.SubjectAlternativeName([champ]), critical=False) if champ else c).sign(cle, hashes.SHA256())


CN, BITS = NameOID.COMMON_NAME, NameOID.X500_UNIQUE_IDENTIFIER


@pytest.mark.parametrize("sujet", [[], [x509.NameAttribute(CN, "organisation-a")], [x509.NameAttribute(CN, "organisation-b liens"), x509.NameAttribute(CN, "organisation-a liens")],
                                   [x509.NameAttribute(BITS, b"organisation-a liens", _ASN1Type.BitString)]])
def test_ce_n_est_pas_l_autorite_des_liens(sujet):
    assert li.organisation_des_liens(fait_main([x509.NameAttribute(CN, "organisation-a liens")])) == "organisation-a"
    assert code(lambda: li.organisation_des_liens(fait_main(sujet))) == "certificat_non_reconnu"


def test_un_champ_d_un_autre_genre_n_est_pas_un_lien():
    champ, nom = li.Lien(MEMBRE, PASSERELLE).champ, [x509.NameAttribute(CN, "connecteur-zone-b")]
    lire = lambda x: li.lire_lien(fait_main(nom, x).public_bytes(serialization.Encoding.PEM).decode())  # noqa: E731
    assert lire(x509.UniformResourceIdentifier(champ)) == li.Lien(MEMBRE, PASSERELLE)
    for faux in (x509.DNSName(champ), x509.IPAddress(ipaddress.ip_address("::1"))):
        assert code(lambda: lire(faux)) == "lien_refuse"


@pytest.mark.parametrize("liens,dit", [({MEMBRE: []}, "registre_abime"), ([], "champ_invalide"), *(({MEMBRE: [{"passerelle": PASSERELLE, "serie": s, "fin": "2027-01-01T00:00:00Z", "revoque": None}]},
                                                                                                    "champ_invalide") for s in (5, "", "05", "A", "f" * 41))])
def test_registre_mal_ecrit(liens, dit):
    assert code(lambda: li.lire_registre(json.dumps({"v": 1, "liens": liens}))) == dit


def test_le_refus_dit_vers_quelle_passerelle():
    for passerelle, dit in ((PASSERELLE, True), (None, False)):
        with pytest.raises(ErreurFederation) as exc:
            li.revoquer({}, MEMBRE, maintenant_utc(), passerelle)
        assert (f"vers {PASSERELLE}" in exc.value.message) is dit
