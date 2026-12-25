"""Certificats de lien : ils ouvrent la porte d'une seule passerelle, à un seul membre, et ne prouvent jamais une identité."""
from __future__ import annotations

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from test_demandes import lieu, modele  # noqa: F401

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import demandes as dm
from mqtt_agent_bus.federation import liens as li
from mqtt_agent_bus.federation.certificats import lire_certificat, verifier_feuille
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.phrase import ouvrir
from mqtt_agent_bus.federation.reseau import maintenant_utc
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
    faux = li.emettre(autre[0], ouvrir(autre[1], PHRASE), li.Lien(MEMBRE, PASSERELLE), neuve(), maintenant_utc())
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
    from mqtt_agent_bus.inscription.autorite import signer_feuille
    san = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(c) for c in champs]) if champs else None
    nom = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "connecteur-zone-b")])
    pem = signer_feuille(*ac, neuve(), nom, x509.ExtendedKeyUsageOID.CLIENT_AUTH, maintenant_utc(), li.VIE, san)
    with pytest.raises(ErreurFederation, match="lien_refuse"):
        li.lire_lien(pem)


def test_registre_un_nom_n_est_donne_qu_a_un_seul_membre(ac):
    r = li.inscrire(li.lire_registre(None), [emettre(ac)])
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
