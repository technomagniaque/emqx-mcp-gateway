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


def test_registre_un_nom_n_est_donne_qu_a_un_seul_membre():
    r = li.lire_registre(None)
    r = li.inscrire(r, [li.Lien(MEMBRE, PASSERELLE)])
    assert li.inscrire(r, [li.Lien(MEMBRE, PASSERELLE)]) == r                                          # renouveler ne change rien
    r2 = li.inscrire(r, [li.Lien(MEMBRE, "organisation-a/passerelle-p2"), li.Lien("organisation-c/connecteur-zone-c", PASSERELLE)])
    assert li.lire_registre(li.ecrire_registre(r2)) == r2 and set(r) < set(r2)
    for essai in ([li.Lien("organisation-c/connecteur-zone-b", PASSERELLE)],                           # le même CN, d'une autre organisation
                  [li.Lien("organisation-c/connecteur-zone-b", "organisation-a/passerelle-p2")]):
        with pytest.raises(ErreurFederation, match="nom_deja_donne"):
            li.inscrire(r, essai)
    with pytest.raises(ErreurFederation, match="nom_deja_donne"):                                      # deux demandes du même voyage
        li.inscrire({}, [li.Lien(MEMBRE, PASSERELLE), li.Lien("organisation-c/connecteur-zone-b", PASSERELLE)])


@pytest.mark.parametrize("texte", ["", "{", "{}", '{"v":2,"liens":{}}', '{"v":1,"liens":{"organisation-b/connecteur-zone-b":"connecteur-autre"}}',
                                   '{"v":1,"liens":{"organisation-b/connecteur-x":"connecteur-x","organisation-c/connecteur-x":"connecteur-x"}}'])
def test_registre_abime_refuse(texte):
    with pytest.raises(ErreurFederation):
        li.lire_registre(texte)
