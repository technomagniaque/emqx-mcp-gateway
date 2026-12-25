"""Créer une zone et la clé d'un administrateur : ce qui sort est accepté tel quel par les services."""
from __future__ import annotations

import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as se
from cryptography.hazmat.primitives.asymmetric import ec
from test_demandes import PHRASE, admin, lieu, modele, noms  # noqa: F401

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import demandes as dm
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.numeros import Reglages
from mqtt_agent_bus.federation.preuves import empreinte_cle
from mqtt_agent_bus.federation.reglages import octets_accord, signer_reglages, verifier_reglages
from mqtt_agent_bus.federation.certificats import Signataire
from mqtt_agent_bus.federation.reseau import maintenant_utc

ZONE = ("--criticite", "critique", "--controleur", "claude@serveur-a")


def test_une_zone_neuve_accepte_les_reglages_de_son_secours(lieu):  # noqa: F811
    """De bout en bout, sans téléphone : organisation, zone, secours, administrateur à phrase, puis des réglages jugés comme par un service."""
    d = lieu.racine
    lieu.terminal = False
    assert admin("creer-zone", "zone-a", "--autorites", lieu.org, *ZONE, "--dossier", d / "z") == 0
    lieu.terminal, lieu.phrases = True, [PHRASE]
    assert admin("creer-cle", "admin-a", "--genre", "phrase", "--dossier", d / "adm") == 0
    fiche, cle = json.loads((d / "adm" / "administrateur-admin-a.json").read_text()), ph.ouvrir((d / "adm" / "administrateur-admin-a.cle").read_text(), PHRASE)
    assert fiche == {"admin-a": {"genre": "phrase", "groupe": None, "cle": empreinte_cle(cle.public_key())}}
    ac, cle_ac = ad.ouvrir_autorite(lieu.org, "organisation", PHRASE)
    dm.demander(d / "s", "secours", "organisation-a", phrase=PHRASE)
    demande = dm.lire_demande((d / "s" / "a-certifier" / "admin-organisation-a.demande").read_text())
    cert = dm.certifier(ac, cle_ac, [demande], maintenant_utc())["admin-organisation-a"]
    brute = ph.ouvrir((d / "s" / "admin-organisation-a.cle").read_text(), PHRASE).private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption())
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "version": 1, "emis": l.ecrire_date(maintenant_utc()), "levee": True,
                           "ouverture": "sensible", "nomination": "secours", "seuil": 1, "successeur": "principal_et_administrateur", "vol": 1,
                           "secours_partage": "deux_juges", "genres": ["phrase"], "administrateurs": fiche, "decisions": []})
    signe = signer_reglages(corps, [Signataire(cert, brute)], [(cle.public_key(), cle.sign(octets_accord(corps), ec.ECDSA(hashes.SHA256())))])
    r = verifier_reglages(signe, Confiance.charger(d / "z" / "confiance.json"), maintenant_utc())
    assert isinstance(r, Reglages) and r.secours == {"admin-organisation-a"} and r.accords == {fiche["admin-a"]["cle"]}


def test_confiance_les_deux_autorites_des_appareils_y_sont(lieu):  # noqa: F811
    assert admin("creer-zone", "zone-a", "--autorites", lieu.org, *ZONE, "--dossier", lieu.racine / "z") == 0
    c = Confiance.charger(lieu.racine / "z" / "confiance.json")
    attendu = [ad.lire_autorite(lieu.org, n)[0] for n in ("organisation", "appareils-1", "appareils-2")]
    o = c.organisations["organisation-a"]
    assert [*o.ancres, *o.ancres_appareils] == attendu and c.zone("zone-a").criticite == "critique"
    assert (lieu.racine / "z" / "confiance.json").stat().st_mode & 0o777 == 0o600
    avant = (lieu.racine / "z" / "confiance.json").read_bytes()
    assert admin("creer-zone", "zone-b", "--autorites", lieu.org, *ZONE, "--dossier", lieu.racine / "z") == 78
    assert (lieu.racine / "z" / "confiance.json").read_bytes() == avant


@pytest.mark.parametrize("ligne", [("Zone A", "claude@serveur-a"), ("zone-a", "claude@*"), ("zone-a", "serveur-a")])
def test_zone_refusee(lieu, ligne):  # noqa: F811
    assert admin("creer-zone", ligne[0], "--autorites", lieu.org, "--criticite", "standard", "--controleur", ligne[1], "--dossier", lieu.racine / "z") == 78
    assert not (lieu.racine / "z").exists()


def test_cle_d_administrateur_refus(lieu, capsys):  # noqa: F811
    d = lieu.racine / "adm"
    for ligne, dit in ((("admin-a", "--genre", "cle_materielle"), "pas_encore_code"), (("admin-a.r2", "--genre", "phrase"), "champ_invalide")):
        assert admin("creer-cle", *ligne, "--dossier", d) == 78 and dit in capsys.readouterr().err
    lieu.terminal = False
    assert admin("creer-cle", "admin-a", "--genre", "phrase", "--dossier", d) == 78 and "terminal_requis" in capsys.readouterr().err and not d.exists()
    lieu.terminal, lieu.phrases = True, [PHRASE]
    assert admin("creer-cle", "admin-a", "--genre", "phrase", "--dossier", d) == 0
    capsys.readouterr()
    (d / "administrateur-admin-a.cle").rename(d / "x")
    assert admin("creer-cle", "admin-a", "--genre", "phrase", "--dossier", d) == 78
    dit = capsys.readouterr()
    assert "deja_present" in dit.err and "baki" not in dit.out and noms(d) == ["administrateur-admin-a.json", "x"]


def test_l_autorite_des_liens_reste_hors_de_la_confiance(lieu, tmp_path):  # noqa: F811
    """Elle n'ouvre que la porte du serveur MQTT : une zone qui l'admettrait laisserait un lien passer pour un membre."""
    certs = {n: ad.lire_autorite(lieu.org, n)[0] for n in ad.AUTORITES}
    assert set(certs) == {"organisation", "appareils-1", "appareils-2", "liens"}
    assert len({c.public_key().public_numbers() for c in certs.values()}) == len({c.subject.rfc4514_string() for c in certs.values()}) == 4
    assert admin("creer-zone", "zone-a", "--autorites", lieu.org, *ZONE, "--dossier", tmp_path / "z") == 0
    confiance = json.loads((tmp_path / "z" / "confiance.json").read_text())
    dedans = [c.public_key().public_numbers() for o in confiance["organisations"].values() for v in o.values() if isinstance(v, str) and "BEGIN CERT" in v
              for c in x509.load_pem_x509_certificates(v.encode())]
    assert len(dedans) == 3 and certs["liens"].public_key().public_numbers() not in dedans
