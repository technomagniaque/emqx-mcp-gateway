"""La clé en ligne des appareils voyage seule, sous sa propre phrase ; ``preparer inscription`` rend un dossier que le vrai service accepte."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

import pytest

import attestation_outils as o
from test_demandes import PHRASE, admin, lieu, modele  # noqa: F401
from test_inscription_serveur import OUVRIR, appeler, corps_ouvrir
from test_liens_admin import l2, paire  # noqa: F401
from test_preparer import passerelle, pret, restes  # noqa: F401
from test_reseau import attendre, port_libre

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat

VOYAGE = "bila-dome-fari-kuto-lepi-mosa-nuve-rabu"


@pytest.fixture
def x(pret, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ph, "tirer", lambda: VOYAGE.split("-"))
    (pret.racine / "racines.pem").write_text(o.en_pem(o.Telephone().racine))
    (pret.racine / "partage").mkdir()
    pret.port = port_libre()
    return pret


def confier(x, vers="voyage", *mots, phrases=(PHRASE, VOYAGE)):
    x.phrases = [*phrases]
    return admin("confier-appareils", "--autorites", x.org, "--vers", x.racine / vers, *mots)


def options(x):
    return {"--port": x.port, "--base": x.racine / "i.db", "--inscription": x.racine / "partage" / "documents.json", "--autorite": x.racine / "voyage",
            "--nom-serveur": "127.0.0.1", "--acces": "passerelle.exemple:8883", "--application": f"{o.PAQUET}={o.EMPREINTE}", "--racines": x.racine / "racines.pem"}


def inscription(x, sortie="s-i", *mots, nom="p1", phrases=(VOYAGE,), **change):
    x.phrases = [*phrases]
    choix = {**options(x), **{f"--{n.replace('_', '-')}": v for n, v in change.items()}}
    return admin("preparer", "inscription", nom, "--dossier", x.racine / "p1", "--confiance", x.racine / "z" / "confiance.json", "--sortie", x.racine / sortie,
                 *(m for n, v in choix.items() if v is not None for m in (n, v)), *mots)


def test_du_dossier_hors_ligne_au_vrai_service(x, capsys):
    assert confier(x) == 0
    dit = capsys.readouterr().out
    voyage = x.racine / "voyage"
    marque = empreinte(lire_certificat((voyage / "appareils.crt").read_text()))
    assert marque in dit and "détruisez" in dit and "--rang 2" in dit and voyage.stat().st_mode & 0o077 == 0
    assert sorted(p.name for p in voyage.iterdir()) == ["appareils.cle", "appareils.crt"] and "PRIVATE" not in (voyage / "appareils.cle").read_text()
    with pytest.raises(ad.ErreurFederation):
        ph.ouvrir((voyage / "appareils.cle").read_text(), PHRASE)                  # la phrase de l'organisation n'ouvre pas le voyage
    assert inscription(x, "s-i", "--acces", "VPN=[2001:db8::1]:8883", "--nom-serveur", "::1", "--nom-zone", "zone-a=La maison") == 0
    dit = capsys.readouterr().out
    assert "Détruisez maintenant" in dit and "à part de celui de la passerelle" in dit and "PRIVATE" not in dit
    d = x.racine / "s-i" / "inscription"
    c = json.loads((d / "inscription.json").read_text())
    assert c["noms_zones"] == {"zone-a": "La maison"} and c["noms"] == ["127.0.0.1", "::1"] and c["ecoute"]["hote"] == "::"
    assert c["acces"][1] == {"hote": "2001:db8::1", "port": 8883, "chemin": "VPN", "priorite": 2}
    assert all(p.stat().st_mode & 0o077 == 0 for p in [d, *d.iterdir()])
    from mqtt_agent_bus.federation.confiance import Confiance
    from mqtt_agent_bus.federation.etat import Etat
    from mqtt_agent_bus.federation.partage import deposer
    from mqtt_agent_bus.federation.reseau import maintenant_utc
    deposer(x.racine / "partage" / "documents.json", Etat(":memory:"), "organisation-a", Confiance.charger(d / "confiance.json"), maintenant_utc())
    with open(x.racine / "journal", "a") as j:
        p = subprocess.Popen([sys.executable, "-m", "mqtt_agent_bus", "inscription", "--fichier", str(d / "inscription.json")], stdout=j, stderr=j)
    try:
        from types import SimpleNamespace as NS
        import ssl

        def repond():
            tls = ssl.create_default_context(cadata=(d / "appareils.crt").read_text())
            try:
                return appeler(NS(server_address=(None, x.port)), tls, OUVRIR, corps_ouvrir(), "::1")[0] == 404
            except OSError:
                return False
        assert attendre(repond, 20), (x.racine / "journal").read_text()
    finally:
        p.terminate()
        assert p.wait(20) == 0


def test_la_passerelle_sait_ou_deposer(x):
    f = x.racine / "partage" / "documents.json"
    assert passerelle(x, "s-p1", "--inscription", f) == 0 and passerelle(x, "s-p2") == 0 and passerelle(x, "s-p3", "--inscription", "partage") == 78
    lus = [json.loads((x.racine / s / "passerelle" / "passerelle.json").read_text())["inscription"] for s in ("s-p1", "s-p2")]
    assert lus == [str(f), None]


def test_seconde_autorite(x):
    assert confier(x, "voyage", "--rang", 2) == 0 and inscription(x) == 0
    une, deux = (lire_certificat((x.org / "ac" / f"appareils-{n}.crt").read_text()) for n in (1, 2))
    assert lire_certificat((x.racine / "s-i" / "inscription" / "appareils.crt").read_text()) == deux != une


def test_confier_refuse(x, capsys):
    x.terminal = False
    assert confier(x) == 78 and "terminal_requis" in capsys.readouterr().err
    x.terminal = True
    assert confier(x, phrases=[VOYAGE] * 3) == 78 and "phrase_fausse" in capsys.readouterr().err
    assert confier(x, "z") == 78 and "deja_present" in capsys.readouterr().err
    assert not (x.racine / "voyage").exists()


@pytest.mark.parametrize("change, code", [
    ({"port": None}, "--port"), ({"autorite": None}, "--autorite"), ({"nom_serveur": None}, "--nom-serveur"), ({"acces": None}, "--acces"), ({"application": None}, "--application"),
    ({"racines": None}, "--racines"), ({"inscription": None}, "--inscription"), ({"nom": "p2"}, "membre_inconnu"), ({"acces": "h.exemple"}, "champ_invalide"),
    ({"acces": "AVION=h.exemple:1"}, "champ_invalide"), ({"application": o.PAQUET}, "champ_invalide"), ({"application": f"{o.PAQUET}=12"}, "champ_invalide"),
    ({"nom_serveur": "a b"}, "champ_invalide"), ({"nom_zone": "zone-b=B"}, "zone_inconnue"), ({"base": "i.db"}, "champ_invalide"), ({"inscription": "d.json"}, "champ_invalide"),
    ({"phrases": [PHRASE] * 3}, "phrase_fausse")])
def test_preparer_refuse_sans_rien_laisser(x, capsys, change, code):
    assert confier(x) == 0
    capsys.readouterr()
    assert inscription(x, **change) == 78
    assert code in capsys.readouterr().err and not (x.racine / "s-i").exists() and not restes(x)


def test_mauvaise_autorite_ou_terminal_absent(x, capsys):
    """La clé de l'organisation, glissée dans le dossier du voyage, ne va jamais sur la passerelle."""
    assert confier(x) == 0
    vrai = x.racine / "vrai"
    shutil.copytree(x.racine / "voyage", vrai)
    for suffixe in ("crt", "cle"):
        shutil.copy(x.org / "ac" / f"organisation.{suffixe}", x.racine / "voyage" / f"appareils.{suffixe}")
    assert inscription(x, phrases=[PHRASE]) == 78 and "autorite_non_permise" in capsys.readouterr().err and x.phrases      # avant de demander la phrase
    shutil.copy(vrai / "appareils.crt", x.racine / "voyage" / "appareils.crt")
    assert inscription(x, phrases=[PHRASE]) == 78 and "cle_refusee" in capsys.readouterr().err
    x.terminal = False
    assert inscription(x, autorite=vrai) == 78 and "terminal_requis" in capsys.readouterr().err
    assert not restes(x) and not (x.racine / "s-i").exists()


def test_empreinte_avec_deux_points(x):
    """Android et ``keytool`` l'écrivent ainsi."""
    assert confier(x) == 0
    marque = ":".join(o.EMPREINTE.upper()[i:i + 2] for i in range(0, 64, 2))
    assert inscription(x, application=f"{o.PAQUET}={marque}") == 0
    assert json.loads((x.racine / "s-i" / "inscription" / "inscription.json").read_text())["android"]["applications"] == {o.PAQUET: [o.EMPREINTE]}
    assert os.listdir(x.racine / "s-i") == ["inscription"]
