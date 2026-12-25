"""Outil d'administration : ce qu'il écrit passe les mêmes contrôles que ceux des services, et rien n'est jamais écrasé."""
from __future__ import annotations

import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from mqtt_agent_bus.__main__ import main
from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation.certificats import controler_ac
from mqtt_agent_bus.federation.erreurs import ErreurFederation

PHRASE = "une phrase assez longue"
FICHIERS = ["appareils.crt", "appareils.key", "organisation.crt", "organisation.key"]


def code(action):
    with pytest.raises(ErreurFederation) as refus:
        action()
    return refus.value.code


def test_deux_autorites_distinctes_et_cles_chiffrees(tmp_path):
    ad.creer_organisation(tmp_path / "org", "organisation-a", PHRASE)
    ac = tmp_path / "org" / "ac"
    assert sorted(p.name for p in ac.iterdir()) == FICHIERS
    assert (tmp_path / "org").stat().st_mode & 0o777 == ac.stat().st_mode & 0o777 == 0o700
    publiques = set()
    for nom in ("organisation", "appareils"):
        cert = x509.load_pem_x509_certificate((ac / f"{nom}.crt").read_bytes())
        controler_ac(cert)
        brute = (ac / f"{nom}.key").read_bytes()
        assert brute.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") and (ac / f"{nom}.key").stat().st_mode & 0o777 == 0o600
        with pytest.raises(TypeError):
            serialization.load_pem_private_key(brute, None)
        assert serialization.load_pem_private_key(brute, PHRASE.encode()).public_key() == cert.public_key()
        publiques.add(cert.public_key().public_numbers())
    assert len(publiques) == 2


def test_rien_n_est_ecrase(tmp_path):
    ad.creer_organisation(tmp_path / "org", "organisation-a", PHRASE)
    avant = {p: p.read_bytes() for p in (tmp_path / "org" / "ac").iterdir()}
    assert code(lambda: ad.creer_organisation(tmp_path / "org", "organisation-a", PHRASE)) == "deja_present"
    (tmp_path / "vide").mkdir()
    assert code(lambda: ad.creer_organisation(tmp_path / "vide", "organisation-a", PHRASE)) == "deja_present"
    os.symlink(tmp_path / "ailleurs", tmp_path / "lien")
    assert code(lambda: ad.creer_organisation(tmp_path / "lien", "organisation-a", PHRASE)) == "deja_present"
    assert {p: p.read_bytes() for p in (tmp_path / "org" / "ac").iterdir()} == avant


def test_refus_avant_toute_ecriture(tmp_path):
    assert code(lambda: ad.creer_organisation(tmp_path / "org", "Organisation A", PHRASE)) == "champ_invalide"
    assert code(lambda: ad.creer_organisation(tmp_path / "org", "organisation-a", "trop courte")) == "phrase_trop_courte"
    assert code(lambda: ad.creer_organisation(tmp_path / "absent" / "org", "organisation-a", PHRASE)) == "ecriture_impossible"
    assert list(tmp_path.iterdir()) == []


def test_une_panne_en_route_ne_laisse_pas_une_organisation_a_moitie_faite(tmp_path, monkeypatch):
    vrai, vus = ad._ecrire, []

    def panne(chemin, texte):
        vus.append(chemin)
        if len(vus) == 3:
            raise OSError(28, "plus de place")
        vrai(chemin, texte)
    monkeypatch.setattr(ad, "_ecrire", panne)
    assert code(lambda: ad.creer_organisation(tmp_path / "org", "organisation-a", PHRASE)) == "ecriture_impossible"
    assert not (tmp_path / "org").exists()


def test_la_phrase_se_lit_au_terminal_seulement(tmp_path, monkeypatch, capsys):
    ligne = ["admin", "creer-organisation", "--dossier", str(tmp_path / "org"), "--nom", "organisation-a"]
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert main(ligne) == 78 and "terminal" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    reponses = iter([PHRASE, PHRASE + "x", PHRASE, PHRASE])
    monkeypatch.setattr(ad.getpass, "getpass", lambda invite: next(reponses))
    assert main(ligne) == 78 and not (tmp_path / "org").exists()
    assert main(ligne) == 0
    dit = capsys.readouterr()
    assert PHRASE not in dit.out + dit.err and "hors ligne" in dit.out
