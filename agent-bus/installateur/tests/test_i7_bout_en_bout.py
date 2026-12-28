"""Essais I7 : parcours complet avec les vraies commandes admin dans une racine temporaire."""
from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path

import pytest


def _has_inscription_cli() -> bool:
    res = subprocess.run(
        [sys.executable, "-m", "mqtt_agent_bus", "admin", "preparer", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return "--port-telephones" in res.stdout


@pytest.mark.long
def test_i7_petite_zone_linux_ipv4_ipv6_sans_telephone_vraies_commandes(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone
    from installateur.garde import verifier_absence_cles_hors_ligne

    params = ParametresZone(
        profil="linux",
        organisation="org-demo",
        zone="zone-demo",
        passerelle_nom="site-a",
        adresses_passerelle=("passerelle.exemple.org", "198.51.100.10", "2001:db8::10"),
        hote_connexion="[2001:db8::10]:8883",
        port_passerelle=8883,
        port_zone=8885,
        avec_telephones=False,
        racine=tmp_path,
    )
    res = executer_installation_zone(params, verifier_supports_hors_ligne=False)
    assert res.verifier_ok is True
    assert (res.etc_dir / "passerelle" / "passerelle.json").is_file()
    assert (res.etc_dir / "connecteur" / "connecteur.json").is_file()
    assert (res.etc_dir / "mosquitto-passerelle" / "mosquitto.conf").is_file()
    assert (res.etc_dir / "mosquitto-zone" / "mosquitto.conf").is_file()
    assert "mqtt-agent-bus-passerelle.service" in res.unites
    assert "mqtt-agent-bus-connecteur.service" in res.unites
    assert "mqtt-agent-bus-inscription.service" not in res.unites

    # Aucune clé hors ligne sur la machine cible
    verifier_absence_cles_hors_ligne(res.etc_dir)
    verifier_absence_cles_hors_ligne(res.var_dir)

    # Le connecteur utilise bien l'adresse IPv6 [2001:db8::10]:8883
    conn_txt = (res.etc_dir / "connecteur" / "connecteur.json").read_text(encoding="utf-8")
    assert "2001:db8::10" in conn_txt


@pytest.mark.long
def test_i7_vps_ipv6_seul_sans_ac_sur_place(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone
    from installateur.garde import verifier_absence_cles_hors_ligne

    params = ParametresZone(
        profil="vps",
        organisation="org-vps",
        zone="zone-vps",
        passerelle_nom="vps-a",
        adresses_passerelle=("2001:db8::50",),
        hote_connexion="[2001:db8::50]:8883",
        port_passerelle=8883,
        port_zone=8885,
        avec_telephones=False,
        racine=tmp_path,
    )
    res = executer_installation_zone(params, verifier_supports_hors_ligne=False)
    assert res.verifier_ok is True
    assert (res.etc_dir / "passerelle" / "passerelle.json").is_file()
    assert "mqtt-agent-bus-passerelle.service" in res.unites
    verifier_absence_cles_hors_ligne(res.etc_dir)
    assert not (res.etc_dir / "ac").exists()


@pytest.mark.long
def test_i7_mac_simule_launchd_sans_tilde(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone

    params = ParametresZone(
        profil="mac",
        organisation="org-mac",
        zone="zone-mac",
        passerelle_nom="mac-a",
        adresses_passerelle=("passerelle.exemple.org", "2001:db8::20"),
        hote_connexion="passerelle.exemple.org:8883",
        port_passerelle=8883,
        port_zone=8885,
        avec_telephones=False,
        racine=tmp_path,
    )
    res = executer_installation_zone(params, verifier_supports_hors_ligne=False)
    assert res.verifier_ok is True
    assert "mqtt-agent-bus.passerelle.plist" in res.unites
    assert "mqtt-agent-bus.connecteur.plist" in res.unites
    for nom, contenu in res.unites.items():
        if nom.endswith(".plist"):
            assert "~" not in contenu
            data = plistlib.loads(contenu.encode("utf-8"))
            assert data["Umask"] == 63
            assert "--launchd" in data["ProgramArguments"] or "mosquitto" in nom


def test_i7_plan_commandes_avec_telephone_un_seul_mosquitto(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, construire_commandes_telephone

    params = ParametresZone(
        profil="linux",
        organisation="org-tel",
        zone="zone-tel",
        passerelle_nom="tel-a",
        adresses_passerelle=("passerelle.exemple.org", "2001:db8::30"),
        hote_connexion="passerelle.exemple.org:8883",
        port_passerelle=8883,
        port_telephones=8884,
        port_inscription=8443,
        port_zone=8885,
        avec_telephones=True,
        racine=tmp_path,
    )
    cmds = construire_commandes_telephone(params, partage_doc=tmp_path / "run" / "partage" / "documents.json")
    assert any(c[0] == "confier-appareils" for c in cmds)
    prep_pass = next(c for c in cmds if c[:2] == ["preparer", "passerelle"])
    assert "--port-telephones" in prep_pass and "8884" in prep_pass
    assert "--inscription" in prep_pass
    prep_insc = next(c for c in cmds if c[:2] == ["preparer", "inscription"])
    assert "--port" in prep_insc and "8443" in prep_insc
    assert any(c[0] == "inviter" and "--type" in c and "telephone" in c for c in cmds)


@pytest.mark.long
@pytest.mark.xfail(
    condition=not _has_inscription_cli(),
    strict=True,
    reason="Attente fusion origin/feat/inscription-service (ef39544) : confier-appareils, --port-telephones, preparer inscription, inviter.",
)
def test_i7_avec_telephone_vraies_commandes(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone

    params = ParametresZone(
        profil="linux",
        organisation="org-tel",
        zone="zone-tel",
        passerelle_nom="tel-a",
        adresses_passerelle=("passerelle.exemple.org", "2001:db8::30"),
        hote_connexion="passerelle.exemple.org:8883",
        port_passerelle=8883,
        port_telephones=8884,
        port_inscription=8443,
        port_zone=8885,
        avec_telephones=True,
        racine=tmp_path,
    )
    res = executer_installation_zone(params, verifier_supports_hors_ligne=False)
    assert res.verifier_ok is True
    assert "mqtt-agent-bus-inscription.service" in res.unites
    # Un seul Mosquitto sur la passerelle (écoute téléphones intégrée via --port-telephones)
    assert "mqtt-agent-bus-mosquitto-telephones.service" not in res.unites
