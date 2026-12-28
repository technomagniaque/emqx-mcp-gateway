"""Essais I4 : générateurs systemd/launchd, N instances Mosquitto, entree, modèles deploy/ et activation."""
from __future__ import annotations

import plistlib
import subprocess
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
DEPLOY = RACINE / "deploy"


def test_modeles_deploy_ont_comptes_et_services_a_jour() -> None:
    p_sys = (DEPLOY / "systemd" / "mqtt-agent-bus-passerelle.service").read_text(encoding="utf-8")
    c_sys = (DEPLOY / "systemd" / "mqtt-agent-bus-connecteur.service").read_text(encoding="utf-8")
    i_sys = (DEPLOY / "systemd" / "mqtt-agent-bus-inscription.service").read_text(encoding="utf-8")
    m_sys = (DEPLOY / "systemd" / "mqtt-agent-bus-mosquitto.service").read_text(encoding="utf-8")
    e_sys = (DEPLOY / "systemd" / "mqtt-agent-bus-entree.service").read_text(encoding="utf-8")

    assert "User=mqtt-agent-bus" in p_sys
    assert "SupplementaryGroups=mqtt-agent-bus-partage" in p_sys
    assert "User=mqtt-connecteur" in c_sys
    assert "StateDirectory=mqtt-connecteur" in c_sys
    assert "User=mqtt-agent-bus-inscription" in i_sys
    assert "StateDirectory=mqtt-agent-bus-inscription" in i_sys
    assert "User=mosquitto" in m_sys and "Restart=always" in m_sys
    assert "User=mosquitto" in e_sys and "mqtt-agent-bus entree" in e_sys
    assert not (DEPLOY / "systemd" / "mqtt-agent-bus-mosquitto@.service").exists()

    p_mac = plistlib.loads((DEPLOY / "launchd" / "mqtt-agent-bus.passerelle.plist").read_bytes())
    c_mac = plistlib.loads((DEPLOY / "launchd" / "mqtt-agent-bus.connecteur.plist").read_bytes())
    i_mac = plistlib.loads((DEPLOY / "launchd" / "mqtt-agent-bus.inscription.plist").read_bytes())
    m_mac = plistlib.loads((DEPLOY / "launchd" / "mqtt-agent-bus.mosquitto.plist").read_bytes())
    e_mac = plistlib.loads((DEPLOY / "launchd" / "mqtt-agent-bus.entree.plist").read_bytes())

    assert p_mac["UserName"] == "_mqttagentbus"
    assert c_mac["UserName"] == "_mqttconnecteur"
    assert i_mac["UserName"] == "_mqttinscription"
    assert m_mac["UserName"] == "_mosquitto" and m_mac["KeepAlive"] is True
    assert e_mac["UserName"] == "_mosquitto" and "--launchd" in e_mac["ProgramArguments"]
    assert "--launchd" in i_mac["ProgramArguments"]


@pytest.mark.parametrize("n_mosquitto", [0, 1, 2, 3])
def test_generateur_systemd_n_instances_mosquitto_et_entree(n_mosquitto: int) -> None:
    from installateur.securite_fs import comptes_pour_os
    from installateur.unites import InstanceMosquitto, generer_unites_systemd

    instances = [
        InstanceMosquitto(
            nom=f"inst-{i}",
            config=Path(f"/etc/mqtt-agent-bus/mosquitto-inst-{i}/mosquitto.conf"),
            avec_entree=(i == 0),
        )
        for i in range(n_mosquitto)
    ]
    unites = generer_unites_systemd(
        roles=("passerelle", "connecteur", "inscription"),
        instances_mosquitto=instances,
        binaire=Path("/opt/mqtt-agent-bus/venv/bin/mqtt-agent-bus"),
        etc_base=Path("/etc/mqtt-agent-bus"),
        partage_dir=Path("/var/lib/mqtt-agent-bus-partage"),
        comptes=comptes_pour_os("linux"),
    )
    assert "mqtt-agent-bus-passerelle.service" in unites
    assert "mqtt-agent-bus-connecteur.service" in unites
    assert "mqtt-agent-bus-inscription.service" in unites
    for i in range(n_mosquitto):
        nom_u = f"mqtt-agent-bus-mosquitto-inst-{i}.service"
        assert nom_u in unites
        assert f"/etc/mqtt-agent-bus/mosquitto-inst-{i}/mosquitto.conf" in unites[nom_u]
        assert "User=mosquitto" in unites[nom_u] and "Restart=always" in unites[nom_u]
    if n_mosquitto > 0:
        assert "mqtt-agent-bus-entree-inst-0.service" in unites
        assert "SupplementaryGroups=mqtt-agent-bus-partage" in unites["mqtt-agent-bus-entree-inst-0.service"]
        assert "RestrictAddressFamilies=AF_UNIX" in unites["mqtt-agent-bus-entree-inst-0.service"]

    assert "RestartPreventExitStatus=78" in unites["mqtt-agent-bus-passerelle.service"]
    assert "User=mqtt-connecteur" in unites["mqtt-agent-bus-connecteur.service"]
    assert "User=mqtt-agent-bus-inscription" in unites["mqtt-agent-bus-inscription.service"]
    assert "SupplementaryGroups=mqtt-agent-bus-partage" in unites["mqtt-agent-bus-inscription.service"]
    assert "ReadWritePaths=-/var/lib/mqtt-agent-bus-partage" in unites["mqtt-agent-bus-inscription.service"]


@pytest.mark.parametrize("n_mosquitto", [0, 2])
def test_generateur_launchd_xml_valide_sans_tilde(n_mosquitto: int) -> None:
    from installateur.securite_fs import comptes_pour_os
    from installateur.unites import InstanceMosquitto, generer_plists_launchd

    instances = [
        InstanceMosquitto(
            nom=f"m{i}",
            config=Path(f"/usr/local/etc/mqtt-agent-bus/mosquitto-m{i}/mosquitto.conf"),
            avec_entree=(i == 0),
        )
        for i in range(n_mosquitto)
    ]
    plists = generer_plists_launchd(
        roles=("passerelle", "inscription"),
        instances_mosquitto=instances,
        binaire=Path("/usr/local/mqtt-agent-bus/venv/bin/mqtt-agent-bus"),
        etc_base=Path("/usr/local/etc/mqtt-agent-bus"),
        log_dir=Path("/usr/local/var/log"),
        comptes=comptes_pour_os("darwin"),
        inclure_hub_utilisateur=True,
        home_utilisateur=Path("/Users/demo"),
    )
    assert "mqtt-agent-bus.passerelle.plist" in plists
    assert "mqtt-agent-bus.inscription.plist" in plists
    assert "mqtt-agent-bus.hub.plist" in plists
    for i in range(n_mosquitto):
        assert f"mqtt-agent-bus.mosquitto-m{i}.plist" in plists
    if n_mosquitto > 0:
        assert "mqtt-agent-bus.entree-m0.plist" in plists

    for nom, contenu in plists.items():
        assert "~" not in contenu and "$" not in contenu, f"{nom} contient ~ ou $"
        data = plistlib.loads(contenu.encode("utf-8"))
        assert data["Umask"] == 63
        if "mosquitto" not in nom and "hub" not in nom:
            assert "--launchd" in data["ProgramArguments"]
        if "mosquitto" in nom:
            assert data["KeepAlive"] is True


def test_activer_services_verifie_avant_et_respecte_sans_init(tmp_path: Path) -> None:
    from installateur.unites import ErreurUnite, ServiceAActiver, activer_services

    services = [
        ServiceAActiver(
            role="passerelle",
            unite="mqtt-agent-bus-passerelle.service",
            fichier_config=tmp_path / "passerelle.json",
            fichier_unite=tmp_path / "mqtt-agent-bus-passerelle.service",
        )
    ]
    appels: list[list[str]] = []

    def faux_run_echec(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        appels.append(cmd)
        if "--verifier" in cmd:
            return subprocess.CompletedProcess(cmd, 78, "", "erreur config")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with pytest.raises(ErreurUnite):
        activer_services(
            init="systemd",
            binaire=Path("/opt/mqtt-agent-bus/venv/bin/mqtt-agent-bus"),
            services=services,
            runner=faux_run_echec,
        )
    assert not any("systemctl" in c[0] for c in appels)

    appels.clear()
    activer_services(
        init="aucun",
        binaire=Path("/opt/mqtt-agent-bus/venv/bin/mqtt-agent-bus"),
        services=services,
        runner=lambda cmd, **_kw: appels.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    assert len(appels) == 1 and "--verifier" in appels[0]
