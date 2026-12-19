"""Tests d'install.sh : --host, --port, --config-only et --retour (sans toucher la vraie machine).

Chaque test tourne avec un HOME temporaire et un PATH qui commence par des faux `systemctl`,
`claude`, `agy` et `gpg` : ils journalisent leurs appels au lieu d'agir sur le système.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

INSTALL = Path(__file__).resolve().parents[1] / "install.sh"

ENV_CONTENT = (
    "MQTT_HOST=192.168.0.20\n"
    "MQTT_PORT=8885\n"
    "MQTT_USERNAME=agent-test\n"
    "MQTT_PASSWORD=mot-de-passe-de-test\n"
    "AGENT_HOST=machine-test\n"
)


@pytest.fixture()
def bac(tmp_path: Path) -> dict:
    home = tmp_path / "home"
    home.mkdir()
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    log = tmp_path / "appels.log"
    for name in ("systemctl", "claude", "agy", "gpg"):
        script = stubs / name
        script.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\nexit 0\n')
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    files = tmp_path / "entrees"
    files.mkdir()
    (files / "machine.env").write_text(ENV_CONTENT)
    (files / "ca.crt").write_text("CA DE TEST\n")
    (files / "client.crt").write_text("CERTIFICAT DE TEST\n")
    (files / "client.key").write_text("CLE DE TEST\n")
    env = {
        "HOME": str(home),
        "PATH": f"{stubs}:/usr/bin:/bin",
        "LANG": "C.UTF-8",
    }
    return {"home": home, "files": files, "log": log, "env": env}


def lancer(bac: dict, *args: str) -> subprocess.CompletedProcess:
    f = bac["files"]
    base = ["bash", str(INSTALL), "--env", str(f / "machine.env"), "--ca", str(f / "ca.crt")]
    return subprocess.run(base + list(args), env=bac["env"], capture_output=True, text=True, timeout=60)


def config(bac: dict) -> dict[str, str]:
    lignes = (bac["home"] / ".config/mqtt-agent-bus/config.env").read_text().splitlines()
    return dict(l.split("=", 1) for l in lignes if "=" in l and not l.startswith("#"))


def test_config_only_impose_nom_et_port_sans_reinstaller(bac: dict) -> None:
    f = bac["files"]
    r = lancer(bac, "--config-only", "--skip-check", "--host", "hfd092be1bq.sn.mynetname.net",
               "--port", "8883", "--cert", str(f / "client.crt"), "--key", str(f / "client.key"))
    assert r.returncode == 0, r.stderr
    c = config(bac)
    assert c["MQTT_HOST"] == "hfd092be1bq.sn.mynetname.net"
    assert c["MQTT_PORT"] == "8883"
    assert c["MQTT_USERNAME"] == "agent-test"
    assert list(c).count("MQTT_HOST") == 1
    text = (bac["home"] / ".config/mqtt-agent-bus/config.env").read_text()
    assert text.count("MQTT_HOST=") == 1 and text.count("MQTT_PORT=") == 1
    conf = bac["home"] / ".config/mqtt-agent-bus"
    assert stat.S_IMODE((conf / "config.env").stat().st_mode) == 0o600
    assert stat.S_IMODE((conf / "client.key").stat().st_mode) == 0o600
    assert c["MQTT_CERT_FILE"].endswith("client.crt")
    # aucun venv créé, aucun client ni service touché
    assert not (bac["home"] / ".local/share/mqtt-agent-bus/venv").exists()
    assert not bac["log"].exists() or "claude" not in bac["log"].read_text()
    assert not bac["log"].exists() or "systemctl" not in bac["log"].read_text()


def test_sans_host_garde_les_valeurs_du_fichier(bac: dict) -> None:
    r = lancer(bac, "--config-only", "--skip-check")
    assert r.returncode == 0, r.stderr
    c = config(bac)
    assert c["MQTT_HOST"] == "192.168.0.20" and c["MQTT_PORT"] == "8885"
    assert "MQTT_CERT_FILE" not in c


@pytest.mark.parametrize("hote", ["2001:db8::20", "fd00:1234::20", "::1", "192.168.0.20", "broker.lan"])
def test_hotes_valides_dont_ipv6(bac: dict, hote: str) -> None:
    r = lancer(bac, "--config-only", "--skip-check", "--host", hote)
    assert r.returncode == 0, r.stderr
    assert config(bac)["MQTT_HOST"] == hote


@pytest.mark.parametrize("hote", ["bad host", "x;rm -rf /", "-option", "a\nMQTT_PORT=1", "$(id)", ""])
def test_hotes_invalides_refuses_sans_rien_ecrire(bac: dict, hote: str) -> None:
    if hote == "":
        pytest.skip("--host vide = option absente")
    r = lancer(bac, "--config-only", "--skip-check", "--host", hote)
    assert r.returncode != 0
    assert "invalide" in r.stderr
    assert not (bac["home"] / ".config/mqtt-agent-bus/config.env").exists()


@pytest.mark.parametrize("port", ["0", "65536", "88a3", "-1", "999999"])
def test_ports_invalides_refuses(bac: dict, port: str) -> None:
    r = lancer(bac, "--config-only", "--skip-check", "--port", port)
    assert r.returncode != 0
    assert not (bac["home"] / ".config/mqtt-agent-bus/config.env").exists()


def test_retour_restaure_la_config_et_relance_le_hub(bac: dict) -> None:
    assert lancer(bac, "--config-only", "--skip-check").returncode == 0
    unit = bac["home"] / ".config/systemd/user/mqtt-agent-bus-hub.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Service]\nExecStart=/bin/true\n")
    r = lancer(bac, "--config-only", "--skip-check", "--host", "hfd092be1bq.sn.mynetname.net", "--port", "8883")
    assert r.returncode == 0, r.stderr
    assert config(bac)["MQTT_PORT"] == "8883"
    r = subprocess.run(["bash", str(INSTALL), "--retour"], env=bac["env"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    c = config(bac)
    assert c["MQTT_HOST"] == "192.168.0.20" and c["MQTT_PORT"] == "8885"
    appels = bac["log"].read_text()
    assert "systemctl --user enable --now mqtt-agent-bus-hub.service" in appels


def test_aucun_secret_dans_la_sortie(bac: dict) -> None:
    r = lancer(bac, "--config-only", "--skip-check", "--host", "hfd092be1bq.sn.mynetname.net")
    assert r.returncode == 0
    assert "mot-de-passe-de-test" not in r.stdout + r.stderr
    assert os.environ.get("MQTT_PASSWORD") is None
