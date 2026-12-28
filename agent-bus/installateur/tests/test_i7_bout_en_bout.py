"""Essais I7 : parcours complet avec les vraies commandes admin dans une racine temporaire."""
from __future__ import annotations

import os
import plistlib
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from installateur.tests.pilote_pty import executer_admin_avec_pty

_EMPREINTE_TEST = "a" * 64


def _port_libre_local() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.bind(("::1", 0))
        return int(s.getsockname()[1])


def _racine_attestation_test(chemin: Path) -> Path:
    cle = ec.generate_private_key(ec.SECP384R1())
    now = datetime.now(timezone.utc)
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "racine-attestation-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(cle.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(cle, hashes.SHA384())
    )
    chemin.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return chemin


def _has_inscription_cli() -> bool:
    res = subprocess.run(
        [sys.executable, "-m", "mqtt_agent_bus", "admin", "preparer", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return "--port-telephones" in res.stdout


def _pilote_test() -> tuple[dict[str, str], callable]:
    phrases: dict[str, str] = {}

    def interactif(args: list[str]) -> int:
        code, out = executer_admin_avec_pty(args, phrases=phrases)
        if code != 0:
            raise RuntimeError(f"admin {' '.join(args)} a échoué ({code}) :\n{out}")
        return code

    return phrases, interactif


@pytest.mark.long
def test_i7_petite_zone_linux_ipv4_ipv6_sans_telephone_vraies_commandes(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone
    from installateur.garde import verifier_absence_cles_hors_ligne

    _, interactif = _pilote_test()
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
        etc_dir=tmp_path / "etc",
        var_dir=tmp_path / "var",
        unites_dir=tmp_path / "unites",
        partage_dir=tmp_path / "run" / "partage",
        travail_dir=tmp_path / "travail",
        log_dir=tmp_path / "log",
        copies_hors_ligne=(tmp_path / "hors_ligne" / "copie-1", tmp_path / "hors_ligne" / "copie-2"),
    )
    uid = os.geteuid()
    res = executer_installation_zone(
        params,
        verifier_supports_hors_ligne=False,
        executer_interactif=interactif,
        resoudre_compte=lambda _: (uid, uid),
        fchown_fn=lambda _fd, _u, _g: None,
    )
    assert res.verifier_ok is True
    assert (res.etc_dir / "passerelle" / "passerelle.json").is_file()
    assert (res.etc_dir / "connecteur" / "connecteur.json").is_file()
    assert (res.etc_dir / "mosquitto-passerelle" / "mosquitto.conf").is_file()
    assert (res.etc_dir / "mosquitto-zone" / "mosquitto.conf").is_file()
    assert "mqtt-agent-bus-passerelle.service" in res.unites
    assert "mqtt-agent-bus-connecteur.service" in res.unites
    assert "mqtt-agent-bus-inscription.service" not in res.unites

    verifier_absence_cles_hors_ligne(res.etc_dir)
    verifier_absence_cles_hors_ligne(res.var_dir)

    conn_txt = (res.etc_dir / "connecteur" / "connecteur.json").read_text(encoding="utf-8")
    assert "2001:db8::10" in conn_txt


@pytest.mark.long
def test_i7_vps_ipv6_seul_sans_ac_sur_place(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone
    from installateur.garde import verifier_absence_cles_hors_ligne

    _, interactif = _pilote_test()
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
        etc_dir=tmp_path / "etc",
        var_dir=tmp_path / "var",
        unites_dir=tmp_path / "unites",
        partage_dir=tmp_path / "run" / "partage",
        travail_dir=tmp_path / "travail",
        log_dir=tmp_path / "log",
        copies_hors_ligne=(tmp_path / "hors_ligne" / "copie-1", tmp_path / "hors_ligne" / "copie-2"),
    )
    uid = os.geteuid()
    res = executer_installation_zone(
        params,
        verifier_supports_hors_ligne=False,
        executer_interactif=interactif,
        resoudre_compte=lambda _: (uid, uid),
        fchown_fn=lambda _fd, _u, _g: None,
    )
    assert res.verifier_ok is True
    assert (res.etc_dir / "passerelle" / "passerelle.json").is_file()
    assert "mqtt-agent-bus-passerelle.service" in res.unites
    verifier_absence_cles_hors_ligne(res.etc_dir)
    assert not (res.etc_dir / "ac").exists()


@pytest.mark.long
def test_i7_mac_simule_launchd_sans_tilde(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone

    _, interactif = _pilote_test()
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
        etc_dir=tmp_path / "etc",
        var_dir=tmp_path / "var",
        unites_dir=tmp_path / "unites",
        partage_dir=tmp_path / "run" / "partage",
        travail_dir=tmp_path / "travail",
        log_dir=tmp_path / "log",
        copies_hors_ligne=(tmp_path / "hors_ligne" / "copie-1", tmp_path / "hors_ligne" / "copie-2"),
    )
    uid = os.geteuid()
    res = executer_installation_zone(
        params,
        verifier_supports_hors_ligne=False,
        executer_interactif=interactif,
        resoudre_compte=lambda _: (uid, uid),
        fchown_fn=lambda _fd, _u, _g: None,
    )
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

    racines = tmp_path / "racines.pem"
    racines.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")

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
        etc_dir=tmp_path / "etc",
        var_dir=tmp_path / "var",
        unites_dir=tmp_path / "unites",
        partage_dir=tmp_path / "run" / "partage",
        travail_dir=tmp_path / "travail",
        log_dir=tmp_path / "log",
        copies_hors_ligne=(tmp_path / "hors_ligne" / "copie-1", tmp_path / "hors_ligne" / "copie-2"),
        racines_google=racines,
        applications_android=(f"net.exemple.app={_EMPREINTE_TEST}",),
        machine_telephone="mobile-essai-1",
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
def test_i7_avec_telephone_vraies_commandes(tmp_path: Path) -> None:
    from installateur.execution import ParametresZone, executer_installation_zone
    from mqtt_agent_bus.federation import lecture as l
    from mqtt_agent_bus.federation import partage
    from mqtt_agent_bus.federation.confiance import Confiance
    from mqtt_agent_bus.federation.etat import Etat
    from mqtt_agent_bus.inscription import lancement as insc_lancement

    _, interactif = _pilote_test()
    racines = _racine_attestation_test(tmp_path / "racines.pem")
    port_insc = _port_libre_local()

    params = ParametresZone(
        profil="linux",
        organisation="org-tel",
        zone="zone-tel",
        passerelle_nom="tel-a",
        adresses_passerelle=("passerelle.exemple.org", "127.0.0.1", "::1", "2001:db8::30"),
        hote_connexion="passerelle.exemple.org:8883",
        port_passerelle=8883,
        port_telephones=8884,
        port_inscription=port_insc,
        port_zone=8885,
        avec_telephones=True,
        etc_dir=tmp_path / "etc",
        var_dir=tmp_path / "var",
        unites_dir=tmp_path / "unites",
        partage_dir=tmp_path / "run" / "partage",
        travail_dir=tmp_path / "travail",
        log_dir=tmp_path / "log",
        copies_hors_ligne=(tmp_path / "hors_ligne" / "copie-1", tmp_path / "hors_ligne" / "copie-2"),
        racines_google=racines,
        applications_android=(f"net.exemple.app={_EMPREINTE_TEST}",),
        machine_telephone="mobile-essai-1",
    )
    uid = os.geteuid()
    res = executer_installation_zone(
        params,
        verifier_supports_hors_ligne=False,
        executer_interactif=interactif,
        resoudre_compte=lambda _: (uid, uid),
        resoudre_groupe=lambda _: os.getegid(),
        fchown_fn=lambda _fd, _u, _g: None,
    )
    assert res.verifier_ok is True
    assert "mqtt-agent-bus-inscription.service" in res.unites
    assert "mqtt-agent-bus-entree-passerelle.service" in res.unites
    assert "mqtt-agent-bus-mosquitto-telephones.service" not in res.unites

    conf = Confiance.charger(tmp_path / "travail" / "zone" / "confiance.json")
    partage.deposer(tmp_path / "run" / "partage" / "documents.json", Etat(":memory:"), "org-tel", conf, datetime.now(timezone.utc))
    (res.var_dir / "inscription" / "google.json").write_text(
        l.ecrire_json({"v": 1, "lue": l.ecrire_date(datetime.now(timezone.utc)), "liste": {"entries": {}}}),
        encoding="utf-8",
    )
    srv = insc_lancement.preparer(res.etc_dir / "inscription" / "inscription.json")
    srv.demarrer()
    try:
        vers = tmp_path / "invitation.secret"
        r_inv = subprocess.run(
            [
                sys.executable, "-m", "mqtt_agent_bus", "admin", "inviter", "zone-tel",
                "--type", "telephone", "--machine", "mobile-essai-1",
                "--serveur", f"https://passerelle.exemple.org:{port_insc}",
                "--par", f"https://127.0.0.1:{port_insc}",
                "--dossier", str(tmp_path / "travail" / "zone"),
                "--identite", str(tmp_path / "travail" / "identites" / "controleur"),
                "--vers", str(vers),
            ],
            capture_output=True, text=True, timeout=15, check=False,
        )
        assert r_inv.returncode == 0, r_inv.stdout + r_inv.stderr
        assert vers.is_file()
    finally:
        srv.arreter()
