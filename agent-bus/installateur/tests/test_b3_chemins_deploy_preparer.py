"""Essai B3 : compare les chemins des unités deploy/ (systemd et launchd) aux sorties réelles de preparer."""
from __future__ import annotations

import argparse
import json
import plistlib
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"


def _cert_ca(cn: str, now: datetime) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    cle = ec.generate_private_key(ec.SECP384R1())
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(cle.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(cle, hashes.SHA384())
    )
    return cle, cert


def _signer(
    cn: str,
    cle_ca: ec.EllipticCurvePrivateKey,
    cert_ca: x509.Certificate,
    now: datetime,
    *,
    san: list[str] | None = None,
    eku: list[x509.ObjectIdentifier] | None = None,
) -> tuple[str, str]:
    cle = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(cert_ca.subject)
        .public_key(cle.public_key())
        .serial_number(int.from_bytes(cn.encode("utf-8")[:4].ljust(4, b"x"), "big"))
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(h) for h in san]),
            critical=False,
        )
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    cert = builder.sign(cle_ca, hashes.SHA384())
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"),
    )


def _exec_start(service_file: Path) -> list[str]:
    for ligne in service_file.read_text(encoding="utf-8").splitlines():
        if ligne.startswith("ExecStart="):
            return shlex.split(ligne.split("=", 1)[1])
    raise AssertionError(f"ExecStart absent de {service_file}")


def _preparer_identite_passerelle(tmp_path: Path, now: datetime) -> tuple[Path, Path]:
    from mqtt_agent_bus.federation import demandes as dm
    from mqtt_agent_bus.federation import liens as li
    from mqtt_agent_bus.federation import liens_admin as la

    cle_org, cert_org = _cert_ca("org-test", now)
    cle_liens, cert_liens = _cert_ca("org-test-liens", now)
    cle_app, cert_app = _cert_ca("org-test-appareils", now)
    pem_org = cert_org.public_bytes(serialization.Encoding.PEM).decode("ascii")
    pem_liens = cert_liens.public_bytes(serialization.Encoding.PEM).decode("ascii")
    pem_app = cert_app.public_bytes(serialization.Encoding.PEM).decode("ascii")

    ident = tmp_path / "identite"
    ident.mkdir()
    (ident / dm.AC).write_text(pem_org, encoding="utf-8")
    cn = "passerelle-site"
    moi = f"org-test/{cn}"

    crt_p, cle_p = _signer(moi, cle_org, cert_org, now, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
    (ident / f"{cn}.crt").write_text(crt_p, encoding="utf-8")
    (ident / f"{cn}.cle").write_text(cle_p, encoding="utf-8")

    crt_s, cle_s = _signer(f"{cn}+serveur", cle_org, cert_org, now, san=["localhost"], eku=[ExtendedKeyUsageOID.SERVER_AUTH])
    (ident / f"{cn}+serveur.crt").write_text(crt_s, encoding="utf-8")
    (ident / f"{cn}+serveur.cle").write_text(cle_s, encoding="utf-8")

    lien_srv = li.Service(moi)
    lien_dir = ident / la.LIENS / la.nom_de_fichier(lien_srv)
    v1 = lien_dir / "v1"
    v1.mkdir(parents=True)
    crt_l, cle_l = _signer(f"{moi}+service", cle_liens, cert_liens, now, eku=[ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH])
    (v1 / f"{la.LIEN}.crt").write_text(crt_l, encoding="utf-8")
    (v1 / f"{la.LIEN}.cle").write_text(cle_l, encoding="utf-8")
    (v1 / la.SERVEUR_AC).write_text(pem_org, encoding="utf-8")
    (v1 / la.MEMBRES_AC).write_text(pem_liens, encoding="utf-8")
    (lien_dir / la.ACTUEL).symlink_to("v1")

    conf = tmp_path / "confiance.json"
    conf.write_text(
        json.dumps(
            {
                "v": 1,
                "organisations": {"org-test": {"ac_pem": pem_org, "ac_appareils_pem": pem_app, "revoquee": False}},
                "zones": {"zone-a": {"organisations": ["org-test"], "criticite": "standard", "controleurs": {"org-test": "agent-ctrl@zone-a"}}},
                "certificats_revoques": [],
            }
        ),
        encoding="utf-8",
    )
    return ident, conf


def test_b3_deploy_chemins_correspondent_a_preparer(tmp_path: Path) -> None:
    from mqtt_agent_bus.federation import preparer as pr

    now = datetime.now(timezone.utc)
    ident, conf = _preparer_identite_passerelle(tmp_path, now)

    ns_systemd = argparse.Namespace(
        nom="site",
        port=8883,
        port_telephones=8884,
        base=Path("/var/lib/mqtt-agent-bus/passerelle.db"),
        gestion=["zone-a"],
        hote="localhost",
        voisine=[],
        inscription=Path("/var/lib/mqtt-agent-bus-partage/documents.json"),
        listes=None,
        liste=None,
    )
    final_mosq_sys = Path("/var/lib/mqtt-agent-bus-mosquitto")
    produits_mosq = pr._passerelle(ns_systemd, ident, conf, final_mosq_sys, now)

    # preparer passerelle --final X écrit mosquitto.conf et entree.json dans X/mosquitto/
    assert "mosquitto.conf" in produits_mosq["mosquitto"]
    assert "entree.json" in produits_mosq["mosquitto"]
    assert str(final_mosq_sys / "mosquitto") in produits_mosq["mosquitto"]["mosquitto.conf"]
    assert json.loads(produits_mosq["mosquitto"]["entree.json"])["final"] == str(final_mosq_sys / "mosquitto")

    attendu_conf_sys = str(final_mosq_sys / "mosquitto" / "mosquitto.conf")
    attendu_entree_sys = str(final_mosq_sys / "mosquitto" / "entree.json")
    exec_mosq = _exec_start(DEPLOY / "systemd" / "mqtt-agent-bus-mosquitto.service")
    exec_entree = _exec_start(DEPLOY / "systemd" / "mqtt-agent-bus-entree.service")
    assert exec_mosq[exec_mosq.index("-c") + 1] == attendu_conf_sys
    assert exec_entree[exec_entree.index("--fichier") + 1] == attendu_entree_sys

    # Passerelle systemd : --final /etc/mqtt-agent-bus -> /etc/mqtt-agent-bus/passerelle/passerelle.json
    final_etc_sys = Path("/etc/mqtt-agent-bus")
    produits_pass = pr._passerelle(ns_systemd, ident, conf, final_etc_sys, now)
    assert "passerelle.json" in produits_pass["passerelle"]
    exec_pass = _exec_start(DEPLOY / "systemd" / "mqtt-agent-bus-passerelle.service")
    assert exec_pass[exec_pass.index("--fichier") + 1] == str(final_etc_sys / "passerelle" / "passerelle.json")

    # launchd (Mac) : même contrat sous /usr/local/var/lib/mqtt-agent-bus-mosquitto/mosquitto/
    final_mosq_mac = Path("/usr/local/var/lib/mqtt-agent-bus-mosquitto")
    produits_mac = pr._passerelle(ns_systemd, ident, conf, final_mosq_mac, now)
    assert json.loads(produits_mac["mosquitto"]["entree.json"])["final"] == str(final_mosq_mac / "mosquitto")

    plist_mosq = plistlib.loads((DEPLOY / "launchd" / "mqtt-agent-bus.mosquitto.plist").read_bytes())["ProgramArguments"]
    plist_entree = plistlib.loads((DEPLOY / "launchd" / "mqtt-agent-bus.entree.plist").read_bytes())["ProgramArguments"]
    assert plist_mosq[plist_mosq.index("-c") + 1] == str(final_mosq_mac / "mosquitto" / "mosquitto.conf")
    assert plist_entree[plist_entree.index("--fichier") + 1] == str(final_mosq_mac / "mosquitto" / "entree.json")
