"""Essai court (< 5 s) : préparations passerelle/inscription et vrai admin inviter contre le service."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import partage
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.mosquitto import nom_de_service
from mqtt_agent_bus.inscription import lancement as insc_lancement


def _port_libre() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.bind(("::1", 0))
        return int(s.getsockname()[1])


def _ca(cn: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, str]:
    cle = ec.generate_private_key(ec.SECP384R1())
    now = datetime.now(timezone.utc)
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(cle, hashes.SHA384())
    )
    return cle, cert, cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _cert(
    cn: str,
    cle_ca: ec.EllipticCurvePrivateKey,
    emetteur: x509.Name,
    *,
    san: list[x509.GeneralName] | None = None,
    serveur: bool = False,
) -> tuple[str, str]:
    cle = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(emetteur)
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if serveur else ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    )
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    cert = b.sign(cle_ca, hashes.SHA384())
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"),
    )


def test_point_3_vrai_service_inscription_et_admin_inviter(tmp_path: Path) -> None:
    """Lance le vrai service inscription préparé et exécute ``admin inviter`` contre lui."""
    cle_org, cert_org, pem_org = _ca("org-tel")
    cle_app, cert_app, pem_app = _ca("org-tel appareils 1")
    _, _, pem_racine = _ca("racine-attestation")

    conf_txt = l.ecrire_json({
        "v": 1,
        "organisations": {"org-tel": {"ac_pem": pem_org, "ac_appareils_pem": pem_app, "revoquee": False}},
        "zones": {"zone-tel": {"organisations": ["org-tel"], "criticite": "standard", "controleurs": {"org-tel": "agent-1@zone-tel"}}},
        "certificats_revoques": [],
    })
    conf_obj = Confiance.lire(conf_txt)

    zone_dir = tmp_path / "zone"
    zone_dir.mkdir(mode=0o700)
    (zone_dir / "confiance.json").write_text(conf_txt, encoding="utf-8")

    ctrl_dir = tmp_path / "controleur"
    ctrl_dir.mkdir(mode=0o700)
    ctrl_crt, ctrl_cle = _cert("controleur-zone-tel", cle_org, cert_org.subject)
    (ctrl_dir / "controleur-zone-tel.crt").write_text(ctrl_crt, encoding="utf-8")
    (ctrl_dir / "controleur-zone-tel.cle").write_text(ctrl_cle, encoding="utf-8")
    (ctrl_dir / "controleur-zone-tel.cle").chmod(0o600)

    partage_dir = tmp_path / "partage"
    partage_dir.mkdir(mode=0o700)
    doc_partage = partage_dir / "documents.json"
    partage.deposer(doc_partage, Etat(":memory:"), "org-tel", conf_obj, datetime.now(timezone.utc))

    var_insc = tmp_path / "var_insc"
    var_insc.mkdir(mode=0o700)
    (var_insc / "google.json").write_text(
        l.ecrire_json({"v": 1, "lue": l.ecrire_date(datetime.now(timezone.utc)), "liste": {"entries": {}}}),
        encoding="utf-8",
    )

    etc_insc = tmp_path / "etc_insc"
    etc_insc.mkdir(mode=0o700)
    (etc_insc / "confiance.json").write_text(conf_txt, encoding="utf-8")
    (etc_insc / "appareils.crt").write_text(pem_app, encoding="utf-8")
    (etc_insc / "appareils.cle").write_text(
        cle_app.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"),
        encoding="utf-8",
    )
    (etc_insc / "appareils.cle").chmod(0o600)
    (etc_insc / "racines.pem").write_text(pem_racine, encoding="utf-8")

    port = _port_libre()
    cfg_insc = {
        "v": 1,
        "organisation": "org-tel",
        "nom_organisation": "Org Tel",
        "noms_zones": {"zone-tel": "Zone Tel"},
        "confiance": "confiance.json",
        "base": str(var_insc / "inscription.db"),
        "documents": str(doc_partage),
        "autorite": {"certificat": "appareils.crt", "cle": "appareils.cle"},
        "ecoute": {"hote": "::1", "port": port},
        "noms": ["::1", "127.0.0.1"],
        "acces": [{"hote": "passerelle.example", "port": 8884, "chemin": "WAN_SANS_VPN", "priorite": 1}],
        "android": {
            "applications": {"net.exemple.app": ["a" * 64]},
            "niveaux": ["strongbox", "tee"],
            "racines": "racines.pem",
            "liste": str(var_insc / "google.json"),
        },
    }
    cfg_path = etc_insc / "inscription.json"
    cfg_path.write_text(l.ecrire_json(cfg_insc), encoding="utf-8")

    srv = insc_lancement.preparer(cfg_path)
    srv.demarrer()
    try:
        vers_code = tmp_path / "code.secret"
        res = subprocess.run(
            [
                sys.executable, "-m", "mqtt_agent_bus", "admin", "inviter", "zone-tel",
                "--type", "telephone",
                "--machine", "mobile-1",
                "--serveur", f"https://passerelle.example:{port}",
                "--par", f"https://[::1]:{port}",
                "--dossier", str(zone_dir),
                "--identite", str(ctrl_dir),
                "--vers", str(vers_code),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert res.returncode == 0, res.stdout + res.stderr
        assert vers_code.is_file()
        assert (vers_code.stat().st_mode & 0o777) == 0o600
        assert "mobile-1" in res.stdout
    finally:
        srv.arreter()
