"""Essais I3 : garde anti-clé-hors-ligne par contenu, comptes séparés, droits et nettoyage."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import phrase as ph


def _faire_ca(cn: str) -> tuple[ec.EllipticCurvePrivateKey, str]:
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
    return cle, cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _faire_feuille(cn: str, cle_ca: ec.EllipticCurvePrivateKey, emetteur: str) -> tuple[ec.EllipticCurvePrivateKey, str]:
    cle = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, emetteur)]))
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(cle_ca, hashes.SHA384())
    )
    return cle, cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _cle_pem(cle: ec.EllipticCurvePrivateKey) -> str:
    return cle.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def test_garde_detecte_ca_appariee_par_contenu_noms_quelconques(tmp_path: Path) -> None:
    from installateur.garde import ErreurGarde, verifier_absence_cles_hors_ligne

    cle_ca, cert_ca = _faire_ca("org-a")
    (tmp_path / "notes.txt").write_text(cert_ca, encoding="utf-8")
    (tmp_path / "donnees.bin").write_text(_cle_pem(cle_ca), encoding="utf-8")

    with pytest.raises(ErreurGarde) as exc:
        verifier_absence_cles_hors_ligne(tmp_path)
    assert exc.value.code == "cle_hors_ligne_detectee"


def test_garde_detecte_secours_apparie_et_coffre_phrase(tmp_path: Path) -> None:
    from installateur.garde import ErreurGarde, verifier_absence_cles_hors_ligne

    cle_ca, _ = _faire_ca("org-a")
    cle_secours, cert_secours = _faire_feuille("admin-org-a", cle_ca, "org-a")
    (tmp_path / "quelconque.pem").write_text(cert_secours, encoding="utf-8")
    (tmp_path / "secret.dat").write_text(ph.fermer(cle_secours, "baba-dede-fifi-jojo-kaka-lulu-momo-nana"), encoding="utf-8")

    with pytest.raises(ErreurGarde) as exc:
        verifier_absence_cles_hors_ligne(tmp_path)
    assert exc.value.code == "cle_hors_ligne_detectee"


def test_garde_recoupe_avec_confiance_json(tmp_path: Path) -> None:
    from installateur.garde import ErreurGarde, verifier_absence_cles_hors_ligne

    cle_ca, cert_ca = _faire_ca("org-a")
    _, cert_app = _faire_ca("org-a appareils 1")
    conf = {
        "v": 1,
        "organisations": {"org-a": {"ac_pem": cert_ca, "ac_appareils_pem": cert_app, "revoquee": False}},
        "zones": {"zone-a": {"organisations": ["org-a"], "criticite": "standard", "controleurs": {"org-a": "agent-1@zone-a"}}},
        "certificats_revoques": [],
    }
    (tmp_path / "confiance.json").write_text(l.ecrire_json(conf), encoding="utf-8")
    (tmp_path / "cache.txt").write_text(_cle_pem(cle_ca), encoding="utf-8")

    with pytest.raises(ErreurGarde):
        verifier_absence_cles_hors_ligne(tmp_path)


def test_garde_autorise_certificat_public_seul_et_cle_de_passerelle(tmp_path: Path) -> None:
    from installateur.garde import verifier_absence_cles_hors_ligne

    cle_ca, cert_ca = _faire_ca("org-a")
    cle_pass, cert_pass = _faire_feuille("passerelle-a", cle_ca, "org-a")
    (tmp_path / "organisation.crt").write_text(cert_ca, encoding="utf-8")
    (tmp_path / "identite.crt").write_text(cert_pass, encoding="utf-8")
    (tmp_path / "identite.cle").write_text(_cle_pem(cle_pass), encoding="utf-8")
    (tmp_path / "identite.cle").chmod(0o600)

    verifier_absence_cles_hors_ligne(tmp_path)


def test_nettoyage_refuse_sans_oui_exact(tmp_path: Path) -> None:
    from installateur.securite_fs import nettoyer_transport

    transport = tmp_path / "transport-appareils"
    transport.mkdir()
    (transport / "appareils.cle").write_text("coffre", encoding="utf-8")

    assert nettoyer_transport(transport, demander=lambda _: "non") is False
    assert transport.exists()
    assert nettoyer_transport(transport, demander=lambda _: "o") is False
    assert transport.exists()
    assert nettoyer_transport(transport, demander=lambda _: "oui") is True
    assert not transport.exists()


def test_comptes_separes_et_pose_droits_par_role(tmp_path: Path) -> None:
    from installateur.securite_fs import PlanComptes, appliquer_droits_services, comptes_pour_os

    comptes = comptes_pour_os("linux")
    assert len({comptes.passerelle, comptes.connecteur, comptes.inscription, comptes.mosquitto}) == 4

    etc = tmp_path / "etc" / "mqtt-agent-bus"
    var = tmp_path / "var" / "lib"
    partage = tmp_path / "run" / "partage"
    for role in ("passerelle", "connecteur", "inscription", "mosquitto"):
        d = etc / role
        d.mkdir(parents=True)
        (d / f"{role}.json").write_text("{}", encoding="utf-8")
        (d / "cle.cle").write_text("secret", encoding="utf-8")
    partage.mkdir(parents=True)
    (partage / "documents.json").write_text("{}", encoding="utf-8")

    appels_chown: list[tuple[int, str, str | None]] = []
    uids = {comptes.passerelle: 2001, comptes.connecteur: 2002, comptes.inscription: 2003, comptes.mosquitto: 2004}
    noms_par_uid = {v: k for k, v in uids.items()}
    appliquer_droits_services(
        etc_base=etc,
        var_base=var,
        partage_dir=partage,
        comptes=comptes,
        resoudre_compte=lambda nom: (uids[nom], uids[nom]),
        resoudre_groupe=lambda _g: 2999,
        fchown_fn=lambda fd, u, g: appels_chown.append((fd, noms_par_uid.get(u, str(u)), str(g))),
    )
    assert (etc / "passerelle").stat().st_mode & 0o777 == 0o700
    assert (etc / "passerelle" / "cle.cle").stat().st_mode & 0o777 == 0o600
    assert (partage.stat().st_mode & 0o7777) == 0o3770
    assert (partage / "documents.json").stat().st_mode & 0o777 == 0o640
    assert any(u == comptes.passerelle and g == "2999" for _, u, g in appels_chown)
    assert any(u == comptes.connecteur for _, u, _ in appels_chown)


def test_orchestrer_zone_atomique_regroupe_etapes() -> None:
    from installateur.orchestration import orchestrer_zone_atomique

    trace: list[str] = []
    orchestrer_zone_atomique(etapes=lambda nom: trace.append(nom))
    assert trace == [
        "creer-organisation",
        "creer-zone",
        "demander",
        "certifier",
        "installer",
        "demander-lien",
        "certifier-liens",
        "installer-lien",
        "creer-cle",
        "reglages",
        "droits",
        "preparer",
        "verifier",
    ]
