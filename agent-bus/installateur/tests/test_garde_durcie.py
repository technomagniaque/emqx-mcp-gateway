"""Essais rouges/verts point 8 : garde.py (illisibles, gros fichiers, DER, PKCS#12)."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID


def _ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    cle = ec.generate_private_key(ec.SECP384R1())
    now = datetime.now(timezone.utc)
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "org-test")])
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
    return cle, cert


def test_garde_refuse_fichier_ou_dossier_illisible(tmp_path: Path) -> None:
    from installateur.garde import ErreurGarde, verifier_absence_cles_hors_ligne

    f = tmp_path / "illisible.pem"
    f.write_text("secret", encoding="utf-8")
    os.chmod(f, 0o000)
    try:
        with pytest.raises(ErreurGarde) as exc:
            verifier_absence_cles_hors_ligne(tmp_path)
        assert "illisible.pem" in exc.value.message
    finally:
        os.chmod(f, 0o600)

    d = tmp_path / "sous_illisible"
    d.mkdir()
    os.chmod(d, 0o000)
    try:
        with pytest.raises(ErreurGarde) as exc:
            verifier_absence_cles_hors_ligne(tmp_path)
        assert "sous_illisible" in exc.value.message
    finally:
        os.chmod(d, 0o700)


def test_garde_refuse_fichier_trop_gros_nomme_comme_cle(tmp_path: Path) -> None:
    from installateur.garde import ErreurGarde, MAX_FICHIER_ANALYSE, verifier_absence_cles_hors_ligne

    gros = tmp_path / "ma_cle.cle"
    gros.write_bytes(b"A" * (MAX_FICHIER_ANALYSE + 10))
    with pytest.raises(ErreurGarde, match="gros|taille"):
        verifier_absence_cles_hors_ligne(tmp_path)


def test_garde_detecte_cle_der_brute(tmp_path: Path) -> None:
    from installateur.garde import ErreurGarde, verifier_absence_cles_hors_ligne

    cle_ca, cert_ca = _ca()
    (tmp_path / "cert.crt").write_bytes(cert_ca.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "binaire.dat").write_bytes(
        cle_ca.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    with pytest.raises(ErreurGarde) as exc:
        verifier_absence_cles_hors_ligne(tmp_path)
    assert exc.value.code == "cle_hors_ligne_detectee"


def test_garde_detecte_conteneur_pkcs12(tmp_path: Path) -> None:
    from installateur.garde import ErreurGarde, verifier_absence_cles_hors_ligne

    cle_ca, cert_ca = _ca()
    p12 = pkcs12.serialize_key_and_certificates(
        b"ca",
        cle_ca,
        cert_ca,
        None,
        serialization.NoEncryption(),
    )
    (tmp_path / "archive.bin").write_bytes(p12)
    with pytest.raises(ErreurGarde) as exc:
        verifier_absence_cles_hors_ligne(tmp_path)
    assert exc.value.code == "cle_hors_ligne_detectee"
