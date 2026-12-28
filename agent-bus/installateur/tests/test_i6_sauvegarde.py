"""Essais I6 : sauvegarde à chaud WAL, restauration, marqueur reprise_requise et cas hostiles."""
from __future__ import annotations

import errno
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _creer_base_wal_avec_transaction_non_checkpointee(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(db_path.parent, 0o700)
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("CREATE TABLE vus (cle TEXT PRIMARY KEY, fin INTEGER NOT NULL)")
    conn.execute("INSERT INTO vus VALUES ('ancien', 100)")
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    # Deuxième connexion qui écrit en WAL et garde un lecteur ouvert (empêche le checkpoint auto)
    lecteur = sqlite3.connect(str(db_path))
    lecteur.execute("SELECT count(*) FROM vus").fetchall()
    conn.execute("INSERT INTO vus VALUES ('dans-wal-seulement', 200)")
    conn.commit()
    # Vérifier que le WAL n'est pas vide
    wal = db_path.with_name(db_path.name + "-wal")
    assert wal.exists() and wal.stat().st_size > 0
    conn.close()
    lecteur.close()
    os.chmod(db_path, 0o600)


def test_sauvegarde_capture_wal_et_garde_cles_hors_clair(tmp_path: Path) -> None:
    from installateur.sauvegarde import sauvegarder_etat

    var_dir = tmp_path / "var"
    etc_dir = tmp_path / "etc"
    (etc_dir / "passerelle").mkdir(parents=True)
    os.chmod(etc_dir, 0o700)
    os.chmod(etc_dir / "passerelle", 0o700)
    (etc_dir / "passerelle" / "passerelle.json").write_text('{"v":1}', encoding="utf-8")
    (etc_dir / "passerelle" / "identite.cle").write_text("SECRET_EN_CLAIR", encoding="utf-8")
    os.chmod(etc_dir / "passerelle" / "identite.cle", 0o600)

    db = var_dir / "passerelle" / "passerelle.db"
    _creer_base_wal_avec_transaction_non_checkpointee(db)

    dest = tmp_path / "archives"
    dest.mkdir()
    os.chmod(dest, 0o700)

    archive = sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=dest)
    assert archive.is_dir()
    db_sauvee = archive / "bases" / "passerelle" / "passerelle.db"
    assert db_sauvee.is_file()
    assert db_sauvee.stat().st_mode & 0o777 == 0o600

    c = sqlite3.connect(str(db_sauvee))
    lignes = {r[0] for r in c.execute("SELECT cle FROM vus")}
    c.close()
    assert "dans-wal-seulement" in lignes

    # Aucune clé privée en clair dans l'archive
    assert not (archive / "etc" / "passerelle" / "identite.cle").exists()


def test_restauration_archive_et_pose_marqueur_reprise_requise(tmp_path: Path) -> None:
    from installateur.sauvegarde import restaurer_etat, sauvegarder_etat

    var_dir = tmp_path / "var"
    etc_dir = tmp_path / "etc"
    (etc_dir / "passerelle").mkdir(parents=True)
    os.chmod(etc_dir, 0o700)
    os.chmod(etc_dir / "passerelle", 0o700)
    db = var_dir / "passerelle" / "passerelle.db"
    _creer_base_wal_avec_transaction_non_checkpointee(db)

    dest = tmp_path / "archives"
    dest.mkdir()
    os.chmod(dest, 0o700)
    archive = sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=dest)

    # Évolution ultérieure de la base en production
    c = sqlite3.connect(str(db))
    c.execute("INSERT INTO vus VALUES ('apres-sauvegarde', 300)")
    c.commit()
    c.close()

    # Restauration d'une ancienne sauvegarde -> archive l'état courant et pose le marqueur
    restaurer_etat(archive=archive, var_dir=var_dir, init="aucun")
    marqueur = db.with_name(db.name + ".reprise_requise")
    assert marqueur.is_file()
    assert marqueur.stat().st_mode & 0o777 == 0o600
    info = json.loads(marqueur.read_text(encoding="utf-8"))
    assert info["raison"] == "restauration"
    assert "restaure_a" in info

    # L'état précédent a été conservé (jamais supprimé)
    assert any(p.name.startswith("avant-restauration-") for p in var_dir.iterdir())


@pytest.mark.xfail(
    strict=True,
    reason="Verrou reprise_requise à coder dans src/ par Claude : le service doit refuser les messages tant que les documents ne sont pas redemandés.",
)
def test_service_doit_lire_marqueur_reprise_requise(tmp_path: Path) -> None:
    from installateur.sauvegarde import restaurer_etat, sauvegarder_etat
    from mqtt_agent_bus.federation.certificats import Signataire
    from mqtt_agent_bus.federation.confiance import Confiance
    from mqtt_agent_bus.federation.etat import Etat
    from mqtt_agent_bus.federation.relais import Passerelle
    from mqtt_agent_bus.federation.table import Table

    # Préparer une mini-passerelle avec une base restaurée portant .reprise_requise
    now = datetime.now(timezone.utc)
    cle_ca = ec.generate_private_key(ec.SECP384R1())
    sujet_ca = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "org-a")])
    cert_ca = (
        x509.CertificateBuilder()
        .subject_name(sujet_ca)
        .issuer_name(sujet_ca)
        .public_key(cle_ca.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(cle_ca, hashes.SHA384())
    )
    cle_p = ec.generate_private_key(ec.SECP256R1())
    cert_p = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "passerelle-a")]))
        .issuer_name(sujet_ca)
        .public_key(cle_p.public_key())
        .serial_number(2)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(cle_ca, hashes.SHA384())
    )
    pem_ca = cert_ca.public_bytes(serialization.Encoding.PEM).decode("ascii")
    pem_p = cert_p.public_bytes(serialization.Encoding.PEM).decode("ascii")
    cle_p_pem = cle_p.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")

    var_dir = tmp_path / "var"
    etc_dir = tmp_path / "etc"
    etc_dir.mkdir(mode=0o700)
    db_path = var_dir / "passerelle" / "passerelle.db"
    db_path.parent.mkdir(parents=True, mode=0o700)
    etat_init = Etat(db_path)
    etat_init.fermer()

    arch_dir = tmp_path / "arch"
    arch_dir.mkdir(mode=0o700)
    arch = sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=arch_dir)
    restaurer_etat(archive=arch, var_dir=var_dir, init="aucun")
    assert db_path.with_name("passerelle.db.reprise_requise").is_file()

    conf = Confiance.lire(json.dumps({
        "v": 1,
        "organisations": {"org-a": {"ac_pem": pem_ca, "ac_appareils_pem": "", "revoquee": False}},
        "zones": {"zone-a": {"organisations": ["org-a"], "criticite": "standard", "controleurs": {"org-a": "agent-1@zone-a"}}},
        "certificats_revoques": [],
    }))
    etat = Etat(db_path)
    try:
        p = Passerelle(Signataire(pem_p, cle_p_pem), "org-a", etat, conf, Table([]), now, ["zone-a"])
        # Tant que le marqueur reprise_requise est là, la passerelle doit être en reprise
        assert getattr(p, "en_reprise", False) is True
    finally:
        etat.fermer()


def test_hostile_sauvegarde_refuse_support_avec_ac_hors_ligne(tmp_path: Path) -> None:
    from installateur.sauvegarde import ErreurSauvegarde, sauvegarder_etat

    var_dir = tmp_path / "var"
    etc_dir = tmp_path / "etc"
    etc_dir.mkdir(mode=0o700)
    db = var_dir / "passerelle" / "passerelle.db"
    _creer_base_wal_avec_transaction_non_checkpointee(db)

    dest = tmp_path / "cle_usb_org"
    dest.mkdir(mode=0o700)
    (dest / "ac").mkdir(mode=0o700)
    (dest / "ac" / "organisation.cle").write_text('{"v":1,"derivation":"scrypt","n":65536,"sel":"00","nonce":"00","chiffre":"00"}', encoding="utf-8")

    with pytest.raises(ErreurSauvegarde):
        sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=dest)


def test_hostile_sauvegarde_disque_plein_et_arret_brutal(tmp_path: Path) -> None:
    from installateur.sauvegarde import ErreurSauvegarde, sauvegarder_etat

    var_dir = tmp_path / "var"
    etc_dir = tmp_path / "etc"
    etc_dir.mkdir(mode=0o700)
    db = var_dir / "passerelle" / "passerelle.db"
    _creer_base_wal_avec_transaction_non_checkpointee(db)

    dest = tmp_path / "archives"
    dest.mkdir(mode=0o700)

    def enospc(*_a: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    with pytest.raises(ErreurSauvegarde):
        sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=dest, hook_ecriture=enospc)
    assert list(dest.iterdir()) == []

    # Relance après échec : propre et complète
    arch = sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=dest)
    assert arch.is_dir()


def test_hostile_restauration_refuse_lien_symbolique_ou_base_corrompue(tmp_path: Path) -> None:
    from installateur.sauvegarde import ErreurSauvegarde, restaurer_etat

    arch = tmp_path / "arch"
    (arch / "bases" / "passerelle").mkdir(parents=True)
    os.chmod(arch, 0o700)
    os.chmod(arch / "bases", 0o700)
    os.chmod(arch / "bases" / "passerelle", 0o700)
    (arch / "bases" / "passerelle" / "passerelle.db").write_text("PAS_UNE_BASE_SQLITE", encoding="utf-8")

    var_dir = tmp_path / "var"
    var_dir.mkdir(mode=0o700)
    with pytest.raises(ErreurSauvegarde, match="intégrité|corrompue|SQLite"):
        restaurer_etat(archive=arch, var_dir=var_dir, init="aucun")

    cible = tmp_path / "piege"
    cible.mkdir()
    lien = tmp_path / "lien_arch"
    lien.symlink_to(cible)
    with pytest.raises(ErreurSauvegarde, match="Lien"):
        restaurer_etat(archive=lien, var_dir=var_dir, init="aucun")
