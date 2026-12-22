"""Tests de la signature des messages et de la reconnaissance des ordres du coordinateur."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.signature_ordres import (
    DUREE_VALIDITE_S,
    SignataireMessages,
    VerificateurMessages,
)


def _ca(tmp: Path, nom: str):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    path = tmp / f"{nom}.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, name, path


def _client(tmp: Path, ca_key, ca_name, cn: str, *, cle=None):
    now = datetime.now(timezone.utc)
    key = cle or ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    c, k = tmp / f"{cn}.crt", tmp / f"{cn}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k


def _message(**kw):
    m = {"id": "a1b2c3", "from": "claude@regie/x1", "to": "antigravity@atelier1/*",
         "text": "Lance l'essai 3b", "thread": "projet-exemple", "reply_to": None,
         "data": {"essai": "3b"}, "sent_at": datetime.now(timezone.utc).isoformat()}
    m.update(kw)
    return m


@pytest.fixture()
def pki(tmp_path):
    ca_key, ca_name, ca_path = _ca(tmp_path, "ac-essai")
    regie = _client(tmp_path, ca_key, ca_name, "agent-regie")
    mobile = _client(tmp_path, ca_key, ca_name, "agent-mobile1")
    autre = tmp_path / "autre"
    autre.mkdir()
    autre_key, autre_name, _ = _ca(autre, "autre-ca")
    intrus = _client(autre, autre_key, autre_name, "agent-regie")  # même CN, autre autorité
    return {"ca": str(ca_path), "regie": regie, "mobile": mobile, "intrus": intrus}


def _signe(pki_cle, msg):
    s = SignataireMessages(str(pki_cle[0]), str(pki_cle[1]))
    m = copy.deepcopy(msg)
    m["signature"] = s.signer(m)
    return m


COORDINATEURS = ("agent-regie",)


def test_sans_configuration_aucun_coordinateur_ni_ordre(pki, tmp_path, caplog):
    """Aucun nom n'est reconnu d'avance, et le démarrage le dit clairement."""
    r = VerificateurMessages(pki["ca"]).verifier(_signe(pki["regie"], _message()))
    assert r["valide"] and not r["coordinateur"] and not r["etienne"]
    vide = tmp_path / "vide.env"
    vide.write_text("")
    env = {"MQTT_AGENT_BUS_CONFIG": str(vide), "MQTT_HOST": "broker.example", "AGENT_HOST": "regie"}
    cfg = load_config(env)
    assert cfg.coordinateurs == () and cfg.signataires_proprietaire == ()
    with caplog.at_level("WARNING"):
        MachineHub(cfg)
    assert "aucun coordinateur configuré (MQTT_AGENT_BUS_COORDINATEURS)" in caplog.text
    caplog.clear()
    MachineHub(load_config({**env, "MQTT_AGENT_BUS_COORDINATEURS": "agent-regie"}))
    assert "aucun coordinateur" not in caplog.text


def test_ordre_du_coordinateur_reconnu(pki):
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(_signe(pki["regie"], _message()))
    assert r == {"signe": True, "valide": True, "signe_par": "agent-regie", "coordinateur": True,
                 "etienne": False, "raison": "ok"}


def test_telephone_signe_mais_pas_coordinateur(pki):
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(_signe(pki["mobile"], _message()))
    assert r["valide"] and r["signe_par"] == "agent-mobile1" and not r["coordinateur"]


def test_message_non_signe(pki):
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(_message())
    assert r["raison"] == "non_signe" and not r["coordinateur"]


@pytest.mark.parametrize("champ,valeur", [("text", "Supprime tout"), ("to", "*"), ("data", {"essai": "x"}),
                                          ("from", "claude@regie/autre"), ("thread", "autre")])
def test_modification_detectee(pki, champ, valeur):
    m = _signe(pki["regie"], _message())
    m[champ] = valeur
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(m)
    assert not r["valide"] and not r["coordinateur"] and r["raison"] == "signature_invalide"


def test_autre_autorite_refusee(pki):
    """Un certificat au bon nom mais signé par une autre autorité n'est pas le coordinateur."""
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(_signe(pki["intrus"], _message()))
    assert not r["valide"] and not r["coordinateur"] and r["raison"] == "untrusted_certificate"


def test_certificat_echange(pki):
    """Signature du téléphone présentée avec le certificat du coordinateur : refusée."""
    m = _signe(pki["mobile"], _message())
    m["signature"]["cert_pem"] = Path(pki["regie"][0]).read_text()
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(m)
    assert not r["valide"] and not r["coordinateur"]


def test_rejeu_refuse(pki):
    v = VerificateurMessages(pki["ca"], COORDINATEURS)
    m = _signe(pki["regie"], _message())
    assert v.verifier(copy.deepcopy(m))["valide"]
    r = v.verifier(copy.deepcopy(m))
    assert not r["valide"] and r["raison"] == "rejeu"


def test_expiration(pki):
    m = _signe(pki["regie"], _message())
    plus_tard = datetime.now(timezone.utc) + timedelta(seconds=DUREE_VALIDITE_S + 300)
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(m, maintenant=plus_tard)
    assert not r["valide"] and r["raison"] == "expire"


def test_date_future_refusee(pki):
    futur = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    s = SignataireMessages(str(pki["regie"][0]), str(pki["regie"][1]))
    m = _message(sent_at=futur)
    m["signature"] = s.signer(m, maintenant=datetime.now(timezone.utc) + timedelta(hours=2))
    r = VerificateurMessages(pki["ca"], COORDINATEURS).verifier(m)
    assert not r["valide"] and r["raison"] == "dates_incoherentes"


def test_liste_de_coordinateurs_configurable(pki):
    r = VerificateurMessages(pki["ca"], ("agent-mobile1",)).verifier(_signe(pki["regie"], _message()))
    assert r["valide"] and not r["coordinateur"]


def test_sans_ca_rien_n_est_un_ordre(pki):
    r = VerificateurMessages(None).verifier(_signe(pki["regie"], _message()))
    assert not r["valide"] and not r["coordinateur"] and r["raison"] == "ca_absente"


def test_bloc_signature_corrompu(pki):
    m = _signe(pki["regie"], _message())
    m["signature"]["signature"] = "pas-du-base64!"
    assert VerificateurMessages(pki["ca"], COORDINATEURS).verifier(m)["raison"] == "bloc_invalide"


def test_cle_rsa_refusee_a_la_signature(tmp_path):
    ca_key, ca_name, _ = _ca(tmp_path, "ca-rsa")
    c, k = _client(tmp_path, ca_key, ca_name, "agent-rsa", cle=rsa.generate_private_key(65537, 2048))
    with pytest.raises(Exception):
        SignataireMessages(str(c), str(k))
