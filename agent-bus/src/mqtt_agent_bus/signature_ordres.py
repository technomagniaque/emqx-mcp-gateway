"""Signature des messages d'agents et reconnaissance des ordres du coordinateur.

Règle d'Étienne (2026-12-09) : le coordinateur est le CT 100 ; les autres agents n'exécutent une
demande que si elle est prouvée venir de lui. Les marques ``verified`` / ``sender_account`` ne
suffisent pas : sur le port LAN 8885 (anonyme) elles se déduisent du topic, qu'un client anonyme
peut choisir.

- Envoi : le hub signe chaque message avec la clé ECDSA P-256 de son certificat client
  (``MQTT_CERT_FILE`` / ``MQTT_KEY_FILE``, signé par ``homelab-ca``). La signature couvre tous les
  champs du message et une expiration courte.
- Réception : le hub vérifie le certificat (chaîne ``MQTT_CA_FILE``, usage clientAuth, P-256), la
  signature, la fenêtre de validité et l'absence de rejeu, puis ajoute au message un bloc
  ``ordre`` :
  ``{"signe": bool, "valide": bool, "signe_par": CN|None, "coordinateur": bool, "raison": str}``.
  ``coordinateur`` n'est vrai que si la signature est valide ET que le CN figure dans
  ``MQTT_AGENT_BUS_COORDINATEURS`` (défaut : ``agent-agy-cli``).
"""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .auth import AuthError, extract_cert_primary_cn, verify_client_certificate

VERSION = 1
CHAMPS_SIGNES = ("id", "from", "to", "text", "thread", "reply_to", "data", "sent_at")
DUREE_VALIDITE_S = 600          # expiration d'un message signé
TOLERANCE_HORLOGE_S = 120       # écart d'horloge toléré entre machines
MAX_IDS_VUS = 10000
COORDINATEURS_DEFAUT = ("agent-agy-cli",)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _parse(value: str) -> datetime:
    dt = datetime.fromisoformat(str(value))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def message_canonique(payload: dict[str, Any], expires_at: str, cert_sha256: str) -> bytes:
    """Chaîne signée : version, empreinte du certificat, expiration et JSON canonique des champs."""
    corps = {k: payload.get(k) for k in CHAMPS_SIGNES}
    brut = json.dumps(corps, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"mqtt-agent-bus-msg-v{VERSION}|{cert_sha256}|{expires_at}|{hashlib.sha256(brut.encode()).hexdigest()}".encode()


class SignataireMessages:
    """Signe les messages sortants avec la clé du certificat client de la machine."""

    def __init__(self, cert_file: str, key_file: str):
        self.cert_pem = Path(cert_file).expanduser().read_text()
        cert = x509.load_pem_x509_certificate(self.cert_pem.encode())
        self.cert_sha256 = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        self.cn = extract_cert_primary_cn(str(Path(cert_file).expanduser()))
        cle = serialization.load_pem_private_key(Path(key_file).expanduser().read_bytes(), password=None)
        if not isinstance(cle, ec.EllipticCurvePrivateKey) or not isinstance(cle.curve, ec.SECP256R1):
            raise AuthError("unsupported_key_type", "clé privée ECDSA P-256 requise pour signer")
        self._cle = cle

    def signer(self, payload: dict[str, Any], *, maintenant: datetime | None = None) -> dict[str, Any]:
        expires_at = _iso((maintenant or datetime.now(timezone.utc)) + timedelta(seconds=DUREE_VALIDITE_S))
        sig = self._cle.sign(message_canonique(payload, expires_at, self.cert_sha256), ec.ECDSA(hashes.SHA256()))
        return {"v": VERSION, "cert_pem": self.cert_pem, "expires_at": expires_at,
                "signature": base64.b64encode(sig).decode("ascii")}


class VerificateurMessages:
    """Vérifie les signatures entrantes et reconnaît les ordres du coordinateur."""

    def __init__(self, ca_file: str | None, coordinateurs: tuple[str, ...] = COORDINATEURS_DEFAUT):
        self.ca_file = ca_file
        self.coordinateurs = tuple(coordinateurs)
        self._vus: dict[str, float] = {}
        self._lock = threading.Lock()

    def _deja_vu(self, cle: str, expire: float) -> bool:
        now = time.time()
        with self._lock:
            if len(self._vus) > MAX_IDS_VUS:
                self._vus = {k: v for k, v in self._vus.items() if v > now}
            if cle in self._vus and self._vus[cle] > now:
                return True
            self._vus[cle] = expire
            return False

    def verifier(self, payload: dict[str, Any], *, maintenant: datetime | None = None) -> dict[str, Any]:
        bloc = payload.get("signature")
        res = {"signe": isinstance(bloc, dict), "valide": False, "signe_par": None,
               "coordinateur": False, "raison": "non_signe"}
        if not isinstance(bloc, dict):
            return res
        if not self.ca_file:
            res["raison"] = "ca_absente"
            return res
        try:
            if bloc.get("v") != VERSION:
                raise AuthError("version", "version de signature inconnue")
            cert_pem = str(bloc.get("cert_pem", ""))
            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            cn_attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            cn = str(cn_attrs[0].value) if cn_attrs else ""
            # Chaîne homelab-ca, usage clientAuth, P-256, CN présent dans le certificat
            _c, cle_pub = verify_client_certificate(cert_pem, self.ca_file, cn, ())
            now = maintenant or datetime.now(timezone.utc)
            expires = _parse(bloc.get("expires_at", ""))
            envoye = _parse(payload.get("sent_at", ""))
            if now > expires + timedelta(seconds=TOLERANCE_HORLOGE_S):
                raise AuthError("expire", "message signé expiré")
            if envoye > now + timedelta(seconds=TOLERANCE_HORLOGE_S) or expires - envoye > timedelta(seconds=DUREE_VALIDITE_S + 5):
                raise AuthError("dates_incoherentes", "dates d'envoi/expiration incohérentes")
            empreinte = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            sig = base64.b64decode(str(bloc.get("signature", "")), validate=True)
            cle_pub.verify(sig, message_canonique(payload, bloc["expires_at"], empreinte), ec.ECDSA(hashes.SHA256()))
            if self._deja_vu(f"{empreinte}:{payload.get('id')}", expires.timestamp() + TOLERANCE_HORLOGE_S):
                raise AuthError("rejeu", "message signé déjà reçu (rejeu)")
        except AuthError as exc:
            res["raison"] = exc.reason
            return res
        except (InvalidSignature, ValueError, KeyError, TypeError) as exc:
            res["raison"] = "signature_invalide" if isinstance(exc, InvalidSignature) else "bloc_invalide"
            return res
        res.update(valide=True, signe_par=cn, coordinateur=cn in self.coordinateurs, raison="ok")
        return res
