"""Authentification applicative E8e pour les serveurs MCP exportés.

Implémente docs/architecture-export-mcp.md §4 :
- Mode ``none`` : pas d'authentification applicative (interdit si ``sensitive=True``).
- Mode ``cert-challenge`` (§4.1) : défi à usage unique plafonné par client, signature
  ECDSA P-256 sur la chaîne canonique incluant ``hub_id``, validation X.509 contre la CA
  (usage ``clientAuth``, validité, CN/SAN dans ``allowed_clients``), dérivation de clé
  de session ECDH P-256 + HKDF-SHA256 et preuve par requête (``ecdh-hmac`` ou ``ecdsa``)
  protégée par une fenêtre glissante anti-rejeu 64 bits (RFC 4303, A3).
- Mode ``token`` (§4.4) : jeton haute entropie (>= 256 bits) lu depuis un fichier 0600
  (hors Git), preuve HMAC-SHA256 par requête comparée en temps constant + fenêtre 64 bits.
- Mode ``human-approval`` (§4.3) : contrat d'approbation humaine cryptographiquement
  signée, refus par défaut tant que l'application d'approbation (téléphone) n'est pas en place.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .config import ConfigError

ACCESS_DENIED = -32001

AUTH_MODES = frozenset({"none", "cert-challenge", "token", "human-approval"})
PROOF_MODES = frozenset({"ecdh-hmac", "ecdsa"})
MIN_TOKEN_BYTES = 32  # >= 256 bits d'entropie (ou 32 octets aléatoires)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_iso_utc(value: str) -> datetime:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# =========================================================================
# Configuration & erreurs
# =========================================================================
@dataclass(frozen=True)
class AuthConfig:
    mode: str = "none"
    ca_file: str | None = None
    allowed_clients: tuple[str, ...] = ()
    lease_ttl_s: int = 900
    challenge_ttl_s: int = 30
    max_pending_per_client: int = 5
    per_request_proof: str = "ecdh-hmac"
    approval_timeout_s: int = 60
    token_file: str | None = None


@dataclass(frozen=True)
class AuthContext:
    client_id: str
    lease_id: str | None
    auth_mode: str


class AuthError(Exception):
    """Erreur d'authentification / autorisation E8e traduite en JSON-RPC -32001."""

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        code: int = ACCESS_DENIED,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.reason = reason
        self.message = message
        self.data = data or {"reason": reason}


# =========================================================================
# Validation des fichiers secrets (0600, sans lien symbolique)
# =========================================================================
def validate_secret_file_0600(path: Path, label: str) -> None:
    """Vérifie qu'un fichier sensible existe, n'est pas un lien symbolique et est en 0600/0400."""
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise ConfigError(f"{label} introuvable : {path}") from exc
    except OSError as exc:
        raise ConfigError(f"{label} illisible ({path}) : {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"{label} ne doit pas être un lien symbolique : {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"{label} doit être un fichier régulier : {path}")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        raise ConfigError(
            f"{label} a des permissions trop permissives ({oct(mode)}, attendu 0600) : {path}"
        )


def load_token_from_file(path: Path) -> bytes:
    """Charge un jeton E8e depuis un fichier 0600 et vérifie sa longueur minimale (>= 32 octets)."""
    validate_secret_file_0600(path, "token_file")
    raw = path.read_text(encoding="utf-8").strip().encode("utf-8")
    if len(raw) < MIN_TOKEN_BYTES:
        raise ConfigError(
            f"token_file ({path}) : jeton trop court ({len(raw)} octets, minimum {MIN_TOKEN_BYTES})"
        )
    return raw


def validate_auth_config(auth: AuthConfig, *, sensitive: bool = False, server_label: str = "") -> None:
    prefix = f"{server_label} : " if server_label else ""
    if auth.mode not in AUTH_MODES:
        raise ConfigError(f"{prefix}auth.mode invalide : {auth.mode!r}")
    if sensitive and auth.mode == "none":
        raise ConfigError(
            f"{prefix}serveur marqué sensitive=true : auth.mode='none' interdit (E8e obligatoire)"
        )
    if auth.per_request_proof not in PROOF_MODES:
        raise ConfigError(f"{prefix}auth.per_request_proof invalide : {auth.per_request_proof!r}")
    if auth.lease_ttl_s < 10 or auth.lease_ttl_s > 86400:
        raise ConfigError(f"{prefix}auth.lease_ttl_s hors bornes [10, 86400]")
    if auth.challenge_ttl_s < 5 or auth.challenge_ttl_s > 300:
        raise ConfigError(f"{prefix}auth.challenge_ttl_s hors bornes [5, 300]")
    if auth.max_pending_per_client < 1 or auth.max_pending_per_client > 100:
        raise ConfigError(f"{prefix}auth.max_pending_per_client hors bornes [1, 100]")
    if auth.approval_timeout_s < 5 or auth.approval_timeout_s > 600:
        raise ConfigError(f"{prefix}auth.approval_timeout_s hors bornes [5, 600]")

    if auth.mode in ("cert-challenge", "human-approval"):
        if not auth.ca_file:
            raise ConfigError(f"{prefix}auth.ca_file obligatoire pour le mode {auth.mode!r}")
        ca_path = Path(auth.ca_file).expanduser()
        if not ca_path.is_file():
            raise ConfigError(f"{prefix}auth.ca_file introuvable : {ca_path}")
        if sensitive and not auth.allowed_clients:
            raise ConfigError(
                f"{prefix}serveur sensible en mode {auth.mode!r} : auth.allowed_clients non vide obligatoire"
            )
    elif auth.mode == "token":
        if not auth.token_file:
            raise ConfigError(f"{prefix}auth.token_file obligatoire pour le mode 'token'")
        load_token_from_file(Path(auth.token_file).expanduser())


# =========================================================================
# Fenêtre glissante anti-rejeu 64 bits (RFC 4303 / A3)
# =========================================================================
class ReplayWindow:
    """Fenêtre glissante anti-rejeu sur 64 compteurs (modèle IPsec / RFC 4303)."""

    WINDOW_SIZE = 64

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._highest: int = 0
        self._bitmap: int = 0

    def check_and_mark(self, counter: int) -> bool:
        """Accepte ``counter`` s'il est >= 1 et non encore vu dans la fenêtre de 64."""
        if not isinstance(counter, int) or isinstance(counter, bool) or counter <= 0:
            return False
        with self._lock:
            if counter > self._highest:
                shift = counter - self._highest
                if shift >= self.WINDOW_SIZE:
                    self._bitmap = 1
                else:
                    self._bitmap = ((self._bitmap << shift) & ((1 << self.WINDOW_SIZE) - 1)) | 1
                self._highest = counter
                return True
            delta = self._highest - counter
            if delta >= self.WINDOW_SIZE:
                return False
            mask = 1 << delta
            if self._bitmap & mask:
                return False
            self._bitmap |= mask
            return True


# =========================================================================
# Chaînes canoniques et utilitaires cryptographiques (§4.1 / §4.3 / §4.4)
# =========================================================================
def strip_meta_auth(params: dict[str, Any] | None) -> dict[str, Any]:
    """Retourne une copie immuable de ``params`` sans ``_meta.auth``."""
    if not isinstance(params, dict):
        return {}
    copied = dict(params)
    meta = copied.get("_meta")
    if isinstance(meta, dict) and "auth" in meta:
        new_meta = {k: v for k, v in meta.items() if k != "auth"}
        if new_meta:
            copied["_meta"] = new_meta
        else:
            copied.pop("_meta", None)
    return copied


def canonical_params_hash(params: dict[str, Any] | None) -> str:
    """Empreinte SHA-256 des paramètres JSON canoniques sans ``_meta.auth``."""
    clean = strip_meta_auth(params)
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _validate_canonical_field(name: str, value: Any) -> str:
    """R2 : interdit '|' et les caractères de contrôle dans tout champ canonique."""
    text = str(value)
    if "|" in text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise AuthError("invalid_field", f"caractère interdit dans le champ canonique {name!r}")
    return text


def canonical_challenge_message(
    *,
    hub_id: str,
    server_name: str,
    client_id: str,
    challenge_id: str,
    nonce: str,
    expires_at: str,
    client_ecdh_pub: str,
    hub_ecdh_pub: str,
) -> bytes:
    fields = (
        _validate_canonical_field("hub_id", hub_id),
        _validate_canonical_field("server_name", server_name),
        _validate_canonical_field("client_id", client_id),
        _validate_canonical_field("challenge_id", challenge_id),
        _validate_canonical_field("nonce", nonce),
        _validate_canonical_field("expires_at", expires_at),
        _validate_canonical_field("client_ecdh_pub", client_ecdh_pub),
        _validate_canonical_field("hub_ecdh_pub", hub_ecdh_pub),
    )
    return ("mcp-auth-v1|" + "|".join(fields)).encode("utf-8")


def canonical_token_lease_message(
    *,
    hub_id: str,
    server_name: str,
    client_id: str,
    client_nonce: str,
    ts: int,
) -> bytes:
    fields = (
        _validate_canonical_field("hub_id", hub_id),
        _validate_canonical_field("server_name", server_name),
        _validate_canonical_field("client_id", client_id),
        _validate_canonical_field("client_nonce", client_nonce),
        _validate_canonical_field("ts", ts),
    )
    return ("mcp-token-lease-v1|" + "|".join(fields)).encode("utf-8")


def canonical_request_message(
    *,
    hub_id: str,
    server_name: str,
    client_id: str,
    lease_id: str,
    req_id: Any,
    method: str,
    params_sha256: str,
    counter: int,
) -> bytes:
    fields = (
        _validate_canonical_field("hub_id", hub_id),
        _validate_canonical_field("server_name", server_name),
        _validate_canonical_field("client_id", client_id),
        _validate_canonical_field("lease_id", lease_id),
        _validate_canonical_field("req_id", req_id),
        _validate_canonical_field("method", method),
        _validate_canonical_field("params_sha256", params_sha256),
        _validate_canonical_field("counter", counter),
    )
    return ("v1|" + "|".join(fields)).encode("utf-8")


def canonical_approval_message(
    *,
    approval_id: str,
    nonce: str,
    hub_id: str,
    server_name: str,
    requesting_client_id: str,
    expires_at: str,
    decision: str,
) -> bytes:
    fields = (
        _validate_canonical_field("approval_id", approval_id),
        _validate_canonical_field("nonce", nonce),
        _validate_canonical_field("hub_id", hub_id),
        _validate_canonical_field("server_name", server_name),
        _validate_canonical_field("requesting_client_id", requesting_client_id),
        _validate_canonical_field("expires_at", expires_at),
        _validate_canonical_field("decision", decision),
    )
    return ("mcp-approve-v1|" + "|".join(fields)).encode("utf-8")


def encode_ec_public_key_b64(pub: ec.EllipticCurvePublicKey) -> str:
    der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode("ascii")


def decode_ec_public_key_b64(data: str) -> ec.EllipticCurvePublicKey:
    try:
        raw = base64.b64decode(data.encode("ascii"), validate=True)
        pub = serialization.load_der_public_key(raw)
    except Exception as exc:  # noqa: BLE001
        raise AuthError("invalid_ecdh_key", "clé publique ECDH invalide") from exc
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise AuthError("invalid_ecdh_key", "clé publique ECDH P-256 attendue")
    return pub


def derive_session_key(shared_secret: bytes, nonce: str, hub_id: str, lease_id: str) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce.encode("utf-8"),
        info=f"mcp-e8e-v1|{hub_id}|{lease_id}".encode("utf-8"),
    )
    return hkdf.derive(shared_secret)


def derive_token_session_key(token_bytes: bytes, nonce: str, hub_id: str, lease_id: str) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce.encode("utf-8"),
        info=f"mcp-e8e-token-v1|{hub_id}|{lease_id}".encode("utf-8"),
    )
    return hkdf.derive(token_bytes)


def compute_hmac_proof(key: bytes, message: bytes) -> str:
    mac = hmac.new(key, message, hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii")


def verify_hmac_proof(key: bytes, message: bytes, proof_b64: str) -> bool:
    expected = compute_hmac_proof(key, message)
    return hmac.compare_digest(expected, proof_b64)


# =========================================================================
# Validation X.509 (certificat client signé par l'autorité du bus, usage clientAuth)
# =========================================================================
def _load_ca_certs(ca_file: str) -> list[x509.Certificate]:
    pem_bytes = Path(ca_file).expanduser().read_bytes()
    certs = x509.load_pem_x509_certificates(pem_bytes)
    if not certs:
        raise AuthError("invalid_ca", "aucun certificat CA trouvé")
    return certs


def extract_cert_identities(cert: x509.Certificate) -> set[str]:
    ids: set[str] = set()
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        if isinstance(attr.value, str) and attr.value:
            ids.add(attr.value)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in san.get_values_for_type(x509.DNSName):
            if name:
                ids.add(name)
    except x509.ExtensionNotFound:
        pass
    return ids


def extract_cert_primary_cn(cert_file: str) -> str:
    cert = x509.load_pem_x509_certificate(Path(cert_file).expanduser().read_bytes())
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs or not isinstance(attrs[0].value, str) or not attrs[0].value:
        raise ConfigError(f"certificat client sans CN : {cert_file}")
    return attrs[0].value


def verify_client_certificate(
    cert_pem: str,
    ca_file: str,
    expected_client_id: str,
    allowed_clients: tuple[str, ...],
) -> tuple[x509.Certificate, ec.EllipticCurvePublicKey]:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise AuthError("invalid_certificate", "certificat PEM invalide") from exc

    now = _now_utc()
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise AuthError("certificate_expired", "certificat client expiré ou non encore valide")

    # Le certificat feuille ne doit pas être une CA
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            raise AuthError("invalid_certificate", "un certificat CA ne peut pas servir de client")
    except x509.ExtensionNotFound:
        pass

    # Usage étendu clientAuth obligatoire
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise AuthError("invalid_certificate", "usage clientAuth absent du certificat")
    except x509.ExtensionNotFound as exc:
        raise AuthError("invalid_certificate", "extension ExtendedKeyUsage (clientAuth) absente") from exc

    # Validation de la chaîne contre ca_file
    ca_certs = _load_ca_certs(ca_file)
    issued = False
    for ca in ca_certs:
        if now < ca.not_valid_before_utc or now > ca.not_valid_after_utc:
            continue
        try:
            ca_bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not ca_bc.ca:
                continue
        except x509.ExtensionNotFound:
            continue
        try:
            cert.verify_directly_issued_by(ca)
            issued = True
            break
        except Exception:  # noqa: BLE001
            continue
    if not issued:
        raise AuthError("untrusted_certificate", "certificat client non signé par une CA autorisée")

    # Cohérence identité (CN / SAN) vs client_id + allowed_clients
    identities = extract_cert_identities(cert)
    if expected_client_id not in identities:
        raise AuthError(
            "identity_mismatch",
            f"client_id {expected_client_id!r} absent du CN/SAN du certificat",
        )
    if allowed_clients and expected_client_id not in allowed_clients:
        raise AuthError(
            "client_not_allowed",
            f"client {expected_client_id!r} non autorisé par allowed_clients",
        )

    pub = cert.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise AuthError("unsupported_key_type", "clé publique ECDSA P-256 requise (pas de RSA)")
    return cert, pub


# =========================================================================
# Approbation humaine (§4.3) — interface + refus par défaut
# =========================================================================
@dataclass(frozen=True)
class ApprovalRequest:
    approval_id: str
    nonce: str
    hub_id: str
    server_name: str
    requesting_client_id: str
    method: str
    tool: str | None
    expires_at: str


@dataclass(frozen=True)
class ApprovalDecision:
    approved: bool
    reason: str
    approver_id: str = ""
    approval_id: str = ""


class HumanApprovalProvider(ABC):
    """Contrat §4.3 : approbation humaine signée cryptographiquement, anti-rejeu."""

    def __init__(self, approver_public_keys: dict[str, ec.EllipticCurvePublicKey] | None = None) -> None:
        self._approver_keys = dict(approver_public_keys or {})
        self._used_ids: set[str] = set()
        self._lock = threading.Lock()

    @abstractmethod
    def request_approval(self, req: ApprovalRequest, timeout_s: int) -> ApprovalDecision:
        """Soumet une demande d'approbation humaine et retourne la décision vérifiée."""

    def verify_signed_decision(
        self,
        req: ApprovalRequest,
        *,
        approver_id: str,
        decision: str,
        signature_b64: str,
    ) -> ApprovalDecision:
        """Vérifie la signature ECDSA, l'expiration et l'usage unique d'une réponse d'approbation."""
        if decision not in ("approve", "deny"):
            return ApprovalDecision(False, "invalid_decision", approver_id, req.approval_id)
        if _now_utc() > _parse_iso_utc(req.expires_at):
            return ApprovalDecision(False, "approval_expired", approver_id, req.approval_id)
        pub = self._approver_keys.get(approver_id)
        if pub is None:
            return ApprovalDecision(False, "unknown_approver", approver_id, req.approval_id)
        payload = canonical_approval_message(
            approval_id=req.approval_id,
            nonce=req.nonce,
            hub_id=req.hub_id,
            server_name=req.server_name,
            requesting_client_id=req.requesting_client_id,
            expires_at=req.expires_at,
            decision=decision,
        )
        try:
            sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
            pub.verify(sig, payload, ec.ECDSA(hashes.SHA256()))
        except (ValueError, InvalidSignature):
            return ApprovalDecision(False, "invalid_approval_signature", approver_id, req.approval_id)
        with self._lock:
            if req.approval_id in self._used_ids:
                return ApprovalDecision(False, "approval_replay", approver_id, req.approval_id)
            self._used_ids.add(req.approval_id)
        if decision == "approve":
            return ApprovalDecision(True, "approved", approver_id, req.approval_id)
        return ApprovalDecision(False, "approval_denied", approver_id, req.approval_id)


class DenyAllApprovalProvider(HumanApprovalProvider):
    """Fournisseur par défaut (fail-closed) tant que l'application du téléphone n'est pas déployée."""

    def request_approval(self, req: ApprovalRequest, timeout_s: int) -> ApprovalDecision:
        return ApprovalDecision(
            approved=False,
            reason="approval_denied",
            approver_id="",
            approval_id=req.approval_id,
        )


# =========================================================================
# AuthProvider (côté serveur exporté, isolé par serveur — A5)
# =========================================================================
@dataclass
class _PendingChallenge:
    challenge_id: str
    client_id: str
    nonce: str
    expires_at: str
    expires_dt: datetime
    client_ecdh_pub_b64: str
    hub_ecdh_pub_b64: str
    hub_ecdh_priv: ec.EllipticCurvePrivateKey | None


@dataclass
class _ActiveLease:
    lease_id: str
    client_id: str
    expires_dt: datetime
    proof_mode: str
    session_key: bytes | None = None
    client_pub: ec.EllipticCurvePublicKey | None = None
    replay: ReplayWindow = field(default_factory=ReplayWindow)


AuditCallback = Callable[..., None]


class AuthProvider:
    """Applique le protocole E8e pour un serveur MCP exporté donné (isolation par serveur A5)."""

    def __init__(
        self,
        *,
        hub_id: str,
        server_name: str,
        config: AuthConfig,
        sensitive: bool = False,
        audit_cb: AuditCallback | None = None,
        approval_provider: HumanApprovalProvider | None = None,
    ) -> None:
        validate_auth_config(config, sensitive=sensitive, server_label=server_name)
        self.hub_id = hub_id
        self.server_name = server_name
        self.config = config
        self.sensitive = sensitive
        self._audit_cb = audit_cb
        self._approval = approval_provider or DenyAllApprovalProvider()
        self._lock = threading.Lock()
        self._challenges: dict[str, _PendingChallenge] = {}
        self._leases: dict[str, _ActiveLease] = {}
        self._seen_token_nonces: dict[str, datetime] = {}
        self._max_active_leases = 256
        self._max_leases_per_client = 16
        self._token_bytes: bytes | None = None
        if config.mode == "token" and config.token_file:
            self._token_bytes = load_token_from_file(Path(config.token_file).expanduser())

    @property
    def mode(self) -> str:
        return self.config.mode

    def _emit_audit(
        self,
        *,
        event: str,
        client_id: str,
        allowed: bool,
        reason: str,
        status: str,
        lease_id: str | None = None,
        req_id: Any = None,
        method: str = "",
        tool: str = "",
        detail: str = "",
    ) -> None:
        if self._audit_cb is None:
            return
        self._audit_cb(
            event=event,
            hub_id=self.hub_id,
            server_name=self.server_name,
            client_id=client_id,
            auth_mode=self.config.mode,
            lease_id=lease_id,
            req_id=req_id,
            method=method,
            tool=tool,
            allowed=allowed,
            reason=reason,
            status=status,
            detail=detail,
        )

    def _purge_expired_locked(self, now: datetime) -> None:
        expired_ch = [cid for cid, ch in self._challenges.items() if now > ch.expires_dt]
        for cid in expired_ch:
            self._challenges.pop(cid, None)
        expired_ls = [lid for lid, ls in self._leases.items() if now > ls.expires_dt]
        for lid in expired_ls:
            self._leases.pop(lid, None)
        expired_nonces = [n for n, exp in self._seen_token_nonces.items() if now > exp]
        for n in expired_nonces:
            self._seen_token_nonces.pop(n, None)

    # ------------------------------------------------------------ Méthodes auth/*
    def handle_auth_method(self, method: str, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        if method == "auth/revoke":
            if self.config.mode not in ("cert-challenge", "human-approval", "token"):
                raise AuthError(
                    "auth_method_not_supported",
                    f"méthode {method} non supportée en mode auth={self.config.mode!r}",
                )
            return self._handle_revoke(req_id, params)
        if method == "auth/token-lease":
            if self.config.mode != "token":
                raise AuthError(
                    "auth_method_not_supported",
                    f"méthode {method} réservée au mode auth='token'",
                )
            return self._handle_token_lease(req_id, params)
        if self.config.mode not in ("cert-challenge", "human-approval"):
            raise AuthError(
                "auth_method_not_supported",
                f"méthode {method} non supportée en mode auth={self.config.mode!r}",
            )
        if method == "auth/challenge":
            return self._handle_challenge(req_id, params)
        if method == "auth/verify":
            return self._handle_verify(req_id, params)
        raise AuthError("method_not_allowed", f"méthode d'authentification inconnue : {method}")

    def _handle_token_lease(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        """R1 : délivre un bail par client avec nonce aléatoire et fenêtre anti-rejeu dédiée."""
        assert self._token_bytes is not None
        client_id = str(params.get("client_id", "")).strip()
        client_nonce = str(params.get("client_nonce", "")).strip()
        ts = params.get("ts")
        proof = str(params.get("proof", "")).strip()

        if not client_id or len(client_nonce) < 16 or not isinstance(ts, int) or isinstance(ts, bool) or not proof:
            self._emit_audit(
                event="auth_denied", client_id=client_id, allowed=False,
                reason="invalid_token_lease_request", status="denied", req_id=req_id, method="auth/token-lease",
            )
            raise AuthError("invalid_token_lease_request", "paramètres auth/token-lease invalides")

        _validate_canonical_field("client_id", client_id)
        _validate_canonical_field("client_nonce", client_nonce)

        if self.config.allowed_clients and client_id not in self.config.allowed_clients:
            self._emit_audit(
                event="auth_denied", client_id=client_id, allowed=False,
                reason="client_not_allowed", status="denied", req_id=req_id, method="auth/token-lease",
            )
            raise AuthError("client_not_allowed", f"client {client_id!r} non autorisé")

        now = _now_utc()
        now_ts = int(now.timestamp())
        if abs(now_ts - ts) > self.config.challenge_ttl_s:
            self._emit_audit(
                event="auth_denied", client_id=client_id, allowed=False,
                reason="timestamp_out_of_window", status="denied", req_id=req_id, method="auth/token-lease",
            )
            raise AuthError("timestamp_out_of_window", "horodatage auth/token-lease expiré")

        canonical = canonical_token_lease_message(
            hub_id=self.hub_id,
            server_name=self.server_name,
            client_id=client_id,
            client_nonce=client_nonce,
            ts=ts,
        )
        if not verify_hmac_proof(self._token_bytes, canonical, proof):
            self._emit_audit(
                event="auth_denied", client_id=client_id, allowed=False,
                reason="invalid_proof", status="denied", req_id=req_id, method="auth/token-lease",
            )
            raise AuthError("invalid_proof", "preuve HMAC auth/token-lease invalide")

        with self._lock:
            self._purge_expired_locked(now)
            if client_nonce in self._seen_token_nonces:
                self._emit_audit(
                    event="auth_denied", client_id=client_id, allowed=False,
                    reason="nonce_replay", status="denied", req_id=req_id, method="auth/token-lease",
                )
                raise AuthError("nonce_replay", "client_nonce déjà utilisé")
            client_leases = sum(1 for ls in self._leases.values() if ls.client_id == client_id)
            if len(self._leases) >= self._max_active_leases or client_leases >= self._max_leases_per_client:
                self._emit_audit(
                    event="auth_denied", client_id=client_id, allowed=False,
                    reason="too_many_leases", status="denied", req_id=req_id, method="auth/token-lease",
                )
                raise AuthError("too_many_leases", "plafond de baux actifs atteint")
            self._seen_token_nonces[client_nonce] = now + timedelta(seconds=2 * self.config.challenge_ttl_s)
            lease_id = f"ls_{secrets.token_hex(12)}"
            server_nonce = secrets.token_hex(32)
            expires_dt = now + timedelta(seconds=self.config.lease_ttl_s)
            expires_at = _iso_utc(expires_dt)
            session_key = derive_token_session_key(self._token_bytes, server_nonce, self.hub_id, lease_id)
            self._leases[lease_id] = _ActiveLease(
                lease_id=lease_id,
                client_id=client_id,
                expires_dt=expires_dt,
                proof_mode="token-hmac",
                session_key=session_key,
            )

        self._emit_audit(
            event="auth_verify", client_id=client_id, allowed=True,
            reason="ok", status="ok", lease_id=lease_id, req_id=req_id, method="auth/token-lease",
        )
        return {
            "lease_id": lease_id,
            "nonce": server_nonce,
            "hub_id": self.hub_id,
            "server_name": self.server_name,
            "expires_at": expires_at,
            "proof_mode": "token-hmac",
        }

    def _handle_challenge(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        client_id = str(params.get("client_id", "")).strip()
        if not client_id:
            self._emit_audit(
                event="auth_denied", client_id="", allowed=False, reason="missing_client_id",
                status="denied", req_id=req_id, method="auth/challenge",
            )
            raise AuthError("missing_client_id", "client_id requis pour auth/challenge")
        _validate_canonical_field("client_id", client_id)

        if self.config.allowed_clients and client_id not in self.config.allowed_clients:
            self._emit_audit(
                event="auth_denied", client_id=client_id, allowed=False, reason="client_not_allowed",
                status="denied", req_id=req_id, method="auth/challenge",
            )
            raise AuthError("client_not_allowed", f"client {client_id!r} non autorisé")

        client_ecdh_pub_b64 = ""
        hub_ecdh_priv: ec.EllipticCurvePrivateKey | None = None
        hub_ecdh_pub_b64 = ""
        if self.config.per_request_proof == "ecdh-hmac":
            client_ecdh_pub_b64 = str(params.get("client_ecdh_pub", "")).strip()
            if not client_ecdh_pub_b64:
                self._emit_audit(
                    event="auth_denied", client_id=client_id, allowed=False,
                    reason="missing_ecdh_key", status="denied", req_id=req_id, method="auth/challenge",
                )
                raise AuthError("missing_ecdh_key", "client_ecdh_pub requis en mode ecdh-hmac")
            # Valide que la clé publique P-256 du client est bien formée
            decode_ec_public_key_b64(client_ecdh_pub_b64)
            hub_ecdh_priv = ec.generate_private_key(ec.SECP256R1())
            hub_ecdh_pub_b64 = encode_ec_public_key_b64(hub_ecdh_priv.public_key())

        now = _now_utc()
        with self._lock:
            self._purge_expired_locked(now)
            pending_for_client = sum(1 for ch in self._challenges.values() if ch.client_id == client_id)
            if pending_for_client >= self.config.max_pending_per_client:
                self._emit_audit(
                    event="auth_denied", client_id=client_id, allowed=False,
                    reason="too_many_challenges", status="denied", req_id=req_id, method="auth/challenge",
                )
                raise AuthError(
                    "too_many_challenges",
                    f"plafond de défis en attente atteint pour {client_id!r}",
                )
            challenge_id = f"ch_{secrets.token_hex(12)}"
            nonce = secrets.token_hex(32)
            expires_dt = now + timedelta(seconds=self.config.challenge_ttl_s)
            expires_at = _iso_utc(expires_dt)
            self._challenges[challenge_id] = _PendingChallenge(
                challenge_id=challenge_id,
                client_id=client_id,
                nonce=nonce,
                expires_at=expires_at,
                expires_dt=expires_dt,
                client_ecdh_pub_b64=client_ecdh_pub_b64,
                hub_ecdh_pub_b64=hub_ecdh_pub_b64,
                hub_ecdh_priv=hub_ecdh_priv,
            )

        self._emit_audit(
            event="auth_challenge", client_id=client_id, allowed=True,
            reason="ok", status="ok", req_id=req_id, method="auth/challenge",
        )
        return {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "hub_id": self.hub_id,
            "server_name": self.server_name,
            "expires_at": expires_at,
            "hub_ecdh_pub": hub_ecdh_pub_b64,
            "proof_mode": self.config.per_request_proof,
        }

    def _handle_verify(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        challenge_id = str(params.get("challenge_id", "")).strip()
        cert_pem = str(params.get("cert_pem", ""))
        signature_b64 = str(params.get("signature", "")).strip()

        now = _now_utc()
        with self._lock:
            self._purge_expired_locked(now)
            ch = self._challenges.pop(challenge_id, None)  # usage unique

        if ch is None or now > ch.expires_dt:
            self._emit_audit(
                event="auth_denied", client_id="", allowed=False,
                reason="challenge_invalid_or_expired", status="denied", req_id=req_id, method="auth/verify",
            )
            raise AuthError("challenge_invalid_or_expired", "défi inconnu, expiré ou déjà consommé")

        try:
            assert self.config.ca_file is not None
            _cert, client_pub = verify_client_certificate(
                cert_pem=cert_pem,
                ca_file=self.config.ca_file,
                expected_client_id=ch.client_id,
                allowed_clients=self.config.allowed_clients,
            )
            canonical = canonical_challenge_message(
                hub_id=self.hub_id,
                server_name=self.server_name,
                client_id=ch.client_id,
                challenge_id=ch.challenge_id,
                nonce=ch.nonce,
                expires_at=ch.expires_at,
                client_ecdh_pub=ch.client_ecdh_pub_b64,
                hub_ecdh_pub=ch.hub_ecdh_pub_b64,
            )
            try:
                sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
                client_pub.verify(sig, canonical, ec.ECDSA(hashes.SHA256()))
            except (ValueError, InvalidSignature) as exc:
                raise AuthError("invalid_signature", "signature ECDSA du défi invalide") from exc
        except AuthError as exc:
            self._emit_audit(
                event="auth_denied", client_id=ch.client_id, allowed=False,
                reason=exc.reason, status="denied", req_id=req_id, method="auth/verify", detail=exc.message,
            )
            raise

        lease_id = f"ls_{secrets.token_hex(12)}"
        lease_expires_dt = now + timedelta(seconds=self.config.lease_ttl_s)
        lease_expires_at = _iso_utc(lease_expires_dt)

        session_key: bytes | None = None
        if self.config.per_request_proof == "ecdh-hmac":
            assert ch.hub_ecdh_priv is not None
            client_ecdh_pub = decode_ec_public_key_b64(ch.client_ecdh_pub_b64)
            shared = ch.hub_ecdh_priv.exchange(ec.ECDH(), client_ecdh_pub)
            session_key = derive_session_key(shared, ch.nonce, self.hub_id, lease_id)

        lease = _ActiveLease(
            lease_id=lease_id,
            client_id=ch.client_id,
            expires_dt=lease_expires_dt,
            proof_mode=self.config.per_request_proof,
            session_key=session_key,
            client_pub=client_pub,
        )
        with self._lock:
            self._leases[lease_id] = lease

        self._emit_audit(
            event="auth_verify", client_id=ch.client_id, allowed=True,
            reason="ok", status="ok", lease_id=lease_id, req_id=req_id, method="auth/verify",
        )
        return {
            "lease_id": lease_id,
            "expires_at": lease_expires_at,
            "proof_mode": self.config.per_request_proof,
        }

    def _handle_revoke(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        # Exige une preuve valide sur la requête auth/revoke elle-même pour empêcher la révocation par un tiers
        ctx = self.verify_request(req_id, "auth/revoke", params, skip_human_approval=True)
        target_lease = str(params.get("lease_id") or ctx.lease_id or "").strip()
        if target_lease != ctx.lease_id:
            raise AuthError("lease_mismatch", "impossible de révoquer un bail d'un autre client")
        with self._lock:
            removed = self._leases.pop(target_lease, None) is not None
        self._emit_audit(
            event="auth_verify", client_id=ctx.client_id, allowed=True,
            reason="revoked", status="ok", lease_id=target_lease, req_id=req_id, method="auth/revoke",
        )
        return {"revoked": removed, "lease_id": target_lease}

    # ------------------------------------------------------------ Vérification par requête
    def verify_request(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any] | None,
        *,
        claimed_client_id: str = "",
        skip_human_approval: bool = False,
    ) -> AuthContext:
        if self.config.mode == "none":
            return AuthContext(client_id=claimed_client_id, lease_id=None, auth_mode="none")

        params_dict = params if isinstance(params, dict) else {}
        meta = params_dict.get("_meta")
        auth_block = meta.get("auth") if isinstance(meta, dict) else None
        if not isinstance(auth_block, dict):
            self._emit_audit(
                event="auth_denied", client_id=claimed_client_id, allowed=False,
                reason="auth_required", status="denied", req_id=req_id, method=method,
            )
            raise AuthError(
                "auth_required",
                f"authentification E8e ({self.config.mode}) requise sur {self.server_name}",
                data={
                    "auth_required": True,
                    "auth_mode": self.config.mode,
                    "hub_id": self.hub_id,
                    "server_name": self.server_name,
                    "reason": "auth_required",
                },
            )

        version = auth_block.get("v")
        counter = auth_block.get("counter")
        proof = auth_block.get("proof")
        if version != 1 or not isinstance(counter, int) or isinstance(counter, bool) or not isinstance(proof, str) or not proof:
            self._emit_audit(
                event="auth_denied", client_id=claimed_client_id, allowed=False,
                reason="invalid_proof", status="denied", req_id=req_id, method=method,
            )
            raise AuthError("invalid_proof", "bloc _meta.auth malformé")

        params_sha = canonical_params_hash(params_dict)

        # Modes cert-challenge, human-approval et token (R1 : bail par client + fenêtre dédiée)
        lease_id = str(auth_block.get("lease_id") or "").strip()
        if not lease_id:
            self._emit_audit(
                event="auth_denied", client_id=claimed_client_id, allowed=False,
                reason="auth_required", status="denied", req_id=req_id, method=method,
            )
            raise AuthError(
                "auth_required",
                "lease_id manquant dans _meta.auth",
                data={
                    "auth_required": True,
                    "auth_mode": self.config.mode,
                    "hub_id": self.hub_id,
                    "server_name": self.server_name,
                    "reason": "auth_required",
                },
            )
        _validate_canonical_field("lease_id", lease_id)

        now = _now_utc()
        with self._lock:
            self._purge_expired_locked(now)
            lease = self._leases.get(lease_id)

        if lease is None or now > lease.expires_dt:
            self._emit_audit(
                event="auth_denied", client_id=claimed_client_id, allowed=False,
                reason="lease_expired", status="denied", lease_id=lease_id, req_id=req_id, method=method,
            )
            raise AuthError(
                "lease_expired",
                "bail E8e inconnu ou expiré",
                data={
                    "auth_required": True,
                    "auth_mode": self.config.mode,
                    "hub_id": self.hub_id,
                    "server_name": self.server_name,
                    "reason": "lease_expired",
                },
            )

        canonical = canonical_request_message(
            hub_id=self.hub_id,
            server_name=self.server_name,
            client_id=lease.client_id,
            lease_id=lease.lease_id,
            req_id=req_id,
            method=method,
            params_sha256=params_sha,
            counter=counter,
        )

        if lease.proof_mode in ("ecdh-hmac", "token-hmac"):
            assert lease.session_key is not None
            ok = verify_hmac_proof(lease.session_key, canonical, proof)
        else:
            assert lease.client_pub is not None
            try:
                sig = base64.b64decode(proof.encode("ascii"), validate=True)
                lease.client_pub.verify(sig, canonical, ec.ECDSA(hashes.SHA256()))
                ok = True
            except (ValueError, InvalidSignature):
                ok = False

        if not ok:
            self._emit_audit(
                event="auth_denied", client_id=lease.client_id, allowed=False,
                reason="invalid_proof", status="denied", lease_id=lease.lease_id, req_id=req_id, method=method,
            )
            raise AuthError("invalid_proof", "preuve par requête invalide")

        if not lease.replay.check_and_mark(counter):
            self._emit_audit(
                event="auth_denied", client_id=lease.client_id, allowed=False,
                reason="counter_replay", status="denied", lease_id=lease.lease_id, req_id=req_id, method=method,
            )
            raise AuthError("counter_replay", "compteur rejoué ou hors fenêtre anti-rejeu")

        if self.config.mode == "human-approval" and not skip_human_approval:
            tool_name = str(params_dict.get("name", "")) if method == "tools/call" else None
            approval_req = ApprovalRequest(
                approval_id=f"apr_{secrets.token_hex(12)}",
                nonce=secrets.token_hex(16),
                hub_id=self.hub_id,
                server_name=self.server_name,
                requesting_client_id=lease.client_id,
                method=method,
                tool=tool_name,
                expires_at=_iso_utc(now + timedelta(seconds=self.config.approval_timeout_s)),
            )
            decision = self._approval.request_approval(approval_req, self.config.approval_timeout_s)
            self._emit_audit(
                event="human_approval",
                client_id=lease.client_id,
                allowed=decision.approved,
                reason=decision.reason,
                status="ok" if decision.approved else "denied",
                lease_id=lease.lease_id,
                req_id=req_id,
                method=method,
                tool=tool_name or "",
                detail=f"approver={decision.approver_id}" if decision.approver_id else "",
            )
            if not decision.approved:
                raise AuthError(
                    decision.reason or "approval_denied",
                    f"approbation humaine refusée sur {self.server_name} ({decision.reason})",
                )

        return AuthContext(client_id=lease.client_id, lease_id=lease.lease_id, auth_mode=self.config.mode)


# =========================================================================
# Côté client E8e (négociation cert-challenge + signature par requête)
# =========================================================================
@dataclass
class E8eClientLease:
    hub_id: str
    server_name: str
    client_id: str
    lease_id: str
    expires_dt: datetime
    proof_mode: str
    session_key: bytes | None = None
    private_key: ec.EllipticCurvePrivateKey | None = None
    _counter: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def is_expired(self, margin_s: float = 5.0) -> bool:
        return _now_utc() >= (self.expires_dt - timedelta(seconds=margin_s))

    def next_counter(self) -> int:
        with self._lock:
            self._counter += 1
            return self._counter


class E8eClientAuth:
    """Gère le cert-challenge et la preuve _meta.auth côté client MCP over MQTT."""

    def __init__(
        self,
        *,
        cert_file: str | None = None,
        key_file: str | None = None,
        token_file: str | None = None,
        client_id: str | None = None,
    ) -> None:
        self._cert_pem: str | None = None
        self._private_key: ec.EllipticCurvePrivateKey | None = None
        self._client_id: str | None = client_id
        self._token_bytes: bytes | None = None

        if cert_file and key_file:
            cert_path = Path(cert_file).expanduser()
            key_path = Path(key_file).expanduser()
            if cert_path.is_file() and key_path.is_file():
                self._cert_pem = cert_path.read_text(encoding="utf-8")
                key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
                if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
                    self._private_key = key
                    if not self._client_id:
                        self._client_id = extract_cert_primary_cn(str(cert_path))

        if token_file:
            tpath = Path(token_file).expanduser()
            if tpath.is_file():
                self._token_bytes = load_token_from_file(tpath)

    @property
    def can_cert_challenge(self) -> bool:
        return bool(self._cert_pem and self._private_key and self._client_id)

    @property
    def can_token(self) -> bool:
        return self._token_bytes is not None

    def negotiate_cert_challenge(
        self,
        *,
        hub_id: str,
        server_name: str,
        rpc_call: Callable[[str, dict[str, Any]], dict[str, Any]],
    ) -> E8eClientLease:
        if not self.can_cert_challenge:
            raise AuthError(
                "client_cert_missing",
                "certificat/clé client ECDSA P-256 absent (MQTT_CERT_FILE/MQTT_KEY_FILE)",
            )
        assert self._cert_pem is not None
        assert self._private_key is not None
        assert self._client_id is not None

        ephemeral_priv = ec.generate_private_key(ec.SECP256R1())
        ephemeral_pub_b64 = encode_ec_public_key_b64(ephemeral_priv.public_key())

        ch = rpc_call(
            "auth/challenge",
            {"client_id": self._client_id, "client_ecdh_pub": ephemeral_pub_b64},
        )
        if not isinstance(ch, dict):
            raise AuthError("invalid_challenge", "réponse auth/challenge invalide")
        if ch.get("hub_id") != hub_id or ch.get("server_name") != server_name:
            raise AuthError("challenge_mismatch", "hub_id ou server_name incohérent dans auth/challenge")

        challenge_id = str(ch["challenge_id"])
        nonce = str(ch["nonce"])
        expires_at = str(ch["expires_at"])
        hub_ecdh_pub_b64 = str(ch.get("hub_ecdh_pub") or "")

        canonical = canonical_challenge_message(
            hub_id=hub_id,
            server_name=server_name,
            client_id=self._client_id,
            challenge_id=challenge_id,
            nonce=nonce,
            expires_at=expires_at,
            client_ecdh_pub=ephemeral_pub_b64 if hub_ecdh_pub_b64 else "",
            hub_ecdh_pub=hub_ecdh_pub_b64,
        )
        sig = self._private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
        sig_b64 = base64.b64encode(sig).decode("ascii")

        ver = rpc_call(
            "auth/verify",
            {
                "challenge_id": challenge_id,
                "cert_pem": self._cert_pem,
                "signature": sig_b64,
            },
        )
        if not isinstance(ver, dict) or not ver.get("lease_id"):
            raise AuthError("invalid_verify", "réponse auth/verify invalide")

        lease_id = str(ver["lease_id"])
        lease_expires_dt = _parse_iso_utc(str(ver["expires_at"]))
        proof_mode = str(ver.get("proof_mode") or "ecdh-hmac")

        session_key: bytes | None = None
        if proof_mode == "ecdh-hmac":
            hub_ecdh_pub = decode_ec_public_key_b64(hub_ecdh_pub_b64)
            shared = ephemeral_priv.exchange(ec.ECDH(), hub_ecdh_pub)
            session_key = derive_session_key(shared, nonce, hub_id, lease_id)

        return E8eClientLease(
            hub_id=hub_id,
            server_name=server_name,
            client_id=self._client_id,
            lease_id=lease_id,
            expires_dt=lease_expires_dt,
            proof_mode=proof_mode,
            session_key=session_key,
            private_key=self._private_key if proof_mode == "ecdsa" else None,
        )

    def negotiate_token_lease(
        self,
        *,
        hub_id: str,
        server_name: str,
        rpc_call: Callable[[str, dict[str, Any]], dict[str, Any]],
        client_id: str | None = None,
    ) -> E8eClientLease:
        if not self._token_bytes:
            raise AuthError("token_missing", "jeton E8e absent côté client")
        eff_client = client_id or self._client_id or "token-client"
        client_nonce = secrets.token_hex(16)
        ts = int(_now_utc().timestamp())
        canonical = canonical_token_lease_message(
            hub_id=hub_id,
            server_name=server_name,
            client_id=eff_client,
            client_nonce=client_nonce,
            ts=ts,
        )
        proof = compute_hmac_proof(self._token_bytes, canonical)
        res = rpc_call(
            "auth/token-lease",
            {
                "client_id": eff_client,
                "client_nonce": client_nonce,
                "ts": ts,
                "proof": proof,
            },
        )
        if not isinstance(res, dict) or not res.get("lease_id"):
            raise AuthError("invalid_token_lease", "réponse auth/token-lease invalide")
        if res.get("hub_id") != hub_id or res.get("server_name") != server_name:
            raise AuthError("challenge_mismatch", "hub_id ou server_name incohérent dans auth/token-lease")
        lease_id = str(res["lease_id"])
        server_nonce = str(res["nonce"])
        expires_dt = _parse_iso_utc(str(res["expires_at"]))
        session_key = derive_token_session_key(self._token_bytes, server_nonce, hub_id, lease_id)
        return E8eClientLease(
            hub_id=hub_id,
            server_name=server_name,
            client_id=eff_client,
            lease_id=lease_id,
            expires_dt=expires_dt,
            proof_mode="token-hmac",
            session_key=session_key,
        )

    @staticmethod
    def attach_request_proof(
        lease: E8eClientLease,
        *,
        req_id: Any,
        method: str,
        params: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Retourne une copie de ``params`` enrichie avec ``_meta.auth``."""
        clean = strip_meta_auth(params)
        counter = lease.next_counter()
        params_sha = canonical_params_hash(clean)
        canonical = canonical_request_message(
            hub_id=lease.hub_id,
            server_name=lease.server_name,
            client_id=lease.client_id,
            lease_id=lease.lease_id,
            req_id=req_id,
            method=method,
            params_sha256=params_sha,
            counter=counter,
        )
        if lease.proof_mode in ("ecdh-hmac", "token-hmac"):
            assert lease.session_key is not None
            proof = compute_hmac_proof(lease.session_key, canonical)
        elif lease.proof_mode == "ecdsa":
            assert lease.private_key is not None
            sig = lease.private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
            proof = base64.b64encode(sig).decode("ascii")
        else:
            raise AuthError("invalid_proof_mode", f"mode de preuve inconnu : {lease.proof_mode!r}")

        auth_block: dict[str, Any] = {
            "v": 1,
            "lease_id": lease.lease_id,
            "counter": counter,
            "proof": proof,
        }
        if lease.proof_mode == "token-hmac":
            auth_block["client_id"] = lease.client_id

        meta = dict(clean.get("_meta")) if isinstance(clean.get("_meta"), dict) else {}
        meta["auth"] = auth_block
        return {**clean, "_meta": meta}
