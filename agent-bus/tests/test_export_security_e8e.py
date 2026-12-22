"""Tests unitaires du socle de sécurité d'export MCP (§6) et du protocole E8e (Étape 1).

Couvre :
- H1 : liste blanche stricte de méthodes MCP (refus resources/*, prompts/*, sampling/* par défaut + opt-in)
- H2 + E8e : cert-challenge ECDSA P-256 (avec hub_id), preuve par requête ecdh-hmac / ecdsa,
  fenêtre anti-rejeu 64 bits (A3), plafond max_pending_per_client, mode token 0600,
  human-approval (contrat signé + refus par défaut), isolation par serveur (A5)
- M1 : allowed_tools obligatoire et non vide
- M3 : routage notifications/progress (remappage progressToken) et diffusion */list_changed
- L3 : rotation bornée par taille de audit.jsonl en mode 0600
- L5 (A2) : rechargement automatique du catalogue ExportFilter sur notifications/tools/list_changed
- A1 : alignement de build_gateway_hosts sur ExportFilter + AuditSink + AuthProvider et purge retenue
- Côté client E8e : négociation automatique cert-challenge + _meta.auth dans SharedMcpClientPool
"""

from __future__ import annotations

import base64
import json
import os
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mqtt_agent_bus.auth import (
    ACCESS_DENIED,
    ApprovalRequest,
    AuthConfig,
    AuthError,
    AuthProvider,
    DenyAllApprovalProvider,
    E8eClientAuth,
    HumanApprovalProvider,
    ReplayWindow,
    canonical_approval_message,
)
from mqtt_agent_bus.config import ConfigError, load_config
from mqtt_agent_bus.export_security import AuditSink, ExportFilter
from mqtt_agent_bus.gateway import ExportedServer, build_gateway_hosts
from mqtt_agent_bus.hub import EchoFilter, MachineHub, SharedMcpClientPool
from mqtt_agent_bus.mcp_core import McpDispatcher, Tool, schema
from mqtt_agent_bus.mcp_mqtt import DispatcherHandler


# =========================================================================
# Utilitaires PKI ECDSA P-256 (zéro clé RSA)
# =========================================================================
def _make_ca_and_client(
    tmp_path: Path,
    *,
    cn: str = "hub-atelier",
    include_client_auth: bool = True,
    expired: bool = False,
    suffix: str = "",
) -> tuple[Path, Path, Path, ec.EllipticCurvePrivateKey]:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"ac-essai{suffix}")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / f"ca{suffix}.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    cli_key = ec.generate_private_key(ec.SECP256R1())
    cli_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    not_before = now - timedelta(days=10) if expired else now - timedelta(hours=1)
    not_after = now - timedelta(days=1) if expired else now + timedelta(days=7)
    builder = (
        x509.CertificateBuilder()
        .subject_name(cli_name)
        .issuer_name(ca_name)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if include_client_auth:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    cli_cert = builder.sign(ca_key, hashes.SHA256())
    cert_path = tmp_path / f"{cn}{suffix}.crt"
    key_path = tmp_path / f"{cn}{suffix}.key"
    cert_path.write_bytes(cli_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        cli_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(key_path, 0o600)
    return ca_path, cert_path, key_path, cli_key


# =========================================================================
# 1. H1 — Liste blanche stricte de méthodes MCP
# =========================================================================
def test_h1_method_allowlist_blocks_unknown_and_unopted_methods(tmp_path: Path):
    inner_seen: list[str] = []

    class FakeInner:
        def __init__(self, send):
            self._send = send

        def on_message(self, msg: dict) -> None:
            inner_seen.append(msg["method"])
            if "id" in msg:
                self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": True}})

        def close(self) -> None:
            pass

    spec = ExportedServer(
        name="demo",
        server_name="tools/atelier/demo",
        command="true",
        allowed_tools=("ping_tool",),
        allow_write=False,
    )
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditSink(audit_path)
    sent: list[dict[str, Any]] = []
    filt = ExportFilter(spec, "client-1", FakeInner, sent.append, audit, hub_id="hub-atelier")

    for idx, forbidden in enumerate(
        ("resources/list", "resources/read", "prompts/list", "prompts/get", "sampling/createMessage", "completion/complete"),
        start=1,
    ):
        filt.on_message({"jsonrpc": "2.0", "id": idx, "method": forbidden, "params": {}})
        assert sent[-1]["error"]["code"] == ACCESS_DENIED

    assert inner_seen == [], "aucune méthode hors liste blanche ne doit atteindre le serveur interne"
    lines = [json.loads(l) for l in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 6
    assert all(e["reason"] == "method_not_allowed" and not e["allowed"] for e in lines)

    # Opt-in explicite sur resources/*
    spec_opt = ExportedServer(
        name="demo",
        server_name="tools/atelier/demo",
        command="true",
        allowed_tools=("ping_tool",),
        allow_write=False,
        allowed_methods=("initialize", "ping", "tools/list", "tools/call", "resources/*"),
    )
    filt_opt = ExportFilter(spec_opt, "client-1", FakeInner, sent.append, audit, hub_id="hub-atelier")
    filt_opt.on_message({"jsonrpc": "2.0", "id": 99, "method": "resources/list", "params": {}})
    assert sent[-1]["result"] == {"ok": True}
    assert inner_seen == ["resources/list"]


# =========================================================================
# 2. L3 — Rotation bornée par taille de audit.jsonl (mode 0600)
# =========================================================================
def test_l3_audit_sink_size_rotation_and_0600_permissions(tmp_path: Path):
    audit_path = tmp_path / "state" / "audit.jsonl"
    sink = AuditSink(audit_path, max_bytes=1024, backup_count=3)

    for i in range(40):
        sink.record(
            server_name="tools/atelier/demo",
            client_id="hub-atelier",
            tool="read_file",
            allowed=True,
            status="ok",
            detail="x" * 120,
            req_id=i,
        )

    assert audit_path.exists()
    assert stat.S_IMODE(audit_path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600
    assert Path(f"{audit_path}.1").exists()
    assert stat.S_IMODE(Path(f"{audit_path}.1").stat().st_mode) == 0o600
    assert not Path(f"{audit_path}.4").exists(), "backup_count=3 ne doit pas dépasser .3"
    # Toutes les lignes du fichier actif sont du JSON valide
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        obj = json.loads(line)
        assert obj["event"] == "mcp_call" and obj["server_name"] == "tools/atelier/demo"


# =========================================================================
# 3. L5 (A2) — Rechargement automatique du catalogue sur tools/list_changed
# =========================================================================
def test_l5_export_filter_reloads_catalog_on_tools_list_changed(tmp_path: Path):
    dynamic_tools: list[dict[str, Any]] = [
        {"name": "tool_a", "annotations": {"readOnlyHint": True}},
    ]
    inner_send_ref: list[Any] = []

    class DynamicInner:
        def __init__(self, send):
            self._send = send
            inner_send_ref.append(send)

        def on_message(self, msg: dict) -> None:
            if msg.get("method") == "tools/list":
                self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": list(dynamic_tools)}})
            elif msg.get("method") == "tools/call":
                self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}})

        def close(self) -> None:
            pass

    spec = ExportedServer(
        name="dyn",
        server_name="tools/atelier/dyn",
        command="true",
        allowed_tools=("tool_a", "tool_b"),
        allow_write=False,
    )
    sent: list[dict[str, Any]] = []
    filt = ExportFilter(spec, "cli", DynamicInner, sent.append, AuditSink(tmp_path / "a.jsonl"))

    # Avant changement : tool_b inconnu -> refusé en lecture seule
    filt.on_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "tool_b", "arguments": {}}})
    assert sent[-1]["error"]["code"] == ACCESS_DENIED

    # Le serveur ajoute tool_b (readOnlyHint=True) et émet notifications/tools/list_changed
    dynamic_tools.append({"name": "tool_b", "annotations": {"readOnlyHint": True}})
    inner_send_ref[0]({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    assert any(m.get("method") == "notifications/tools/list_changed" for m in sent)

    # Attendre le rechargement automatique déclenché par L5
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not filt._catalog_loaded.is_set():
        time.sleep(0.01)

    filt.on_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "tool_b", "arguments": {}}})
    assert "result" in sent[-1] and not sent[-1]["result"]["isError"]


# =========================================================================
# 4. A3 — Fenêtre glissante anti-rejeu 64 bits (RFC 4303)
# =========================================================================
def test_a3_replay_window_64bit():
    rw = ReplayWindow()
    assert rw.check_and_mark(0) is False
    assert rw.check_and_mark(-5) is False
    assert rw.check_and_mark(True) is False  # type: ignore[arg-type]

    # Hors ordre dans la fenêtre de 64 : accepté
    assert rw.check_and_mark(1) is True
    assert rw.check_and_mark(5) is True
    assert rw.check_and_mark(3) is True
    assert rw.check_and_mark(2) is True
    assert rw.check_and_mark(4) is True
    # Doublons : refusés
    assert rw.check_and_mark(3) is False
    assert rw.check_and_mark(5) is False

    # Saut à 100 : compteurs <= 36 hors fenêtre (100 - 36 = 64) refusés, 37 accepté
    assert rw.check_and_mark(100) is True
    assert rw.check_and_mark(36) is False
    assert rw.check_and_mark(37) is True
    assert rw.check_and_mark(37) is False


# =========================================================================
# 5. E8e cert-challenge + preuve par requête + isolation A5 + plafond défis
# =========================================================================
def test_e8e_cert_challenge_full_flow_and_security_checks(tmp_path: Path):
    ca_path, cert_path, key_path, _ = _make_ca_and_client(tmp_path, cn="hub-atelier")
    _, bad_ca_cert, bad_ca_key, _ = _make_ca_and_client(tmp_path, cn="hub-atelier", suffix="-rogue")
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditSink(audit_path)

    provider = AuthProvider(
        hub_id="hub-regie",
        server_name="tools/regie/git-ro",
        config=AuthConfig(
            mode="cert-challenge",
            ca_file=str(ca_path),
            allowed_clients=("hub-atelier",),
            lease_ttl_s=60,
            challenge_ttl_s=30,
            max_pending_per_client=2,
            per_request_proof="ecdh-hmac",
        ),
        sensitive=True,
        audit_cb=audit.record,
    )

    # Un second serveur isolé (A5)
    provider_b = AuthProvider(
        hub_id="hub-regie",
        server_name="tools/regie/docker",
        config=AuthConfig(
            mode="cert-challenge",
            ca_file=str(ca_path),
            allowed_clients=("hub-atelier",),
        ),
        sensitive=True,
        audit_cb=audit.record,
    )

    # Requête sans _meta.auth => auth_required
    with pytest.raises(AuthError) as exc_info:
        provider.verify_request(1, "tools/call", {"name": "git_log"})
    assert exc_info.value.reason == "auth_required"
    assert exc_info.value.data["auth_required"] is True

    # Flux nominal avec E8eClientAuth
    cli = E8eClientAuth(cert_file=str(cert_path), key_file=str(key_path))
    lease = cli.negotiate_cert_challenge(
        hub_id="hub-regie",
        server_name="tools/regie/git-ro",
        rpc_call=lambda m, p: provider.handle_auth_method(m, 10, p),
    )

    # Preuve par requête valide
    params_1 = E8eClientAuth.attach_request_proof(
        lease, req_id=101, method="tools/call", params={"name": "git_log", "arguments": {"n": 5}}
    )
    ctx = provider.verify_request(101, "tools/call", params_1)
    assert ctx.client_id == "hub-atelier" and ctx.lease_id == lease.lease_id

    # Rejeu exact du même paquet => counter_replay
    with pytest.raises(AuthError) as replay_err:
        provider.verify_request(101, "tools/call", params_1)
    assert replay_err.value.reason == "counter_replay"

    # Paramètre altéré en transit => invalid_proof (et n'empoisonne PAS la fenêtre anti-rejeu)
    params_2 = E8eClientAuth.attach_request_proof(
        lease, req_id=102, method="tools/call", params={"name": "git_log", "arguments": {"n": 5}}
    )
    tampered = {**params_2, "arguments": {"n": 999}}
    with pytest.raises(AuthError) as tamper_err:
        provider.verify_request(102, "tools/call", tampered)
    assert tamper_err.value.reason == "invalid_proof"
    # Le paquet légitime params_2 (même compteur) reste accepté car tampered n'a pas marqué le compteur !
    ctx2 = provider.verify_request(102, "tools/call", params_2)
    assert ctx2.client_id == "hub-atelier"

    # Isolation A5 : un bail de git-ro est refusé sur docker
    with pytest.raises(AuthError) as iso_err:
        provider_b.verify_request(102, "tools/call", params_2)
    assert iso_err.value.reason == "lease_expired"

    # Certificat signé par une autre CA => untrusted_certificate
    rogue_cli = E8eClientAuth(cert_file=str(bad_ca_cert), key_file=str(bad_ca_key))
    with pytest.raises(AuthError) as rogue_err:
        rogue_cli.negotiate_cert_challenge(
            hub_id="hub-regie",
            server_name="tools/regie/git-ro",
            rpc_call=lambda m, p: provider.handle_auth_method(m, 20, p),
        )
    assert rogue_err.value.reason == "untrusted_certificate"

    # Plafond max_pending_per_client=2
    ephem_pub = base64.b64encode(
        ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode("ascii")
    provider.handle_auth_method("auth/challenge", 30, {"client_id": "hub-atelier", "client_ecdh_pub": ephem_pub})
    provider.handle_auth_method("auth/challenge", 31, {"client_id": "hub-atelier", "client_ecdh_pub": ephem_pub})
    with pytest.raises(AuthError) as limit_err:
        provider.handle_auth_method("auth/challenge", 32, {"client_id": "hub-atelier", "client_ecdh_pub": ephem_pub})
    assert limit_err.value.reason == "too_many_challenges"

    # Révocation du bail (signée par la preuve courante)
    revoke_params = E8eClientAuth.attach_request_proof(
        lease, req_id=103, method="auth/revoke", params={"lease_id": lease.lease_id}
    )
    rev_res = provider.handle_auth_method("auth/revoke", 103, revoke_params)
    assert rev_res["revoked"] is True
    params_after = E8eClientAuth.attach_request_proof(
        lease, req_id=104, method="tools/list", params={}
    )
    with pytest.raises(AuthError) as after_err:
        provider.verify_request(104, "tools/list", params_after)
    assert after_err.value.reason == "lease_expired"


def test_e8e_cert_rejects_expired_and_missing_client_auth_eku(tmp_path: Path):
    ca_exp, cert_exp, key_exp, _ = _make_ca_and_client(tmp_path, cn="hub-atelier", expired=True, suffix="-exp")
    prov_exp = AuthProvider(
        hub_id="hub-1", server_name="tools/x/s",
        config=AuthConfig(mode="cert-challenge", ca_file=str(ca_exp), allowed_clients=("hub-atelier",)),
    )
    cli_exp = E8eClientAuth(cert_file=str(cert_exp), key_file=str(key_exp))
    with pytest.raises(AuthError) as e1:
        cli_exp.negotiate_cert_challenge(
            hub_id="hub-1", server_name="tools/x/s",
            rpc_call=lambda m, p: prov_exp.handle_auth_method(m, 1, p),
        )
    assert e1.value.reason == "certificate_expired"

    ca_eku, cert_eku, key_eku, _ = _make_ca_and_client(
        tmp_path, cn="hub-atelier", include_client_auth=False, suffix="-noeku"
    )
    prov_eku = AuthProvider(
        hub_id="hub-1", server_name="tools/x/s",
        config=AuthConfig(mode="cert-challenge", ca_file=str(ca_eku), allowed_clients=("hub-atelier",)),
    )
    cli_eku = E8eClientAuth(cert_file=str(cert_eku), key_file=str(key_eku))
    with pytest.raises(AuthError) as e2:
        cli_eku.negotiate_cert_challenge(
            hub_id="hub-1", server_name="tools/x/s",
            rpc_call=lambda m, p: prov_eku.handle_auth_method(m, 1, p),
        )
    assert e2.value.reason == "invalid_certificate"


# =========================================================================
# 6. E8e mode token (§4.4 + R1 baux par client / redémarrage / plafond)
# =========================================================================
def test_e8e_token_mode_0600_per_client_leases_restart_and_replay(tmp_path: Path):
    tok_file = tmp_path / "srv.token"
    tok_file.write_text("S" * 48 + "\n", encoding="utf-8")
    os.chmod(tok_file, 0o644)

    # Permissions 0644 refusées
    with pytest.raises(ConfigError, match="permissions"):
        AuthProvider(
            hub_id="hub-1", server_name="tools/x/tok",
            config=AuthConfig(mode="token", token_file=str(tok_file)),
        )

    os.chmod(tok_file, 0o600)
    prov = AuthProvider(
        hub_id="hub-1", server_name="tools/x/tok",
        config=AuthConfig(mode="token", token_file=str(tok_file)),
        sensitive=True,
    )

    # Deux clients indépendants obtiennent chacun leur propre bail et leur propre ReplayWindow (R1)
    cli_a = E8eClientAuth(token_file=str(tok_file), client_id="hub-atelier")
    cli_b = E8eClientAuth(token_file=str(tok_file), client_id="hub-portable")
    lease_a = cli_a.negotiate_token_lease(
        hub_id="hub-1", server_name="tools/x/tok",
        rpc_call=lambda m, p: prov.handle_auth_method(m, 1, p),
    )
    lease_b = cli_b.negotiate_token_lease(
        hub_id="hub-1", server_name="tools/x/tok",
        rpc_call=lambda m, p: prov.handle_auth_method(m, 2, p),
    )
    assert lease_a.lease_id != lease_b.lease_id

    # Les deux clients utilisent le compteur 1 sans se bloquer mutuellement !
    pa1 = E8eClientAuth.attach_request_proof(lease_a, req_id=7, method="tools/call", params={"name": "info"})
    pb1 = E8eClientAuth.attach_request_proof(lease_b, req_id=7, method="tools/call", params={"name": "info"})
    ctx_a = prov.verify_request(7, "tools/call", pa1)
    ctx_b = prov.verify_request(7, "tools/call", pb1)
    assert ctx_a.auth_mode == "token" and ctx_a.client_id == "hub-atelier"
    assert ctx_b.auth_mode == "token" and ctx_b.client_id == "hub-portable"

    # Rejeu sur le même bail refusé
    with pytest.raises(AuthError) as rep:
        prov.verify_request(7, "tools/call", pa1)
    assert rep.value.reason == "counter_replay"

    # Redémarrage de cli_a : demande un nouveau bail -> compteur 1 accepté immédiatement !
    lease_a2 = cli_a.negotiate_token_lease(
        hub_id="hub-1", server_name="tools/x/tok",
        rpc_call=lambda m, p: prov.handle_auth_method(m, 3, p),
    )
    pa2 = E8eClientAuth.attach_request_proof(lease_a2, req_id=8, method="tools/call", params={"name": "info"})
    assert prov.verify_request(8, "tools/call", pa2).client_id == "hub-atelier"

    # Plafond par client borné (max_leases_per_client)
    prov._max_leases_per_client = 2
    with pytest.raises(AuthError) as lim:
        cli_a.negotiate_token_lease(
            hub_id="hub-1", server_name="tools/x/tok",
            rpc_call=lambda m, p: prov.handle_auth_method(m, 4, p),
        )
    assert lim.value.reason == "too_many_leases"


def test_r2_canonical_fields_reject_pipe_and_control_chars(tmp_path: Path):
    ca_path, _, _, _ = _make_ca_and_client(tmp_path, cn="hub-atelier", suffix="-r2")
    prov = AuthProvider(
        hub_id="hub-1", server_name="tools/x/r2",
        config=AuthConfig(mode="cert-challenge", ca_file=str(ca_path)),
    )
    for bad_client in ("hub|evil", "hub\nevil", "hub\x00evil", "hub\x7fevil"):
        with pytest.raises(AuthError) as exc:
            prov.handle_auth_method("auth/challenge", 1, {"client_id": bad_client, "client_ecdh_pub": "AA=="})
        assert exc.value.reason == "invalid_field"


def test_r3_notifications_cancelled_requires_auth_and_session_ownership(tmp_path: Path):
    ca_path, cert_path, key_path, _ = _make_ca_and_client(tmp_path, cn="hub-atelier", suffix="-r3")
    inner_received: list[dict[str, Any]] = []

    class HoldInner:
        def __init__(self, send):
            self._send = send

        def on_message(self, msg: dict) -> None:
            inner_received.append(msg)
            if msg.get("method") == "tools/list":
                self._send({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {"tools": [{"name": "slow_ro", "annotations": {"readOnlyHint": True}}]},
                })

        def close(self) -> None:
            pass

    spec = ExportedServer(
        name="r3",
        server_name="tools/x/r3",
        command="true",
        allowed_tools=("slow_ro",),
        allow_write=False,
        sensitive=True,
        auth=AuthConfig(mode="cert-challenge", ca_file=str(ca_path), allowed_clients=("hub-atelier",)),
    )
    audit = AuditSink(tmp_path / "audit-r3.jsonl")
    prov = AuthProvider(hub_id="hub-1", server_name=spec.server_name, config=spec.auth, sensitive=True, audit_cb=audit.record)
    sent: list[dict[str, Any]] = []
    filt = ExportFilter(spec, "hub-atelier", HoldInner, sent.append, audit, hub_id="hub-1", auth_provider=prov)

    # 1. notifications/cancelled SANS auth => bloqué
    filt.on_message({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 42}})
    assert not any(m.get("method") == "notifications/cancelled" for m in inner_received)

    # 2. Authentifier et lancer une requête en cours (id=42)
    cli = E8eClientAuth(cert_file=str(cert_path), key_file=str(key_path))
    lease = cli.negotiate_cert_challenge(
        hub_id="hub-1", server_name=spec.server_name,
        rpc_call=lambda m, p: prov.handle_auth_method(m, 1, p),
    )
    p_call = E8eClientAuth.attach_request_proof(lease, req_id=42, method="tools/call", params={"name": "slow_ro", "arguments": {}})
    filt.on_message({"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": p_call})

    # 3. notifications/cancelled authentifié pour une requête INCONNUE (999) => ignoré
    p_bad = E8eClientAuth.attach_request_proof(lease, req_id=999, method="notifications/cancelled", params={"requestId": 999})
    filt.on_message({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": p_bad})
    assert not any(m.get("method") == "notifications/cancelled" for m in inner_received)

    # 4. notifications/cancelled authentifié pour la requête en cours (42) => transmis !
    p_ok = E8eClientAuth.attach_request_proof(lease, req_id=42, method="notifications/cancelled", params={"requestId": 42})
    filt.on_message({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": p_ok})
    assert any(m.get("method") == "notifications/cancelled" and m["params"]["requestId"] == 42 for m in inner_received)


# =========================================================================
# 7. E8e mode human-approval (§4.3 : refus par défaut + contrat signé)
# =========================================================================
def test_e8e_human_approval_denies_by_default_and_verifies_signed_contract(tmp_path: Path):
    ca_path, cert_path, key_path, _ = _make_ca_and_client(tmp_path, cn="hub-atelier")
    audit_path = tmp_path / "audit.jsonl"
    prov = AuthProvider(
        hub_id="hub-1",
        server_name="tools/x/critical",
        config=AuthConfig(mode="human-approval", ca_file=str(ca_path), allowed_clients=("hub-atelier",)),
        sensitive=True,
        audit_cb=AuditSink(audit_path).record,
    )
    cli = E8eClientAuth(cert_file=str(cert_path), key_file=str(key_path))
    lease = cli.negotiate_cert_challenge(
        hub_id="hub-1",
        server_name="tools/x/critical",
        rpc_call=lambda m, p: prov.handle_auth_method(m, 1, p),
    )
    params = E8eClientAuth.attach_request_proof(lease, req_id=2, method="tools/call", params={"name": "act"})
    with pytest.raises(AuthError) as denied:
        prov.verify_request(2, "tools/call", params)
    assert denied.value.reason == "approval_denied"

    # Vérification du contrat cryptographique HumanApprovalProvider.verify_signed_decision
    approver_priv = ec.generate_private_key(ec.SECP256R1())
    approval_prov = DenyAllApprovalProvider({"mobile1": approver_priv.public_key()})
    req = ApprovalRequest(
        approval_id="apr_001",
        nonce="n_abc",
        hub_id="hub-1",
        server_name="tools/x/critical",
        requesting_client_id="hub-atelier",
        method="tools/call",
        tool="act",
        expires_at=(datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
    )
    msg = canonical_approval_message(
        approval_id=req.approval_id,
        nonce=req.nonce,
        hub_id=req.hub_id,
        server_name=req.server_name,
        requesting_client_id=req.requesting_client_id,
        expires_at=req.expires_at,
        decision="approve",
    )
    sig_b64 = base64.b64encode(approver_priv.sign(msg, ec.ECDSA(hashes.SHA256()))).decode("ascii")
    d1 = approval_prov.verify_signed_decision(req, approver_id="mobile1", decision="approve", signature_b64=sig_b64)
    assert d1.approved is True
    # Rejeu d'une approbation déjà consommée => refusé
    d2 = approval_prov.verify_signed_decision(req, approver_id="mobile1", decision="approve", signature_b64=sig_b64)
    assert d2.approved is False and d2.reason == "approval_replay"


# =========================================================================
# 8. Côté client E8e dans SharedMcpClientPool + ExportFilter de bout en bout
# =========================================================================
def test_client_pool_auto_negotiates_e8e_cert_challenge_and_calls_tool(tmp_path: Path):
    ca_path, cert_path, key_path, _ = _make_ca_and_client(tmp_path, cn="hub-atelier")
    tools = [Tool("ping_ro", "Ping RO", schema(), lambda: {"pong": True}, read_only=True)]
    dispatcher = McpDispatcher("srv-e8e", "1.0", tools)
    spec = ExportedServer(
        name="secure-ro",
        server_name="tools/regie/secure-ro",
        command="true",
        allowed_tools=("ping_ro",),
        allow_write=False,
        sensitive=True,
        auth=AuthConfig(mode="cert-challenge", ca_file=str(ca_path), allowed_clients=("hub-atelier",)),
    )
    audit = AuditSink(tmp_path / "audit.jsonl")
    auth_prov = AuthProvider(
        hub_id="hub-regie",
        server_name=spec.server_name,
        config=spec.auth,
        sensitive=True,
        audit_cb=audit.record,
    )

    pool: SharedMcpClientPool
    rpc_topic = "$mcp-rpc/hub-atelier/hub-regie/tools/regie/secure-ro"

    filt = ExportFilter(
        spec=spec,
        caller="hub-atelier",
        inner_factory=lambda s: DispatcherHandler(dispatcher, s),
        send=lambda resp: threading.Timer(
            0.005, lambda: pool.handle_mqtt_message(rpc_topic, json.dumps(resp).encode("utf-8"))
        ).start(),
        audit=audit,
        hub_id="hub-regie",
        auth_provider=auth_prov,
    )

    def fake_pub(topic: str, payload: bytes, qos: int, retain: bool, props: list[tuple[str, str]]) -> None:
        msg = json.loads(payload.decode("utf-8"))
        if topic in ("$mcp-server/hub-regie/tools/regie/secure-ro", rpc_topic):
            threading.Thread(target=filt.on_message, args=(msg,), daemon=True).start()

    pool = SharedMcpClientPool(
        hub_client_id="hub-atelier",
        publish_fn=fake_pub,
        subscribe_fn=lambda _i: None,
        unsubscribe_fn=lambda _t: None,
        is_mqtt5_fn=lambda: True,
        echo_filter=EchoFilter(),
        timeout=5.0,
        client_auth=E8eClientAuth(cert_file=str(cert_path), key_file=str(key_path)),
    )

    res1 = pool.request(
        session_id="s1",
        local_req_id=1,
        server_id="hub-regie",
        server_name=spec.server_name,
        method="tools/call",
        params={"name": "ping_ro", "arguments": {}},
        timeout=5.0,
    )
    assert res1["structuredContent"] == {"pong": True}

    # Deuxième appel : réutilise le bail existant sans nouveau cert-challenge
    res2 = pool.request(
        session_id="s1",
        local_req_id=2,
        server_id="hub-regie",
        server_name=spec.server_name,
        method="tools/list",
        params={},
        timeout=5.0,
    )
    assert [t["name"] for t in res2["tools"]] == ["ping_ro"]


# =========================================================================
# 9. M3 — Routage notifications/progress (remappage progressToken) & */list_changed
# =========================================================================
def test_m3_notification_routing_progress_remapping_and_list_changed_broadcast():
    published: list[tuple[str, dict[str, Any]]] = []
    pool: SharedMcpClientPool
    rpc = "$mcp-rpc/hub-atelier/srv-1/tools/remote/worker"
    cap = "$mcp-server/capability/srv-1/tools/remote/worker"

    def fake_pub(topic: str, payload: bytes, qos: int, retain: bool, props: list[tuple[str, str]]) -> None:
        msg = json.loads(payload.decode("utf-8"))
        published.append((topic, msg))
        if msg.get("method") == "initialize":
            resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"serverInfo": {"name": "worker"}}}
            threading.Timer(0.01, lambda: pool.handle_mqtt_message(rpc, json.dumps(resp).encode())).start()

    pool = SharedMcpClientPool(
        hub_client_id="hub-atelier",
        publish_fn=fake_pub,
        subscribe_fn=lambda _i: None,
        unsubscribe_fn=lambda _t: None,
        is_mqtt5_fn=lambda: True,
        echo_filter=EchoFilter(),
        timeout=5.0,
    )

    notifs_a: list[dict[str, Any]] = []
    notifs_b: list[dict[str, Any]] = []
    pool.register_notification_sink("sess-A", notifs_a.append)
    pool.register_notification_sink("sess-B", notifs_b.append)

    done = threading.Event()

    def call_a():
        pool.request(
            session_id="sess-A",
            local_req_id=1,
            server_id="srv-1",
            server_name="tools/remote/worker",
            method="tools/call",
            params={"name": "job", "_meta": {"progressToken": "tok-local-1"}},
            timeout=5.0,
        )
        done.set()

    t = threading.Thread(target=call_a)
    t.start()

    deadline = time.monotonic() + 3.0
    call_msg = None
    while time.monotonic() < deadline:
        calls = [m for _, m in published if m.get("method") == "tools/call"]
        if calls:
            call_msg = calls[0]
            break
        time.sleep(0.01)
    assert call_msg is not None
    net_tok = call_msg["params"]["_meta"]["progressToken"]
    assert net_tok != "tok-local-1", "progressToken doit être remappé sur le réseau"

    # Le serveur envoie une notification de progression avec net_tok
    pool.handle_mqtt_message(
        rpc,
        json.dumps({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {"progressToken": net_tok, "progress": 50, "total": 100},
        }).encode(),
    )
    # Seule sess-A la reçoit, avec son progressToken local restauré !
    assert len(notifs_a) == 1
    assert notifs_a[0]["params"]["progressToken"] == "tok-local-1"
    assert notifs_a[0]["params"]["progress"] == 50
    assert notifs_b == []

    # Diffusion de notifications/tools/list_changed sur le topic capability vers toutes les sessions
    pool.handle_mqtt_message(
        cap,
        json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}).encode(),
    )
    assert any(n.get("method") == "notifications/tools/list_changed" for n in notifs_a)
    assert any(n.get("method") == "notifications/tools/list_changed" for n in notifs_b)

    # Terminer l'appel en cours
    pool.handle_mqtt_message(rpc, json.dumps({"jsonrpc": "2.0", "id": call_msg["id"], "result": {"ok": True}}).encode())
    t.join(timeout=2)
    assert done.is_set()


# =========================================================================
# 10. A1 — Alignement build_gateway_hosts & purge des topics retenus à l'arrêt
# =========================================================================
def test_a1_build_gateway_hosts_wraps_with_export_filter_and_hub_stop_purges(tmp_path: Path):
    cfg = load_config({
        "MQTT_HOST": "broker.test",
        "AGENT_HOST": "atelier",
        "MQTT_AGENT_BUS_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
    })
    spec = ExportedServer(
        name="demo",
        server_name="tools/atelier/demo",
        command="true",
        allowed_tools=("read_it",),
        allow_write=False,
    )
    hosts = build_gateway_hosts(cfg, [spec])
    assert len(hosts) == 1
    assert hosts[0].meta["auth_mode"] == "none"
    assert hosts[0].meta["allow_write"] is False

    # Vérifier la purge retenue lors de MachineHub.stop()
    hub = MachineHub(cfg, exported_servers=[spec])
    purged: list[tuple[str, bytes, bool]] = []
    waited: list[bool] = []

    class FakeInfo:
        def wait_for_publish(self, timeout=None):
            waited.append(True)

    hub._connected.set()
    hub._client.publish = lambda topic, payload, qos=0, retain=False, properties=None: (  # type: ignore[assignment]
        purged.append((topic, payload, retain)) or FakeInfo()
    )
    hub._client.disconnect = lambda: None  # type: ignore[assignment]
    hub._client.loop_stop = lambda: None  # type: ignore[assignment]

    hub.register_local_agent("claude", instance="abc")
    hub.stop()

    retained_clears = {t for t, p, r in purged if r and p == b""}
    assert "agents/presence/atelier/claude/abc" in retained_clears
    assert "$mcp-server/presence/hub-atelier/agents/atelier/hub" in retained_clears
    assert "$mcp-server/presence/hub-atelier/tools/atelier/demo" in retained_clears
    assert len(waited) >= 3


def test_e8e_cert_challenge_ecdsa_per_request_proof_mode(tmp_path: Path):
    ca_path, cert_path, key_path, _ = _make_ca_and_client(tmp_path, cn="hub-atelier", suffix="-ecdsa")
    prov = AuthProvider(
        hub_id="hub-regie",
        server_name="tools/regie/ecdsa-ro",
        config=AuthConfig(
            mode="cert-challenge",
            ca_file=str(ca_path),
            allowed_clients=("hub-atelier",),
            per_request_proof="ecdsa",
        ),
        sensitive=True,
    )
    cli = E8eClientAuth(cert_file=str(cert_path), key_file=str(key_path))
    lease = cli.negotiate_cert_challenge(
        hub_id="hub-regie",
        server_name="tools/regie/ecdsa-ro",
        rpc_call=lambda m, p: prov.handle_auth_method(m, 1, p),
    )
    assert lease.proof_mode == "ecdsa"
    params = E8eClientAuth.attach_request_proof(lease, req_id=55, method="tools/list", params={})
    ctx = prov.verify_request(55, "tools/list", params)
    assert ctx.client_id == "hub-atelier" and ctx.lease_id == lease.lease_id
