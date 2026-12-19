"""Socle de sécurité de l'export MCP : AuditSink (L3) et ExportFilter (H1, H2, M1, L2, L5).

Conforme à docs/architecture-export-mcp.md §1, §3 et §6.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from .auth import ACCESS_DENIED, AuthContext, AuthError, AuthProvider, canonical_params_hash, strip_meta_auth
from .mcp_core import error_response, result_response

if TYPE_CHECKING:
    from .gateway import ExportedServer
    from .mcp_mqtt import SessionHandler

log = logging.getLogger(__name__)

DEFAULT_AUDIT_LOG = Path("~/.local/state/mqtt-agent-bus/audit.jsonl").expanduser()
DEFAULT_AUDIT_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB (architecture-export-mcp.md §3)
DEFAULT_AUDIT_BACKUP_COUNT = 5

DEFAULT_ALLOWED_METHODS: tuple[str, ...] = (
    "initialize",
    "ping",
    "notifications/initialized",
    "notifications/cancelled",
    "tools/list",
    "tools/call",
)

# Méthodes de transport/session qui précèdent l'authentification E8e
# R3 : notifications/cancelled n'est PAS pré-auth (exige E8e si actif + vérif session)
_PRE_AUTH_METHODS = frozenset({
    "initialize",
    "ping",
    "notifications/initialized",
})

_AUTH_PROTOCOL_METHODS = frozenset({
    "auth/challenge",
    "auth/verify",
    "auth/token-lease",
    "auth/revoke",
})


def _now_iso_ms() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# =========================================================================
# AuditSink — journal JSONL 0600 à rotation bornée (L3)
# =========================================================================
class AuditSink:
    """Journal horodaté JSONL (mode 0600) avec rotation bornée en taille (L3)."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        max_bytes: int = DEFAULT_AUDIT_MAX_BYTES,
        backup_count: int = DEFAULT_AUDIT_BACKUP_COUNT,
    ) -> None:
        self.path = Path(path).expanduser() if path else DEFAULT_AUDIT_LOG
        self.max_bytes = max(1024, int(max_bytes))
        self.backup_count = max(0, int(backup_count))
        self._lock = threading.Lock()

    def _rotate_locked(self) -> None:
        if self.backup_count <= 0:
            # Tronquer sur place en conservant 0600 si backup_count == 0
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            return
        for idx in range(self.backup_count - 1, 0, -1):
            src = Path(f"{self.path}.{idx}")
            dst = Path(f"{self.path}.{idx + 1}")
            if src.exists():
                os.replace(src, dst)
                try:
                    os.chmod(dst, 0o600)
                except OSError:
                    pass
        if self.path.exists():
            first_backup = Path(f"{self.path}.1")
            os.replace(self.path, first_backup)
            try:
                os.chmod(first_backup, 0o600)
            except OSError:
                pass

    def record(
        self,
        *,
        server_name: str,
        allowed: bool,
        status: str,
        event: str = "mcp_call",
        hub_id: str = "",
        client_id: str | None = None,
        caller: str | None = None,
        auth_mode: str = "none",
        lease_id: str | None = None,
        req_id: Any = None,
        method: str = "",
        tool: str = "",
        args_sha256: str = "",
        reason: str = "",
        duration_ms: int | None = None,
        detail: str = "",
    ) -> None:
        effective_client = client_id if client_id is not None else (caller or "")
        entry: dict[str, Any] = {
            "ts": _now_iso_ms(),
            "event": event,
            "hub_id": hub_id,
            "server_name": server_name,
            "client_id": effective_client,
            "caller": effective_client,  # compatibilité ascendante
            "auth_mode": auth_mode,
            "lease_id": lease_id,
            "req_id": req_id,
            "method": method,
            "tool": tool,
            "args_sha256": args_sha256,
            "allowed": bool(allowed),
            "reason": reason or ("ok" if allowed else status),
            "status": status,
        }
        if duration_ms is not None:
            entry["duration_ms"] = int(duration_ms)
        if detail:
            entry["detail"] = detail[:300]
        raw = (json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(self.path.parent, 0o700)
                except OSError:
                    pass
                if self.path.exists():
                    try:
                        cur_size = self.path.stat().st_size
                    except OSError:
                        cur_size = 0
                    if cur_size + len(raw) > self.max_bytes and cur_size > 0:
                        self._rotate_locked()
                fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    os.write(fd, raw)
                finally:
                    os.close(fd)
            except OSError as exc:
                log.warning("impossible d'écrire le journal d'audit %s : %s", self.path, exc)


# Alias de compatibilité
AuditLogger = AuditSink


# =========================================================================
# ExportFilter — H1, H2 (via AuthProvider), M1, L2, L5
# =========================================================================
def _method_in_allowlist(method: str, allowed_methods: tuple[str, ...]) -> bool:
    for pattern in allowed_methods:
        if pattern == method:
            return True
        if pattern.endswith("/*") and method.startswith(pattern[:-1]):
            return True
    return False


class ExportFilter:
    """Enveloppe un handler de serveur MCP exporté : E8e, H1, M1, lecture seule, L5, audit."""

    def __init__(
        self,
        spec: ExportedServer,
        caller: str,
        inner_factory: Callable[[Callable[[dict], None]], SessionHandler],
        send: Callable[[dict], None],
        audit: AuditSink,
        *,
        hub_id: str = "",
        auth_provider: AuthProvider | None = None,
    ) -> None:
        self._spec = spec
        self._caller = caller
        self._hub_id = hub_id
        self._send = send
        self._audit = audit
        self._auth = auth_provider
        self._lock = threading.Lock()
        self._allowed_methods: tuple[str, ...] = (
            spec.allowed_methods if spec.allowed_methods else DEFAULT_ALLOWED_METHODS
        )
        # M1 : liste blanche d'outils obligatoire (fail-closed si vide ou None)
        self._allowed_set: frozenset[str] = (
            frozenset(t for t in spec.allowed_tools if t) if spec.allowed_tools else frozenset()
        )
        self._readonly_tools: set[str] = set()
        self._known_tools: set[str] = set()
        self._catalog_loaded = threading.Event()
        self._pending_list_ids: set[Any] = set()
        # req_id -> (method, tool_name, client_id, lease_id, args_sha256, started_mono, target_hint)
        self._pending_calls: dict[Any, tuple[str, str, str, str | None, str, float, str]] = {}
        self._probe_id = f"__hub_audit_probe_{secrets.token_hex(8)}__"
        self._inner = inner_factory(self._on_inner_response)

    def _auth_mode(self) -> str:
        return self._auth.mode if self._auth is not None else "none"

    def _probe_catalog_async(self) -> None:
        """Déclenche une sonde interne tools/list (ID aléatoire L2)."""
        self._inner.on_message(
            {"jsonrpc": "2.0", "id": self._probe_id, "method": "tools/list", "params": {}}
        )

    def _ensure_catalog(self) -> None:
        if self._spec.allow_write or self._catalog_loaded.is_set():
            return
        self._probe_catalog_async()
        self._catalog_loaded.wait(timeout=5.0)

    def _is_tool_permitted(self, name: str, tool_desc: dict[str, Any] | None = None) -> bool:
        # M1 : aucun outil n'est autorisé s'il n'est pas dans allowed_tools
        if not self._allowed_set or name not in self._allowed_set:
            return False
        if self._spec.allow_write:
            return True
        if tool_desc is not None:
            ann = tool_desc.get("annotations") or {}
            return bool(ann.get("readOnlyHint"))
        # Fail-closed : sans allow_write, readOnlyHint=True sert de garde-fou supplémentaire
        with self._lock:
            return name in self._readonly_tools

    def _deny(
        self,
        *,
        req_id: Any,
        method: str,
        reason: str,
        message_text: str,
        client_id: str,
        lease_id: str | None = None,
        tool: str = "",
        args_sha256: str = "",
        data: dict[str, Any] | None = None,
        record_audit: bool = True,
    ) -> None:
        if record_audit:
            self._audit.record(
                event="mcp_call",
                hub_id=self._hub_id,
                server_name=self._spec.server_name,
                client_id=client_id,
                auth_mode=self._auth_mode(),
                lease_id=lease_id,
                req_id=req_id,
                method=method,
                tool=tool,
                args_sha256=args_sha256,
                allowed=False,
                reason=reason,
                status="denied",
                detail=message_text,
            )
        if req_id is not None:
            self._send(error_response(req_id, ACCESS_DENIED, message_text, data=data))

    def on_message(self, message: dict) -> None:
        if not isinstance(message, dict):
            return
        method = message.get("method")
        req_id = message.get("id")
        if not isinstance(method, str) or not method:
            return
        raw_params = message.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

        # 1. Protocole d'authentification E8e (intercepté avant le serveur MCP interne)
        if method in _AUTH_PROTOCOL_METHODS:
            if self._auth is None or self._auth.mode == "none":
                self._deny(
                    req_id=req_id,
                    method=method,
                    reason="method_not_allowed",
                    message_text=f"méthode {method!r} non activée sur {self._spec.server_name}",
                    client_id=self._caller,
                )
                return
            try:
                res = self._auth.handle_auth_method(method, req_id, params)
            except AuthError as exc:
                if req_id is not None:
                    self._send(error_response(req_id, exc.code, exc.message, data=exc.data))
                return
            if req_id is not None:
                self._send(result_response(req_id, res))
            return

        # 2. Liste blanche stricte de méthodes (H1)
        if not _method_in_allowlist(method, self._allowed_methods):
            self._deny(
                req_id=req_id,
                method=method,
                reason="method_not_allowed",
                message_text=f"méthode MCP non autorisée sur {self._spec.server_name} : {method!r}",
                client_id=self._caller,
                args_sha256=canonical_params_hash(params),
            )
            return

        # 3. Vérification E8e par requête (H2) pour toutes les méthodes métier (dont notifications/cancelled : R3)
        auth_ctx = AuthContext(client_id=self._caller, lease_id=None, auth_mode=self._auth_mode())
        forwarded_message = message
        if self._auth is not None and self._auth.mode != "none" and method not in _PRE_AUTH_METHODS:
            verify_req_id = params.get("requestId") if method == "notifications/cancelled" else req_id
            try:
                auth_ctx = self._auth.verify_request(
                    verify_req_id,
                    method,
                    params,
                    claimed_client_id=self._caller,
                    skip_human_approval=(method == "notifications/cancelled"),
                )
            except AuthError as exc:
                # Déjà journalisé en auth_denied par AuthProvider
                if req_id is not None:
                    self._send(error_response(req_id, exc.code, exc.message, data=exc.data))
                return
            # Retirer _meta.auth avant de transmettre au serveur interne
            clean_params = strip_meta_auth(params)
            forwarded_message = {**message, "params": clean_params}
            params = clean_params

        # R3 : notifications/cancelled ne peut annuler qu'une requête en cours de cette session
        if method == "notifications/cancelled":
            target_id = params.get("requestId")
            with self._lock:
                is_owned = target_id in self._pending_calls or target_id in self._pending_list_ids
            if not is_owned:
                self._audit.record(
                    event="mcp_call",
                    hub_id=self._hub_id,
                    server_name=self._spec.server_name,
                    client_id=auth_ctx.client_id,
                    auth_mode=self._auth_mode(),
                    lease_id=auth_ctx.lease_id,
                    req_id=target_id,
                    method=method,
                    allowed=False,
                    reason="cancelled_unknown_request",
                    status="denied",
                    detail="notifications/cancelled ignoré : requête inconnue dans cette session",
                )
                return
            self._inner.on_message(forwarded_message)
            return

        # 4. Filtrage spécifique tools/list et tools/call (M1)
        if method == "tools/list" and req_id is not None:
            with self._lock:
                self._pending_list_ids.add(req_id)
            self._inner.on_message(forwarded_message)
            return

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            raw_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            args_sha = canonical_params_hash(raw_args)
            target_parts = [
                f"{k}={str(raw_args[k])[:80]}"
                for k in ("container", "image", "tag", "name")
                if isinstance(raw_args.get(k), str) and raw_args.get(k)
            ]
            target_hint = " ".join(target_parts)
            self._ensure_catalog()
            if not self._allowed_set or tool_name not in self._allowed_set:
                self._deny(
                    req_id=req_id,
                    method=method,
                    reason="tool_not_in_allowlist",
                    message_text=f"outil non autorisé sur {self._spec.server_name} : {tool_name!r}",
                    client_id=auth_ctx.client_id,
                    lease_id=auth_ctx.lease_id,
                    tool=tool_name,
                    args_sha256=args_sha,
                )
                return
            if not self._is_tool_permitted(tool_name):
                self._deny(
                    req_id=req_id,
                    method=method,
                    reason="write_tool_blocked",
                    message_text=f"écriture désactivée sur {self._spec.server_name} : {tool_name!r}",
                    client_id=auth_ctx.client_id,
                    lease_id=auth_ctx.lease_id,
                    tool=tool_name,
                    args_sha256=args_sha,
                )
                return
            if req_id is not None:
                with self._lock:
                    self._pending_calls[req_id] = (
                        method,
                        tool_name,
                        auth_ctx.client_id,
                        auth_ctx.lease_id,
                        args_sha,
                        time.monotonic(),
                        target_hint,
                    )
            self._inner.on_message(forwarded_message)
            return

        # 5. Autres méthodes explicitement autorisées par opt-in (ex. resources/*, prompts/*) : auditer
        if method not in _PRE_AUTH_METHODS and req_id is not None:
            args_sha = canonical_params_hash(params)
            with self._lock:
                self._pending_calls[req_id] = (
                    method,
                    "",
                    auth_ctx.client_id,
                    auth_ctx.lease_id,
                    args_sha,
                    time.monotonic(),
                    "",
                )
        self._inner.on_message(forwarded_message)

    def _index_tools(self, tools: list[Any]) -> list[dict[str, Any]]:
        readonly: set[str] = set()
        known: set[str] = set()
        filtered: list[dict[str, Any]] = []
        for t in tools:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                continue
            tname = t["name"]
            known.add(tname)
            if (t.get("annotations") or {}).get("readOnlyHint"):
                readonly.add(tname)
            if self._is_tool_permitted(tname, t):
                filtered.append(t)
        with self._lock:
            self._known_tools = known
            self._readonly_tools = readonly
        self._catalog_loaded.set()
        return filtered

    def _on_inner_response(self, message: dict) -> None:
        if not isinstance(message, dict):
            return
        # L5 (A2) : rechargement automatique du catalogue si le serveur émet tools/list_changed
        if message.get("method") == "notifications/tools/list_changed" and "id" not in message:
            with self._lock:
                self._known_tools.clear()
                self._readonly_tools.clear()
                self._catalog_loaded.clear()
            if not self._spec.allow_write:
                threading.Thread(
                    target=self._probe_catalog_async,
                    daemon=True,
                    name=f"export-reprobe-{self._spec.name}",
                ).start()
            self._send(message)
            return

        req_id = message.get("id")
        if req_id == self._probe_id:
            if isinstance(message.get("result"), dict) and isinstance(message["result"].get("tools"), list):
                self._index_tools(message["result"]["tools"])
            else:
                self._catalog_loaded.set()
            return

        is_list = False
        call_meta: tuple[str, str, str, str | None, str, float, str] | None = None
        with self._lock:
            if req_id in self._pending_list_ids:
                self._pending_list_ids.discard(req_id)
                is_list = True
            elif req_id in self._pending_calls:
                call_meta = self._pending_calls.pop(req_id)

        if is_list and isinstance(message.get("result"), dict):
            tools = message["result"].get("tools")
            if isinstance(tools, list):
                filtered = self._index_tools(tools)
                message = {
                    **message,
                    "result": {**message["result"], "tools": filtered},
                }
        elif call_meta is not None:
            method, called_tool, client_id, lease_id, args_sha, started, target_hint = call_meta
            duration_ms = int((time.monotonic() - started) * 1000)
            allowed_flag = True
            reason = "ok"
            if "error" in message:
                err_obj = message.get("error") or {}
                err_code = err_obj.get("code")
                err_data = err_obj.get("data") if isinstance(err_obj.get("data"), dict) else {}
                if err_code == ACCESS_DENIED:
                    allowed_flag = False
                    status = "denied"
                    reason = str(err_data.get("reason") or "policy_denied")
                    target = str(err_data.get("target") or target_hint)
                    err_msg = str(err_obj.get("message", ""))
                    detail = f"target={target} {err_msg}".strip() if target else err_msg
                else:
                    status = "rpc_error"
                    detail = str(err_obj.get("message", ""))
            elif isinstance(message.get("result"), dict) and message["result"].get("isError"):
                status = "tool_error"
                detail = target_hint
            else:
                status = "ok"
                detail = target_hint
            self._audit.record(
                event="mcp_call",
                hub_id=self._hub_id,
                server_name=self._spec.server_name,
                client_id=client_id,
                auth_mode=self._auth_mode(),
                lease_id=lease_id,
                req_id=req_id,
                method=method,
                tool=called_tool,
                args_sha256=args_sha,
                allowed=allowed_flag,
                reason=reason,
                status=status,
                duration_ms=duration_ms,
                detail=detail,
            )

        self._send(message)

    def close(self) -> None:
        self._inner.close()


# Alias de compatibilité
AuditFilteredHandler = ExportFilter
