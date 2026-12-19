"""Noyau MCP minimal (JSON-RPC 2.0) : initialize, ping, tools/list, tools/call.

Implémenté sans SDK pour ne dépendre que de paho-mqtt (installation triviale
sous Termux/Android, Windows, etc.). Partagé par le transport stdio et par le
transport MCP over MQTT.
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from typing import Any, Callable

log = logging.getLogger(__name__)

SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-06-18"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class ToolError(Exception):
    """Erreur métier renvoyée à l'appelant avec ``isError: true``."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[..., Any]
    read_only: bool = False

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {"readOnlyHint": self.read_only},
        }


def schema(properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict:
    return {
        "type": "object",
        "properties": properties or {},
        "required": required or [],
        "additionalProperties": False,
    }


def error_response(request_id: Any, code: int, message: str, data: Any = None) -> dict:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def result_response(request_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, indent=1, default=str)


class McpDispatcher:
    def __init__(
        self,
        name: str,
        version: str,
        tools: list[Tool],
        instructions: str = "",
        *,
        list_changed: bool = False,
    ) -> None:
        self.name = name
        self.version = version
        self.instructions = instructions
        self._list_changed = bool(list_changed)
        self._tools_lock = threading.RLock()
        self._tools = {tool.name: tool for tool in tools}
        self.initialized = False

    def update_tools(self, tools: list[Tool]) -> bool:
        """Met à jour le catalogue d'outils atomiquement. Retourne True si la liste a changé."""
        new_map = {tool.name: tool for tool in tools}
        with self._tools_lock:
            old_desc = [t.describe() for t in self._tools.values()]
            new_desc = [t.describe() for t in new_map.values()]
            if old_desc == new_desc:
                return False
            self._tools = new_map
            return True

    def handle(self, message: Any) -> dict | list | None:
        """Traite un message JSON-RPC (déjà décodé). Renvoie la réponse ou ``None``."""
        if isinstance(message, list):
            responses = [r for r in (self._handle_one(m) for m in message) if r is not None]
            return responses or None
        return self._handle_one(message)

    def _handle_one(self, message: Any) -> dict | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return error_response(None, INVALID_REQUEST, "requête JSON-RPC invalide")
        if "method" not in message:
            return None  # réponse à une requête serveur -> client : ignorée
        method = message["method"]
        is_notification = "id" not in message
        request_id = message.get("id")
        params = message.get("params") or {}
        if is_notification:
            if method == "notifications/initialized":
                self.initialized = True
            return None
        if not isinstance(params, dict):
            return error_response(request_id, INVALID_PARAMS, "params doit être un objet")
        try:
            if method == "initialize":
                return result_response(request_id, self._initialize(params))
            if method == "ping":
                return result_response(request_id, {})
            if method == "tools/list":
                with self._tools_lock:
                    described = [t.describe() for t in self._tools.values()]
                return result_response(request_id, {"tools": described})
            if method == "tools/call":
                return self._call_tool(request_id, params)
            return error_response(request_id, METHOD_NOT_FOUND, f"méthode inconnue : {method}")
        except Exception as exc:  # noqa: BLE001 - toujours répondre au client
            log.exception("erreur interne sur %s", method)
            return error_response(request_id, INTERNAL_ERROR, f"erreur interne : {exc}")

    def _initialize(self, params: dict) -> dict:
        requested = params.get("protocolVersion")
        version = (
            requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        )
        result: dict[str, Any] = {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": self._list_changed}},
            "serverInfo": {"name": self.name, "version": self.version},
        }
        if self.instructions:
            result["instructions"] = self.instructions
        return result

    def _call_tool(self, request_id: Any, params: dict) -> dict:
        name = params.get("name")
        with self._tools_lock:
            tool = self._tools.get(name) if isinstance(name, str) else None
        if tool is None:
            return error_response(request_id, INVALID_PARAMS, f"outil inconnu : {name!r}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return error_response(request_id, INVALID_PARAMS, "arguments doit être un objet")
        allowed = set(tool.input_schema.get("properties", {}))
        unknown = set(arguments) - allowed
        missing = [r for r in tool.input_schema.get("required", []) if r not in arguments]
        if unknown or missing:
            detail = f"inconnus={sorted(unknown)} manquants={missing}"
            return result_response(request_id, _tool_result(f"arguments invalides : {detail}", True))
        try:
            value = tool.handler(**arguments)
        except (ToolError, ValueError, TypeError) as exc:
            return result_response(request_id, _tool_result(str(exc), True))
        return result_response(request_id, _tool_result(value, False))


def _tool_result(value: Any, is_error: bool) -> dict:
    result: dict[str, Any] = {
        "content": [{"type": "text", "text": _as_text(value)}],
        "isError": is_error,
    }
    if not is_error and isinstance(value, dict):
        result["structuredContent"] = value
    return result
