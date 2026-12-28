"""Client MCP stdio léger au-dessus de ``docker exec -i <conteneur> mqtt-agent-bus serve``."""
from __future__ import annotations

import json
import subprocess
import time
from typing import Any


class ClientMcpServe:
    """Pilote un vrai agent connecté au hub d'un conteneur via ``serve``."""

    def __init__(self, conteneur: str, kind: str, instance: str) -> None:
        self.conteneur = conteneur
        self.kind = kind
        self.instance = instance
        self._seq = 0
        self._proc = subprocess.Popen(
            [
                "docker", "exec", "-i",
                "-e", f"AGENT_KIND={kind}",
                "-e", f"AGENT_INSTANCE={instance}",
                conteneur,
                "mqtt-agent-bus", "serve", "--no-autostart", "--socket", "/tmp/hub/hub.sock",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._initialiser()

    def _requete(self, methode: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._seq += 1
        req_id = self._seq
        trame = {"jsonrpc": "2.0", "id": req_id, "method": methode, "params": params or {}}
        self._proc.stdin.write(json.dumps(trame) + "\n")
        self._proc.stdin.flush()
        while True:
            ligne = self._proc.stdout.readline()
            if not ligne:
                err = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"serve arrêté sur {self.conteneur} ({self.kind}/{self.instance}) : {err}")
            rep = json.loads(ligne)
            if rep.get("id") == req_id:
                if "error" in rep:
                    raise RuntimeError(f"erreur MCP {methode} : {rep['error']}")
                return rep["result"]

    def _initialiser(self) -> None:
        self._requete("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "essai-ensemble", "version": "1"},
        })
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self._proc.stdin.flush()

    def appeler(self, outil: str, arguments: dict[str, Any] | None = None) -> Any:
        res = self._requete("tools/call", {"name": outil, "arguments": arguments or {}})
        if res.get("isError"):
            raise RuntimeError(f"outil {outil} en erreur : {res}")
        contenu = res.get("content", [])
        if contenu and contenu[0].get("type") == "text":
            return json.loads(contenu[0]["text"])
        return res

    def fermer(self) -> None:
        if self._proc.poll() is None:
            if self._proc.stdin:
                self._proc.stdin.close()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)


def attendre_condition(predicat, *, delai: float = 20.0, etiquette: str = "condition") -> Any:
    """Attend qu'un prédicat retourne une valeur vraie sans ``sleep`` fixe bloquant."""
    fin = time.monotonic() + delai
    while True:
        val = predicat()
        if val:
            return val
        if time.monotonic() >= fin:
            raise TimeoutError(f"délai dépassé ({delai}s) : {etiquette}")
        time.sleep(0.1)
