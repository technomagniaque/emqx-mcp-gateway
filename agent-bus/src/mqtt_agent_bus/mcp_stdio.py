"""Transport MCP stdio : JSON-RPC délimité par des retours à la ligne sur stdin/stdout."""

from __future__ import annotations

import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import IO

from .mcp_core import PARSE_ERROR, McpDispatcher, error_response

log = logging.getLogger(__name__)


def serve_stdio(
    dispatcher: McpDispatcher, stdin: IO[str], stdout: IO[str], workers: int = 8, drain: bool = False
) -> None:
    """Boucle jusqu'à la fin de stdin. Chaque requête est traitée dans un thread
    pour qu'un appel bloquant (ex. agent_inbox avec attente) n'empêche pas les ping."""
    write_lock = threading.Lock()

    def write(obj) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        with write_lock:
            stdout.write(line + "\n")
            stdout.flush()

    def process(message) -> None:
        response = dispatcher.handle(message)
        if response is not None:
            write(response)

    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="mcp-stdio")
    try:
        for raw in stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                write(error_response(None, PARSE_ERROR, "JSON invalide"))
                continue
            pool.submit(process, message)
    finally:
        # Fin de stdin = l'agent est parti : ne pas attendre les appels longs (inbox, mcp_call).
        pool.shutdown(wait=drain, cancel_futures=not drain)
