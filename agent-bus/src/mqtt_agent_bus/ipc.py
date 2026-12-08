"""IPC local sur socket Unix (0600 + SO_PEERCRED) et relais ``serve`` sans connexion broker.

Le relais ``serve`` n'importe aucun client MQTT et n'ouvre JAMAIS de connexion au broker :
il relaie uniquement stdio MCP <-> socket Unix du démon ``mqtt-agent-bus hub``.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import stat
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

from . import __version__
from .mcp_core import PARSE_ERROR, McpDispatcher, error_response
from .tools import INSTRUCTIONS, build_agent_tools

if TYPE_CHECKING:
    from .hub import MachineHub

log = logging.getLogger(__name__)

MAX_IPC_LINE = 1024 * 1024  # 1 Mo max par trame locale
DEFAULT_SERVICE_UNIT = "mqtt-agent-bus-hub.service"


class HubUnavailableError(RuntimeError):
    """Le démon local mqtt-agent-bus hub n'est pas joignable."""


def default_socket_path(override: str | Path | None = None) -> Path:
    if override:
        return Path(override).expanduser()
    env_sock = os.environ.get("MQTT_AGENT_BUS_SOCKET")
    if env_sock:
        return Path(env_sock).expanduser()
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return Path(xdg) / "mqtt-agent-bus" / "hub.sock"
    # Sous Linux (ex. service système User=<uid> sans XDG_RUNTIME_DIR alors que linger
    # maintient /run/user/<uid>), réutiliser /run/user/<uid> s'il appartient à l'UID courant.
    run_user = Path(f"/run/user/{os.getuid()}")
    try:
        st = run_user.lstat()
        if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid():
            return run_user / "mqtt-agent-bus" / "hub.sock"
    except OSError:
        pass
    return Path(f"/tmp/mqtt-agent-bus-{os.getuid()}") / "hub.sock"


def get_peer_uid(conn: socket.socket) -> int | None:
    """Retourne l'UID du processus pair via SO_PEERCRED (Linux) ou getpeereid (BSD/macOS)."""
    if hasattr(socket, "SO_PEERCRED"):
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return int(uid)
    return None


def verify_peer_uid(conn: socket.socket, expected_uid: int | None = None) -> bool:
    """Vérifie que le client Unix appartient au même utilisateur (critère E9)."""
    want = os.getuid() if expected_uid is None else expected_uid
    peer_uid = get_peer_uid(conn)
    if peer_uid is None:
        return True  # plateforme sans SO_PEERCRED : protégé par chmod 0600 + dir 0700
    return peer_uid == want


def _ensure_private_dir(parent: Path) -> None:
    parent.mkdir(parents=True, exist_ok=True)
    st = parent.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"dossier socket invalide (lien symbolique refusé) : {parent}")
    if st.st_uid != os.getuid():
        raise PermissionError(f"dossier socket détenu par un autre utilisateur : {parent}")
    os.chmod(parent, 0o700)


# =========================================================================
# Serveur IPC côté hub
# =========================================================================
class HubIpcServer:
    """Accepte les relais locaux ``serve`` et ``check`` sur un socket Unix 0600."""

    def __init__(
        self,
        hub: MachineHub,
        socket_path: Path | str | None = None,
        expected_uid: int | None = None,
    ) -> None:
        self._hub = hub
        self.socket_path = default_socket_path(socket_path)
        self._expected_uid = os.getuid() if expected_uid is None else expected_uid
        self._sock: socket.socket | None = None
        self._stopping = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._active_conns: set[socket.socket] = set()
        self._lock = threading.Lock()

    def start(self) -> None:
        _ensure_private_dir(self.socket_path.parent)
        if self.socket_path.exists() or self.socket_path.is_symlink():
            # Vérifier si un hub vivant écoute déjà sur ce socket
            if self._is_live_socket(self.socket_path):
                raise RuntimeError(f"un hub écoute déjà sur {self.socket_path}")
            self.socket_path.unlink()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o177)
        try:
            srv.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o600)
        finally:
            os.umask(old_umask)
        srv.listen(32)
        srv.settimeout(0.5)
        self._sock = srv
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True, name="hub-ipc-accept")
        self._accept_thread.start()
        log.info("hub IPC prêt sur %s (0600, uid=%d)", self.socket_path, self._expected_uid)

    @staticmethod
    def _is_live_socket(path: Path) -> bool:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            s.connect(str(path))
            return True
        except OSError:
            return False
        finally:
            s.close()

    def stop(self) -> None:
        self._stopping.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        with self._lock:
            conns = list(self._active_conns)
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2)
        try:
            if self.socket_path.exists():
                self.socket_path.unlink()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stopping.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not verify_peer_uid(conn, self._expected_uid):
                log.warning("connexion IPC refusée : UID pair non autorisé")
                conn.close()
                continue
            with self._lock:
                self._active_conns.add(conn)
            threading.Thread(
                target=self._handle_conn, args=(conn,), daemon=True, name="hub-ipc-client"
            ).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        session_id: str | None = None
        write_lock = threading.Lock()
        pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="hub-mcp-worker")

        def send_frame(obj: dict[str, Any]) -> None:
            data = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            with write_lock:
                try:
                    conn.sendall(data)
                except OSError:
                    pass

        try:
            rfile = conn.makefile("r", encoding="utf-8", errors="replace")
            first_raw = rfile.readline(MAX_IPC_LINE + 1)
            if not first_raw or len(first_raw) > MAX_IPC_LINE:
                return
            try:
                hello = json.loads(first_raw)
            except ValueError:
                send_frame({"ok": False, "error": "trame hello JSON invalide"})
                return
            op = hello.get("op")
            if op == "check":
                report = {
                    **self._hub.status(),
                    "agents": [a.get("address") for a in self._hub.list_agents()],
                    "mcp_servers": [s["server_name"] for s in self._hub.directory.list_mcp_servers()],
                }
                send_frame({"ok": True, "report": report})
                return
            if op != "hello":
                send_frame({"ok": False, "error": f"opération initiale attendue 'hello', reçu {op!r}"})
                return

            session_id, view, mcp_adapter = self._hub.register_local_agent(
                kind=str(hello.get("kind") or "agent"),
                instance=hello.get("instance") or None,
                description=str(hello.get("description") or ""),
            )
            self._hub.mcp_pool.register_notification_sink(
                session_id,
                lambda notif: send_frame({"op": "mcp_response", "response": notif}),
            )
            dispatcher = McpDispatcher(
                "mqtt-agent-bus",
                __version__,
                build_agent_tools(view, self._hub.directory, mcp_adapter),
                INSTRUCTIONS,
            )
            send_frame({"ok": True, "session_id": session_id, "address": str(view.me)})

            def run_mcp(message: Any) -> None:
                if (
                    isinstance(message, dict)
                    and message.get("method") == "notifications/cancelled"
                    and session_id is not None
                ):
                    req_id = (message.get("params") or {}).get("requestId")
                    if req_id is not None:
                        self._hub.mcp_pool.cancel_request(session_id, req_id)
                    return
                response = dispatcher.handle(message)
                if response is not None:
                    send_frame({"op": "mcp_response", "response": response})

            while True:
                raw = rfile.readline(MAX_IPC_LINE + 1)
                if not raw:
                    break
                if len(raw) > MAX_IPC_LINE:
                    # Consommer le reste de la ligne surdimensionnée sans accumuler en mémoire (L1)
                    while len(raw) > MAX_IPC_LINE and not raw.endswith("\n"):
                        raw = rfile.readline(MAX_IPC_LINE + 1)
                        if not raw:
                            break
                    log.warning("trame IPC > %d octets ignorée", MAX_IPC_LINE)
                    continue
                line = raw.strip()
                if not line:
                    continue
                try:
                    frame = json.loads(line)
                except ValueError:
                    continue
                if frame.get("op") == "mcp":
                    pool.submit(run_mcp, frame.get("message"))
        except OSError:
            pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            if session_id is not None:
                self._hub.mcp_pool.unregister_notification_sink(session_id)
                self._hub.unregister_local_agent(session_id)
            with self._lock:
                self._active_conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass


# =========================================================================
# Client IPC : relais ``serve`` (ZÉRO connexion broker) et ``check``
# =========================================================================
def _connect_socket(path: Path, autostart: bool = True, wait_sec: float = 5.0) -> socket.socket:
    def _try_connect() -> socket.socket | None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        try:
            s.connect(str(path))
            s.settimeout(None)
            return s
        except OSError:
            s.close()
            return None

    conn = _try_connect()
    if conn is not None:
        return conn

    if autostart:
        try:
            subprocess.run(
                ["systemctl", "--user", "start", DEFAULT_SERVICE_UNIT],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        deadline = time.monotonic() + wait_sec
        while time.monotonic() < deadline:
            time.sleep(0.15)
            conn = _try_connect()
            if conn is not None:
                return conn

    raise HubUnavailableError(
        f"hub mqtt-agent-bus injoignable sur {path}. "
        "Démarre-le avec 'systemctl --user start mqtt-agent-bus-hub.service' ou 'mqtt-agent-bus hub'."
    )


def query_hub_check(socket_path: Path | str | None = None, autostart: bool = False) -> dict[str, Any]:
    path = default_socket_path(socket_path)
    conn = _connect_socket(path, autostart=autostart, wait_sec=3.0)
    try:
        try:
            conn.sendall(b'{"op":"check"}\n')
            rfile = conn.makefile("r", encoding="utf-8", errors="replace")
            line = rfile.readline(MAX_IPC_LINE)
        except OSError as exc:
            raise HubUnavailableError(f"connexion refusée ou coupée par le hub : {exc}") from exc
        if not line:
            raise HubUnavailableError("le hub a fermé la connexion sans répondre")
        data = json.loads(line)
        if not data.get("ok"):
            raise HubUnavailableError(str(data.get("error") or "erreur hub"))
        return data["report"]
    finally:
        conn.close()


def serve_via_hub(
    stdin: IO[str],
    stdout: IO[str],
    *,
    socket_path: Path | str | None = None,
    kind: str = "agent",
    instance: str | None = None,
    description: str = "",
    autostart: bool = True,
) -> int:
    """Relais MCP stdio <-> socket Unix du hub. N'ouvre JAMAIS de connexion au broker."""
    path = default_socket_path(socket_path)
    conn = _connect_socket(path, autostart=autostart)
    sock_lock = threading.Lock()
    out_lock = threading.Lock()
    closed = threading.Event()

    def write_stdout(obj: Any) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
        with out_lock:
            stdout.write(line)
            stdout.flush()

    def send_hub(obj: dict[str, Any]) -> None:
        raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with sock_lock:
            conn.sendall(raw)

    rfile = conn.makefile("r", encoding="utf-8", errors="replace")
    try:
        try:
            send_hub({
                "op": "hello",
                "kind": kind,
                "instance": instance or "",
                "description": description,
            })
            ack_line = rfile.readline(MAX_IPC_LINE)
        except OSError as exc:
            raise HubUnavailableError(f"handshake refusé ou coupé par le hub : {exc}") from exc
        if not ack_line:
            raise HubUnavailableError("le hub a fermé la connexion au handshake")
        ack = json.loads(ack_line)
        if not ack.get("ok"):
            raise HubUnavailableError(str(ack.get("error") or "handshake refusé"))
        log.info("relais stdio connecté au hub (%s)", ack.get("address"))

        def pump_from_hub() -> None:
            try:
                while True:
                    raw = rfile.readline(MAX_IPC_LINE + 1)
                    if not raw:
                        break
                    if len(raw) > MAX_IPC_LINE:
                        while len(raw) > MAX_IPC_LINE and not raw.endswith("\n"):
                            raw = rfile.readline(MAX_IPC_LINE + 1)
                            if not raw:
                                break
                        continue
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        frame = json.loads(line)
                    except ValueError:
                        continue
                    if frame.get("op") == "mcp_response" and "response" in frame:
                        write_stdout(frame["response"])
            except OSError:
                pass
            finally:
                closed.set()

        reader = threading.Thread(target=pump_from_hub, daemon=True, name="relay-hub-rx")
        reader.start()

        for raw in stdin:
            if closed.is_set():
                break
            line = raw.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                write_stdout(error_response(None, PARSE_ERROR, "JSON invalide"))
                continue
            try:
                send_hub({"op": "mcp", "message": message})
            except OSError:
                break
        return 0
    finally:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()
