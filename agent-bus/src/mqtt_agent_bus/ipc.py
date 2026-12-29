"""IPC local sur socket Unix (0600 + identité du pair donnée par le noyau) et relais ``serve`` sans connexion broker.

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
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Callable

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


_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED_VERSION, _XUCRED_MAX = 0, 1, 0, 256


def get_peer_uid(conn: socket.socket) -> int | None:
    """UID du processus pair, donné par le noyau : SO_PEERCRED sous Linux, LOCAL_PEERCRED sur macOS et FreeBSD. ``None`` : inconnu."""
    try:
        if sys.platform == "linux":
            raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", raw)
            return int(uid)
        if sys.platform == "darwin" or sys.platform.startswith("freebsd"):
            # struct xucred (sys/ucred.h) : version, uid, nombre de groupes, groupes. Python n'a ni ces constantes, ni getpeereid.
            raw = conn.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED_MAX)
            version, uid = struct.unpack_from("=II", raw)
            return int(uid) if version == _XUCRED_VERSION else None
    except (OSError, struct.error):
        pass
    return None


def verify_peer_uid(conn: socket.socket, expected_uid: int | None = None) -> bool:
    """Vérifie que le client Unix appartient au même utilisateur (critère E9)."""
    want = os.getuid() if expected_uid is None else expected_uid
    peer_uid = get_peer_uid(conn)
    return peer_uid is not None and peer_uid == want       # identité inconnue : refusé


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
        self._session_emitters: dict[str, Callable[[dict[str, Any]], None]] = {}
        self._session_dispatchers: dict[str, McpDispatcher] = {}
        self._lock = threading.Lock()

    def broadcast_tools_list_changed(self) -> int:
        """Émet ``notifications/tools/list_changed`` vers tous les clients MCP ouverts."""
        notif = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        with self._lock:
            emitters = list(self._session_emitters.values())
        count = 0
        for emit in emitters:
            try:
                emit({"op": "mcp_response", "response": notif})
                count += 1
            except Exception:  # noqa: BLE001
                pass
        return count

    def update_session_tools(self, tools_by_session: Callable[[str], list[Any]] | list[Any]) -> int:
        """Met à jour le catalogue d'outils des sessions ouvertes et émet ``list_changed`` si modifié."""
        with self._lock:
            items = list(self._session_dispatchers.items())
            emitters = dict(self._session_emitters)
        notified = 0
        notif = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        for sid, disp in items:
            new_tools = tools_by_session(sid) if callable(tools_by_session) else tools_by_session
            if disp.update_tools(new_tools):
                emit = emitters.get(sid)
                if emit is not None:
                    try:
                        emit({"op": "mcp_response", "response": notif})
                        notified += 1
                    except Exception:  # noqa: BLE001
                        pass
        return notified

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
            if op == "deposer":
                from .federation.deposer import MAX_TRAME, traiter

                send_frame({"ok": True})                               # un ancien hub refuse ici, avant de recevoir les documents
                send_frame(traiter(self._hub, rfile.readline(MAX_TRAME + 1)))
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
                list_changed=True,
            )
            with self._lock:
                self._session_emitters[session_id] = send_frame
                self._session_dispatchers[session_id] = dispatcher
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
                with self._lock:
                    self._session_emitters.pop(session_id, None)
                    self._session_dispatchers.pop(session_id, None)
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


def demander_depot(socket_path: Path | str | None, trame: str, delai: float) -> dict[str, Any]:
    """Confie des documents signés au hub, et rend son rapport."""
    conn = _connect_socket(default_socket_path(socket_path), autostart=False)
    try:
        conn.settimeout(delai)
        rfile = conn.makefile("r", encoding="utf-8", errors="replace")
        reponse: dict[str, Any] = {}
        for envoi in ('{"op":"deposer"}', trame):
            conn.sendall((envoi + "\n").encode("utf-8"))
            line = rfile.readline(MAX_IPC_LINE)
            if not line:
                raise HubUnavailableError("le hub a fermé la connexion sans répondre")
            reponse = json.loads(line)
            if not reponse.get("ok"):
                raise HubUnavailableError(str(reponse.get("error") or "erreur du hub"))
        return reponse["rapport"]
    except (OSError, ValueError) as exc:
        raise HubUnavailableError(f"dépôt interrompu, on ne sait pas s'il a été reçu : {exc}") from exc
    finally:
        conn.close()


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
    reconnect_timeout_s: float = 10.0,
) -> int:
    """Relais MCP stdio <-> socket Unix du hub. N'ouvre JAMAIS de connexion au broker.

    Sur coupure du hub (ex. mise à jour / redémarrage du service) pendant qu'une session
    MCP est ouverte, se reconnecte au hub, ré-initialise la session en interne et émet
    ``notifications/tools/list_changed`` vers le client MCP pour recharger le catalogue.
    """
    path = default_socket_path(socket_path)
    out_lock = threading.Lock()
    conn_lock = threading.Lock()
    eof_stdin = threading.Event()
    closed = threading.Event()
    reinit_id = "__relay_reinit__"
    last_init_message: list[dict[str, Any] | None] = [None]
    saw_initialized = [False]

    def write_stdout(obj: Any) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
        with out_lock:
            stdout.write(line)
            stdout.flush()

    def _open_and_handshake(*, wait_sec: float) -> tuple[socket.socket, IO[str]]:
        c = _connect_socket(path, autostart=autostart, wait_sec=wait_sec)
        rf = c.makefile("r", encoding="utf-8", errors="replace")
        try:
            hello = (
                json.dumps(
                    {
                        "op": "hello",
                        "kind": kind,
                        "instance": instance or "",
                        "description": description,
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")
            c.sendall(hello)
            ack_line = rf.readline(MAX_IPC_LINE)
        except OSError as exc:
            c.close()
            raise HubUnavailableError(f"handshake refusé ou coupé par le hub : {exc}") from exc
        if not ack_line:
            c.close()
            raise HubUnavailableError("le hub a fermé la connexion au handshake")
        ack = json.loads(ack_line)
        if not ack.get("ok"):
            c.close()
            raise HubUnavailableError(str(ack.get("error") or "handshake refusé"))
        log.info("relais stdio connecté au hub (%s)", ack.get("address"))
        return c, rf

    conn, rfile = _open_and_handshake(wait_sec=5.0)
    conn_ref: list[socket.socket] = [conn]
    rfile_ref: list[IO[str]] = [rfile]
    reconnect_lock = threading.Lock()

    def send_hub(obj: dict[str, Any]) -> None:
        raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with conn_lock:
            conn_ref[0].sendall(raw)

    def _ensure_reconnected(failed_conn: socket.socket) -> bool:
        """Reconnecte au hub de façon synchronisée (sans course entre stdin et pump_from_hub)."""
        with reconnect_lock:
            if eof_stdin.is_set():
                return False
            with conn_lock:
                if conn_ref[0] is not failed_conn:
                    return True  # déjà reconnecté par l'autre thread
            deadline = time.monotonic() + max(0.0, float(reconnect_timeout_s))
            delay = 0.05
            while not eof_stdin.is_set() and time.monotonic() < deadline:
                try:
                    new_conn, new_rfile = _open_and_handshake(
                        wait_sec=min(1.5, max(0.2, deadline - time.monotonic()))
                    )
                    with conn_lock:
                        old = conn_ref[0]
                        conn_ref[0] = new_conn
                        rfile_ref[0] = new_rfile
                    try:
                        old.close()
                    except OSError:
                        pass
                    # Rejouer silencieusement initialize + notifications/initialized sur le nouveau hub
                    if last_init_message[0] is not None:
                        reinit = {**last_init_message[0], "id": reinit_id}
                        send_hub({"op": "mcp", "message": reinit})
                        if saw_initialized[0]:
                            send_hub({"op": "mcp", "message": {"jsonrpc": "2.0", "method": "notifications/initialized"}})
                    # Prévenir le client MCP déjà ouvert que le catalogue d'outils a pu évoluer
                    write_stdout({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
                    return True
                except (HubUnavailableError, OSError):
                    time.sleep(delay)
                    delay = min(0.3, delay * 1.5)
            return False

    try:
        def pump_from_hub() -> None:
            try:
                while not eof_stdin.is_set():
                    with conn_lock:
                        cur_conn = conn_ref[0]
                        rf = rfile_ref[0]
                    try:
                        raw = rf.readline(MAX_IPC_LINE + 1)
                    except OSError:
                        raw = ""
                    if not raw:
                        if eof_stdin.is_set():
                            break
                        if _ensure_reconnected(cur_conn):
                            continue
                        break
                    if len(raw) > MAX_IPC_LINE:
                        while len(raw) > MAX_IPC_LINE and not raw.endswith("\n"):
                            raw = rf.readline(MAX_IPC_LINE + 1)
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
                        resp = frame["response"]
                        if isinstance(resp, dict) and resp.get("id") == reinit_id:
                            continue  # réponse interne de ré-initialisation après reconnexion
                        write_stdout(resp)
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
            if isinstance(message, dict):
                if message.get("method") == "initialize":
                    last_init_message[0] = dict(message)
                elif message.get("method") == "notifications/initialized":
                    saw_initialized[0] = True
            with conn_lock:
                cur_conn = conn_ref[0]
            try:
                send_hub({"op": "mcp", "message": message})
            except OSError:
                if not _ensure_reconnected(cur_conn):
                    break
                try:
                    send_hub({"op": "mcp", "message": message})
                except OSError:
                    break
        eof_stdin.set()
        return 0
    finally:
        eof_stdin.set()
        with conn_lock:
            cur = conn_ref[0]
        try:
            cur.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            cur.close()
        except OSError:
            pass
