"""Pilote pseudo-terminal réservé aux essais automatisés (simule la saisie humaine)."""
from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import subprocess
import sys
import termios
import time

_MOT_RE = re.compile(r"^\s*([1-8])\.\s+([a-z]+)\s*$", re.MULTILINE)


def _attacher_tty(esclave: int) -> None:
    os.setsid()
    fcntl.ioctl(esclave, termios.TIOCSCTTY, 0)


def executer_admin_avec_pty(
    args: list[str],
    *,
    phrases: dict[str, str],
    oui: bool = True,
    delai: float = 30.0,
) -> tuple[int, str]:
    """Lance ``mqtt-agent-bus admin <args>`` dans un pseudo-terminal de test."""
    maitre, esclave = pty.openpty()
    env = {**os.environ, "TERM": "dumb"}
    proc = subprocess.Popen(
        [sys.executable, "-m", "mqtt_agent_bus", "admin", *args],
        stdin=esclave,
        stdout=esclave,
        stderr=esclave,
        env=env,
        close_fds=True,
        preexec_fn=lambda: _attacher_tty(esclave),
    )
    os.close(esclave)
    tampon, capture, attente_conf, deja = "", None, False, 0
    fin = time.monotonic() + delai
    try:
        while True:
            if time.monotonic() > fin:
                proc.kill()
                raise TimeoutError(f"Délai dépassé sur admin {' '.join(args)}")
            if select.select([maitre], [], [], 0.1)[0]:
                try:
                    bloc = os.read(maitre, 4096)
                except OSError:
                    bloc = b""
                if bloc:
                    tampon += bloc.decode("utf-8", "replace")
                    nouvelle = tampon[deja:]
                    if capture is None and "appuyez sur Entr" in nouvelle:
                        mots = {int(n): m for n, m in _MOT_RE.findall(tampon)}
                        if len(mots) == 8:
                            capture = "-".join(mots[i] for i in range(1, 9))
                            phrases["_derniere"] = capture
                            if args and args[0] == "creer-organisation":
                                phrases["organisation"] = capture
                            elif args and args[0] == "confier-appareils":
                                phrases["voyage"] = capture
                            os.write(maitre, b"\n")
                            attente_conf = True
                            deja = len(tampon)
                            continue
                    if attente_conf and "mots de votre papier" in nouvelle and capture:
                        os.write(maitre, (capture + "\n").encode("utf-8"))
                        attente_conf = False
                        deja = len(tampon)
                        continue
                    if oui and ("Tapez « oui »" in nouvelle or "Tapez «\xa0oui\xa0»" in nouvelle):
                        os.write(maitre, b"oui\n")
                        deja = len(tampon)
                        continue
                    if "Phrase " in nouvelle and ":" in nouvelle.split("Phrase ", 1)[1]:
                        suite = nouvelle.split("Phrase ", 1)[1]
                        rep = next((v for k, v in phrases.items() if k in suite), None)
                        if rep is None and len(phrases) == 1:
                            rep = next(iter(phrases.values()))
                        if rep is not None:
                            os.write(maitre, (rep + "\n").encode("utf-8"))
                            deja = len(tampon)
                            continue
            if proc.poll() is not None:
                while select.select([maitre], [], [], 0.05)[0]:
                    try:
                        bloc = os.read(maitre, 4096)
                    except OSError:
                        break
                    if not bloc:
                        break
                    tampon += bloc.decode("utf-8", "replace")
                break
    finally:
        try:
            os.close(maitre)
        except OSError:
            pass
    return proc.wait(timeout=5), tampon
