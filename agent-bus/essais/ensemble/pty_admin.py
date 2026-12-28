"""Exécuteur PTY pour les commandes ``mqtt-agent-bus admin`` demandant un terminal."""
from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import subprocess
import termios
import time

_MOT_RE = re.compile(r"^\s*([1-8])\.\s+([a-z]+)\s*$", re.MULTILINE)


def _attacher_tty(esclave: int) -> None:
    os.setsid()
    fcntl.ioctl(esclave, termios.TIOCSCTTY, 0)


def lancer_admin(args: list[str], *, phrases: dict[str, str] | None = None, oui: bool = True,
                 capturer_phrase: bool = False, delai: float = 30.0) -> tuple[int, str, str | None]:
    """Exécute ``mqtt-agent-bus admin <args>`` sous pseudo-terminal.

    Retourne ``(code_sortie, sortie_texte, phrase_capturee)``.
    """
    phrases = phrases or {}
    maitre, esclave = pty.openpty()
    env = {**os.environ, "TERM": "dumb"}
    proc = subprocess.Popen(
        ["mqtt-agent-bus", "admin", *args],
        stdin=esclave,
        stdout=esclave,
        stderr=esclave,
        env=env,
        close_fds=True,
        preexec_fn=lambda: _attacher_tty(esclave),
    )
    os.close(esclave)

    tampon = ""
    capture: str | None = None
    attente_confirmation_phrase = False
    deja_repondu_fin = 0
    fin = time.monotonic() + delai

    try:
        while True:
            if time.monotonic() > fin:
                proc.kill()
                raise TimeoutError(f"délai dépassé sur admin {' '.join(args)} ; tampon={tampon[-400:]!r}")

            rlist, _, _ = select.select([maitre], [], [], 0.1)
            if rlist:
                try:
                    bloc = os.read(maitre, 4096)
                except OSError:
                    bloc = b""
                if bloc:
                    tampon += bloc.decode("utf-8", "replace")
                    nouvelle = tampon[deja_repondu_fin:]

                    if capturer_phrase and capture is None and "appuyez sur Entr" in nouvelle:
                        mots = {int(n): m for n, m in _MOT_RE.findall(tampon)}
                        if len(mots) == 8:
                            capture = "-".join(mots[i] for i in range(1, 9))
                            os.write(maitre, b"\n")
                            attente_confirmation_phrase = True
                            deja_repondu_fin = len(tampon)
                            continue

                    if attente_confirmation_phrase and "mots de votre papier" in nouvelle and capture:
                        os.write(maitre, (capture + "\n").encode("utf-8"))
                        attente_confirmation_phrase = False
                        deja_repondu_fin = len(tampon)
                        continue

                    if oui and ("Tapez « oui »" in nouvelle or "Tapez « oui »" in nouvelle):
                        os.write(maitre, b"oui\n")
                        deja_repondu_fin = len(tampon)
                        continue

                    if "Phrase " in nouvelle and ":" in nouvelle.split("Phrase ", 1)[1]:
                        suite = nouvelle.split("Phrase ", 1)[1]
                        reponse = None
                        for cle_nom, val in phrases.items():
                            if cle_nom in suite:
                                reponse = val
                                break
                        if reponse is None and len(phrases) == 1:
                            reponse = next(iter(phrases.values()))
                        if reponse is not None:
                            os.write(maitre, (reponse + "\n").encode("utf-8"))
                            deja_repondu_fin = len(tampon)
                            continue

            if proc.poll() is not None:
                # Vider le reste du pty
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

    code = proc.wait(timeout=5)
    return code, tampon, capture


def admin_sans_tty(args: list[str]) -> tuple[int, str, str]:
    """Exécute ``mqtt-agent-bus admin <args>`` sans terminal."""
    res = subprocess.run(
        ["mqtt-agent-bus", "admin", *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return res.returncode, res.stdout, res.stderr
