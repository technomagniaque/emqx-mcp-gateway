"""Où est la base ? SQLite en WAL, avec ses verrous, n'est sûr que sur un disque de cette machine."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

RESEAU = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs", "afpfs", "webdav", "9p", "virtiofs", "ceph", "glusterfs", "lustre", "afs", "ncpfs", "autofs"})


def lire_linux(texte: str) -> list[tuple[str, str]]:
    """(dossier, type) de ``/proc/self/mountinfo`` ; un espace y est écrit ``\\040``."""
    resultat = list[tuple[str, str]]()
    for ligne in texte.splitlines():
        gauche, _, droite = ligne.partition(" - ")
        resultat.append((re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), gauche.split()[4]), droite.split()[0]))
    return resultat


def lire_mac(texte: str) -> list[tuple[str, str]]:
    """Sortie de ``mount`` : ``<source> on <dossier> (<type>, …)``."""
    return [(m[1], m[2]) for m in re.finditer(r"^.* on (/.*) \((\w+)[^()]*\)$", texte, re.MULTILINE)]


def montages() -> list[tuple[str, str]]:
    if sys.platform == "darwin":
        return lire_mac(subprocess.run(["/sbin/mount"], capture_output=True, text=True, timeout=10, check=True).stdout)
    return lire_linux(Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="surrogateescape"))


def partage(connus: list[tuple[str, str]], chemin: Path) -> str | None:
    """Type du partage réseau (ou FUSE) où tombe ``chemin``, ``None`` pour un disque local. Le dernier montage d'un dossier cache les autres."""
    ici = [(len(Path(dossier).parts), n, genre) for n, (dossier, genre) in enumerate(connus) if chemin.is_relative_to(dossier)]
    genre = max(ici)[2] if ici else ""
    return genre if genre in RESEAU or genre.startswith(("fuse.", "macfuse", "osxfuse")) else None
