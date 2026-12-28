"""Détection du système, des interfaces réseau et des supports amovibles."""
from __future__ import annotations

import ipaddress
import os
import platform
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
PRIVES_V4 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network((0xC0A80000, 16)),  # RFC 1918 /16
)
PRIVES_V6 = (ipaddress.IPv6Network("fc00::/7"),)
RACINES_SYSTEME = (
    Path("/etc"),
    Path("/var"),
    Path("/opt"),
    Path("/usr"),
    Path("/srv"),
    Path("/tmp"),
    Path("/run"),
    Path("/Library"),
    Path("/System"),
)
TYPES_AMOVIBLES = frozenset({"vfat", "exfat", "ext4", "ext3", "btrfs", "apfs", "hfs", "msdos", "fuseblk"})
PREFIXES_AMOVIBLES = ("/media", "/run/media", "/mnt", "/Volumes")


class ErreurParcours(Exception):
    """Refus ou choix impossible dans le parcours d'installation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AnalyseAdresse:
    """Nature d'une adresse IP ou d'un nom saisi."""

    valeur: str
    genre: str  # "cgnat" | "privee" | "locale" | "publique" | "nom"
    famille: int  # 4 | 6 | 0


@dataclass(frozen=True)
class EtatSysteme:
    """Photographie de la machine pour guider le débutant."""

    os: str
    init: str  # "systemd" | "launchd" | "aucun"
    mosquitto_present: bool
    adresses: list[str] = field(default_factory=list)
    supports_amovibles: list[Path] = field(default_factory=list)
    avertissements_plateforme: list[str] = field(default_factory=list)
    avertissements_reseau: list[str] = field(default_factory=list)


def analyser_adresse(valeur: str) -> AnalyseAdresse:
    """Classe une adresse IPv4, IPv6 ou un nom DNS."""
    propre = valeur.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(propre)
    except ValueError:
        return AnalyseAdresse(propre, "nom", 0)
    famille = ip.version
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return AnalyseAdresse(propre, "locale", famille)
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT:
        return AnalyseAdresse(propre, "cgnat", 4)
    if (isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in PRIVES_V4)) or (
        isinstance(ip, ipaddress.IPv6Address) and any(ip in net for net in PRIVES_V6)
    ):
        return AnalyseAdresse(propre, "privee", famille)
    return AnalyseAdresse(propre, "publique", famille)


def _montages_reels() -> list[tuple[str, str, int]]:
    """Lit les montages locaux sans dépendre des outils GNU."""
    lignes: list[tuple[str, str]] = []
    if sys.platform == "darwin":
        res = subprocess.run(["/sbin/mount"], capture_output=True, text=True, timeout=5, check=False)
        for line in res.stdout.splitlines():
            if " on " in line and "(" in line:
                apres = line.split(" on ", 1)[1]
                dossier, _, reste = apres.partition(" (")
                lignes.append((dossier, reste.split(",", 1)[0].strip()))
    else:
        mountinfo = Path("/proc/self/mountinfo")
        if mountinfo.is_file():
            for line in mountinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                gauche, _, droite = line.partition(" - ")
                cols_g, cols_d = gauche.split(), droite.split()
                if len(cols_g) >= 5 and cols_d:
                    lignes.append((cols_g[4].replace("\\040", " "), cols_d[0]))
    sortie: list[tuple[str, str, int]] = []
    for dossier, genre in lignes:
        try:
            sortie.append((dossier, genre, Path(dossier).stat().st_dev))
        except OSError:
            continue
    return sortie


def _adresses_locales_reelles() -> list[str]:
    trouvees: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, proto=socket.IPPROTO_TCP):
            addr = info[4][0].split("%", 1)[0]
            if addr not in trouvees:
                trouvees.append(addr)
    except OSError:
        pass
    return trouvees


def detecter_systeme(
    *,
    plateforme: str | None = None,
    fichiers_existants: set[str] | None = None,
    executables: set[str] | None = None,
    adresses: list[str] | None = None,
    montages: list[tuple[str, str, int]] | None = None,
) -> EtatSysteme:
    """Détecte OS, init (sans supposer systemd), réseau et supports amovibles."""
    plat = (plateforme or platform.system()).lower()
    os_nom = "darwin" if "darwin" in plat else ("linux" if "linux" in plat else plat)

    def a_fichier(chemin: str) -> bool:
        return chemin in fichiers_existants if fichiers_existants is not None else Path(chemin).exists()

    def a_cmd(nom: str) -> bool:
        return nom in executables if executables is not None else shutil.which(nom) is not None

    if os_nom == "linux" and a_fichier("/run/systemd/system") and a_cmd("systemctl"):
        init = "systemd"
    elif os_nom == "darwin" and a_cmd("launchctl"):
        init = "launchd"
    else:
        init = "aucun"

    liste_adresses = _adresses_locales_reelles() if adresses is None else list(adresses)
    liste_montages = _montages_reels() if montages is None else montages
    supports = [
        Path(d)
        for d, genre, _dev in liste_montages
        if d.startswith(PREFIXES_AMOVIBLES) or (genre in TYPES_AMOVIBLES and d not in ("/", "/home"))
    ]

    av_plat: list[str] = []
    if os_nom == "darwin":
        av_plat.append("Sur Mac, le contrôle local des utilisateurs est en cours de finition.")

    av_res: list[str] = []
    analyses = [analyser_adresse(a) for a in liste_adresses]
    if any(a.genre == "cgnat" for a in analyses):
        av_res.append("Adresse partagée par l'opérateur (CGNAT) : la redirection de port ne marchera pas.")
    if liste_adresses and not any(a.genre == "publique" for a in analyses):
        av_res.append("Aucune adresse publique directe détectée : prévoyez une redirection ou un serveur.")

    return EtatSysteme(
        os=os_nom,
        init=init,
        mosquitto_present=a_cmd("mosquitto"),
        adresses=liste_adresses,
        supports_amovibles=supports,
        avertissements_plateforme=av_plat,
        avertissements_reseau=av_res,
    )


def _est_dans_systeme(chemin: Path) -> bool:
    resolu = Path(os.path.abspath(str(chemin)))
    return any(resolu == r or resolu.is_relative_to(r) for r in RACINES_SYSTEME)


def _trouver_dev(chemin: Path, dev_map: dict[Path, int] | None, dev_fn: Callable[[Path], int] | None) -> int:
    if dev_map is not None:
        for base in (chemin, chemin.parent, *chemin.parents):
            if base in dev_map:
                return dev_map[base]
    if dev_fn is not None:
        return dev_fn(chemin)
    courant = chemin
    while not courant.exists() and courant != courant.parent:
        courant = courant.parent
    return courant.stat().st_dev


def verifier_supports_distincts(
    copie1: Path,
    copie2: Path,
    *,
    dev_map: dict[Path, int] | None = None,
    dev_fn: Callable[[Path], int] | None = None,
) -> tuple[Path, Path]:
    """Exige deux dossiers hors répertoires système et sur deux supports distincts."""
    c1, c2 = copie1.expanduser(), copie2.expanduser()
    if _est_dans_systeme(c1) or _est_dans_systeme(c2):
        raise ErreurParcours(
            "support_systeme",
            "Les copies de l'organisation ne vont jamais dans un dossier système.",
        )
    if os.path.abspath(str(c1)) == os.path.abspath(str(c2)):
        raise ErreurParcours("meme_dossier", "Les deux copies doivent être dans deux dossiers différents.")
    if _trouver_dev(c1, dev_map, dev_fn) == _trouver_dev(c2, dev_map, dev_fn):
        raise ErreurParcours(
            "meme_support",
            "Les deux copies sont sur le même disque : utilisez deux clés différentes.",
        )
    return c1, c2
