"""Exécution complète d'une installation dans une racine cible via les vraies commandes admin."""
from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import termios
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .detection import verifier_supports_distincts
from .garde import verifier_absence_cles_hors_ligne
from .securite_fs import appliquer_droits_services, comptes_pour_os
from .unites import InstanceMosquitto, generer_plists_launchd, generer_unites_systemd

_MOT_RE = re.compile(r"^\s*([1-8])\.\s+([a-z]+)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class ParametresZone:
    profil: str  # "linux" | "vps" | "mac"
    organisation: str
    zone: str
    passerelle_nom: str
    adresses_passerelle: tuple[str, ...]
    hote_connexion: str
    port_passerelle: int
    port_zone: int
    avec_telephones: bool
    racine: Path
    port_telephones: int = 8884
    port_inscription: int = 8443


@dataclass(frozen=True)
class ResultatInstallation:
    etc_dir: Path
    var_dir: Path
    unites_dir: Path
    unites: dict[str, str]
    verifier_ok: bool


def _attacher_tty(esclave: int) -> None:
    os.setsid()
    fcntl.ioctl(esclave, termios.TIOCSCTTY, 0)


def _lancer_admin_pty(
    args: list[str],
    *,
    phrases: dict[str, str] | None = None,
    capturer_phrase: bool = False,
    delai: float = 30.0,
) -> tuple[int, str, str | None]:
    phrases = phrases or {}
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
                    if capturer_phrase and capture is None and "appuyez sur Entr" in nouvelle:
                        mots = {int(n): m for n, m in _MOT_RE.findall(tampon)}
                        if len(mots) == 8:
                            capture = "-".join(mots[i] for i in range(1, 9))
                            os.write(maitre, b"\n")
                            attente_conf = True
                            deja = len(tampon)
                            continue
                    if attente_conf and "mots de votre papier" in nouvelle and capture:
                        os.write(maitre, (capture + "\n").encode("utf-8"))
                        attente_conf = False
                        deja = len(tampon)
                        continue
                    if "Tapez « oui »" in nouvelle or "Tapez «\xa0oui\xa0»" in nouvelle:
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
    return proc.wait(timeout=5), tampon, capture


def _admin_sans_tty(args: list[str]) -> tuple[int, str]:
    res = subprocess.run(
        [sys.executable, "-m", "mqtt_agent_bus", "admin", *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return res.returncode, res.stdout + res.stderr


def _exiger(code: int, etape: str, detail: str) -> None:
    if code != 0:
        raise RuntimeError(f"{etape} a échoué (code {code}) :\n{detail}")


def _copier_fichiers(src: Path, dst: Path, motif: str) -> None:
    dst.mkdir(mode=0o700, parents=True, exist_ok=True)
    for f in src.glob(motif):
        shutil.copy2(f, dst / f.name)


def _deplacer_arbre_propre(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    for p in [dst, *dst.rglob("*")]:
        os.chmod(p, 0o700 if p.is_dir() else 0o600)


def construire_commandes_telephone(params: ParametresZone, *, partage_doc: Path) -> list[list[str]]:
    """Construit la séquence exacte des commandes du service d'inscription (un seul Mosquitto)."""
    hl = params.racine / "hors_ligne"
    ident = params.racine / "identites"
    prep = params.racine / "prep"
    transport = hl / "transport-appareils"
    conf = hl / "zone" / "confiance.json"
    racines = params.racine / "racines-google.pem"

    cmds = [
        ["confier-appareils", "--autorites", str(hl / "copie-1"), "--vers", str(transport), "--rang", "1"],
        [
            "preparer", "passerelle", params.passerelle_nom,
            "--dossier", str(ident / "passerelle"),
            "--confiance", str(conf),
            "--sortie", str(prep / "passerelle"),
            "--final", str(params.racine / "etc"),
            "--base", str(params.racine / "var" / "passerelle" / "passerelle.db"),
            "--port", str(params.port_passerelle),
            "--port-telephones", str(params.port_telephones),
            "--inscription", str(partage_doc),
            "--gestion", params.zone,
        ],
        [
            "preparer", "inscription", params.passerelle_nom,
            "--dossier", str(ident / "passerelle"),
            "--confiance", str(conf),
            "--sortie", str(prep / "inscription"),
            "--final", str(params.racine / "etc"),
            "--base", str(params.racine / "var" / "inscription" / "inscription.db"),
            "--inscription", str(partage_doc),
            "--autorite", str(transport),
            "--port", str(params.port_inscription),
            "--nom-serveur", params.adresses_passerelle[0],
            "--acces", f"{params.adresses_passerelle[0]}:{params.port_telephones}",
            "--application", "org.exemple.agentbus=" + ("0" * 64),
            "--racines", str(racines),
        ],
        [
            "inviter", params.zone,
            "--type", "telephone",
            "--machine", "tel-demo",
            "--serveur", f"https://{params.adresses_passerelle[0]}:{params.port_inscription}",
            "--dossier", str(hl / "zone"),
            "--identite", str(ident / "controleur"),
        ],
    ]
    return cmds


def executer_installation_zone(
    params: ParametresZone,
    *,
    dev_fn: Callable[[Path], int] | None = None,
    verifier_supports_hors_ligne: bool = True,
) -> ResultatInstallation:
    """Exécute la mise en place complète dans params.racine via les vraies commandes admin."""
    r = params.racine
    hl = r / "hors_ligne"
    ident = r / "identites"
    prep = r / "prep"
    etc_dir = r / "etc"
    var_dir = r / "var"
    unites_dir = r / "unites"
    partage_dir = r / "run" / "partage"
    for d in (r, hl, ident, prep, etc_dir, var_dir, unites_dir, partage_dir):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    c1, c2 = hl / "copie-1", hl / "copie-2"
    if verifier_supports_hors_ligne:
        c1, c2 = verifier_supports_distincts(c1, c2, dev_fn=dev_fn)
    code, out, phr_org = _lancer_admin_pty(
        ["creer-organisation", "--nom", params.organisation, "--dossier", str(c1), "--copie", str(c2)],
        capturer_phrase=True,
    )
    _exiger(code, "creer-organisation", out)
    assert phr_org
    code, out, _ = _lancer_admin_pty(["verifier-copie", str(c1)], phrases={"organisation": phr_org})
    _exiger(code, "verifier-copie", out)

    zone_dir = hl / "zone"
    code, out = _admin_sans_tty([
        "creer-zone", params.zone,
        "--autorites", str(c1),
        "--criticite", "standard",
        "--controleur", f"agent-ctrl@{params.zone}",
        "--dossier", str(zone_dir),
    ])
    _exiger(code, "creer-zone", out)
    conf = zone_dir / "confiance.json"

    # Demandes d'identités (un seul voyage hors ligne)
    usb_cert = hl / "usb-cert"
    demandes: list[tuple[str, list[str], bool]] = [
        ("passerelle", ["passerelle", params.passerelle_nom, *[x for a in params.adresses_passerelle for x in ("--adresse", a)]], False),
        ("secours", ["secours", params.organisation], True),
    ]
    if params.profil != "vps":
        demandes.extend([
            ("serveur-zone", ["serveur-de-zone", params.zone, "--adresse", "localhost"], False),
            ("connecteur", ["connecteur", params.zone], False),
            ("controleur", ["controleur", params.zone], False),
            ("agent", ["agent", "poste-1"], False),
        ])

    phrases: dict[str, str] = {"org": phr_org}
    for cle_d, args_d, tty in demandes:
        d = ident / cle_d
        if tty:
            code, out, phr = _lancer_admin_pty(["demander", *args_d, "--dossier", str(d)], capturer_phrase=True)
            _exiger(code, f"demander {cle_d}", out)
            assert phr
            phrases[cle_d] = phr
        else:
            code, out = _admin_sans_tty(["demander", *args_d, "--dossier", str(d)])
            _exiger(code, f"demander {cle_d}", out)
        _copier_fichiers(d / "a-certifier", usb_cert, "*.demande")

    code, out, _ = _lancer_admin_pty(["certifier", str(usb_cert), "--autorites", str(c1)], phrases={"organisation": phr_org})
    _exiger(code, "certifier", out)

    for cle_d, _, _ in demandes:
        d = ident / cle_d
        rendu = d / "rendu"
        _copier_fichiers(usb_cert, rendu, "*.crt")
        code, out = _admin_sans_tty(["installer", str(rendu), "--dossier", str(d)])
        _exiger(code, f"installer {cle_d}", out)

    # Certificats de liens
    usb_liens = hl / "usb-liens"
    passerelle_fqn = f"{params.organisation}/passerelle-{params.passerelle_nom}"
    membres_liens = ["passerelle"] + (["connecteur"] if params.profil != "vps" else [])
    for cle_d in membres_liens:
        d = ident / cle_d
        code, out = _admin_sans_tty(["demander-lien", passerelle_fqn, "--dossier", str(d)])
        _exiger(code, f"demander-lien {cle_d}", out)
        _copier_fichiers(d / "liens-a-certifier", usb_liens, "*.demande")

    code, out, _ = _lancer_admin_pty(
        ["certifier-liens", str(usb_liens), "--autorites", str(c1), "--copie", str(c2)],
        phrases={"organisation": phr_org, "liens": phr_org},
    )
    _exiger(code, "certifier-liens", out)

    for cle_d in membres_liens:
        code, out = _admin_sans_tty(["installer-lien", str(usb_liens), "--dossier", str(ident / cle_d)])
        _exiger(code, f"installer-lien {cle_d}", out)

    # Préparation des services
    prep_pass_args = [
        "preparer", "passerelle", params.passerelle_nom,
        "--dossier", str(ident / "passerelle"),
        "--confiance", str(conf),
        "--sortie", str(prep / "passerelle"),
        "--final", str(etc_dir),
        "--base", str(var_dir / "passerelle" / "passerelle.db"),
        "--port", str(params.port_passerelle),
        "--hote", "localhost",
        "--gestion", params.zone,
    ]
    if params.avec_telephones:
        transport = hl / "transport-appareils"
        code, out, phr_tr = _lancer_admin_pty(
            ["confier-appareils", "--autorites", str(c1), "--vers", str(transport), "--rang", "1"],
            phrases={"organisation": phr_org},
            capturer_phrase=True,
        )
        _exiger(code, "confier-appareils", out)
        assert phr_tr
        prep_pass_args += ["--port-telephones", str(params.port_telephones), "--inscription", str(partage_dir / "documents.json")]

    code, out = _admin_sans_tty(prep_pass_args)
    _exiger(code, "preparer passerelle", out)
    _deplacer_arbre_propre(prep / "passerelle" / "passerelle", etc_dir / "passerelle")
    _deplacer_arbre_propre(prep / "passerelle" / "mosquitto", etc_dir / "mosquitto-passerelle")

    a_verifier = [etc_dir / "passerelle", etc_dir / "mosquitto-passerelle"]
    instances_mosq = [InstanceMosquitto("passerelle", etc_dir / "mosquitto-passerelle" / "mosquitto.conf")]
    roles: list[str] = ["passerelle"]

    if params.profil != "vps":
        code, out = _admin_sans_tty([
            "preparer", "serveur-de-zone", params.zone,
            "--dossier", str(ident / "serveur-zone"),
            "--confiance", str(conf),
            "--sortie", str(prep / "serveur-zone"),
            "--final", str(etc_dir),
            "--port", str(params.port_zone),
            "--machine", "poste-1",
        ])
        _exiger(code, "preparer serveur-de-zone", out)
        _deplacer_arbre_propre(prep / "serveur-zone" / "mosquitto", etc_dir / "mosquitto-zone")

        code, out = _admin_sans_tty([
            "preparer", "connecteur", params.zone,
            "--dossier", str(ident / "connecteur"),
            "--confiance", str(conf),
            "--sortie", str(prep / "connecteur"),
            "--final", str(etc_dir),
            "--base", str(var_dir / "connecteur" / "connecteur.db"),
            "--serveur", f"localhost:{params.port_zone}",
            "--passerelle", f"{passerelle_fqn}={params.hote_connexion}",
        ])
        _exiger(code, "preparer connecteur", out)
        _deplacer_arbre_propre(prep / "connecteur" / "connecteur", etc_dir / "connecteur")
        a_verifier.extend([etc_dir / "mosquitto-zone", etc_dir / "connecteur"])
        instances_mosq.append(InstanceMosquitto("zone", etc_dir / "mosquitto-zone" / "mosquitto.conf"))
        roles.append("connecteur")

    if params.avec_telephones:
        roles.append("inscription")
        racines = r / "racines-google.pem"
        racines.write_text((c1 / "ac" / "organisation.crt").read_text(encoding="utf-8"), encoding="utf-8")
        code, out, _ = _lancer_admin_pty(
            [
                "preparer", "inscription", params.passerelle_nom,
                "--dossier", str(ident / "passerelle"),
                "--confiance", str(conf),
                "--sortie", str(prep / "inscription"),
                "--final", str(etc_dir),
                "--base", str(var_dir / "inscription" / "inscription.db"),
                "--inscription", str(partage_dir / "documents.json"),
                "--autorite", str(hl / "transport-appareils"),
                "--port", str(params.port_inscription),
                "--nom-serveur", params.adresses_passerelle[0],
                "--acces", f"{params.adresses_passerelle[0]}:{params.port_telephones}",
                "--application", "org.exemple.agentbus=" + ("0" * 64),
                "--racines", str(racines),
            ],
            phrases={"voyage": phr_tr},
        )
        _exiger(code, "preparer inscription", out)
        _deplacer_arbre_propre(prep / "inscription" / "inscription", etc_dir / "inscription")
        a_verifier.append(etc_dir / "inscription")

    # Garde anti-clé-hors-ligne sur tout ce qui est déployé
    verifier_absence_cles_hors_ligne(etc_dir)
    verifier_absence_cles_hors_ligne(var_dir)

    comptes = comptes_pour_os("darwin" if params.profil == "mac" else "linux")
    appliquer_droits_services(etc_base=etc_dir, var_base=var_dir, partage_dir=partage_dir, comptes=comptes)

    code, out = _admin_sans_tty(["verifier", *[str(p) for p in a_verifier]])
    _exiger(code, "admin verifier", out)

    if params.profil == "mac":
        unites = generer_plists_launchd(
            roles=roles,
            instances_mosquitto=instances_mosq,
            binaire=Path("/usr/local/mqtt-agent-bus/venv/bin/mqtt-agent-bus"),
            etc_base=etc_dir,
            log_dir=r / "log",
            comptes=comptes,
        )
    else:
        unites = generer_unites_systemd(
            roles=roles,
            instances_mosquitto=instances_mosq,
            binaire=Path("/opt/mqtt-agent-bus/venv/bin/mqtt-agent-bus"),
            etc_base=etc_dir,
            partage_dir=partage_dir if params.avec_telephones else None,
            comptes=comptes,
        )

    for nom, txt in unites.items():
        (unites_dir / nom).write_text(txt, encoding="utf-8")

    return ResultatInstallation(
        etc_dir=etc_dir,
        var_dir=var_dir,
        unites_dir=unites_dir,
        unites=unites,
        verifier_ok=True,
    )
