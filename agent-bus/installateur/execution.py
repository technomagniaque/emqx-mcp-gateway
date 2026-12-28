"""Exécution d'une installation dans une racine cible via les vraies commandes admin."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .detection import verifier_supports_distincts
from .fs_sur import copier_arbre_sur, uids_services_admis
from .garde import verifier_absence_cles_hors_ligne
from .securite_fs import (
    appliquer_droits_services,
    comptes_pour_os,
    fchown_reel,
    resoudre_compte_reel,
    resoudre_groupe_reel,
)
from .unites import InstanceMosquitto, generer_plists_launchd, generer_unites_systemd

_APP_RE = re.compile(r"^[A-Za-z0-9._-]+=[0-9a-fA-F]{64}$")


class ErreurParametre(Exception):
    """Paramètre obligatoire manquant ou invalide."""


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
    racines_google: Path | None = None
    applications_android: tuple[str, ...] = ()
    machine_telephone: str | None = None


@dataclass(frozen=True)
class ResultatInstallation:
    etc_dir: Path
    var_dir: Path
    unites_dir: Path
    unites: dict[str, str]
    verifier_ok: bool


def _admin_interactif_terminal(args: list[str]) -> int:
    """Donne directement le terminal de l'utilisateur à la commande admin (aucune capture)."""
    res = subprocess.run(
        [sys.executable, "-m", "mqtt_agent_bus", "admin", *args],
        check=False,
    )
    return res.returncode


def _admin_sans_tty(args: list[str]) -> tuple[int, str]:
    res = subprocess.run(
        [sys.executable, "-m", "mqtt_agent_bus", "admin", *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return res.returncode, res.stdout + res.stderr


def _exiger(code: int, etape: str, detail: str = "") -> None:
    if code != 0:
        raise RuntimeError(f"{etape} a échoué (code {code})" + (f" :\n{detail}" if detail else ""))


def _copier_fichiers(src: Path, dst: Path, motif: str) -> None:
    dst.mkdir(mode=0o700, parents=True, exist_ok=True)
    for f in src.glob(motif):
        shutil.copy2(f, dst / f.name)


def _deplacer_arbre_propre(src: Path, dst: Path) -> None:
    """Copie par descripteurs vers dst ; si dst existe déjà, le range à côté avec la date sans rien supprimer."""
    if os.path.lexists(dst):
        horodatage = time.strftime("%Y%m%d-%H%M%S")
        archive = dst.with_name(f"{dst.name}.avant-{horodatage}-{os.getpid()}")
        compteur = 0
        while os.path.lexists(archive):
            compteur += 1
            archive = dst.with_name(f"{dst.name}.avant-{horodatage}-{os.getpid()}-{compteur}")
        os.rename(dst, archive)
    copier_arbre_sur(src, dst, uids_admis=uids_services_admis())


def _exiger_parametres_telephones(params: ParametresZone) -> tuple[Path, tuple[str, ...], str]:
    manquants: list[str] = []
    if params.racines_google is None or not params.racines_google.is_file():
        manquants.append("racines_google (fichier PEM des racines d'attestation Google)")
    if not params.applications_android:
        manquants.append("applications_android (au moins un couple paquet=empreinte_sha256)")
    else:
        for app in params.applications_android:
            if not _APP_RE.fullmatch(app.replace(":", "")):
                raise ErreurParametre(f"Application Android invalide ({app!r}) : attendu paquet=64_hex.")
    if not params.machine_telephone or not params.machine_telephone.strip():
        manquants.append("machine_telephone (nom neutre du premier téléphone à inviter)")
    if manquants:
        raise ErreurParametre("Paramètres obligatoires manquants pour les téléphones : " + ", ".join(manquants))
    assert params.racines_google is not None and params.machine_telephone is not None
    return params.racines_google, params.applications_android, params.machine_telephone.strip()


def construire_commandes_telephone(params: ParametresZone, *, partage_doc: Path) -> list[list[str]]:
    """Construit la séquence exacte des commandes du service d'inscription (un seul Mosquitto)."""
    racines, apps, machine_tel = _exiger_parametres_telephones(params)
    hl = params.racine / "hors_ligne"
    ident = params.racine / "identites"
    prep = params.racine / "prep"
    transport = hl / "transport-appareils"
    conf = hl / "zone" / "confiance.json"

    app_args = [x for app in apps for x in ("--application", app)]
    return [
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
            *[x for a in params.adresses_passerelle for x in ("--nom-serveur", a)],
            "--acces", f"{params.adresses_passerelle[0]}:{params.port_telephones}",
            *app_args,
            "--racines", str(racines),
        ],
        [
            "inviter", params.zone,
            "--type", "telephone",
            "--machine", machine_tel,
            "--serveur", f"https://{params.adresses_passerelle[0]}:{params.port_inscription}",
            "--dossier", str(hl / "zone"),
            "--identite", str(ident / "controleur"),
        ],
    ]


def executer_installation_zone(
    params: ParametresZone,
    *,
    dev_fn: Callable[[Path], int] | None = None,
    verifier_supports_hors_ligne: bool = True,
    executer_interactif: Callable[[list[str]], int] | None = None,
    resoudre_compte: Callable[[str], tuple[int, int]] = resoudre_compte_reel,
    resoudre_groupe: Callable[[str], int] = resoudre_groupe_reel,
    fchown_fn: Callable[[int, int, int], None] = fchown_reel,
) -> ResultatInstallation:
    """Exécute la mise en place complète ; les commandes à phrase héritent du terminal utilisateur."""
    interactif = executer_interactif or _admin_interactif_terminal
    racines_tel: Path | None = None
    apps_tel: tuple[str, ...] = ()
    if params.avec_telephones:
        racines_tel, apps_tel, _ = _exiger_parametres_telephones(params)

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

    _exiger(interactif(["creer-organisation", "--nom", params.organisation, "--dossier", str(c1), "--copie", str(c2)]), "creer-organisation")
    _exiger(interactif(["verifier-copie", str(c1)]), "verifier-copie")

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

    for cle_d, args_d, tty in demandes:
        d = ident / cle_d
        if tty:
            _exiger(interactif(["demander", *args_d, "--dossier", str(d)]), f"demander {cle_d}")
        else:
            code, out = _admin_sans_tty(["demander", *args_d, "--dossier", str(d)])
            _exiger(code, f"demander {cle_d}", out)
        _copier_fichiers(d / "a-certifier", usb_cert, "*.demande")

    _exiger(interactif(["certifier", str(usb_cert), "--autorites", str(c1)]), "certifier")

    for cle_d, _, _ in demandes:
        d = ident / cle_d
        rendu = d / "rendu"
        _copier_fichiers(usb_cert, rendu, "*.crt")
        code, out = _admin_sans_tty(["installer", str(rendu), "--dossier", str(d)])
        _exiger(code, f"installer {cle_d}", out)

    usb_liens = hl / "usb-liens"
    passerelle_fqn = f"{params.organisation}/passerelle-{params.passerelle_nom}"
    membres_liens = ["passerelle"] + (["connecteur"] if params.profil != "vps" else [])
    for cle_d in membres_liens:
        d = ident / cle_d
        code, out = _admin_sans_tty(["demander-lien", passerelle_fqn, "--dossier", str(d)])
        _exiger(code, f"demander-lien {cle_d}", out)
        _copier_fichiers(d / "liens-a-certifier", usb_liens, "*.demande")

    _exiger(interactif(["certifier-liens", str(usb_liens), "--autorites", str(c1), "--copie", str(c2)]), "certifier-liens")

    for cle_d in membres_liens:
        code, out = _admin_sans_tty(["installer-lien", str(usb_liens), "--dossier", str(ident / cle_d)])
        _exiger(code, f"installer-lien {cle_d}", out)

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
        _exiger(interactif(["confier-appareils", "--autorites", str(c1), "--vers", str(transport), "--rang", "1"]), "confier-appareils")
        prep_pass_args += ["--port-telephones", str(params.port_telephones), "--inscription", str(partage_dir / "documents.json")]

    code, out = _admin_sans_tty(prep_pass_args)
    _exiger(code, "preparer passerelle", out)
    _deplacer_arbre_propre(prep / "passerelle" / "passerelle", etc_dir / "passerelle")
    _deplacer_arbre_propre(prep / "passerelle" / "mosquitto", etc_dir / "mosquitto-passerelle")

    a_verifier = [etc_dir / "passerelle", etc_dir / "mosquitto-passerelle"]
    instances_mosq = [InstanceMosquitto("passerelle", etc_dir / "mosquitto-passerelle" / "mosquitto.conf", avec_entree=params.avec_telephones)]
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
        assert racines_tel is not None
        roles.append("inscription")
        app_args = [x for app in apps_tel for x in ("--application", app)]
        _exiger(
            interactif([
                "preparer", "inscription", params.passerelle_nom,
                "--dossier", str(ident / "passerelle"),
                "--confiance", str(conf),
                "--sortie", str(prep / "inscription"),
                "--final", str(etc_dir),
                "--base", str(var_dir / "inscription" / "inscription.db"),
                "--inscription", str(partage_dir / "documents.json"),
                "--autorite", str(hl / "transport-appareils"),
                "--port", str(params.port_inscription),
                *[x for a in params.adresses_passerelle for x in ("--nom-serveur", a)],
                "--acces", f"{params.adresses_passerelle[0]}:{params.port_telephones}",
                *app_args,
                "--racines", str(racines_tel),
            ]),
            "preparer inscription",
        )
        _deplacer_arbre_propre(prep / "inscription" / "inscription", etc_dir / "inscription")
        a_verifier.append(etc_dir / "inscription")

    verifier_absence_cles_hors_ligne(etc_dir)
    verifier_absence_cles_hors_ligne(var_dir)

    comptes = comptes_pour_os("darwin" if params.profil == "mac" else "linux")
    appliquer_droits_services(
        etc_base=etc_dir,
        var_base=var_dir,
        partage_dir=partage_dir if params.avec_telephones else None,
        comptes=comptes,
        resoudre_compte=resoudre_compte,
        resoudre_groupe=resoudre_groupe,
        fchown_fn=fchown_fn,
    )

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
