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
from typing import Callable, Collection

from .detection import verifier_supports_distincts
from .fs_sur import copier_arbre_sur, ecrire_fichier_sur, ouvrir_dossier_sur, uids_services_admis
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


_DOSSIERS_SYSTEME_PARENTS_UNITES = frozenset({
    "/", "/bin", "/boot", "/dev", "/etc", "/etc/systemd", "/home", "/lib", "/lib64",
    "/opt", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp", "/usr", "/usr/bin",
    "/usr/local", "/usr/local/etc", "/usr/local/var", "/var", "/var/lib", "/var/log",
    "/Library", "/System", "/Applications", "/Users", "/Volumes",
})
_DOSSIERS_SYSTEME = _DOSSIERS_SYSTEME_PARENTS_UNITES | frozenset({
    "/etc/systemd/system", "/usr/local/var/lib", "/usr/local/var/log", "/Library/LaunchDaemons",
})
_SOUS_DOSSIERS_AUTORISES = frozenset({
    "passerelle", "connecteur", "inscription", "mosquitto-passerelle", "mosquitto-zone", "mosquitto",
    "identites", "prep", "zone", "usb-cert", "usb-liens", "transport-appareils", "hors_ligne",
    "copie-1", "copie-2", "revocation", "suivi", "secours",
})
_FICHIERS_SYSTEME_EXCLUS = frozenset({"passwd", "shadow", "group", "fstab", "hostname", "hosts", "status"})


def _verifier_un_dossier(
    cible: Path,
    role: str,
    *,
    autoriser_existant_systeme_unites: bool = False,
) -> None:
    if os.path.islink(cible):
        raise ErreurParametre(f"Dossier interdit (lien symbolique) pour {role} : {cible}")
    norm = os.path.normpath(os.path.abspath(str(cible)))
    if norm == "/":
        raise ErreurParametre(f"Dossier interdit (« / ») pour {role} : {cible}")
    interdits = _DOSSIERS_SYSTEME_PARENTS_UNITES if autoriser_existant_systeme_unites else _DOSSIERS_SYSTEME
    if norm in interdits:
        raise ErreurParametre(f"Dossier système interdit pour {role} : {cible}")
    if os.path.lexists(cible):
        if not os.path.isdir(cible):
            raise ErreurParametre(f"Un dossier était attendu pour {role} : {cible}")
        with os.scandir(cible) as it:
            for entree in it:
                if autoriser_existant_systeme_unites:
                    if entree.is_dir(follow_symlinks=False) and not (
                        entree.name.endswith(".wants") or entree.name.endswith(".requires")
                    ):
                        raise ErreurParametre(
                            f"Dossier parent d'un autre dossier interdit pour {role} : {cible}"
                        )
                else:
                    if entree.is_dir(follow_symlinks=False) and not (
                        entree.name in _SOUS_DOSSIERS_AUTORISES
                        or any(entree.name.startswith(f"{p}.avant-") for p in _SOUS_DOSSIERS_AUTORISES)
                    ):
                        raise ErreurParametre(
                            f"Dossier déjà parent d'un sous-dossier existant ({entree.name}) interdit pour {role} : {cible}"
                        )
                    if entree.name in _FICHIERS_SYSTEME_EXCLUS:
                        raise ErreurParametre(
                            f"Dossier contenant un fichier système ({entree.name}) interdit pour {role} : {cible}"
                        )


def _valider_dossiers_cibles(params: ParametresZone) -> None:
    cibles = (
        ("etc_dir", params.etc_dir, False),
        ("var_dir", params.var_dir, False),
        ("unites_dir", params.unites_dir, True),
        ("partage_dir", params.partage_dir, False),
        ("travail_dir", params.travail_dir, False),
        ("log_dir", params.log_dir, False),
        ("copies_hors_ligne[0]", params.copies_hors_ligne[0], False),
        ("copies_hors_ligne[1]", params.copies_hors_ligne[1], False),
    )
    for role, chemin, est_unites in cibles:
        _verifier_un_dossier(chemin, role, autoriser_existant_systeme_unites=est_unites)
    c1, c2 = params.copies_hors_ligne
    if os.path.normpath(os.path.abspath(str(c1))) == os.path.normpath(os.path.abspath(str(c2))):
        raise ErreurParametre("Les deux copies hors ligne doivent pointer vers deux dossiers distincts.")


def _creer_dossier_si_absent(chemin: Path, *, mode: int = 0o700) -> bool:
    """Crée chemin (et ses parents manquants) sans jamais modifier les droits de ce qui existe déjà."""
    if os.path.lexists(chemin):
        if os.path.islink(chemin) or not os.path.isdir(chemin):
            raise ErreurParametre(f"Chemin existant invalide (dossier attendu) : {chemin}")
        return False
    manquants: list[Path] = []
    courant = chemin
    while not os.path.lexists(courant):
        manquants.append(courant)
        parent = courant.parent
        if parent == courant:
            break
        courant = parent
    if os.path.islink(courant) or not os.path.isdir(courant):
        raise ErreurParametre(f"Parent existant invalide : {courant}")
    for dossier in reversed(manquants):
        m = mode if dossier == chemin else 0o755
        os.mkdir(dossier, m)
        os.chmod(dossier, m)
    return True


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
    etc_dir: Path
    var_dir: Path
    unites_dir: Path
    partage_dir: Path
    travail_dir: Path
    log_dir: Path
    copies_hors_ligne: tuple[Path, Path]
    binaire: Path = Path("/opt/mqtt-agent-bus/venv/bin/mqtt-agent-bus")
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
    c1, _ = params.copies_hors_ligne
    ident = params.travail_dir / "identites"
    prep = params.travail_dir / "prep"
    transport = params.travail_dir / "transport-appareils"
    conf = params.travail_dir / "zone" / "confiance.json"

    app_args = [x for app in apps for x in ("--application", app)]
    return [
        ["confier-appareils", "--autorites", str(c1), "--vers", str(transport), "--rang", "1"],
        [
            "preparer", "passerelle", params.passerelle_nom,
            "--dossier", str(ident / "passerelle"),
            "--confiance", str(conf),
            "--sortie", str(prep / "passerelle"),
            "--final", str(params.etc_dir),
            "--base", str(params.var_dir / "passerelle" / "passerelle.db"),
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
            "--final", str(params.etc_dir),
            "--base", str(params.var_dir / "inscription" / "inscription.db"),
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
            "--dossier", str(params.travail_dir / "zone"),
            "--identite", str(ident / "controleur"),
        ],
    ]


def executer_installation_zone(
    params: ParametresZone,
    *,
    dev_fn: Callable[[Path], int] | None = None,
    verifier_supports_hors_ligne: bool = True,
    executer_interactif: Callable[[list[str]], int] | None = None,
    resoudre_compte: Callable[[str], tuple[int, int]] | None = None,
    resoudre_groupe: Callable[[str], int] | None = None,
    fchown_fn: Callable[[int, int, int], None] | None = None,
    etapes_faites: Collection[str] | None = None,
    on_etape_faite: Callable[[str], None] | None = None,
) -> ResultatInstallation:
    """Exécute la mise en place par sous-étapes reprises une à une ; les phrases héritent du terminal."""
    _valider_dossiers_cibles(params)
    interactif = executer_interactif or _admin_interactif_terminal
    resoudre_compte_fn = resoudre_compte or resoudre_compte_reel
    resoudre_groupe_fn = resoudre_groupe or resoudre_groupe_reel
    fchown_eff = fchown_fn or fchown_reel
    racines_tel: Path | None = None
    apps_tel: tuple[str, ...] = ()
    if params.avec_telephones:
        racines_tel, apps_tel, _ = _exiger_parametres_telephones(params)

    faites = set(etapes_faites or ())

    def _deja(nom: str) -> bool:
        return nom in faites

    def _valider(nom: str) -> None:
        faites.add(nom)
        if on_etape_faite is not None:
            on_etape_faite(nom)

    travail = params.travail_dir
    ident = travail / "identites"
    prep = travail / "prep"
    etc_dir = params.etc_dir
    var_dir = params.var_dir
    unites_dir = params.unites_dir
    partage_dir = params.partage_dir
    c1, c2 = params.copies_hors_ligne

    for d in (travail, ident, prep, params.log_dir):
        _creer_dossier_si_absent(d, mode=0o700)
    for d in (etc_dir, var_dir, unites_dir):
        _creer_dossier_si_absent(d, mode=0o755)
    if params.avec_telephones:
        _creer_dossier_si_absent(partage_dir, mode=0o700)

    if verifier_supports_hors_ligne:
        c1, c2 = verifier_supports_distincts(c1, c2, dev_fn=dev_fn)
    _creer_dossier_si_absent(c1.parent, mode=0o700)
    _creer_dossier_si_absent(c2.parent, mode=0o700)

    zone_dir = travail / "zone"
    conf = zone_dir / "confiance.json"
    if not _deja("install_organisation"):
        _exiger(interactif(["creer-organisation", "--nom", params.organisation, "--dossier", str(c1), "--copie", str(c2)]), "creer-organisation")
        _exiger(interactif(["verifier-copie", str(c1)]), "verifier-copie")

        code, out = _admin_sans_tty([
            "creer-zone", params.zone,
            "--autorites", str(c1),
            "--criticite", "standard",
            "--controleur", f"agent-ctrl@{params.zone}",
            "--dossier", str(zone_dir),
        ])
        _exiger(code, "creer-zone", out)
        _valider("install_organisation")

    usb_cert = travail / "usb-cert"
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

    usb_liens = travail / "usb-liens"
    passerelle_fqn = f"{params.organisation}/passerelle-{params.passerelle_nom}"
    membres_liens = ["passerelle"] + (["connecteur"] if params.profil != "vps" else [])

    if not _deja("install_identites"):
        secours_c1 = c1 / "secours"
        secours_c2 = c2 / "secours"
        _creer_dossier_si_absent(secours_c1, mode=0o700)
        for cle_d, args_d, tty in demandes:
            d = secours_c1 if cle_d == "secours" else ident / cle_d
            if tty:
                _exiger(interactif(["demander", *args_d, "--dossier", str(d)]), f"demander {cle_d}")
            else:
                code, out = _admin_sans_tty(["demander", *args_d, "--dossier", str(d)])
                _exiger(code, f"demander {cle_d}", out)
            _copier_fichiers(d / "a-certifier", usb_cert, "*.demande")

        _exiger(interactif(["certifier", str(usb_cert), "--autorites", str(c1)]), "certifier")

        for cle_d, _, _ in demandes:
            d = secours_c1 if cle_d == "secours" else ident / cle_d
            rendu = d / "rendu"
            _copier_fichiers(usb_cert, rendu, "*.crt")
            code, out = _admin_sans_tty(["installer", str(rendu), "--dossier", str(d)])
            _exiger(code, f"installer {cle_d}", out)

        _creer_dossier_si_absent(c2, mode=0o700)
        copier_arbre_sur(secours_c1, secours_c2, uids_admis=uids_services_admis())

        for cle_d in membres_liens:
            d = ident / cle_d
            code, out = _admin_sans_tty(["demander-lien", passerelle_fqn, "--dossier", str(d)])
            _exiger(code, f"demander-lien {cle_d}", out)
            _copier_fichiers(d / "liens-a-certifier", usb_liens, "*.demande")

        _exiger(interactif(["certifier-liens", str(usb_liens), "--autorites", str(c1), "--copie", str(c2)]), "certifier-liens")

        for cle_d in membres_liens:
            code, out = _admin_sans_tty(["installer-lien", str(usb_liens), "--dossier", str(ident / cle_d)])
            _exiger(code, f"installer-lien {cle_d}", out)
        _valider("install_identites")

    a_verifier = [etc_dir / "passerelle", etc_dir / "mosquitto-passerelle"]
    instances_mosq = [InstanceMosquitto("passerelle", etc_dir / "mosquitto-passerelle" / "mosquitto.conf", avec_entree=params.avec_telephones)]
    roles: list[str] = ["passerelle"]
    if params.profil != "vps":
        a_verifier.extend([etc_dir / "mosquitto-zone", etc_dir / "connecteur"])
        instances_mosq.append(InstanceMosquitto("zone", etc_dir / "mosquitto-zone" / "mosquitto.conf"))
        roles.append("connecteur")
    if params.avec_telephones:
        roles.append("inscription")
        a_verifier.append(etc_dir / "inscription")

    if not _deja("install_configuration"):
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
            transport = travail / "transport-appareils"
            _exiger(interactif(["confier-appareils", "--autorites", str(c1), "--vers", str(transport), "--rang", "1"]), "confier-appareils")
            prep_pass_args += ["--port-telephones", str(params.port_telephones), "--inscription", str(partage_dir / "documents.json")]

        code, out = _admin_sans_tty(prep_pass_args)
        _exiger(code, "preparer passerelle", out)
        _deplacer_arbre_propre(prep / "passerelle" / "passerelle", etc_dir / "passerelle")
        _deplacer_arbre_propre(prep / "passerelle" / "mosquitto", etc_dir / "mosquitto-passerelle")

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

        if params.avec_telephones:
            assert racines_tel is not None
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
                    "--autorite", str(travail / "transport-appareils"),
                    "--port", str(params.port_inscription),
                    *[x for a in params.adresses_passerelle for x in ("--nom-serveur", a)],
                    "--acces", f"{params.adresses_passerelle[0]}:{params.port_telephones}",
                    *app_args,
                    "--racines", str(racines_tel),
                ]),
                "preparer inscription",
            )
            _deplacer_arbre_propre(prep / "inscription" / "inscription", etc_dir / "inscription")
        _valider("install_configuration")

    comptes = comptes_pour_os("darwin" if params.profil == "mac" else "linux")
    if params.profil == "mac":
        unites = generer_plists_launchd(
            roles=roles,
            instances_mosquitto=instances_mosq,
            binaire=params.binaire,
            etc_base=etc_dir,
            log_dir=params.log_dir,
            comptes=comptes,
        )
    else:
        unites = generer_unites_systemd(
            roles=roles,
            instances_mosquitto=instances_mosq,
            binaire=params.binaire,
            etc_base=etc_dir,
            partage_dir=partage_dir if params.avec_telephones else None,
            comptes=comptes,
        )

    if not _deja("install_unites"):
        verifier_absence_cles_hors_ligne(etc_dir)
        verifier_absence_cles_hors_ligne(var_dir)
        verifier_absence_cles_hors_ligne(travail)
        appliquer_droits_services(
            etc_base=etc_dir,
            var_base=var_dir,
            partage_dir=partage_dir if params.avec_telephones else None,
            comptes=comptes,
            resoudre_compte=resoudre_compte_fn,
            resoudre_groupe=resoudre_groupe_fn,
            fchown_fn=fchown_eff,
        )
        code, out = _admin_sans_tty(["verifier", *[str(p) for p in a_verifier]])
        _exiger(code, "admin verifier", out)

        udfd = ouvrir_dossier_sur(unites_dir, uids_admis=uids_services_admis())
        try:
            for nom, txt in unites.items():
                ecrire_fichier_sur(udfd, nom, txt.encode("utf-8"), mode=0o644)
        finally:
            os.close(udfd)
        _valider("install_unites")

    return ResultatInstallation(
        etc_dir=etc_dir,
        var_dir=var_dir,
        unites_dir=unites_dir,
        unites=unites,
        verifier_ok=True,
    )
