"""Planification, confirmation explicite, journalisation et reprise après coupure."""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import secrets
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .detection import ErreurParcours, EtatSysteme, detecter_systeme
from .execution import ParametresZone, ResultatInstallation, executer_installation_zone
from .fs_sur import ajouter_ligne_sur, ecrire_fichier_sur, ouvrir_dossier_sur, ouvrir_fichier_sur
from .parcours import Profil, ReponseParcours, executer_parcours
from .securite_fs import PlanComptes, comptes_pour_os, nettoyer_transport
from .unites import ServiceAActiver, activer_services
from .venv_outil import appeler_install_sh, chemins_venv, preparer_venv


@dataclass(frozen=True)
class PlanInstallation:
    """Description lisible de tout ce que l'installateur va faire."""

    profil: Profil
    init: str
    reponse: ReponseParcours
    comptes: PlanComptes
    racine: Path
    etc_dir: Path
    var_dir: Path
    unites_dir: Path
    partage_dir: Path
    travail_dir: Path
    log_dir: Path
    venv_dir: Path
    etat_dir: Path
    copies_hors_ligne: tuple[Path, Path] | tuple[()]
    services: tuple[str, ...]
    ports: tuple[int, ...]

    @property
    def empreinte(self) -> str:
        donnees = {
            "profil": self.profil.value,
            "role": self.reponse.role,
            "telephones": self.reponse.avec_telephones,
            "racine": str(self.racine),
            "etc_dir": str(self.etc_dir),
            "var_dir": str(self.var_dir),
            "unites_dir": str(self.unites_dir),
            "partage_dir": str(self.partage_dir),
            "copies_hors_ligne": [str(p) for p in self.copies_hors_ligne],
            "services": self.services,
            "ports": self.ports,
        }
        return hashlib.sha256(json.dumps(donnees, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _ancrer_sous_prefixe(chemin_abs: Path, prefixe_fs: Path | None) -> Path:
    if prefixe_fs is None:
        return chemin_abs
    return prefixe_fs / str(chemin_abs).lstrip("/")


def construire_plan(
    reponse: ReponseParcours,
    *,
    init: str,
    racine: Path,
    prefixe_fs: Path | None = None,
) -> PlanInstallation:
    """Construit le plan détaillé (comptes, dossiers, services, ports)."""
    os_nom = "darwin" if reponse.profil is Profil.MAC else "linux"
    comptes = comptes_pour_os(os_nom)
    est_racine_sys = racine == Path("/")
    if est_racine_sys:
        if os_nom == "darwin":
            etc_dir = _ancrer_sous_prefixe(Path("/usr/local/etc/mqtt-agent-bus"), prefixe_fs)
            var_dir = _ancrer_sous_prefixe(Path("/usr/local/var/lib/mqtt-agent-bus"), prefixe_fs)
            partage_dir = _ancrer_sous_prefixe(Path("/usr/local/var/lib/mqtt-agent-bus-partage"), prefixe_fs)
            unites_dir = _ancrer_sous_prefixe(Path("/Library/LaunchDaemons"), prefixe_fs)
            travail_dir = _ancrer_sous_prefixe(Path("/var/tmp/mqtt-agent-bus-travail"), prefixe_fs)
            log_dir = _ancrer_sous_prefixe(Path("/usr/local/var/log/mqtt-agent-bus"), prefixe_fs)
        else:
            etc_dir = _ancrer_sous_prefixe(Path("/etc/mqtt-agent-bus"), prefixe_fs)
            var_dir = _ancrer_sous_prefixe(Path("/var/lib/mqtt-agent-bus"), prefixe_fs)
            partage_dir = _ancrer_sous_prefixe(Path("/var/lib/mqtt-agent-bus-partage"), prefixe_fs)
            unites_dir = _ancrer_sous_prefixe(Path("/etc/systemd/system"), prefixe_fs)
            travail_dir = _ancrer_sous_prefixe(Path("/var/tmp/mqtt-agent-bus-travail"), prefixe_fs)
            log_dir = _ancrer_sous_prefixe(Path("/var/log/mqtt-agent-bus"), prefixe_fs)
        venv_dir = _ancrer_sous_prefixe(chemins_venv(os_nom, systeme=reponse.role != "poste"), prefixe_fs)
        etat_etat_sys = "/usr/local/var/lib/mqtt-agent-bus-installateur" if os_nom == "darwin" else "/var/lib/mqtt-agent-bus-installateur"
        etat_dir = (
            _ancrer_sous_prefixe(Path(etat_etat_sys), prefixe_fs)
            if reponse.role != "poste"
            else Path.home() / ".local/state/mqtt-agent-bus"
        )
    else:
        base = prefixe_fs / str(racine).lstrip("/") if prefixe_fs is not None else racine
        etc_dir = base / "etc"
        var_dir = base / "var"
        partage_dir = base / "run" / "partage"
        unites_dir = base / "unites"
        travail_dir = base / "travail"
        log_dir = base / "log"
        venv_dir = base / "opt" / "venv"
        etat_dir = base / "etat"

    if reponse.role == "poste":
        services: tuple[str, ...] = ("hub",)
        ports: tuple[int, ...] = ()
    elif reponse.role == "passerelle":
        liste_srv = ["mosquitto-passerelle", "passerelle"]
        liste_ports = [8883]
        if reponse.avec_telephones:
            liste_srv.extend(["entree-passerelle", "inscription"])
            liste_ports.extend([8884, 8443])
        services = tuple(liste_srv)
        ports = tuple(liste_ports)
    else:
        liste_srv = ["mosquitto-passerelle", "passerelle", "mosquitto-zone", "connecteur"]
        liste_ports = [8883, 8885]
        if reponse.avec_telephones:
            liste_srv.extend(["entree-passerelle", "inscription"])
            liste_ports.extend([8884, 8443])
        services = tuple(liste_srv)
        ports = tuple(liste_ports)

    return PlanInstallation(
        profil=reponse.profil,
        init=init,
        reponse=reponse,
        comptes=comptes,
        racine=racine,
        etc_dir=etc_dir,
        var_dir=var_dir,
        unites_dir=unites_dir,
        partage_dir=partage_dir,
        travail_dir=travail_dir,
        log_dir=log_dir,
        venv_dir=venv_dir,
        etat_dir=etat_dir,
        copies_hors_ligne=reponse.copies_hors_ligne,
        services=services,
        ports=ports,
    )


def formater_plan(plan: PlanInstallation) -> list[str]:
    """Formate le plan en phrases simples et courtes sans jargon technique."""
    if plan.reponse.role == "poste":
        comptes_txt = "compte utilisateur courant"
    else:
        liste = [plan.comptes.passerelle, plan.comptes.mosquitto]
        if plan.reponse.role == "petite-zone":
            liste.append(plan.comptes.connecteur)
        if plan.reponse.avec_telephones:
            liste.append(plan.comptes.inscription)
        comptes_txt = ", ".join(liste)

    lignes = [
        "PLAN D'INSTALLATION",
        f"  Système : {plan.profil.value} (services : {plan.init})",
        f"  Comptes utilisés : {comptes_txt}",
        f"  Dossiers : {plan.etc_dir}, {plan.var_dir}, {plan.venv_dir}",
        f"  Services : {', '.join(plan.services)}",
        f"  Ports : {', '.join(str(p) for p in plan.ports) if plan.ports else 'aucun port ouvert'}",
    ]
    if plan.copies_hors_ligne:
        lignes.append(
            f"  Copies hors ligne : {plan.copies_hors_ligne[0]}, {plan.copies_hors_ligne[1]}"
        )
    if plan.reponse.avec_telephones:
        lignes.append(
            f"  Partage sécurisé : groupe {plan.comptes.groupe_partage} (accès restreint 3770 pour "
            f"{plan.comptes.passerelle}, {plan.comptes.inscription} et {plan.comptes.mosquitto})"
        )
    return lignes


def _cmd_creation_compte(profil: Profil, compte: str) -> list[str]:
    if profil is Profil.MAC:
        return ["sysadminctl", "-addUser", compte]
    return ["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", compte]


def _journaliser(etat_dir_fd: int, ligne: str) -> None:
    horodatage = datetime.now(timezone.utc).isoformat(timespec="seconds")
    entree = f"[{horodatage}] {ligne}\n".encode("utf-8")
    ajouter_ligne_sur(etat_dir_fd, "installateur.log", entree, mode=0o600)


def _charger_etat_etapes(etat_dir: Path, empreinte: str) -> dict[str, Any]:
    fichier = etat_dir / "etapes.json"
    if not os.path.lexists(fichier):
        return {"fait": [], "unites": [], "noms": {}}
    dfd = ouvrir_dossier_sur(etat_dir)
    try:
        ffd, _ = ouvrir_fichier_sur(dfd, "etapes.json")
        try:
            brut = os.read(ffd, 65536).decode("utf-8")
        finally:
            os.close(ffd)
    finally:
        os.close(dfd)
    try:
        donnees = json.loads(brut)
    except (json.JSONDecodeError, ValueError):
        return {"fait": [], "unites": [], "noms": {}}
    if not isinstance(donnees, dict) or donnees.get("empreinte_plan") != empreinte:
        return {"fait": [], "unites": [], "noms": {}}
    noms = donnees.get("noms")
    return {
        "fait": list(donnees.get("fait", [])),
        "unites": list(donnees.get("unites", [])),
        "noms": dict(noms) if isinstance(noms, dict) else {},
    }


def _sauver_etat_etapes(
    etat_dir_fd: int,
    *,
    fait: list[str],
    empreinte: str,
    unites: list[str],
    noms: dict[str, str],
) -> None:
    payload = {
        "empreinte_plan": empreinte,
        "noms": noms,
        "fait": fait,
        "unites": unites,
    }
    contenu = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    ecrire_fichier_sur(etat_dir_fd, "etapes.json", contenu, mode=0o600)


def _executer_etape_comptes(plan: PlanInstallation, executer_systeme: Callable[[list[str]], subprocess.CompletedProcess[str]]) -> None:
    if plan.reponse.role == "poste":
        return
    a_creer = [plan.comptes.passerelle, plan.comptes.mosquitto]
    if plan.reponse.role == "petite-zone":
        a_creer.append(plan.comptes.connecteur)
    if plan.reponse.avec_telephones:
        a_creer.append(plan.comptes.inscription)
    for compte in a_creer:
        res = executer_systeme(_cmd_creation_compte(plan.profil, compte))
        if res.returncode not in (0, 9):
            raise ErreurParcours("creation_compte", f"Impossible de créer le compte {compte} : {res.stderr.strip()}")
    if plan.reponse.avec_telephones:
        grp = plan.comptes.groupe_partage
        cmd_grp = ["dseditgroup", "-o", "create", grp] if plan.profil is Profil.MAC else ["groupadd", "--system", grp]
        res_grp = executer_systeme(cmd_grp)
        if res_grp.returncode not in (0, 9):
            raise ErreurParcours("creation_groupe", f"Impossible de créer le groupe {grp} : {res_grp.stderr.strip()}")
        for membre in (plan.comptes.passerelle, plan.comptes.inscription, plan.comptes.mosquitto):
            cmd_mem = (
                ["dseditgroup", "-o", "edit", "-a", membre, "-t", "user", grp]
                if plan.profil is Profil.MAC
                else ["usermod", "-aG", grp, membre]
            )
            res_mem = executer_systeme(cmd_mem)
            if res_mem.returncode != 0:
                raise ErreurParcours("creation_groupe", f"Impossible d'ajouter {membre} à {grp} : {res_mem.stderr.strip()}")


def _services_a_activer(plan: PlanInstallation, noms_unites: list[str]) -> list[ServiceAActiver]:
    ext = ".plist" if plan.profil is Profil.MAC else ".service"
    sep = "." if plan.profil is Profil.MAC else "-"
    utilisateurs = {
        "passerelle": plan.comptes.passerelle,
        "connecteur": plan.comptes.connecteur,
        "inscription": plan.comptes.inscription,
        "entree": plan.comptes.mosquitto,
    }
    liste: list[ServiceAActiver] = []
    for nom_unite in sorted(noms_unites):
        role = "autre"
        for candidat in ("passerelle", "connecteur", "inscription"):
            if f"{sep}{candidat}{ext}" in nom_unite:
                role = candidat
                break
        cfg = plan.etc_dir / role / f"{role}.json" if role != "autre" else plan.etc_dir
        liste.append(
            ServiceAActiver(
                role=role,
                unite=nom_unite,
                fichier_config=cfg,
                fichier_unite=plan.unites_dir / nom_unite,
                utilisateur=utilisateurs.get(role),
            )
        )
    return liste


def _executer_defaut(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    opts: dict[str, Any] = {"capture_output": True, "text": True, "check": False}
    for k in ("user", "group"):
        if k in kw:
            opts[k] = kw[k]
    return subprocess.run(cmd, **opts)


def _runner_activation(executer_systeme: Callable[..., subprocess.CompletedProcess[str]]) -> Callable[..., subprocess.CompletedProcess[str]]:
    try:
        sig = inspect.signature(executer_systeme)
        accepte_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD or p.name == "user" for p in sig.parameters.values())
    except (TypeError, ValueError):
        accepte_kw = False
    if accepte_kw:
        def _appel(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            return executer_systeme(cmd, **kw)
        return _appel
    return lambda cmd, **_kw: executer_systeme(cmd)


_ENV_ESSAI_RACINE = "MQTT_AGENT_BUS_ESSAI_RACINE_CONTENEUR"


def _dans_conteneur() -> bool:
    return Path("/run/.containerenv").exists() or Path("/.dockerenv").exists()


def _racine_autorisee_en_conteneur() -> bool:
    return os.environ.get(_ENV_ESSAI_RACINE) == "1" and _dans_conteneur()


def executer_lancement(
    *,
    profil_voulu: str | None = None,
    init_voulu: str = "auto",
    racine: Path = Path("/"),
    mode_plan: bool = False,
    autoriser_essai_vps: bool = False,
    demander: Callable[[str], str] = input,
    afficher: Callable[[str], None] = print,
    executer_systeme: Callable[..., subprocess.CompletedProcess[str]] = _executer_defaut,
    installer_zone_fn: Callable[..., ResultatInstallation] = executer_installation_zone,
    preparer_venv_fn: Callable[..., Path] = preparer_venv,
    dev_fn: Callable[[Path], int] | None = None,
) -> int:
    """Orchestre questions -> PLAN -> confirmation « oui » -> gestes journalisés et relançables."""
    # REFUS PROVISOIRE tant que le point 1 n'est pas validé, levé uniquement en conteneur d'essai.
    if (racine == Path("/") or Path(os.path.abspath(str(racine))) == Path("/")) and not _racine_autorisee_en_conteneur():
        raise ErreurParcours(
            "racine_bloquee",
            "Installation directe sur la racine « / » provisoirement refusée hors conteneur d'essai.",
        )

    etat = detecter_systeme()
    profil = Profil(profil_voulu) if profil_voulu else (Profil.MAC if etat.os == "darwin" else Profil.LINUX)
    init = etat.init if init_voulu == "auto" else init_voulu

    reponse = executer_parcours(
        etat,
        profil=profil,
        demander=demander,
        afficher=afficher,
        dev_fn=dev_fn,
        autoriser_essai_vps=autoriser_essai_vps,
    )
    plan = construire_plan(reponse, init=init, racine=racine)

    for ligne in formater_plan(plan):
        afficher(ligne)

    if mode_plan:
        return 0

    if demander("Tapez « oui » pour lancer ces opérations : ").strip() != "oui":
        afficher("Installation annulée : rien n'a été modifié.")
        return 1

    plan.etat_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    etat_fd = ouvrir_dossier_sur(plan.etat_dir, creer=True)
    try:
        etat_etapes = _charger_etat_etapes(plan.etat_dir, plan.empreinte)
        fait: list[str] = etat_etapes["fait"]
        unites_ecrites: list[str] = etat_etapes["unites"]
        noms: dict[str, str] = etat_etapes["noms"]
        if not all(noms.get(k) for k in ("organisation", "zone", "passerelle_nom")):
            suf = secrets.token_hex(3)
            noms = {
                "organisation": f"org-{suf}",
                "zone": f"zone-{suf}",
                "passerelle_nom": f"site-{suf}",
            }
            _sauver_etat_etapes(etat_fd, fait=fait, empreinte=plan.empreinte, unites=unites_ecrites, noms=noms)
            _journaliser(etat_fd, f"NOMS figés : {noms['organisation']} / {noms['zone']} / {noms['passerelle_nom']}")

        source_dir = Path(__file__).resolve().parents[1]
        binaire = plan.venv_dir / "bin" / "mqtt-agent-bus"
        resultat_zone: ResultatInstallation | None = None

        def faire_geste(nom: str, message: str, action: Callable[[], None]) -> None:
            if nom in fait:
                afficher(f"Déjà fait : {nom}")
                _journaliser(etat_fd, f"REPRISE {nom} (déjà fait)")
                return
            afficher(message)
            _journaliser(etat_fd, f"DEBUT {nom} : {message}")
            try:
                action()
            except Exception as exc:
                _journaliser(etat_fd, f"ECHEC {nom} : {exc}")
                raise
            fait.append(nom)
            _sauver_etat_etapes(etat_fd, fait=fait, empreinte=plan.empreinte, unites=unites_ecrites, noms=noms)
            _journaliser(etat_fd, f"OK {nom}")

        faire_geste("comptes", "Création des comptes dédiés aux services...", lambda: _executer_etape_comptes(plan, executer_systeme))

        def _etape_venv() -> None:
            nonlocal binaire
            binaire = preparer_venv_fn(plan.venv_dir, source_dir, runner=executer_systeme)

        faire_geste("venv", f"Préparation de l'environnement Python dans {plan.venv_dir}...", _etape_venv)

        def _marquer_sous_etape(sous_nom: str) -> None:
            if sous_nom not in fait:
                fait.append(sous_nom)
                _sauver_etat_etapes(etat_fd, fait=fait, empreinte=plan.empreinte, unites=unites_ecrites, noms=noms)
                _journaliser(etat_fd, f"OK {sous_nom}")

        def _etape_install() -> None:
            nonlocal resultat_zone
            if reponse.role == "poste":
                appeler_install_sh(source_dir / "install.sh", ["--skip-check"], runner=executer_systeme)
                return
            hote = reponse.hote_public or "localhost"
            if reponse.mode_autorite == "poste-hors-ligne":
                raise ErreurParcours(
                    "ac_hors_ligne_requise",
                    "Sur un serveur en ligne, créez les clés maîtresses hors ligne sur votre ordinateur sûr.",
                )
            if reponse.mode_autorite == "essai-jetable":
                copies: tuple[Path, Path] = (
                    plan.travail_dir / "hors_ligne" / "copie-1",
                    plan.travail_dir / "hors_ligne" / "copie-2",
                )
            else:
                if len(plan.copies_hors_ligne) != 2:
                    raise ErreurParcours("copies_requises", "Les deux dossiers de copies hors ligne sont requis.")
                copies = plan.copies_hors_ligne
            params = ParametresZone(
                profil=profil.value,
                organisation=noms["organisation"],
                zone=noms["zone"],
                passerelle_nom=noms["passerelle_nom"],
                adresses_passerelle=(hote,),
                hote_connexion=f"{hote}:8883",
                port_passerelle=8883,
                port_zone=8885,
                avec_telephones=reponse.avec_telephones,
                etc_dir=plan.etc_dir,
                var_dir=plan.var_dir,
                unites_dir=plan.unites_dir,
                partage_dir=plan.partage_dir,
                travail_dir=plan.travail_dir,
                log_dir=plan.log_dir,
                copies_hors_ligne=copies,
                binaire=binaire,
            )
            if installer_zone_fn is executer_installation_zone:
                resultat_zone = executer_installation_zone(
                    params,
                    dev_fn=dev_fn,
                    etapes_faites=fait,
                    on_etape_faite=_marquer_sous_etape,
                )
            else:
                resultat_zone = installer_zone_fn(params, dev_fn=dev_fn)
            unites_ecrites.clear()
            unites_ecrites.extend(sorted(resultat_zone.unites.keys()))

        faire_geste("installation", "Configuration des services et certificats...", _etape_install)

        def _etape_activation() -> None:
            if reponse.role == "poste":
                return
            if resultat_zone is not None:
                noms_unites = sorted(resultat_zone.unites.keys())
            else:
                noms_unites = sorted(unites_ecrites)
                if not noms_unites:
                    raise ErreurParcours(
                        "etat_incomplet",
                        "Liste exacte des unités absente dans etapes.json : impossible de reprendre l'activation.",
                    )
            services = _services_a_activer(plan, noms_unites)
            activer_services(init=plan.init, binaire=binaire, services=services, runner=_runner_activation(executer_systeme))

        faire_geste("activation", "Vérification et activation des services...", _etape_activation)
        if reponse.role != "poste":
            nettoyer_transport(plan.travail_dir, demander=demander)
        afficher("Installation terminée avec succès.")
        return 0
    finally:
        os.close(etat_fd)
