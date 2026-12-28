"""Parcours guidé en 4 questions au plus pour installer une petite zone."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable

from .detection import ErreurParcours, EtatSysteme, verifier_supports_distincts

ROLES = {"1": "petite-zone", "2": "passerelle", "3": "poste"}
EXPOSITIONS = {"1": "statique", "2": "statique", "3": "client-seulement"}


class Profil(str, Enum):
    LINUX = "linux"
    MAC = "mac"
    VPS = "vps"


@dataclass(frozen=True)
class ReponseParcours:
    """Choix recueillis auprès du débutant (sans jargon technique)."""

    profil: Profil
    role: str
    avec_telephones: bool
    mode_exposition: str  # "statique" | "direct" | "client-seulement"
    hote_public: str
    mode_autorite: str  # "deux-supports" | "poste-hors-ligne" | "essai-jetable"
    copies_hors_ligne: tuple[Path, Path] | tuple[()]


def _dire(afficher: Callable[[str], None], *lignes: str) -> None:
    for ligne in lignes:
        afficher(ligne)


def _oui_non(brut: str, defaut: bool) -> bool:
    propre = brut.strip().lower()
    if not propre:
        return defaut
    if propre in ("1", "o", "oui", "y", "yes"):
        return True
    if propre in ("2", "n", "non", "no"):
        return False
    raise ErreurParcours("reponse_invalide", "Répondez par 1 (oui) ou 2 (non).")


def executer_parcours(
    etat: EtatSysteme,
    *,
    profil: Profil,
    demander: Callable[[str], str],
    afficher: Callable[[str], None],
    dev_fn: Callable[[Path], int] | None = None,
    autoriser_essai_vps: bool = False,
) -> ReponseParcours:
    """Enchaîne les écrans d'accueil et au maximum 4 questions simples."""
    _dire(
        afficher,
        f"Installation détectée : {etat.os}, services : {etat.init}.",
        *etat.avertissements_plateforme,
        *etat.avertissements_reseau,
    )

    # Question 1 : rôle de cette machine
    defaut_role = "2" if profil is Profil.VPS else "1"
    _dire(
        afficher,
        "Que voulez-vous installer sur cette machine ?",
        "  1. Petite zone complète (serveur + relais + passerelle)",
        "  2. Passerelle seule (relais entre zones)",
        "  3. Poste simple (pour vos outils)",
    )
    rep_role = demander(f"Choix [1-3, défaut {defaut_role}] : ").strip() or defaut_role
    if rep_role not in ROLES:
        raise ErreurParcours("reponse_invalide", "Choisissez 1, 2 ou 3.")
    role = ROLES[rep_role]

    # Question 2 : téléphones Android
    rep_tel = demander("Voulez-vous inscrire des téléphones Android ? (1=oui, 2=non) [2] : ")
    avec_telephones = _oui_non(rep_tel, defaut=False)

    # Question 3 : adresse publique et ouverture réseau
    if profil is Profil.VPS:
        mode_exposition = "direct"
        defaut_hote = next((a for a in etat.adresses if not a.startswith(("127.", "::1"))), "")
        hote_public = demander(f"Nom ou adresse publique de ce serveur [{defaut_hote}] : ").strip() or defaut_hote
        if not hote_public:
            raise ErreurParcours("hote_requis", "Indiquez le nom ou l'adresse publique de ce serveur.")
    else:
        _dire(
            afficher,
            "Comment les autres joindront-ils cette machine ?",
            "  - Saisissez son nom ou adresse publique (ports 8883 et 8443 ouverts à la main)",
            "  - Ou tapez 3 si elle appelle seulement un serveur ailleurs",
        )
        rep_expo = demander("Adresse publique (ou 3 pour aucune ouverture) [3] : ").strip() or "3"
        if rep_expo == "3":
            mode_exposition = "client-seulement"
            hote_public = ""
        else:
            mode_exposition = "statique"
            hote_public = rep_expo

    # Question 4 : où garder les clés de l'organisation (hors ligne)
    if profil is Profil.VPS:
        _dire(
            afficher,
            "Les clés maîtresses ne doivent jamais rester sur un serveur en ligne.",
            "  1. Préparer les clés hors ligne sur votre ordinateur sûr",
            "  2. Essai jetable seulement (tout sera à jeter ensuite)",
        )
        rep_ac = demander("Choix [1] : ").strip() or "1"
        if rep_ac == "2":
            if not autoriser_essai_vps:
                raise ErreurParcours(
                    "ac_interdite_vps",
                    "Sur un serveur en ligne, créez les clés maîtresses sur votre ordinateur.",
                )
            return ReponseParcours(profil, role, avec_telephones, mode_exposition, hote_public, "essai-jetable", ())
        if rep_ac != "1":
            raise ErreurParcours("reponse_invalide", "Choisissez 1 ou 2.")
        return ReponseParcours(profil, role, avec_telephones, mode_exposition, hote_public, "poste-hors-ligne", ())

    if etat.supports_amovibles:
        _dire(afficher, "Clés USB ou disques externes repérés :")
        for s in etat.supports_amovibles[:4]:
            _dire(afficher, f"  - {s}")
    _dire(afficher, "Indiquez 2 dossiers sur 2 clés différentes pour sauver l'organisation.")
    rep_copies = demander("Chemins des 2 copies séparés par une virgule : ").strip()
    gauche, virgule, droite = rep_copies.partition(",")
    if not virgule or not gauche.strip() or not droite.strip():
        raise ErreurParcours("copies_requises", "Donnez deux chemins séparés par une virgule.")
    c1, c2 = verifier_supports_distincts(Path(gauche.strip()), Path(droite.strip()), dev_fn=dev_fn)
    return ReponseParcours(
        profil=profil,
        role=role,
        avec_telephones=avec_telephones,
        mode_exposition=mode_exposition,
        hote_public=hote_public,
        mode_autorite="deux-supports",
        copies_hors_ligne=(c1, c2),
    )
