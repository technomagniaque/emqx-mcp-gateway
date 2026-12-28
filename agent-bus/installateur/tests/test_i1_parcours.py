"""Essais I1 : détection plateforme, réseau, garde-fous supports et parcours débutant (<= 4 questions)."""
from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from installateur.detection import (
    EtatSysteme,
    analyser_adresse,
    detecter_systeme,
    verifier_supports_distincts,
)
from installateur.parcours import (
    ErreurParcours,
    Profil,
    ReponseParcours,
    executer_parcours,
)


def _simuler_io(reponses: list[str]) -> tuple[callable, list[str]]:
    sorties: list[str] = []
    it = iter(reponses)

    def lire(invite: str) -> str:
        sorties.append(invite)
        return next(it)

    def ecrire(texte: str) -> None:
        sorties.append(texte)

    return lire, ecrire, sorties


def test_detection_linux_systemd_et_cgnat() -> None:
    etat = detecter_systeme(
        plateforme="linux",
        fichiers_existants={"/run/systemd/system"},
        executables={"systemctl", "mosquitto", "python3"},
        adresses=["100.64.12.5", "2001:db8::10"],
        montages=[("/media/cle1", "vfat", 10), ("/media/cle2", "ext4", 20)],
    )
    assert etat.os == "linux"
    assert etat.init == "systemd"
    assert etat.mosquitto_present is True
    assert etat.avertissements_plateforme == []
    assert any("opérateur" in a.lower() or "cgnat" in a.lower() for a in etat.avertissements_reseau)


def test_detection_macos_launchd_et_avertissement_ipc() -> None:
    etat = detecter_systeme(
        plateforme="darwin",
        fichiers_existants=set(),
        executables={"launchctl", "mosquitto", "python3"},
        adresses=["198.51.100.10", "2001:db8::10"],
        montages=[("/Volumes/CLE_A", "msdos", 30), ("/Volumes/CLE_B", "apfs", 40)],
    )
    assert etat.os == "darwin"
    assert etat.init == "launchd"
    assert any("mac" in a.lower() or "utilisateur" in a.lower() for a in etat.avertissements_plateforme)


def test_detection_sans_init_dans_conteneur() -> None:
    etat = detecter_systeme(
        plateforme="linux",
        fichiers_existants=set(),
        executables={"python3"},
        adresses=["192.0.2.50"],
        montages=[],
    )
    assert etat.os == "linux"
    assert etat.init == "aucun"


@pytest.mark.parametrize(
    ("adresse", "attendu_type"),
    [
        ("100.64.0.1", "cgnat"),
        ("172.16.10.5", "privee"),
        ("10.0.0.5", "privee"),
        ("127.0.0.1", "locale"),
        ("2001:db8::1", "publique"),
        ("198.51.100.20", "publique"),
        ("passerelle.exemple.org", "nom"),
    ],
)
def test_analyser_adresse(adresse: str, attendu_type: str) -> None:
    assert analyser_adresse(adresse).genre == attendu_type


def test_refus_supports_identiques_ou_dossier_systeme(tmp_path: Path) -> None:
    copie1 = Path("/media/cle1/org")
    copie2 = Path("/media/cle2/org")
    with pytest.raises(ErreurParcours):
        verifier_supports_distincts(copie1, copie2, dev_map={copie1.parent: 42, copie2.parent: 42})
    with pytest.raises(ErreurParcours):
        verifier_supports_distincts(Path("/etc/mqtt-agent-bus/org"), copie2, dev_map={Path("/etc/mqtt-agent-bus"): 1, copie2.parent: 2})
    with pytest.raises(ErreurParcours):
        verifier_supports_distincts(tmp_path / "org", copie2, dev_map={tmp_path: 1, copie2.parent: 2})


def test_parcours_linux_quatre_questions_max() -> None:
    c1, c2 = Path("/media/usb1"), Path("/media/usb2")
    etat = EtatSysteme(
        os="linux",
        init="systemd",
        mosquitto_present=True,
        adresses=["198.51.100.10", "2001:db8::10"],
        supports_amovibles=[c1, c2],
    )
    questions_posees = 0
    reponses = iter(["1", "1", "passerelle.exemple.org", f"{c1 / 'org'},{c2 / 'org'}"])
    affichages: list[str] = []

    def demander(invite: str) -> str:
        nonlocal questions_posees
        questions_posees += 1
        affichages.append(invite)
        return next(reponses)

    def afficher(msg: str) -> None:
        affichages.append(msg)

    res = executer_parcours(
        etat,
        profil=Profil.LINUX,
        demander=demander,
        afficher=afficher,
        dev_fn=lambda p: 1 if str(p).startswith(str(c1)) else 2,
    )
    assert isinstance(res, ReponseParcours)
    assert questions_posees <= 4
    assert res.role == "petite-zone"
    assert res.avec_telephones is True
    assert res.mode_exposition == "statique"
    assert res.hote_public == "passerelle.exemple.org"
    assert "upnp" not in "\n".join(affichages).lower()
    for ligne in "\n".join(affichages).splitlines():
        assert len(ligne) <= 84, f"ligne trop longue pour petit écran : {ligne!r}"


def test_parcours_vps_sans_ac_sur_place() -> None:
    etat = EtatSysteme(
        os="linux",
        init="systemd",
        mosquitto_present=True,
        adresses=["198.51.100.10", "2001:db8::10"],
        supports_amovibles=[],
    )
    questions_posees = 0
    reponses = iter(["2", "2", "passerelle.exemple.org", "1"])
    affichages: list[str] = []

    def demander(invite: str) -> str:
        nonlocal questions_posees
        questions_posees += 1
        affichages.append(invite)
        return next(reponses)

    res = executer_parcours(etat, profil=Profil.VPS, demander=demander, afficher=affichages.append)
    assert questions_posees <= 4
    assert res.role == "passerelle"
    assert res.avec_telephones is False
    assert res.mode_exposition == "direct"
    assert res.mode_autorite == "poste-hors-ligne"
    assert res.copies_hors_ligne == ()


def test_parcours_vps_refuse_creation_ac_sur_vps() -> None:
    etat = EtatSysteme(
        os="linux",
        init="systemd",
        mosquitto_present=True,
        adresses=["198.51.100.10"],
        supports_amovibles=[],
    )
    reponses = iter(["2", "2", "passerelle.exemple.org", "2"])
    with pytest.raises(ErreurParcours):
        executer_parcours(etat, profil=Profil.VPS, demander=lambda _: next(reponses), afficher=lambda _: None)


def test_parcours_mac_launchd_sans_telephone() -> None:
    c1, c2 = Path("/Volumes/CLE_A"), Path("/Volumes/CLE_B")
    etat = EtatSysteme(
        os="darwin",
        init="launchd",
        mosquitto_present=True,
        adresses=["2001:db8::10"],
        supports_amovibles=[c1, c2],
        avertissements_plateforme=["Sur Mac, le contrôle local des utilisateurs est en cours de finition."],
    )
    questions_posees = 0
    reponses = iter(["1", "2", "3", f"{c1 / 'org'},{c2 / 'org'}"])
    affichages: list[str] = []

    def demander(invite: str) -> str:
        nonlocal questions_posees
        questions_posees += 1
        affichages.append(invite)
        return next(reponses)

    res = executer_parcours(
        etat,
        profil=Profil.MAC,
        demander=demander,
        afficher=affichages.append,
        dev_fn=lambda p: 10 if str(p).startswith(str(c1)) else 20,
    )
    assert questions_posees <= 4
    assert res.avec_telephones is False
    assert res.mode_exposition == "client-seulement"
    assert any("mac" in m.lower() for m in affichages)
