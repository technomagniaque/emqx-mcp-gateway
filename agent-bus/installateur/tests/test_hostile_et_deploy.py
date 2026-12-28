"""Essais hostiles transversaux (permissions, symlinks, arrêt brutal, Ctrl+C/vide, isolation deploy/)."""
from __future__ import annotations

import os
import plistlib
import re
from pathlib import Path

import pytest

from installateur.detection import ErreurParcours, EtatSysteme
from installateur.parcours import Profil, executer_parcours

RACINE = Path(__file__).resolve().parents[2]
DEPLOY = RACINE / "deploy"


def test_deploy_aucune_unite_ne_donne_cle_dun_autre_service() -> None:
    """Chaque unité de deploy/ n'accède qu'à son propre dossier et compte."""
    comptes_vus: dict[str, str] = {}
    roles = ("passerelle", "connecteur", "inscription", "mosquitto")

    for srv in sorted((DEPLOY / "systemd").glob("*.service")):
        txt = srv.read_text(encoding="utf-8")
        user_m = re.search(r"^User=(\S+)", txt, re.MULTILINE)
        state_m = re.search(r"^StateDirectory=(\S+)", txt, re.MULTILINE)
        if user_m:
            comptes_vus[srv.name] = user_m.group(1)
        if state_m:
            # Aucun StateDirectory partagé entre deux services système distincts
            assert list(txt.splitlines()).count(state_m.group(0)) == 1

        # Vérifier qu'aucun chemin d'un autre rôle sous /etc/mqtt-agent-bus/ n'apparaît
        role_courant = next((r for r in roles if r in srv.name), None)
        if role_courant:
            for autre in roles:
                if autre == role_courant:
                    continue
                assert f"/etc/mqtt-agent-bus/{autre}" not in txt, (
                    f"{srv.name} expose le dossier de {autre}"
                )
            if role_courant == "inscription":
                # Peut lire uniquement le dépôt partagé, jamais /etc/mqtt-agent-bus/passerelle
                assert "/etc/mqtt-agent-bus/passerelle" not in txt

    # Un compte distinct par rôle (mosquitto et entree partagent légitimement User=mosquitto sur le même StateDirectory)
    assert comptes_vus["mqtt-agent-bus-passerelle.service"] == "mqtt-agent-bus"
    assert comptes_vus["mqtt-agent-bus-connecteur.service"] == "mqtt-connecteur"
    assert comptes_vus["mqtt-agent-bus-inscription.service"] == "mqtt-agent-bus-inscription"
    assert comptes_vus["mqtt-agent-bus-mosquitto.service"] == "mosquitto"
    assert comptes_vus["mqtt-agent-bus-entree.service"] == "mosquitto"
    assert len({comptes_vus[k] for k in ("mqtt-agent-bus-passerelle.service", "mqtt-agent-bus-connecteur.service", "mqtt-agent-bus-inscription.service", "mqtt-agent-bus-mosquitto.service")}) == 4

    plist_users: dict[str, str] = {}
    for pl in sorted((DEPLOY / "launchd").glob("*.plist")):
        data = plistlib.loads(pl.read_bytes())
        txt = pl.read_text(encoding="utf-8")
        plist_users[pl.name] = data["UserName"]
        role_courant = next((r for r in roles if r in pl.name), None)
        if role_courant:
            for autre in roles:
                if autre != role_courant:
                    assert f"/etc/mqtt-agent-bus/{autre}" not in txt
    assert plist_users["mqtt-agent-bus.passerelle.plist"] == "_mqttagentbus"
    assert plist_users["mqtt-agent-bus.connecteur.plist"] == "_mqttconnecteur"
    assert plist_users["mqtt-agent-bus.inscription.plist"] == "_mqttinscription"
    assert plist_users["mqtt-agent-bus.mosquitto.plist"] == "_mosquitto"
    assert plist_users["mqtt-agent-bus.entree.plist"] == "_mosquitto"


@pytest.mark.parametrize("index_ctrl_c", [0, 1, 2, 3])
def test_hostile_ctrl_c_a_chaque_question_arrete_proprement(index_ctrl_c: int) -> None:
    etat = EtatSysteme("linux", "systemd", True, ["198.51.100.10"], [Path("/media/usb1"), Path("/media/usb2")])
    reponses_valides = ["1", "2", "3", "/media/usb1/org,/media/usb2/org"]
    appels = 0

    def demander(_invite: str) -> str:
        nonlocal appels
        if appels == index_ctrl_c:
            raise KeyboardInterrupt
        val = reponses_valides[appels]
        appels += 1
        return val

    with pytest.raises(KeyboardInterrupt):
        executer_parcours(etat, profil=Profil.LINUX, demander=demander, afficher=lambda _: None)


@pytest.mark.parametrize("question_vide", [0, 1, 2, 3])
def test_hostile_reponse_vide_a_chaque_question(question_vide: int) -> None:
    etat = EtatSysteme("linux", "systemd", True, ["198.51.100.10"], [Path("/media/usb1"), Path("/media/usb2")])
    base = ["1", "2", "3", "/media/usb1/org,/media/usb2/org"]
    base[question_vide] = ""
    it = iter(base)

    if question_vide == 3:
        # Q4 n'a pas de défaut devinable : doit refuser proprement
        with pytest.raises(ErreurParcours):
            executer_parcours(
                etat,
                profil=Profil.LINUX,
                demander=lambda _: next(it),
                afficher=lambda _: None,
                dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
            )
    else:
        # Q1, Q2, Q3 ont un défaut sûr accepté sur Entrée vide
        res = executer_parcours(
            etat,
            profil=Profil.LINUX,
            demander=lambda _: next(it),
            afficher=lambda _: None,
            dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
        )
        assert res.role == "petite-zone"


def test_hostile_arret_brutal_et_relance_sauvegarde(tmp_path: Path) -> None:
    import sqlite3
    from installateur.sauvegarde import sauvegarder_etat

    etc_dir = tmp_path / "etc"
    var_dir = tmp_path / "var"
    dest = tmp_path / "arch"
    for d in (etc_dir, var_dir, dest):
        d.mkdir(mode=0o700)
    (var_dir / "passerelle").mkdir(mode=0o700)
    db = var_dir / "passerelle" / "passerelle.db"
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE t (x INT)")
    c.execute("INSERT INTO t VALUES (1)")
    c.commit()
    c.close()
    os.chmod(db, 0o600)

    # Reste d'un arrêt brutal antérieur (.encours-999) ne bloque pas la relance
    orphelin = dest / ".encours-999-mort"
    orphelin.mkdir(mode=0o700)
    (orphelin / "partiel").write_text("incomplet", encoding="utf-8")

    arch = sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=dest)
    assert arch.is_dir()
    assert (arch / "bases" / "passerelle" / "passerelle.db").is_file()


def test_hostile_relance_apres_echec_orchestration() -> None:
    from installateur.orchestration import orchestrer_zone_atomique

    fait: list[str] = []
    essais = 0

    def etape(nom: str) -> None:
        nonlocal essais
        essais += 1
        if nom == "certifier" and essais == 4:
            raise RuntimeError("panne temporaire")
        fait.append(nom)

    with pytest.raises(RuntimeError):
        orchestrer_zone_atomique(etapes=etape)
    assert fait == ["creer-organisation", "creer-zone", "demander"]

    fait.clear()
    res = orchestrer_zone_atomique(etapes=etape)
    assert "certifier" in res and "verifier" in res


def test_hostile_garde_ignore_lien_symbolique_sans_crash_et_refuse_dossier_ouvert(tmp_path: Path) -> None:
    from installateur.garde import verifier_absence_cles_hors_ligne
    from installateur.sauvegarde import ErreurSauvegarde, sauvegarder_etat

    cible = tmp_path / "externe.txt"
    cible.write_text("externe", encoding="utf-8")
    dossier = tmp_path / "svc"
    dossier.mkdir(mode=0o700)
    (dossier / "lien").symlink_to(cible)
    verifier_absence_cles_hors_ligne(dossier)

    var_dir = tmp_path / "var"
    var_dir.mkdir(mode=0o700)
    dest = tmp_path / "dest"
    dest.mkdir(mode=0o777)
    os.chmod(dest, 0o777)
    with pytest.raises(ErreurSauvegarde, match="modifiable"):
        sauvegarder_etat(etc_dir=dossier, var_dir=var_dir, destination=dest)
