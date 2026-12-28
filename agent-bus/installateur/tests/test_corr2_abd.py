"""Essais rouges/verts corrections (2) points A, B, D."""
from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path

import pytest


# --- Point A : securite_fs par descripteurs + fchown depuis executer_installation_zone ---
def test_point_a_compte_manquant_refus_clair_et_symlink_refuse(tmp_path: Path) -> None:
    from installateur.securite_fs import ErreurSecuriteFs, appliquer_droits_services, comptes_pour_os

    etc = tmp_path / "etc"
    var = tmp_path / "var"
    (etc / "passerelle").mkdir(parents=True)
    os.chmod(etc, 0o700)
    os.chmod(etc / "passerelle", 0o700)

    # 1. Compte inexistant -> refus clair nommant le compte
    with pytest.raises(ErreurSecuriteFs, match="mqtt-agent-bus|introuvable|manquant"):
        appliquer_droits_services(
            etc_base=etc,
            var_base=var,
            partage_dir=None,
            comptes=comptes_pour_os("linux"),
        )

    # 2. Lien symbolique dans le dossier de service -> refusé (ne suit pas le symlink)
    cible = tmp_path / "externe.txt"
    cible.write_text("INTACT", encoding="utf-8")
    (etc / "passerelle" / "piege.cle").symlink_to(cible)
    uid_cur = os.geteuid()
    with pytest.raises(ErreurSecuriteFs, match="Lien|lien|O_NOFOLLOW|symlink"):
        appliquer_droits_services(
            etc_base=etc,
            var_base=var,
            partage_dir=None,
            comptes=comptes_pour_os("linux"),
            resoudre_compte=lambda _nom: (uid_cur, uid_cur),
            fchown_fn=lambda _fd, _u, _g: None,
        )


def test_point_a_espion_fchown_depuis_executer_installation_zone(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from installateur import execution as ex
    from installateur.execution import ParametresZone, executer_installation_zone

    # Simule les commandes admin sans exécuter scrypt pour un essai court (< 1 s)
    def faux_admin(args: list[str]) -> tuple[int, str]:
        if args[0] == "creer-zone":
            d = Path(args[args.index("--dossier") + 1])
            d.mkdir(parents=True, exist_ok=True)
            (d / "confiance.json").write_text("{}", encoding="utf-8")
        elif args[0] == "preparer":
            role = args[1]
            sortie = Path(args[args.index("--sortie") + 1])
            if role == "passerelle":
                for sub, nom_f in (("passerelle", "passerelle.json"), ("mosquitto", "mosquitto.conf")):
                    (sortie / sub).mkdir(parents=True, exist_ok=True)
                    (sortie / sub / nom_f).write_text("{}", encoding="utf-8")
                    (sortie / sub / "identite.cle").write_text("CLE", encoding="utf-8")
            elif role == "serveur-de-zone":
                (sortie / "mosquitto").mkdir(parents=True, exist_ok=True)
                (sortie / "mosquitto" / "mosquitto.conf").write_text("", encoding="utf-8")
            elif role == "connecteur":
                (sortie / "connecteur").mkdir(parents=True, exist_ok=True)
                (sortie / "connecteur" / "connecteur.json").write_text("{}", encoding="utf-8")
                (sortie / "connecteur" / "identite.cle").write_text("CLE", encoding="utf-8")
        return 0, ""

    monkeypatch.setattr(ex, "_admin_sans_tty", faux_admin)

    uids_par_compte = {
        "mqtt-agent-bus": (3001, 3001),
        "mqtt-connecteur": (3002, 3002),
        "mqtt-agent-bus-inscription": (3003, 3003),
        "mosquitto": (3004, 3004),
    }
    appels_fchown: list[tuple[int, int, int]] = []
    appels_fchown_details: list[tuple[int, int]] = []

    def espion_fchown(fd: int, uid: int, gid: int) -> None:
        appels_fchown.append((fd, uid, gid))
        appels_fchown_details.append((uid, gid))

    params = ParametresZone(
        profil="linux",
        organisation="org-espion",
        zone="zone-espion",
        passerelle_nom="site-a",
        adresses_passerelle=("passerelle.exemple.org",),
        hote_connexion="passerelle.exemple.org:8883",
        port_passerelle=8883,
        port_zone=8885,
        avec_telephones=False,
        etc_dir=tmp_path / "etc",
        var_dir=tmp_path / "var",
        unites_dir=tmp_path / "unites",
        partage_dir=tmp_path / "run" / "partage",
        travail_dir=tmp_path / "travail",
        log_dir=tmp_path / "log",
        copies_hors_ligne=(tmp_path / "hors_ligne" / "copie-1", tmp_path / "hors_ligne" / "copie-2"),
    )
    executer_installation_zone(
        params,
        verifier_supports_hors_ligne=False,
        executer_interactif=lambda _args: 0,
        resoudre_compte=lambda nom: uids_par_compte[nom],
        fchown_fn=espion_fchown,
    )
    # Chaque compte de service (passerelle 3001, connecteur 3002, mosquitto 3004) a reçu des fichiers/dossiers via fchown
    assert (3001, 3001) in appels_fchown_details
    assert (3002, 3002) in appels_fchown_details
    assert (3004, 3004) in appels_fchown_details
    # Aucun fd négatif
    assert all(fd >= 0 for fd, _, _ in appels_fchown)


# --- Point B : marqueur avant rangement avant nouvelle base ---
@pytest.mark.parametrize("couper_a", ["marqueur", "rangement", "base"])
def test_point_b_arret_simule_apres_chaque_geste_restauration(tmp_path: Path, couper_a: str) -> None:
    from installateur.sauvegarde import restaurer_etat, sauvegarder_etat

    etc_dir = tmp_path / "etc"
    var_dir = tmp_path / "var"
    etc_dir.mkdir(mode=0o700)
    (var_dir / "passerelle").mkdir(parents=True)
    os.chmod(var_dir, 0o700)
    os.chmod(var_dir / "passerelle", 0o700)

    db = var_dir / "passerelle" / "passerelle.db"
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE vus (cle TEXT PRIMARY KEY)")
    c.execute("INSERT INTO vus VALUES ('ancien')")
    c.commit()
    c.close()
    os.chmod(db, 0o600)

    dest = tmp_path / "arch"
    dest.mkdir(mode=0o700)
    archive = sauvegarder_etat(etc_dir=etc_dir, var_dir=var_dir, destination=dest)

    # État courant différent
    c = sqlite3.connect(str(db))
    c.execute("INSERT INTO vus VALUES ('courant-plus-recent')")
    c.commit()
    c.close()

    class CoupureSimulee(RuntimeError):
        pass

    def hook_etape(etape: str, _marqueur: Path, _cible: Path) -> None:
        if etape == couper_a:
            raise CoupureSimulee(etape)

    with pytest.raises(CoupureSimulee):
        restaurer_etat(
            archive=archive,
            var_dir=var_dir,
            init="aucun",
            hook_etape=hook_etape,
        )

    marqueur = db.with_name(db.name + ".reprise_requise")
    # Invariant : soit l'ancienne base est encore intacte, soit le marqueur est déjà posé sur disque !
    if marqueur.is_file():
        assert True
    else:
        assert db.is_file()
        cc = sqlite3.connect(str(db))
        vus = {r[0] for r in cc.execute("SELECT cle FROM vus")}
        cc.close()
        assert "courant-plus-recent" in vus


# --- Point D : refus si venv-<version> existe déjà ---
def test_point_d_refus_si_version_venv_existe_deja(tmp_path: Path) -> None:
    from installateur.maj import ErreurMaj, mettre_a_jour

    venv_base = tmp_path / "opt"
    venv_base.mkdir(mode=0o700)
    v1 = venv_base / "venv-0.1.0"
    (v1 / "bin").mkdir(parents=True)
    (v1 / "bin" / "mqtt-agent-bus").write_text("#!/bin/sh\n", encoding="utf-8")
    (v1 / "bin" / "mqtt-agent-bus").chmod(0o755)
    (venv_base / "courant").symlink_to(v1)

    etc = tmp_path / "etc"
    (etc / "passerelle").mkdir(parents=True)
    os.chmod(etc, 0o700)
    os.chmod(etc / "passerelle", 0o700)
    var = tmp_path / "var"
    var.mkdir(mode=0o700)
    unites = tmp_path / "unites"
    unites.mkdir(mode=0o700)
    backups = tmp_path / "backups"
    backups.mkdir(mode=0o700)

    with pytest.raises(ErreurMaj, match="existe déjà|numéro de version"):
        mettre_a_jour(
            init="aucun",
            venv_base=venv_base,
            version_cible="0.1.0",
            preparer_venv_neuf=lambda _dst: None,
            etc_dir=etc,
            var_dir=var,
            unites_dir=unites,
            backups_dir=backups,
            roles=("passerelle",),
        )
