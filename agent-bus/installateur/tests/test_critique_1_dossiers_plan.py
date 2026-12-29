"""Essais critiques point 1 : dossiers explicites du plan, refus système et préservation de l'existant."""
from __future__ import annotations

import os
from pathlib import Path

import pytest


def _creer_fausse_linux(racine: Path) -> None:
    dossiers = [
        ("etc", 0o755),
        ("etc/systemd", 0o755),
        ("etc/systemd/system", 0o755),
        ("var", 0o755),
        ("var/lib", 0o755),
        ("var/lib/existant", 0o755),
        ("var/log", 0o755),
        ("opt", 0o755),
        ("run", 0o755),
    ]
    for rel, mode in dossiers:
        d = racine / rel
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, mode)
    os.chmod(racine, 0o755)

    fichiers = [
        ("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n", 0o644),
        ("etc/shadow", "root:*:19000:0:99999:7:::\n", 0o640),
        ("etc/systemd/system/ssh.service", "[Unit]\nDescription=OpenSSH\n", 0o644),
        ("var/lib/existant/temoin.txt", "ne-pas-toucher\n", 0o644),
    ]
    for rel, contenu, mode in fichiers:
        f = racine / rel
        f.write_text(contenu, encoding="utf-8")
        os.chmod(f, mode)


def _instantaner_existant(racine: Path) -> dict[str, tuple[str, int, int, int, bytes]]:
    etat: dict[str, tuple[str, int, int, int, bytes]] = {}
    st_r = racine.lstat()
    etat["."] = ("dir", st_r.st_mode & 0o7777, st_r.st_uid, st_r.st_gid, b"")
    for p in sorted(racine.rglob("*")):
        rel = str(p.relative_to(racine))
        st = p.lstat()
        if p.is_dir() and not p.is_symlink():
            etat[rel] = ("dir", st.st_mode & 0o7777, st.st_uid, st.st_gid, b"")
        else:
            etat[rel] = ("file", st.st_mode & 0o7777, st.st_uid, st.st_gid, p.read_bytes())
    return etat


def test_critique_1_refus_provisoire_racine_slash() -> None:
    from installateur.detection import ErreurParcours
    from installateur.lancement_complet import executer_lancement

    with pytest.raises(ErreurParcours, match="racine|provisoire|/") as exc_info:
        executer_lancement(
            profil_voulu="linux",
            init_voulu="systemd",
            racine=Path("/"),
            demander=lambda _q: pytest.fail("Aucune question ne doit être posée quand racine=/"),
        )
    assert exc_info.value.code == "racine_bloquee"


def test_critique_1_refus_dossiers_systeme_et_parents_existants(tmp_path: Path) -> None:
    from installateur.execution import ErreurParametre, ParametresZone, executer_installation_zone

    fausse = tmp_path / "fausse"
    fausse.mkdir()
    _creer_fausse_linux(fausse)
    usb = tmp_path / "usb"
    usb.mkdir()

    def base_params(**remplacements: object) -> ParametresZone:
        valeurs: dict[str, object] = {
            "profil": "linux",
            "organisation": "org-test",
            "zone": "zone-test",
            "passerelle_nom": "site-1",
            "adresses_passerelle": ("passerelle.exemple.org",),
            "hote_connexion": "passerelle.exemple.org:8883",
            "port_passerelle": 8883,
            "port_zone": 8885,
            "avec_telephones": False,
            "etc_dir": fausse / "etc/mqtt-agent-bus",
            "var_dir": fausse / "var/lib/mqtt-agent-bus",
            "unites_dir": fausse / "etc/systemd/system",
            "partage_dir": fausse / "var/lib/mqtt-agent-bus-partage",
            "travail_dir": fausse / "var/lib/mqtt-agent-bus/travail",
            "log_dir": fausse / "var/log/mqtt-agent-bus",
            "copies_hors_ligne": (usb / "c1", usb / "c2"),
        }
        valeurs.update(remplacements)
        return ParametresZone(**valeurs)  # type: ignore[arg-type]

    for mauvais in (
        {"etc_dir": Path("/")},
        {"etc_dir": Path("/etc")},
        {"var_dir": Path("/var")},
        {"unites_dir": Path("/etc")},
        {"partage_dir": Path("/run")},
        {"travail_dir": Path("/tmp")},
        {"etc_dir": fausse / "etc"},
        {"var_dir": fausse / "var"},
        {"etc_dir": fausse},
        {"unites_dir": fausse / "etc/systemd"},
    ):
        with pytest.raises(ErreurParametre):
            executer_installation_zone(
                base_params(**mauvais),
                verifier_supports_hors_ligne=False,
                executer_interactif=lambda _a: 0,
            )


def test_critique_1_plan_slash_dans_fausse_racine_preserve_existant(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from installateur import execution as ex
    from installateur.execution import ParametresZone, executer_installation_zone
    from installateur.lancement_complet import construire_plan
    from installateur.parcours import Profil, ReponseParcours

    fausse = tmp_path / "linux_root"
    fausse.mkdir()
    _creer_fausse_linux(fausse)
    avant = _instantaner_existant(fausse)

    usb1 = tmp_path / "usb1" / "org"
    usb2 = tmp_path / "usb2" / "org"
    usb1.parent.mkdir()
    usb2.parent.mkdir()

    rep = ReponseParcours(
        profil=Profil.LINUX,
        role="petite-zone",
        avec_telephones=False,
        mode_exposition="statique",
        hote_public="passerelle.exemple.org",
        mode_autorite="deux-supports",
        copies_hors_ligne=(usb1, usb2),
    )
    plan = construire_plan(rep, init="systemd", racine=Path("/"), prefixe_fs=fausse)
    assert plan.etc_dir == fausse / "etc/mqtt-agent-bus"
    assert plan.var_dir == fausse / "var/lib/mqtt-agent-bus"
    assert plan.unites_dir == fausse / "etc/systemd/system"
    assert plan.partage_dir == fausse / "var/lib/mqtt-agent-bus-partage"
    assert plan.travail_dir == fausse / "var/tmp/mqtt-agent-bus-travail"
    assert plan.etat_dir == fausse / "var/lib/mqtt-agent-bus-installateur"
    assert not plan.etat_dir.is_relative_to(plan.var_dir)
    assert not plan.travail_dir.is_relative_to(plan.var_dir)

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
    uids = {
        "mqtt-agent-bus": (3001, 3001),
        "mqtt-connecteur": (3002, 3002),
        "mqtt-agent-bus-inscription": (3003, 3003),
        "mosquitto": (3004, 3004),
    }

    params = ParametresZone(
        profil="linux",
        organisation="org-fausse",
        zone="zone-fausse",
        passerelle_nom="site-1",
        adresses_passerelle=("passerelle.exemple.org",),
        hote_connexion="passerelle.exemple.org:8883",
        port_passerelle=8883,
        port_zone=8885,
        avec_telephones=False,
        etc_dir=plan.etc_dir,
        var_dir=plan.var_dir,
        unites_dir=plan.unites_dir,
        partage_dir=plan.partage_dir,
        travail_dir=plan.travail_dir,
        log_dir=plan.log_dir,
        copies_hors_ligne=rep.copies_hors_ligne,
        binaire=plan.venv_dir / "bin" / "mqtt-agent-bus",
    )
    res = executer_installation_zone(
        params,
        verifier_supports_hors_ligne=False,
        executer_interactif=lambda _a: 0,
        resoudre_compte=lambda nom: uids[nom],
        fchown_fn=lambda _fd, _u, _g: None,
    )
    assert res.verifier_ok

    apres = _instantaner_existant(fausse)
    for rel, snap in avant.items():
        assert apres[rel] == snap, f"Existant modifié pour {rel} : avant={snap} après={apres[rel]}"
    assert (fausse / "etc/systemd/system/mqtt-agent-bus-passerelle.service").is_file()
    assert (fausse / "etc/systemd/system/ssh.service").read_text(encoding="utf-8") == "[Unit]\nDescription=OpenSSH\n"
