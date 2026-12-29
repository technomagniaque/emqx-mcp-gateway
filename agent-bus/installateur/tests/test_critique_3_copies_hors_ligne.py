"""Essai critique point 3 : les copies hors ligne de la question 4 sont utilisées telles quelles."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest


def test_critique_3_copies_q4_dans_plan_et_passees_a_admin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from installateur import detection as det
    from installateur import execution as ex
    from installateur.__main__ import main
    from installateur.lancement_complet import construire_plan, formater_plan
    from installateur.parcours import Profil, ReponseParcours

    monkeypatch.setattr(det, "RACINES_SYSTEME", tuple(r for r in det.RACINES_SYSTEME if r != Path("/tmp")))

    racine = tmp_path / "machine"
    racine.mkdir()
    c1 = tmp_path / "cle_usb_1" / "org"
    c2 = tmp_path / "cle_usb_2" / "org"
    c1.parent.mkdir()
    c2.parent.mkdir()

    rep = ReponseParcours(
        profil=Profil.LINUX,
        role="petite-zone",
        avec_telephones=False,
        mode_exposition="statique",
        hote_public="passerelle.exemple.org",
        mode_autorite="deux-supports",
        copies_hors_ligne=(c1, c2),
    )
    plan = construire_plan(rep, init="aucun", racine=racine)
    assert getattr(plan, "copies_hors_ligne", None) == (c1, c2)
    plan_txt = "\n".join(formater_plan(plan))
    assert str(c1) in plan_txt and str(c2) in plan_txt

    # Changer une copie hors ligne doit changer l'empreinte du plan
    c2_bis = tmp_path / "cle_usb_3" / "org"
    rep_bis = ReponseParcours(
        profil=Profil.LINUX,
        role="petite-zone",
        avec_telephones=False,
        mode_exposition="statique",
        hote_public="passerelle.exemple.org",
        mode_autorite="deux-supports",
        copies_hors_ligne=(c1, c2_bis),
    )
    assert construire_plan(rep_bis, init="aucun", racine=racine).empreinte != plan.empreinte

    cmds_interactives: list[list[str]] = []

    def faux_admin_sans_tty(args: list[str]) -> tuple[int, str]:
        if args[0] == "creer-zone":
            d = Path(args[args.index("--dossier") + 1])
            d.mkdir(parents=True, exist_ok=True)
            (d / "confiance.json").write_text("{}", encoding="utf-8")
        elif args[0] == "preparer":
            sortie = Path(args[args.index("--sortie") + 1])
            if args[1] == "passerelle":
                for sub, nom_f in (("passerelle", "passerelle.json"), ("mosquitto", "mosquitto.conf")):
                    (sortie / sub).mkdir(parents=True, exist_ok=True)
                    (sortie / sub / nom_f).write_text("{}", encoding="utf-8")
            elif args[1] == "serveur-de-zone":
                (sortie / "mosquitto").mkdir(parents=True, exist_ok=True)
                (sortie / "mosquitto" / "mosquitto.conf").write_text("", encoding="utf-8")
            elif args[1] == "connecteur":
                (sortie / "connecteur").mkdir(parents=True, exist_ok=True)
                (sortie / "connecteur" / "connecteur.json").write_text("{}", encoding="utf-8")
        return 0, ""

    monkeypatch.setattr(ex, "_admin_sans_tty", faux_admin_sans_tty)

    def fake_interactif(args: list[str]) -> int:
        cmds_interactives.append(args)
        return 0

    def fake_install_zone(params: ex.ParametresZone, **kw: object) -> ex.ResultatInstallation:
        uid = 1000
        return ex.executer_installation_zone(
            params,
            verifier_supports_hors_ligne=kw.get("verifier_supports_hors_ligne", True),  # type: ignore[arg-type]
            dev_fn=kw.get("dev_fn"),  # type: ignore[arg-type]
            executer_interactif=fake_interactif,
            resoudre_compte=lambda _n: (uid, uid),
            resoudre_groupe=lambda _g: uid,
            fchown_fn=lambda _fd, _u, _g: None,
        )

    def faux_venv(venv_dir: Path, _src: Path, **_kw: object) -> Path:
        (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
        b = venv_dir / "bin" / "mqtt-agent-bus"
        b.write_text("#!/bin/sh\n", encoding="utf-8")
        b.chmod(0o755)
        return b

    affichages: list[str] = []
    reponses = iter(["1", "2", "3", f"{c1},{c2}", "oui", "oui"])
    code = main(
        ["--profil", "linux", "--init", "aucun", "--racine", str(racine)],
        demander=lambda _: next(reponses),
        afficher=affichages.append,
        executer_systeme=lambda c: subprocess.CompletedProcess(c, 0, "", ""),
        installer_zone_fn=fake_install_zone,
        preparer_venv_fn=faux_venv,
        dev_fn=lambda p: 101 if "cle_usb_1" in str(p) else 202,
    )
    assert code == 0, "\n".join(affichages)
    assert not (racine / "travail").exists()

    creer_org = next(c for c in cmds_interactives if c[0] == "creer-organisation")
    assert creer_org[creer_org.index("--dossier") + 1] == str(c1)
    assert creer_org[creer_org.index("--copie") + 1] == str(c2)
    assert not (racine / "travail" / "hors_ligne").exists()


def test_critique_3_vps_poste_hors_ligne_ne_cree_pas_ac_sur_serveur(tmp_path: Path) -> None:
    from installateur.__main__ import main

    affichages: list[str] = []

    def faux_venv(venv_dir: Path, _src: Path, **_kw: object) -> Path:
        (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
        b = venv_dir / "bin" / "mqtt-agent-bus"
        b.write_text("#!/bin/sh\n", encoding="utf-8")
        b.chmod(0o755)
        return b

    reponses = iter(["2", "2", "vps.exemple.org", "1", "oui"])
    code = main(
        ["--profil", "vps", "--init", "aucun", "--racine", str(tmp_path)],
        demander=lambda _: next(reponses),
        afficher=affichages.append,
        executer_systeme=lambda c: subprocess.CompletedProcess(c, 0, "", ""),
        preparer_venv_fn=faux_venv,
    )
    assert code != 0
    assert not (tmp_path / "travail" / "hors_ligne").exists()
    assert any("hors ligne" in m.lower() or "ordinateur sûr" in m.lower() for m in affichages)
