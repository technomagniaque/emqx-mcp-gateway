"""Essai critique point 4 : noms figés avant le premier geste et sous-étapes d'installation."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest


def test_critique_4_noms_figes_avant_premier_geste_et_reprise_sous_etapes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from installateur import detection as det
    from installateur import execution as ex
    from installateur.__main__ import main

    monkeypatch.setattr(det, "RACINES_SYSTEME", tuple(r for r in det.RACINES_SYSTEME if r != Path("/tmp")))

    racine = tmp_path / "machine"
    racine.mkdir()
    c1 = tmp_path / "cle_1" / "org"
    c2 = tmp_path / "cle_2" / "org"
    c1.parent.mkdir()
    c2.parent.mkdir()

    # 1. Coupure dès la création des comptes : les noms choisis doivent déjà être dans etapes.json
    def sys_coupe_comptes(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, "", "coupure comptes")

    rep_0 = iter(["1", "2", "3", f"{c1},{c2}", "oui"])
    code_0 = main(
        ["--profil", "linux", "--init", "aucun", "--racine", str(racine)],
        demander=lambda _: next(rep_0),
        afficher=lambda _m: None,
        executer_systeme=sys_coupe_comptes,
        dev_fn=lambda p: 1 if "cle_1" in str(p) else 2,
    )
    assert code_0 != 0
    etat_0 = json.loads((racine / "etat" / "etapes.json").read_text(encoding="utf-8"))
    noms_0 = etat_0.get("noms")
    assert isinstance(noms_0, dict)
    assert noms_0.get("organisation") and noms_0.get("zone") and noms_0.get("passerelle_nom")

    # 2. Coupure au milieu d'installation (juste après install_organisation)
    appels_sans_tty: list[list[str]] = []
    appels_interactif: list[list[str]] = []

    def faux_admin_sans_tty(args: list[str]) -> tuple[int, str]:
        appels_sans_tty.append(args)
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
    monkeypatch.setattr(ex, "resoudre_compte_reel", lambda _n: (1000, 1000))
    monkeypatch.setattr(ex, "fchown_reel", lambda _fd, _u, _g: None)

    deja_coupe_certifier = {"fait": False}

    def faux_interactif(args: list[str]) -> int:
        appels_interactif.append(args)
        if args[0] == "certifier" and not deja_coupe_certifier["fait"]:
            deja_coupe_certifier["fait"] = True
            return 1
        return 0

    monkeypatch.setattr(ex, "_admin_interactif_terminal", faux_interactif)

    def faux_venv(venv_dir: Path, _src: Path, **_kw: object) -> Path:
        (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
        b = venv_dir / "bin" / "mqtt-agent-bus"
        b.write_text("#!/bin/sh\n", encoding="utf-8")
        b.chmod(0o755)
        return b

    rep_1 = iter(["1", "2", "3", f"{c1},{c2}", "oui"])
    code_1 = main(
        ["--profil", "linux", "--init", "aucun", "--racine", str(racine)],
        demander=lambda _: next(rep_1),
        afficher=lambda _m: None,
        executer_systeme=lambda c: subprocess.CompletedProcess(c, 0, "", ""),
        preparer_venv_fn=faux_venv,
        dev_fn=lambda p: 1 if "cle_1" in str(p) else 2,
    )
    assert code_1 != 0

    etat_1 = json.loads((racine / "etat" / "etapes.json").read_text(encoding="utf-8"))
    assert etat_1["noms"] == noms_0
    assert "install_organisation" in etat_1["fait"]
    assert "install_identites" not in etat_1["fait"]

    # 3. Reprise : même noms, et creer-organisation / creer-zone ne sont PLUS appelés
    nb_i_avant = len(appels_interactif)
    nb_s_avant = len(appels_sans_tty)
    affichages: list[str] = []
    rep_2 = iter(["1", "2", "3", f"{c1},{c2}", "oui", "oui"])
    code_2 = main(
        ["--profil", "linux", "--init", "aucun", "--racine", str(racine)],
        demander=lambda _: next(rep_2),
        afficher=affichages.append,
        executer_systeme=lambda c: subprocess.CompletedProcess(c, 0, "", ""),
        preparer_venv_fn=faux_venv,
        dev_fn=lambda p: 1 if "cle_1" in str(p) else 2,
    )
    assert code_2 == 0, "\n".join(affichages)
    assert not (racine / "travail").exists()
    nouveaux_i = appels_interactif[nb_i_avant:]
    nouveaux_s = appels_sans_tty[nb_s_avant:]
    assert not any(c[0] == "creer-organisation" for c in nouveaux_i)
    assert not any(c[0] == "verifier-copie" for c in nouveaux_i)
    assert not any(c[0] == "creer-zone" for c in nouveaux_s)
    assert any(c[0] == "certifier" for c in nouveaux_i)
