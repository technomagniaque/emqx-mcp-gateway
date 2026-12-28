"""Essais rouges/verts points 1, 2, 9 : zéro PTY/capture en prod, zéro valeur d'essai, zéro rmtree."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

RACINE_PKG = Path(__file__).resolve().parents[1]


def test_point_1_aucune_capture_de_phrase_ni_pty_dans_code_livre() -> None:
    """Le code livré (hors tests/) ne contient ni pty ni capture de phrase."""
    for py in RACINE_PKG.glob("*.py"):
        txt = py.read_text(encoding="utf-8")
        assert "openpty" not in txt, f"{py.name} utilise openpty"
        assert "capturer_phrase" not in txt, f"{py.name} capture une phrase"
        assert "import pty" not in txt, f"{py.name} importe pty"
        assert "os.write(" not in txt or py.name == "fs_sur.py", f"{py.name} écrit sur un descripteur brut"
        assert 'b"oui\\n"' not in txt, f"{py.name} répond lui-même aux confirmations"


def test_point_1_commande_interactive_herite_du_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    from installateur.execution import _admin_interactif_terminal

    vus: list[dict[str, object]] = []

    def faux_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        vus.append({"cmd": cmd, **kw})
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", faux_run)
    code = _admin_interactif_terminal(["verifier-copie", "/media/cle1"])
    assert code == 0
    assert len(vus) == 1
    appel = vus[0]
    assert appel.get("stdin") is None and appel.get("stdout") is None and appel.get("stderr") is None
    assert not appel.get("capture_output")


def test_point_2_aucune_valeur_essai_et_parametres_telephones_obligatoires(tmp_path: Path) -> None:
    from installateur.execution import ErreurParametre, ParametresZone, construire_commandes_telephone

    txt_exec = (RACINE_PKG / "execution.py").read_text(encoding="utf-8")
    for valeur_essai in ("org.exemple", "tel-demo", '"0" * 64', "0" * 64):
        assert valeur_essai not in txt_exec, f"Valeur d'essai trouvée dans execution.py : {valeur_essai}"

    # Paramètres téléphone manquants -> refus clair expliquant quoi fournir
    params_incomplets = ParametresZone(
        profil="linux",
        organisation="org-a",
        zone="zone-a",
        passerelle_nom="site-a",
        adresses_passerelle=("passerelle.exemple.org",),
        hote_connexion="passerelle.exemple.org:8883",
        port_passerelle=8883,
        port_zone=8885,
        avec_telephones=True,
        etc_dir=tmp_path / "etc",
        var_dir=tmp_path / "var",
        unites_dir=tmp_path / "unites",
        partage_dir=tmp_path / "run" / "partage",
        travail_dir=tmp_path / "travail",
        log_dir=tmp_path / "log",
        copies_hors_ligne=(tmp_path / "hors_ligne" / "copie-1", tmp_path / "hors_ligne" / "copie-2"),
    )
    with pytest.raises(ErreurParametre, match="racines|application|machine"):
        construire_commandes_telephone(params_incomplets, partage_doc=tmp_path / "doc.json")


def test_point_9_deplacer_arbre_propre_ne_supprime_jamais_existant(tmp_path: Path) -> None:
    from installateur.execution import _deplacer_arbre_propre

    src = tmp_path / "src"
    src.mkdir(mode=0o700)
    (src / "nouveau.txt").write_text("NEUF", encoding="utf-8")

    dst = tmp_path / "dst"
    dst.mkdir(mode=0o700)
    (dst / "ancien.txt").write_text("GARDER", encoding="utf-8")

    _deplacer_arbre_propre(src, dst)
    assert (dst / "nouveau.txt").read_text(encoding="utf-8") == "NEUF"
    archives = list(tmp_path.glob("dst.avant-*"))
    assert len(archives) == 1
    assert (archives[0] / "ancien.txt").read_text(encoding="utf-8") == "GARDER"
