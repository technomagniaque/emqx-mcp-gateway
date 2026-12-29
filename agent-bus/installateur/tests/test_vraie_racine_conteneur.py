"""Essai vraie racine (« / » en root) dans un conteneur Podman jetable et garde de sécurité."""
from __future__ import annotations

import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

from installateur.tests.pilote_pty import _MOT_RE, _attacher_tty


def test_refus_racine_exige_variable_et_conteneur(monkeypatch: pytest.MonkeyPatch) -> None:
    from installateur import lancement_complet as lc
    from installateur.detection import ErreurParcours

    # 1. Variable posée HORS conteneur -> toujours refusé
    monkeypatch.setenv("MQTT_AGENT_BUS_ESSAI_RACINE_CONTENEUR", "1")
    monkeypatch.setattr(lc, "_dans_conteneur", lambda: False)
    with pytest.raises(ErreurParcours) as exc1:
        lc.executer_lancement(
            profil_voulu="linux",
            init_voulu="aucun",
            racine=Path("/"),
            mode_plan=True,
            demander=lambda _q: pytest.fail("Refus attendu hors conteneur"),
        )
    assert exc1.value.code == "racine_bloquee"

    # 2. Dans un conteneur SANS variable -> toujours refusé
    monkeypatch.delenv("MQTT_AGENT_BUS_ESSAI_RACINE_CONTENEUR", raising=False)
    monkeypatch.setattr(lc, "_dans_conteneur", lambda: True)
    with pytest.raises(ErreurParcours) as exc2:
        lc.executer_lancement(
            profil_voulu="linux",
            init_voulu="aucun",
            racine=Path("/"),
            mode_plan=True,
            demander=lambda _q: pytest.fail("Refus attendu sans variable"),
        )
    assert exc2.value.code == "racine_bloquee"

    # 3. Variable ET conteneur -> autorisé pour --plan (rien exécuté)
    monkeypatch.setenv("MQTT_AGENT_BUS_ESSAI_RACINE_CONTENEUR", "1")
    affichages: list[str] = []
    reps = iter(["1", "2", "3", "/media/usb1/org,/media/usb2/org"])
    code = lc.executer_lancement(
        profil_voulu="linux",
        init_voulu="aucun",
        racine=Path("/"),
        mode_plan=True,
        demander=lambda _: next(reps),
        afficher=affichages.append,
        dev_fn=lambda p: 1 if "usb1" in str(p) else 2,
    )
    assert code == 0
    assert "/etc/mqtt-agent-bus" in "\n".join(affichages)


def _conduire_lancement_en_pty(code_python: str, *, delai: float = 120.0) -> tuple[int, str]:
    maitre, esclave = pty.openpty()
    env = {**os.environ, "TERM": "dumb", "PYTHONUNBUFFERED": "1"}
    proc = subprocess.Popen(
        [sys.executable, "-c", code_python],
        stdin=esclave,
        stdout=esclave,
        stderr=esclave,
        env=env,
        close_fds=True,
        preexec_fn=lambda: _attacher_tty(esclave),
    )
    os.close(esclave)
    tampon = ""
    deja = 0
    phrases: dict[str, str] = {}
    derniere_capture: str | None = None
    attente_conf = False
    debut_mots = 0
    q_idx = 0
    reponses_q = [
        ("Choix [1-3", "1\n"),
        ("android", "2\n"),
        ("Adresse publique", "passerelle.exemple.org\n"),
        ("2 copies", "/mnt/copie1/org,/mnt/copie2/org\n"),
    ]
    fin = time.monotonic() + delai
    try:
        while True:
            if time.monotonic() > fin:
                proc.kill()
                raise TimeoutError(f"Délai dépassé dans le PTY :\n{tampon}")
            if select.select([maitre], [], [], 0.1)[0]:
                try:
                    bloc = os.read(maitre, 4096)
                except OSError:
                    bloc = b""
                if bloc:
                    tampon += bloc.decode("utf-8", "replace")
                    nouvelle = tampon[deja:]
                    segment_mots = tampon[debut_mots:]

                    if q_idx < len(reponses_q) and reponses_q[q_idx][0].lower() in nouvelle.lower():
                        os.write(maitre, reponses_q[q_idx][1].encode("utf-8"))
                        q_idx += 1
                        deja = len(tampon)
                        continue
                    if "Tapez « oui » pour lancer ces opérations" in nouvelle:
                        os.write(maitre, b"oui\n")
                        deja = len(tampon)
                        debut_mots = len(tampon)
                        continue
                    if "appuyez sur Entr" in nouvelle and not attente_conf:
                        mots = {int(n): m for n, m in _MOT_RE.findall(segment_mots)}
                        if len(mots) == 8:
                            derniere_capture = "-".join(mots[i] for i in range(1, 9))
                            if "organisation" not in phrases:
                                phrases["organisation"] = derniere_capture
                            else:
                                phrases["secours"] = derniere_capture
                            os.write(maitre, b"\n")
                            attente_conf = True
                            deja = len(tampon)
                            continue
                    if attente_conf and "mots de votre papier" in nouvelle and derniere_capture:
                        os.write(maitre, (derniere_capture + "\n").encode("utf-8"))
                        attente_conf = False
                        deja = len(tampon)
                        debut_mots = len(tampon)
                        continue
                    if "Tapez « oui »" in nouvelle or "Tapez «\xa0oui\xa0»" in nouvelle:
                        os.write(maitre, b"oui\n")
                        deja = len(tampon)
                        continue
                    if "Phrase " in nouvelle and ":" in nouvelle.split("Phrase ", 1)[1]:
                        suite = nouvelle.split("Phrase ", 1)[1]
                        rep = phrases.get("secours") if "secours" in suite.lower() else phrases.get("organisation")
                        if rep:
                            os.write(maitre, (rep + "\n").encode("utf-8"))
                            deja = len(tampon)
                            continue
            if proc.poll() is not None:
                while select.select([maitre], [], [], 0.05)[0]:
                    try:
                        bloc = os.read(maitre, 4096)
                    except OSError:
                        break
                    if not bloc:
                        break
                    tampon += bloc.decode("utf-8", "replace")
                break
    finally:
        try:
            os.close(maitre)
        except OSError:
            pass
    return proc.wait(), tampon


@pytest.mark.long
@pytest.mark.vraie_racine
def test_vraie_racine_dans_conteneur_root() -> None:
    from installateur.lancement_complet import _dans_conteneur

    if os.geteuid() != 0 or not _dans_conteneur() or os.environ.get("MQTT_AGENT_BUS_ESSAI_RACINE_CONTENEUR") != "1":
        pytest.skip("Nécessite root dans un conteneur jetable avec MQTT_AGENT_BUS_ESSAI_RACINE_CONTENEUR=1")
    c1, c2 = Path("/mnt/copie1"), Path("/mnt/copie2")
    if not (c1.is_dir() and c2.is_dir()) or c1.stat().st_dev == c2.stat().st_dev:
        pytest.skip("Nécessite deux dossiers tmpfs distincts montés sur /mnt/copie1 et /mnt/copie2")

    script = (
        "import os, stat, sys\n"
        "from pathlib import Path\n"
        "from installateur.lancement_complet import executer_lancement\n"
        "def venv_conteneur(venv_dir: Path, source_dir: Path, **_kw) -> Path:\n"
        "    bdir = venv_dir / 'bin'\n"
        "    bdir.mkdir(parents=True, exist_ok=True)\n"
        "    b = bdir / 'mqtt-agent-bus'\n"
        "    b.write_text('#!/bin/sh\\nexec env PYTHONPATH=/w/src python3 -m mqtt_agent_bus \"$@\"\\n', encoding='utf-8')\n"
        "    b.chmod(0o755)\n"
        "    return b\n"
        "sys.exit(executer_lancement(profil_voulu='linux', init_voulu='aucun', racine=Path('/'), preparer_venv_fn=venv_conteneur))\n"
    )
    code, sortie = _conduire_lancement_en_pty(script, delai=120.0)
    assert code == 0, f"Échec installation sur « / » (code {code}) :\n{sortie}"
    assert (c1 / "org" / "secours").is_dir()
    assert (c2 / "org" / "secours").is_dir()
    assert not Path("/var/tmp/mqtt-agent-bus-travail").exists()
    assert not Path("/var/lib/mqtt-agent-bus/etat").exists()
    assert not Path("/var/lib/mqtt-agent-bus/travail").exists()
