"""Outil d'administration : ce qu'il écrit passe les mêmes contrôles que ceux des services, et rien n'est jamais écrasé."""
from __future__ import annotations

import os
import pty
import re
import select
import sys
import time
from types import SimpleNamespace

import pytest

from mqtt_agent_bus.__main__ import main
from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation.erreurs import ErreurFederation

MOTS = ["baki", "dofu", "jela", "mino", "pure", "tabu", "vobe", "luda"]
PHRASE = "-".join(MOTS)
FICHIERS = sorted(f"{a}.{x}" for a in ad.AUTORITES for x in ("crt", "cle"))


def code(action):
    with pytest.raises(ErreurFederation) as refus:
        action()
    return refus.value.code


@pytest.fixture
def deux(tmp_path):
    for x in ("un", "deux"):
        (tmp_path / x).mkdir()
    return [tmp_path / "un" / "org", tmp_path / "deux" / "org"]


def contenu(d):
    return {p.name: p.read_bytes() for p in (d / "ac").iterdir()}


def test_trois_autorites_distinctes_en_deux_copies(deux):
    ad.creer_organisation(deux, "organisation-a", PHRASE)
    assert contenu(deux[0]) == contenu(deux[1]) and sorted(contenu(deux[0])) == FICHIERS
    for d in deux:
        assert {p.stat().st_mode & 0o777 for p in (d, d / "ac")} == {0o700}
        assert {p.stat().st_mode & 0o777 for p in (d / "ac").iterdir()} == {0o600}
        assert [p.name for p in d.parent.iterdir()] == ["org"]                                        # aucun dossier d'attente
    lues = [ad.ouvrir_autorite(deux[1], a, PHRASE) for a in ad.AUTORITES]
    assert len({c.public_key().public_numbers() for c, _ in lues}) == len({c.subject for c, _ in lues}) == 3
    assert code(lambda: ad.ouvrir_autorite(deux[0], "organisation", PHRASE.replace("baki", "baka"))) == "phrase_fausse"


def test_rien_n_est_ecrase(deux, tmp_path):
    ad.creer_organisation(deux, "organisation-a", PHRASE)
    avant = contenu(deux[0])
    (tmp_path / "vide").mkdir()
    os.symlink(tmp_path / "ailleurs", tmp_path / "lien")
    for deja in (deux[0], tmp_path / "vide", tmp_path / "lien"):
        for ordre in ([deja, tmp_path / "neuf"], [tmp_path / "neuf", deja]):
            assert code(lambda ordre=ordre: ad.creer_organisation(ordre, "organisation-a", PHRASE)) == "deja_present"
    assert contenu(deux[0]) == avant and not (tmp_path / "neuf").exists()


def test_refus_avant_toute_ecriture(deux, tmp_path):
    assert code(lambda: ad.creer_organisation(deux, "Organisation A", PHRASE)) == "champ_invalide"
    assert code(lambda: ad.creer_organisation([deux[0], deux[0]], "organisation-a", PHRASE)) == "meme_dossier"
    assert code(lambda: ad.creer_organisation([deux[0], tmp_path / "absent" / "org"], "organisation-a", PHRASE)) == "ecriture_impossible"
    assert not any(d.exists() or list(d.parent.iterdir()) for d in deux)


@pytest.mark.parametrize("rang", [1, 6, 7, 12])
def test_disque_plein_aucune_copie_ne_reste(deux, monkeypatch, rang):
    vrai, vus = ad._ecrire, []

    def panne(chemin, texte):
        vus.append(chemin)
        if len(vus) == rang:
            raise OSError(28, "plus de place")
        vrai(chemin, texte)
    monkeypatch.setattr(ad, "_ecrire", panne)
    assert code(lambda: ad.creer_organisation(deux, "organisation-a", PHRASE)) == "ecriture_impossible"
    assert not any(list(d.parent.iterdir()) for d in deux)


def test_copie_abimee_vue_avant_de_finir(deux, monkeypatch):
    vrai = ad._ecrire
    monkeypatch.setattr(ad, "_ecrire", lambda c, t: vrai(c, t[:-9] + "00000000}" if "deux" in str(c) and c.name == "appareils-2.cle" else t))
    assert code(lambda: ad.creer_organisation(deux, "organisation-a", PHRASE)) in ("json_invalide", "phrase_fausse", "champ_invalide")
    assert not any(list(d.parent.iterdir()) for d in deux)


def test_seconde_mise_en_place_ratee_la_premiere_est_reprise(deux, monkeypatch):
    vrai = os.rename

    def rename(a, b):
        if b == deux[1]:
            raise OSError(5, "erreur d'entrée-sortie")
        vrai(a, b)
    monkeypatch.setattr(ad.os, "rename", rename)
    assert code(lambda: ad.creer_organisation(deux, "organisation-a", PHRASE)) == "ecriture_impossible"
    assert not any(list(d.parent.iterdir()) for d in deux)


@pytest.fixture
def terminal(monkeypatch):
    class Terminal:
        reponses, entree, sortie = [], True, True
    t = Terminal()
    monkeypatch.setattr(ad, "sys", SimpleNamespace(stdin=SimpleNamespace(isatty=lambda: t.entree), stdout=SimpleNamespace(isatty=lambda: t.sortie)))
    monkeypatch.setattr("builtins.input", lambda invite: "")
    monkeypatch.setattr(ad.getpass, "getpass", lambda invite: t.reponses.pop(0))
    monkeypatch.setattr(ph, "tirer", lambda: list(MOTS))
    return t


def test_ligne_de_commande(deux, terminal, capsys):
    ligne = ["admin", "creer-organisation", "--nom", "organisation-a", "--dossier", str(deux[0]), "--copie", str(deux[1])]
    for terminal.entree, terminal.sortie in ((False, True), (True, False)):
        assert main(ligne) == 78
        dit = capsys.readouterr()
        assert "terminal_requis" in dit.err and "baki" not in dit.out                                 # rien de montré à un tube
    terminal.entree = terminal.sortie = True
    terminal.reponses = [PHRASE.replace("baki", "bako"), "baki", PHRASE.replace("jela", "jexa")]
    assert main(ligne) == 78 and not deux[0].exists()
    apres = capsys.readouterr().out.split(ad.EFFACER)[1]
    assert "mot n° 3" in apres and not any(m in apres for m in [*MOTS, "bako", "jexa"])
    terminal.reponses = [PHRASE.replace("baki", "bako"), " ".join(MOTS).upper()]
    assert main(ligne) == 0
    avant, apres = capsys.readouterr().out.split(ad.EFFACER)
    assert all(f"{n}.  {m}" in avant for n, m in enumerate(MOTS, 1)) and not any(m in apres for m in MOTS)
    assert "même support" in apres
    assert main(ligne) == 78 and "baki" not in capsys.readouterr().out                                # déjà là : aucune phrase montrée


def test_dans_un_vrai_terminal(deux):
    """Du début à la fin, comme une personne : les mots se lisent à l'écran, et ce qui est tapé ne s'y voit pas."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-m", "mqtt_agent_bus", "admin", "creer-organisation", "--nom", "organisation-a",
                                  "--dossier", str(deux[0]), "--copie", str(deux[1])])
    vu = ""

    def jusqu_a(texte):
        nonlocal vu
        fin = time.monotonic() + 60
        while texte not in vu:
            assert time.monotonic() < fin and select.select([fd], [], [], 60)[0], vu
            vu += os.read(fd, 4096).decode()
    jusqu_a("Entrée")
    mots = re.findall(r"\d\.  ([a-z]{4})", vu)
    assert len(mots) == ph.MOTS
    vu = ""
    os.write(fd, b"\n")
    jusqu_a("rien ne s'affiche")
    os.write(fd, " ".join(mots).encode() + b"\n")
    jusqu_a("papier à part")
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
    assert " ".join(mots) not in vu
    ad.ouvrir_autorite(deux[1], "organisation", "-".join(mots))
