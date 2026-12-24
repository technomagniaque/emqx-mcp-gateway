"""File de sortie durable : un message marqué comme vu est toujours dans la file, et l'inverse, même après un arrêt brutal."""
import os
import signal
import stat
from dataclasses import replace
from datetime import timedelta

import pytest

from mqtt_agent_bus.federation import etat as et
from mqtt_agent_bus.federation.etat import Etat
from test_federation import MAINTENANT, cas, code_de, verifier

VERS_B, VERS_C = "federation/v1/descente/connecteur-b", "federation/v1/descente/connecteur-c"


@pytest.fixture
def message():
    c = cas("transit_un_saut")
    return verifier(c["enveloppe"], c).message


def autre(message, n):
    return replace(message, id=f"{message.id}-{n}")


def file(etat, quand=MAINTENANT):
    return [(s.sujet, s.texte) for s in etat.a_envoyer(quand)]


def test_la_file_survit_au_redemarrage_et_se_vide_dans_l_ordre(tmp_path, message):
    etat = Etat(tmp_path / "etat.sqlite")
    etat.marquer(message, MAINTENANT, [(VERS_B, "un"), (VERS_C, "deux")])
    etat.marquer(autre(message, 2), MAINTENANT, [(VERS_B, "trois")])
    etat.fermer()
    etat = Etat(tmp_path / "etat.sqlite")
    assert file(etat) == [(VERS_B, "un"), (VERS_C, "deux"), (VERS_B, "trois")]
    etat.envoye(etat.a_envoyer(MAINTENANT)[1].numero)
    assert file(etat) == [(VERS_B, "un"), (VERS_B, "trois")]


def test_lecture_par_morceaux_sans_attendre_les_accuses(message):
    etat = Etat(":memory:")
    etat.marquer(message, MAINTENANT, [(VERS_B, str(n)) for n in range(5)])
    premiers = etat.a_envoyer(MAINTENANT, 2)
    assert [s.texte for s in premiers] == ["0", "1"]
    assert [s.texte for s in etat.a_envoyer(MAINTENANT, 2, premiers[-1].numero)] == ["2", "3"]


def test_un_rejeu_n_ajoute_rien(message):
    etat = Etat(":memory:")
    etat.marquer(message, MAINTENANT, [(VERS_B, "un")])
    assert code_de(lambda: etat.marquer(message, MAINTENANT, [(VERS_B, "encore")])) == "rejeu"
    assert file(etat) == [(VERS_B, "un")]


def test_un_message_expire_ne_part_plus(message):
    etat = Etat(":memory:")
    etat.marquer(message, MAINTENANT, [(VERS_B, "un")])
    assert file(etat, message.expire) == [(VERS_B, "un")]
    assert file(etat, message.expire + timedelta(seconds=1)) == []


def test_un_accuse_en_retard_n_efface_pas_un_autre_message(message):
    etat = Etat(":memory:")
    etat.marquer(message, MAINTENANT, [(VERS_B, "un")])
    ancien = etat.a_envoyer(MAINTENANT)[0].numero
    etat.envoye(ancien)
    etat.marquer(autre(message, 2), MAINTENANT, [(VERS_B, "deux")])
    etat.envoye(ancien)
    assert file(etat) == [(VERS_B, "deux")]


@pytest.mark.parametrize("borne, valeur, texte", [("MAX_FILE", 2, "x"), ("MAX_FILE_OCTETS", 8, "éé")])
def test_file_pleine_refusee_sans_marquer_ni_gener_les_autres(monkeypatch, message, borne, valeur, texte):
    monkeypatch.setattr(et, borne, valeur)
    etat = Etat(":memory:")
    for n in range(2):
        etat.marquer(autre(message, n), MAINTENANT, [(VERS_B, texte)])
    assert code_de(lambda: etat.marquer(message, MAINTENANT, [(VERS_C, texte), (VERS_B, texte)])) == "file_pleine"
    assert len(file(etat)) == 2                                      # tout ou rien : VERS_C n'a rien reçu non plus
    etat.marquer(autre(message, 3), MAINTENANT, [(VERS_C, texte)])   # un membre lent ne bloque que lui-même
    etat.envoye(etat.a_envoyer(MAINTENANT)[0].numero)
    etat.marquer(message, MAINTENANT, [(VERS_B, texte)])             # non marqué, il peut donc être représenté


def test_les_messages_expires_liberent_la_file(monkeypatch, message):
    monkeypatch.setattr(et, "MAX_FILE", 1)
    etat = Etat(":memory:")
    etat.marquer(message, MAINTENANT, [(VERS_B, "un")])
    apres = message.expire + timedelta(seconds=1)
    etat.marquer(autre(message, 2), apres, [(VERS_B, "deux")])


@pytest.mark.parametrize("etape", ["BEGIN", "INSERT OR IGNORE INTO vus", "INSERT INTO sortie", "COMMIT", None])
def test_arret_brutal(tmp_path, message, etape):
    """Tué par SIGKILL juste avant chaque écriture, puis juste après la dernière (``None``)."""
    base = tmp_path / "etat.sqlite"
    Etat(base).fermer()
    enfant = os.fork()
    if not enfant:
        try:
            etat = Etat(base)
            if etape:
                etat._base.set_trace_callback(lambda sql: sql.startswith(etape) and os.kill(os.getpid(), signal.SIGKILL))
            etat.marquer(message, MAINTENANT, [(VERS_B, "un"), (VERS_C, "deux")])
            if etape is None:
                os.kill(os.getpid(), signal.SIGKILL)
        finally:
            os._exit(1)                                              # l'étape n'a pas été atteinte
    assert os.waitstatus_to_exitcode(os.waitpid(enfant, 0)[1]) == -signal.SIGKILL
    etat = Etat(base)
    attendu = [(VERS_B, "un"), (VERS_C, "deux")]
    if etape is None:
        assert file(etat) == attendu
        assert code_de(lambda: etat.marquer(message, MAINTENANT, attendu)) == "rejeu"
    else:
        assert file(etat) == []
        etat.marquer(message, MAINTENANT, attendu)                   # renvoyé par le déposant : ni perdu, ni vu comme un rejeu
    assert file(etat) == attendu


def test_ecriture_durable_et_fichiers_prives(tmp_path, message):
    etat = Etat(tmp_path / "etat.sqlite")
    etat.marquer(message, MAINTENANT, [(VERS_B, "un")])
    assert etat._base.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    assert etat._base.execute("PRAGMA synchronous").fetchone() == (2,)      # FULL
    fichiers = sorted(tmp_path.iterdir())
    assert len(fichiers) == 3 and {stat.S_IMODE(f.stat().st_mode) for f in fichiers} == {0o600}


def test_sauvegarde_pendant_le_service(tmp_path, message):
    etat, copie = Etat(tmp_path / "etat.sqlite"), tmp_path / "copie.sqlite"
    etat.marquer(message, MAINTENANT, [(VERS_B, "un")])
    etat.sauvegarder(copie)
    assert stat.S_IMODE(copie.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        etat.sauvegarder(copie)                                      # n'écrase jamais une sauvegarde
    relu = Etat(copie)
    assert file(relu) == [(VERS_B, "un")]
    assert code_de(lambda: relu.marquer(message, MAINTENANT)) == "rejeu"
