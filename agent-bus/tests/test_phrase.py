"""Phrase de papier et coffre de clé."""
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation.erreurs import ErreurFederation

MOTS = ["baki", "dofu", "jela", "mino", "pure", "sati", "vobe", "luda"]
PHRASE = "-".join(MOTS)


def refus(action):
    with pytest.raises(ErreurFederation) as r:
        action()
    return r.value


def test_tirage_long_et_sans_lettre_qui_se_confond():
    assert ph.BITS > 90 and not set("cqzghwxy") & set(ph.CONSONNES + ph.VOYELLES)
    tirages = {tuple(ph.tirer()) for _ in range(200)}
    assert len(tirages) == 200 and all(ph.lire_phrase(" ".join(t)) == "-".join(t) for t in tirages)
    assert {c for t in tirages for m in t for c in m} == set(ph.CONSONNES + ph.VOYELLES)


@pytest.mark.parametrize("saisie", [PHRASE, " ".join(MOTS).upper(), "".join(MOTS), "  baki  dofu-jela – mino pure sati vobe luda\n",
                                    "baki dofu jéla mino pûre sati vobe luda", "baci dofu gela myno pure zati vobe luda", "ba ki do fu je la mi no pu re sa ti vo be lu da"])
def test_saisie_indulgente(saisie):
    assert ph.lire_phrase(saisie) == PHRASE


def test_le_refus_dit_quel_mot_sans_le_repeter():
    r = refus(lambda: ph.lire_phrase("baki dofu jexa mino pure sati vobe lud"))
    assert r.code == "mot_impossible" and "3, 8" in r.message and "jexa" not in str(r) and "lud" not in str(r)
    r = refus(lambda: ph.lire_phrase("baki dofu jela"))
    assert r.code == "phrase_incomplete" and "12" in r.message and "baki" not in str(r)
    assert refus(lambda: ph.lire_phrase("")).code == "phrase_incomplete"


@pytest.fixture(scope="module")
def coffre():
    cle = ec.generate_private_key(ec.SECP384R1())
    return cle, ph.fermer(cle, PHRASE)


def test_aller_retour_et_phrase_fausse(coffre):
    cle, texte = coffre
    assert ph.ouvrir(texte, PHRASE).private_numbers() == cle.private_numbers()
    assert ph.fermer(cle, PHRASE) != texte and PHRASE not in texte
    assert refus(lambda: ph.ouvrir(texte, PHRASE.replace("baki", "baka"))).code == "phrase_fausse"


@pytest.mark.parametrize("change,code", [
    ({"n": 2**15}, "coffre_refuse"), ({"n": 2**21}, "coffre_refuse"), ({"n": 2**17 + 1}, "coffre_refuse"), ({"n": True}, "coffre_refuse"), ({"n": 131072.0}, "coffre_refuse"), ({"sel": 5}, "champ_invalide"),
    ({"n": 2**16}, "phrase_fausse"), ({"derivation": "pbkdf2"}, "coffre_refuse"), ({"sel": "00"}, "champ_invalide"), ({"nonce": "zz" * 12}, "champ_invalide"),
    ({"chiffre": "00" * 1025}, "champ_invalide"), ({"nonce": "00" * 12}, "phrase_fausse")])
def test_coffre_modifie_refuse(coffre, change, code):
    assert refus(lambda: ph.ouvrir(json.dumps({**json.loads(coffre[1]), **change}), PHRASE)).code == code
