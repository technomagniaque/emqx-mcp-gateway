"""Portée d'une levée entre contrôleur et groupe dans ``Identifiants.numero``."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from mqtt_agent_bus.federation.numeros import (
    A_DEUX,
    DEUX_JUGES,
    PAR_LE_SECOURS,
    PHRASE,
    SENSIBLE,
    Administrateur,
    Document,
    Identifiants,
    Preuve,
    Reglages,
)

ORG = "organisation-a"
ZONE = "zone-a"
GROUPE = f"{ORG}/serveur-g"
MACHINE = "mobile-g"
CLE_ADMIN = "a" * 64
CLE_RESP = "b" * 64
MAINTENANT = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def _reglages() -> Reglages:
    return Reglages(
        organisation=ORG,
        zone=ZONE,
        version=1,
        emis=MAINTENANT,
        levee=True,
        ouverture=SENSIBLE,
        nomination=A_DEUX,
        seuil=1,
        successeur=PAR_LE_SECOURS,
        vol=1,
        secours_partage=DEUX_JUGES,
        genres=frozenset({PHRASE}),
        administrateurs={
            "adm-1": Administrateur(PHRASE, CLE_ADMIN),
            "resp-1": Administrateur(PHRASE, CLE_RESP, groupe="serveur-g"),
        },
        decisions=frozenset(),
        empreinte="0" * 64,
    )


def _doc(groupe: str | None, brules: dict[str, int], *preuves: tuple[int, int] | tuple[int, int, str]) -> Document:
    return Document(
        organisation=ORG,
        zone=ZONE,
        groupe=groupe,
        mandat=1,
        version=1,
        emis=MAINTENANT,
        brules=brules,
        preuves=tuple(
            Preuve(MACHINE, b, v, f"{b}-{v}-{cle[:4]}".ljust(64, "0"), cle)
            for p in preuves
            for b, v, cle in [(p if len(p) == 3 else (*p, CLE_ADMIN))]
        ),
        suspendus=frozenset(),
        empreinte="1" * 64,
    )


def _numero(docs: list[Document], ordre_inverse: bool, groupe: str = GROUPE) -> int | None:
    suite = list(reversed(docs)) if ordre_inverse else docs
    return Identifiants(suite, [_reglages()]).numero(ZONE, groupe, MACHINE)


ORDRES = pytest.mark.parametrize("ordre_inverse", [False, True])


@ORDRES
@pytest.mark.parametrize("cote_remp", ["controleur", "groupe"])
def test_remplacement_emporte_sur_levee_au_meme_numero(ordre_inverse: bool, cote_remp: str) -> None:
    """Règle 1 : un remplacement (valable > 1) au plus grand numéro bloqué l'emporte toujours."""
    d_ctrl = _doc(None, {MACHINE: 1}, (1, 2) if cote_remp == "controleur" else (1, 1))
    d_grp = _doc("serveur-g", {MACHINE: 1}, (1, 1) if cote_remp == "controleur" else (1, 2))
    assert _numero([d_ctrl, d_grp], ordre_inverse) == 2


@ORDRES
@pytest.mark.parametrize("b_grp", [1, 2])
def test_levee_du_controleur_vaut_aussi_pour_le_groupe(ordre_inverse: bool, b_grp: int) -> None:
    """Règle 2 : une levée du contrôleur à ``brule`` lève aussi le blocage du groupe."""
    d_ctrl = _doc(None, {MACHINE: 2}, (2, 1))
    d_grp = _doc("serveur-g", {MACHINE: b_grp})
    assert _numero([d_ctrl, d_grp], ordre_inverse) == 1


def test_levee_du_groupe_seul_sans_blocage_du_controleur() -> None:
    """Règle 3 : levée du groupe valable si le contrôleur ne bloque pas cette machine."""
    assert _numero([_doc("serveur-g", {MACHINE: 1}, (1, 1))], False) == 1


@ORDRES
def test_levee_du_groupe_au_2_et_controleur_leve_au_1(ordre_inverse: bool) -> None:
    """Règle 3 : levée du groupe au n° 2 et contrôleur ayant levé son n° 1 -> valable."""
    d_ctrl = _doc(None, {MACHINE: 1}, (1, 1))
    d_grp = _doc("serveur-g", {MACHINE: 2}, (2, 1))
    assert _numero([d_ctrl, d_grp], ordre_inverse) == 1


@ORDRES
@pytest.mark.parametrize("b_grp", [1, 2])
def test_levee_du_groupe_ne_leve_pas_blocage_du_controleur_sans_levee(ordre_inverse: bool, b_grp: int) -> None:
    """Règle 3/4 : groupe levé au n° 1 ou 2, contrôleur au n° 1 sans levée -> None."""
    d_ctrl = _doc(None, {MACHINE: 1})
    d_grp = _doc("serveur-g", {MACHINE: b_grp}, (b_grp, 1))
    assert _numero([d_ctrl, d_grp], ordre_inverse) is None


@ORDRES
def test_levee_du_groupe_au_2_et_controleur_remplace_au_1(ordre_inverse: bool) -> None:
    """Règle 3/4 : le contrôleur a remplacé le n° 1 (valable=2, pas levé) ; le groupe au n° 2 levé ne rouvre pas le n° 1."""
    d_ctrl = _doc(None, {MACHINE: 1}, (1, 2))
    d_grp = _doc("serveur-g", {MACHINE: 2}, (2, 1))
    assert _numero([d_ctrl, d_grp], ordre_inverse) is None


@ORDRES
def test_bloque_sans_preuve_donne_none(ordre_inverse: bool) -> None:
    """Règle 4 : sans preuve au plus grand numéro bloqué -> None."""
    d_ctrl = _doc(None, {MACHINE: 1})
    d_grp = _doc("serveur-g", {MACHINE: 2})
    assert _numero([d_ctrl, d_grp], ordre_inverse) is None


@ORDRES
def test_accord_du_responsable_dans_le_document_du_controleur_compte_pour_ce_groupe(ordre_inverse: bool) -> None:
    """Recopié par le contrôleur, l'accord du responsable lève aussi le blocage du groupe, sans s'étendre hors de ce groupe."""
    d_ctrl = _doc(None, {MACHINE: 1}, (1, 1, CLE_RESP))
    d_grp = _doc("serveur-g", {MACHINE: 1})
    assert _numero([d_ctrl, d_grp], ordre_inverse) == 1
    assert _numero([d_ctrl, d_grp], ordre_inverse, f"{ORG}/principal") is None
    assert _numero([d_ctrl, d_grp], ordre_inverse, f"{ORG}/serveur-h") is None


@ORDRES
def test_accord_du_responsable_dans_le_document_du_groupe_seul_ne_leve_pas_le_controleur(ordre_inverse: bool) -> None:
    """Le même accord, présent seulement dans le document du groupe, ne lève pas le blocage du contrôleur."""
    d_ctrl = _doc(None, {MACHINE: 1})
    d_grp = _doc("serveur-g", {MACHINE: 1}, (1, 1, CLE_RESP))
    assert _numero([d_ctrl, d_grp], ordre_inverse) is None
