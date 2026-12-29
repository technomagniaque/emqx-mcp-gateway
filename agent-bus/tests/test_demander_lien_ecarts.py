"""Écarts de ``demander-lien --organisation`` : rouges exprès jusqu'à leur correction."""
from __future__ import annotations

from test_demander_lien_avant import ORG, lien, neuf  # noqa: F401
from test_demander_lien_hostile import refuse_sans_trace
from test_demandes import lieu, modele  # noqa: F401
from test_liens_admin import l2, paire  # noqa: F401


def test_autorite_en_lien_casse(neuf, capsys):  # noqa: F811
    """Un lien qui ne mène nulle part n'est pas « rien d'installé » non plus."""
    (neuf.neuf / "organisation.crt").symlink_to(neuf.racine / "nulle-part.crt")
    refuse_sans_trace(capsys, "fichier_illisible", neuf.neuf, *lien(neuf, *ORG))
