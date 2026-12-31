#!/usr/bin/env python3
"""Écrit qml/licences/textes.js à partir des textes de licence du dépôt. Relancer si un texte change."""
import json
from pathlib import Path

ICI = Path(__file__).resolve().parent
SOURCES = [
    ("GNU GPL version 3", ICI.parent / "LICENSE"),
    ("GNU LGPL version 3 (Qt)", ICI / "qml/licences/LGPL-3.0.txt"),
    ("SIL Open Font License 1.1 (Inter)", ICI / "qml/theme/polices/OFL-Inter.txt"),
]


def produire() -> str:
    lignes = [".pragma library", "// Fichier produit par generer-licences.py : ne pas modifier à la main.", "var licences = ["]
    for titre, chemin in SOURCES:
        texte = chemin.read_text(encoding="utf-8").strip()
        lignes.append("{ titre: %s, texte: %s }," % (json.dumps(titre, ensure_ascii=False), json.dumps(texte, ensure_ascii=False)))
    return "\n".join(lignes + ["]", ""])


if __name__ == "__main__":
    (ICI / "qml/licences/textes.js").write_text(produire(), encoding="utf-8")
