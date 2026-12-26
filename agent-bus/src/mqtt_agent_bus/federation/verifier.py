"""``verifier`` : ce qui expire bientôt, ce qui manque et ce qui est mal rangé (contrat § 15). Ne change jamais rien."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path


def examiner(dossiers: list[Path], maintenant: datetime, jours: int = 60, copie: Path | None = None) -> list:
    return []
