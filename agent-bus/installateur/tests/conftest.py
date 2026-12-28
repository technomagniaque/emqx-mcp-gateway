"""Configuration pytest locale de l'installateur."""
from __future__ import annotations


def pytest_configure(config: object) -> None:
    config.addinivalue_line("markers", "long: essai complet de plus de 40 secondes")
    config.addinivalue_line("markers", "vraie_racine: essai en root avec racine / dans conteneur Podman jetable")
