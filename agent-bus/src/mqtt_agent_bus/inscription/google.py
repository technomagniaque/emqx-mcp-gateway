"""Liste de Google des clés d'attestation révoquées : relue chaque jour, gardée sur le disque. Trop vieille, aucun téléphone n'est inscrit."""
from __future__ import annotations

import logging
import threading
import urllib.request
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509

from ..federation import lecture as l
from ..federation.administration import remplacer
from ..federation.enveloppe import TOLERANCE_HORLOGE
from ..federation.erreurs import ErreurFederation
from .serveur import Indisponible

journal = logging.getLogger(__name__)
SITE = "https://android.googleapis.com/"
ADRESSE = SITE + "attestation/status"
MAX_LISTE = 16 * 1024 * 1024
RELIRE, REESSAYER, PERIMEE = timedelta(days=1), timedelta(minutes=10), timedelta(days=7)


def telecharger() -> bytes:
    with urllib.request.urlopen(ADRESSE, timeout=20) as r:
        if not r.url.startswith(SITE):
            raise OSError("renvoyé vers un autre site")
        return r.read(MAX_LISTE + 1)


def _exiger_liste(objet: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(objet.get("entries"), dict):
        raise ErreurFederation("champ_invalide", "liste de Google sans « entries »")
    return objet


class Liste:
    """``chemin`` : ``{"v": 1, "lue": "<date>", "liste": {…}}``, écrit par ce service seulement."""

    def __init__(self, racines: list[x509.Certificate], chemin: Path, horloge: Callable[[], datetime], telecharger: Callable[[], bytes] = telecharger):
        self._racines, self._chemin, self._horloge, self._telecharger = racines, chemin, horloge, telecharger
        self._arret, self._gardee = threading.Event(), self._charger()
        self._fil = threading.Thread(target=self._suivre, name="liste-de-google", daemon=True)

    def _charger(self) -> tuple[datetime, dict[str, Any]] | None:
        try:
            c = l.lire_champs(l.lire_objet(self._chemin.read_bytes(), 2 * MAX_LISTE), {"v": l.version_1, "lue": l.date_utc, "liste": l.quelconque}, str(self._chemin))
            return c["lue"], _exiger_liste(c["liste"] if isinstance(c["liste"], dict) else {})
        except FileNotFoundError:
            return None
        except (OSError, ErreurFederation) as exc:
            journal.warning("%s : illisible, la liste de Google sera relue (%s)", self._chemin, exc)
            return None

    def __call__(self) -> tuple[list[x509.Certificate], dict[str, Any]]:
        """Ce que demande le jugement d'une attestation."""
        if self._gardee is None or not -TOLERANCE_HORLOGE <= self._horloge() - self._gardee[0] <= PERIMEE:
            raise Indisponible("la liste de révocation de Google manque ou date de plus de 7 jours")
        return self._racines, self._gardee[1]

    def relire(self) -> bool:
        try:
            liste = _exiger_liste(l.lire_objet(self._telecharger(), MAX_LISTE))
            maintenant = self._horloge()
            remplacer(self._chemin, l.ecrire_json({"v": 1, "lue": l.ecrire_date(maintenant), "liste": liste}))
        except (OSError, ErreurFederation) as exc:             # urllib : URLError est un OSError
            journal.warning("liste de Google non relue : %s", exc)
            return False
        self._gardee = maintenant, liste
        return True

    def demarrer(self) -> None:
        self._fil.start()

    def arreter(self) -> None:
        self._arret.set()

    def _suivre(self) -> None:
        attente = timedelta(0) if self._gardee is None else max(timedelta(0), min(RELIRE, self._gardee[0] + RELIRE - self._horloge()))
        while not self._arret.wait(attente.total_seconds()):
            try:
                attente = RELIRE if self.relire() else REESSAYER
            except Exception:                                  # http.client lève aussi hors d'OSError ; ce fil ne doit jamais mourir
                journal.exception("liste de Google non relue")
                attente = REESSAYER
