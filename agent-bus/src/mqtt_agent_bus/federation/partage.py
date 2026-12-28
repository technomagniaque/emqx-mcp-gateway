"""Documents signés que la passerelle dépose, dans un fichier, pour le service d'inscription de la même machine (contrat § 9), et de quoi déposer entre comptes.

Les deux programmes ont chacun leur compte : celui qui parle à des inconnus ne lit ni la clé de la passerelle, ni sa base, ni un message. Le
lecteur rejuge chaque document et garde ses propres numéros : ce fichier peut en retenir un, jamais en inventer un ni en ramener un ancien."""
from __future__ import annotations

import logging
import os
import stat
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

from . import lecture as l
from .confiance import Confiance
from .enveloppe import TOLERANCE_HORLOGE
from .erreurs import ErreurFederation
from .etat import Etat
from .mosquitto import AC_APPAREILS
from .remise import MAX_REMISE, Registre, ecrire_documents, inventaire, lire_documents, visibles

FRAICHEUR = timedelta(minutes=10)      # la passerelle le refait chaque minute ; plus vieux, une révocation a pu se perdre
MAX_PARTAGE = 64 * 1024 * 1024
_MAX_LOTS = 1000
journal = logging.getLogger(__name__)


def deposer(chemin: Path, etat: Etat, organisation: str, confiance: Confiance, maintenant: datetime, autorites: bool = True) -> None:
    """Seulement ce qui sert à juger un appareil des zones de cette organisation : ni droits, ni configuration (elle nomme tous les membres)."""
    zones = [nom for nom, z in confiance.zones.items() if organisation in z.organisations]
    vus = visibles(inventaire(etat, maintenant), zones, {organisation}, confiance, partenaires=False)
    lots = ecrire_documents(p for p in vus.values() if p.genre != "droits")
    ecrire(chemin, l.ecrire_json({"v": 1, "emis": l.ecrire_date(maintenant), "lots": lots}))
    if autorites:                                  # celles qu'une liste révoque quittent l'écoute des téléphones (``entree.py``)
        ecrire(chemin.with_name(AC_APPAREILS), confiance.autorites_ouvertes(organisation, maintenant))


def ecrire(chemin: Path, texte: str) -> None:
    """D'un coup, lisible par le groupe du dossier. Sans attendre le disque : tout ce qui s'écrit ici se refait."""
    fd, attente = tempfile.mkstemp(dir=chemin.parent, prefix=f".{chemin.name}-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o640)
            f.write(texte)
        os.replace(attente, chemin)
    except BaseException:
        Path(attente).unlink(missing_ok=True)
        raise


def lire(chemin: Path, maximum: int) -> bytes:
    """Écrit par un autre compte : ni lien, ni tuyau, ni fichier sans fin."""
    fd = os.open(chemin, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ErreurFederation("fichier_illisible", f"{chemin} : ce n'est pas un fichier ordinaire")
    with os.fdopen(fd, "rb") as f:
        brut = f.read(maximum + 1)
    if len(brut) > maximum:
        raise ErreurFederation("trop_gros", f"{chemin} : plus de {maximum} octets")
    return brut


class Depot:
    """Côté service d'inscription."""

    def __init__(self, chemin: Path, etat: Etat, locale: Confiance):
        self._chemin, self._etat, self._registre = chemin, etat, Registre(etat, locale)
        self._marque: tuple[int, int, int] | None = None
        self.emis: datetime | None = None
        self._refus: list[tuple[str, str]] = []

    def relire(self, maintenant: datetime) -> bool:
        """Vrai si le fichier a changé. Lève si ce qu'il contient ne peut pas servir ; ce qui était en vigueur le reste."""
        try:
            infos = os.stat(self._chemin, follow_symlinks=False)
            marque = (infos.st_ino, infos.st_mtime_ns, infos.st_size)
            if marque == self._marque:
                return False
            brut = lire(self._chemin, MAX_PARTAGE)
        except OSError as exc:
            raise ErreurFederation("fichier_illisible", f"{self._chemin} : {exc.strerror}") from exc
        c = l.lire_champs(l.lire_objet(brut, MAX_PARTAGE), {"v": l.version_1, "emis": l.date_utc, "lots": l.liste(l.chaine(MAX_REMISE), _MAX_LOTS)}, "documents")
        if c["emis"] > maintenant + TOLERANCE_HORLOGE:
            raise ErreurFederation("horloge_en_avance", f"{self._chemin} : daté dans le futur")
        documents = [d for lot in c["lots"] for d in lire_documents(l.lire_objet(lot, MAX_REMISE))]
        connus = {(p.genre, p.texte) for p in inventaire(self._etat, maintenant).values()}
        neufs = [d for d in documents if d not in connus]
        refus = self._registre.recevoir("passerelle", neufs, maintenant).refus if neufs else []
        if refus and refus != self._refus:
            journal.warning("documents de la passerelle refusés ici : %s ; comparer les deux confiance.json", ", ".join(f"{g} ({c})" for g, c in refus[:10]))
        self._refus = refus
        self._marque, self.emis = marque, c["emis"]
        return True

    def frais(self, maintenant: datetime) -> bool:
        return self.emis is not None and -TOLERANCE_HORLOGE <= maintenant - self.emis <= FRAICHEUR
