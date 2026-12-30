"""``mqtt-agent-bus entree`` pour le Mosquitto d'une **zone** : une machine bloquée, suspendue, d'un groupe révoqué ou retirée de la liste de son groupe n'y lit et n'y écrit plus rien (contrat § 5).

Ici, tout passe par les règles d'accès : elles agissent sur une connexion déjà ouverte, sans déranger les autres, et valent quelle que soit l'autorité qui a certifié la machine. Le connecteur
dépose ses documents signés (``partage.py``) ; ce programme les rejuge avec sa propre confiance et garde ses numéros : le dépôt peut en retenir un, jamais rouvrir."""
from __future__ import annotations

import logging
import os
import re
import signal
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from . import lecture as l
from . import mosquitto as mq
from .administration import remplacer
from .attributions import Attributions
from .confiance import Confiance
from .entree import FERMEE, PAS, Gardien
from .erreurs import ErreurFederation
from .etat import Etat
from .membres import PRINCIPAL, Type
from .numeros import Identifiants
from .partage import Depot
from .reseau import TOUR, maintenant_utc

journal = logging.getLogger(__name__)
ACL_ORIGINE = "acl.origine"


def _nom(origine: str, numero: int) -> str:
    return origine if numero == 1 else f"{origine}.r{numero}"


def refusees(zone: str, confiance: Confiance, attributions: Attributions, identifiants: Identifiants, organisation: str, machines: Mapping[str, str]) -> set[str]:
    """Machines de cette zone qui ne doivent plus rien lire. Un sous-contrôleur n'arrête que les agents que lui attribue le contrôleur.

    ``machines`` : nom -> groupe, dit par ``preparer``. Même règle qu'à la passerelle : son groupe doit être celui de la liste en vigueur ; sans liste, il est fermé."""
    noms = set[str]()
    for nom, groupe in machines.items():
        origine = l.separer_numero(nom)[0]
        try:
            attributions.exiger(zone, origine, Type.AGENT, f"{organisation}/{groupe}")
        except ErreurFederation:
            noms |= {nom, origine, *(_nom(origine, n) for m, _, bloque, valable in identifiants.blocages(organisation, zone) if m == origine for n in range(1, max(bloque, valable or 1) + 1))}
    for o in confiance.zone(zone).organisations:
        def compte(machine: str, groupe: str | None, o: str = o) -> bool:
            return groupe is None or machine in attributions.identifiants(zone, f"{o}/{groupe}", Type.AGENT)
        for machine, groupe, bloque, valable in identifiants.blocages(o, zone):
            if compte(machine, groupe):
                noms |= {_nom(machine, n) for n in range(1, bloque + 1) if n != valable}
        for machine, groupe in identifiants.suspendus(o, zone):
            if compte(machine, groupe):
                noms |= {machine, *(_nom(m, v) for m, _, _, v in identifiants.blocages(o, zone) if m == machine and v)}
        for (z, chef), a in attributions.documents.items():
            organisation, _, nom = chef.partition("/")
            if (z, organisation) == (zone, o) and confiance.groupe_exclu(o, nom):
                noms |= {nom, *a.agents}
    return noms


def acl(origine: str, noms: Iterable[str]) -> str:
    """Refusés sous leur CN, et sous le sujet entier d'un agent invité, s'il a des règles ici."""
    cns = {f"agent-{n}" for n in noms}
    sujets = {u for u in re.findall(r"^user (OU=.+,CN=.+)$", origine, re.M) if u.partition(",CN=")[2] in cns}
    return "".join(f"user {u}\ntopic deny #\n\n" for u in sorted(cns | sujets)) + origine


class EntreeZone(Gardien):
    def __init__(self, dossier: Path, c: dict[str, Any], locale: Confiance, etat: Etat, horloge: Callable[[], datetime] = maintenant_utc):
        super().__init__(dossier)
        self._zone, self._organisation, self._locale, self._etat, self._horloge = c["zone"], c["organisation"], locale, etat, horloge
        self._machines = c["machines"]
        self._depot, self._panne, self._tours, self._dit = Depot(dossier / c["depot"], etat, locale), "", 0, False

    def tour(self) -> None:
        maintenant, change = self._horloge(), False
        try:
            change, panne = self._depot.relire(maintenant), ""
        except ErreurFederation as exc:
            panne = f"{exc.code} : {exc.message}"
        if not panne and not self._depot.frais(maintenant):
            panne = "documents du connecteur vieux de plus de 10 minutes ; les refus en place restent, mais un nouveau blocage n'arriverait pas"
        if not self._etat.reprise.depot_neuf(self._depot.emis):
            panne = panne or "base restaurée : les refus en place restent, aucun n'est levé avant un dépôt du connecteur plus récent que la restauration"
        if panne and panne != self._panne:
            journal.error("%s", panne)
        self._panne = panne
        self._tours += 1
        if change or self._tours % (TOUR // PAS) == 1:
            c = self._etat.confiance(self._locale, maintenant)
            # Base restaurée : la liste d'un groupe peut être vieille, elle ne compte donc pas.
            listes = Attributions() if self._etat.reprise.active else self._etat.attributions(c, maintenant)
            noms = refusees(self._zone, c, listes, self._etat.identifiants(c, maintenant), self._organisation, self._machines)
            if self._etat.reprise.active:
                noms |= set(re.findall(r"^user agent-(\S+)\ntopic deny #$", (self._ici / "acl").read_text(encoding="utf-8"), re.M))
            texte = acl((self._ici / ACL_ORIGINE).read_text(encoding="utf-8"), noms)
            if texte != (self._ici / "acl").read_text(encoding="utf-8"):
                remplacer(self._ici / "acl", texte)
                self._dit = False
                journal.warning("machines sans accès au serveur de %s : %s", self._zone, ", ".join(sorted(noms)) or "aucune")
            if (self._ici / mq.AC_APPAREILS).exists():
                self._retirer_autorites(c.autorites_ouvertes(self._organisation, maintenant))
        # Redit au démarrage : un programme tué entre l'écriture et le signal laisserait les anciennes règles en service.
        if not self._dit and (serveur := self._pid()):
            os.kill(serveur[0], signal.SIGHUP)
            self._dit = True

    def _retirer_autorites(self, ouvertes: str) -> None:
        """Autorité des appareils révoquée : elle quitte leur écoute. Mosquitto ne relit ses autorités qu'en redémarrant."""
        chemin, voulu = self._ici / mq.AC_APPAREILS, ouvertes or (self._ici / FERMEE).read_text(encoding="ascii")
        if voulu == chemin.read_text(encoding="ascii"):
            return
        remplacer(chemin, voulu)
        journal.warning("autorité des appareils révoquée : Mosquitto redémarre sans elle")
        if serveur := self._pid():
            os.kill(serveur[0], signal.SIGTERM)

    def arreter(self) -> None:
        super().arreter()
        self._etat.fermer()


def groupes(valeur: Any, nom: str) -> dict[str, str]:
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", f"{nom} : objet attendu")
    return {l.machine(m, nom): l.machine_origine(g, nom) for m, g in valeur.items()}


def fichiers(depot: Path, organisation: str, zone: str, confiance: str, regles: str, machines: Mapping[str, str]) -> dict[str, str]:
    """Ce que ``preparer serveur-de-zone`` ajoute au dossier de Mosquitto. Les machines d'un groupe y sont fermées tant que ``entree`` n'a pas vu leur liste."""
    return {"acl": acl(regles, (m for m, g in machines.items() if g != PRINCIPAL)), ACL_ORIGINE: regles, "confiance.json": confiance, "entree.json": l.ecrire_json({
        "v": 1, "depot": str(depot), "organisation": organisation, "zone": zone, "confiance": "confiance.json", "base": "entree.db", "machines": dict(machines)})}
