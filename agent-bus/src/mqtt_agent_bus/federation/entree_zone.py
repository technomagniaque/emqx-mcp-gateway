"""``mqtt-agent-bus entree`` pour le Mosquitto d'une **zone** : une machine bloquée, suspendue, d'un groupe révoqué ou retirée de la liste de son groupe n'y lit et n'y écrit plus rien (contrat § 5).

Ici, tout passe par les règles d'accès : elles agissent sur une connexion déjà ouverte, sans déranger les autres, et valent quelle que soit l'autorité qui a certifié la machine. Le connecteur
dépose ses documents signés (``partage.py``) ; ce programme les rejuge avec sa propre confiance et garde ses numéros : le dépôt peut en retenir un, jamais rouvrir."""
from __future__ import annotations

import logging
import os
import re
import signal
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from . import lecture as l
from . import mosquitto as mq
from .administration import remplacer
from .attributions import Attributions
from .confiance import Confiance
from .entree import ECART, ETAT, FERMEE, MAX_LISTE, PAS, Gardien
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
        self._machines, self._coupure = c["machines"], c["coupure"]
        self._depot_chemin = dossier / c["depot"]
        self._depot, self._panne, self._tours, self._dit = Depot(self._depot_chemin, etat, locale), "", 0, False
        self._coupe = float("-inf")
        self._present: dict[str, Any] | None = None

    def _present_coupure(self, c: Confiance, identifiants: Identifiants) -> dict[str, Any]:
        blocages: dict[str, int] = {}
        groupes: list[str] = []
        for o in c.zone(self._zone).organisations:
            for machine, groupe, bloque, _ in identifiants.blocages(o, self._zone):
                cle = f"{o}/{groupe or ''}/{machine}"
                blocages[cle] = max(bloque, blocages.get(cle, 0))
            for (_, chef) in sorted(self._etat.attributions(c, self._horloge()).documents):
                org_c, _, nom_c = chef.partition("/")
                if org_c == o and c.groupe_exclu(o, nom_c):
                    groupes.append(f"{o}/{nom_c}")
        return {"v": 1, "blocages": blocages, "groupes": sorted(set(groupes))}

    def _nouveaux_coupes(self, present: dict[str, Any]) -> list[str]:
        """Noms des machines nouvellement bloquées ou groupes nouvellement révoqués par rapport à ``ETAT``."""
        etat_chemin = self._ici / ETAT
        if not etat_chemin.exists():
            ancien = {"blocages": {}, "groupes": []}
        else:
            try:
                ancien = l.lire_objet(etat_chemin.read_text(encoding="utf-8"), MAX_LISTE)
            except (ErreurFederation, OSError, UnicodeDecodeError):
                ancien = {"blocages": {}, "groupes": []}
        anciens_b = ancien.get("blocages") if isinstance(ancien.get("blocages"), dict) else {}
        anciens_g = set(ancien.get("groupes")) if isinstance(ancien.get("groupes"), list) else set()
        nouveaux = [cle.rsplit("/", 1)[1] for cle, n in present["blocages"].items() if n > anciens_b.get(cle, 0)]
        nouveaux += [g.partition("/")[2] for g in present["groupes"] if g not in anciens_g]
        return sorted(dict.fromkeys(nouveaux))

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
        coupe_autorite = False
        if change or self._tours % (TOUR // PAS) == 1 or self._present is None:
            c = self._etat.confiance(self._locale, maintenant)
            # Base restaurée : la liste d'un groupe peut être vieille, elle ne compte donc pas.
            listes = Attributions() if self._etat.reprise.active else self._etat.attributions(c, maintenant)
            identifiants = self._etat.identifiants(c, maintenant)
            noms = refusees(self._zone, c, listes, identifiants, self._organisation, self._machines)
            if self._etat.reprise.active:
                noms |= set(re.findall(r"^user agent-(\S+)\ntopic deny #$", (self._ici / "acl").read_text(encoding="utf-8"), re.M))
            texte = acl((self._ici / ACL_ORIGINE).read_text(encoding="utf-8"), noms)
            if texte != (self._ici / "acl").read_text(encoding="utf-8"):
                remplacer(self._ici / "acl", texte)
                self._dit = False
                journal.warning("machines sans accès au serveur de %s : %s", self._zone, ", ".join(sorted(noms)) or "aucune")
            self._present = self._present_coupure(c, identifiants)
        # Porte fermée (SIGHUP) toujours AVANT toute coupure et sans l'attendre.
        if not self._dit and (serveur := self._pid()):
            os.kill(serveur[0], signal.SIGHUP)
            self._dit = True
        if (self._ici / mq.AC_APPAREILS).exists() and (change or self._tours % (TOUR // PAS) == 1):
            c = self._etat.confiance(self._locale, maintenant)
            coupe_autorite = self._retirer_autorites(c.autorites_ouvertes(self._organisation, maintenant))
            if coupe_autorite:
                self._coupe = time.monotonic()
        if not coupe_autorite and self._present is not None:
            self._couper_si_du(self._present)

    def _couper_si_du(self, present: dict[str, Any]) -> None:
        nouveaux = self._nouveaux_coupes(present)
        if not nouveaux:
            if not (self._ici / ETAT).exists():
                remplacer(self._ici / ETAT, l.ecrire_json(present))
            return
        if not self._coupure:
            journal.warning(
                "coupure désactivée pour %s (%s) : une machine encore reliée peut recevoir ce qui l'attendait déjà",
                self._zone,
                ", ".join(nouveaux),
            )
            remplacer(self._ici / ETAT, l.ecrire_json(present))
            return
        serveur = self._pid()
        if serveur is None:
            return
        _, demarre = serveur
        limite = max(
            (self._ici / "acl").stat().st_mtime_ns,
            self._depot_chemin.stat().st_mtime_ns if self._depot_chemin.exists() else 0,
        )
        if demarre <= limite:
            if time.monotonic() - self._coupe >= ECART:
                self._coupe = time.monotonic()
                journal.warning("Mosquitto redémarre pour couper les connexions d'avant un blocage (%s)", ", ".join(nouveaux))
                os.kill(serveur[0], signal.SIGTERM)
            return
        journal.info("serveur de zone déjà reparti depuis le blocage : file vidée")
        remplacer(self._ici / ETAT, l.ecrire_json(present))

    def _retirer_autorites(self, ouvertes: str) -> bool:
        """Autorité des appareils révoquée : elle quitte leur écoute. Mosquitto ne relit ses autorités qu'en redémarrant."""
        chemin, voulu = self._ici / mq.AC_APPAREILS, ouvertes or (self._ici / FERMEE).read_text(encoding="ascii")
        if voulu == chemin.read_text(encoding="ascii"):
            return False
        remplacer(chemin, voulu)
        journal.warning("autorité des appareils révoquée : Mosquitto redémarre sans elle")
        if serveur := self._pid():
            os.kill(serveur[0], signal.SIGTERM)
            return True
        return False

    def arreter(self) -> None:
        super().arreter()
        self._etat.fermer()


def groupes(valeur: Any, nom: str) -> dict[str, str]:
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", f"{nom} : objet attendu")
    return {l.machine(m, nom): l.machine_origine(g, nom) for m, g in valeur.items()}


def fichiers(depot: Path, organisation: str, zone: str, confiance: str, regles: str, machines: Mapping[str, str], coupure: bool = True) -> dict[str, str]:
    """Ce que ``preparer serveur-de-zone`` ajoute au dossier de Mosquitto. Les machines d'un groupe y sont fermées tant que ``entree`` n'a pas vu leur liste."""
    return {"acl": acl(regles, (m for m, g in machines.items() if g != PRINCIPAL)), ACL_ORIGINE: regles, "confiance.json": confiance, "entree.json": l.ecrire_json({
        "v": 1, "depot": str(depot), "organisation": organisation, "zone": zone, "confiance": "confiance.json", "base": "entree.db", "machines": dict(machines), "coupure": coupure})}
