"""``attribuer`` : les noms de téléphones et d'agents qu'un sous-contrôleur peut inviter et diriger (contrat § 3 et § 15). Signé par le contrôleur de la zone.

``--voir`` montre ce qui change et l'empreinte du texte ; ``--confirmer`` signe ce texte et rien d'autre, comme ``configuration``."""
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import attributions as at
from . import documents as do
from . import lecture as l
from . import sortie_etat as se
from . import vues
from .bloquer import faire
from .confiance import Confiance
from .erreurs import ErreurFederation
from .rejeu import Rejeu
from .reseau import maintenant_utc

LISTES = {"telephones": "téléphone", "agents": "agent"}


@dataclass(frozen=True)
class Signes:
    """Ce que disent les versions signées de ce dossier, pour ce sous-contrôleur."""

    version: int = 0
    corps: str | None = None
    revoquees: tuple[int, ...] = ()
    manquent: int = 0
    mandat: int = 1

    def noms(self, liste: str) -> set[str]:
        return set(l.lire_objet(self.corps, at.MAX_ATTRIBUTION)[liste]) if self.corps else set()


@dataclass(frozen=True)
class _Ici:
    dossier: Path
    confiance: Confiance
    organisation: str
    chef: str
    deja: Signes
    maintenant: datetime


def _signes(dossier: Path, zone: str, organisation: str, chef: str, confiance: Confiance, maintenant: datetime) -> Signes:
    forme = re.compile(rf"attributions-{re.escape(chef)}-([1-9]\d{{0,9}})\.json")
    trouves = {int(m[1]): p for p in (dossier / "documents").glob("attributions-*.json") if (m := forme.fullmatch(p.name))}
    corps, revoquees, mandat, admis = None, list[int](), 1, vues.admission(dossier, maintenant)
    for version, chemin in sorted(trouves.items()):
        brut = do.lire_fichier(chemin, vues.taille(at.MAX_ATTRIBUTION))
        lu = at._lire_corps(do.corps_de(brut))
        emis = min(maintenant, lu.emis)
        if vues.relire(lambda c, brut=brut, emis=emis: at.verifier_attribution(brut, c, emis), confiance, lambda brut=brut: admis(brut))[1] or vues.du_voleur(brut, confiance):
            revoquees.append(version)
        if (lu.zone, lu.souscontroleur, lu.version) != (zone, f"{organisation}/{chef}", version):
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {lu.version} de {lu.souscontroleur}, zone {lu.zone}")
        corps, mandat = do.corps_de(brut), lu.mandats[organisation]
    return Signes(max(trouves, default=0), corps, tuple(revoquees), max(trouves, default=0) - len(trouves), vues.mandat(dossier, confiance, organisation, zone, mandat, maintenant))


def _lire(a: argparse.Namespace) -> _Ici:
    dossier, maintenant = a.dossier.expanduser().absolute(), maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    organisation = vues.organisation_de(confiance, a.zone)
    return _Ici(dossier, confiance, organisation, a.souscontroleur, _signes(dossier, a.zone, organisation, a.souscontroleur, confiance, maintenant), maintenant)


def _exiger_compatible(ici: _Ici, corps: str, zone: str) -> None:
    """Avec les listes des autres sous-contrôleurs : une passerelle ne compterait pas deux textes qui se contredisent. Un nom change de groupe en deux temps."""
    r = Rejeu([ici.dossier], ici.maintenant, tolerant=True)
    try:
        en_place = r.etat.attributions(r.confiance, ici.maintenant)
    finally:
        r.fermer()
    neuve = at._lire_corps(corps)
    for (z, chef), autre in en_place.documents.items():
        if z == zone and chef != neuve.souscontroleur and (doubles := {*neuve.telephones, *neuve.agents} & {*autre.telephones, *autre.agents}):
            raise ErreurFederation("identifiant_en_double", f"{', '.join(sorted(doubles))} : dans la liste de {chef}. L'en retirer d'abord, et déposer ce retrait")
    en_place.avec(neuve)
    machines = {x.machine for x in ici.confiance.zone(zone).controleurs.values()}
    if prises := machines & {*neuve.telephones, *neuve.agents, ici.chef}:
        raise ErreurFederation("machine_du_controleur", f"{', '.join(sorted(prises))} est la machine d'un contrôleur : elle ne dépend d'aucun sous-contrôleur")


def _dire(ici: _Ici, zone: str, corps: str) -> list[str]:
    objet = l.lire_objet(corps, at.MAX_ATTRIBUTION)
    lignes = [f"AJOUTÉ {quoi} {n}" for liste, quoi in LISTES.items() for n in sorted(set(objet[liste]) - ici.deja.noms(liste))]
    lignes += [f"RETIRÉ {quoi} {n} : ses messages et ses ordres seront refusés ; il n'est pas bloqué" for liste, quoi in LISTES.items() for n in sorted(ici.deja.noms(liste) - set(objet[liste]))]
    print(f"Noms confiés à {ici.organisation}/{ici.chef} dans {zone}, version {objet['version']}. Ce qui change :\n   " + "\n   ".join(lignes or ["rien"]))
    vues.dire_a_relire(ici.deja.revoquees, bool(ici.deja.revoquees), [f"{quoi} {n}" for liste, quoi in LISTES.items() for n in objet[liste]])
    if ici.deja.manquent:
        print(f"ATTENTION : il manque {ici.deja.manquent} version(s) signée(s) dans {ici.dossier / 'documents'}. Ce qui change est compté depuis la dernière d'ici.")
    return lignes


def _voir_dans(a: argparse.Namespace, avertissements: list[str] | None) -> None:
    ici = _lire(a)
    noms = {liste: ici.deja.noms(liste) for liste in LISTES}
    for n in a.retirer:
        if not any(n in x for x in noms.values()):
            raise ErreurFederation("identifiant_inconnu", f"--retirer {n} : pas dans la dernière liste signée de {ici.chef}")
        noms = {liste: x - {n} for liste, x in noms.items()}
    noms["telephones"] |= set(a.telephone)
    noms["agents"] |= set(a.agent)
    corps = l.ecrire_json({"v": 1, "zone": a.zone, "souscontroleur": f"{ici.organisation}/{ici.chef}", "mandats": {ici.organisation: ici.deja.mandat}, "version": ici.deja.version + 1,
                           "emis": l.ecrire_date(ici.maintenant), **{liste: sorted(x) for liste, x in noms.items()}})
    _exiger_compatible(ici, corps, a.zone)
    if all(noms[liste] == ici.deja.noms(liste) for liste in LISTES) and not ici.deja.revoquees and ici.deja.corps:
        raise ErreurFederation("rien_a_changer", "cette liste est déjà la dernière signée")
    objet = l.lire_objet(corps, at.MAX_ATTRIBUTION)
    lignes = [f"AJOUTÉ {quoi} {n}" for liste, quoi in LISTES.items() for n in sorted(set(objet[liste]) - ici.deja.noms(liste))]
    lignes += [f"RETIRÉ {quoi} {n} : ses messages et ses ordres seront refusés ; il n'est pas bloqué" for liste, quoi in LISTES.items() for n in sorted(ici.deja.noms(liste) - set(objet[liste]))]
    nom_vue = f"attributions-{ici.chef}.json"
    vues.ecrire(ici.dossier, nom_vue, vues.base(ici.deja.corps, ici.deja.revoquees), corps)
    if avertissements is not None:
        vues.dire_a_relire(ici.deja.revoquees, bool(ici.deja.revoquees), [f"{quoi} {n}" for liste, quoi in LISTES.items() for n in objet[liste]])
        if ici.deja.manquent:
            avertissements.append(f"ATTENTION : il manque {ici.deja.manquent} version(s) signée(s) dans documents/. Ce qui change est compté depuis la dernière d'ici.")
        if a.retirer:
            avertissements.append(vues.FILE_EN_COURS)
        avertissements.append("Ces noms sont vus des zones partenaires : neutres, jamais celui d'une personne.")
        se.emettre_vue(
            "attribuer",
            genre="brouillon",
            fichier=f"a-confirmer/{nom_vue}",
            empreinte=vues.sha(corps),
            differences=lignes,
            avertissements=avertissements,
            peremption=l.ecrire_date(ici.maintenant + vues.VALABLE),
            caches=se.chemins_a_masquer(a),
        )
        return
    _dire(ici, a.zone, corps)
    if a.retirer:
        print(vues.FILE_EN_COURS)
    print("Ces noms sont vus des zones partenaires : neutres, jamais celui d'une personne.\n"
          f"empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def _voir(a: argparse.Namespace) -> None:
    if getattr(a, "etat", False):
        with se.collecter_avertissements() as avertissements:
            _voir_dans(a, avertissements)
    else:
        _voir_dans(a, None)


def _confirmer(a: argparse.Namespace) -> None:
    se.exiger_sans_etat_sur_confirmer(a)
    if a.identite is None or a.telephone or a.agent or a.retirer:
        raise ErreurFederation("champ_invalide", "--confirmer demande --identite, sans aucun nom : il signe ce que --voir a montré")
    ici = _lire(a)
    base, corps = vues.lire_montree(ici.dossier / "a-confirmer" / f"attributions-{ici.chef}.json", at.MAX_ATTRIBUTION, a.confirmer)
    lu = at._lire_corps(corps)
    vues.exiger_a_jour(base, vues.base(ici.deja.corps, ici.deja.revoquees), lu.emis, ici.maintenant)
    if (lu.zone, lu.souscontroleur) != (a.zone, f"{ici.organisation}/{ici.chef}"):
        raise ErreurFederation("document_deplace", "cette vue est celle d'une autre zone ou d'un autre sous-contrôleur")
    _exiger_compatible(ici, corps, a.zone)
    signe = at.signer_attribution(corps, [(ici.organisation, vues.controleur(a.identite, a.zone))])
    at.verifier_attribution(signe, ici.confiance, ici.maintenant)
    chemin = vues.ranger(ici.dossier, f"attributions-{ici.chef}-{lu.version}.json", signe)
    print(f"{chemin} : signé, sans effet d'ici là : à déposer dans la zone, et à copier dans le dossier de {ici.chef}, qui s'en sert pour inviter.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("attribuer", help="noms de téléphones et d'agents confiés à un sous-contrôleur : --voir, puis --confirmer")
    c.add_argument("zone")
    c.add_argument("souscontroleur", type=lambda x: l.machine_origine(x, "sous-contrôleur"), help="sa machine, par exemple serveur-g")
    c.add_argument("--telephone", action="append", default=[], metavar="NOM", help="nom à lui confier pour un téléphone")
    c.add_argument("--agent", action="append", default=[], metavar="NOM", help="nom à lui confier pour un agent")
    c.add_argument("--retirer", action="append", default=[], metavar="NOM")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    c.add_argument("--identite", type=Path, help="dossier d'identité du contrôleur")
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")
    c.add_argument("--etat", action="store_true", help="avec --voir : une seule ligne de JSON sur la sortie standard")
    c.set_defaults(faire=lambda a: faire(_voir if a.voir else _confirmer, a))
