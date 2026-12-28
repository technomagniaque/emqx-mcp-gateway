"""``configuration`` : la table d'une passerelle (membres, coupures, limites), signée par le contrôleur d'une zone de gestion (contrat § 5 et § 15).

``--voir --table <fichier>`` montre ce qui change et l'empreinte du texte ; ``--confirmer`` signe ce texte et rien d'autre, comme ``droits``."""
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import configuration as cf
from . import documents as do
from . import lecture as l
from . import vues
from .bloquer import faire
from .confiance import Confiance
from .erreurs import ErreurFederation
from .reseau import maintenant_utc
from .table import Inscrit


@dataclass(frozen=True)
class Signes:
    """Ce que disent les versions signées de ce dossier."""

    version: int = 0
    corps: str | None = None                       # de la dernière
    revoquees: tuple[int, ...] = ()                # versions d'un signataire révoqué. Même remplacées depuis : ce qu'elles ont ajouté a pu être recopié sans être montré
    manquent: int = 0
    mandat: int = 1                                # de la prochaine


def signes(dossier: Path, passerelle: str, organisation: str, confiance: Confiance, maintenant: datetime, zone: str = "") -> Signes:
    forme = re.compile(rf"configuration-{re.escape(passerelle)}-([1-9][0-9]*)\.json")
    trouves = {int(m[1]): p for p in (dossier / "documents").glob("configuration-*.json") if (m := forme.fullmatch(p.name))}
    corps, revoquees, mandat = None, list[int](), 1
    admis = vues.admission(dossier, maintenant)
    for version, chemin in sorted(trouves.items()):
        brut = do.lire_fichier(chemin, vues.taille(cf.MAX_CONFIGURATION))
        c = cf.lire_configuration(brut)
        emis = min(maintenant, c.emis)
        if vues.relire(lambda x, brut=brut, emis=emis: cf.verifier_configuration(brut, x, emis), confiance, lambda brut=brut: admis(brut))[1]:
            revoquees.append(version)              # sa signature ne prouve plus rien : ``--voir`` montrera tout, pas seulement les différences
        if (c.organisation, c.passerelle, c.version) != (organisation, passerelle, version):
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {c.version} de {c.nom}")
        corps, mandat = do.corps_de(brut), c.mandat
    return Signes(max(trouves, default=0), corps, tuple(revoquees), max(trouves, default=0) - len(trouves),
                  vues.mandat(dossier, confiance, organisation, zone, mandat, maintenant))


def nouvelle(deja: Signes, organisation: str, zone: str, passerelle: str, table: str, maintenant: datetime) -> str:
    voulu = l.lire_champs(l.lire_objet(table, cf.MAX_CONFIGURATION), {"membres": l.quelconque, "coupures": l.quelconque, "limites": l.quelconque}, "table")
    corps = l.ecrire_json({"v": 1, "organisation": organisation, "passerelle": passerelle, "zone": zone, "mandat": deja.mandat, "version": deja.version + 1,
                           "emis": l.ecrire_date(maintenant), **voulu})
    neuve = cf.lire_corps(corps)
    try:
        neuve.exiger_gestionnaire(frozenset({zone}))
    except ErreurFederation as exc:
        raise ErreurFederation(exc.code, f"il faut garder en service connecteur-{zone} : sans lui, {zone} ne pourrait plus rien changer à cette passerelle") from exc
    return corps


def membre_en_clair(i: Inscrit) -> str:
    return (f"{i.nom}, pour {', '.join(sorted(i.zones)) or 'aucune zone'}" + (f", groupe {i.groupe}" if i.groupe else "")
            + (f" ; il n'entre pas ici, on le joint par {i.par}" if i.par else ""))


def differences(avant: cf.Configuration | None, apres: cf.Configuration) -> list[str]:
    """Tout ce qui change, sans rien abréger : ce qui n'est pas montré ne doit pas être signé."""
    a, b = ({i.nom: i for i in c.membres} if c else {} for c in (avant, apres))
    coupes = avant.coupures if avant else frozenset[str]()
    lignes = [f"AJOUTÉ {membre_en_clair(b[n])}" for n in sorted(b.keys() - a.keys())]
    lignes += [f"RETIRÉ {membre_en_clair(a[n])}" for n in sorted(a.keys() - b.keys())]
    lignes += [f"MODIFIÉ {membre_en_clair(b[n])}\n      avant : {membre_en_clair(a[n])}" for n in sorted(a.keys() & b.keys()) if a[n] != b[n]]
    lignes += [f"COUPÉ {n} : inscrit, mais rien n'est accepté de lui ni remis, sauf les documents signés" for n in sorted(apres.coupures - coupes)]
    lignes += [f"RÉTABLI {n}" for n in sorted((coupes - apres.coupures) & b.keys())]
    limites = (apres.reserve, apres.par_seconde)
    if avant is None or limites != (avant.reserve, avant.par_seconde):
        lignes.append(f"LIMITES par membre : {apres.reserve} messages d'avance, puis {apres.par_seconde} par seconde"
                      + (f" (avant : {avant.reserve} et {avant.par_seconde})" if avant else ""))
    return lignes


def _lire(args: argparse.Namespace) -> tuple[Path, Confiance, str, str, Signes, datetime]:
    dossier, maintenant = args.dossier.expanduser().absolute(), maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    organisation, passerelle = vues.organisation_de(confiance, args.zone), cf.nom_de_passerelle(args.passerelle, "passerelle")
    return dossier, confiance, organisation, passerelle, signes(dossier, passerelle, organisation, confiance, maintenant, args.zone), maintenant


def _voir(args: argparse.Namespace) -> None:
    if args.table is None:
        raise ErreurFederation("champ_invalide", "--voir demande --table")
    dossier, _, organisation, passerelle, deja, maintenant = _lire(args)
    corps = nouvelle(deja, organisation, args.zone, passerelle, do.lire_fichier(args.table.expanduser(), cf.MAX_CONFIGURATION), maintenant)
    avant, apres = cf.lire_corps(deja.corps) if deja.corps else None, cf.lire_corps(corps)
    lignes = differences(avant, apres)
    if not lignes and not deja.revoquees:
        raise ErreurFederation("rien_a_changer", "cette table est déjà la dernière signée")
    vues.ecrire(dossier, f"configuration-{passerelle}.json", vues.base(deja.corps, deja.revoquees), corps)
    print(f"Table de {apres.nom}, version {apres.version}. Ce qui change :\n   " + "\n   ".join(lignes or ["rien"]))
    if avant is None:
        print("C'est la première : elle remplacera toute la table du fichier local de la passerelle. Un membre qui n'est qu'inscrit là-bas n'entrera plus.")
    if deja.revoquees:
        print(f"À RELIRE EN ENTIER : signataire révoqué depuis, ou qui a rendu le rôle, version(s) {', '.join(map(str, deja.revoquees))}. Il a pu ajouter n'importe qui, et la suite l'a recopié. "
              "Voici toute la table qui sera signée :\n   "
              + "\n   ".join(differences(None, apres)))
    if deja.manquent:
        print(f"ATTENTION : il manque {deja.manquent} version(s) signée(s) dans {dossier / 'documents'}. Ce qui change est compté depuis la dernière d'ici.")
    print(f"empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def _confirmer(args: argparse.Namespace) -> None:
    if args.identite is None or args.table is not None:
        raise ErreurFederation("champ_invalide", "--confirmer demande --identite, sans --table : il signe ce que --voir a montré")
    dossier, confiance, organisation, passerelle, deja, maintenant = _lire(args)
    base, corps = vues.lire_montree(dossier / "a-confirmer" / f"configuration-{passerelle}.json", cf.MAX_CONFIGURATION, args.confirmer)
    c = cf.lire_corps(corps)
    vues.exiger_a_jour(base, vues.base(deja.corps, deja.revoquees), c.emis, maintenant)
    if (c.organisation, c.zone, c.passerelle) != (organisation, args.zone, passerelle):
        raise ErreurFederation("document_deplace", "cette vue est celle d'une autre zone ou d'une autre passerelle")
    signe = cf.signer_configuration(corps, vues.controleur(args.identite, args.zone))
    cf.verifier_configuration(signe, confiance, maintenant)
    chemin = vues.ranger(dossier, f"configuration-{passerelle}-{c.version}.json", signe)
    print(f"{chemin} : signé, sans effet d'ici là : à déposer dans la zone.\n"
          f"La passerelle ne l'accepte que si son fichier local nomme {args.zone} comme zone de gestion, et si aucune version {c.version} ou plus n'y est déjà. Son connecteur "
          "le dit ensuite par l'alerte « configuration_acceptee » ou « configuration_refusee ».")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("configuration", help="membres, coupures et limites d'une passerelle : --voir, puis --confirmer")
    c.add_argument("zone", help="zone de gestion, dont le contrôleur signe")
    c.add_argument("passerelle", help="nom entier, par exemple passerelle-1")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    c.add_argument("--table", type=Path, help='{"membres": […], "coupures": […], "limites": {…}} : l\'état voulu, en entier')
    c.add_argument("--identite", type=Path, help="dossier d'identité du contrôleur")
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")
    c.set_defaults(faire=lambda args: faire(_voir if args.voir else _confirmer, args))
