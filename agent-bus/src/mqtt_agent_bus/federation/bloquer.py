"""``bloquer`` : arrêter une machine volée ou perdue (contrat § 3 et § 15). Le contrôleur suffit, tout de suite, sans l'accord de personne : retirer un droit n'attend jamais.

``--voir`` montre ce qui s'arrête et l'empreinte du texte ; ``--confirmer`` signe ce texte et rien d'autre. Le blocage est définitif pour ce nom : seule la preuve d'un
administrateur désigne un remplaçant, qui reprend ses droits, ou lève le vol."""
from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import documents as do
from . import lecture as l
from . import vues
from .confiance import Confiance
from .erreurs import ErreurFederation
from .identifiants import MAX_IDENTIFIANTS, lire_identifiants, signer_identifiants, verifier_identifiants
from .membres import PRINCIPAL
from .numeros import Identifiants
from .reseau import maintenant_utc

_FICHIER = re.compile(r"identifiants-([1-9]\d{0,9})\.json")
VUE = "identifiants.json"


@dataclass(frozen=True)
class Signes:
    """Ce que disent les versions signées de ce dossier."""

    version: int = 0
    corps: str | None = None                       # de la dernière
    brules: dict[str, int] = field(default_factory=dict)      # le plus grand de **toutes** : une omission ne rend rien
    manquent: int = 0


def signes(dossier: Path, zone: str, organisation: str, confiance: Confiance, maintenant: datetime) -> Signes:
    trouves = {int(m[1]): p for p in (dossier / "documents").glob("identifiants-*.json") if (m := _FICHIER.fullmatch(p.name))}
    corps, brules = None, dict[str, int]()
    for version, chemin in sorted(trouves.items()):
        brut = do.lire_fichier(chemin, vues.taille(MAX_IDENTIFIANTS))
        d = verifier_identifiants(brut, confiance, min(maintenant, lire_identifiants(brut).emis))
        if (d.organisation, d.zone, d.groupe, d.version) != (organisation, zone, None, version):
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {d.version} de {d.organisation}, zone {d.zone}, groupe {d.groupe or 'principal'}")
        for m, n in d.brules.items():
            brules[m] = max(n, brules.get(m, 0))
        corps = do.corps_de(brut)
    return Signes(max(trouves, default=0), corps, brules, max(trouves, default=0) - len(trouves))


def numero_a_bloquer(nom: str, bloque: int, leve: bool) -> int | None:
    """``bloque`` : plus grand numéro mort. ``None`` : ce nom-là est déjà mort. Un vol levé a rendu son premier nom à la machine, sans que le numéro mort redescende :
    il faut alors monter d'un numéro, qui rend la levée sans effet pour toujours."""
    origine, numero = l.separer_numero(l.machine(nom, "machine"))
    if numero > bloque + 1:
        raise ErreurFederation("identifiant_inconnu", f"{nom} n'a jamais pu être donné : {origine} en est au numéro {bloque + 1} au plus")
    if numero > bloque:
        return numero
    if numero > 1 or not leve:
        return None
    if bloque >= l.NUMERO_MAX:
        raise ErreurFederation("numero_epuise", f"{origine} n'a plus de numéro libre : retirer ses droits")
    return bloque + 1


def nouveau(deja: Signes, organisation: str, zone: str, machines: Iterable[str], controleurs: frozenset[str], maintenant: datetime) -> tuple[str, dict[str, int]]:
    """(corps suivant, {nom donné: numéro bloqué}). Tout le reste est recopié."""
    corps: dict[str, Any] = l.lire_objet(deja.corps, MAX_IDENTIFIANTS) if deja.corps else {
        "v": 1, "organisation": organisation, "zone": zone, "groupe": None, "mandat": 1, "preuves": [], "suspendus": []}
    leves = {(o["machine"], o["brule"]) for p in corps["preuves"] if (o := l.lire_objet(p["texte"], MAX_IDENTIFIANTS))["valable"] == 1}
    brules, faits = dict(deja.brules), dict[str, int]()
    for nom in machines:
        origine = l.separer_numero(l.machine(nom, "machine"))[0]
        if origine in controleurs:
            raise ErreurFederation("machine_du_controleur", f"{origine} est la machine d'un contrôleur : son vol se déclare par un secours ou son successeur (§ 9), pas ici")
        bloque = brules.get(origine, 0)
        if numero := numero_a_bloquer(nom, bloque, (origine, bloque) in leves):
            brules[origine] = faits[nom] = numero
    texte = l.ecrire_json({**corps, "version": deja.version + 1, "emis": l.ecrire_date(maintenant), "brules": brules})
    return texte, faits


def lire(args: argparse.Namespace) -> tuple[Path, Confiance, str, Signes, datetime]:
    dossier, maintenant = args.dossier.expanduser().absolute(), maintenant_utc()
    confiance = Confiance.charger(dossier / "confiance.json")
    organisation = vues.organisation_de(confiance, args.zone)
    return dossier, confiance, organisation, signes(dossier, args.zone, organisation, confiance, maintenant), maintenant


def jugement(corps: str | None, dossier: Path, zone: str, confiance: Confiance, maintenant: datetime) -> Identifiants | None:
    """Ce que décidera une passerelle **neuve**, avec les réglages en vigueur : un administrateur bloqué n'y compte plus. ``None`` sans réglages."""
    reglages = do.en_vigueur(dossier, zone, confiance, maintenant)
    return reglages and Identifiants([lire_identifiants(l.ecrire_json({"corps": corps}))] if corps else [], [reglages[0]])


def dire_accords_morts(avant: Identifiants, apres: Identifiants, corps: str, organisation: str, zone: str) -> None:
    """Bloquer un administrateur éteint aussi ce qu'il avait accordé, là où cet accord n'a jamais été vu."""
    groupe, brules = f"{organisation}/{PRINCIPAL}", l.lire_objet(corps, MAX_IDENTIFIANTS)["brules"]
    for m, n in sorted(brules.items()):
        if n == avant.brule(zone, groupe, m) and (nom := avant.nom_en_vigueur(zone, groupe, m)) and apres.nom_en_vigueur(zone, groupe, m) != nom:
            print(f"   {nom} tient son nom d'un accord de cet administrateur. Les passerelles qui l'ont déjà vu la gardent ; une passerelle neuve la refusera.\n"
                  f"      Pour qu'elle passe partout, un autre administrateur l'autorise après ce blocage : remplacer {zone} {m}{' --lever' if nom == m else ''} --voir")


def dire_manquent(deja: Signes, dossier: Path) -> None:
    if deja.manquent:
        print(f"ATTENTION : il manque {deja.manquent} version(s) signée(s) dans {dossier / 'documents'} : un blocage fait par l'une d'elles n'est pas connu ici.")


def _voir(args: argparse.Namespace) -> None:
    if not args.machines:
        raise ErreurFederation("champ_invalide", "--voir demande au moins un nom de machine")
    dossier, confiance, organisation, deja, maintenant = lire(args)
    corps, faits = nouveau(deja, organisation, args.zone, args.machines, frozenset(a.machine for a in confiance.zone(args.zone).controleurs.values()), maintenant)
    for nom in dict.fromkeys(args.machines):
        if nom not in faits:
            print(f"{nom} est déjà bloqué. Si la machine à arrêter est un remplaçant, donner son nom entier (« .r2 », « .r3 »…).")
    if not faits:
        raise ErreurFederation("rien_a_changer", "tous ces noms sont déjà bloqués")
    reglages = do.en_vigueur(dossier, args.zone, confiance, maintenant)
    administrateurs = {l.separer_numero(n)[0] for n in reglages[0].administrateurs} if reglages else set()
    lire_identifiants(l.ecrire_json({"corps": corps}))
    vues.ecrire(dossier, VUE, deja.corps, corps)
    print(f"À bloquer pour toujours dans {args.zone}, au nom de {organisation} :")
    finals = l.lire_objet(corps, MAX_IDENTIFIANTS)["brules"]
    for nom in faits:
        origine = l.separer_numero(nom)[0]
        print(f"   {nom} : plus aucun message, ni envoyé ni reçu, dès que les passerelles ont ce document. Ses droits restent à son nom d'origine ; ils passeront à "
              f"{origine}.r{finals[origine] + 1} quand un administrateur l'autorisera.")
        if origine in administrateurs:
            print("      C'est aussi un administrateur : ses accords ne compteront plus. Bloqué, il ne revient que par le secours.")
    if avant := jugement(deja.corps, dossier, args.zone, confiance, maintenant):
        dire_accords_morts(avant, jugement(corps, dossier, args.zone, confiance, maintenant), corps, organisation, args.zone)
    print("Vérifiez chaque nom : l'outil ne sait pas quelles machines existent, une faute de frappe bloquerait un nom vide et laisserait passer la vraie.")
    dire_manquent(deja, dossier)
    print(f"empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def confirmer(args: argparse.Namespace) -> None:
    if args.identite is None or args.machines:
        raise ErreurFederation("champ_invalide", "--confirmer demande --identite, sans nom de machine : il signe ce que --voir a montré")
    dossier, confiance, organisation, deja, maintenant = lire(args)
    base, corps = vues.lire_montree(dossier / "a-confirmer" / VUE, MAX_IDENTIFIANTS, args.confirmer)
    d = lire_identifiants(l.ecrire_json({"corps": corps}))
    vues.exiger_a_jour(base, deja.corps, d.emis, maintenant)
    if (d.organisation, d.zone) != (organisation, args.zone):
        raise ErreurFederation("document_deplace", "cette vue est celle d'une autre zone")
    signe = signer_identifiants(corps, vues.controleur(args.identite, args.zone))
    verifier_identifiants(signe, confiance, maintenant)
    chemin = vues.ranger(dossier, f"identifiants-{d.version}.json", signe)
    print(f"{chemin} : signé, sans effet d'ici là : à déposer dans la zone tout de suite.\n"
          f"Si une autre machine a déjà signé une version {d.version} ou plus, cette version-ci sera ignorée : vérifier après le dépôt que la zone tient bien cette version.")


def faire(quoi: Callable[[argparse.Namespace], None], args: argparse.Namespace) -> None:
    try:
        quoi(args)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename} : {exc.strerror}") from exc


def arguments(c: argparse.ArgumentParser, machines: str) -> None:
    c.add_argument("zone")
    c.add_argument("machines", nargs="*", help=machines)
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    c.add_argument("--identite", type=Path, help="dossier d'identité du contrôleur")
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("bloquer", help="arrête une machine volée ou perdue : --voir, puis --confirmer")
    arguments(c, "nom exact, par exemple mobile-g, ou mobile-g.r2 pour son remplaçant")
    c.set_defaults(faire=lambda args: faire(_voir if args.voir else confirmer, args))
