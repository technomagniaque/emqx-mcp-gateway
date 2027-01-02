"""``remplacer`` : donner les droits d'une machine bloquée à sa remplaçante, ou lever le vol (contrat § 3 et § 15). Il faut la preuve d'un administrateur, jamais le contrôleur seul :

``remplacer <zone> <machine>… --voir``           écrit les textes à autoriser dans ``a-confirmer/remplacement-….json`` ;
``accorder <ce fichier> --cle …``                un administrateur, au terminal, les signe et rend un fichier d'accord ;
``remplacer <zone> --accord <fichier> --voir``   montre le document complet et son empreinte ; ``--confirmer`` signe ce texte, comme ``bloquer``."""
from __future__ import annotations

import argparse
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import bloquer as bl
from . import documents as do
from . import lecture as l
from . import sortie_etat as se
from . import vues
from .confiance import Confiance
from .demandes import ROLES, ecrire_tous
from .erreurs import ErreurFederation
from .identifiants import MAX_AUTORISATION, MAX_ENTREES, MAX_IDENTIFIANTS, lire_autorisation, lire_identifiants, lire_preuve, octets_autorisation
from .numeros import Identifiants, Preuve
from .preuves import empreinte_cle, preuve
from .reseau import maintenant_utc

NOM = "remplacement-"


def jugement(corps: str | None, dossier: Path, zone: str, confiance: Confiance, maintenant: datetime, autres: Iterable[str]) -> Identifiants:
    juge = bl.jugement(corps, dossier, zone, confiance, maintenant, autres)
    if juge is None:
        raise ErreurFederation("reglages_absents", f"{dossier / 'documents'} : sans réglages signés, la zone n'a aucun administrateur, donc aucune preuve ne compte")
    return juge


def remplacees(*corps: str | None) -> set[tuple[str, int]]:
    """(machine, numéro mort) qui ont une remplaçante écrite, même si son accord est mort : une passerelle qui l'a vu le garde, et ne suivrait pas une levée."""
    return {(p.machine, p.brule) for c in corps if c for p in lire_identifiants(l.ecrire_json({"corps": c})).preuves if p.valable > 1}


def textes(machines: Iterable[str], lever: bool, deja: bl.Signes, juge: Identifiants, organisation: str, zone: str) -> list[str]:
    """Textes à faire signer par un administrateur."""
    faits = []
    bl.exiger_du_groupe(deja, machines)
    for nom in dict.fromkeys(machines):
        origine = l.machine_origine(nom, "machine")
        bloque, groupe = deja.mort(origine), deja.groupe_de(organisation, origine)
        if juge.est_une_cle(zone, groupe, origine):
            raise ErreurFederation("nom_de_cle", f"{origine} est la clé d'un administrateur, pas une machine : le secours en nomme une autre, sous un autre nom")
        if not bloque:
            raise ErreurFederation("machine_non_bloquee", f"{origine} n'est pas bloquée : la bloquer d'abord, sinon l'ancienne et la nouvelle se confondraient")
        if bloque >= l.NUMERO_MAX and not lever:
            raise ErreurFederation("numero_epuise", f"{origine} n'a plus de numéro libre : retirer ses droits")
        valable, actuel = 1 if lever else bloque + 1, juge.numero(zone, groupe, origine)
        if actuel == valable:
            raise ErreurFederation("rien_a_changer", f"{juge.nom_en_vigueur(zone, groupe, origine)} est déjà le nom valable")
        if lever and (actuel or (origine, bloque) in remplacees(deja.corps, *deja.autres)):
            raise ErreurFederation("deja_remplacee", f"{origine} a déjà une remplaçante, qui l'emporte sur une levée")
        if lever and not juge.reglages[organisation, zone].levee:
            raise ErreurFederation("levee_interdite", "les réglages de la zone interdisent de lever un vol : la remplacer")
        faits.append(l.ecrire_json({"v": 1, "organisation": organisation, "zone": zone, "machine": origine, "brule": bloque, "valable": valable}))
    return faits


def en_clair(p: Preuve) -> str:
    if p.valable == 1:
        return f"{p.machine} : vol levé. Cette machine-là retrouve son nom et tous ses droits : seulement si vous l'avez de nouveau en main, et l'avez vérifiée"
    return f"{p.machine} : remplacée par {p.machine}.r{p.valable}, qui reprend tous ses droits. L'ancienne reste bloquée pour toujours"


def certificat_a_faire(p: Preuve, groupe: str | None = None) -> str | None:
    """Le document rend les droits au nouveau nom ; seule une clé neuve, certifiée hors ligne à ce nom, permet d'entrer."""
    if p.valable == 1:
        return None
    nom = f"{p.machine}.r{p.valable}"
    debut = f"{nom} n'entrera qu'avec une clé neuve et un nouveau certificat à ce nom, signé hors ligne"
    role = next((r for r, prefixe in ROLES.items() if prefixe and nom.startswith(prefixe)), None)
    if role is None:
        return (f"{debut}, jamais avec une copie de l'ancienne clé. Un téléphone les obtient par une invitation à ce nom. Un ordinateur : sur la nouvelle machine, « demander agent {nom}{f' --groupe {groupe}' if groupe else ''} », puis "
                f"« certifier » hors ligne, puis « installer » ; s'il a un hub, refaire aussi « preparer serveur-de-zone » avec --machine {nom}{f'={groupe}' if groupe else ''} à la place de l'ancien nom, sinon il ne lira pas son courrier")
    return f"{debut} : sur la nouvelle machine, « demander {role} {nom.removeprefix(ROLES[role])} », puis « certifier » hors ligne, puis « installer »"


def nouveau(deja: bl.Signes, accords: Iterable[str], organisation: str, zone: str, maintenant: datetime) -> tuple[str, list[Preuve]]:
    """Corps suivant, avec les preuves reçues ; tout le reste est recopié."""
    if deja.corps is None and not deja.ailleurs:
        raise ErreurFederation("machine_non_bloquee", "aucune machine n'est bloquée dans ce dossier")
    corps, recues = bl.base(deja, organisation, zone), []
    connus = {(p["texte"], p["cle"]) for p in corps["preuves"]}        # le même texte signé par un autre compte : le premier est peut-être bloqué
    for fichier in accords:
        for brute in l.lire_champs(l.lire_objet(fichier, MAX_IDENTIFIANTS), {"preuves": l.liste(l.quelconque, MAX_ENTREES)}, "fichier d'accords")["preuves"]:
            o, z, p = lire_preuve(brute)
            if (o, z) != (organisation, zone):
                raise ErreurFederation("document_deplace", f"cet accord est pour {o}, zone {z}")
            if p.brule != deja.mort(p.machine):
                raise ErreurFederation("accord_depasse", f"{p.machine} : le numéro bloqué a changé depuis cet accord, qui ne sert plus à rien : en demander un autre")
            if (brute["texte"], brute["cle"]) not in connus:
                corps["preuves"].append(brute)
                connus.add((brute["texte"], brute["cle"]))
                recues.append(p)
    bl.exiger_du_groupe(deja, [p.machine for p in recues])
    if not recues:
        raise ErreurFederation("rien_a_changer", "ces accords sont déjà dans le document")
    return l.ecrire_json({**corps, "mandat": deja.mandat, "version": deja.version + 1, "emis": l.ecrire_date(maintenant), "brules": deja.brules}), recues


def _demander(args: argparse.Namespace, avertissements: list[str] | None = None) -> None:
    dossier, confiance, organisation, deja, maintenant = bl.lire(args)
    juge = jugement(deja.corps, dossier, args.zone, confiance, maintenant, deja.autres)
    voulus = textes(args.machines, args.lever, deja, juge, organisation, args.zone)
    contenu = l.ecrire_json({"textes": voulus})
    chemin = dossier / "a-confirmer" / f"{NOM}{vues.sha(contenu)[:16]}.json"
    chemin.parent.mkdir(mode=0o700, exist_ok=True)
    if not chemin.exists():
        ecrire_tous({chemin: contenu})
    lignes = [en_clair(lire_autorisation(t)[2]) for t in voulus]
    if avertissements is not None:
        se.emettre_vue(
            "remplacer",
            genre="demande",
            fichier=f"a-confirmer/{chemin.name}",
            empreinte=None,
            differences=lignes,
            avertissements=avertissements,
            peremption=None,
            accord_requis=True,
            demande_accord=f"a-confirmer/{chemin.name}",
            caches=se.chemins_a_masquer(args),
        )
        return
    print("À autoriser par un administrateur, sans effet d'ici là :")
    for ligne in lignes:
        print(f"   {ligne}")
    print(f"À son terminal :\n   mqtt-agent-bus admin accorder {chemin} …\npuis ici : remplacer {args.zone}{_pour(deja)} --accord <fichier rendu> --voir")


def _pour(deja: bl.Signes) -> str:
    return f" --groupe {deja.groupe}" if deja.groupe else ""


def _voir_dans(args: argparse.Namespace, avertissements: list[str] | None) -> None:
    if bool(args.machines) == bool(args.accord) or args.lever and args.accord:
        raise ErreurFederation("champ_invalide", "--voir demande des noms de machine, ou les fichiers rendus par « accorder » (--accord), pas les deux")
    if args.machines:
        return _demander(args, avertissements)
    dossier, confiance, organisation, deja, maintenant = bl.lire(args)
    corps, recues = nouveau(deja, [do.lire_fichier(a.expanduser(), MAX_IDENTIFIANTS) for a in args.accord], organisation, args.zone, maintenant)
    avant, juge = (jugement(c, dossier, args.zone, confiance, maintenant, deja.autres) for c in (deja.corps, corps))
    doubles = remplacees(corps, *deja.autres)
    if all(avant.numero(args.zone, deja.groupe_de(organisation, p.machine), p.machine) == p.valable for p in recues):
        raise ErreurFederation("rien_a_changer", "ces machines ont déjà ce nom : un accord de plus ne changerait rien")
    for p in recues:
        if juge.numero(args.zone, deja.groupe_de(organisation, p.machine), p.machine) != p.valable or p.valable == 1 and (p.machine, p.brule) in doubles:
            raise ErreurFederation("accord_sans_effet", f"{p.machine} : les passerelles ne suivraient pas cet accord (administrateur qui ne compte plus, levée interdite, ou déjà remplacée)")
    nom_vue = bl.vue(deja.groupe)
    vues.ecrire(dossier, nom_vue, vues.base(deja.corps, deja.revoquees), corps)
    if avertissements is not None:
        differences = [en_clair(p) for p in recues]
        for p in recues:
            if a_faire := certificat_a_faire(p, deja.membres.get(p.machine)):
                avertissements.append(f"RESTE À FAIRE : {a_faire}")
        bl.dire_a_relire(deja, corps)
        bl.dire_manquent(deja, dossier)
        se.emettre_vue(
            "remplacer",
            genre="brouillon",
            fichier=f"a-confirmer/{nom_vue}",
            empreinte=vues.sha(corps),
            differences=differences,
            avertissements=avertissements,
            peremption=l.ecrire_date(maintenant + vues.VALABLE),
            caches=se.chemins_a_masquer(args),
        )
        return
    print(f"Identifiants de {args.zone}{f', groupe {deja.groupe}' if deja.groupe else ''}, version {deja.version + 1}. Ce qui change :")
    for p in recues:
        print(f"   {en_clair(p)}")
        if a_faire := certificat_a_faire(p, deja.membres.get(p.machine)):
            print(f"      RESTE À FAIRE : {a_faire}")
    bl.dire_a_relire(deja, corps)
    bl.dire_manquent(deja, dossier)
    print(f"empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def _voir(args: argparse.Namespace) -> None:
    if getattr(args, "etat", False):
        with se.collecter_avertissements() as avertissements:
            _voir_dans(args, avertissements)
    else:
        _voir_dans(args, None)


def accorder_remplacement(chemin: Path, dossier: Path, cle: Path | None) -> None:
    """``accorder`` sur une demande de remplacement. Le terminal est déjà exigé ; chaque phrase montrée vient du texte même qui sera signé."""
    if cle is None:
        raise ErreurFederation("champ_invalide", "un remplacement demande la clé d'un administrateur (--cle)")
    maintenant = maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    voulus = l.lire_champs(l.lire_objet(do.lire_fichier(chemin, MAX_IDENTIFIANTS), MAX_IDENTIFIANTS), {"textes": l.liste(l.chaine(MAX_AUTORISATION), 1000)}, "demande")["textes"]
    lus = [lire_autorisation(t) for t in voulus]
    if len({(o, z) for o, z, _ in lus}) != 1:
        raise ErreurFederation("champ_invalide", "demande vide, ou pour plusieurs zones")
    organisation, zone, _ = lus[0]
    if organisation != vues.organisation_de(confiance, zone):
        raise ErreurFederation("organisation_hors_zone", f"{organisation} ne gère pas {zone}")
    deja = bl.completer(bl.signes(dossier, zone, organisation, confiance, maintenant), dossier, zone, organisation, confiance, maintenant)
    if perime := [p.machine for _, _, p in lus if deja.mort(p.machine) > p.brule]:
        raise ErreurFederation("accord_depasse", f"{', '.join(perime)} : bloquée de nouveau depuis cette demande")
    juge = jugement(deja.corps, dossier, zone, confiance, maintenant, deja.autres)
    print(f"Ce que vous autorisez dans {zone}, au nom de {organisation} :")
    for _, _, p in lus:
        print(f"   {en_clair(p)}")
        if deja.mort(p.machine) < p.brule:
            print("      ATTENTION : ce dossier ne connaît pas ce blocage. Ne dites oui que si on vous a annoncé la perte de cette machine : votre accord servira ensuite sans vous.")
    do.demander_oui("Donner votre accord ?")
    ouverte = do.ouvrir_cle(cle.expanduser(), "Phrase de votre clé (rien ne s'affiche) : ")
    qui = empreinte_cle(ouverte.public_key())
    if qui not in juge.juges(organisation, zone):
        if (sien := juge.responsables(organisation, zone).get(qui)) is None:
            raise ErreurFederation("administrateur_inconnu", "cette clé n'est pas celle d'un administrateur en règle dans les réglages en vigueur")
        if hors := [p.machine for _, _, p in lus if deja.membres.get(p.machine) != sien]:
            raise ErreurFederation("hors_du_groupe", f"{', '.join(hors)} : pas dans la liste de {sien}, et cette clé n'est responsable que de ce groupe. Il faut un administrateur de toute la zone")
    rendu = l.ecrire_json({"preuves": [preuve(t, ouverte.public_key(), ouverte.sign(octets_autorisation(t), ec.ECDSA(hashes.SHA256()))) for t in voulus]})
    sortie = chemin.with_name(f"accord-{vues.sha(rendu)[:16]}.json")
    ecrire_tous({sortie: rendu})
    print(f"{sortie} : à rendre au contrôleur, pour « remplacer {zone} --accord {sortie} --voir », avec --groupe si un sous-contrôleur signe")


def _remplacer(args: argparse.Namespace) -> None:
    se.exiger_sans_etat_sur_confirmer(args)
    if args.confirmer and (args.accord or args.lever):
        raise ErreurFederation("champ_invalide", "--confirmer signe ce que --voir a montré, sans --accord ni --lever")
    bl.faire(_voir if args.voir else bl.confirmer, args)


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("remplacer", help="donne les droits d'une machine bloquée à sa remplaçante, avec la preuve d'un administrateur")
    c.add_argument("--lever", action="store_true", help="machine retrouvée : elle reprend son nom, sans remplaçante")
    c.add_argument("--accord", type=Path, action="append", default=[], help="fichier rendu par « accorder »")
    bl.arguments(c, "nom d'origine de la machine bloquée, sans « .r2 »")
    c.set_defaults(faire=_remplacer)
