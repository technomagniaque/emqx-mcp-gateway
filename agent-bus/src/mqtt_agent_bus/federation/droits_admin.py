"""Droits d'une zone, par l'outil d'administration (contrat § 15). Le contrôleur est souvent tenu par un agent, sans terminal :

``droits --voir``        écrit le texte exact dans ``a-confirmer/`` et montre ce qui change, ce qui attend un accord, et l'empreinte de ce texte ;
``droits --confirmer``   signe le texte de cette empreinte et rien d'autre, si la version en vigueur n'a pas bougé ;
``accorder``             un administrateur, au terminal, signe les règles en attente ; le contrôleur reprend son fichier par ``--accord``.

Un accord voyage avec sa règle. Retirée, elle le perd : remise plus tard, elle en redemande un."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import documents as do
from . import lecture as l
from .certificats import Signataire
from .confiance import Confiance
from .demandes import ecrire_tous
from .droits import (ENTREE, MAX_DROITS, MON_GROUPE, SORTIE, Droits, Regle, confirmer, lire_accord, lire_corps_droits, lire_document, octets_ouverture, signer_droits,
                     verifier_droits)
from .erreurs import ErreurFederation
from .membres import Type, lire_cn
from .numeros import Identifiants
from .preuves import empreinte_cle, empreinte_texte, lire_signee, preuve
from .reseau import maintenant_utc

VUE_VALABLE = timedelta(hours=24)
MAX_VUE = 2 * MAX_DROITS + 4096                    # le corps y est un texte, ses guillemets sont doublés
Ligne = tuple[str, dict[str, Any], Regle]          # (sens, règle telle qu'écrite, règle lue)


def _lignes(corps: dict[str, Any], organisation: str) -> list[Ligne]:
    return [(s, r, lire_accord(_texte(corps, organisation, s, r))[2].regle) for s in (SORTIE, ENTREE) for r in corps[s]]


def _texte(corps: dict[str, Any], organisation: str, sens: str, regle: dict[str, Any]) -> str:
    """Texte qu'un administrateur signe pour une règle."""
    return l.ecrire_json({"v": 1, "organisation": organisation, "zone": corps["zone"], "avec": corps["avec"], "emis": corps["emis"], "sens": sens, "regle": regle})


TYPES = {Type.AGENT: "agents", Type.CONTROLEUR: "contrôleurs", Type.SOUSCONTROLEUR: "sous-contrôleurs", Type.TELEPHONE: "téléphones"}


def _de(qualifie: str) -> str:
    organisation, _, nom = qualifie.partition("/")
    return f"{nom} de {organisation}"


def en_clair(corps: dict[str, Any], sens: str, r: Regle, plus: bool = True) -> str:
    """Une règle, dite à quelqu'un qui n'est pas du métier. ``plus`` : faux pour un retrait."""
    de, vers = (corps["zone"], corps["avec"]) if sens == SORTIE else (corps["avec"], corps["zone"])
    tous = "*" in r.auteurs
    noms = [a for a in r.auteurs if a != "*" and lire_cn(a.partition("/")[2]).type in r.types]
    raison = next((dit for vide, dit in (
        (not r.types or not (tous or noms), "personne n'y est autorisé à écrire"),
        (not r.donnees and not (r.ordres and (r.signataires_ordres or Type.TELEPHONE in r.types)), "ni messages, ni personne pour ordonner"),
        (not r.sujets, "aucun sujet"), (not r.destinataires, "aucun destinataire")) if vide), None)
    if raison:
        return f"règle de {de} vers {vers} sans effet : {raison}"
    qui = f"tous les {' et '.join(TYPES[t] for t in r.types)} de {de}" if tous else f"{', '.join(map(_de, noms))}, dans {de},"
    verbe = ("pourront" if plus else "ne pourront plus") if tous or len(noms) > 1 else ("pourra" if plus else "ne pourra plus")
    ordonnent = ", ".join(map(_de, r.signataires_ordres))
    if Type.TELEPHONE in r.types:                  # un téléphone ordonne à son contrôleur sans être nommé
        ordonnent += (", et " if ordonnent else "") + "les téléphones permis par cette règle, à leur propre contrôleur"
    ordres = f"DONNER DES ORDRES (signés par {ordonnent})" if r.ordres and ordonnent else ""
    quoi = " et ".join(m for m in ("écrire" if r.donnees else "", ordres) if m)
    a = "tout le monde" if any(str(d) == "*@*" for d in r.destinataires) else ", ".join("leur groupe" if d == MON_GROUPE else str(d) for d in r.destinataires)
    sujets = "tous les sujets" if "*" in r.sujets else "les sujets " + ", ".join(x[:-1] + "…" if x.endswith("/*") else x for x in r.sujets)
    groupes = ""
    if "*" not in r.groupes:
        # Une zone ne juge que ses propres groupes, et un membre sans groupe passe toujours : ne jamais dire la règle plus fermée qu'elle ne l'est.
        juges = "le destinataire est" if sens == ENTREE else "l'auteur et le destinataire sont chacun" if de == vers else "l'auteur est"
        nommes = f"du groupe {' ou '.join(map(_de, r.groupes))}, ou " if r.groupes else ""
        groupes = f", seulement si {juges} {nommes}sans groupe, comme un contrôleur"
    sans = "" if ordres else ", sans que personne puisse donner d'ordre" if r.ordres else ", sans pouvoir donner d'ordre"
    return f"{qui} {verbe} {quoi} à {a} dans {vers}, sur {sujets}{sans}{groupes}"


@dataclass(frozen=True)
class Signes:
    """Ce que disent les versions signées d'un couple de zones, dans ce dossier."""

    place: tuple[Droits, str] | None = None        # (droits, corps) de la dernière
    morts: frozenset[str] = frozenset()            # accords retirés : la passerelle ne les reprend jamais (``etat.accords_morts``)
    manquent: int = 0                              # versions absentes du dossier


def signes(dossier: Path, zone: str, avec: str, confiance: Confiance, maintenant: datetime) -> Signes:
    """Un accord présent dans une version et absent d'une suivante est mort. Si le signataire d'un retrait a été révoqué, la passerelle peut l'oublier ; pas l'outil :
    il demande alors un accord de trop, jamais un de moins."""
    motif = re.compile(rf"droits-{re.escape(avec)}-([1-9]\d{{0,9}})\.json")
    trouves = {int(m[1]): p for p in (dossier / "documents").glob("droits-*.json") if (m := motif.fullmatch(p.name))}
    place, vus, morts = None, set[str](), set[str]()
    for version, chemin in sorted(trouves.items()):
        brut = do.lire_fichier(chemin, MAX_VUE)
        corps = lire_document(brut, MAX_VUE, "document de droits")[0]
        d = verifier_droits(brut, confiance, min(maintenant, lire_corps_droits(corps).emis))
        if (d.zone, d.avec, d.version) != (zone, avec, version):
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {d.version} des droits de {d.zone} avec {d.avec}")
        presents = {o.empreinte for o in d.ouvertures}
        morts |= vus - presents
        vus |= presents
        place = d, corps
    return Signes(place, frozenset(morts), max(trouves, default=0) - len(trouves))


def _attente(corps: str, morts: frozenset[str], dossier: Path, confiance: Confiance, organisation: str, maintenant: datetime) -> list[Ligne]:
    """Règles sans accord valable, jugées comme par la passerelle avec les réglages en vigueur."""
    d = lire_corps_droits(corps)
    reglages = do.en_vigueur(dossier, d.zone, confiance, maintenant)
    muettes = confirmer(d, Identifiants(reglages=[reglages[0]] if reglages else []), confiance, morts).en_attente
    return [x for x in _lignes(l.lire_objet(corps, MAX_DROITS), organisation) if (x[0], x[2]) in muettes]


def _sha(corps: str) -> str:
    return hashlib.sha256(corps.encode("utf-8")).hexdigest()


def nouveaux_droits(deja: Signes, organisation: str, zone: str, avec: str, regles: str, accords: list[str], maintenant: datetime) -> tuple[str, list[str]]:
    """(corps suivant, ce qui change)."""
    place = deja.place
    voulu = l.lire_champs(l.lire_objet(regles, MAX_DROITS), {SORTIE: l.quelconque, ENTREE: l.quelconque}, "règles")
    ancien = l.lire_objet(place[1], MAX_DROITS) if place else {SORTIE: [], ENTREE: [], "ouvertures": [], "mandats": {organisation: 1}}
    corps = {"v": 1, "zone": zone, "avec": avec, "mandats": ancien["mandats"], "version": place[0].version + 1 if place else 1, "emis": l.ecrire_date(maintenant), **voulu,
             "ouvertures": []}
    lire_corps_droits(l.ecrire_json(corps))        # refuse une règle mal écrite avant de s'en servir
    avant = _lignes({**corps, SORTIE: ancien[SORTIE], ENTREE: ancien[ENTREE]}, organisation)
    apres = _lignes(corps, organisation)
    restent = {(s, r) for s, _, r in apres}
    for o in ancien["ouvertures"]:
        if _regle_de(o["texte"]) in restent and empreinte_texte(o["texte"]) not in deja.morts:
            corps["ouvertures"].append(o)
    connus = {o["texte"] for o in corps["ouvertures"]}
    lignes = [f"{mot} : {en_clair(corps, s, r, mot != 'retiré')}" for mot, a, b in (("retiré", avant, restent), ("nouveau", apres, {(s, r) for s, _, r in avant})) for s, _, r in a if (s, r) not in b]
    for fichier in accords:
        for o in l.lire_champs(l.lire_objet(fichier, MAX_DROITS), {"accords": l.liste(l.quelconque, 1000)}, "fichier d'accords")["accords"]:
            texte, _ = lire_signee(o, "accord", MAX_DROITS, octets_ouverture)
            if _regle_de(texte) not in restent:
                raise ErreurFederation("accord_sans_regle", "un accord porte sur une règle qui n'est pas dans ce document")
            if empreinte_texte(texte) in deja.morts:
                raise ErreurFederation("accord_retire", "cet accord a été retiré par une version signée : la passerelle ne le reprendra jamais. Demander un nouvel accord "
                                                        "(--voir sans lui, puis « accorder »)")
            if texte not in connus:
                corps["ouvertures"].append(o)
                connus.add(texte)
                lignes.append(f"accord reçu : {en_clair(corps, *_regle_de(texte))}")
    texte = l.ecrire_json(corps)
    lire_corps_droits(texte)
    return texte, lignes


def _regle_de(texte: str) -> tuple[str, Regle]:
    o = lire_accord(texte)[2]
    return o.sens, o.regle


def _organisation(confiance: Confiance, zone: str) -> str:
    organisations = confiance.zone(zone).organisations
    if len(organisations) != 1:
        raise ErreurFederation("pas_encore_code", "zone gérée à plusieurs : l'outil ne sait pas encore réunir leurs signatures")
    return organisations[0]


def _dire_attente(attente: list[Ligne], corps: str) -> None:
    objet = l.lire_objet(corps, MAX_DROITS)
    for s, _, r in attente:
        print(f"   attend l'accord d'un administrateur, sans effet d'ici là : {en_clair(objet, s, r)}")


def _voir(args: argparse.Namespace, dossier: Path, confiance: Confiance, maintenant: datetime) -> None:
    if args.regles is None:
        raise ErreurFederation("champ_invalide", "--voir demande --regles")
    organisation, deja = _organisation(confiance, args.zone), signes(dossier, args.zone, args.avec, confiance, maintenant)
    place = deja.place
    corps, lignes = nouveaux_droits(deja, organisation, args.zone, l.identifiant(args.avec, "avec"), do.lire_fichier(args.regles.expanduser(), MAX_DROITS),
                                    [do.lire_fichier(a.expanduser(), MAX_DROITS) for a in args.accord], maintenant)
    if not lignes:
        raise ErreurFederation("rien_a_changer", "ces droits sont déjà en vigueur")
    attente, vue = _attente(corps, deja.morts, dossier, confiance, organisation, maintenant), dossier / "a-confirmer" / f"droits-{args.avec}.json"
    vue.parent.mkdir(mode=0o700, exist_ok=True)
    neuf = vue.with_name(f".{vue.name}.{os.getpid()}")
    ecrire_tous({neuf: l.ecrire_json({"base": _sha(place[1]) if place else None, "corps": corps})})
    os.replace(neuf, vue)                          # une vue n'est pas signée : la suivante la remplace
    print(f"Droits de {args.zone} avec {args.avec}. Ce qui change :\n   " + "\n   ".join(lignes))
    _dire_attente(attente, corps)
    if deja.manquent:
        print(f"ATTENTION : il manque {deja.manquent} version(s) signée(s) dans {dossier / 'documents'}. Un accord retiré par l'une d'elles semblerait encore bon ici, "
              "alors que la passerelle le refuserait.")
    if attente:
        print(f"Pour l'accord, au terminal d'un administrateur :\n   mqtt-agent-bus admin accorder {vue} …")
    print(f"empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {_sha(corps)}")


def _lire_vue(chemin: Path) -> tuple[str | None, str]:
    c = l.lire_champs(l.lire_objet(do.lire_fichier(chemin, MAX_VUE), MAX_VUE), {"base": l.facultatif(l.empreinte_sha256), "corps": l.chaine(MAX_DROITS)}, "vue")
    return c["base"], c["corps"]


def _confirmer(args: argparse.Namespace, dossier: Path, confiance: Confiance, maintenant: datetime) -> None:
    if args.identite is None or args.regles is not None or args.accord:
        raise ErreurFederation("champ_invalide", "--confirmer demande --identite, sans --regles ni --accord : il signe ce que --voir a montré")
    base, corps = _lire_vue(dossier / "a-confirmer" / f"droits-{l.identifiant(args.avec, 'avec')}.json")
    if _sha(corps) != args.confirmer:
        raise ErreurFederation("empreinte_differente", "ce n'est pas le texte qui a été montré : refaire --voir")
    deja, d = signes(dossier, args.zone, args.avec, confiance, maintenant), lire_corps_droits(corps)
    place = deja.place
    if (_sha(place[1]) if place else None) != base or maintenant - d.emis > VUE_VALABLE:
        raise ErreurFederation("vue_depassee", "la version en vigueur a changé depuis, ou la vue a plus d'un jour : refaire --voir")
    if (d.zone, d.avec) != (args.zone, args.avec):
        raise ErreurFederation("document_deplace", "cette vue est celle d'une autre zone")
    organisation, identite = _organisation(confiance, args.zone), args.identite.expanduser().absolute()
    cle, cert = (identite / f"controleur-{args.zone}.{x}" for x in ("cle", "crt"))
    texte = do.lire_fichier(cle, 4096)
    if cle.stat().st_mode & 0o077:
        raise ErreurFederation("fichier_expose", f"{cle} : une clé ne doit être lisible que par son propriétaire (chmod 600)")
    signe = signer_droits(corps, [(organisation, Signataire(do.lire_fichier(cert, 8192), texte))])
    verifier_droits(signe, confiance, maintenant)
    chemin = dossier / "documents" / f"droits-{d.avec}-{d.version}.json"
    chemin.parent.mkdir(mode=0o700, exist_ok=True)
    ecrire_tous({chemin: signe})
    print(f"{chemin} : signé, à déposer dans la zone.")
    _dire_attente(_attente(corps, deja.morts, dossier, confiance, organisation, maintenant), corps)


def _droits(args: argparse.Namespace) -> None:
    dossier = args.dossier.expanduser().absolute()
    try:
        (_voir if args.voir else _confirmer)(args, dossier, Confiance.charger(dossier / "confiance.json"), maintenant_utc())
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename} : {exc.strerror}") from exc


def accorder_regles(chemin: Path, dossier: Path, cle: Path | None) -> None:
    """``accorder`` sur une vue de droits. Le terminal est déjà exigé."""
    if cle is None:
        raise ErreurFederation("champ_invalide", "une règle de droits demande la clé d'un administrateur (--cle)")
    confiance, maintenant = Confiance.charger(dossier / "confiance.json"), maintenant_utc()
    corps = _lire_vue(chemin)[1]
    objet = l.lire_objet(corps, MAX_DROITS)
    lus = lire_corps_droits(corps)
    zone = lus.zone
    organisation = _organisation(confiance, zone)
    deja = signes(dossier, zone, lus.avec, confiance, maintenant)
    attente, reglages = _attente(corps, deja.morts, dossier, confiance, organisation, maintenant), do.en_vigueur(dossier, zone, confiance, maintenant)
    if not attente or reglages is None:
        raise ErreurFederation("deja_accorde", f"{chemin} : aucune règle n'attend d'accord, ou la zone n'a pas de réglages")
    print("Ce que vous ouvrez :\n   " + "\n   ".join(en_clair(objet, s, r) for s, _, r in attente))
    do.demander_oui("Donner votre accord ?")
    ouverte = do.ouvrir_cle(cle.expanduser(), "Phrase de votre clé (rien ne s'affiche) : ")
    if empreinte_cle(ouverte.public_key()) not in do.comptent(reglages[0]):
        raise ErreurFederation("administrateur_inconnu", "cette clé n'est pas celle d'un administrateur de toute la zone, nommé dans les réglages en vigueur")
    date = l.ecrire_date(maintenant)
    textes = [_texte({**objet, "emis": date}, organisation, s, brute) for s, brute, _ in attente]
    preuves = [preuve(t, ouverte.public_key(), ouverte.sign(octets_ouverture(t), ec.ECDSA(hashes.SHA256()))) for t in textes]
    sortie = chemin.with_name(f"accord-{empreinte_texte(json.dumps(textes))[:16]}.json")
    ecrire_tous({sortie: l.ecrire_json({"accords": preuves})})
    print(f"{sortie} : à rendre au contrôleur, qui refait « droits --voir » avec --accord {sortie}")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("droits", help="ce que la zone permet avec une autre : --voir, puis --confirmer")
    c.add_argument("zone")
    c.add_argument("--avec", required=True, help="l'autre zone ; la même pour les droits internes")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    c.add_argument("--regles", type=Path, help='{"sortie": […], "entree": […]} : l\'état voulu, en entier')
    c.add_argument("--accord", type=Path, action="append", default=[], help="fichier rendu par « accorder »")
    c.add_argument("--identite", type=Path, help="dossier d'identité du contrôleur")
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")
    c.set_defaults(faire=_droits)
