"""``montrer --groupe`` : membres, états et droits réels d'un groupe (contrat § 15). Lecture seule, sans clé ni terminal."""
from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import documents as do
from . import droits_admin as da
from . import lecture as l
from .adresses import Adresse
from .droits import ENTREE, MAX_DROITS, MON_GROUPE, SORTIE, Droits, Regle, _sujet_permis
from .erreurs import ErreurFederation
from .membres import PRINCIPAL, Type, lire_cn
from .numeros import Identifiants
from .verifier import _propre

SEPARATION_GROUPES = (
    "Séparation des groupes dans la zone : pas encore disponible. "
    "Aujourd'hui, les agents d'une même zone peuvent s'écrire directement, quel que soit leur groupe."
)
ETATS_CLAIRS = {
    "en_service": "en service",
    "bloque": "bloqué",
    "suspendu": "suspendu",
    "groupe_revoque": "groupe révoqué",
}
_TYPES_MEMBRES = (Type.AGENT, Type.TELEPHONE)
_DONNEURS_ORDRES = (Type.CONTROLEUR, Type.SOUSCONTROLEUR)


@dataclass(frozen=True)
class _Contexte:
    organisation: str
    zone: str
    groupe: str
    membres_g: tuple[str, ...]                     # sous-contrôleur compris, triés
    membres_par_type: dict[Type, tuple[str, ...]]  # membres hors sous-contrôleur
    groupe_de_machine: dict[str, str]              # machine -> groupe qualifié dans la zone

    @property
    def groupe_q(self) -> str:
        return f"{self.organisation}/{self.groupe}"

    @property
    def chef_nom(self) -> str:
        return f"{self.organisation}/{Type.SOUSCONTROLEUR.value}-{self.groupe}"


def _etat_membre(identifiants: Identifiants, zone: str, groupe_id: str, nom: str, revoque: bool) -> tuple[str, str | None]:
    if revoque:
        return "groupe_revoque", None
    valable = identifiants.nom_en_vigueur(zone, groupe_id, nom)
    if valable is None:
        return "bloque", None
    if identifiants.suspendu(zone, groupe_id, nom):
        return "suspendu", None
    return "en_service", valable


def _inter_sujet(a: str, b: str) -> str | None:
    if a == "*":
        return b
    if b == "*":
        return a
    if a == b:
        return a
    if a.endswith("/*") and b.endswith("/*"):
        return a if a.startswith(b[:-1]) else b if b.startswith(a[:-1]) else None
    if a.endswith("/*"):
        return b if b.startswith(a[:-1]) else None
    if b.endswith("/*"):
        return a if a.startswith(b[:-1]) else None
    return None


def _commun_sujets(a: Iterable[str], b: Iterable[str]) -> list[str]:
    communs = sorted({x for sa in a for sb in b if (x := _inter_sujet(sa, sb)) is not None})
    return [s for s in communs if not any(autre != s and _inter_sujet(s, autre) == s for autre in communs)]


def _inter_seg(a: str, b: str) -> str | None:
    return b if a == "*" else a if b == "*" or a == b else None


def _inter_instance(a: str | None, b: str | None) -> tuple[bool, str | None]:
    if a is None:
        return True, b
    if b is None or a == "*":
        return True, a if b is None else b
    if b == "*" or a == b:
        return True, a
    return False, None


def _inter_adresse(a: Adresse, b: Adresse) -> Adresse | None:
    kind, machine = _inter_seg(a.kind, b.kind), _inter_seg(a.machine, b.machine)
    ok_inst, instance = _inter_instance(a.instance, b.instance)
    if kind is None or machine is None or not ok_inst:
        return None
    return Adresse(kind, machine, instance)


def _inter_dest(a: Adresse | str, b: Adresse | str, membres_g: tuple[str, ...]) -> list[Adresse | str]:
    if isinstance(a, str) and isinstance(b, str):
        return [MON_GROUPE]
    if isinstance(a, str):
        return _inter_dest(b, a, membres_g)
    if isinstance(b, str):
        if a.kind == "*" and a.machine == "*" and a.instance in (None, "*"):
            return [MON_GROUPE]
        if a.machine == "*":
            return [Adresse(a.kind, m, a.instance) for m in membres_g]
        return [a] if a.machine in membres_g else []
    commun = _inter_adresse(a, b)
    return [commun] if commun is not None else []


def _commun_dests(a: Iterable[Adresse | str], b: Iterable[Adresse | str], membres_g: tuple[str, ...]) -> list[Adresse | str]:
    vus: dict[str, Adresse | str] = {}
    for x in a:
        for y in b:
            for c in _inter_dest(x, y, membres_g):
                vus[str(c)] = c
    return [vus[k] for k in sorted(vus)]


def _auteurs_communs(a: tuple[str, ...], b: tuple[str, ...]) -> tuple[str, ...]:
    if "*" in a:
        return b
    if "*" in b:
        return a
    return tuple(sorted(set(a) & set(b)))


def _groupe_couvert(requis: frozenset[str], groupes: tuple[str, ...]) -> bool:
    return "*" in groupes or requis <= set(groupes)


def _correspond_machine_seule(motif: Adresse, machine: str) -> bool:
    return motif.machine in ("*", machine) and motif.instance in (None, "*")


def _regle_autorise_chef_dest(r_d: Regle, type_: Type, auteurs_ok: tuple[str, ...] | None, groupes_auteur: frozenset[str],
                              chef_dest_machine: str, dans_son_groupe: bool, pour_ordres: bool, signataires: set[str]) -> bool:
    if type_ not in r_d.types or not _groupe_couvert(groupes_auteur, r_d.groupes):
        return False
    if auteurs_ok is not None and "*" not in r_d.auteurs and not (set(auteurs_ok) & set(r_d.auteurs)):
        return False
    if pour_ordres:
        if not r_d.ordres or (type_ is not Type.TELEPHONE and not (signataires & set(r_d.signataires_ordres))):
            return False
    elif not r_d.donnees:
        return False
    return any(dans_son_groupe if isinstance(d, str) else _correspond_machine_seule(d, chef_dest_machine) for d in r_d.destinataires)


def _filtrer_dest_par_heritage(regles: tuple[Regle, ...], ctx: _Contexte, type_: Type, sujets: list[str],
                               dests: list[Adresse | str], r_groupes: tuple[str, ...], r_chef_groupes: tuple[str, ...],
                               interne: bool, pour_ordres: bool, auteurs_r: tuple[str, ...]) -> list[tuple[list[str], list[str]]]:
    """Vérifie les points 1, 2 (groupes) et 3 (sous-contrôleur du destinataire) sur chaque couple (sujet, destination)."""
    if not interne:
        return [(sujets, [str(d) for d in dests])] if sujets and dests else []
    par_sujets: dict[tuple[str, ...], set[str]] = {}
    for dest in dests:
        if isinstance(dest, str):
            # ``@mon-groupe`` : tous les destinataires sont dans le groupe de l'auteur.
            if not _groupe_couvert(frozenset({ctx.groupe_q}), r_chef_groupes):
                continue
            ok_sujets = [s for s in sujets if _sujets_dest_ok(regles, s, type_, auteurs_r, frozenset({ctx.groupe_q}), ctx.groupe, True, pour_ordres)]
            if ok_sujets:
                par_sujets.setdefault(tuple(ok_sujets), set()).add(MON_GROUPE)
            continue
        if dest.machine == "*":
            # Un joker ne vaut que si chaque machine attribuée connue dans la zone passe les trois contrôles.
            toutes_ok = True
            ok_sujets = list(sujets)
            for _, gq in sorted(set(ctx.groupe_de_machine.items())):
                if not (_groupe_couvert(frozenset({gq}), r_groupes) and _groupe_couvert(frozenset({gq}), r_chef_groupes)):
                    toutes_ok = False
                    break
                chef_m = gq.partition("/")[2]
                ok_sujets = [s for s in ok_sujets if _sujets_dest_ok(regles, s, type_, auteurs_r, frozenset({ctx.groupe_q}), chef_m, gq == ctx.groupe_q, pour_ordres)]
                if not ok_sujets:
                    toutes_ok = False
                    break
            if toutes_ok and ok_sujets:
                par_sujets.setdefault(tuple(ok_sujets), set()).add(str(dest))
            continue
        gq = ctx.groupe_de_machine.get(dest.machine)
        if gq is None:
            if sujets:
                par_sujets.setdefault(tuple(sujets), set()).add(str(dest))
            continue
        if not (_groupe_couvert(frozenset({gq}), r_groupes) and _groupe_couvert(frozenset({gq}), r_chef_groupes)):
            continue
        chef_m = gq.partition("/")[2]
        ok_sujets = [s for s in sujets if _sujets_dest_ok(regles, s, type_, auteurs_r, frozenset({ctx.groupe_q}), chef_m, gq == ctx.groupe_q, pour_ordres)]
        if ok_sujets:
            par_sujets.setdefault(tuple(ok_sujets), set()).add(str(dest))
    return [(list(ss), sorted(ds)) for ss, ds in sorted(par_sujets.items())]


def _sujets_dest_ok(regles: tuple[Regle, ...], motif: str, type_: Type, auteurs_r: tuple[str, ...],
                    groupes_auteur: frozenset[str], chef_dest_machine: str, dans_son_groupe: bool, pour_ordres: bool) -> bool:
    """Vrai si une règle entière couvre tout le motif de sujet vers le sous-contrôleur du destinataire."""
    # Un seul motif ``r_d`` doit couvrir ``motif`` en entier : sinon, on n'annonce pas (jamais plus que la passerelle).
    auteurs = None if "*" in auteurs_r else auteurs_r
    for r_d in regles:
        if _regle_autorise_chef_dest(r_d, type_, auteurs, groupes_auteur, chef_dest_machine, dans_son_groupe, pour_ordres, set()):
            if any(_inter_sujet(motif, m_d) == motif for m_d in r_d.sujets):
                return True
    return False


def _types_auteur_permis(r: Regle, ctx: _Contexte) -> list[Type]:
    """Ne garde un type que si ``auteurs`` couvre ``*`` ou tous les membres actuels de ce type dans le groupe."""
    if "*" in r.auteurs:
        return [t for t in _TYPES_MEMBRES if t in r.types]
    res: list[Type] = []
    for t in _TYPES_MEMBRES:
        membres = ctx.membres_par_type.get(t, ())
        if t in r.types and membres and all(f"{ctx.organisation}/{t.value}-{m}" in r.auteurs for m in membres):
            res.append(t)
    return res


def _entree_permis(types: Iterable[str], sujets: list[str], destinataires: list[str], donnees: bool, ordres: bool) -> dict[str, Any]:
    return {
        "types": sorted(types),
        "sujets": sujets,
        "destinataires": destinataires,
        "donnees": donnees,
        "ordres": ordres,
    }


def _dedoublonner(entrees: list[dict[str, Any]]) -> list[dict[str, Any]]:
    vus: dict[str, dict[str, Any]] = {}
    for e in entrees:
        vus[json.dumps(e, ensure_ascii=False, separators=(",", ":"))] = e
    return [vus[k] for k in sorted(vus)]


def _permis_auteur(r: Regle, regles: tuple[Regle, ...], ctx: _Contexte, interne: bool) -> list[dict[str, Any]]:
    types_ok = _types_auteur_permis(r, ctx)
    if not types_ok:
        return []
    entrees: list[dict[str, Any]] = []
    # Exception : un membre vers son propre sous-contrôleur dans la zone ne dépend pas de l'héritage.
    if interne:
        dests_chef = [str(d) for d in _commun_dests(r.destinataires, (Adresse("*", ctx.groupe, None),), ctx.membres_g)]
        sujets_r = _commun_sujets(r.sujets, ("*",))
        if dests_chef and sujets_r:
            if r.donnees:
                entrees.append(_entree_permis((t.value for t in types_ok), sujets_r, dests_chef, True, False))
            if r.ordres and Type.TELEPHONE in types_ok:
                entrees.append(_entree_permis(("telephone",), sujets_r, dests_chef, False, True))
    if not r.donnees:
        return _dedoublonner(entrees)
    for r_chef in regles:
        if Type.SOUSCONTROLEUR not in r_chef.types or not r_chef.donnees:
            continue
        if "*" not in r_chef.auteurs and ctx.chef_nom not in r_chef.auteurs:
            continue
        sujets = _commun_sujets(r.sujets, r_chef.sujets)
        dests = _commun_dests(r.destinataires, r_chef.destinataires, ctx.membres_g)
        if not sujets or not dests:
            continue
        for t in types_ok:
            for ss, ds in _filtrer_dest_par_heritage(regles, ctx, t, sujets, dests, r.groupes, r_chef.groupes, interne, False, r.auteurs):
                entrees.append(_entree_permis((t.value,), ss, ds, True, False))
    # Regroupe les entrées identiques sur (sujets, destinataires, donnees, ordres) pour une sortie lisible.
    regroupes: dict[tuple[tuple[str, ...], tuple[str, ...], bool, bool], set[str]] = {}
    for e in entrees:
        cle = (tuple(e["sujets"]), tuple(e["destinataires"]), e["donnees"], e["ordres"])
        regroupes.setdefault(cle, set()).update(e["types"])
    return _dedoublonner([_entree_permis(ts, list(ss), list(ds), d, o) for (ss, ds, d, o), ts in regroupes.items()])


def _dests_dans_groupe(r: Regle, ctx: _Contexte) -> list[Adresse | str]:
    cibles = ctx.membres_g
    return _commun_dests(r.destinataires, (MON_GROUPE,), cibles)


def _permis_destinataire(r: Regle, regles: tuple[Regle, ...], ctx: _Contexte, sens: str) -> list[dict[str, Any]]:
    dests_g = _dests_dans_groupe(r, ctx)
    if not dests_g or not r.types or not r.auteurs:
        return []
    interne = sens == SORTIE
    entrees: list[dict[str, Any]] = []
    # En interne, un sous-contrôleur qui écrit directement à son membre ne passe pas par le point 3.
    if interne and r.donnees and Type.SOUSCONTROLEUR in r.types and ("*" in r.auteurs or ctx.chef_nom in r.auteurs):
        sujets_r = _commun_sujets(r.sujets, ("*",))
        if sujets_r:
            entrees.append(_entree_permis(("souscontroleur",), sujets_r, [str(d) for d in dests_g], True, False))
    for r_d in regles:
        types_ok = [t for t in r.types if t in r_d.types]
        auteurs_ok = _auteurs_communs(r.auteurs, r_d.auteurs)
        if not types_ok or not auteurs_ok:
            continue
        if interne and not _groupe_couvert(frozenset() if "*" in r.groupes else frozenset(r.groupes), r_d.groupes):
            if "*" not in r_d.groupes:
                continue
        auteur_est_du_groupe = interne and set(r.groupes) == {ctx.groupe_q}
        if not any(
            (auteur_est_du_groupe if isinstance(d, str) else _correspond_machine_seule(d, ctx.groupe))
            for d in r_d.destinataires
        ):
            continue
        sujets = _commun_sujets(r.sujets, r_d.sujets)
        if not sujets:
            continue
        if r.donnees and r_d.donnees:
            entrees.append(_entree_permis((t.value for t in types_ok), sujets, [str(d) for d in dests_g], True, False))
        # Un ordre n'est jamais remis à un téléphone, et un agent ne signe jamais d'ordre.
        if r.ordres and r_d.ordres and (set(r.signataires_ordres) & set(r_d.signataires_ordres)):
            donneurs = [t.value for t in types_ok if t in _DONNEURS_ORDRES]
            dests_sans_tel = [str(d) for d in dests_g if d == MON_GROUPE or lire_dest_non_tel(d, ctx)]
            if donneurs and dests_sans_tel:
                if MON_GROUPE not in dests_sans_tel:
                    entrees.append(_entree_permis(donneurs, sujets, dests_sans_tel, False, True))
    return _dedoublonner(entrees)


def lire_dest_non_tel(d: Adresse | str, ctx: _Contexte) -> bool:
    if isinstance(d, str):
        return False
    return d.machine not in ctx.membres_par_type.get(Type.TELEPHONE, ())


def _droits_groupe(droits_zone: list[Droits], bruts_par_avec: dict[str, dict[str, Any]], ctx: _Contexte) -> tuple[list[dict[str, Any]], set[int]]:
    """Retourne (entrées JSON, indices des entrées sans accord valable)."""
    resultats: list[dict[str, Any]] = []
    sans_accord: set[int] = set()
    for d in sorted(droits_zone, key=lambda x: x.avec):
        corps = bruts_par_avec.get(d.avec)
        if corps is None:
            continue
        interne = d.zone == d.avec
        attente = set(d.en_attente)
        for sens, brute, regle in da._lignes(corps, ctx.organisation):
            if "*" not in regle.groupes and ctx.groupe_q not in regle.groupes:
                continue
            en_attente = (sens, regle) in attente
            regles_actives = d.sortie if sens == SORTIE else d.entree
            if sens == SORTIE and any(t in regle.types for t in _TYPES_MEMBRES):
                permis = [] if en_attente else _permis_auteur(regle, regles_actives, ctx, interne)
                if en_attente:
                    sans_accord.add(len(resultats))
                resultats.append({"avec": d.avec, "sens": sens, "role": "auteur", "regle": brute, "permis": permis})
            if (sens == ENTREE or interne) and _dests_dans_groupe(regle, ctx) and regle.types:
                permis = [] if en_attente else _permis_destinataire(regle, regles_actives, ctx, sens)
                if en_attente:
                    sans_accord.add(len(resultats))
                resultats.append({"avec": d.avec, "sens": sens, "role": "destinataire", "regle": brute, "permis": permis})
    return resultats, sans_accord


def _construire(dossiers: list[Path], maintenant: datetime, zone: str, groupe: str) -> tuple[dict[str, Any], set[int], list[str]]:
    from .montrer import _Vue

    v = _Vue(dossiers, maintenant)
    try:
        v.confiance.zone(zone)
        if groupe == PRINCIPAL:
            raise ErreurFederation("groupe_invalide", f"« {PRINCIPAL} » n'est pas un sous-contrôleur : utiliser « montrer --zone {zone} »")
        l.machine_origine(groupe, "groupe")
        attributions = v.etat.attributions(v.confiance, maintenant)
        trouves = [o for o in v.confiance.zone(zone).organisations if (zone, f"{o}/{groupe}") in attributions.documents]
        if not trouves:
            raise ErreurFederation(
                "groupe_inconnu",
                f"aucune liste d'attribution en vigueur pour {groupe} dans {zone} : copier la dernière « attributions-{groupe}-*.json » dans documents/",
            )
        if len(trouves) > 1:
            raise ErreurFederation("groupe_invalide", f"plusieurs organisations déclarent le groupe {groupe} dans {zone}")
        org = trouves[0]
        attr = attributions.documents[zone, f"{org}/{groupe}"]
        revoque = v.confiance.groupe_exclu(org, groupe)
        chef_etat, chef_nom_vigueur = _etat_membre(v.identifiants, zone, f"{org}/{PRINCIPAL}", groupe, revoque)
        bruts_membres = sorted([*((m, "agent") for m in attr.agents), *((m, "telephone") for m in attr.telephones)])
        membres = []
        for nom, genre in bruts_membres:
            m_etat, m_nom_vigueur = _etat_membre(v.identifiants, zone, f"{org}/{groupe}", nom, revoque)
            membres.append({"nom": nom, "genre": genre, "etat": m_etat, "nom_en_vigueur": m_nom_vigueur})
        groupe_de_machine = {
            m: gq for (z, gq), a in attributions.documents.items() if z == zone for m in (*a.agents, *a.telephones)
        }
        ctx = _Contexte(
            organisation=org,
            zone=zone,
            groupe=groupe,
            membres_g=tuple(sorted({groupe, *attr.agents, *attr.telephones})),
            membres_par_type={Type.AGENT: tuple(sorted(attr.agents)), Type.TELEPHONE: tuple(sorted(attr.telephones))},
            groupe_de_machine=groupe_de_machine,
        )
        refuses = list(v.refuses())
        droits_zone = [d for d in v.droits if d.zone == zone]
        bruts_par_avec: dict[str, dict[str, Any]] = {}
        for d in droits_zone:
            docs = v.etat.documents(f"droits/{d.zone}/{d.avec}")
            if docs:
                bruts_par_avec[d.avec] = l.lire_objet(do.corps_de(docs[0]), MAX_DROITS)
        if revoque:
            droits_res, sans_accord = [], set[int]()
        else:
            droits_res, sans_accord = _droits_groupe(droits_zone, bruts_par_avec, ctx)
        etat_json: dict[str, Any] = {
            "v": 1,
            "zone": zone,
            "organisation": org,
            "groupe": groupe,
            "souscontroleur": {"nom": groupe, "etat": chef_etat, "nom_en_vigueur": chef_nom_vigueur},
            "membres": membres,
            "droits": droits_res,
            "separation_des_groupes": {"reglage": 25, "disponible": False},
            "documents_refuses": len(refuses),
        }
        return etat_json, sans_accord, refuses
    finally:
        v.r.fermer()


def _decrire_permis(p: dict[str, Any]) -> str:
    quoi = " et ".join(m for m in ("messages" if p["donnees"] else "", "ordres" if p["ordres"] else "") if m)
    types = ", ".join(p["types"])
    sujets = ", ".join(p["sujets"])
    dests = ", ".join(p["destinataires"])
    return f"{types} : {quoi}, sujets [{sujets}], vers [{dests}]"


def _texte(etat_json: dict[str, Any], sans_accord: set[int], refuses: list[str], maintenant: datetime) -> list[str]:
    from .montrer import LIMITE

    chef = etat_json["souscontroleur"]
    org, zone, groupe = etat_json["organisation"], etat_json["zone"], etat_json["groupe"]
    dites = [LIMITE, f"\nGROUPE {_propre(groupe)} de {_propre(org)}, zone {_propre(zone)}"]
    precision_chef = f", nom en vigueur : {_propre(chef['nom_en_vigueur'])}" if chef["nom_en_vigueur"] else ""
    ligne_chef = f"  Sous-contrôleur : {_propre(chef['nom'])} ({ETATS_CLAIRS[chef['etat']]}{precision_chef})"
    if chef["etat"] in ("bloque", "suspendu"):
        ligne_chef += " — cela ne bloque pas ses membres"
    dites += [ligne_chef, "\n  Membres"]
    if not etat_json["membres"]:
        dites.append("    aucun membre")
    else:
        for m in etat_json["membres"]:
            genre = "téléphone" if m["genre"] == "telephone" else "agent"
            nom_v = f", nom en vigueur : {_propre(m['nom_en_vigueur'])}" if m["nom_en_vigueur"] else ""
            dites.append(f"    {_propre(m['nom'])} ({genre}) : {ETATS_CLAIRS[m['etat']]}{nom_v}")
    dites.append("\n  Droits réels")
    if chef["etat"] == "groupe_revoque":
        dites.append("    groupe révoqué : aucun droit")
    elif not etat_json["droits"]:
        dites.append("    aucune règle visant ce groupe")
    else:
        for idx, d in enumerate(etat_json["droits"]):
            corps = {"zone": zone, "avec": d["avec"]}
            regle = da._lignes({**corps, "emis": l.ecrire_date(maintenant), SORTIE: [d["regle"]], ENTREE: []}, org)[0][2]
            dites.append(f"    avec {_propre(d['avec'])} ({d['sens']}, rôle {d['role']}) : {_propre(da.en_clair(corps, d['sens'], regle))}")
            if idx in sans_accord:
                dites.append("      SANS ACCORD VALABLE, donc fermé")
            elif not d["permis"]:
                dites.append("      SANS EFFET : le sous-contrôleur n'a pas ce droit")
            else:
                for p in d["permis"]:
                    dites.append(f"      permis : {_propre(_decrire_permis(p))}")
    dites += [f"\n  {SEPARATION_GROUPES}", "\nDOCUMENTS QUI NE COMPTENT PAS", *(f"  {_propre(x)}" for x in refuses or ["aucun"])]
    return [*dites, f"\nDate de cette machine : {maintenant:%Y-%m-%d %H:%M} (temps universel).", LIMITE]


def lignes_groupe(dossiers: list[Path], maintenant: datetime, zone: str, groupe: str, *, etat: bool = False) -> tuple[list[str], int]:
    """(lignes de sortie, code de sortie 0 ou 1)."""
    etat_json, sans_accord, refuses = _construire(dossiers, maintenant, zone, groupe)
    code = int(bool(refuses))
    if etat:
        return [json.dumps(etat_json, ensure_ascii=False, separators=(",", ":"))], code
    return _texte(etat_json, sans_accord, refuses, maintenant), code
