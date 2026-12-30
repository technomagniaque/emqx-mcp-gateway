"""``montrer --groupe`` : membres, états et droits réels d'un groupe (contrat § 15). Lecture seule, sans clé ni terminal."""
from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import documents as do
from . import droits_admin as da
from . import lecture as l
from .adresses import Adresse
from .droits import ENTREE, MAX_DROITS, MON_GROUPE, SORTIE, Droits, Regle, _Demande, _obstacle, _refus, _sous_controleur
from .erreurs import ErreurFederation
from .membres import PRINCIPAL, Type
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
_KIND_TEMOIN = "z_k0_"
_SUJET_TEMOIN = "z_s0_"
_MACHINE_GEN = "z_m0_"


@dataclass(frozen=True)
class _Contexte:
    organisation: str
    zone: str
    groupe: str
    membres_g: tuple[str, ...]                     # sous-contrôleur compris, triés
    membres_par_type: dict[Type, tuple[str, ...]]  # membres hors sous-contrôleur
    groupe_de_machine: dict[str, str]              # machine -> groupe qualifié dans la zone
    agents_zone: tuple[tuple[str, str, str], ...]      # (org, machine, groupe_q)
    telephones_zone: tuple[tuple[str, str, str], ...]  # (org, machine, groupe_q)
    controleurs: tuple[tuple[str, str, str], ...]      # (org, machine, nom_qualifie)
    souscontroleurs: tuple[tuple[str, str], ...]       # (org, machine)

    @property
    def groupe_q(self) -> str:
        return f"{self.organisation}/{self.groupe}"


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


def _temoin_sujet(motif: str) -> str:
    if motif == "*":
        return f"{_SUJET_TEMOIN}/0"
    if motif.endswith("/*"):
        return f"{motif[:-1]}{_SUJET_TEMOIN}"
    return motif


def _temoin_adresse(motif: Adresse, machine_defaut: str = "z_sans_grp_") -> Adresse:
    return Adresse(
        _KIND_TEMOIN if motif.kind == "*" else motif.kind,
        machine_defaut if motif.machine == "*" else motif.machine,
        None if motif.instance in (None, "*") else motif.instance,
    )


def _passe_obstacle(regles: tuple[Regle, ...], zone: str, avec: str, sens: str,
                    type_: Type, origine: str, nom_auteur: str, groupe_auteur: str | None,
                    vers: Adresse, groupe_dest: str | None, sujet: str, nature: str, org: str) -> bool:
    """Appelle directement le juge de la passerelle ``droits._obstacle``."""
    zone_origine = zone if sens == SORTIE else avec
    e = SimpleNamespace(
        message=SimpleNamespace(nature=nature, sujet=sujet, zone_origine=zone_origine),
        origine=origine,
        auteur=SimpleNamespace(groupe=groupe_auteur, organisation=org),
    )
    return _obstacle(regles, e, zone, avec, type_, nom_auteur, vers, groupe_dest) is None


def _passe_regle_directe(r: Regle, zone: str, sens: str, type_: Type, origine: str, nom_auteur: str,
                         groupe_auteur: str | None, vers: Adresse, groupe_dest: str | None,
                         sujet: str, nature: str) -> bool:
    """Vérifie que ``r`` elle-même permet l'envoi direct sans mélange avec une autre règle."""
    zone_origine = zone if sens == SORTIE else ""
    de_l_auteur = frozenset({groupe_auteur} if groupe_auteur and zone == zone_origine else ())
    du_dest = frozenset({groupe_dest} if groupe_dest else ())
    chef_a, chef_d = _sous_controleur(groupe_auteur), _sous_controleur(groupe_dest)
    chef = nom_auteur if type_ is Type.SOUSCONTROLEUR else chef_a and chef_a[0]
    m_chef = origine if type_ is Type.SOUSCONTROLEUR else chef_a and chef_a[1]
    dans_son_groupe = chef is not None and (vers.machine == m_chef or chef_d is not None and chef == chef_d[0])
    m = SimpleNamespace(nature=nature, sujet=sujet)
    q = _Demande(type_, nom_auteur, vers, de_l_auteur | du_dest, False, dans_son_groupe)
    return _refus((r,), m, q) is None


def _juge_couple(r: Regle, regles_actives: tuple[Regle, ...], ctx: _Contexte, zone: str, avec: str, sens: str,
                 type_: Type, origine: str, nom_auteur: str, groupe_auteur: str | None,
                 vers: Adresse, groupe_dest: str | None, sujet: str, nature: str, org: str) -> bool:
    return (
        _passe_regle_directe(r, zone, sens, type_, origine, nom_auteur, groupe_auteur, vers, groupe_dest, sujet, nature)
        and _passe_obstacle(regles_actives, zone, avec, sens, type_, origine, nom_auteur, groupe_auteur, vers, groupe_dest, sujet, nature, org)
    )


def _adresses_concretes(regles_actives: tuple[Regle, ...]) -> list[Adresse]:
    return [d for r in regles_actives for d in r.destinataires if isinstance(d, Adresse) and d.machine != "*"]


def _dest_valide_pour_auteur(r: Regle, regles_actives: tuple[Regle, ...], ctx: _Contexte, zone: str, avec: str,
                             type_: Type, origine: str, sujet_temoin: str, dest: Adresse | str,
                             nature: str, interne: bool) -> list[str]:
    """Teste ``dest`` via ``_obstacle`` ; déplie un joker ou ``@mon-groupe`` si nécessaire, jamais plus que permis."""
    nom_auteur = f"{ctx.organisation}/{type_.value}-{origine}"
    if nature == "ordre":
        if type_ is not Type.TELEPHONE or not interne:
            return []
        if isinstance(dest, str):
            dest = Adresse("*", ctx.groupe, None)
        elif dest.machine not in ("*", ctx.groupe):
            return []
        else:
            dest = Adresse(dest.kind, ctx.groupe, dest.instance)
        vers = _temoin_adresse(dest)
        if _juge_couple(r, regles_actives, ctx, zone, avec, SORTIE, type_, origine, nom_auteur, ctx.groupe_q, vers, None, sujet_temoin, "ordre", ctx.organisation):
            return [str(dest)]
        return []

    if isinstance(dest, str):
        cibles = [(Adresse("*", m, None), ctx.groupe_de_machine.get(m)) for m in ctx.membres_g if m != origine]
        ok = [
            addr for addr, gd in cibles
            if _juge_couple(r, regles_actives, ctx, zone, avec, SORTIE, type_, origine, nom_auteur, ctx.groupe_q, _temoin_adresse(addr), gd, sujet_temoin, "message", ctx.organisation)
        ]
        if len(ok) == len(cibles) and ok:
            return [MON_GROUPE]
        return [str(a) for a in ok]

    if dest.machine == "*":
        if not interne:
            vers = _temoin_adresse(dest)
            if _juge_couple(r, regles_actives, ctx, zone, avec, SORTIE, type_, origine, nom_auteur, ctx.groupe_q, vers, None, sujet_temoin, "message", ctx.organisation):
                return [str(dest)]
            return []
        # C7 : en interne, sonder une machine sans groupe ET chaque machine connue de la zone.
        sondes: dict[tuple[str, str | None], None] = {("z_sans_grp_", None): None}
        for m, gq in ctx.groupe_de_machine.items():
            if m != origine:
                sondes[(m, gq)] = None
        for _, sc in ctx.souscontroleurs:
            if sc != origine:
                sondes[(sc, None)] = None
        for _, ctrl_m, _ in ctx.controleurs:
            if ctrl_m != origine:
                sondes[(ctrl_m, None)] = None
        tous_ok = all(
            _juge_couple(r, regles_actives, ctx, zone, avec, SORTIE, type_, origine, nom_auteur, ctx.groupe_q, _temoin_adresse(dest, m), gd, sujet_temoin, "message", ctx.organisation)
            for m, gd in sondes
        )
        if tous_ok:
            return [str(dest)]
        # Repli conservateur : adresses concrètes sûres (machines connues et cibles explicites des règles).
        cibles_repli: dict[str, Adresse] = {}
        connues = sorted({*ctx.membres_g, *ctx.groupe_de_machine, *(m for _, m, _ in ctx.controleurs), *(sc for _, sc in ctx.souscontroleurs)} - {origine})
        for m in connues:
            a = Adresse(dest.kind, m, dest.instance)
            cibles_repli[str(a)] = a
        for d_autre in _adresses_concretes(regles_actives):
            if d_autre.machine != origine:
                inter = _inter_adresse(dest, d_autre)
                if inter is not None:
                    cibles_repli[str(inter)] = inter
        return [
            k for k, a in sorted(cibles_repli.items())
            if _juge_couple(r, regles_actives, ctx, zone, avec, SORTIE, type_, origine, nom_auteur, ctx.groupe_q, _temoin_adresse(a), ctx.groupe_de_machine.get(a.machine), sujet_temoin, "message", ctx.organisation)
        ]

    gd = ctx.groupe_de_machine.get(dest.machine) if interne else None
    vers = _temoin_adresse(dest)
    if _juge_couple(r, regles_actives, ctx, zone, avec, SORTIE, type_, origine, nom_auteur, ctx.groupe_q, vers, gd, sujet_temoin, "message", ctx.organisation):
        return [str(dest)]
    return []


def _entree_permis(types: Iterable[str], sujets: list[str], destinataires: list[str], donnees: bool, ordres: bool) -> dict[str, Any]:
    return {
        "types": sorted(set(types)),
        "sujets": sorted(set(sujets)),
        "destinataires": sorted(set(destinataires)),
        "donnees": donnees,
        "ordres": ordres,
    }


def _regrouper_permis(entrees: list[dict[str, Any]]) -> list[dict[str, Any]]:
    par_td: dict[tuple[tuple[str, ...], tuple[str, ...], bool, bool], set[str]] = {}
    for e in entrees:
        cle = (tuple(e["types"]), tuple(e["destinataires"]), e["donnees"], e["ordres"])
        par_td.setdefault(cle, set()).update(e["sujets"])
    par_sd: dict[tuple[tuple[str, ...], tuple[str, ...], bool, bool], set[str]] = {}
    for (ts, ds, d, o), ss in par_td.items():
        sujets = _commun_sujets(ss, ("*",))
        cle = (tuple(sujets), ds, d, o)
        par_sd.setdefault(cle, set()).update(ts)
    vus: dict[str, dict[str, Any]] = {}
    for (ss, ds, d, o), ts in par_sd.items():
        e = _entree_permis(ts, list(ss), list(ds), d, o)
        vus[json.dumps(e, ensure_ascii=False, separators=(",", ":"))] = e
    return [vus[k] for k in sorted(vus)]


def _sujets_candidats_avec(r: Regle, regles_actives: tuple[Regle, ...]) -> list[str]:
    communs = set(r.sujets)
    for autre in regles_actives:
        communs.update(_commun_sujets(r.sujets, autre.sujets))
    return sorted(communs)


def _dests_candidats_avec(r: Regle, regles_actives: tuple[Regle, ...], membres_g: tuple[str, ...]) -> set[Adresse | str]:
    dests = set(r.destinataires)
    for autre in regles_actives:
        dests.update(_commun_dests(r.destinataires, autre.destinataires, membres_g))
    return dests


def _permis_auteur(r: Regle, regles_actives: tuple[Regle, ...], ctx: _Contexte, zone: str, avec: str,
                   interne: bool) -> tuple[list[dict[str, Any]], list[str]]:
    """Retourne ``(permis_json, membres_partiels)`` pour le rôle auteur."""
    types_r = [t for t in _TYPES_MEMBRES if t in r.types]
    if not types_r:
        return [], []
    sujets_cand = _sujets_candidats_avec(r, regles_actives)
    dests_cand = _dests_candidats_avec(r, regles_actives, ctx.membres_g)
    if interne:
        dests_cand.update(_commun_dests(r.destinataires, (Adresse("*", ctx.groupe, None),), ctx.membres_g))
    dests_triees = [d for _, d in sorted((str(x), x) for x in dests_cand)]

    entrees: list[dict[str, Any]] = []
    if "*" in r.auteurs:
        for t in types_r:
            for nature, dv, ov in (("message", True, False), ("ordre", False, True)):
                if (nature == "message" and not r.donnees) or (nature == "ordre" and (not r.ordres or t is not Type.TELEPHONE or not interne)):
                    continue
                for s in sujets_cand:
                    st = _temoin_sujet(s)
                    for d in dests_triees:
                        for dest_str in _dest_valide_pour_auteur(r, regles_actives, ctx, zone, avec, t, _MACHINE_GEN, st, d, nature, interne):
                            entrees.append(_entree_permis((t.value,), [s], [dest_str], dv, ov))

    permis = _regrouper_permis(entrees)
    if permis:
        return permis, []

    # C4 : si aucun générique ne passe, vérifier si un membre réel du groupe a quand même un droit via cette règle.
    partiels: list[str] = []
    for t in types_r:
        for m in ctx.membres_par_type.get(t, ()):
            trouve = False
            for nature in (("message",) if r.donnees else ()) + (("ordre",) if r.ordres and t is Type.TELEPHONE and interne else ()):
                for s in sujets_cand:
                    st = _temoin_sujet(s)
                    for d in dests_triees:
                        if _dest_valide_pour_auteur(r, regles_actives, ctx, zone, avec, t, m, st, d, nature, interne):
                            trouve = True
                            break
                    if trouve:
                        break
                if trouve:
                    break
            if trouve:
                partiels.append(m)
    return [], partiels


def _auteurs_pour_destinataire(r: Regle, regles_actives: tuple[Regle, ...], ctx: _Contexte, avec: str,
                                t: Type, nature: str, interne: bool,
                                orgs_avec: tuple[str, ...]) -> list[tuple[str, str, str | None, str]]:
    """Retourne ``[(origine, nom_qualifie, groupe_auteur, org_auteur), ...]``."""
    # C8 : un ordre venu d'une autre zone ne va jamais à un groupe.
    if nature == "ordre" and not interne:
        return []
    noms_auteurs = list(r.auteurs)
    if "*" in r.auteurs:
        noms_auteurs.extend(a for autre in regles_actives for a in autre.auteurs if a != "*")
    if not interne:
        cands: dict[tuple[str, str, str | None, str], None] = {}
        if "*" in r.auteurs:
            for o in orgs_avec:
                if t is Type.CONTROLEUR:
                    cands[(f"z_ctrl_{avec}", f"{o}/controleur-{avec}", None, o)] = None
                else:
                    cands[(_MACHINE_GEN, f"{o}/{t.value}-{_MACHINE_GEN}", None, o)] = None
        for a in noms_auteurs:
            if a == "*":
                continue
            org_a, _, cn = a.partition("/")
            if cn.startswith(f"{t.value}-"):
                orig = cn.removeprefix(f"{t.value}-")
                cands[(orig, a, None, org_a)] = None
        return list(cands)

    # C6 : en interne, un téléphone ne peut ordonner qu'à son propre sous-contrôleur.
    if nature == "ordre" and t is Type.TELEPHONE:
        tels = ctx.membres_par_type.get(Type.TELEPHONE, ())
        if tels:
            return [(m, f"{ctx.organisation}/telephone-{m}", ctx.groupe_q, ctx.organisation) for m in tels]
        if "*" in r.auteurs:
            return [(_MACHINE_GEN, f"{ctx.organisation}/telephone-{_MACHINE_GEN}", ctx.groupe_q, ctx.organisation)]
        return []

    cands_in: dict[tuple[str, str, str | None, str], None] = {}
    if t is Type.AGENT:
        for o, m, gq in ctx.agents_zone:
            cands_in[(m, f"{o}/agent-{m}", gq, o)] = None
        if "*" in r.auteurs:
            cands_in[(_MACHINE_GEN, f"{ctx.organisation}/agent-{_MACHINE_GEN}", f"{ctx.organisation}/{PRINCIPAL}", ctx.organisation)] = None
    elif t is Type.TELEPHONE:
        for o, m, gq in ctx.telephones_zone:
            cands_in[(m, f"{o}/telephone-{m}", gq, o)] = None
        if "*" in r.auteurs:
            cands_in[(_MACHINE_GEN, f"{ctx.organisation}/telephone-{_MACHINE_GEN}", f"{ctx.organisation}/{PRINCIPAL}", ctx.organisation)] = None
    elif t is Type.SOUSCONTROLEUR:
        for o, sc in ctx.souscontroleurs:
            cands_in[(sc, f"{o}/souscontroleur-{sc}", None, o)] = None
    elif t is Type.CONTROLEUR:
        for o, ctrl_m, nom_c in ctx.controleurs:
            cands_in[(ctrl_m, nom_c, None, o)] = None

    ctrl_par_nom = {nom_c: ctrl_m for _, ctrl_m, nom_c in ctx.controleurs}
    for a in noms_auteurs:
        if a == "*":
            continue
        org_a, _, cn = a.partition("/")
        if not cn.startswith(f"{t.value}-"):
            continue
        m = cn.removeprefix(f"{t.value}-")
        if t in _TYPES_MEMBRES:
            gq = ctx.groupe_de_machine.get(m) or f"{org_a}/{PRINCIPAL}"
            cands_in[(m, a, gq, org_a)] = None
        elif t is Type.CONTROLEUR:
            # C9 : les droits nomment controleur-<zone>, mais sa machine vient de confiance.json.
            cands_in[(ctrl_par_nom.get(a, m), a, None, org_a)] = None
        else:
            cands_in[(m, a, None, org_a)] = None
    return list(cands_in)


def _permis_destinataire(r: Regle, regles_actives: tuple[Regle, ...], ctx: _Contexte, zone: str, avec: str,
                         sens: str, orgs_avec: tuple[str, ...]) -> list[dict[str, Any]]:
    """Calcule ``permis`` pour le rôle destinataire en croisant les règles et en jugeant par ``_obstacle``."""
    interne = sens == SORTIE
    # C10 : croiser les destinataires de r avec ceux des autres règles avant de restreindre au groupe.
    dests_cand = _dests_candidats_avec(r, regles_actives, ctx.membres_g)
    dests_g = _commun_dests(dests_cand, (MON_GROUPE,), ctx.membres_g)
    if not dests_g or not r.types or not r.auteurs:
        return []

    sujets_cand = _sujets_candidats_avec(r, regles_actives)
    cibles_par_m: dict[str, list[Adresse]] = {}
    for d in dests_g:
        if isinstance(d, str):
            for m in ctx.membres_g:
                cibles_par_m.setdefault(m, []).append(Adresse("*", m, None))
        else:
            cibles_par_m.setdefault(d.machine, []).append(d)

    telephones_g = set(ctx.membres_par_type.get(Type.TELEPHONE, ()))
    entrees: list[dict[str, Any]] = []
    for t in r.types:
        for nature, dv, ov in (("message", True, False), ("ordre", False, True)):
            if (nature == "message" and not r.donnees) or (nature == "ordre" and (not r.ordres or t is Type.AGENT)):
                continue
            auteurs = _auteurs_pour_destinataire(r, regles_actives, ctx, avec, t, nature, interne, orgs_avec)
            if not auteurs:
                continue
            for s in sujets_cand:
                st = _temoin_sujet(s)
                for m_cible, adrs in sorted(cibles_par_m.items()):
                    if nature == "ordre" and m_cible in telephones_g:
                        continue
                    if nature == "ordre" and t is Type.TELEPHONE and m_cible != ctx.groupe:
                        continue
                    gd = ctx.groupe_de_machine.get(m_cible)
                    for adr in adrs:
                        vers = _temoin_adresse(adr)
                        if any(
                            _juge_couple(r, regles_actives, ctx, zone, avec, sens, t, orig, nom_a, ga, vers, gd, st, nature, org_a)
                            for orig, nom_a, ga, org_a in auteurs
                            if not (interne and orig == m_cible)
                        ):
                            entrees.append(_entree_permis((t.value,), [s], [str(adr)], dv, ov))
    return _regrouper_permis(entrees)


def _droits_groupe(droits_zone: list[Droits], bruts_par_avec: dict[str, dict[str, Any]], ctx: _Contexte,
                   orgs_par_avec: dict[str, tuple[str, ...]]) -> tuple[list[dict[str, Any]], set[int], dict[int, list[str]]]:
    """Retourne ``(entrées JSON, indices sans accord, indices avec effet partiel non annoncé)``."""
    resultats: list[dict[str, Any]] = []
    sans_accord: set[int] = set()
    partiels: dict[int, list[str]] = {}
    for d in sorted(droits_zone, key=lambda x: x.avec):
        corps = bruts_par_avec.get(d.avec)
        if corps is None:
            continue
        interne = d.zone == d.avec
        attente = set(d.en_attente)
        orgs_avec = orgs_par_avec.get(d.avec, (ctx.organisation,))
        for sens, brute, regle in da._lignes(corps, ctx.organisation):
            if "*" not in regle.groupes and ctx.groupe_q not in regle.groupes:
                continue
            en_attente = (sens, regle) in attente
            regles_actives = d.sortie if sens == SORTIE else d.entree
            if sens == SORTIE and any(t in regle.types for t in _TYPES_MEMBRES):
                if en_attente:
                    permis, membres_partiels = [], []
                    sans_accord.add(len(resultats))
                else:
                    permis, membres_partiels = _permis_auteur(regle, regles_actives, ctx, d.zone, d.avec, interne)
                    if not permis and membres_partiels:
                        partiels[len(resultats)] = membres_partiels
                resultats.append({"avec": d.avec, "sens": sens, "role": "auteur", "regle": brute, "permis": permis})
            if (sens == ENTREE or interne) and _commun_dests(regle.destinataires, (MON_GROUPE,), ctx.membres_g) and regle.types:
                if en_attente:
                    permis = []
                    sans_accord.add(len(resultats))
                else:
                    permis = _permis_destinataire(regle, regles_actives, ctx, d.zone, d.avec, sens, orgs_avec)
                resultats.append({"avec": d.avec, "sens": sens, "role": "destinataire", "regle": brute, "permis": permis})
    return resultats, sans_accord, partiels


def _construire(dossiers: list[Path], maintenant: datetime, zone: str, groupe: str) -> tuple[dict[str, Any], set[int], dict[int, list[str]], list[str]]:
    from .montrer import _Vue

    v = _Vue(dossiers, maintenant)
    try:
        z_obj = v.confiance.zone(zone)
        if groupe == PRINCIPAL:
            raise ErreurFederation("groupe_invalide", f"« {PRINCIPAL} » n'est pas un sous-contrôleur : utiliser « montrer --zone {zone} »")
        l.machine_origine(groupe, "groupe")
        attributions = v.etat.attributions(v.confiance, maintenant)
        trouves = [o for o in z_obj.organisations if (zone, f"{o}/{groupe}") in attributions.documents]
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
        agents_zone = tuple(sorted((gq.partition("/")[0], m, gq) for (z, gq), a in attributions.documents.items() if z == zone for m in a.agents))
        telephones_zone = tuple(sorted((gq.partition("/")[0], m, gq) for (z, gq), a in attributions.documents.items() if z == zone for m in a.telephones))
        souscontroleurs = tuple(sorted({(gq.partition("/")[0], gq.partition("/")[2]) for (z, gq) in attributions.documents if z == zone} | {(org, groupe)}))
        controleurs = tuple(sorted((o, adr.machine, f"{o}/controleur-{zone}") for o, adr in z_obj.controleurs.items()))
        ctx = _Contexte(
            organisation=org,
            zone=zone,
            groupe=groupe,
            membres_g=tuple(sorted({groupe, *attr.agents, *attr.telephones})),
            membres_par_type={Type.AGENT: tuple(sorted(attr.agents)), Type.TELEPHONE: tuple(sorted(attr.telephones))},
            groupe_de_machine=groupe_de_machine,
            agents_zone=agents_zone,
            telephones_zone=telephones_zone,
            controleurs=controleurs,
            souscontroleurs=souscontroleurs,
        )
        refuses = list(v.refuses())
        droits_zone = [d for d in v.droits if d.zone == zone]
        bruts_par_avec: dict[str, dict[str, Any]] = {}
        orgs_par_avec: dict[str, tuple[str, ...]] = {}
        for d in droits_zone:
            docs = v.etat.documents(f"droits/{d.zone}/{d.avec}")
            if docs:
                bruts_par_avec[d.avec] = l.lire_objet(do.corps_de(docs[0]), MAX_DROITS)
            if d.avec in v.confiance.zones:
                orgs_par_avec[d.avec] = v.confiance.zones[d.avec].organisations
        if revoque:
            droits_res, sans_accord, partiels = [], set[int](), dict[int, list[str]]()
        else:
            droits_res, sans_accord, partiels = _droits_groupe(droits_zone, bruts_par_avec, ctx, orgs_par_avec)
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
        return etat_json, sans_accord, partiels, refuses
    finally:
        v.r.fermer()


def _decrire_permis(p: dict[str, Any]) -> str:
    quoi = " et ".join(m for m in ("messages" if p["donnees"] else "", "ordres" if p["ordres"] else "") if m)
    types = ", ".join(p["types"])
    sujets = ", ".join(p["sujets"])
    dests = ", ".join(p["destinataires"])
    return f"{types} : {quoi}, sujets [{sujets}], vers [{dests}]"


def _texte(etat_json: dict[str, Any], sans_accord: set[int], partiels: dict[int, list[str]], refuses: list[str],
           maintenant: datetime) -> list[str]:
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
            elif idx in partiels:
                qui = f" ({', '.join(_propre(m) for m in partiels[idx])})" if partiels[idx] else ""
                dites.append(f"      vaut seulement pour une partie du groupe{qui} : non annoncé pour tout le type")
            elif not d["permis"]:
                dites.append("      SANS EFFET : le sous-contrôleur n'a pas ce droit")
            else:
                for p in d["permis"]:
                    dites.append(f"      permis : {_propre(_decrire_permis(p))}")
    dites += [f"\n  {SEPARATION_GROUPES}", "\nDOCUMENTS QUI NE COMPTENT PAS", *(f"  {_propre(x)}" for x in refuses or ["aucun"])]
    return [*dites, f"\nDate de cette machine : {maintenant:%Y-%m-%d %H:%M} (temps universel).", LIMITE]


def lignes_groupe(dossiers: list[Path], maintenant: datetime, zone: str, groupe: str, *, etat: bool = False) -> tuple[list[str], int]:
    """(lignes de sortie, code de sortie 0 ou 1)."""
    etat_json, sans_accord, partiels, refuses = _construire(dossiers, maintenant, zone, groupe)
    code = int(bool(refuses))
    if etat:
        return [json.dumps(etat_json, ensure_ascii=False, separators=(",", ":"))], code
    return _texte(etat_json, sans_accord, partiels, refuses, maintenant), code
