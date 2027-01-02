"""``bloquer`` : arrêter une machine volée ou perdue (contrat § 3 et § 15). Le contrôleur suffit, tout de suite, sans l'accord de personne : retirer un droit n'attend jamais.
Avec ``--groupe``, un sous-contrôleur fait de même pour les machines que lui confie le contrôleur, dans son propre document.

``--voir`` montre ce qui s'arrête et l'empreinte du texte ; ``--confirmer`` signe ce texte et rien d'autre. Le blocage est définitif pour ce nom : seule la preuve d'un
administrateur désigne un remplaçant, qui reprend ses droits, ou lève le vol."""
from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from . import documents as do
from . import lecture as l
from . import sortie_etat as se
from . import vues
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE
from .confiance import Confiance
from .erreurs import ErreurFederation
from .identifiants import MAX_ENTREES, MAX_IDENTIFIANTS, lire_identifiants, lire_preuve, signer_identifiants, verifier_identifiants
from .membres import PRINCIPAL, lire_cn, lire_groupe
from .nominations import MAX_NOMINATIONS
from .numeros import Identifiants
from .rejeu import Rejeu, vols_du_principal
from .reseau import maintenant_utc

_FICHIER = re.compile(r"identifiants-(?:(?P<groupe>.+)-)?(?P<version>[1-9]\d{0,9})\.json")


@dataclass(frozen=True)
class Signes:
    """Ce que disent les versions signées de ce dossier."""

    version: int = 0
    corps: str | None = None                       # de la dernière
    brules: dict[str, int] = field(default_factory=dict)      # le plus grand de **toutes** : une omission ne rend rien
    manquent: int = 0
    revoquees: tuple[int, ...] = ()                # versions d'un signataire révoqué depuis : leurs blocages comptent, le reste est à relire
    perdue: bool = False                           # la dernière en est une : une passerelle neuve la refuse
    mandat: int = 1                                # du prochain document
    reactives: tuple[str, ...] = ()                # suspendus dans une version, plus dans la dernière
    # Dit par ``completer`` : la passerelle réunit le document de toute la zone et ceux des groupes.
    groupe: str | None = None                      # ``None`` : le document de toute la zone
    autres: tuple[str, ...] = ()                   # corps des autres documents en vigueur ici
    ailleurs: Mapping[str, int] = field(default_factory=dict)         # leurs numéros bloqués
    membres: Mapping[str, str] = field(default_factory=dict)          # machine -> groupe, dans les listes du contrôleur
    groupes: Mapping[str, tuple[Mapping[str, int], str]] = field(default_factory=dict)    # groupe -> (brules max, dernier corps) des séries de groupe en vigueur
    juge: Identifiants | None = None                                  # jugement de la zone, pour filtrer les preuves valables du groupe
    tombes_ailleurs: Mapping[str, int] = field(default_factory=dict)  # plus grand numéro bloqué des autres séries, tombées comprises
    tombes_leves: frozenset[tuple[str, int]] = frozenset()            # levées valables vues dans le dossier, tombées comprises
    cert_pem: str = ""                                                # certificat du dernier document signé de cette série

    def mort(self, origine: str) -> int:
        """Plus grand numéro bloqué, tous documents réunis."""
        return max(self.brules.get(origine, 0), self.ailleurs.get(origine, 0))

    def groupe_de(self, organisation: str, origine: str) -> str:
        """Groupe qualifié où la passerelle juge cette machine."""
        return f"{organisation}/{self.membres.get(origine, PRINCIPAL)}"


def _versions(dossier: Path) -> dict[str | None, dict[int, Path]]:
    """Par groupe : version -> fichier. Le document de toute la zone est toujours là, vide au besoin."""
    trouves: dict[str | None, dict[int, Path]] = {None: {}}
    for p in (dossier / "documents").glob("identifiants-*.json"):
        if m := _FICHIER.fullmatch(p.name):
            trouves.setdefault(m["groupe"], {})[int(m["version"])] = p
    return trouves


def vue(groupe: str | None) -> str:
    return f"identifiants-{groupe}.json" if groupe else "identifiants.json"


def signes(dossier: Path, zone: str, organisation: str, confiance: Confiance, maintenant: datetime, suite: bool = True, groupe: str | None = None) -> Signes:
    """``suite`` : calculer aussi le mandat du prochain document, ce qui peut demander d'attendre. Un sous-contrôleur garde le sien : un vol du principal ne le change pas."""
    trouves = _versions(dossier).get(groupe, {})
    corps, brules, revoquees, suspendus, dernier, ecarte, dernier_brut = None, dict[str, int](), list[int](), set[str](), None, False, None
    admis = vues.admission(dossier, maintenant)
    for version, chemin in sorted(trouves.items()):
        brut = do.lire_fichier(chemin, vues.taille(MAX_IDENTIFIANTS))
        do.corps_de(brut)                          # refuse proprement ce qui n'est pas un document
        emis = min(maintenant, lire_identifiants(brut).emis)
        d, revoquee = vues.relire(lambda c, brut=brut, emis=emis: verifier_identifiants(brut, c, emis), confiance, lambda brut=brut: admis(brut))
        if (d.organisation, d.zone, d.groupe, d.version) != (organisation, zone, groupe, version):
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {d.version} de {d.organisation}, zone {d.zone}, groupe {d.groupe or 'principal'}")
        for m, n in d.brules.items():
            brules[m] = max(n, brules.get(m, 0))
        if revoquee or vues.du_voleur(brut, confiance):          # gardé par la déclaration de vol, il compte, mais personne d'honnête ne l'a relu
            revoquees.append(version)
        ecarte = revoquee
        suspendus |= d.suspendus
        corps, dernier, dernier_brut = do.corps_de(brut), d, brut
    mandat = dernier.mandat if dernier else 1
    if groupe is None:
        mandat = vues.mandat(dossier, confiance, organisation, zone, mandat, maintenant) if suite else 1
    cert_pem = l.lire_objet(dernier_brut, vues.taille(MAX_IDENTIFIANTS)).get("cert_pem", "") if dernier_brut else ""
    return Signes(max(trouves, default=0), corps, brules, max(trouves, default=0) - len(trouves), tuple(revoquees), ecarte, mandat,
                  tuple(sorted(suspendus - dernier.suspendus)) if dernier else (), groupe, cert_pem=cert_pem)


def _preuve_autorisee(juge: Identifiants | None, brute: dict[str, Any], organisation: str, zone: str,
                      groupe: str | None) -> dict[str, Any] | None:
    """Texte décodé de ``brute`` si c'est une preuve signée par un administrateur comptant dans la zone pour ``groupe``."""
    try:
        p_org, p_z, p_obj = lire_preuve(brute)
    except ErreurFederation:
        return None
    if (p_org, p_z) != (organisation, zone):
        return None
    if juge is not None:
        regl = juge.reglages.get((organisation, zone))
        if regl is None or not any(portee is None or portee == groupe for portee in juge._portees(regl, p_obj)):
            return None
    return l.lire_objet(brute["texte"], MAX_IDENTIFIANTS)


def completer(deja: Signes, dossier: Path, zone: str, organisation: str, confiance: Confiance, maintenant: datetime) -> Signes:
    """Ajoute ce que disent les autres documents, et les listes du contrôleur. Un autre document illisible ou mal signé ne compte pas à la passerelle : il est dit, et n'empêche
    pas de bloquer. Les documents tombés gardent leur numéro pour le choix du numéro suivant."""
    r = Rejeu([dossier], maintenant, tolerant=True)
    try:
        listes = r.etat.attributions(r.confiance, maintenant).documents
        juge_zone = r.etat.identifiants(r.confiance, maintenant)
    finally:
        r.fermer()
    membres = {m: chef.partition("/")[2] for (z, chef), a in listes.items() if z == zone and chef.partition("/")[0] == organisation for m in (*a.telephones, *a.agents)}
    autres, ailleurs, groupes = list[str](), dict[str, int](), dict[str, tuple[Mapping[str, int], str]]()
    tombes_ailleurs, tombes_leves = dict[str, int](), set[tuple[str, int]]()
    admis = vues.admission(dossier, maintenant)
    toutes_versions = _versions(dossier)
    for groupe in sorted(toutes_versions.keys(), key=lambda g: g or ""):
        trouves = toutes_versions.get(groupe, {})
        brules_g, dernier_corps, perdue_g = dict[str, int](), None, False
        for _, chemin in sorted(trouves.items()):
            try:
                brut = do.lire_fichier(chemin, vues.taille(MAX_IDENTIFIANTS))
                do.corps_de(brut)
                emis = min(maintenant, lire_identifiants(brut).emis)
                d_v, revoquee = vues.relire(lambda c, brut=brut, emis=emis: verifier_identifiants(brut, c, emis), confiance, lambda brut=brut: admis(brut))
                if (d_v.organisation, d_v.zone, d_v.groupe, d_v.version) != (organisation, zone, groupe, _FICHIER.fullmatch(chemin.name) and int(_FICHIER.fullmatch(chemin.name)["version"])):
                    raise ErreurFederation("document_deplace", f"{chemin} : mauvais document dans cette série")
            except ErreurFederation as exc:
                if groupe != deja.groupe:
                    se.avertir(f"ATTENTION : {vue(groupe).removesuffix('.json')} ({chemin.name}) : document non valable, ignoré ici : {exc}")
                continue
            corps_v = do.corps_de(brut)
            for p_raw in l.lire_objet(corps_v, MAX_IDENTIFIANTS)["preuves"]:
                cible = groupe if groupe is not None else membres.get(l.lire_objet(p_raw["texte"], MAX_IDENTIFIANTS)["machine"], PRINCIPAL)
                if (groupe is None or membres.get(l.lire_objet(p_raw["texte"], MAX_IDENTIFIANTS)["machine"]) == groupe):
                    if (o_p := _preuve_autorisee(juge_zone, p_raw, organisation, zone, cible)) is not None and o_p["valable"] == 1:
                        tombes_leves.add((o_p["machine"], o_p["brule"]))
            for m, n in d_v.brules.items():
                if groupe is None or membres.get(m) == groupe:
                    tombes_ailleurs[m] = max(n, tombes_ailleurs.get(m, 0))
                    if groupe != deja.groupe:
                        brules_g[m] = max(n, brules_g.get(m, 0))
            if groupe != deja.groupe:
                perdue_g = revoquee or vues.du_voleur(brut, confiance)
                dernier_corps = corps_v
        if groupe != deja.groupe and dernier_corps and not perdue_g:
            autres.append(dernier_corps)
            for m, n in brules_g.items():
                ailleurs[m] = max(n, ailleurs.get(m, 0))
            if groupe is not None:
                groupes[groupe] = (brules_g, dernier_corps)
    return replace(deja, autres=tuple(autres), ailleurs=ailleurs, membres=membres, groupes=groupes, juge=juge_zone,
                   tombes_ailleurs=tombes_ailleurs, tombes_leves=frozenset(tombes_leves))


def exiger_du_groupe(deja: Signes, machines: Iterable[str]) -> None:
    """Rien à dire sur le document de toute la zone. Un sous-contrôleur n'agit que sur ce que le contrôleur lui confie : ailleurs, la passerelle ignorerait son texte."""
    for nom in machines if deja.groupe else ():
        origine = l.separer_numero(l.machine(nom, "machine"))[0]
        if origine == deja.groupe:
            raise ErreurFederation("sous_controleur_lui_meme", f"{origine} : un sous-contrôleur ne se bloque ni ne se remplace lui-même, c'est au contrôleur de la zone")
        if deja.membres.get(origine) != deja.groupe:
            raise ErreurFederation("hors_du_groupe", f"{origine} n'est pas dans la liste de {deja.groupe} en vigueur dans ce dossier. Si elle vient d'y être mise, copier ici, dans documents/, "
                                   f"la dernière « attributions-{deja.groupe}-….json » ; sinon, c'est au contrôleur de la zone")


def _exiger_en_poste(deja: Signes, dossier: Path, zone: str, organisation: str, confiance: Confiance, maintenant: datetime, cn: str | None = None) -> None:
    """Un sous-contrôleur bloqué ou suspendu par le contrôleur ne décide plus rien. ``cn`` : celui qui signe, connu à ``--confirmer``."""
    if deja.groupe is None:
        return
    if confiance.groupe_exclu(organisation, deja.groupe):
        raise ErreurFederation("groupe_revoque", f"{deja.groupe} et tout son groupe sont révoqués")
    juge, groupe = _juge(None, dossier, zone, confiance, maintenant, deja.autres), f"{organisation}/{PRINCIPAL}"
    valable = juge.nom_en_vigueur(zone, groupe, deja.groupe)
    if valable is None or juge.suspendu(zone, groupe, deja.groupe) or cn and lire_cn(cn).nom != valable:
        raise ErreurFederation("sous_controleur_arrete", f"{deja.groupe} est bloqué ou suspendu, ou n'agit plus sous ce nom : c'est au contrôleur de la zone")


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


def base(deja: Signes, organisation: str, zone: str) -> dict[str, Any]:
    """Dernier corps de cette série, à recopier ; vide si elle n'a pas commencé."""
    return l.lire_objet(deja.corps, MAX_IDENTIFIANTS) if deja.corps else {
        "v": 1, "organisation": organisation, "zone": zone, "groupe": deja.groupe, "mandat": 1, "preuves": [], "suspendus": []}


def _preuve_valable(deja: Signes, brute: dict[str, Any], organisation: str, zone: str, groupe: str) -> dict[str, Any] | None:
    """Texte décodé de ``brute`` s'il s'agit d'une preuve signée par un administrateur comptant dans la zone pour ce groupe."""
    return _preuve_autorisee(deja.juge, brute, organisation, zone, groupe)


_MAX_SIG_B64 = ((MAX_SIGNATURE + 2) // 3) * 4   # base64 d'une signature DER maximale
_MARGE_CERT = 64                                # variation mineure d'un certificat renouvelé


def _taille_signee(corps: dict[str, Any], brules: Mapping[str, int], suspendus: set[str], deja: Signes, maintenant: datetime) -> int:
    """Taille estimée (ou exacte à la signature près) du document tel que signé, échappement JSON inclus."""
    texte = l.ecrire_json({**corps, "mandat": deja.mandat, "version": deja.version + 1, "emis": l.ecrire_date(maintenant),
                           "brules": dict(brules), "suspendus": sorted(suspendus)})
    if deja.cert_pem:
        marge = 256 if deja.revoquees else _MARGE_CERT
        return len(l.ecrire_json({"corps": texte, "cert_pem": deja.cert_pem, "sig": "A" * _MAX_SIG_B64}).encode("utf-8")) + marge
    return len(l.ecrire_json({"corps": texte, "cert_pem": "", "sig": "A" * _MAX_SIG_B64}).encode("utf-8")) + MAX_CERT_PEM


def _delta_echappe(objet: Any) -> int:
    """Majorant en octets d'un ajout une fois doublement encodé en JSON dans ``corps``."""
    return len(l.ecrire_json(l.ecrire_json(objet)).encode("utf-8"))


def _reprendre_des_groupes(deja: Signes, corps: dict[str, Any], brules: dict[str, int], suspendus: set[str],
                           machines: Iterable[str], organisation: str, zone: str, maintenant: datetime,
                           non_repris: list[str] | None = None) -> list[tuple[str, str, str, int]]:
    """Quand le contrôleur bloque un sous-contrôleur ou une machine d'un groupe, reprend ce qui manque et tient dans les bornes."""
    if deja.groupe is not None:
        return []
    brules_controleur = set(brules)
    connus = {(p["texte"], p["cle"]) for p in corps["preuves"]}
    repris: list[tuple[str, str, str, int]] = []
    taille_courante = _taille_signee(corps, brules, suspendus, deja, maintenant)

    def essayer_ajout(delta_octets: int, longueur_apres: int, appliquer: Callable[[], None], annuler: Callable[[], None]) -> bool:
        nonlocal taille_courante
        if longueur_apres > MAX_ENTREES:
            return False
        if taille_courante + delta_octets <= MAX_IDENTIFIANTS:
            appliquer()
            taille_courante += delta_octets
            return True
        appliquer()
        reel = _taille_signee(corps, brules, suspendus, deja, maintenant)
        if reel <= MAX_IDENTIFIANTS:
            taille_courante = reel
            return True
        annuler()
        return False

    for nom in dict.fromkeys(machines):
        origine = l.separer_numero(l.machine(nom, "machine"))[0]
        if origine in deja.groupes:
            g_brules, g_corps = deja.groupes[origine]
            g_doc = l.lire_objet(g_corps, MAX_IDENTIFIANTS)
            for m, n in sorted(g_brules.items()):
                if deja.membres.get(m) == origine and n > brules.get(m, 0):
                    deja_cle, ancien_n = m in brules, brules.get(m)

                    def _appliquer_b(m: str = m, n: int = n) -> None:
                        brules[m] = n

                    def _annuler_b(m: str = m, ancien_n: int | None = ancien_n) -> None:
                        if ancien_n is None:
                            del brules[m]
                        else:
                            brules[m] = ancien_n

                    if essayer_ajout(_delta_echappe({m: n}), len(brules) + (0 if deja_cle else 1), _appliquer_b, _annuler_b):
                        repris.append((origine, "brule", m, n))
                    elif non_repris is not None:
                        non_repris.append(m)
            for m in sorted(g_doc["suspendus"]):
                if deja.membres.get(m) == origine and m not in suspendus:
                    if essayer_ajout(_delta_echappe(m), len(suspendus) + 1, lambda m=m: suspendus.add(m), lambda m=m: suspendus.remove(m)):
                        repris.append((origine, "suspendu", m, 0))
                    elif non_repris is not None:
                        non_repris.append(m)
            for brute in g_doc["preuves"]:
                if (brute["texte"], brute["cle"]) in connus:
                    continue
                o = _preuve_valable(deja, brute, organisation, zone, origine)
                if o is None or deja.membres.get(o["machine"]) != origine:
                    continue
                if o["valable"] == 1 and o["machine"] in brules_controleur:
                    continue
                if essayer_ajout(_delta_echappe(brute), len(corps["preuves"]) + 1, lambda b=brute: corps["preuves"].append(b), corps["preuves"].pop):
                    connus.add((brute["texte"], brute["cle"]))
                    repris.append((origine, "preuve", o["machine"], o["valable"]))
                elif non_repris is not None:
                    non_repris.append(f"preuve de {o['machine']}")
        elif (g := deja.membres.get(origine)) in deja.groupes and origine in brules:
            g_doc = l.lire_objet(deja.groupes[g][1], MAX_IDENTIFIANTS)
            for brute in g_doc["preuves"]:
                if (brute["texte"], brute["cle"]) in connus:
                    continue
                o = _preuve_valable(deja, brute, organisation, zone, g)
                if o is None:
                    continue
                if o["machine"] == origine and o["brule"] == brules[origine] and o["valable"] > brules[origine]:
                    if essayer_ajout(_delta_echappe(brute), len(corps["preuves"]) + 1, lambda b=brute: corps["preuves"].append(b), corps["preuves"].pop):
                        connus.add((brute["texte"], brute["cle"]))
                        repris.append((g, "preuve", o["machine"], o["valable"]))
                    elif non_repris is not None:
                        non_repris.append(f"preuve de {o['machine']}")
    return repris


def nouveau(deja: Signes, organisation: str, zone: str, machines: Iterable[str], controleurs: frozenset[str], maintenant: datetime,
            suspendre: Iterable[str] = (), repris_out: list[tuple[str, str, str, int]] | None = None,
            non_repris_out: list[str] | None = None,
            suspendues_epuisees_out: list[str] | None = None) -> tuple[str, dict[str, int]]:
    """(corps suivant, {nom donné: numéro bloqué}). Tout le reste est recopié."""
    corps = base(deja, organisation, zone)
    exiger_du_groupe(deja, machines)
    leves = set(deja.tombes_leves)
    for p in corps["preuves"]:
        if (o_p := _preuve_autorisee(deja.juge, p, organisation, zone, deja.groupe)) is not None and o_p["valable"] == 1:
            leves.add((o_p["machine"], o_p["brule"]))
    brules, faits = dict(deja.brules), dict[str, int]()
    suspendus = set(corps["suspendus"])
    for nom in machines:
        origine, demande = l.separer_numero(l.machine(nom, "machine"))
        if origine in controleurs:
            raise ErreurFederation("machine_du_controleur", f"{origine} est la machine d'un contrôleur : son vol se déclare par un secours ou son successeur (§ 9), pas ici")
        bloque = max(brules.get(origine, 0), deja.ailleurs.get(origine, 0), deja.tombes_ailleurs.get(origine, 0))
        try:
            numero = numero_a_bloquer(nom, bloque, (origine, bloque) in leves)
        except ErreurFederation as exc:
            if exc.code != "numero_epuise":
                raise
            if origine not in suspendus:
                suspendus.add(origine)
                if suspendues_epuisees_out is not None:
                    suspendues_epuisees_out.append(origine)
            continue
        if numero is None and max(demande, bloque) > brules.get(origine, 0):
            numero = max(demande, bloque)         # bloqué par un autre document seulement : celui-ci le dira aussi au plus grand numéro vu
        if numero:
            brules[origine] = faits[nom] = numero
    for nom in suspendre:
        if nom not in deja.reactives:
            raise ErreurFederation("identifiant_inconnu", f"{nom} : --suspendre ne reprend qu'une suspension déjà faite puis levée dans ce dossier")
        suspendus.add(nom)
    repris = _reprendre_des_groupes(deja, corps, brules, suspendus, machines, organisation, zone, maintenant, non_repris_out)
    if repris_out is not None:
        repris_out.extend(repris)
    texte = l.ecrire_json({**corps, "mandat": deja.mandat, "version": deja.version + 1, "emis": l.ecrire_date(maintenant), "brules": brules, "suspendus": sorted(suspendus)})
    return texte, faits


def lire(args: argparse.Namespace) -> tuple[Path, Confiance, str, Signes, datetime]:
    dossier, maintenant = args.dossier.expanduser().absolute(), maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    organisation, groupe = vues.organisation_de(confiance, args.zone), getattr(args, "groupe", None)
    if confiance.histoire(organisation, args.zone) is None and vols_du_principal(dossier, args.zone):
        raise ErreurFederation("vol_non_prouve", "ce dossier contient un vol du contrôleur principal, mais il n'est pas admis : continuer ferait comme si le voleur tenait encore le rôle. "
                               "Voir pourquoi avec « declarer-vol », ou recopier du dossier d'une passerelle ce qui manque ici")
    if groupe is None and not getattr(args, "reprendre_les_blocages", False):
        _exiger_choix(dossier, args.zone, organisation, confiance, maintenant)
    deja = completer(signes(dossier, args.zone, organisation, confiance, maintenant, groupe=groupe), dossier, args.zone, organisation, confiance, maintenant)
    _exiger_en_poste(deja, dossier, args.zone, organisation, confiance, maintenant)
    return dossier, confiance, organisation, deja, maintenant


def _exiger_choix(dossier: Path, zone: str, organisation: str, confiance: Confiance, maintenant: datetime) -> None:
    """Refus si le prochain texte reprenait à son compte le blocage d'un juge ou d'un successeur fait par quelqu'un qui n'a plus le rôle : signé par le
    titulaire, honnête, ce blocage ferait taire l'administrateur même contre celui qui l'a voulu."""
    reglages, histoire, textes = do.en_vigueur(dossier, zone, confiance, maintenant), confiance.histoire(organisation, zone), dossier / "documents"
    if histoire is None:
        return
    proteges = {l.separer_numero(n)[0] for n in (reglages[0].administrateurs if reglages else ())} | histoire.nommes
    proteges |= {l.separer_numero(x["nom"])[0] for p in textes.glob("nominations-*.json") for x in l.lire_objet(do.corps_de(do.lire_fichier(p, MAX_NOMINATIONS)), MAX_NOMINATIONS)["nominations"]}
    vises = dict[str, str]()
    for _, chemin in sorted(_versions(dossier)[None].items()):
        brut = do.lire_fichier(chemin, vues.taille(MAX_IDENTIFIANTS))
        try:
            d = verifier_identifiants(brut, confiance, maintenant)
        except ErreurFederation:
            continue
        if not d.laisse:
            vises = {}                              # le titulaire a déjà signé la suite, en connaissance de cause
        elif d.empreinte not in confiance.cites(organisation, zone):
            nu = lire_identifiants(brut)
            vises |= dict.fromkeys(proteges & {*nu.brules, *nu.suspendus}, f"{d.signataire}, dans {chemin.name}")
    if vises:
        raise ErreurFederation("choix_requis", "; ".join(f"{m} est bloqué ou suspendu par {qui}" for m, qui in sorted(vises.items())) + ". Ce signataire n'a plus le rôle, et ce nom peut "
                               "juger ou succéder. Si sa clé a pu être volée, l'accuser D'ABORD : « declarer-vol » avec --certificat. Signer la suite avant ferait taire cet "
                               "administrateur contre lui ; il ne resterait que deux secours. Si le blocage est voulu : --reprendre-les-blocages")


def jugement(corps: str | None, dossier: Path, zone: str, confiance: Confiance, maintenant: datetime, autres: Iterable[str] = ()) -> Identifiants | None:
    """Ce que décidera une passerelle **neuve**, avec les réglages en vigueur : un administrateur bloqué n'y compte plus. ``None`` sans réglages."""
    juge = _juge(corps, dossier, zone, confiance, maintenant, autres)
    return juge if juge.reglages else None


def _juge(corps: str | None, dossier: Path, zone: str, confiance: Confiance, maintenant: datetime, autres: Iterable[str]) -> Identifiants:
    reglages = do.en_vigueur(dossier, zone, confiance, maintenant)
    return Identifiants([lire_identifiants(l.ecrire_json({"corps": c})) for c in (corps, *autres) if c], [reglages[0]] if reglages else [])


def dire_accords_morts(avant: Identifiants, apres: Identifiants, corps: str, organisation: str, zone: str, deja: Signes) -> None:
    """Bloquer un administrateur éteint aussi ce qu'il avait accordé, là où cet accord n'a jamais été vu."""
    pour = f" --groupe {deja.groupe}" if deja.groupe else ""
    for m, n in sorted(l.lire_objet(corps, MAX_IDENTIFIANTS)["brules"].items()):
        groupe = deja.groupe_de(organisation, m)
        if n == avant.brule(zone, groupe, m) and (nom := avant.nom_en_vigueur(zone, groupe, m)) and apres.nom_en_vigueur(zone, groupe, m) != nom:
            se.avertir(f"{nom} tient son nom d'un accord de cet administrateur. Les passerelles qui l'ont déjà vu la gardent ; une passerelle neuve la refusera.\n"
                       f"      Pour qu'elle passe partout, un autre administrateur l'autorise après ce blocage : remplacer {zone} {m}{pour}{' --lever' if nom == m else ''} --voir", "   ")


def dire_a_relire(deja: Signes, corps: str) -> None:
    c = l.lire_objet(corps, MAX_IDENTIFIANTS)
    lignes = [f"{m} : bloqué jusqu'au numéro {n}" for m, n in sorted(c["brules"].items())] + [f"{m} : suspendu" for m in sorted(c["suspendus"])]
    for p in c["preuves"]:
        o = l.lire_objet(p["texte"], MAX_IDENTIFIANTS)
        lignes.append(f"{o['machine']} : accord signé par un administrateur, " + ("vol levé" if o["valable"] == 1 else f"remplacée par {o['machine']}.r{o['valable']}"))
    lignes += [f"ATTENTION, {m} a été suspendu, puis réactivé : s'il devait le rester, le bloquer ou le suspendre de nouveau" for m in deja.reactives]
    vues.dire_a_relire(deja.revoquees, deja.perdue, lignes)
    if deja.revoquees:
        se.avertir("Si le révoqué a bloqué une machine honnête, la rendre ensuite par « remplacer … --lever », avec l'accord d'un administrateur.", "   ")


def dire_manquent(deja: Signes, dossier: Path) -> None:
    if deja.manquent:
        se.avertir(f"ATTENTION : il manque {deja.manquent} version(s) signée(s) dans {dossier / 'documents'} : un blocage fait par l'une d'elles n'est pas connu ici.")


def _voir_dans(args: argparse.Namespace, avertissements: list[str] | None) -> None:
    suspendre = getattr(args, "suspendre", [])
    if not (args.machines or suspendre):
        raise ErreurFederation("champ_invalide", "--voir demande au moins un nom de machine")
    dossier, confiance, organisation, deja, maintenant = lire(args)
    repris: list[tuple[str, str, str, int]] = []
    non_repris: list[str] = []
    suspendues_epuisees: list[str] = []
    corps, faits = nouveau(deja, organisation, args.zone, args.machines, frozenset(a.machine for a in confiance.zone(args.zone).controleurs.values()), maintenant,
                          suspendre, repris, non_repris, suspendues_epuisees)
    epuisees_set = set(suspendues_epuisees)
    deja_bloques = [
        f"{nom} est déjà bloqué. Si la machine à arrêter est un remplaçant, donner son nom entier (« .r2 », « .r3 »…)."
        for nom in dict.fromkeys(args.machines)
        if nom not in faits and l.separer_numero(l.machine(nom, "machine"))[0] not in epuisees_set
    ]
    if not faits and not suspendre and not repris and not suspendues_epuisees and not deja.perdue:
        if avertissements is None:
            for msg in deja_bloques:
                print(msg)
        raise ErreurFederation("rien_a_changer", "tous ces noms sont déjà bloqués")
    reglages = do.en_vigueur(dossier, args.zone, confiance, maintenant)
    administrateurs = {l.separer_numero(n)[0] for n in reglages[0].administrateurs} if reglages else set()
    lire_identifiants(l.ecrire_json({"corps": corps}))
    nom_vue = vue(deja.groupe)
    vues.ecrire(dossier, nom_vue, vues.base(deja.corps, deja.revoquees), corps)
    finals = l.lire_objet(corps, MAX_IDENTIFIANTS)["brules"]
    differences: list[str] = []
    for nom in faits:
        origine = l.separer_numero(nom)[0]
        if faits[nom] <= deja.ailleurs.get(origine, 0):
            differences.append(f"{nom} : déjà bloqué par un autre document de la zone ; il le restera même sans lui.")
            continue
        ligne = (f"{nom} : plus aucun message nouveau, ni envoyé ni reçu, dès que les passerelles ont ce document. Ses droits restent à son nom d'origine ; ils passeront à "
                 f"{origine}.r{max(finals[origine], deja.ailleurs.get(origine, 0)) + 1} quand un administrateur l'autorisera.")
        if origine in administrateurs:
            ligne += " C'est aussi un administrateur : ses accords ne compteront plus. Bloqué, il ne revient que par le secours."
        differences.append(ligne)
    for groupe, genre, machine, valeur in repris:
        if genre == "brule":
            differences.append(f"{machine} : repris du groupe {groupe} (bloqué jusqu'au numéro {valeur})")
        elif genre == "suspendu":
            differences.append(f"{machine} : repris du groupe {groupe} (suspendu)")
        else:
            differences.append(f"{machine} : preuve du groupe {groupe} reprise (" + ("vol levé" if valeur == 1 else f"remplacée par {machine}.r{valeur}") + ")")
    for nom in suspendre:
        differences.append(f"{nom} : de nouveau suspendu, jusqu'à ce qu'une version suivante le réactive.")
    for nom in dict.fromkeys(suspendues_epuisees):
        differences.append(f"{nom} : plus aucun numéro libre ({l.NUMERO_MAX}) après levée ; la machine est suspendue.")
    if avertissements is not None:
        avertissements.extend(deja_bloques)
        if not faits and deja.perdue:
            avertissements.append("Ces blocages ne tiennent que par un signataire révoqué depuis : à signer de nouveau.")
        if non_repris:
            avertissements.append(f"ATTENTION : document plein, ces éléments du groupe n'ont pas tenu et restent à reprendre à part : {', '.join(dict.fromkeys(non_repris))}")
        avertissements.append(vues.FILE_EN_COURS)
        avertissements.append("Si le serveur de la zone coupe lors d'un blocage (réglage par défaut), il redémarre et ce qui attendait cette machine est perdu ; sinon, une machine encore reliée peut encore le recevoir.")
        if avant := jugement(deja.corps, dossier, args.zone, confiance, maintenant, deja.autres):
            dire_accords_morts(avant, jugement(corps, dossier, args.zone, confiance, maintenant, deja.autres), corps, organisation, args.zone, deja)
        dire_a_relire(deja, corps)
        avertissements.append("Vérifiez chaque nom : l'outil ne sait pas quelles machines existent, une faute de frappe bloquerait un nom vide et laisserait passer la vraie.")
        dire_manquent(deja, dossier)
        se.emettre_vue(
            "bloquer",
            genre="brouillon",
            fichier=f"a-confirmer/{nom_vue}",
            empreinte=vues.sha(corps),
            differences=differences,
            avertissements=avertissements,
            peremption=l.ecrire_date(maintenant + vues.VALABLE),
            caches=se.chemins_a_masquer(args),
        )
        return
    for msg in deja_bloques:
        print(msg)
    if not faits and deja.perdue:
        print("Ces blocages ne tiennent que par un signataire révoqué depuis : à signer de nouveau.")
    if faits:
        print(f"À bloquer pour toujours dans {args.zone}, au nom de {organisation}{f', groupe {deja.groupe}' if deja.groupe else ''} :")
    elif repris or suspendues_epuisees:
        print(f"À reprendre dans {args.zone}, au nom de {organisation} :")
    for nom in faits:
        origine = l.separer_numero(nom)[0]
        if faits[nom] <= deja.ailleurs.get(origine, 0):
            print(f"   {nom} : déjà bloqué par un autre document de la zone ; il le restera même sans lui.")
            continue
        print(f"   {nom} : plus aucun message nouveau, ni envoyé ni reçu, dès que les passerelles ont ce document. Ses droits restent à son nom d'origine ; ils passeront à "
              f"{origine}.r{max(finals[origine], deja.ailleurs.get(origine, 0)) + 1} quand un administrateur l'autorisera.")
        if origine in administrateurs:
            print("      C'est aussi un administrateur : ses accords ne compteront plus. Bloqué, il ne revient que par le secours.")
    for groupe, genre, machine, valeur in repris:
        if genre == "brule":
            print(f"   {machine} : repris du groupe {groupe} (bloqué jusqu'au numéro {valeur})")
        elif genre == "suspendu":
            print(f"   {machine} : repris du groupe {groupe} (suspendu)")
        else:
            print(f"   {machine} : preuve du groupe {groupe} reprise (" + ("vol levé" if valeur == 1 else f"remplacée par {machine}.r{valeur}") + ")")
    if non_repris:
        print(f"ATTENTION : document plein, ces éléments du groupe n'ont pas tenu et restent à reprendre à part : {', '.join(dict.fromkeys(non_repris))}")
    for nom in suspendre:
        print(f"   {nom} : de nouveau suspendu, jusqu'à ce qu'une version suivante le réactive.")
    for nom in dict.fromkeys(suspendues_epuisees):
        print(f"   {nom} : plus aucun numéro libre ({l.NUMERO_MAX}) après levée ; la machine est suspendue.")
    print(vues.FILE_EN_COURS)
    print("Si le serveur de la zone coupe lors d'un blocage (réglage par défaut), il redémarre et ce qui attendait cette machine est perdu ; sinon, une machine encore reliée peut encore le recevoir.")
    if avant := jugement(deja.corps, dossier, args.zone, confiance, maintenant, deja.autres):
        dire_accords_morts(avant, jugement(corps, dossier, args.zone, confiance, maintenant, deja.autres), corps, organisation, args.zone, deja)
    dire_a_relire(deja, corps)
    print("Vérifiez chaque nom : l'outil ne sait pas quelles machines existent, une faute de frappe bloquerait un nom vide et laisserait passer la vraie.")
    dire_manquent(deja, dossier)
    print(f"empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def _voir(args: argparse.Namespace) -> None:
    if getattr(args, "etat", False):
        with se.collecter_avertissements() as avertissements:
            _voir_dans(args, avertissements)
    else:
        _voir_dans(args, None)


def confirmer(args: argparse.Namespace) -> None:
    se.exiger_sans_etat_sur_confirmer(args)
    if args.identite is None or args.machines or getattr(args, "suspendre", []):
        raise ErreurFederation("champ_invalide", "--confirmer demande --identite, sans nom de machine : il signe ce que --voir a montré")
    dossier, confiance, organisation, deja, maintenant = lire(args)
    base, corps = vues.lire_montree(dossier / "a-confirmer" / vue(deja.groupe), MAX_IDENTIFIANTS, args.confirmer)
    d = lire_identifiants(l.ecrire_json({"corps": corps}))
    vues.exiger_a_jour(base, vues.base(deja.corps, deja.revoquees), d.emis, maintenant)
    if (d.organisation, d.zone, d.groupe) != (organisation, args.zone, deja.groupe):
        raise ErreurFederation("document_deplace", "cette vue est celle d'une autre zone ou d'un autre groupe")
    anciennes = {p.empreinte for p in lire_identifiants(l.ecrire_json({"corps": deja.corps})).preuves} if deja.corps else set()
    exiger_du_groupe(deja, {*(m for m, n in d.brules.items() if n != deja.brules.get(m)), *(p.machine for p in d.preuves if p.empreinte not in anciennes)})
    signe = signer_identifiants(corps, vues.souscontroleur(args.identite, deja.groupe) if deja.groupe else vues.controleur(args.identite, args.zone))
    _exiger_en_poste(deja, dossier, args.zone, organisation, confiance, maintenant, verifier_identifiants(signe, confiance, maintenant).signataire)
    chemin = vues.ranger(dossier, f"{vue(deja.groupe).removesuffix('.json')}-{d.version}.json", signe)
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
    c.add_argument("--identite", type=Path, help="dossier d'identité du contrôleur, ou du sous-contrôleur avec --groupe")
    c.add_argument("--groupe", type=lambda x: lire_groupe(x, "groupe"), metavar="SOUS-CONTROLEUR", help="signé par ce sous-contrôleur, pour les machines de sa liste seulement")
    c.add_argument("--reprendre-les-blocages", action="store_true", help="reprendre aussi ceux qu'un ancien titulaire a faits contre un administrateur ou un successeur")
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")
    c.add_argument("--etat", action="store_true", help="avec --voir : une seule ligne de JSON sur la sortie standard")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("bloquer", help="arrête une machine volée ou perdue : --voir, puis --confirmer")
    arguments(c, "nom exact, par exemple mobile-g, ou mobile-g.r2 pour son remplaçant")
    c.add_argument("--suspendre", action="append", default=[], metavar="MACHINE", help="reprend une suspension qu'une version signée par un voleur avait levée")
    c.set_defaults(faire=lambda args: faire(_voir if args.voir else confirmer, args))
