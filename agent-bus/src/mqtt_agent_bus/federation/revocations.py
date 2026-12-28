"""Listes de révocation signées par chaque organisation (§ 2).

Sans elles, un appareil volé resterait accepté par chaque zone qui n'aurait pas corrigé son fichier à la main.
Chaque signataire (secours, contrôleur d'une zone, sous-contrôleur) a sa propre liste ; elles s'additionnent.
Celle d'un sous-contrôleur n'agit que sur les membres de son groupe.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, Signataire, verifier_signature
from .confiance import LIMITE, Confiance
from .droits import controler_dates
from .erreurs import ErreurFederation
from .membres import PRINCIPAL, Type, lire_cn

MAX_REVOCATIONS = 1024 * 1024
MAX_EMPREINTES = 10000
SILENCE_MAX = timedelta(days=30)
PREFIXE_REVOCATIONS = b"agentbus-revocations-v1\n"


@dataclass(frozen=True)
class Revocations:
    organisation: str
    mandat: int
    version: int
    emis: datetime
    revoques: tuple[str, ...]
    groupes: tuple[str, ...]      # sous-contrôleurs révoqués : tout leur groupe est coupé avec eux
    pour_zone: str | None         # zone au nom de laquelle la liste est publiée ; ``None`` : au nom du signataire seul
    documents_gardes: tuple[str, ...]        # SHA-256 des corps qui survivent à la révocation de leur signataire
    empreinte: str
    signataire: str = ""          # CN de l'auteur de la liste, prouvé par son certificat
    garde: bool = False           # signataire révoqué, liste gardée par le secours
    limitee: bool = False         # publiée par un intérim limité : téléphones et agents seulement
    de_panne: bool = False        # publiée par l'intérimaire d'une panne
    tardive: bool = False         # reçue après la fin de l'acte : téléphones et agents seulement, et elle s'ajoute sans rien remplacer
    laissee: bool = False         # son signataire a rendu le rôle : elle compte encore, sans écarter un contrôleur ni un secours
    listes_levees: tuple[str, ...] = ()      # listes d'un intérimaire que le principal, revenu, écarte en les citant
    ancienne: bool = False        # ce qu'une liste plus récente du même signataire ne redit pas

    def silencieuse(self, maintenant: datetime) -> bool:
        """Vraie si l'organisation n'a rien republié depuis 30 jours : une passerelle retient peut-être la suite."""
        return maintenant - self.emis > SILENCE_MAX


def _groupe(valeur: object, nom: str) -> str:
    if valeur == PRINCIPAL:
        raise ErreurFederation("champ_invalide", f"{nom} : le groupe principal ne se révoque pas en bloc")
    return l.machine_origine(valeur, nom)


def _lire_corps(corps: str) -> Revocations:
    objet = l.lire_objet(corps, MAX_REVOCATIONS)
    c = l.lire_champs(objet, {
        "v": l.version_1, "organisation": l.identifiant, "mandat": l.entier_positif, "version": l.entier_positif, "emis": l.date_utc,
        "revoques": l.liste(l.empreinte_sha256, MAX_EMPREINTES), "groupes": l.liste(_groupe, 1000),
        "pour_zone": l.facultatif(l.identifiant), "documents_gardes": l.liste(l.empreinte_sha256, 1000),
        **({"listes_levees": l.liste(l.empreinte_sha256, 1000)} if "listes_levees" in objet else {})}, "révocations")
    del c["v"]
    return Revocations(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def octets_revocations(corps: str) -> bytes:
    return PREFIXE_REVOCATIONS + corps.encode("utf-8")


def signer_revocations(corps: str, signataire: Signataire) -> str:
    _lire_corps(corps)
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets_revocations(corps))).decode("ascii")})


def verifier_revocations(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Revocations:
    c = l.lire_champs(l.lire_objet(brut, MAX_REVOCATIONS), {
        "corps": l.chaine(MAX_REVOCATIONS), "cert_pem": l.chaine(MAX_CERT_PEM),
        "sig": l.base64_strict(MAX_SIGNATURE)}, "liste de révocation")
    liste = _lire_corps(c["corps"])
    expire = False
    try:
        cert = confiance.verifier(c["cert_pem"], liste.organisation, maintenant, liste.empreinte)
    except ErreurFederation as exc:
        if exc.code != "certificat_expire" or liste.emis > maintenant:
            raise
        # Une révocation est définitive : elle dure plus que le certificat qui l'a signée. Rien d'autre dans ce texte ne lui survit.
        cert, expire = confiance.verifier(c["cert_pem"], liste.organisation, liste.emis, liste.empreinte), True
    if not confiance.revoque_pour(cert, liste.pour_zone, liste.mandat):
        raise ErreurFederation("revocations_non_signees", "ce signataire ne publie pas cette liste")
    relais = confiance.relais_de(cert, liste.pour_zone, liste.mandat) if liste.pour_zone is not None else None
    tardive = relais is not None and liste.empreinte in relais.tardives
    if tardive:
        liste = replace(liste, groupes=(), documents_gardes=())
    role = confiance.role(cert, liste.pour_zone, liste.mandat) if liste.pour_zone is not None else None
    laisse = confiance.laisse(cert, liste.pour_zone, liste.mandat) if liste.pour_zone is not None and role is None else None
    if laisse or expire:
        liste = replace(liste, documents_gardes=(), listes_levees=())        # garder ou lever ouvre : seul le titulaire le fait
    limitee = tardive or LIMITE in (role, laisse)
    if liste.groupes and (limitee or liste.pour_zone is None and cert.membre.type is Type.SOUSCONTROLEUR):
        raise ErreurFederation("revocations_non_signees", "un sous-contrôleur ne révoque aucun groupe")
    if liste.documents_gardes and not confiance.garde_des_documents(cert, liste.pour_zone, liste.mandat):
        raise ErreurFederation("revocations_non_signees", "un sous-contrôleur ne garde aucun document")
    if liste.listes_levees and (liste.pour_zone is None or cert.membre.type is not Type.CONTROLEUR):
        raise ErreurFederation("revocations_non_signees", "seul le principal lève la liste d'un intérimaire")
    verifier_signature(cert.cle, c["sig"], octets_revocations(c["corps"]))
    controler_dates(liste.emis, maintenant, liste.version, liste.mandat)
    return replace(liste, signataire=cert.cn, garde=cert.garde, limitee=limitee, de_panne=relais is not None,
                   tardive=tardive, laissee=laisse is not None)


def lire_revocations(brut: str) -> Revocations:
    """Corps d'une liste, sans vérification : pour savoir laquelle, et sous quel mandat."""
    return _lire_corps(l.lire_champs(l.lire_objet(brut, MAX_REVOCATIONS), {
        "corps": l.chaine(MAX_REVOCATIONS), "cert_pem": l.quelconque, "sig": l.quelconque}, "liste de révocation")["corps"])


@dataclass(frozen=True)
class Jugement:
    confiance: Confiance
    retenues: dict[str, Revocations]
    ecartees: dict[str, ErreurFederation]


def contenu(liste: Revocations) -> frozenset[tuple[str, str]]:
    """Ce que cette liste écarte."""
    return frozenset({*(("certificat", x) for x in liste.revoques), *(("groupe", x) for x in liste.groupes)})


def _acquises(listes: Iterable[Revocations], agit: Callable[[Revocations], bool]) -> Iterator[Revocations]:
    """La plus récente de chaque signataire, en entier ; des autres, seulement ce qu'elle ne dit pas : une révocation est définitive. Pour ce qui
    ouvre (documents gardés, listes levées), seule la plus récente a la parole. Le principal rendu, lui, n'hérite pas des listes que
    l'ancien certificat de ce nom a laissées."""
    groupes = dict[tuple[Any, ...], list[Revocations]]()
    for x in listes:
        seule = x.empreinte if x.tardive or x.laissee and lire_cn(x.signataire).type is not Type.CONTROLEUR else None
        groupes.setdefault((x.organisation, x.signataire, x.pour_zone, x.mandat if x.de_panne else None, agit(x), seule), []).append(x)
    for xs in groupes.values():
        xs.sort(key=lambda x: (x.mandat, x.version), reverse=True)
        yield xs[0]
        for x in xs[1:]:
            if reste := contenu(x) - contenu(xs[0]) if x.laissee == xs[0].laissee else None:
                yield replace(x, revoques=frozenset(v for g, v in reste if g == "certificat"), groupes=frozenset(v for g, v in reste if g == "groupe"),
                              documents_gardes=xs[0].documents_gardes, listes_levees=(), ancienne=True)


def _avec(confiance: Confiance, listes: Iterable[Revocations], agit: Callable[[Revocations], bool]) -> Confiance:
    """Celle d'un intérimaire dure après son relais, et ne remplace pas celle d'un relais précédent."""
    listes = list(_acquises(listes, agit))                            # d'abord : seule la dernière liste de chacun lève
    levees = {(x.organisation, x.pour_zone, e) for x in listes for e in x.listes_levees}
    for x in listes:
        if (x.de_panne or x.laissee) and (x.organisation, x.pour_zone, x.empreinte) in levees:
            continue
        lieu = f"{x.pour_zone}/{x.mandat}" if x.de_panne else x.pour_zone
        epargnes = None
        if x.laissee:
            lieu = f"{x.pour_zone}/{x.empreinte}"
            if x.empreinte not in confiance.cites(x.organisation, x.pour_zone):
                epargnes = confiance.epargnes(x.organisation, x.pour_zone)
        if x.tardive or x.ancienne:
            lieu = f"{lieu}/{x.empreinte}"
        confiance = confiance.avec_revocations(x.organisation, x.signataire, x.revoques, x.groupes, gardes=x.documents_gardes,
                                               pour_zone=lieu, agit=agit(x), limitee=x.limitee, de_panne=x.de_panne or x.laissee, epargnes=epargnes)
    return confiance


def juger(confiance: Confiance, documents: Iterable[str], maintenant: datetime) -> Jugement:
    """Confiance qui tient compte de toutes les listes gardées, et raison de chaque liste écartée.

    À refaire en entier à chaque nouvelle liste, à partir de la confiance locale : celle d'un signataire révoqué
    cesse ainsi d'agir aussitôt. Le secours passe d'abord, puis les contrôleurs, puis les sous-contrôleurs.
    Un rang n'agit que sur les rangs suivants : deux contrôleurs qui se révoquent l'un l'autre restent révoqués tous
    les deux, quel que soit l'ordre d'arrivée ; seul le secours rend la liste d'un contrôleur inactive. Les secours
    se jugent entre eux tous ensemble, avant d'en exclure aucun.
    """
    restants, raisons = list(documents), dict[str, ErreurFederation]()
    toutes: dict[str, Revocations] = {}

    def lire(textes: list[str], conf: Confiance, type_: Type) -> dict[str, Revocations]:
        lues = {}
        for brut in textes:
            try:
                liste = verifier_revocations(brut, conf, maintenant)
            except ErreurFederation as exc:
                raisons[brut] = exc
                continue
            # Le successeur qui tient le rôle du principal publie à son rang.
            if (Type.CONTROLEUR if liste.pour_zone else lire_cn(liste.signataire).type) is type_:
                lues[brut] = liste
        return lues

    for type_ in (Type.ADMIN, Type.CONTROLEUR, Type.SOUSCONTROLEUR):
        retenues = lire(restants, confiance, type_)
        restants = [b for b in restants if b not in retenues]
        if type_ is Type.ADMIN:
            lues = retenues
            retenues = lire(list(lues), _avec(confiance, lues.values(), lambda _: True), type_)
            actives = {x.empreinte for x in retenues.values()}
            confiance = _avec(confiance, lues.values(), lambda x: x.empreinte in actives)
            restants += [b for b in lues if b not in retenues]
        else:
            confiance = _avec(confiance, retenues.values(), lambda _: True)
        toutes |= retenues
    return Jugement(confiance, toutes, {b: raisons[b] for b in restants})


def appliquer(confiance: Confiance, documents: Iterable[str], maintenant: datetime) -> tuple[
        Confiance, dict[str, ErreurFederation]]:
    j = juger(confiance, documents, maintenant)
    return j.confiance, j.ecartees
