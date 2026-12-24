"""Cœur de la passerelle : juge un message déposé et le met dans la file du membre suivant. Aucun réseau ici.

Elle ne remplace pas le jugement des organisations : elle applique leurs documents signés, et chaque récepteur revérifie tout."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime

from . import lecture as l
from .attributions import Attributions
from .certificats import Signataire
from .confiance import Confiance
from .droits import Droits, autoriser_entree, autoriser_interne, autoriser_sortie
from .enveloppe import EnveloppeVerifiee, Message, ajouter_saut, lire_message, verifier, verifier_depot
from .erreurs import ErreurFederation
from .etat import Etat
from .membres import Type, lire_cn
from .numeros import Identifiants

MONTEE, DESCENTE = "federation/v1/montee/", "federation/v1/descente/"


@dataclass(frozen=True)
class Inscrit:
    """Ligne de la table des membres. ``zones`` : celles qu'il peut représenter. ``groupe`` : celui d'un téléphone, qualifié."""

    nom: str
    zones: frozenset[str]
    groupe: str | None = None

    @property
    def cn(self) -> str:
        return self.nom.partition("/")[2]

    @property
    def type(self) -> Type:
        return lire_cn(self.cn).type


class Table:
    """Membres de cette passerelle, par CN : c'est le CN que l'ACL du serveur MQTT lie au sujet."""

    def __init__(self, inscrits: Iterable[Inscrit]):
        self._par_cn: dict[str, Inscrit] = {}
        self._telephones: dict[tuple[str, str], Inscrit] = {}
        for i in inscrits:
            membre = lire_cn(i.cn, (Type.CONNECTEUR, Type.PASSERELLE, Type.TELEPHONE))
            telephone = membre.type is Type.TELEPHONE
            if (l.nom_qualifie(i.nom, "membre") != i.nom or membre.cn != i.cn or telephone != (i.groupe is not None)
                    or telephone and len(i.zones) != 1 or membre.type is Type.CONNECTEUR and i.zones != {membre.nom}):
                raise ErreurFederation("champ_invalide", f"{i.nom} : zones ou groupe impossibles pour ce type de membre")
            if i.cn in self._par_cn:
                raise ErreurFederation("identifiant_en_double", f"{i.cn} est déjà inscrit")
            self._par_cn[i.cn] = i
            if telephone:
                self._telephones[next(iter(i.zones)), membre.nom] = i

    def membre(self, cn: str) -> Inscrit:
        if cn not in self._par_cn:
            raise ErreurFederation("membre_inconnu", "ce membre n'est pas inscrit à cette passerelle")
        return self._par_cn[cn]

    def telephone(self, m: Message) -> Inscrit | None:
        return self._telephones.get((m.zone_destination, m.vers.machine))

    def suivant(self, m: Message, passes: frozenset[str]) -> Inscrit | None:
        """Le téléphone, sinon le connecteur de la zone, sinon une passerelle voisine par où le message n'est pas passé."""
        direct = self.telephone(m) or self._par_cn.get(f"connecteur-{m.zone_destination}")
        return direct or next((i for i in self._par_cn.values() if i.type is Type.PASSERELLE and m.zone_destination in i.zones
                               and i.nom not in passes), None)


@dataclass(frozen=True)
class Vigueur:
    """Ce que valent aujourd'hui les documents gardés."""

    confiance: Confiance
    identifiants: Identifiants
    attributions: Attributions
    droits: dict[tuple[str, str], Droits]

    @classmethod
    def lire(cls, etat: Etat, locale: Confiance, maintenant: datetime) -> Vigueur:
        c = etat.confiance(locale, maintenant)
        return cls(c, etat.identifiants(c, maintenant), etat.attributions(c, maintenant),
                   {(d.zone, d.avec): d for d in etat.droits(c, maintenant)})


@dataclass(frozen=True)
class Resultat:
    """``code`` : vraie raison d'un refus, pour le journal local. ``avis`` : (sujet, texte) à envoyer au déposant, qui en dit moins."""

    code: str | None = None
    avis: tuple[str, str] | None = None


class _RefusDiscret(Exception):
    """Refus décidé avec les documents de la zone d'arrivée : le déposant n'apprend pas si le destinataire existe."""


class Passerelle:
    def __init__(self, signataire: Signataire, organisation: str, etat: Etat, locale: Confiance, table: Table, maintenant: datetime):
        lire_cn(signataire.cn, (Type.PASSERELLE,))
        self.nom = f"{organisation}/{signataire.cn}"
        self._signataire, self._organisation, self._etat, self._locale, self.table = signataire, organisation, etat, locale, table
        self.rafraichir(maintenant)

    def rafraichir(self, maintenant: datetime) -> None:
        """À chaque document reçu, et chaque minute : un certificat ou une signature peut expirer."""
        self.vigueur = Vigueur.lire(self._etat, self._locale, maintenant)

    def traiter(self, cn: str, texte: str, maintenant: datetime) -> Resultat:
        """``cn`` : lu dans le sujet ``montee/<cn>``. Un message accepté est déjà écrit dans la file au retour ; l'accusé MQTT peut partir."""
        try:
            deposant = self.table.membre(cn)
        except ErreurFederation as refus:
            return Resultat(refus.code)
        try:
            self._relayer(deposant, texte, maintenant)
        except ErreurFederation as refus:
            return Resultat(refus.code, _avis(cn, texte, refus.code, refus.message))
        except _RefusDiscret as refus:
            return Resultat(refus.__cause__.code, _avis(cn, texte, "destinataire_refuse", "message non permis à l'arrivée, ou destinataire inconnu"))
        return Resultat()

    def _relayer(self, deposant: Inscrit, texte: str, maintenant: datetime) -> None:
        m, v = lire_message(texte), self.vigueur
        if m.zone_origine not in deposant.zones:
            raise ErreurFederation("zone_non_representee", "ce membre ne représente pas la zone d'origine")
        confiance = v.confiance.a_l_heure(maintenant)
        voisine, interne = deposant.type is Type.PASSERELLE, m.zone_origine == m.zone_destination
        # Avant tout le reste : la réponse est la même pour une zone inconnue et pour une zone sans accord avec la sienne.
        if not voisine and (m.zone_origine, m.zone_destination) not in v.droits:
            raise ErreurFederation("droits_absents", f"aucun document de droits de {m.zone_origine} avec {m.zone_destination}")
        if voisine and m.zone_destination not in confiance.zones:
            raise _RefusDiscret from ErreurFederation("zone_inconnue", "zone de destination inconnue")
        if deposant.type is Type.TELEPHONE:
            e = verifier_depot(texte, confiance, v.identifiants, zone=m.zone_origine, telephone=deposant.nom, maintenant=maintenant)
        else:
            e = verifier(texte, confiance, v.identifiants, moi=self.nom, deposant=deposant.nom, maintenant=maintenant,
                         vers_telephone=self.table.telephone(m) is not None)
        suivant = self.table.suivant(m, frozenset({deposant.nom, *(s.nom for s in e.chemin)}))
        if interne:
            v.attributions.controler_auteur(e)
            autoriser_interne(v.droits.get((m.zone_origine, m.zone_origine)), self._situer(e, confiance, suivant))
        elif not voisine:
            v.attributions.controler_auteur(e)
            # Le nouveau nom d'une machine remplacée ne se donne qu'après les droits de **sa** zone, plus bas.
            autoriser_sortie(v.droits[m.zone_origine, m.zone_destination], replace(e, refus_destinataire=None))
        if suivant is None:
            raise _RefusDiscret from ErreurFederation("destinataire_injoignable", "aucun membre ne mène à ce destinataire")
        if not interne and suivant.type is not Type.PASSERELLE:
            self._entrer(e, confiance, suivant)
        suite = ajouter_saut(texte, self._signataire, self._organisation, suivant.nom, maintenant)
        self._etat.marquer(m, maintenant, [(DESCENTE + suivant.cn, suite)])

    def _situer(self, e: EnveloppeVerifiee, confiance: Confiance, suivant: Inscrit | None) -> EnveloppeVerifiee:
        return self.vigueur.attributions.situer(e, confiance, self.vigueur.identifiants, suivant.groupe if suivant else None)

    def _entrer(self, e: EnveloppeVerifiee, confiance: Confiance, suivant: Inscrit) -> None:
        m, situee = e.message, None
        try:
            situee = self._situer(e, confiance, suivant)
            autoriser_entree(self.vigueur.droits.get((m.zone_destination, m.zone_origine)), situee)
        except ErreurFederation as refus:
            if situee and refus is situee.refus_destinataire:
                raise                    # il a le droit de lui écrire : il apprend le numéro valable
            raise _RefusDiscret from refus


def _avis(cn: str, texte: str, code: str, raison: str) -> tuple[str, str]:
    """``id`` vaut ``null`` si le texte est illisible. ``rejeu`` n'est pas un échec : le message était déjà pris en charge."""
    try:
        ident = lire_message(texte).id
    except ErreurFederation:
        ident = None
    return DESCENTE + cn, l.ecrire_json({"v": 1, "avis": {"id": ident, "code": code, "raison": raison}})
