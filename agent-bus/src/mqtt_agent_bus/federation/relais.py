"""Cœur de la passerelle : juge un message déposé et le met dans la file du membre suivant. Aucun réseau ici.

Elle ne remplace pas le jugement des organisations : elle applique leurs documents signés, et chaque récepteur revérifie tout."""
from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from . import lecture as l
from .attributions import Attributions
from .certificats import Signataire
from .confiance import Confiance
from .configuration import Configuration, a_relire, lire_configuration
from .droits import Droits, autoriser_entree, autoriser_interne, autoriser_sortie
from .enveloppe import DUREE_MAX, MAX_ENVELOPPE, NON_LU, PASSAGERS, EnveloppeVerifiee, ajouter_saut, cle_annoncee, ecrire_pris, lire_avis, lire_message, lire_pris, verifier, verifier_depot
from .erreurs import ErreurFederation
from .etat import Etat
from .membres import Type, lire_cn
from .numeros import Identifiants
from .panne import signer_acte
from .presence_zones import Presences
from .releve import lire_succession
from .reprise import EN_REPRISE
from .remise import (MAX_REMISE, Piece, Registre, ecrire_documents, ecrire_inventaire, inventaire, lire_documents, lire_inventaire, manquants,
                     visibles)
from .table import Inscrit, Table

MONTEE, DESCENTE = "federation/v1/montee/", "federation/v1/descente/"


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
    """``code`` : vraie raison d'un refus, pour le journal local. ``avis`` : (sujet, texte) à envoyer au déposant, qui en dit moins.
    ``envois`` : (sujet, texte) pour d'autres membres. Un envoi perdu revient avec le prochain échange de listes."""

    code: str | None = None
    avis: tuple[str, str] | None = None
    envois: tuple[tuple[str, str], ...] = ()
    pris: tuple[str, str] | None = None        # (sujet, texte) : jugé pour de bon et écrit, le déposant ne doit plus l'envoyer


class _RefusDiscret(Exception):
    """Refus décidé avec les documents de la zone d'arrivée : le déposant n'apprend pas si le destinataire existe."""


class Debit:
    """Réserve par membre, qui se remplit avec le temps : un membre bavard ou malveillant s'arrête seul, sans ralentir les autres zones."""

    def __init__(self, reserve: float = 1000, par_seconde: float = 30):
        self.regler(reserve, par_seconde)
        self._reste: dict[str, tuple[float, datetime]] = {}

    def regler(self, reserve: float, par_seconde: float) -> None:
        self._reserve, self._par_seconde = reserve, par_seconde

    def prendre(self, cn: str, cout: float, maintenant: datetime) -> bool:
        """Il suffit qu'il reste quelque chose : un message plus cher que la réserve passe, et se paie ensuite."""
        reste, quand = self._reste.get(cn, (self._reserve, maintenant))
        reste = min(self._reserve, reste + max(0.0, (maintenant - quand).total_seconds()) * self._par_seconde)
        permis = reste > 0
        self._reste[cn] = (reste - cout if permis else reste, maintenant)
        return permis


class Passerelle:
    def __init__(self, signataire: Signataire, organisation: str, etat: Etat, locale: Confiance, table: Table, maintenant: datetime,
                 gestion: Iterable[str] = ()):
        """``table`` : celle du fichier local, qui ne sert que jusqu'à la première configuration signée. ``gestion`` : zones de l'organisation
        propriétaire dont le contrôleur peut signer la configuration. Vide : elle ne se change que dans le fichier local."""
        lire_cn(signataire.cn, (Type.PASSERELLE,))
        self.nom = f"{organisation}/{signataire.cn}"
        self._signataire, self._organisation, self._etat, self._locale, self.table = signataire, organisation, etat, locale, table
        self._registre, self._ecoute = Registre(etat, locale), maintenant
        self.debit, self.presences = Debit(), Presences(self.nom)
        self.gestion, self.configuration, self._relire = frozenset(gestion), None, False
        if self.gestion:
            for texte in etat.documents(f"configurations/{self.nom}"):
                self._appliquer(lire_configuration(texte))
        self.rafraichir(maintenant)

    @property
    def en_reprise(self) -> bool:
        return self._etat.reprise.active

    def reprendre(self, voisins: Iterable[str]) -> bool:
        """À chaque battement, avec les membres joints qui gardent des documents. Vrai : la reprise vient de finir."""
        return self.en_reprise and self._etat.reprise.avancer({*voisins}, self._tenus())

    def attend(self, voisins: Iterable[str]) -> str:
        return self._etat.reprise.attend({*voisins}, self._tenus())

    def _tenus(self) -> set[str]:
        return {p.exacte for p in inventaire(self._etat, self._ecoute).values()}

    def _appliquer(self, c: Configuration) -> None:
        self.configuration, self.table = c, c.table
        self.debit.regler(c.reserve, c.par_seconde)
        self._relire = False

    def rafraichir(self, maintenant: datetime) -> None:
        """À chaque document reçu, et chaque minute : un certificat ou une signature peut expirer."""
        self.vigueur = Vigueur.lire(self._etat, self._locale, maintenant)
        self.presences.accorder(self.vigueur.droits)
        if self.configuration:
            [texte] = self._etat.documents(f"configurations/{self.nom}")
            self._relire = a_relire(texte, self.vigueur.confiance, maintenant)

    def traiter(self, cn: str, texte: str, maintenant: datetime) -> Resultat:
        """``cn`` : lu dans le sujet ``montee/<cn>``. Un message accepté est déjà écrit dans la file au retour ; l'accusé MQTT peut partir."""
        try:
            deposant = self.table.membre(cn)
        except ErreurFederation as refus:
            return Resultat(refus.code)
        if not self.debit.prendre(cn, 1 + len(texte) / 16384, maintenant):       # avant de lire quoi que ce soit
            return Resultat("debit_depasse", _avis(cn, texte, "debit_depasse", "trop de messages à la fois") if deposant.type is Type.TELEPHONE else None)
        try:
            objet = l.lire_objet(texte, MAX_ENVELOPPE if deposant.type is Type.TELEPHONE else MAX_REMISE)
            if "pris" in objet:
                self._etat.pris(DESCENTE + cn, lire_pris(objet))
                return Resultat()
            if "avis" in objet:
                return Resultat(self._transmettre_avis(deposant, objet, maintenant))
            if "presentes" in objet:
                self.presences.recevoir(deposant, objet)
                return Resultat()
            if "liste_demandee" in objet:
                self.debit.prendre(cn, 10, maintenant)
                _exiger_relais(deposant)
                return Resultat(envois=tuple(self.accueillir(cn, maintenant)))
            if "inventaire" in objet:
                self.debit.prendre(cn, 10, maintenant)
                leur = lire_inventaire(objet)
                if self.en_reprise:
                    # Un connecteur annonce aussi des textes de zones partenaires, qu'il ne remet pas à une passerelle.
                    siens = leur if deposant.type is Type.PASSERELLE else visibles(leur, deposant.zones, {self._organisation, deposant.nom.partition("/")[0]}, self.vigueur.confiance,
                                                                                  partenaires=False, configuration=self.nom)      # type: ignore[arg-type]
                    self._etat.reprise.noter_liste(cn, siens)       # type: ignore[arg-type]
                return self._comparer(deposant, leur, maintenant)
            if "documents" in objet:
                documents = lire_documents(objet)
                self.debit.prendre(cn, len(documents), maintenant)
                resultat = self._recevoir_documents(deposant, documents, maintenant)
                self._etat.reprise.noter_documents(documents)
                return resultat
        except ErreurFederation as refus:
            return Resultat(refus.code, _avis(cn, texte, refus.code, refus.message))
        cle = cle_annoncee(texte)
        pris = (DESCENTE + cn, ecrire_pris(cle)) if cle else None
        try:
            self._relayer(deposant, texte, maintenant)
        except (ErreurFederation, _RefusDiscret) as refus:
            code, dit, raison = ((refus.code, refus.code, refus.message) if isinstance(refus, ErreurFederation) else
                                 (refus.__cause__.code, "destinataire_refuse", "message non permis à l'arrivée, ou destinataire inconnu"))
            if cle and self._etat.deja_vu(cle):    # accepté la première fois : un renvoi jugé plus tard ne le dit pas « non remis »
                dit, raison = "rejeu", "message déjà reçu"
            elif dit in PASSAGERS:                 # il manque peut-être un document : l'émetteur le garde et le renvoie
                pris = None
            return Resultat(code, _avis(cn, texte, dit, raison), pris=pris)
        return Resultat(pris=pris)

    def accueillir(self, cn: str, maintenant: datetime) -> list[tuple[str, str]]:
        """À chaque connexion d'un membre, puis toutes les dix minutes."""
        membre = self.table.membre(cn)
        pieces = self._visibles(membre, inventaire(self._etat, maintenant))
        if membre.type is Type.TELEPHONE:
            return _revocations(membre, pieces)
        return [(DESCENTE + cn, ecrire_inventaire(pieces)), *self._dire_a_relire(membre)]

    def _dire_a_relire(self, membre: Inscrit) -> list[tuple[str, str]]:
        """Redit à chaque liste : un connecteur relié plus tard doit l'apprendre aussi. Il n'en fait qu'une alerte."""
        return [(DESCENTE + membre.cn, _reponse(self.configuration, "a_relire"))] if self._relire and self._gere(membre) else []

    def annoncer(self) -> list[tuple[str, str]]:
        """Zones présentes, à ceux pour qui la réponse a changé."""
        return [(DESCENTE + cn, l.ecrire_json(message)) for cn, message in self.presences.annoncer()]

    def coupure(self, maintenant: datetime) -> None:
        """Serveur MQTT perdu puis retrouvé : les signes de vie manqués pendant ce temps ne prouvent aucune absence."""
        self._ecoute = maintenant

    def arbitrer(self, maintenant: datetime) -> list[tuple[str, str]]:
        """Chaque minute, si une succession nomme cette passerelle arbitre : actes de relais à publier."""
        envois = list[tuple[str, str]]()
        for texte in self._etat.documents(f"successions/{self._organisation}"):
            s = lire_succession(texte)
            decision = self._etat.decider_relais(s.organisation, s.zone, self._signataire.cn, self._locale, maintenant, self._ecoute)
            if decision:
                envois += self._garder(None, [("relais", signer_acte(*decision, self._signataire))], maintenant).envois
        return envois

    def _visibles(self, membre: Inscrit, pieces: dict[str, Piece], confiance: Confiance | None = None) -> dict[str, Piece]:
        return visibles(pieces, membre.zones, {self._organisation, membre.nom.partition("/")[0]}, confiance or self.vigueur.confiance,
                         voisine=membre.type is Type.PASSERELLE, configuration=self.nom if self._gere(membre) else None)

    def _comparer(self, membre: Inscrit, leur: dict[str, tuple[str, str]], maintenant: datetime) -> Resultat:
        _exiger_relais(membre)
        self.presences.redire(membre.cn)
        lots = ecrire_documents(manquants(self._visibles(membre, inventaire(self._etat, maintenant)), leur))
        return Resultat(envois=tuple((DESCENTE + membre.cn, lot) for lot in lots))

    def _recevoir_documents(self, deposant: Inscrit, documents: list[tuple[str, str]], maintenant: datetime) -> Resultat:
        """Garde ce qui est juste, puis le remet aussitôt à tous ceux qui ont le droit de le voir. Un texte déjà connu ne repart pas : deux
        passerelles ne se le renvoient donc pas sans fin."""
        _exiger_relais(deposant)
        resultat = self._garder(deposant, [d for d in documents if d[0] != "configuration"], maintenant)
        code, envois = resultat.code, [*resultat.envois]
        for texte in (t for genre, t in documents if genre == "configuration"):
            try:
                envois += self._configurer(deposant, texte, maintenant)
            except ErreurFederation as refus:      # illisible : rien à répondre, mais le reste du lot part
                code = code or refus.code
        return replace(resultat, code=code, envois=tuple(envois))

    def _configurer(self, deposant: Inscrit, texte: str, maintenant: datetime) -> list[tuple[str, str]]:
        """Juge, écrit, puis applique. Le déposant reçoit toujours la réponse : sans elle, il ne saurait pas pourquoi rien ne change."""
        code, envois, c = None, list[tuple[str, str]](), lire_configuration(texte)
        avant = self.configuration
        try:
            if c.nom != self.nom or c.zone not in self.gestion:
                raise ErreurFederation("configuration_refusee", "pas pour cette passerelle, ou zone qui ne la gère pas")
            c.exiger_gestionnaire(self.gestion)
            self._etat.recevoir_configuration(texte, self.vigueur.confiance, maintenant)
            if avant is None or c.empreinte != avant.empreinte:
                self._appliquer(c)
                lots = ecrire_documents([Piece("configuration", c.empreinte, "", texte)])
                envois = [(DESCENTE + m.cn, lot) for m in self.table if m != deposant and self._gere(m) for lot in lots]
        except ErreurFederation as refus:
            code = refus.code
        return [(DESCENTE + deposant.cn, _reponse(c, code)), *envois]

    def _gere(self, m: Inscrit) -> bool:
        return m.type is Type.CONNECTEUR and m.zones <= self.gestion and m.nom.partition("/")[0] == self._organisation

    def _garder(self, deposant: Inscrit | None, documents: list[tuple[str, str]], maintenant: datetime) -> Resultat:
        recu = self._registre.recevoir(deposant.nom if deposant else self.nom, documents, maintenant)
        envois = list[tuple[str, str]]()
        if recu.nouveaux:
            avant, conf, relire = self.vigueur.confiance.relais_en_cours, self.vigueur.confiance, self._relire
            accord = any(p.genre == "droits" for p in recu.nouveaux.values())
            self.rafraichir(maintenant)
            # Un signe de vie ordinaire n'intéresse que l'arbitre, peut-être derrière une autre passerelle.
            retour = avant != self.vigueur.confiance.relais_en_cours
            tout = inventaire(self._etat, maintenant)
            for m in self.table:
                # Un accord neuf ouvre la vue sur une zone : ses documents déjà gardés partent avec lui, même vers celui qui l'a apporté.
                deja = self._visibles(m, recu.avant, conf) if accord else tout
                vus = {lieu: p for lieu, p in self._visibles(m, tout).items() if (m != deposant if lieu in recu.nouveaux else lieu not in deja)
                       and (retour or p.genre != "vie" or m.type is Type.PASSERELLE)}
                if m.type is Type.TELEPHONE:
                    envois += _revocations(m, vus)
                else:
                    envois += [(DESCENTE + m.cn, lot) for lot in ecrire_documents(vus.values())]
                    envois += self._dire_a_relire(m) if not relire else []
        return Resultat(recu.refus[0][1] if recu.refus else None, envois=tuple(envois))

    def _relayer(self, deposant: Inscrit, texte: str, maintenant: datetime) -> None:
        m, v = lire_message(texte), self.vigueur
        if self.en_reprise:
            raise ErreurFederation(EN_REPRISE, "cette passerelle relit d'abord ses documents, après une restauration")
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
        try:
            self.table.exiger_en_service(e)
        except ErreurFederation as refus:
            raise _RefusDiscret from refus
        suivant = self.table.suivant(m, frozenset({deposant.nom, *(s.nom for s in e.chemin)}))
        if interne:
            v.attributions.controler_auteur(e)
            autoriser_interne(v.droits.get((m.zone_origine, m.zone_origine)), self._situer(e, confiance, self.table.telephone(m)))
        elif not voisine:
            v.attributions.controler_auteur(e)
            # Le nouveau nom d'une machine remplacée ne se donne qu'après les droits de **sa** zone, plus bas.
            autoriser_sortie(v.droits[m.zone_origine, m.zone_destination], replace(e, refus_destinataire=None))
        if suivant is None:
            raise _RefusDiscret from ErreurFederation("destinataire_injoignable", "aucun membre ne mène à ce destinataire")
        if not interne and suivant.type is not Type.PASSERELLE:
            self._entrer(e, confiance, suivant)
        suite = ajouter_saut(texte, self._signataire, self._organisation, suivant.nom, maintenant)
        self._etat.marquer(m, maintenant, [(DESCENTE + suivant.cn, suite)], auteur=f"{deposant.cn}/{suivant.cn}")

    def _transmettre_avis(self, voisine: Inscrit, objet: dict[str, Any], maintenant: datetime) -> str | None:
        """Refus d'une passerelle voisine, ou ``non_lu`` du connecteur d'arrivée, rendu à celui qui avait déposé le message. Jamais de réponse : deux passerelles s'en renverraient sans fin."""
        def rediger(chemin: str) -> tuple[str, str]:
            deposant, vers = chemin.split("/")
            if vers != voisine.cn:
                raise ErreurFederation("avis_sans_objet", "ce message n'a pas été confié à cette passerelle")
            return DESCENTE + deposant, l.ecrire_json({"v": 1, "avis": {"id": ident, "code": code, "raison": "" if code == NON_LU else "refusé par une autre passerelle"}})
        try:
            lu = lire_avis(objet)
            if voisine.type is not Type.PASSERELLE and not (voisine.type is Type.CONNECTEUR and lu and lu[1] == NON_LU):
                raise ErreurFederation("type_refuse", "seule une passerelle voisine transmet un avis ; un connecteur dit seulement non_lu")
            if lu:
                ident, code = lu
                self._etat.prendre_avis(ident, maintenant, maintenant + DUREE_MAX, rediger)
        except ErreurFederation as refus:
            return refus.code
        return None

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


def _exiger_relais(membre: Inscrit) -> None:
    if membre.type is Type.TELEPHONE:
        raise ErreurFederation("type_refuse", "un téléphone n'échange pas de documents")


def _revocations(membre: Inscrit, pieces: dict[str, Piece]) -> list[tuple[str, str]]:
    listes = [p.texte for p in pieces.values() if p.genre == "revocations"]
    de_panne = [json.loads(p.texte) for p in pieces.values() if p.genre == "revocations_de_panne"]
    corps = {"v": 1, "revocations": listes, **({"revocations_de_panne": de_panne} if de_panne else {})}
    return [(DESCENTE + membre.cn, l.ecrire_json(corps))] if listes or de_panne else []


def _reponse(c: Configuration, code: str | None) -> str:
    return l.ecrire_json({"v": 1, "configuration": {"empreinte": c.empreinte, "code": code}})


def _avis(cn: str, texte: str, code: str, raison: str) -> tuple[str, str]:
    """``id`` vaut ``null`` si le texte est illisible. ``rejeu`` n'est pas un échec : le message était déjà pris en charge."""
    try:
        ident = lire_message(texte).id
    except ErreurFederation:
        ident = None
    return DESCENTE + cn, l.ecrire_json({"v": 1, "avis": {"id": ident, "code": code, "raison": raison}})
