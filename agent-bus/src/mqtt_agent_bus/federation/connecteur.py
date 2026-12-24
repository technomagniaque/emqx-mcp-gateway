"""Cœur du connecteur de zone : juge ce qui sort de sa zone et ce qui y entre. Aucun réseau ici."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .certificats import Signataire
from .confiance import Confiance
from .droits import autoriser_entree, autoriser_interne, autoriser_sortie
from .enveloppe import MAX_ENVELOPPE, EnveloppeVerifiee, ajouter_saut, verifier, verifier_depot
from .erreurs import ErreurFederation
from .etat import Etat, Sortie
from .membres import RELAIS, Type, lire_cn
from .relais import Vigueur

MONTANT, LOCAL = "passerelles", "zone"         # destinataires dans la file : une passerelle au choix, ou un membre de la zone
VIE_AVIS = timedelta(hours=1)
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def _code(valeur: Any, nom: str) -> str:
    if not isinstance(valeur, str) or not _CODE.fullmatch(valeur):
        raise ErreurFederation("champ_invalide", f"{nom} : code de refus attendu")
    return valeur


class Connecteur:
    def __init__(self, signataire: Signataire, organisation: str, etat: Etat, locale: Confiance, passerelles: Iterable[str],
                 maintenant: datetime):
        """``passerelles`` : noms qualifiés, par ordre de préférence."""
        self.zone = lire_cn(signataire.cn, (Type.CONNECTEUR,)).nom
        self.nom, self.passerelles = f"{organisation}/{signataire.cn}", tuple(passerelles)
        if not self.passerelles or any(lire_cn(p.partition("/")[2], RELAIS).type is not Type.PASSERELLE for p in self.passerelles):
            raise ErreurFederation("champ_invalide", "il faut au moins une passerelle")
        self._signataire, self._organisation, self._etat, self._locale = signataire, organisation, etat, locale
        self.rafraichir(maintenant)

    def rafraichir(self, maintenant: datetime) -> None:
        """À chaque document reçu, et chaque minute : un certificat ou une signature peut expirer."""
        self.vigueur = Vigueur.lire(self._etat, self._locale, maintenant)

    def deposer(self, texte: str, maintenant: datetime) -> str | None:
        """Enveloppe signée par un membre de la zone. ``None`` : prise en charge et déjà écrite ; sinon le code du refus."""
        return _code_du_refus(lambda: self._deposer(texte, maintenant))

    def preparer(self, sortie: Sortie, passerelle: str, maintenant: datetime) -> str:
        """Signe le saut au moment de l'envoi : il nomme la passerelle, donc un autre chemin exige une autre signature."""
        return ajouter_saut(sortie.texte, self._signataire, self._organisation, passerelle, maintenant)

    def recevoir(self, passerelle: str, texte: str, maintenant: datetime) -> str | None:
        """Texte lu dans ``descente`` chez ``passerelle``, nom prouvé par son certificat de serveur. Même retour que ``deposer``."""
        return _code_du_refus(lambda: self._recevoir(passerelle, texte, maintenant))

    def _deposer(self, texte: str, maintenant: datetime) -> None:
        v = self.vigueur
        e = verifier_depot(texte, v.confiance, v.identifiants, zone=self.zone, maintenant=maintenant)
        m = e.message
        v.attributions.controler_auteur(e)
        if m.zone_destination != self.zone:          # vers un téléphone de la zone, c'est la passerelle qui juge
            autoriser_sortie(v.droits.get((self.zone, m.zone_destination)), replace(e, refus_destinataire=None))
        for p in self.passerelles:                   # trop long avec son saut : l'auteur doit l'apprendre maintenant
            ajouter_saut(texte, self._signataire, self._organisation, p, maintenant)
        self._etat.marquer(m, maintenant, [(MONTANT, texte)], avec_auteur=True)

    def _recevoir(self, passerelle: str, texte: str, maintenant: datetime) -> None:
        if passerelle not in self.passerelles:
            raise ErreurFederation("membre_inconnu", "cette passerelle n'est pas une des miennes")
        objet = l.lire_objet(texte, MAX_ENVELOPPE)
        if "avis" in objet:
            return self._recevoir_avis(passerelle, objet, maintenant)
        v = self.vigueur
        confiance = v.confiance.a_l_heure(maintenant)
        e = verifier(texte, confiance, v.identifiants, moi=self.nom, deposant=passerelle, maintenant=maintenant)
        m = e.message
        if m.zone_origine == self.zone:
            v.attributions.controler_auteur(e)
        elif e.auteur and e.auteur.membre.type is Type.TELEPHONE:
            # Aucun connecteur n'a jugé sa sortie, seulement la passerelle de son organisation.
            autoriser_sortie(v.droits.get((m.zone_origine, self.zone)), replace(e, refus_destinataire=None))
        situee = v.attributions.situer(e, confiance, v.identifiants)
        (autoriser_interne if m.zone_origine == self.zone else autoriser_entree)(v.droits.get((self.zone, m.zone_origine)), situee)
        self._etat.marquer(m, maintenant, [(LOCAL, _message_local(e))])

    def _recevoir_avis(self, passerelle: str, objet: dict[str, Any], maintenant: datetime) -> None:
        """Le texte libre de la passerelle n'est **jamais** montré à l'agent : ce serait une porte pour lui glisser des consignes."""
        c = l.lire_champs(objet, {"v": l.version_1, "avis": l.quelconque}, "avis")
        a = l.lire_champs(c["avis"], {"id": l.quelconque, "code": _code, "raison": l.quelconque}, "avis")
        if a["code"] == "rejeu":
            return                               # déjà pris en charge
        if not isinstance(a["id"], str):
            raise ErreurFederation("avis_sans_objet", "la passerelle n'a pas pu lire ce message")
        self._etat.prendre_avis(a["id"], maintenant, maintenant + VIE_AVIS, lambda auteur: (LOCAL, l.ecrire_json({
            "v": 1, "vers": auteur, "texte": f"Message {a['id']} non remis : {a['code']}.",
            "avis": {"id": a["id"], "code": a["code"], "passerelle": passerelle}})))


def _code_du_refus(action: Callable[[], None]) -> str | None:
    try:
        action()
    except ErreurFederation as refus:
        return refus.code
    return None


def _message_local(e: EnveloppeVerifiee) -> str:
    """Ce que le hub signera et déposera dans la boîte du destinataire (§ 6)."""
    m = e.message
    return l.ecrire_json({
        "v": 1, "vers": str(m.vers), "texte": m.texte, "fil": m.fil, "reponse_a": m.reponse_a, "donnees": m.donnees, "federation": {
            "zone_origine": m.zone_origine, "zone_destination": m.zone_destination, "organisation": m.organisation, "de": str(m.de),
            "signe_par": f"{e.auteur.organisation}/{e.auteur.cn}", "nature": m.nature, "sujet": m.sujet,
            "chemin": [s.nom for s in e.chemin], "enveloppe_id": m.id}})
