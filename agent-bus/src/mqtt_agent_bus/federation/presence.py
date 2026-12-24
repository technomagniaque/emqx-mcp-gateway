"""Signes de vie du principal d'une zone et de ses successeurs (contrat § 12). Aucun réseau : ``Connecteur.publier`` porte le texte."""
from __future__ import annotations

from datetime import datetime

from . import lecture as l
from .certificats import Signataire
from .confiance import COMPLET, Confiance
from .etat import Etat
from .membres import Type, lire_cn
from .panne import signer_vie
from .releve import lire_succession


class Presence:
    """Sur la machine du principal ou d'un successeur, à appeler chaque minute.

    ``reprise_automatique`` : le principal revenu reprend seul son rôle. Sinon il se tait jusqu'à ``reprendre()``, et l'intérim continue.
    Choix de sa propre machine : aucune signature ne l'imposerait à un principal volé."""

    def __init__(self, signataire: Signataire, organisation: str, zone: str, etat: Etat, locale: Confiance, reprise_automatique: bool = True):
        type_ = lire_cn(signataire.cn, (Type.CONTROLEUR, Type.SOUSCONTROLEUR)).type
        self._principal = type_ is Type.CONTROLEUR
        self._signataire, self._lieu, self._etat, self._locale = signataire, (organisation, zone), etat, locale
        self._automatique, self._demandee = reprise_automatique, False
        self._dernier: datetime | None = None

    def reprendre(self) -> None:
        """Décision humaine de rendre son rôle au principal."""
        self._demandee = True

    def signe(self, maintenant: datetime, a_jour: bool) -> str | None:
        """Signe de vie à publier, ou ``None``. ``a_jour`` : les documents d'une passerelle sont arrivés depuis la dernière connexion. Sans eux, un
        principal revenu parlerait sous un mandat déjà donné à un autre, et serait refusé.

        Lève ``certificat_revoque`` si cette machine est déclarée volée ou révoquée."""
        organisation, zone = self._lieu
        successions = [lire_succession(b) for b in self._etat.documents(f"successions/{organisation}/{zone}")]
        if not a_jour or not successions or successions[0].panne is None:
            return None
        if self._dernier and maintenant - self._dernier < successions[0].panne.delai / 3:
            return None
        mandat = 1
        if self._principal:
            conf = self._etat.confiance(self._locale, maintenant)
            if conf.role(conf.verifier(self._signataire.cert_pem, organisation, maintenant), zone) != COMPLET:
                return None                      # volé : c'est une déclaration de retour qu'il faut
            mandat, remplace = self._etat.mandat_du_principal(organisation, zone)
            if remplace and not (self._automatique or self._demandee):
                return None
            self._demandee = False
        self._dernier = maintenant
        return signer_vie(l.ecrire_json({
            "v": 1, "organisation": organisation, "zone": zone, "mandat": mandat, "version": int(maintenant.timestamp()),
            "emis": l.ecrire_date(maintenant)}), self._signataire)
