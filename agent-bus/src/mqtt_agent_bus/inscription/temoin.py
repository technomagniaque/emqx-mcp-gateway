"""Ce que le contrôleur vérifie avant de retenir les clés d'un appareil (§ 7).

La passerelle peut être volée : rien de ce qu'elle dit n'est cru. Le contrôleur compare à ce qu'il a noté en tirant le code.
"""
from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timedelta

from ..federation import invitation as inv
from ..federation import lecture as l
from ..federation.attributions import Attributions
from ..federation.erreurs import ErreurFederation
from ..federation.membres import Type, exiger_nom_creable
from ..federation.numeros import Identifiants
from ..federation.preuves import empreinte_cle
from .attestation import Politique
from .registre import GARDE_S
from .service import MAX_REQUETE, Google, lire_inscription


@dataclass(frozen=True)
class Attendue:
    """Notée par le contrôleur quand il tire le code. ``cle_temoin`` : secrète, jamais envoyée."""

    invitation: str               # identifiant public
    cle_temoin: bytes
    organisation: str
    zone: str
    type: Type
    groupe: str
    identifiant: str | None       # machine qu'il a nommée ; ``None`` : la passerelle a choisi
    fin: datetime


def exiger_machine(machine: str, a: Attendue, attributions: Attributions, identifiants: Identifiants, connues: Collection[str]) -> None:
    """``connues`` : téléphones dont une clé est déjà retenue. La passerelle ne peut pas en désigner un : sa clé changerait."""
    groupe = f"{a.organisation}/{a.groupe}"
    origine = identifiants.exiger(a.zone, machine, groupe)
    exiger_nom_creable(origine, a.type, "machine")
    if a.identifiant is not None:
        permis = origine == a.identifiant
    else:
        permis = origine in attributions.identifiants(a.zone, groupe, a.type) and machine not in connues
    if not permis:
        raise ErreurFederation("machine_inattendue", "la passerelle désigne une autre machine que celle de l'invitation")


def verifier_inscription(corps: str, temoin: bytes, machine: str, a: Attendue, *, attributions: Attributions, identifiants: Identifiants,
                         connues: Collection[str], politique: Politique, google: Google, maintenant: datetime) -> dict[str, str]:
    """Empreinte de la clé de chaque rôle. Une seule fois par invitation : l'appelant oublie ``a`` ensuite, ou s'il l'annule."""
    if maintenant >= a.fin + timedelta(seconds=GARDE_S):
        raise ErreurFederation("invitation_inconnue", "invitation finie depuis trop longtemps")
    if not inv.preuve_valide(inv.temoin_appareil(a.cle_temoin, corps), temoin):
        raise ErreurFederation("temoin_invalide", "ces clés ne viennent pas de l'appareil qui a reçu le code")
    objet = l.lire_objet(corps, MAX_REQUETE)
    if objet.get("id") != a.invitation:
        raise ErreurFederation("requete_invalide", "demande faite pour une autre invitation")
    exiger_machine(machine, a, attributions, identifiants, connues)
    return {role: empreinte_cle(cle) for role, cle in lire_inscription(objet, a.type, politique, google, maintenant)[1].items()}
