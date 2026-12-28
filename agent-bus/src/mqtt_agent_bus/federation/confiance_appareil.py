"""Confiance remise à un appareil avec son invitation (§ 7).

Le contrôleur (ou le sous-contrôleur, pour son groupe) réduit sa propre confiance à la zone de l'appareil et la scelle avec ``K2``. La
passerelle transporte le texte ; elle n'a que ``K`` et ne peut donc ni en écrire un autre, ni le changer.
"""
from __future__ import annotations

import base64
from datetime import datetime

from . import invitation as inv
from . import lecture as l
from .adresses import lire_adresse
from .certificats import CertificatVerifie, empreinte, lire_certificat
from .confiance import MAX_CONFIANCE, Confiance
from .erreurs import ErreurFederation
from .membres import PRINCIPAL

MAX_APPAREIL = 32 * 1024          # une demande d'invitation fait 64 Kio au plus
MAX_OUVERTURE = 64 * 1024


def lire(texte: str) -> tuple[Confiance, str]:
    """(confiance, sa zone) : une seule zone, et seulement les organisations qui la gèrent."""
    if len(texte.encode("utf-8")) > MAX_APPAREIL:
        raise ErreurFederation("confiance_trop_grande", "confiance trop grande pour une invitation")
    confiance = Confiance.lire(texte)
    zones = list(confiance.zones.items())
    if len(zones) != 1 or set(zones[0][1].organisations) != set(confiance.organisations):
        raise ErreurFederation("champ_invalide", "un appareil connaît sa zone et les organisations qui la gèrent, rien d'autre")
    return confiance, zones[0][0]


def reduire(brut: str | bytes, zone: str) -> str:
    """``confiance.json`` du contrôleur, réduit à ``zone``. Les certificats révoqués y restent tous : en oublier serait les rétablir."""
    Confiance.lire(brut).zone(zone)
    c = l.lire_objet(brut, MAX_CONFIANCE)
    z = c["zones"][zone]
    texte = l.ecrire_json({**c, "zones": {zone: z}, "organisations": {o: c["organisations"][o] for o in z["organisations"]}})
    lire(texte)
    return texte


def verifier_ouverture(corps: str, cle_temoin: bytes) -> Confiance:
    """Ce que fait l'appareil, après la preuve du serveur et **avant** de créer ses clés. ``corps`` : réponse d'``ouvrir``."""
    c = l.lire_objet(corps, MAX_OUVERTURE)
    organisation = l.identifiant(c.get("organisation"), "organisation")
    texte, sceau = l.chaine(MAX_APPAREIL)(c.get("confiance"), "confiance"), l.base64_strict(32, exact=32)(c.get("sceau"), "sceau")
    if "controleur_groupe" not in c:               # ``null`` se dit ; absent, l'appareil ignorerait qui le dirige
        raise ErreurFederation("champ_invalide", "controleur_groupe : champ absent")
    if not inv.preuve_valide(inv.sceau_confiance(cle_temoin, organisation, inv.controleur_groupe(c["controleur_groupe"]), texte), sceau):
        raise ErreurFederation("sceau_invalide", "cette confiance ne vient pas de celui qui a créé l'invitation")
    confiance, nom = lire(texte)
    confiance.exiger_gestion(organisation, nom)
    zone = confiance.zone(nom)
    annonce = (nom, zone.criticite, str(zone.controleurs.get(organisation, "")))
    if annonce != (c.get("zone"), c.get("criticite"), c.get("controleur")):
        raise ErreurFederation("confiance_incoherente", "la passerelle annonce autre chose que la confiance scellée")
    autorite = empreinte(lire_certificat(c.get("ca_pem")))
    if confiance.ancre_des_appareils(organisation, autorite) is not True:
        raise ErreurFederation("confiance_incoherente", "l'autorité annoncée n'est pas celle des appareils de cette organisation")
    return confiance


def exiger_groupe(chef: str | None, groupe: str) -> None:
    """``chef`` : ``controleur_groupe`` ; ``groupe`` : ``OU`` du certificat, ou groupe de l'invitation, sans l'organisation. Les deux désignent le même sous-contrôleur."""
    if (PRINCIPAL if chef is None else lire_adresse(chef, "controleur_groupe").machine) != groupe:
        raise ErreurFederation("confiance_incoherente", "ce contrôleur ne dirige pas le groupe de cet appareil")


def verifier_certificat(cert_pem: str, confiance: Confiance, organisation: str, chef: str | None, maintenant: datetime) -> CertificatVerifie:
    """Ce que fait l'appareil de chaque certificat reçu, à l'inscription et au renouvellement. Il compare en plus le CN et la clé aux siens."""
    cert = confiance.verifier(cert_pem, organisation, maintenant)
    exiger_groupe(chef, (cert.groupe or "").partition("/")[2])
    return cert


def sceller(cle_temoin: bytes, organisation: str, chef: str | None, texte: str) -> str:
    """Champ ``sceau`` de la demande d'invitation."""
    confiance, zone = lire(texte)
    confiance.exiger_gestion(organisation, zone)
    return base64.b64encode(inv.sceau_confiance(cle_temoin, organisation, chef, texte)).decode("ascii")
