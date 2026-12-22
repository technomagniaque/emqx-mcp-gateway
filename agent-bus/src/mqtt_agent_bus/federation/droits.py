"""Documents de droits signés par **toutes** les organisations d'une zone (§ 3). Refus par défaut."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .adresses import Adresse, correspond, lire_motif
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, Signataire, verifier_signature
from .confiance import Confiance
from .enveloppe import TOLERANCE_HORLOGE, EnveloppeVerifiee
from .erreurs import ErreurFederation
from .membres import CLIENTS, Type, nom_de_membre

MAX_DROITS = 256 * 1024
PREAVIS_SIGNATURE = timedelta(days=60)
_CLIENT = nom_de_membre(CLIENTS)
_CONTROLEUR = nom_de_membre((Type.CONTROLEUR,))
PREFIXE_DROITS = b"agentbus-droits-v1\n"


@dataclass(frozen=True)
class Regle:
    types: tuple[Type, ...]
    auteurs: tuple[str, ...]
    donnees: bool
    ordres: bool
    sujets: tuple[str, ...]
    signataires_ordres: tuple[str, ...]
    destinataires: tuple[Adresse, ...]


@dataclass(frozen=True)
class Droits:
    """Ce que ``zone`` permet avec la seule zone ``avec`` : un document par couple, vu par ces deux zones."""

    zone: str
    avec: str
    version: int
    emis: datetime
    sortie: tuple[Regle, ...]
    entree: tuple[Regle, ...]
    empreinte: str                # SHA-256 du corps : deux textes pour une même version se voient
    fin_signatures: datetime | None = None    # premier certificat d'administrateur à expirer : tout s'arrête là

    def a_resigner(self, maintenant: datetime) -> bool:
        """Avertissement, chez cette zone comme chez ses partenaires, 60 jours avant l'arrêt des échanges."""
        return self.fin_signatures is not None and self.fin_signatures - maintenant < PREAVIS_SIGNATURE


def _motif_auteur(valeur: Any, nom: str) -> str:
    return "*" if valeur == "*" else _CLIENT(valeur, nom)


def _type(valeur: Any, nom: str) -> Type:
    for t in CLIENTS:
        if valeur == t.value:
            return t
    raise ErreurFederation("champ_invalide", f"{nom} : agent, controleur ou telephone attendu")


def controler_version(version: int, emis: datetime) -> None:
    """Un numéro ne dépasse jamais la date d'émission en secondes. Sinon, un contrôleur volé publierait le plus
    grand numéro possible, et plus aucun document honnête ne serait accepté après sa révocation."""
    if version > int(emis.timestamp()):
        raise ErreurFederation("version_excessive", "numéro de version trop grand pour sa date")


def _regle(valeur: Any, nom: str) -> Regle:
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", f"{nom} : objet attendu")
    # Une liste absente vaut une liste vide : rien n'est permis.
    complet = {"types": [], "auteurs": [], "sujets": [], "signataires_ordres": [], "destinataires": [], **valeur}
    return Regle(**l.lire_champs(complet, {
        "types": l.liste(_type, 3), "auteurs": l.liste(_motif_auteur, 1000), "donnees": l.booleen, "ordres": l.booleen, "sujets": l.liste(l.motif_sujet, 200),
        "signataires_ordres": l.liste(_CONTROLEUR, 200), "destinataires": l.liste(lire_motif, 200)}, nom))


def lire_corps_droits(corps: str) -> Droits:
    c = l.lire_champs(l.lire_objet(corps, MAX_DROITS), {
        "v": l.version_1, "zone": l.identifiant, "avec": l.identifiant, "version": l.entier_positif,
        "emis": l.date_utc, "sortie": l.liste(_regle, 500), "entree": l.liste(_regle, 500)}, "droits")
    del c["v"]
    if c["zone"] == c["avec"]:
        raise ErreurFederation("zone_identique", "un document de droits relie deux zones différentes")
    return Droits(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def octets_droits(corps: str) -> bytes:
    return PREFIXE_DROITS + corps.encode("utf-8")


def signer_droits(corps: str, signatures: list[tuple[str, Signataire]]) -> str:
    """``signatures`` : (organisation, ``controleur-<zone>`` ou, en secours, ``admin-<organisation>``)."""
    lire_corps_droits(corps)
    return l.ecrire_json({"corps": corps, "signatures": [
        {"role": "autorite", "organisation": o, "cert_pem": s.cert_pem,
         "sig": base64.b64encode(s.signer(octets_droits(corps))).decode("ascii")} for o, s in signatures]})


def _role(valeur: Any, nom: str) -> str:
    if valeur not in ("autorite", "confirmation"):
        raise ErreurFederation("champ_invalide", f"{nom} : rôle inconnu")
    return valeur


def _signature(valeur: Any, nom: str) -> dict[str, Any]:
    return l.lire_champs(valeur, {"role": _role, "organisation": l.identifiant, "cert_pem": l.chaine(MAX_CERT_PEM),
                                  "sig": l.base64_strict(MAX_SIGNATURE)}, nom)


def verifier_droits(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Droits:
    """Vérifie les signatures ; le retour à une ancienne version est contrôlé par ``etat.py``."""
    c = l.lire_champs(l.lire_objet(brut, MAX_DROITS), {
        "corps": l.chaine(MAX_DROITS), "signatures": l.liste(_signature, 16)}, "document de droits")
    droits = lire_corps_droits(c["corps"])
    gestionnaires = confiance.zone(droits.zone).organisations
    # « confirmation » : place gardée pour l'accord d'une personne. En v1, elle n'est ni comptée ni vérifiée.
    autorites = [s for s in c["signatures"] if s["role"] == "autorite"]
    signataires = [s["organisation"] for s in autorites]
    if sorted(signataires) != sorted(gestionnaires):
        raise ErreurFederation("droits_non_signes", "il faut la signature de chaque organisation de la zone, sans autre")
    fins: list[datetime] = []
    for s in autorites:
        cert = confiance.verifier(s["cert_pem"], s["organisation"], maintenant)
        if not confiance.signe_pour(cert, droits.zone):
            raise ErreurFederation("droits_non_signes", "signature ni du contrôleur de la zone ni du secours")
        verifier_signature(cert.cle, s["sig"], octets_droits(c["corps"]))
        fins.append(cert.fin)
    if droits.emis > maintenant + TOLERANCE_HORLOGE:
        raise ErreurFederation("dates_incoherentes", "document daté dans le futur")
    controler_version(droits.version, droits.emis)
    return replace(droits, fin_signatures=min(fins))


def _sujet_permis(motifs: tuple[str, ...], sujet: str) -> bool:
    return any(m in ("*", sujet) or (m.endswith("/*") and sujet.startswith(m[:-1])) for m in motifs)


def _refus_regle(regle: Regle, e: EnveloppeVerifiee) -> ErreurFederation | None:
    m = e.message
    if e.auteur is None:
        return ErreurFederation("origine_non_verifiee", "la signature d'origine n'a pas été vérifiée")
    membre = e.auteur.membre
    if membre.type not in regle.types:
        return ErreurFederation("type_refuse", "ce type de client n'a pas le droit d'écrire à cette zone")
    # Les deux clés d'un téléphone désignent le même membre.
    if "*" not in regle.auteurs and f"{m.organisation}/{membre.cn}" not in regle.auteurs:
        return ErreurFederation("auteur_refuse", "cet auteur n'a pas le droit d'écrire à cette zone")
    if m.nature == "ordre":
        # Type de l'auteur et destinataire (contrôleur) : déjà exigés par la vérification de l'enveloppe.
        if not regle.ordres:
            return ErreurFederation("ordres_interdits", "les ordres ne sont pas permis entre ces zones")
        if e.auteur.nom not in regle.signataires_ordres:
            return ErreurFederation("signataire_refuse", "cet auteur ne peut pas donner d'ordre à cette zone")
    elif not regle.donnees:
        return ErreurFederation("donnees_interdites", "les messages ne sont pas permis entre ces zones")
    if not _sujet_permis(regle.sujets, m.sujet):
        return ErreurFederation("sujet_refuse", "ce sujet n'est pas permis entre ces zones")
    if not any(correspond(d, m.vers) for d in regle.destinataires):
        return ErreurFederation("destinataire_refuse", "ce destinataire n'est pas permis")
    return None


def _autoriser(droits: Droits | None, zone: str, avec: str, sens: str, e: EnveloppeVerifiee) -> None:
    if droits is None or (droits.zone, droits.avec) != (zone, avec):
        raise ErreurFederation("droits_absents", f"aucun document de droits de {zone} avec {avec}")
    refus: ErreurFederation | None = None
    for regle in getattr(droits, sens):
        # Chaque règle est jugée en entier : jamais la moitié d'une règle avec la moitié d'une autre.
        obstacle = _refus_regle(regle, e)
        if obstacle is None:
            return
        refus = refus or obstacle          # la raison annoncée est celle de la première règle
    raise refus or ErreurFederation("droits_refuses", f"aucune règle de {sens} entre {zone} et {avec}")


def autoriser_sortie(droits: Droits | None, e: EnveloppeVerifiee) -> None:
    """Droits de la zone d'origine."""
    _autoriser(droits, e.message.zone_origine, e.message.zone_destination, "sortie", e)


def autoriser_entree(droits: Droits | None, e: EnveloppeVerifiee) -> None:
    """Droits de la zone de destination."""
    _autoriser(droits, e.message.zone_destination, e.message.zone_origine, "entree", e)
