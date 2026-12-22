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
from .enveloppe import TOLERANCE_HORLOGE, EnveloppeVerifiee, Message
from .erreurs import ErreurFederation
from .membres import CLIENTS, PRINCIPAL, Type, lire_cn, nom_de_membre

MAX_DROITS = 256 * 1024
PREAVIS_SIGNATURE = timedelta(days=60)
_CLIENT = nom_de_membre(CLIENTS)
_DONNEUR_D_ORDRES = nom_de_membre((Type.CONTROLEUR, Type.SOUSCONTROLEUR))
PREFIXE_DROITS = b"agentbus-droits-v1\n"


@dataclass(frozen=True)
class Regle:
    types: tuple[Type, ...]
    auteurs: tuple[str, ...]
    groupes: tuple[str, ...]      # de tout téléphone de l'échange, auteur ou destinataire
    donnees: bool
    ordres: bool
    sujets: tuple[str, ...]
    signataires_ordres: tuple[str, ...]
    destinataires: tuple[Adresse, ...]


@dataclass(frozen=True)
class Droits:
    """Ce que ``zone`` permet avec la seule zone ``avec`` : un document par couple, vu par ces deux zones.

    ``avec`` égal à ``zone`` : droits **internes**, tous dans ``sortie`` (téléphones et sous-contrôleurs)."""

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


def _motif_groupe(valeur: Any, nom: str) -> str:
    return "*" if valeur == "*" else l.nom_qualifie(valeur, nom)


def _type(valeur: Any, nom: str) -> Type:
    for t in CLIENTS:
        if valeur == t.value:
            return t
    raise ErreurFederation("champ_invalide", f"{nom} : agent, controleur, souscontroleur ou telephone attendu")


def controler_version(version: int, emis: datetime) -> None:
    """Un numéro ne dépasse jamais la date d'émission en secondes. Sinon, un contrôleur volé publierait le plus
    grand numéro possible, et plus aucun document honnête ne serait accepté après sa révocation."""
    if version > int(emis.timestamp()):
        raise ErreurFederation("version_excessive", "numéro de version trop grand pour sa date")


def _regle(valeur: Any, nom: str) -> Regle:
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", f"{nom} : objet attendu")
    # Une liste absente vaut une liste vide : rien n'est permis.
    complet = {"types": [], "auteurs": [], "groupes": [], "sujets": [], "signataires_ordres": [], "destinataires": [], **valeur}
    return Regle(**l.lire_champs(complet, {
        "types": l.liste(_type, len(CLIENTS)), "auteurs": l.liste(_motif_auteur, 1000),
        "groupes": l.liste(_motif_groupe, 200), "donnees": l.booleen, "ordres": l.booleen,
        "sujets": l.liste(l.motif_sujet, 200), "signataires_ordres": l.liste(_DONNEUR_D_ORDRES, 200), "destinataires": l.liste(lire_motif, 200)}, nom))


def _type_de(nom_qualifie: str) -> Type:
    return lire_cn(nom_qualifie.partition("/")[2]).type


def lire_corps_droits(corps: str) -> Droits:
    c = l.lire_champs(l.lire_objet(corps, MAX_DROITS), {
        "v": l.version_1, "zone": l.identifiant, "avec": l.identifiant, "version": l.entier_positif,
        "emis": l.date_utc, "sortie": l.liste(_regle, 500), "entree": l.liste(_regle, 500)}, "droits")
    del c["v"]
    if c["zone"] == c["avec"]:
        if c["entree"]:
            raise ErreurFederation("champ_invalide", "droits internes : tout s'écrit dans « sortie »")
    elif any(_type_de(s) is Type.SOUSCONTROLEUR for r in (*c["sortie"], *c["entree"]) for s in r.signataires_ordres):
        raise ErreurFederation("champ_invalide", "un sous-contrôleur ne donne aucun ordre à une autre zone")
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


@dataclass(frozen=True)
class _Demande:
    """Une question posée aux règles : « ce membre peut-il envoyer ce message à cette adresse ? »"""

    type: Type
    nom: str                       # nom qualifié ; les deux clés d'un téléphone désignent le même membre
    vers: Adresse
    groupes: frozenset[str]        # groupes que la règle doit tous nommer


def _refus_regle(regle: Regle, m: Message, q: _Demande) -> ErreurFederation | None:
    if q.type not in regle.types:
        return ErreurFederation("type_refuse", "ce type de client n'a pas le droit d'écrire ici")
    if "*" not in regle.auteurs and q.nom not in regle.auteurs:
        return ErreurFederation("auteur_refuse", "cet auteur n'a pas le droit d'écrire ici")
    if "*" not in regle.groupes and not q.groupes <= set(regle.groupes):
        return ErreurFederation("groupe_refuse", "ce groupe de téléphones n'a pas ce droit")
    if m.nature == "ordre":
        # Type de l'auteur et destinataire : déjà exigés par la vérification de l'enveloppe. Un téléphone
        # n'ordonne qu'à son propre contrôleur : son groupe suffit, il n'est pas nommé dans la liste.
        if not regle.ordres:
            return ErreurFederation("ordres_interdits", "les ordres ne sont pas permis ici")
        if q.type is not Type.TELEPHONE and q.nom not in regle.signataires_ordres:
            return ErreurFederation("signataire_refuse", "cet auteur ne peut pas donner d'ordre ici")
    elif not regle.donnees:
        return ErreurFederation("donnees_interdites", "les messages ne sont pas permis ici")
    if not _sujet_permis(regle.sujets, m.sujet):
        return ErreurFederation("sujet_refuse", "ce sujet n'est pas permis ici")
    if not any(correspond(d, q.vers) for d in regle.destinataires):
        return ErreurFederation("destinataire_refuse", "ce destinataire n'est pas permis")
    return None


def _refus(regles: tuple[Regle, ...], m: Message, q: _Demande) -> ErreurFederation | None:
    """``None`` si une règle, jugée **en entier**, permet ; sinon la raison de la première règle."""
    premier: ErreurFederation | None = None
    for regle in regles:
        obstacle = _refus_regle(regle, m, q)
        if obstacle is None:
            return None
        premier = premier or obstacle
    return premier or ErreurFederation("droits_refuses", "aucune règle dans ce sens")


def _sous_controleur(groupe: str | None) -> tuple[str, str] | None:
    """(nom qualifié, machine) du sous-contrôleur d'un groupe ; ``None`` pour le groupe principal."""
    organisation, _, nom = (groupe or "").partition("/")
    return (f"{organisation}/{Type.SOUSCONTROLEUR.value}-{nom}", nom) if nom and nom != PRINCIPAL else None


def _autoriser(droits: Droits | None, zone: str, avec: str, sens: str, e: EnveloppeVerifiee,
               groupe_destinataire: str | None) -> None:
    if droits is None or (droits.zone, droits.avec) != (zone, avec):
        raise ErreurFederation("droits_absents", f"aucun document de droits de {zone} avec {avec}")
    if e.auteur is None:
        raise ErreurFederation("origine_non_verifiee", "la signature d'origine n'a pas été vérifiée")
    m, regles, membre = e.message, getattr(droits, sens), e.auteur.membre
    # Une zone ne connaît que ses propres groupes : celui d'un auteur étranger n'est pas jugé ici.
    de_l_auteur = frozenset({e.auteur.groupe} if e.auteur.groupe and zone == m.zone_origine else ())
    du_destinataire = frozenset({groupe_destinataire} if groupe_destinataire else ())
    directe = _Demande(membre.type, f"{e.auteur.organisation}/{membre.cn}", m.vers, de_l_auteur | du_destinataire)
    refus = _refus(regles, m, directe)
    if refus:
        raise refus
    # Héritage : un téléphone n'a jamais plus de droits que le sous-contrôleur de son groupe, sauf avec lui.
    heritees: list[_Demande] = []
    chef = _sous_controleur(e.auteur.groupe)
    if chef and not (zone == avec and m.vers.machine == chef[1]):
        heritees.append(_Demande(Type.SOUSCONTROLEUR, chef[0], m.vers, du_destinataire))
    chef = _sous_controleur(groupe_destinataire)
    if chef and directe.nom != chef[0]:
        heritees.append(replace(directe, vers=Adresse(m.vers.kind, chef[1], None), groupes=de_l_auteur))
    for demande in heritees:
        refus = _refus(regles, m, demande)
        if refus:
            raise ErreurFederation("heritage_refuse", f"le sous-contrôleur du groupe n'a pas ce droit : {refus}")


def autoriser_sortie(droits: Droits | None, e: EnveloppeVerifiee) -> None:
    """Droits de la zone d'origine avec une autre zone."""
    _autoriser(droits, e.message.zone_origine, e.message.zone_destination, "sortie", e, None)


def autoriser_entree(droits: Droits | None, e: EnveloppeVerifiee, *, groupe_destinataire: str | None) -> None:
    """Droits de la zone de destination. ``groupe_destinataire`` : groupe qualifié du téléphone destinataire,
    d'après la table des membres ; ``None`` si le destinataire n'est pas un téléphone."""
    _autoriser(droits, e.message.zone_destination, e.message.zone_origine, "entree", e, groupe_destinataire)


def autoriser_interne(droits: Droits | None, e: EnveloppeVerifiee, *, groupe_destinataire: str | None) -> None:
    """Droits à l'intérieur d'une zone : téléphones et sous-contrôleurs."""
    if e.message.zone_origine != e.message.zone_destination:
        raise ErreurFederation("zone_non_representee", "ce message va vers une autre zone")
    _autoriser(droits, e.message.zone_origine, e.message.zone_origine, "sortie", e, groupe_destinataire)
