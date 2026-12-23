"""Documents de droits signés par **toutes** les organisations d'une zone (§ 3). Refus par défaut.

Le contrôleur retire un droit seul, tout de suite. L'ouvrir demande l'accord d'un administrateur, règle par règle :

    {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "avec": "zone-b", "emis": "…", "sens": "sortie",
     "regle": {…}}

Une règle sans accord reste dans le document, sans effet. La refuser tout entière bloquerait aussi les retraits.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping, Set
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .adresses import Adresse, correspond, lire_motif
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, Signataire, verifier_signature
from .confiance import Confiance
from .enveloppe import TOLERANCE_HORLOGE, EnveloppeVerifiee, Message
from .erreurs import ErreurFederation
from .membres import CLIENTS, PRINCIPAL, Membre, Type, lire_cn, nom_de_membre
from .numeros import JAMAIS, SENSIBLE, Identifiants
from .preuves import empreinte_texte, lire_signee

MAX_DROITS = 512 * 1024
MAX_OUVERTURE = 64 * 1024
MAX_OUVERTURES = 2000
SORTIE, ENTREE = "sortie", "entree"
_CRITIQUES = ("critique", "production_critique")
PREAVIS_SIGNATURE = timedelta(days=60)
MON_GROUPE = "@mon-groupe"        # destinataire : le groupe de l'auteur et son sous-contrôleur
_CLIENT = nom_de_membre(CLIENTS)
_DONNEUR_D_ORDRES = nom_de_membre((Type.CONTROLEUR, Type.SOUSCONTROLEUR))
PREFIXE_DROITS = b"agentbus-droits-v1\n"
PREFIXE_OUVERTURE = b"agentbus-ouverture-v1\n"


@dataclass(frozen=True)
class Regle:
    types: tuple[Type, ...]
    auteurs: tuple[str, ...]
    groupes: tuple[str, ...]      # de tout téléphone ou agent de l'échange, auteur ou destinataire
    donnees: bool
    ordres: bool
    sujets: tuple[str, ...]
    signataires_ordres: tuple[str, ...]
    destinataires: tuple[Adresse | str, ...]        # motifs, ou ``MON_GROUPE``


@dataclass(frozen=True)
class Ouverture:
    """Accord d'une personne, au nom d'une organisation, pour **une** règle exacte."""

    organisation: str
    emis: datetime                # deux accords pour la même règle restent distincts
    sens: str
    regle: Regle
    empreinte: str                # SHA-256 du texte
    cle: str | None = None        # SHA-256 de la clé publique qui l'a signé ; ``None`` : décision du secours


@dataclass(frozen=True)
class Droits:
    """Ce que ``zone`` permet avec la seule zone ``avec`` : un document par couple, vu par ces deux zones.

    ``avec`` égal à ``zone`` : droits **internes**, tous dans ``sortie`` (téléphones et sous-contrôleurs)."""

    zone: str
    avec: str
    mandats: Mapping[str, int]    # organisation -> mandat de son contrôleur dans la zone
    version: int
    emis: datetime
    sortie: tuple[Regle, ...]
    entree: tuple[Regle, ...]
    ouvertures: tuple[Ouverture, ...]
    empreinte: str                # SHA-256 du corps : deux textes pour une même version se voient
    fin_signatures: datetime | None = None    # premier certificat d'administrateur à expirer : tout s'arrête là
    garde: bool = False           # signataire révoqué, document gardé par le secours
    confirmes: bool = False       # passé par ``confirmer`` : seules les règles qui comptent aujourd'hui restent
    en_attente: tuple[tuple[str, Regle], ...] = ()      # (sens, règle) sans accord valable : à montrer à l'administrateur

    def a_resigner(self, maintenant: datetime) -> bool:
        """Avertissement, chez cette zone comme chez ses partenaires, 60 jours avant l'arrêt des échanges."""
        return self.fin_signatures is not None and self.fin_signatures - maintenant < PREAVIS_SIGNATURE


def _motif_auteur(valeur: Any, nom: str) -> str:
    return "*" if valeur == "*" else _CLIENT(valeur, nom)


def _destinataire(valeur: Any, nom: str) -> Adresse | str:
    return MON_GROUPE if valeur == MON_GROUPE else lire_motif(valeur, nom)


def _motif_groupe(valeur: Any, nom: str) -> str:
    if valeur != "*":
        l.machine_origine(l.nom_qualifie(valeur, nom).partition("/")[2], nom)
    return valeur


def _type(valeur: Any, nom: str) -> Type:
    for t in CLIENTS:
        if valeur == t.value:
            return t
    raise ErreurFederation("champ_invalide", f"{nom} : agent, controleur, souscontroleur ou telephone attendu")


def controler_numeros(emis: datetime, *numeros: int) -> None:
    """Version et mandats. Un numéro ne dépasse jamais la date d'émission en secondes. Sinon, un contrôleur volé publierait le plus
    grand numéro possible, et plus aucun document honnête ne serait accepté après sa révocation."""
    if max(numeros) > int(emis.timestamp()):
        raise ErreurFederation("version_excessive", "numéro de version ou de mandat trop grand pour sa date")


def lire_mandats(valeur: Any, nom: str) -> dict[str, int]:
    if not isinstance(valeur, dict) or not 1 <= len(valeur) <= 16:
        raise ErreurFederation("champ_invalide", f"{nom} : table organisation -> mandat attendue")
    return {l.identifiant(o, nom): l.entier_positif(m, nom) for o, m in valeur.items()}


def _regle(valeur: Any, nom: str) -> Regle:
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", f"{nom} : objet attendu")
    # Une liste absente vaut une liste vide : rien n'est permis.
    complet = {"types": [], "auteurs": [], "groupes": [], "sujets": [], "signataires_ordres": [], "destinataires": [], **valeur}
    return Regle(**l.lire_champs(complet, {
        "types": l.liste(_type, len(CLIENTS)), "auteurs": l.liste(_motif_auteur, 1000),
        "groupes": l.liste(_motif_groupe, 200), "donnees": l.booleen, "ordres": l.booleen,
        "sujets": l.liste(l.motif_sujet, 200), "signataires_ordres": l.liste(_DONNEUR_D_ORDRES, 200), "destinataires": l.liste(_destinataire, 200)}, nom))


def _type_de(nom_qualifie: str) -> Type:
    return lire_cn(nom_qualifie.partition("/")[2]).type


def _sens(valeur: Any, nom: str) -> str:
    if valeur not in (SORTIE, ENTREE):
        raise ErreurFederation("champ_invalide", f"{nom} : sortie ou entree attendu")
    return valeur


def lire_accord(texte: str) -> tuple[str, str, Ouverture]:
    """(zone, avec, accord). L'application affiche qui pourra faire quoi à partir de **cette** lecture."""
    c = l.lire_champs(l.lire_objet(texte, MAX_OUVERTURE), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "avec": l.identifiant,
        "emis": l.date_utc, "sens": _sens, "regle": _regle}, "accord")
    return c["zone"], c["avec"], Ouverture(c["organisation"], c["emis"], c["sens"], c["regle"], empreinte_texte(texte))


def octets_ouverture(texte: str) -> bytes:
    return PREFIXE_OUVERTURE + texte.encode("utf-8")


def _ouverture(valeur: Any, nom: str) -> tuple[str, str, Ouverture]:
    texte, cle = lire_signee(valeur, nom, MAX_OUVERTURE, octets_ouverture)
    zone, avec, o = lire_accord(texte)
    return zone, avec, replace(o, cle=cle)


def lire_corps_droits(corps: str) -> Droits:
    c = l.lire_champs(l.lire_objet(corps, MAX_DROITS), {
        "v": l.version_1, "zone": l.identifiant, "avec": l.identifiant, "mandats": lire_mandats, "version": l.entier_positif,
        "emis": l.date_utc, "sortie": l.liste(_regle, 500), "entree": l.liste(_regle, 500),
        "ouvertures": l.liste(_ouverture, MAX_OUVERTURES)}, "droits")
    del c["v"]
    for zone, avec, o in c["ouvertures"]:
        if (zone, avec) != (c["zone"], c["avec"]) or o.organisation not in c["mandats"] or (zone == avec and o.sens == ENTREE):
            raise ErreurFederation("champ_invalide", "accord donné pour un autre document de droits")
        if o.emis > c["emis"] + TOLERANCE_HORLOGE:
            # Daté dans le futur, il survivrait au retrait de tous les accords donnés jusqu'à une date.
            raise ErreurFederation("dates_incoherentes", "accord daté après le document qui le contient")
    c["ouvertures"] = tuple(o for _, _, o in c["ouvertures"])
    if c["zone"] == c["avec"]:
        if c["entree"]:
            raise ErreurFederation("champ_invalide", "droits internes : tout s'écrit dans « sortie »")
    elif any(MON_GROUPE in r.destinataires or any(_type_de(s) is Type.SOUSCONTROLEUR for s in r.signataires_ordres)
             for r in (*c["sortie"], *c["entree"])):
        raise ErreurFederation("champ_invalide", "un sous-contrôleur et son groupe ne se citent qu'en droits internes")
    return Droits(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def octets_droits(corps: str) -> bytes:
    return PREFIXE_DROITS + corps.encode("utf-8")


def signer_document(corps: str, octets: bytes, signatures: list[tuple[str, Signataire]]) -> str:
    return l.ecrire_json({"corps": corps, "signatures": [
        {"role": "autorite", "organisation": o, "cert_pem": s.cert_pem,
         "sig": base64.b64encode(s.signer(octets)).decode("ascii")} for o, s in signatures]})


def signer_droits(corps: str, signatures: list[tuple[str, Signataire]]) -> str:
    """``signatures`` : (organisation, ``controleur-<zone>`` ou, en secours, un certificat de secours)."""
    lire_corps_droits(corps)
    return signer_document(corps, octets_droits(corps), signatures)


def _role(valeur: Any, nom: str) -> str:
    if valeur != "autorite":
        raise ErreurFederation("champ_invalide", f"{nom} : rôle inconnu")
    return valeur


def lire_signature(valeur: Any, nom: str) -> dict[str, Any]:
    return l.lire_champs(valeur, {"role": _role, "organisation": l.identifiant, "cert_pem": l.chaine(MAX_CERT_PEM),
                                  "sig": l.base64_strict(MAX_SIGNATURE)}, nom)


def lire_document(brut: str | bytes, maximum: int, contexte: str) -> tuple[str, tuple[dict[str, Any], ...]]:
    c = l.lire_champs(l.lire_objet(brut, maximum), {
        "corps": l.chaine(maximum), "signatures": l.liste(lire_signature, 16)}, contexte)
    return c["corps"], c["signatures"]


def verifier_autorites(signatures: tuple[dict[str, Any], ...], octets: bytes, confiance: Confiance, zone: str,
                       mandats: Mapping[str, int], maintenant: datetime, document: str) -> tuple[datetime, bool]:
    """Exige la signature de **chaque** organisation de ``zone``, sans doublon ni tiers. Renvoie la première date
    d'expiration de leurs certificats, et si le document ne tient que parce que le secours le garde."""
    gestionnaires = sorted(confiance.zone(zone).organisations)
    if sorted(s["organisation"] for s in signatures) != gestionnaires:
        raise ErreurFederation("droits_non_signes", "il faut la signature de chaque organisation de la zone, sans autre")
    if sorted(mandats) != gestionnaires:
        raise ErreurFederation("champ_invalide", "il faut le mandat de chaque organisation de la zone, sans autre")
    fins: list[datetime] = []
    garde = False
    for s in signatures:
        cert = confiance.verifier(s["cert_pem"], s["organisation"], maintenant, document)
        if not confiance.signe_pour(cert, zone, mandats[s["organisation"]]):
            raise ErreurFederation("droits_non_signes", "signature ni du contrôleur de la zone ni du secours")
        verifier_signature(cert.cle, s["sig"], octets)
        fins.append(cert.fin)
        garde = garde or cert.garde
    return min(fins), garde


def controler_dates(emis: datetime, maintenant: datetime, *numeros: int) -> None:
    if emis > maintenant + TOLERANCE_HORLOGE:
        raise ErreurFederation("dates_incoherentes", "document daté dans le futur")
    controler_numeros(emis, *numeros)


def verifier_droits(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Droits:
    """Vérifie les signatures ; le retour à un ancien mandat ou à une ancienne version : ``etat.py``."""
    corps, signatures = lire_document(brut, MAX_DROITS, "document de droits")
    droits = lire_corps_droits(corps)
    fin, garde = verifier_autorites(signatures, octets_droits(corps), confiance, droits.zone, droits.mandats, maintenant,
                                    droits.empreinte)
    controler_dates(droits.emis, maintenant, droits.version, *droits.mandats.values())
    return replace(droits, fin_signatures=fin, garde=garde)


def _a_confirmer(droits: Droits, regle: Regle, reglage: str, critique: bool) -> bool:
    if reglage == SENSIBLE:
        return regle.ordres or droits.zone != droits.avec or critique
    return reglage != JAMAIS


def confirmer(droits: Droits, identifiants: Identifiants, confiance: Confiance, morts: Set[str] = frozenset()) -> Droits:
    """Ne garde que les règles qui comptent aujourd'hui, selon les réglages de **chaque** organisation de la zone. À refaire
    dès que les réglages, les identifiants ou les révocations changent. Une organisation sans réglages en vigueur n'a
    aucun administrateur : ses droits sensibles restent fermés. ``morts`` : accords retirés (``etat.py``)."""
    critique = confiance.zone(droits.zone).criticite in _CRITIQUES
    accords = {(o.organisation, o.sens, o.regle) for o in droits.ouvertures
               if o.empreinte not in morts and identifiants.admise(o.organisation, droits.zone, o)}

    def compte(sens: str, regle: Regle) -> bool:
        for organisation in droits.mandats:
            r = identifiants.reglages.get((organisation, droits.zone))
            if _a_confirmer(droits, regle, r.ouverture if r else SENSIBLE, critique) and (organisation, sens, regle) not in accords:
                return False
        return True
    attente = tuple((s, r) for s in (SORTIE, ENTREE) for r in getattr(droits, s) if not compte(s, r))
    return replace(droits, confirmes=True, en_attente=attente, sortie=tuple(r for r in droits.sortie if compte(SORTIE, r)),
                   entree=tuple(r for r in droits.entree if compte(ENTREE, r)))


def _sujet_permis(motifs: tuple[str, ...], sujet: str) -> bool:
    return any(m in ("*", sujet) or (m.endswith("/*") and sujet.startswith(m[:-1])) for m in motifs)


@dataclass(frozen=True)
class _Demande:
    """Une question posée aux règles : « ce membre peut-il envoyer ce message à cette adresse ? »"""

    type: Type
    nom: str                       # nom qualifié ; les deux clés d'un téléphone désignent le même membre
    vers: Adresse
    groupes: frozenset[str]        # groupes que la règle doit tous nommer
    machine_seule: bool            # demande héritée : le programme (« kind ») du sous-contrôleur ne compte pas
    dans_son_groupe: bool          # le destinataire est du groupe de ce membre, ou en est le sous-contrôleur


def _destinataire_permis(motif: Adresse | str, q: _Demande) -> bool:
    if isinstance(motif, str):
        return q.dans_son_groupe
    return correspond(replace(motif, kind=q.vers.kind) if q.machine_seule else motif, q.vers)


def _refus_regle(regle: Regle, m: Message, q: _Demande) -> ErreurFederation | None:
    if q.type not in regle.types:
        return ErreurFederation("type_refuse", "ce type de client n'a pas le droit d'écrire ici")
    if "*" not in regle.auteurs and q.nom not in regle.auteurs:
        return ErreurFederation("auteur_refuse", "cet auteur n'a pas le droit d'écrire ici")
    if "*" not in regle.groupes and not q.groupes <= set(regle.groupes):
        return ErreurFederation("groupe_refuse", "ce groupe n'a pas ce droit")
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
    if not any(_destinataire_permis(d, q) for d in regle.destinataires):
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


def _obstacle(regles: tuple[Regle, ...], e: EnveloppeVerifiee, zone: str, avec: str, type_: Type, nom: str, vers: Adresse,
              groupe_destinataire: str | None) -> ErreurFederation | None:
    """Première raison de refuser, l'auteur et le destinataire étant vus sous ces noms ; ``None`` si c'est permis."""
    m = e.message
    # Une zone ne connaît que ses propres groupes : celui d'un auteur étranger n'est pas jugé ici.
    de_l_auteur = frozenset({e.auteur.groupe} if e.auteur.groupe and zone == m.zone_origine else ())
    du_destinataire = frozenset({groupe_destinataire} if groupe_destinataire else ())
    chef_auteur, chef_destinataire = _sous_controleur(e.auteur.groupe), _sous_controleur(groupe_destinataire)
    chef = nom if type_ is Type.SOUSCONTROLEUR else chef_auteur and chef_auteur[0]
    machine_du_chef = e.origine if type_ is Type.SOUSCONTROLEUR else chef_auteur and chef_auteur[1]
    dans_son_groupe = chef is not None and (vers.machine == machine_du_chef or
                                            chef_destinataire is not None and chef == chef_destinataire[0])
    directe = _Demande(type_, nom, vers, de_l_auteur | du_destinataire, False, dans_son_groupe)
    refus = _refus(regles, m, directe)
    if refus:
        return refus
    # Héritage : un membre d'un groupe n'a jamais plus de droits que son sous-contrôleur, sauf avec lui.
    heritees: list[_Demande] = []
    if chef_auteur and not (zone == avec and vers.machine == chef_auteur[1]):
        heritees.append(replace(directe, type=Type.SOUSCONTROLEUR, nom=chef_auteur[0], groupes=du_destinataire))
    if chef_destinataire and nom != chef_destinataire[0]:
        heritees.append(replace(directe, vers=Adresse(vers.kind, chef_destinataire[1], None), groupes=de_l_auteur,
                                machine_seule=True))
    for demande in heritees:
        refus = _refus(regles, m, demande)
        if refus:
            return ErreurFederation("heritage_refuse", f"le sous-contrôleur du groupe n'a pas ce droit : {refus}")
    return None


def _autoriser(droits: Droits | None, zone: str, avec: str, sens: str, e: EnveloppeVerifiee,
               interne_ou_entree: bool) -> None:
    if droits is None or (droits.zone, droits.avec) != (zone, avec):
        raise ErreurFederation("droits_absents", f"aucun document de droits de {zone} avec {avec}")
    if not droits.confirmes:
        raise ErreurFederation("droits_non_confirmes", "les accords d'administrateurs n'ont pas été jugés")
    if e.auteur is None:
        raise ErreurFederation("origine_non_verifiee", "la signature d'origine n'a pas été vérifiée")
    if interne_ou_entree and not e.situe:
        raise ErreurFederation("destinataire_non_juge", "le groupe et le numéro du destinataire n'ont pas été jugés")
    groupe_destinataire = e.groupe_destinataire if interne_ou_entree else None
    regles, type_, vers = getattr(droits, sens), e.auteur.membre.type, e.vers
    nom = f"{e.auteur.organisation}/{Membre(type_, e.origine).cn}"     # les droits visent le nom d'origine
    # Après un vol, le successeur a aussi les droits du principal qu'il remplace, comme auteur et comme destinataire.
    auteurs = [(type_, nom), *([(Type.CONTROLEUR, f"{e.auteur.organisation}/{e.role}")] if e.role else [])]
    obstacles = [_obstacle(regles, e, zone, avec, t, n, v, groupe_destinataire)
                 for t, n in auteurs for v in (vers, *([e.vers_role] if e.vers_role else []))]
    if all(obstacles):
        raise obstacles[0]
    # En dernier : le nom valable d'une machine remplacée n'est donné qu'à qui a le droit de lui écrire.
    if e.refus_destinataire:
        raise e.refus_destinataire


def autoriser_sortie(droits: Droits | None, e: EnveloppeVerifiee) -> None:
    """Droits de la zone d'origine avec une autre zone."""
    _autoriser(droits, e.message.zone_origine, e.message.zone_destination, "sortie", e, False)


def autoriser_entree(droits: Droits | None, e: EnveloppeVerifiee) -> None:
    """Droits de la zone de destination. ``e`` est passée par ``Attributions.situer``."""
    _autoriser(droits, e.message.zone_destination, e.message.zone_origine, "entree", e, True)


def autoriser_interne(droits: Droits | None, e: EnveloppeVerifiee) -> None:
    """Droits à l'intérieur d'une zone : téléphones, sous-contrôleurs et leurs agents. Même préalable."""
    if e.message.zone_origine != e.message.zone_destination:
        raise ErreurFederation("zone_non_representee", "ce message va vers une autre zone")
    _autoriser(droits, e.message.zone_origine, e.message.zone_origine, "sortie", e, True)
