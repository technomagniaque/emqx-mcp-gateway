"""Cœur du connecteur de zone : juge ce qui sort de sa zone et ce qui y entre. Aucun réseau ici."""
from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from . import lecture as l
from .adresses import lire_adresse
from .certificats import Signataire
from .confiance import Confiance
from .droits import autoriser_entree, autoriser_interne, autoriser_sortie
from .enveloppe import NON_LU, PASSAGERS, TOLERANCE_HORLOGE, EnveloppeVerifiee, ajouter_saut, cle_annoncee, code_de_refus, ecrire_pris, lire_avis, lire_pris, verifier, verifier_depot
from .erreurs import ErreurFederation, code_connu
from .etat import Etat, Sortie
from .membres import RELAIS, Type, lire_cn
from .relais import Debit, Vigueur
from .presence_zones import ZonesPresentes
from .releve import lire_succession
from .reprise import EN_REPRISE
from .remise import (MAX_REMISE, Comparaison, Piece, Reception, Registre, ecrire_documents, ecrire_inventaire, inventaire, lire_documents,
                     lire_inventaire, manquants, visibles)

MONTANT, LOCAL = "passerelles", "zone"         # destinataires dans la file : une passerelle au choix, ou un membre de la zone
MAX_CONFIES = 20_000
REFUS, REMISE = "federation/v1/refus/", "federation/v1/remise/"
VIE_AVIS = timedelta(hours=1)
VIE_ALERTE = timedelta(days=7)               # non lue après ce délai, elle s'efface
PAUSE_ALERTE = timedelta(minutes=10)         # entre deux alertes sur le même objet ; la dernière l'emporte
MAX_OBJETS = 200                             # objets en attente ou récents, en mémoire
GRACE = timedelta(seconds=30)               # après ``expire`` : un ``pris`` peut encore être en route


journal = logging.getLogger("mqtt_agent_bus.federation")
ADMINISTRATEURS, CONTROLEURS = ("principal", "administrateurs"), ("administrateurs", "controleurs")


@dataclass(frozen=True)
class Alerte:
    code: str
    zone: str                      # zone concernée, parfois celle d'un partenaire
    organisation: str
    destinataires: tuple[str, ...]           # dans la zone de ce connecteur
    remplacant: str | None = None
    motif: str | None = None       # jamais celui d'un partenaire
    document: str | None = None


class Connecteur:
    def __init__(self, signataire: Signataire, organisation: str, etat: Etat, locale: Confiance, passerelles: Iterable[str],
                 maintenant: datetime, avis_de_relais: Iterable[str] = CONTROLEURS, avis_non_lu: bool = True):
        """``passerelles`` : noms qualifiés, par ordre de préférence. ``avis_de_relais`` : à qui dire qu'un relais commence ou finit ; vide : à personne.
        ``avis_non_lu`` : dire à une zone partenaire que son message n'a pas été lu, si les deux ont un accord ; ``False`` : à aucune."""
        self.zone = lire_cn(signataire.cn, (Type.CONNECTEUR,)).nom
        self.nom, self.passerelles = f"{organisation}/{signataire.cn}", tuple(passerelles)
        if not self.passerelles or any(lire_cn(p.partition("/")[2], RELAIS).type is not Type.PASSERELLE for p in self.passerelles):
            raise ErreurFederation("champ_invalide", "il faut au moins une passerelle")
        self._signataire, self._organisation, self._etat, self._locale = signataire, organisation, etat, locale
        self._registre, self._comparaison = Registre(etat, locale), Comparaison()
        self._envois: list[tuple[str, str]] = []
        self._alertes: list[Alerte] = []
        self._a_garder: dict[tuple[str, str], tuple[Alerte, datetime]] = {}       # (objet, contrôleur) -> la dernière alerte, pas encore en base
        self._dites: dict[tuple[str, str], datetime] = {}
        self._confies: dict[str, set[str]] = {}    # message -> passerelles à qui il a été envoyé ; oublié au redémarrage, il est renvoyé
        self._avis_de_relais, self._avis_non_lu = tuple(avis_de_relais), avis_non_lu
        self._zones = ZonesPresentes()
        self.debit = Debit(200, 1)                 # documents remis par un membre de la zone : ils se signent à la main
        self._entendues = set[str]()               # passerelles qui ont montré leur liste depuis la connexion
        self._a_relire = dict[str, str]()
        self._reponses: dict[str, tuple[str, str | None]] = {}      # passerelle -> dernière réponse à une configuration
        self.vigueur = Vigueur.lire(etat, locale, maintenant)

    def rafraichir(self, maintenant: datetime) -> None:
        """À chaque document reçu, et chaque minute : un certificat ou une signature peut expirer."""
        avant = self.vigueur.confiance.relais_en_cours
        self.vigueur = Vigueur.lire(self._etat, self._locale, maintenant)
        apres = self.vigueur.confiance.relais_en_cours
        for (organisation, zone), r in [*apres.items(), *((lieu, r) for lieu, r in avant.items() if lieu not in apres)]:
            debut = (organisation, zone) in apres
            if self._avis_de_relais and not (debut and (organisation, zone) in avant and avant[organisation, zone].mandat == r.mandat):
                self._alertes.append(Alerte("relais_debut" if debut else "relais_fin", zone, organisation, self._avis_de_relais,
                                            remplacant=str(r.adresse), motif="panne" if zone == self.zone else None))

    def deposer(self, texte: str, maintenant: datetime) -> str | None:
        """Enveloppe signée par un membre de la zone. ``None`` : prise en charge et déjà écrite ; sinon le code du refus."""
        return _code_du_refus(lambda: self._deposer(texte, maintenant))

    def preparer(self, sortie: Sortie, passerelle: str, maintenant: datetime) -> str:
        """Signe le saut au moment de l'envoi : il nomme la passerelle, donc un autre chemin exige une autre signature."""
        if sortie.cle:
            self._confies.setdefault(sortie.cle, set()).add(passerelle)
            while len(self._confies) > MAX_CONFIES:
                del self._confies[next(iter(self._confies))]
        return ajouter_saut(sortie.texte, self._signataire, self._organisation, passerelle, maintenant)

    def recevoir(self, passerelle: str, texte: str, maintenant: datetime) -> str | None:
        """Texte lu dans ``descente`` chez ``passerelle``, nom prouvé par son certificat de serveur. Même retour que ``deposer``."""
        return _code_du_refus(lambda: self._recevoir(passerelle, texte, maintenant))

    def confirmer(self, cn: str, texte: str) -> bool:
        """``pris`` d'un hub, lu dans ``depot/<cn>`` : un agent de **sa** machine a lu ces messages. ``False`` : ce texte est autre chose."""
        try:
            objet = l.lire_objet(texte, MAX_REMISE)
        except ErreurFederation:
            return False
        if "pris" not in objet:
            return False
        def oublier() -> None:
            cles, sujet = lire_pris(objet), f"{LOCAL}/{lire_cn(cn, (Type.AGENT,)).nom}"
            self._etat.pris(sujet, cles)
            self._etat.pris(f"{sujet}/alertes", cles)
        _code_du_refus(oublier)
        return True

    def echoir(self, jointes: Iterable[str], maintenant: datetime) -> None:
        """Avis pour les messages arrivés ici et expirés sans ``pris``. ``jointes`` : passerelles reliées ; pour les autres, l'avis attend.
        Il ne dit jamais pourquoi ni depuis quand : agent absent, occupé ou boîte pleine, cela regarde cette zone."""
        perdus = {s.numero for s in self._etat.expires(maintenant - TOLERANCE_HORLOGE)}       # leur auteur est déjà oublié sur le chemin
        for s in self._etat.expires(maintenant - GRACE):
            f = json.loads(s.texte)["federation"]
            if "alerte" in f:
                journal.warning("alerte jamais lue par un contrôleur : %s", json.loads(s.texte)["texte"])
                self._etat.envoye(s.numero)
                continue
            ailleurs, passerelle = f["zone_origine"], f["chemin"][-1]
            if ailleurs != self.zone and not (self._avis_non_lu and {(self.zone, ailleurs), (ailleurs, self.zone)} <= self.vigueur.droits.keys()):
                pass                               # effacé sans rien dire
            elif passerelle in jointes:
                self._envois.append((passerelle, l.ecrire_json({"v": 1, "avis": {"id": f["enveloppe_id"], "code": NON_LU, "raison": ""}})))
            elif s.numero not in perdus:
                continue
            self._etat.envoye(s.numero)

    def prendre_envois(self) -> list[tuple[str, str]]:
        """(passerelle, texte) à publier sur ``montee``. Un envoi perdu revient avec le prochain échange de listes."""
        envois, self._envois = self._envois, []
        return envois

    def prendre_alertes(self) -> list[Alerte]:
        """À remettre dans la zone.

        ``configuration_acceptee``, ``configuration_refusee`` : réponse d'une passerelle à la configuration envoyée, ``motif`` = code du refus.
        ``configuration_a_relire`` : celle en vigueur a été signée par un certificat révoqué depuis.
        ``relais_debut``, ``relais_fin`` : un autre tient le rôle d'un principal, ici ou chez un partenaire, ou il ne le tient plus.
        ``revocation_tardive`` : appareils bloqués par un intérimaire, mais la liste n'est arrivée qu'après la fin de son relais. Le principal
        la confirme en recopiant ses blocages, ou la lève (``listes_levees``)."""
        alertes, self._alertes = self._alertes, []
        return alertes

    def garder_alertes(self, maintenant: datetime) -> None:
        """Chaque alerte devient un message pour les contrôleurs de la zone. Écrite en base, elle est représentée jusqu'à ce qu'un agent l'ait lue.

        Un partenaire ou une passerelle peut en provoquer autant qu'il veut : une seule attend par objet, et un objet ne parle qu'une fois par
        ``PAUSE_ALERTE``. Leur file est à part : elles ne prennent jamais la place d'un message."""
        for a in self.prendre_alertes():
            for adresse in self._controleurs(a):
                self._a_garder.pop((_objet(a), adresse), None)
                self._a_garder[_objet(a), adresse] = a, maintenant
        self._dites = {k: quand for k, quand in self._dites.items() if maintenant - quand < PAUSE_ALERTE}
        for (objet, adresse), (a, emis) in list(self._a_garder.items()):
            contenu = {k: v for k, v in vars(a).items() if k != "destinataires"}
            ici, dit = (hashlib.sha256(l.ecrire_json({"v": x}).encode()).hexdigest()[:12] for x in ([objet, adresse], contenu))
            texte = l.ecrire_json({"v": 1, "vers": adresse, "texte": _dire(a), "federation": {"alerte": {**contenu, "emis": l.ecrire_date(emis)}}})
            sujet = f"{LOCAL}/{adresse.partition('@')[2].partition('/')[0]}/alertes"
            cle = f"{self._organisation}/{self.zone}/alerte-{ici}-{dit}-{int(emis.timestamp()):x}"
            if (objet, adresse) not in self._dites and not _code_du_refus(
                    lambda sujet=sujet, cle=cle, texte=texte: self._etat.garder_alerte(sujet, cle, texte, maintenant + VIE_ALERTE)):
                self._dites[objet, adresse] = maintenant
                del self._a_garder[objet, adresse]
        while len(self._a_garder) > MAX_OBJETS:
            del self._a_garder[next(iter(self._a_garder))]

    def _controleurs(self, a: Alerte) -> list[str]:
        """Un relais regarde tous ceux qui gèrent la zone ; le reste, l'organisation concernée. Un principal volé est déjà remplacé, donc exclu."""
        z = self.vigueur.confiance.zone(self.zone)
        tous = [*{**z.controleurs, **z.interims}.items(), *((r.organisation, r.adresse) for r in z.relais)]
        return sorted({str(c) for o, c in tous if c is not None and (a.code.startswith("relais_") or o == a.organisation)})

    def saluer(self, passerelle: str, maintenant: datetime) -> str:
        """Liste à publier à chaque connexion à cette passerelle, puis toutes les dix minutes."""
        return ecrire_inventaire(self._visibles(passerelle, maintenant))

    def publier(self, genre: str, texte: str, maintenant: datetime) -> str | None:
        """Document signé dans la zone, par son contrôleur ou un secours. ``None`` : en vigueur ici et en route vers les passerelles."""
        def action() -> None:
            if code := self._garder("", [(genre, texte)], maintenant).codes.get((genre, texte)):
                raise ErreurFederation(code, "document refusé")
        return _code_du_refus(action)

    def recevoir_de_la_zone(self, cn: str, texte: str, maintenant: datetime) -> list[tuple[str, str]]:
        """Lot de documents (§ 4) lu dans ``documents/<cn>``, et (sujet, texte) à lui rendre. ``cn`` ne donne aucun droit : seules comptent les
        signatures. Un document refusé faute d'une autre pièce est rejugé quand elle arrive, sans nouvelle réponse.

        Une **liste** (``inventaire``) au lieu d'un lot : la machine du principal ou d'un successeur demande les documents qui lui manquent."""
        code, resultats = None, list[dict[str, Any]]()
        try:
            if not self.debit.prendre(cn, 1 + len(texte) / 16384, maintenant):
                raise ErreurFederation("debit_depasse", "trop de documents à la fois")
            objet = l.lire_objet(texte, MAX_REMISE)
            if "inventaire" in objet:
                return self._remettre(cn, lire_inventaire(objet), maintenant)
            documents = lire_documents(objet)
            self.debit.prendre(cn, len(documents), maintenant)
            codes = self._garder(f"zone/{cn}", documents, maintenant).codes
            resultats = [{"genre": g, "empreinte": hashlib.sha256(t.encode()).hexdigest(), "code": codes.get((g, t))} for g, t in documents]
        except ErreurFederation as refus:
            code = refus.code
        return [(REFUS + cn, l.ecrire_json({"v": 1, "documents": {"code": code, "resultats": resultats}}))]

    def _remettre(self, cn: str, leur: dict[str, tuple[str, str]], maintenant: datetime) -> list[tuple[str, str]]:
        """``a_jour`` : une passerelle a montré ses documents depuis la dernière connexion. Il ne vaut que sur le dernier lot."""
        z = self.vigueur.confiance.zone(self.zone)
        successions = [lire_succession(b) for o in z.organisations for b in self._etat.documents(f"successions/{o}/{self.zone}")]
        admis = {a.machine for a in [*{**z.controleurs, **z.interims}.values(), *(x.adresse for s in successions for x in (s.primaire, s.secondaire) if x)] if a}
        if lire_cn(cn, (Type.AGENT,)).nom not in admis:
            raise ErreurFederation("type_refuse", "réservé aux machines du principal et de ses successeurs")
        pieces = visibles(inventaire(self._etat, maintenant), {self.zone}, z.organisations, self.vigueur.confiance, False)
        lots = ecrire_documents(manquants(pieces, leur)) or [l.ecrire_json({"v": 1, "documents": []})]
        return [(REMISE + cn, l.ecrire_json({"v": 1, "a_jour": bool(self._entendues) and lot is lots[-1], "documents": json.loads(lot)["documents"]}))
                for lot in lots]

    @property
    def zones_presentes(self) -> dict[str, bool | None]:
        """Zones partenaires. Une indication seulement : un message se dépose de la même façon, que l'autre zone soit là ou non."""
        return self._zones.etat(self.zone, self.vigueur.droits)

    def perdre(self, passerelle: str) -> None:
        """Lien coupé : ce qu'elle disait des autres zones ne vaut plus."""
        self._zones.oublier(passerelle)
        self._entendues.discard(passerelle)
        self._etat.reprise.perdre(passerelle)

    @property
    def ecarts(self) -> dict[str, tuple[str, ...]]:
        """Par passerelle, les documents qu'elle ne montre toujours pas après une remise : à signaler au contrôleur."""
        return dict(self._comparaison.ecarts)

    def _visibles(self, passerelle: str, maintenant: datetime, partenaires: bool = True) -> dict[str, Piece]:
        return visibles(inventaire(self._etat, maintenant), {self.zone}, {self._organisation, passerelle.partition("/")[0]},
                        self.vigueur.confiance, partenaires, configuration=passerelle)

    def _comparer(self, passerelle: str, leur: dict[str, tuple[str, str]], maintenant: datetime) -> None:
        self._entendues.add(passerelle)
        self._comparaison.noter(passerelle, self._visibles(passerelle, maintenant), leur)
        # Les documents d'une zone partenaire ne se montrent pas à une passerelle : c'est à elle de choisir les siennes.
        self._envois += [(passerelle, lot) for lot in ecrire_documents(manquants(self._visibles(passerelle, maintenant, False), leur))]

    def _recevoir_documents(self, passerelle: str, documents: list[tuple[str, str]], maintenant: datetime) -> None:
        refus = self._garder(passerelle, documents, maintenant).refus
        self._etat.reprise.noter_documents(documents)
        if refus:
            raise ErreurFederation(refus[0][1], "au moins un document refusé ou en attente d'une autre pièce")

    def _garder(self, source: str, documents: list[tuple[str, str]], maintenant: datetime) -> Reception:
        recu = self._registre.recevoir(source, documents, maintenant)
        if recu.nouveaux:
            self.rafraichir(maintenant)
            tardives = self._etat.tardives()
            self._alertes += [Alerte("revocation_tardive", self.zone, lieu.split("/")[1], ADMINISTRATEURS, document=lieu) for lieu, x in recu.nouveaux.items()
                              if x.corps in tardives and lieu.split("/")[3] == self.zone]
            for p in self.passerelles:
                if p != source:
                    a_moi = self._visibles(p, maintenant, False)
                    self._envois += [(p, lot) for lot in ecrire_documents(x for lieu, x in recu.nouveaux.items() if lieu in a_moi)]
        return recu

    def _hors_reprise(self) -> None:
        if self.en_reprise:
            raise ErreurFederation(EN_REPRISE, "ce connecteur relit d'abord ses documents, après une restauration")

    @property
    def en_reprise(self) -> bool:
        return self._etat.reprise.active

    def reprendre(self, passerelles: Iterable[str], maintenant: datetime) -> bool:
        return self.en_reprise and self._etat.reprise.avancer({*passerelles}, self._tenus(maintenant))

    def attend(self, passerelles: Iterable[str], maintenant: datetime) -> str:
        return self._etat.reprise.attend({*passerelles}, self._tenus(maintenant))

    def _tenus(self, maintenant: datetime) -> set[str]:
        return {p.exacte for p in inventaire(self._etat, maintenant).values()}

    def _deposer(self, texte: str, maintenant: datetime) -> None:
        self._hors_reprise()
        v = self.vigueur
        e = verifier_depot(texte, v.confiance, v.identifiants, zone=self.zone, maintenant=maintenant)
        m = e.message
        v.attributions.controler_auteur(e)
        if m.zone_destination != self.zone:          # vers un téléphone de la zone, c'est la passerelle qui juge
            autoriser_sortie(v.droits.get((self.zone, m.zone_destination)), replace(e, refus_destinataire=None))
        for p in self.passerelles:                   # trop long avec son saut : l'auteur doit l'apprendre maintenant
            ajouter_saut(texte, self._signataire, self._organisation, p, maintenant)
        self._etat.marquer(m, maintenant, [(MONTANT, texte)], auteur=str(m.de))

    def _recevoir(self, passerelle: str, texte: str, maintenant: datetime) -> None:
        if passerelle not in self.passerelles:
            raise ErreurFederation("membre_inconnu", "cette passerelle n'est pas une des miennes")
        objet = l.lire_objet(texte, MAX_REMISE)
        if "avis" in objet:
            return self._recevoir_avis(passerelle, objet, maintenant)
        if "configuration" in objet:
            return self._recevoir_reponse(passerelle, objet)
        if "presentes" in objet:
            return self._zones.recevoir(passerelle, objet)
        if "liste_demandee" in objet:
            self._envois.append((passerelle, self.saluer(passerelle, maintenant)))
            return
        if "inventaire" in objet:
            self._etat.reprise.noter_liste(passerelle, lire_inventaire(objet))
            return self._comparer(passerelle, lire_inventaire(objet), maintenant)
        if "documents" in objet:
            return self._recevoir_documents(passerelle, lire_documents(objet), maintenant)
        if "pris" in objet:                      # une passerelle ne vide la file que de ce qu'elle a reçu
            siens = [c for c in lire_pris(objet) if passerelle in self._confies.get(c, ())]
            self._etat.pris(MONTANT, siens)
            for c in siens:
                del self._confies[c]
            return
        code, cle = _code_du_refus(lambda: self._arriver(passerelle, texte, maintenant)), cle_annoncee(texte)
        if cle and (code not in PASSAGERS or self._etat.deja_vu(cle)):
            self._envois.append((passerelle, ecrire_pris(cle)))
        if code:
            raise ErreurFederation(code, "message refusé")

    def _arriver(self, passerelle: str, texte: str, maintenant: datetime) -> None:
        self._hors_reprise()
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
        self._etat.marquer(m, maintenant, [(f"{LOCAL}/{m.vers.machine}", _message_local(e))])

    def _recevoir_reponse(self, passerelle: str, objet: dict[str, Any]) -> None:
        c = l.lire_champs(l.lire_champs(objet, {"v": l.version_1, "configuration": l.quelconque}, "réponse")["configuration"],
                          {"empreinte": l.empreinte_sha256, "code": l.facultatif(code_de_refus)}, "réponse")
        tenue = self._etat.piece(f"configurations/{passerelle}")
        if tenue is None and c["code"] == "a_relire":
            # Signataire révoqué avant notre arrivée : nous ne pourrons jamais la garder, mais il faut le savoir. Une fois par passerelle.
            if passerelle in self._a_relire:
                return
        elif tenue is None or tenue[0] != c["empreinte"]:
            return                                 # rien à dire d'une configuration qui n'est pas la nôtre, ou plus
        if c["code"] == "a_relire":                # redit toutes les dix minutes ; une alerte par configuration, et une de plus après un redémarrage
            if self._a_relire.get(passerelle) != c["empreinte"]:
                self._a_relire[passerelle] = c["empreinte"]
                self._alertes.append(Alerte("configuration_a_relire", self.zone, self._organisation, CONTROLEURS, document=f"configurations/{passerelle}"))
            return
        if self._reponses.get(passerelle) != (c["empreinte"], c["code"]):         # un refus revient toutes les dix minutes, avec le document
            self._reponses[passerelle] = c["empreinte"], c["code"]
            self._alertes.append(Alerte("configuration_refusee" if c["code"] else "configuration_acceptee", self.zone, self._organisation, CONTROLEURS,
                                        motif=c["code"] and code_connu(c["code"]), document=f"configurations/{passerelle}"))

    def _recevoir_avis(self, passerelle: str, objet: dict[str, Any], maintenant: datetime) -> None:
        if not (lu := lire_avis(objet)):
            return
        ident, code = lu[0], code_connu(lu[1])
        definitif = code not in PASSAGERS
        suite = "non remis" if definitif else "pas encore remis, il sera représenté jusqu'à son expiration"
        if code == NON_LU:
            suite = "arrivé dans l'autre zone, mais expiré sans lecture confirmée"
        self._etat.prendre_avis(ident, maintenant, maintenant + VIE_AVIS, lambda auteur: (f"{LOCAL}/{lire_adresse(auteur, "auteur").machine}", l.ecrire_json({
            "v": 1, "vers": auteur, "texte": f"Message {ident} {suite} : {code}.",
            "avis": {"id": ident, "code": code, "passerelle": passerelle, "definitif": definitif}})), genre="avis/")


def _code_du_refus(action: Callable[[], None]) -> str | None:
    try:
        action()
    except ErreurFederation as refus:
        return refus.code
    return None


def _objet(a: Alerte) -> str:
    """De quoi parle l'alerte. Le mandat d'une liste n'en fait pas partie : un intérimaire hostile en changerait à chaque fois."""
    return "/".join(a.document.split("/")[:4]) if a.document else f"relais/{a.organisation}/{a.zone}"


def _dire(a: Alerte) -> str:
    ou = f"zone {a.zone}, organisation {a.organisation}"
    return {
        "relais_debut": f"{a.remplacant} tient le rôle du contrôleur principal ({ou}).",
        "relais_fin": f"{a.remplacant} ne tient plus le rôle du contrôleur principal ({ou}).",
        "revocation_tardive": f"Appareils bloqués pendant un relais, mais la liste est arrivée après sa fin ({a.document}) : la confirmer ou la lever.",
        "configuration_acceptee": f"Configuration acceptée par la passerelle ({a.document}).",
        "configuration_refusee": f"Configuration refusée par la passerelle ({a.document}) : {a.motif}.",
        "configuration_a_relire": f"La configuration en vigueur a été signée par un certificat révoqué depuis ({a.document}) : la relire, puis la signer de nouveau.",
    }.get(a.code, a.code)


def _message_local(e: EnveloppeVerifiee) -> str:
    """Ce que le hub signera et déposera dans la boîte du destinataire (§ 6)."""
    m = e.message
    return l.ecrire_json({
        "v": 1, "vers": str(m.vers), "texte": m.texte, "fil": m.fil, "reponse_a": m.reponse_a, "donnees": m.donnees, "federation": {
            "zone_origine": m.zone_origine, "zone_destination": m.zone_destination, "organisation": m.organisation, "de": str(m.de),
            "signe_par": f"{e.auteur.organisation}/{e.auteur.cn}", "nature": m.nature, "sujet": m.sujet,
            "chemin": [s.nom for s in e.chemin], "enveloppe_id": m.id}})
