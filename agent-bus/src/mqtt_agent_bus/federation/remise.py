"""Remise des documents signés entre membres. Aucun réseau ici.

Chacun envoie la liste de ce qu'il a ; l'autre renvoie ce qui manque ou diffère. Chaque document se juge sur ses propres signatures et ses
propres numéros : ni celui qui l'apporte ni l'ordre d'arrivée ne comptent."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from . import lecture as l
from .confiance import Confiance
from .erreurs import ErreurFederation
from .etat import Etat
from .panne import MAX_ACTE, lire_acte
from .revocations import MAX_REVOCATIONS

MAX_REMISE = 8 * 1024 * 1024           # un document fait 1 Mio au plus, et l'écriture JSON d'un texte JSON l'allonge
MAX_LOT, MAX_DOCUMENTS = 1024 * 1024, 50        # au-delà, un nouveau message
MAX_ATTENTE, MAX_ATTENTE_OCTETS, MAX_ESSAIS = 200, 16 * 1024 * 1024, 40        # par membre

# Dans l'ordre où ils s'appuient les uns sur les autres. (emplacement, méthode, jugé avec la confiance du fichier)
_GENRES = {"reglages": ("reglages", "recevoir_reglages", False), "succession": ("successions", "recevoir_succession", False),
           "vol": ("vols", "recevoir_vol", True), "retour": ("retours", "recevoir_retour", True), "vie": ("vies", "recevoir_vie", True),
           "relais": ("relais", "recevoir_relais", True), "revocations": ("revocations", "recevoir_revocations", True),
           "revocations_de_panne": ("", "recevoir_revocations_de_panne", True),
           "nominations": ("nominations", "recevoir_nominations", False),
           "anciennes_nominations": ("voix", "recevoir_anciennes_nominations", False), "identifiants": ("identifiants", "recevoir_identifiants", False),
           "cles_ordres": ("cles-ordres", "recevoir_cles_ordres", False), "attributions": ("attributions", "recevoir_attribution", False),
           "droits": ("droits", "recevoir_droits", False),
           "configuration": ("configurations", "recevoir_configuration", False)}
_ORDRE = {genre: n for n, genre in enumerate(_GENRES)}
_GENRE_DE = {lieu: genre for genre, (lieu, _, _) in _GENRES.items()}
# Aucune pièce manquante n'y changera rien. Les autres refus se représentent.
_DEFINITIFS = frozenset({"signature_invalide", "json_invalide", "cle_en_double", "version_inconnue", "trop_gros", "document_ancien",
                         "relais_termine", "version_excessive", "revocations_hors_relais", "trop_de_listes"})


@dataclass(frozen=True)
class Piece:
    genre: str
    corps: str          # empreinte de ce qui est signé
    exacte: str         # empreinte du texte complet : le même contenu peut avoir été signé une autre fois
    texte: str


def inventaire(etat: Etat, maintenant: datetime) -> dict[str, Piece]:
    pieces, tout = {}, {lieu: (empreinte, brut) for lieu, empreinte, brut in etat.pieces()}
    for lieu, (empreinte, brut) in tout.items():
        genre, parties = _GENRE_DE.get(lieu.partition("/")[0]), lieu.split("/")
        exacte = hashlib.sha256(brut.encode()).hexdigest()
        if genre == "revocations" and len(parties) > 4:                # d'un intérimaire : inutile sans l'acte
            _, organisation, _, zone, mandat = parties[:5]
            _, acte = tout[f"relais/{organisation}/{zone}/{mandat}"]
            pieces["/".join([*parties[:5], empreinte])] = Piece("revocations_de_panne", empreinte, exacte,
                                                               l.ecrire_json({"acte": acte, "liste": brut}))
        elif genre and not (genre == "relais" and lire_acte(brut).fin <= maintenant):
            pieces[lieu] = Piece(genre, empreinte, exacte, brut)
    return pieces


def visibles(pieces: Mapping[str, Piece], zones: Collection[str], organisations: Collection[str], confiance: Confiance,
             partenaires: bool = True, voisine: bool = False, configuration: str | None = None) -> dict[str, Piece]:
    """Ce qu'un membre qui représente ``zones`` a le droit de recevoir : tout de ses zones, et ce qui sert à juger les messages des zones avec
    qui un accord existe **dans les deux sens**. Il n'apprend pas l'existence des autres. ``organisations`` : la sienne et celle d'en face.

    ``voisine`` : une passerelle reçoit aussi la moitié d'accord signée **avec** une zone qu'elle représente. Sans cela, deux passerelles qui en
    ont chacune une moitié attendraient l'autre pour toujours. Elle ne la montre à sa zone qu'une fois l'accord complet.

    ``configuration`` : nom de la passerelle dont la configuration, qui nomme tous les membres, se montre ici."""
    miennes = frozenset(zones)
    amies = frozenset(p[2] for p in (lieu.split("/") for lieu in pieces) if p[0] == "droits" and p[1] in miennes
                      and f"droits/{p[2]}/{p[1]}" in pieces) if partenaires else frozenset()
    toutes = miennes | amies
    voisines = frozenset(organisations) | {o for z in toutes if z in confiance.zones for o in confiance.zones[z].organisations}

    def permis(lieu: str) -> bool:
        p = lieu.split("/")
        if p[0] == "droits":
            return p[1] in miennes or (voisine or p[1] in amies) and p[2] in miennes
        if p[0] == "configurations":
            return lieu == f"configurations/{configuration}"
        if p[0] == "attributions":
            return p[1] in miennes
        if p[0] == "revocations":
            zone = p[3].partition(":")[0]                              # « : » : gardée à côté de la dernière
            return zone in toutes if zone else p[1] in voisines
        return p[2] in toutes
    return {lieu: piece for lieu, piece in pieces.items() if permis(lieu)}


def ecrire_inventaire(pieces: Mapping[str, Piece]) -> str:
    return l.ecrire_json({"v": 1, "inventaire": {lieu: [p.corps, p.exacte] for lieu, p in pieces.items()}})


def _rang(genre: str, texte: str) -> tuple[str, int]:
    """Date de signature d'abord : un ancien blocage doit se juger avant la déclaration qui l'a suivi. Une date illisible sera refusée plus tard."""
    try:
        d = json.loads(texte)
        emis = json.loads((json.loads(d["liste"]) if genre == "revocations_de_panne" else d)["corps"])["emis"]
    except (ValueError, KeyError, TypeError, RecursionError):
        emis = ""
    return emis if isinstance(emis, str) else "", _ORDRE[genre]


def _lieu(cle: Any) -> str:
    if not isinstance(cle, str) or len(cle) > 300:
        raise ErreurFederation("champ_invalide", "emplacement trop long")
    return cle


def lire_inventaire(objet: dict[str, Any]) -> dict[str, tuple[str, str]]:
    valeur = l.lire_champs(objet, {"v": l.version_1, "inventaire": l.quelconque}, "inventaire")["inventaire"]
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", "inventaire : objet attendu")
    lues = {_lieu(cle): l.liste(l.empreinte_sha256, 2)(v, "inventaire") for cle, v in valeur.items()}
    if any(len(v) != 2 for v in lues.values()):
        raise ErreurFederation("champ_invalide", "inventaire : deux empreintes par document")
    return lues


def manquants(pieces: Mapping[str, Piece], leur: Mapping[str, tuple[str, str]]) -> list[Piece]:
    return [p for lieu, p in pieces.items() if tuple(leur.get(lieu, ())) != (p.corps, p.exacte)]


def ecrire_documents(pieces: Iterable[Piece]) -> list[str]:
    """Un ou plusieurs messages, dans l'ordre où les documents ont été signés."""
    lots, taille = list[list[dict[str, str]]](), 0
    for p in sorted(pieces, key=lambda p: _rang(p.genre, p.texte)):
        octets = len(p.texte.encode())
        if not lots or taille + octets > MAX_LOT or len(lots[-1]) >= MAX_DOCUMENTS:
            lots.append([])
            taille = 0
        lots[-1].append({"genre": p.genre, "texte": p.texte})
        taille += octets
    return [l.ecrire_json({"v": 1, "documents": lot}) for lot in lots]


def _document(valeur: Any, nom: str) -> tuple[str, str]:
    c = l.lire_champs(valeur, {"genre": l.chaine(32), "texte": l.chaine(MAX_REMISE)}, nom)
    if c["genre"] not in _GENRES:
        raise ErreurFederation("champ_invalide", f"{nom} : genre de document inconnu")
    return c["genre"], c["texte"]


def lire_documents(objet: dict[str, Any]) -> list[tuple[str, str]]:
    return list(l.lire_champs(objet, {"v": l.version_1, "documents": l.liste(_document, MAX_DOCUMENTS)}, "documents")["documents"])


@dataclass(frozen=True)
class Reception:
    nouveaux: dict[str, Piece]                 # emplacements qui ont changé
    refus: list[tuple[str, str]]               # (genre, code), ceux qui attendent encore une pièce compris
    avant: dict[str, Piece]                    # tout ce qui était gardé avant
    codes: dict[tuple[str, str], str]          # (genre, texte) -> code : ``refus`` peut venir d'un document plus ancien, en attente


class Registre:
    """Juge les documents reçus, et garde ceux à qui il manque une pièce. Leur attente n'est qu'en mémoire : après un redémarrage, l'échange
    des listes les redemande."""

    def __init__(self, etat: Etat, locale: Confiance):
        self._etat, self._locale = etat, locale
        self._attente: dict[str, dict[tuple[str, str], int]] = {}

    def recevoir(self, source: str, documents: Iterable[tuple[str, str]], maintenant: datetime) -> Reception:
        """``source`` : le membre qui les apporte. Il ne remplit que sa propre attente, et ne fait rejuger celle des autres que s'il apporte une
        pièce nouvelle : sinon, un seul membre ralentirait toutes les zones."""
        avant, refus = inventaire(self._etat, maintenant), dict[tuple[str, str], str]()
        miens = self._attente.setdefault(source, {})
        for d in documents:
            miens.setdefault(d, 0)
        progres, tous, confiance = True, False, None
        while progres:
            progres = False
            en_attente = sorted(((d, s) for s, ds in self._attente.items() if tous or s == source for d in ds), key=lambda x: _rang(*x[0]))
            for d, s in en_attente:
                confiance = confiance or self._etat.confiance(self._locale, maintenant)
                code = self._juger(*d, confiance, maintenant)
                self._attente[s][d] += 1
                if code is None:
                    progres = tous = True
                    confiance = None                       # un refus n'écrit rien : elle ne se relit qu'après une pièce acceptée
                    refus.pop(d, None)
                else:
                    refus[d] = code
                if code is None or code in _DEFINITIFS or self._attente[s][d] >= MAX_ESSAIS:
                    del self._attente[s][d]
        self._borner(miens)
        nouveaux = {lieu: p for lieu, p in inventaire(self._etat, maintenant).items() if lieu not in avant or avant[lieu] != p}
        return Reception(nouveaux, [(genre, code) for (genre, _), code in refus.items()], avant, refus)

    def _juger(self, genre: str, texte: str, en_vigueur: Confiance, maintenant: datetime) -> str | None:
        _, methode, avec_locale = _GENRES[genre]
        try:
            confiance = self._locale if avec_locale else en_vigueur
            textes = [texte]
            if genre == "revocations_de_panne":
                textes = [*l.lire_champs(l.lire_objet(texte, MAX_REMISE), {"acte": l.chaine(MAX_ACTE), "liste": l.chaine(MAX_REVOCATIONS)},
                                         genre).values()]
            getattr(self._etat, methode)(*textes, confiance, maintenant)
        except ErreurFederation as exc:
            return exc.code
        return None

    @staticmethod
    def _borner(miens: dict[tuple[str, str], int]) -> None:
        """Les plus anciens partent d'abord."""
        total = sum(len(texte.encode()) for _, texte in miens)
        while miens and (len(miens) > MAX_ATTENTE or total > MAX_ATTENTE_OCTETS):
            ancien = next(iter(miens))
            total -= len(ancien[1].encode())
            del miens[ancien]


class Comparaison:
    """Ce qu'une passerelle ne montre pas. Elle ne peut rien inventer, mais elle peut **retenir** un document ou rester sur un ancien."""

    def __init__(self) -> None:
        self._avant: dict[str, dict[str, str]] = {}
        self.ecarts: dict[str, tuple[str, ...]] = {}

    def noter(self, passerelle: str, attendus: Mapping[str, Piece], leur: Mapping[str, tuple[str, str]]) -> None:
        """Un écart ne compte que s'il est encore là, pour le même texte, à la liste suivante : entre les deux, on le lui a remis."""
        ici = {lieu: p.corps for lieu, p in attendus.items() if p.genre not in ("anciennes_nominations", "vie") and (lieu not in leur or leur[lieu][0] != p.corps)}
        avant = self._avant.get(passerelle, {})
        self.ecarts[passerelle] = tuple(sorted(lieu for lieu, corps in ici.items() if avant.get(lieu) == corps))
        self._avant[passerelle] = ici
