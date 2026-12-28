"""``deposer`` (contrat § 15) : remet des documents déjà signés au connecteur de la zone, par le hub local, et dit ce qu'il en a fait. Ne signe rien."""
from __future__ import annotations

import argparse
import hashlib
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import attributions as at
from . import documents as do
from . import lecture as l
from . import nominations as nm
from .bloquer import faire
from .cles_ordres import lire_cles_ordres
from .configuration import lire_configuration
from .droits import MAX_DROITS, lire_corps_droits, lire_document
from .erreurs import ErreurFederation, code_connu
from .identifiants import lire_identifiants
from .reglages import lire_reglages
from .rejeu import MAX_TEXTE
from .releve import lire_retour, lire_succession, lire_vol
from .remise import MAX_DOCUMENTS, MAX_REMISE, Piece, ecrire_documents, lire_documents
from .revocations import lire_revocations

if TYPE_CHECKING:
    from ..hub import MachineHub

LIRE: dict[str, Callable[[str], Any]] = {
    "reglages": lire_reglages, "nominations": lambda b: nm._lire_corps(do.corps_de(b)), "succession": lire_succession, "revocations": lire_revocations,
    "identifiants": lire_identifiants, "droits": lambda b: lire_corps_droits(lire_document(b, MAX_DROITS, "droits")[0]), "configuration": lire_configuration,
    "vol": lire_vol, "retour": lire_retour, "cles_ordres": lire_cles_ordres, "attributions": lambda b: at._lire_corps(do.corps_de(b))}
DEPASSE = frozenset({"document_ancien", "mandat_depasse", "document_contradictoire"})      # la zone a mieux : rien ne le fera accepter
MAX_ATTENTE, MAX_REPONSE = 300, 64 * 1024
MAX_TRAME = 4 * MAX_REMISE                         # au socket local ; ce qui part ensuite est borné par lot


# --- dans le hub ----------------------------------------------------------------------------------------------------------
class Attendus:
    """Ce qui vient d'être déposé, et ce que le connecteur en dit. Une réponse ne vaut que pour l'empreinte et le genre qu'elle nomme."""

    def __init__(self, documents: Sequence[tuple[str, str]], seul: bool):
        """``seul`` : aucun autre dépôt ne part sous ce nom ; le refus d'un lot entier, qui ne nomme rien, parle donc du nôtre."""
        uniques = list(dict.fromkeys(documents))
        self.lots = ecrire_documents(Piece(g, "", "", t) for g, t in uniques)
        self.cles = [(g, hashlib.sha256(t.encode()).hexdigest()) for g, t in uniques]
        self._codes: dict[tuple[str, str], str | None] = {}
        self._lot, self._seul, self._change = None, seul, threading.Condition()

    def reponse(self, texte: str) -> None:
        try:
            r = l.lire_champs(l.lire_objet(texte, MAX_REPONSE), {"v": l.version_1, "documents": l.quelconque}, "réponse")["documents"]
            r = l.lire_champs(r, {"code": l.facultatif(l.chaine(64)), "resultats": l.liste(_resultat, MAX_DOCUMENTS)}, "réponse")
        except ErreurFederation:
            return                                 # refus d'un message, ou texte sans rapport
        with self._change:
            if r["code"] is not None:
                self._lot = code_connu(r["code"])
            for cle, code in r["resultats"]:
                if cle in self.cles:
                    self._codes.setdefault(cle, code)
            self._change.notify_all()

    def attendre(self, secondes: float) -> dict[str, Any]:
        with self._change:
            self._change.wait_for(lambda: len(self._codes) == len(self.cles) or self._seul and self._lot is not None, secondes)
            return {"lot": self._lot, "resultats": [{"genre": g, "empreinte": e, "code": self._codes.get((g, e)),
                                                     "etat": "inconnu" if (g, e) not in self._codes else "refuse" if self._codes[g, e] else "accepte"} for g, e in self.cles]}


def _resultat(valeur: Any, nom: str) -> tuple[tuple[str, str], str | None]:
    c = l.lire_champs(valeur, {"genre": l.chaine(32), "empreinte": l.empreinte_sha256, "code": l.facultatif(l.chaine(64))}, nom)
    return (c["genre"], c["empreinte"]), None if c["code"] is None else code_connu(c["code"])


def traiter(hub: MachineHub, trame: str) -> dict[str, Any]:
    """Demande reçue par le socket local. Tout programme de cet utilisateur peut la faire : elle ne donne aucun droit, les signatures seules comptent."""
    from ..bus import BusError
    try:
        objet = l.lire_objet(trame, MAX_TRAME)
        attendre = l.entier_positif(objet.pop("attendre", None), "attendre")
        documents = lire_documents(objet)
        if not documents or attendre > MAX_ATTENTE:
            raise ErreurFederation("champ_invalide", f"au moins un document, et {MAX_ATTENTE} secondes d'attente au plus")
        return {"ok": True, "rapport": hub.deposer_documents(documents, attendre)}
    except (ErreurFederation, BusError) as exc:
        return {"ok": False, "error": str(exc)}


# --- la commande ----------------------------------------------------------------------------------------------------------
def lire(chemin: Path) -> tuple[str, str]:
    genre = chemin.name.partition("-")[0]
    if genre not in LIRE or chemin.suffix != ".json":
        raise ErreurFederation("genre_inconnu", f"{chemin} : le nom d'un document signé commence par {', '.join(LIRE)}")
    brut = do.lire_fichier(chemin, 2 * MAX_TEXTE + 4096)
    try:
        do.corps_de(brut)
        LIRE[genre](brut)
    except ErreurFederation as exc:
        raise ErreurFederation(exc.code, f"{chemin} : ce n'est pas un document « {genre} » bien formé : {exc.message}") from exc
    return genre, brut


def _demander(socket: Path | None, documents: list[tuple[str, str]], attendre: int) -> dict[str, Any]:
    from ..ipc import HubUnavailableError, demander_depot
    try:
        return demander_depot(socket, l.ecrire_json({"v": 1, "documents": [{"genre": g, "texte": t} for g, t in documents], "attendre": attendre}), attendre + 15)
    except HubUnavailableError as exc:
        raise ErreurFederation("hub_indisponible", str(exc)) from exc


def _deposer(a: argparse.Namespace) -> None:
    lus = {p: lire(p.expanduser().absolute()) for p in a.documents}
    noms = {(g, hashlib.sha256(t.encode()).hexdigest()): p.name for p, (g, t) in lus.items()}
    rapport = _demander(a.socket, list(dict.fromkeys(lus.values())), a.attendre)
    codes = [0]
    for r in rapport["resultats"]:
        nom, code = noms[r["genre"], r["empreinte"]], r["code"]
        if r["etat"] == "accepte":
            print(f"{nom} : accepté par le connecteur de la zone.")
        elif r["etat"] == "inconnu":
            codes.append(1)
            print(f"{nom} : ON NE SAIT PAS, aucune réponse pour ce document en {a.attendre} s. Il a pu être reçu ; le déposer de nouveau est sans danger.")
        elif code in DEPASSE:
            codes.append(3)
            print(f"{nom} : REFUSÉ, {code}. La zone a une autre version, égale ou plus récente : rien n'a changé dans la zone avec ce document. "
                  "Récupérez la version en place, copiez-la dans documents/, puis refaites --voir et signez de nouveau.")
        else:
            codes.append(1)
            print(f"{nom} : REFUSÉ, {code}. Sans effet pour l'instant ; s'il lui manque une autre pièce, déposez-la, puis déposez celui-ci de nouveau.")
    if rapport["lot"]:
        print(f"Le connecteur a refusé un envoi entier : {code_connu(rapport['lot'])}. Attendez une minute, puis recommencez.")
    if any(r["etat"] == "accepte" for r in rapport["resultats"]):
        print("La passerelle et les autres zones suivront quand elles seront joignables : cette commande ne le vérifie pas.")
    a.code = max(codes)


def _duree(texte: str) -> int:
    if not texte.isdecimal() or not 1 <= int(texte) <= MAX_ATTENTE:
        raise argparse.ArgumentTypeError(f"de 1 à {MAX_ATTENTE} secondes")
    return int(texte)


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("deposer", help="remet des documents signés au connecteur de la zone, par le hub de cette machine ; sort en 0 si tous sont acceptés, 3 si la zone a déjà "
                             "une version égale ou plus récente, 1 sinon")
    c.add_argument("documents", nargs="+", type=Path, help="fichiers du dossier documents/ d'une zone")
    c.add_argument("--attendre", type=_duree, default=30, help="secondes d'attente de la réponse (30)")
    c.add_argument("--socket", type=Path, help="socket du hub, s'il n'est pas à sa place habituelle")
    c.set_defaults(faire=lambda a: faire(_deposer, a), code=0)
