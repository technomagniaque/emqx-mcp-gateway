"""Ce que ``--voir`` montre et que ``--confirmer`` signe (contrat § 15) : le texte exact, gardé dans ``a-confirmer/`` avec la version qu'il remplace. Un agent sans terminal
ne signe donc que ce qui a été montré, et seulement si rien n'a bougé depuis."""
from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import TypeVar

from . import documents as do
from . import lecture as l
from . import sortie_etat as se
from .certificats import Signataire
from .confiance import Confiance
from .demandes import ecrire_tous
from .enveloppe import TOLERANCE_HORLOGE
from .erreurs import ErreurFederation
from .membres import Type
from .revocations import MAX_REVOCATIONS, appliquer

VALABLE = timedelta(hours=24)
FILE_EN_COURS = ("LIMITE : s'il est relié à ce moment-là, un agent peut encore recevoir ce qui l'attendait déjà sur le serveur de sa zone (1000 messages au plus). Rien d'écrit après ne lui parvient. "
                 "Pour couper net : redémarrer ce serveur, ce qui coupe aussi les autres quelques secondes.")
REVOQUE = ("certificat_revoque", "groupe_revoque")
T = TypeVar("T")


def confiance_du_dossier(dossier: Path, maintenant: datetime) -> Confiance:
    """``confiance.json`` et les listes ``documents/revocations-*.json``, comme une passerelle. Une liste non admise est dite, jamais comptée."""
    confiance = do.confiance_de(dossier, maintenant)
    if confiance.releves:                          # un vol : la passerelle en mémoire a déjà compté les listes
        return confiance
    listes = [do.lire_fichier(p, taille(MAX_REVOCATIONS)) for p in sorted((dossier / "documents").glob("revocations-*.json"))]
    confiance, ecartees = appliquer(confiance, listes, maintenant)
    for exc in ecartees.values():
        se.avertir(f"ATTENTION : une liste de révocation de ce dossier n'est pas admise, donc pas comptée ici : {exc}")
    return confiance


def admission(dossier: Path, maintenant: datetime) -> Callable[[str], bool]:
    """Dit si un texte de ce dossier a été admis à sa date. Le dossier n'est rejoué que si la question se pose."""
    admis: set[str] | None = None

    def un(brut: str) -> bool:
        nonlocal admis
        if admis is None:
            from .rejeu import Rejeu

            r = Rejeu([dossier], maintenant, tolerant=True)
            r.fermer()
            admis = set(r.admis.values())
        return brut in admis
    return un


def relire(verifier: Callable[[Confiance], T], confiance: Confiance, admis: Callable[[], bool] = lambda: False) -> tuple[T, bool]:
    """(document, ne compte plus). Révoqué ou non, la signature et tout le reste sont vérifiés : seul est mis de côté le motif « révoqué », ou le rôle rendu depuis par le
    signataire si ``admis`` dit que ce texte avait été accepté à sa date. Un texte jamais admis arrête tout.
    Vrai : une passerelle neuve refuse ce document. Il sert de base à recopier et à relire, jamais de preuve."""
    try:
        return verifier(confiance), False
    except ErreurFederation as refus:
        if refus.code not in REVOQUE and not admis():
            raise
    premier = None
    for ancienne in confiance.sous_chaque_interim():
        try:
            return verifier(ancienne), True
        except ErreurFederation as exc:
            premier = premier or exc
    raise premier


def du_voleur(brut: str, confiance: Confiance) -> bool:
    """Signé par quelqu'un que ce dossier déclare volé, gardé ou non."""
    from .releve import signe_par

    return signe_par(brut, {e for r in confiance.releves for _, e in (r.accuse, *r.secours)})


def mandat(dossier: Path, confiance: Confiance, organisation: str, zone: str, actuel: int, maintenant: datetime) -> int:
    """Mandat du prochain document. Après un vol du principal, celui du premier texte de son successeur est la seconde présente : un mandat ne dépasse jamais la seconde où il
    est signé, à la tolérance des horloges près, donc elle dépasse ce que le voleur a publié avant, connu d'ici ou non."""
    if not any(v.du_principal and (v.organisation, v.zone) == (organisation, zone) for v in confiance.releves):
        return actuel
    from .rejeu import Rejeu, vols_du_principal
    from .releve import signe_par

    vols, rejeu = vols_du_principal(dossier, zone), Rejeu([dossier], maintenant, tolerant=True)
    rejeu.fermer()
    voleurs, honnete, depasse = {e for _, e in vols}, 0, max(s for s, _ in vols)
    for p in sorted((dossier / "documents").glob("*.json")):
        brut = do.lire_fichier(p, 1 << 20)
        c = l.lire_objet(do.corps_de(brut), 1 << 20)
        vu = c.get("mandat") or c.get("mandats", {}).get(organisation) if zone in (c.get("zone"), c.get("pour_zone")) else None
        if vu and signe_par(brut, voleurs):
            depasse = max(depasse, vu + 1)
        elif vu and p in rejeu.admis:               # un texte refusé ne fixe pas le mandat de la suite
            honnete = max(honnete, vu)
    present, declare = int(maintenant.timestamp()), max(s for s, _ in vols)
    if (h := confiance.histoire(organisation, zone)) and h.rendu:
        # Le premier texte du principal rendu ferme la porte à ce que celui d'avant n'a pas fait citer : son mandat passe la seconde du retour.
        declare = max(declare, h.moments[-1])
        depasse = max(depasse, declare + 1)
        if honnete < depasse and present <= declare:
            raise ErreurFederation("horloge_en_avance", f"le retour du principal vient d'être signé : attendre {declare + 1 - present} s, puis refaire --voir")
    if honnete >= depasse:
        return honnete
    if present < depasse:
        raise ErreurFederation("horloge_en_avance", f"un texte de l'accusé est daté en avance : attendre {depasse - present} s, puis refaire --voir. Avant, les passerelles qui "
                                                    "l'ont reçu refuseraient le nouveau (mandat_depasse)")
    if reste := max(0, declare + int(TOLERANCE_HORLOGE.total_seconds()) - present):
        se.avertir(f"ATTENTION : si l'horloge de celui qui signait avant était en avance, une passerelle peut refuser ce texte (mandat_depasse). Dans {reste} s, ce risque n'existe plus pour ce qu'il a "
                   "publié avant : attendre et refaire --voir, sauf si l'urgence est plus grande.")
    return present


def base(corps: str | None, revoquees: Sequence[int]) -> str | None:
    """Ce dont dépend une vue : une révocation survenue depuis oblige à refaire ``--voir``, qui montrera tout."""
    return corps and f"{corps}\n{list(revoquees)}" if revoquees else corps


def dire_a_relire(revoquees: Sequence[int], perdue: bool, lignes: Sequence[str]) -> None:
    if not revoquees:
        return
    se.avertir(f"À RELIRE EN ENTIER : signataire révoqué depuis, ou qui a rendu le rôle, version(s) {', '.join(map(str, revoquees))}. Il a pu y mettre n'importe quoi, et la suite l'a recopié."
               + (" Une passerelle neuve refuse la dernière : rien de ce qu'elle dit n'y vaut tant que ceci n'est pas signé et déposé." if perdue else "")
               + " Voici tout ce qui sera signé :\n   " + "\n   ".join(lignes or ["rien"]))


def sha(corps: str) -> str:
    return hashlib.sha256(corps.encode("utf-8")).hexdigest()


def taille(maximum: int) -> int:
    return 2 * maximum + 4096                      # le corps y est un texte, ses guillemets sont doublés


def organisation_de(confiance: Confiance, zone: str) -> str:
    organisations = confiance.zone(zone).organisations
    if len(organisations) != 1:
        raise ErreurFederation("pas_encore_code", "zone gérée à plusieurs : l'outil ne sait pas encore réunir leurs signatures")
    return organisations[0]


def ecrire(dossier: Path, nom: str, place: str | None, corps: str) -> Path:
    """``place`` : corps de la version en vigueur. Une vue n'est pas signée : la suivante la remplace."""
    vue = dossier / "a-confirmer" / nom
    vue.parent.mkdir(mode=0o700, exist_ok=True)
    neuf = vue.with_name(f".{vue.name}.{os.getpid()}")
    ecrire_tous({neuf: l.ecrire_json({"base": sha(place) if place is not None else None, "corps": corps})})
    os.replace(neuf, vue)
    return vue


def lire(chemin: Path, maximum: int) -> tuple[str | None, str]:
    """(empreinte de la version remplacée, corps)."""
    c = l.lire_champs(l.lire_objet(do.lire_fichier(chemin, taille(maximum)), taille(maximum)), {"base": l.facultatif(l.empreinte_sha256), "corps": l.chaine(maximum)}, "vue")
    return c["base"], c["corps"]


def lire_montree(chemin: Path, maximum: int, empreinte: str) -> tuple[str | None, str]:
    base, corps = lire(chemin, maximum)
    if sha(corps) != empreinte:
        raise ErreurFederation("empreinte_differente", "ce n'est pas le texte qui a été montré : refaire --voir")
    return base, corps


def exiger_a_jour(base: str | None, place: str | None, emis: datetime, maintenant: datetime) -> None:
    if (sha(place) if place is not None else None) != base or maintenant - emis > VALABLE:
        raise ErreurFederation("vue_depassee", "la version en vigueur a changé depuis, ou la vue a plus d'un jour : refaire --voir")


def controleur(identite: Path, zone: str) -> Signataire:
    """Le contrôleur, ou à défaut l'unique sous-contrôleur de ce dossier : la confiance dira s'il tient le rôle."""
    dossier = identite.expanduser().absolute()
    cle, cert = (dossier / f"controleur-{zone}.{x}" for x in ("cle", "crt"))
    if not cert.exists() and len(autres := sorted(dossier.glob("souscontroleur-*.crt"))) == 1:
        cle, cert = autres[0].with_suffix(".cle"), autres[0]
    return _signataire(cle, cert)


def souscontroleur(identite: Path, groupe: str) -> Signataire:
    """Celui de ce groupe, sous son numéro le plus récent. Personne d'autre ne signe pour un groupe."""
    prefixe, trouves = f"{Type.SOUSCONTROLEUR.value}-", dict[int, Path]()
    for p in identite.expanduser().absolute().glob(f"{prefixe}*.crt"):
        origine, numero = l.separer_numero(p.name.removeprefix(prefixe).removesuffix(".crt"))
        if origine == groupe:
            trouves[numero] = p
    if not trouves:
        raise ErreurFederation("identite_absente", f"{identite} : pas de certificat du sous-contrôleur {groupe}. Lui seul signe pour son groupe ; le contrôleur bloque sans --groupe")
    cert = trouves[max(trouves)]
    return _signataire(cert.with_suffix(".cle"), cert)


def _signataire(cle: Path, cert: Path) -> Signataire:
    texte = do.lire_fichier(cle, 4096)
    if cle.stat().st_mode & 0o077:
        raise ErreurFederation("fichier_expose", f"{cle} : une clé ne doit être lisible que par son propriétaire (chmod 600)")
    return Signataire(do.lire_fichier(cert, 8192), texte)


def ranger(dossier: Path, nom: str, signe: str) -> Path:
    chemin = dossier / "documents" / nom
    chemin.parent.mkdir(mode=0o700, exist_ok=True)
    ecrire_tous({chemin: signe})
    return chemin
