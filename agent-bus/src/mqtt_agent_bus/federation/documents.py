"""Documents signés d'une zone, par l'outil d'administration (contrat § 15) : ``reglages`` et ``accorder``.

``<zone>/confiance.json`` et ``<zone>/documents/reglages-<version>.json``. Une version ne remplace jamais le fichier d'une autre. Celle qui attend encore une
signature n'est pas en vigueur : la suivante repart de la dernière qui l'est, et en garde tout ce qu'on ne change pas."""
from __future__ import annotations

import argparse
import os
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import administration as ad
from . import lecture as l
from . import phrase as ph
from .certificats import Signataire
from .confiance import Confiance
from .demandes import courte, ecrire_tous
from .erreurs import ErreurFederation
from .numeros import A_DEUX, CLE_MATERIELLE, DEUX_JUGES, PAR_LE_SECOURS, SENSIBLE, TELEPHONE, Reglages
from .preuves import empreinte_cle
from .reglages import MAX_REGLAGES, ecrire_accords, exiger_seuil, lire_reglages, octets_accord, signer_reglages, verifier_reglages
from .reseau import maintenant_utc

DEPART: dict[str, Any] = {"levee": True, "ouverture": SENSIBLE, "nomination": PAR_LE_SECOURS, "seuil": 1, "successeur": A_DEUX, "vol": 1, "secours_partage": DEUX_JUGES,
                          "genres": [TELEPHONE, CLE_MATERIELLE], "administrateurs": {}, "decisions": []}
REGLABLES = tuple(c for c in DEPART if c not in ("administrateurs", "decisions"))
_FICHIER = re.compile(r"reglages-([1-9]\d{0,9})\.json")


def lire_fichier(chemin: Path, maximum: int = MAX_REGLAGES) -> str:
    try:
        with chemin.open("rb") as f:
            return f.read(maximum + 1).decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ErreurFederation("fichier_illisible", f"{chemin} : illisible") from exc


def corps_de(brut: str) -> str:
    return l.lire_objet(brut, MAX_REGLAGES)["corps"]


def versions(dossier: Path) -> dict[int, Path]:
    return {int(m[1]): p for p in sorted((dossier / "documents").glob("reglages-*.json")) if (m := _FICHIER.fullmatch(p.name))}


def comptent(r: Reglages) -> frozenset[str]:
    """Clés des administrateurs de toute la zone, d'un genre admis."""
    return frozenset(a.cle for a in r.administrateurs.values() if a.groupe is None and a.genre in r.genres)


def en_vigueur(dossier: Path, zone: str, confiance: Confiance, maintenant: datetime, avant: int | None = None) -> tuple[Reglages, str] | None:
    """(réglages, texte du document) de la dernière version complète. Un fichier faux est une erreur, jamais ignoré."""
    place = None
    for version, chemin in sorted(versions(dossier).items()):
        if avant is not None and version >= avant:
            break
        brut = lire_fichier(chemin)
        # Jugé à sa date : son signataire a pu expirer depuis, et la suite doit pouvoir en repartir.
        r = verifier_reglages(brut, confiance, min(maintenant, lire_reglages(brut).emis))
        if (r.zone, r.version) != (zone, version):
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {r.version} de la zone {r.zone}")
        if place is None or _complet(r, place[0]):
            place = r, brut
    return place


def _complet(nouveau: Reglages, place: Reglages) -> bool:
    try:
        exiger_seuil(nouveau, place, comptent(place))
    except ErreurFederation:
        return False
    return True


def _valeur(texte: str) -> tuple[str, Any]:
    nom, egal, valeur = texte.partition("=")
    if nom not in REGLABLES or not egal:
        raise ErreurFederation("champ_invalide", f"--regler nom=valeur, avec un nom parmi : {', '.join(REGLABLES)}")
    if nom == "levee":
        if valeur not in ("oui", "non"):
            raise ErreurFederation("champ_invalide", "levee : oui ou non")
        return nom, valeur == "oui"
    if nom == "genres":
        return nom, valeur.split(",")
    return nom, int(valeur) if valeur.isascii() and valeur.isdigit() else valeur


def nouveaux_reglages(place: str | None, organisation: str, zone: str, version: int, maintenant: datetime, regles: Iterable[str] = (), ajouts: Iterable[str] = (),
                      retraits: Iterable[str] = ()) -> str:
    """Corps suivant. ``place`` : corps en vigueur ; ``ajouts`` : fiches d'administrateurs ; ``retraits`` : leurs noms."""
    c = {**(l.lire_objet(place, MAX_REGLAGES) if place else {**DEPART, "v": 1, "organisation": organisation, "zone": zone})}
    c.update(dict(map(_valeur, regles)))
    admins = dict(c["administrateurs"])
    for nom in retraits:
        if admins.pop(nom, None) is None:
            raise ErreurFederation("administrateur_inconnu", f"{nom!r} n'est pas un administrateur de cette zone")
    for fiche in ajouts:
        for nom, a in l.lire_objet(fiche, 4096).items():
            if nom in admins:
                raise ErreurFederation("deja_present", f"{nom!r} est déjà administrateur ; pour changer sa clé, donner un autre nom à la nouvelle")
            admins[nom] = a
    corps = l.ecrire_json({**c, "administrateurs": admins, "version": version, "emis": l.ecrire_date(maintenant)})
    r = lire_reglages(l.ecrire_json({"corps": corps, "signatures": [], "accords": []}))
    if muets := sorted(n for n, a in r.administrateurs.items() if a.genre not in r.genres):
        genres = sorted(r.genres | {r.administrateurs[n].genre for n in muets})
        raise ErreurFederation("genre_non_admis", f"{', '.join(muets)} : son accord ne compterait pas ; ajouter « --regler genres={','.join(genres)} »")
    return corps


def differences(avant: str | None, apres: str) -> list[str]:
    """Ce qui change, en clair. Sans version en place : tout."""
    a, b = (l.lire_objet(x, MAX_REGLAGES) if x else {"administrateurs": {}, "decisions": []} for x in (avant, apres))

    def dire(v: Any) -> str:
        return {True: "oui", False: "non"}[v] if isinstance(v, bool) else ", ".join(v) if isinstance(v, list) else str(v)
    lignes = [f"{c} : {dire(b[c])}" + (f" (avant : {dire(a[c])})" if c in a else "") for c in REGLABLES if a.get(c) != b[c]]
    for nom in sorted(a["administrateurs"].keys() | b["administrateurs"].keys()):
        x, y = a["administrateurs"].get(nom), b["administrateurs"].get(nom)
        if x == y:
            continue
        for mot, z in (("retrait", x), ("ajout", y)):
            if z:
                lignes.append(f"administrateur {nom}, {mot} : {z['genre']}, {'groupe ' + z['groupe'] if z['groupe'] else 'toute la zone'}, clé {courte(bytes.fromhex(z['cle']))}")
    if a["decisions"] != b["decisions"]:
        lignes.append(f"décisions du secours : {len(b['decisions'])} (avant : {len(a['decisions'])})")
    return lignes


def ouvrir_cle(chemin: Path, invite: str) -> ec.EllipticCurvePrivateKey:
    texte, ouverte = lire_fichier(chemin), list[ec.EllipticCurvePrivateKey]()
    ad.phrase_tapee(invite, lambda p: ouverte.append(ph.ouvrir(texte, p)))
    return ouverte[0]


def _secours(dossier: Path) -> tuple[Path, str]:
    """(clé, certificat) du seul secours de ce dossier."""
    cles = [p for p in sorted(dossier.glob("admin-*.cle")) if p.with_name(p.name.removesuffix(".cle") + ".crt").exists()]
    if len(cles) != 1:
        raise ErreurFederation("secours_introuvable", f"{dossier} : il faut un secours et un seul, avec son certificat (« installer »)")
    return cles[0], lire_fichier(cles[0].with_name(cles[0].name.removesuffix(".cle") + ".crt"))


def _signataire(dossier: Path) -> Signataire:
    chemin, cert = _secours(dossier)
    cle = ouvrir_cle(chemin, f"Phrase de {chemin.name} (rien ne s'affiche) : ")
    return Signataire(cert, cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def demander_oui(question: str) -> None:
    if input(f"\n{question} Tapez « oui » : ").strip().lower() != "oui":
        raise ErreurFederation("refuse", "rien n'est signé")


def _reglages(args: argparse.Namespace) -> None:
    ad.exiger_terminal()
    dossier, maintenant = args.dossier.expanduser().absolute(), maintenant_utc()
    confiance = Confiance.charger(dossier / "confiance.json")
    organisations = confiance.zone(args.zone).organisations
    if len(organisations) != 1:
        raise ErreurFederation("pas_encore_code", "zone gérée à plusieurs : l'outil ne sait pas encore choisir l'organisation")
    place = en_vigueur(dossier, args.zone, confiance, maintenant)
    avant = corps_de(place[1]) if place else None
    corps = nouveaux_reglages(avant, organisations[0], args.zone, max(versions(dossier), default=0) + 1, maintenant, args.regler,
                              [lire_fichier(f.expanduser()) for f in args.administrateur], args.retirer_administrateur)
    if not (lignes := differences(avant, corps)):
        raise ErreurFederation("rien_a_changer", "ces réglages sont déjà en vigueur")
    secours = args.secours.expanduser().absolute()
    _secours(secours)
    nouveau = lire_reglages(l.ecrire_json({"corps": corps, "signatures": [], "accords": []}))
    print(f"Réglages de {args.zone}, version {nouveau.version}. Ce qui change :\n   " + "\n   ".join(lignes))
    if not comptent(nouveau):
        print("ATTENTION : aucun administrateur de toute la zone. Aucun droit sensible ne pourra s'ouvrir, aucune machine volée se remplacer.")
    demander_oui("Signer ces réglages ?")
    signe = signer_reglages(corps, [_signataire(secours)])
    r = verifier_reglages(signe, confiance, maintenant_utc())
    chemin = dossier / "documents" / f"reglages-{r.version}.json"
    try:
        chemin.parent.mkdir(mode=0o700, exist_ok=True)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename} : {exc.strerror}") from exc
    ecrire_tous({chemin: signe})
    _dire_etat(chemin, place is None or _complet(r, place[0]))


def _dire_etat(chemin: Path, complet: bool) -> None:
    print(f"{chemin} : en vigueur, à déposer dans la zone." if complet else
          f"{chemin} : pas encore en vigueur, il faut une seconde clé. Un administrateur, ou un autre secours, lance :\n   mqtt-agent-bus admin accorder {chemin} …")


def _accorder(args: argparse.Namespace) -> None:
    ad.exiger_terminal()
    dossier, chemin, maintenant = args.dossier.expanduser().absolute(), args.document.expanduser().absolute(), maintenant_utc()
    if chemin.name.startswith("droits-"):
        from .droits_admin import accorder_regles  # lui se sert déjà de ce module

        return accorder_regles(chemin, dossier, args.cle)
    confiance, brut = Confiance.charger(dossier / "confiance.json"), lire_fichier(chemin)
    r, corps = verifier_reglages(brut, confiance, maintenant), corps_de(brut)
    if (derniers := en_vigueur(dossier, r.zone, confiance, maintenant)) and derniers[0].version > r.version:
        raise ErreurFederation("document_depasse", f"{chemin} : la version {derniers[0].version} est déjà en vigueur")
    place = en_vigueur(dossier, r.zone, confiance, maintenant, avant=r.version)
    if place is None or _complet(r, place[0]):
        raise ErreurFederation("deja_accorde", f"{chemin} : aucune autre signature n'est attendue")
    print(f"Réglages de {r.zone}, version {r.version}. Ce que vous acceptez :\n   " + "\n   ".join(differences(corps_de(place[1]), corps)))
    demander_oui("Donner votre accord ?")
    objet = l.lire_objet(brut, MAX_REGLAGES)
    if args.secours:
        s = _signataire(args.secours.expanduser().absolute())
        if s.cn in r.secours:
            raise ErreurFederation("deja_accorde", f"{s.cn} a déjà signé : il faut une autre clé")
        objet["signatures"] += l.lire_objet(signer_reglages(corps, [s]), MAX_REGLAGES)["signatures"]
    else:
        cle = ouvrir_cle(args.cle.expanduser(), "Phrase de votre clé (rien ne s'affiche) : ")
        if empreinte_cle(cle.public_key()) not in comptent(place[0]):
            raise ErreurFederation("administrateur_inconnu", "cette clé n'est pas celle d'un administrateur de toute la zone, nommé dans les réglages en vigueur")
        objet["accords"] += ecrire_accords(corps, [(cle.public_key(), cle.sign(octets_accord(corps), ec.ECDSA(hashes.SHA256())))])
    neuf = l.ecrire_json(objet)
    complet = _complet(verifier_reglages(neuf, confiance, maintenant_utc()), place[0])
    attente = chemin.with_name(f".{chemin.name}.neuf")     # le fichier n'est jamais à moitié écrit ; il ne fait que gagner une signature
    ecrire_tous({attente: neuf})
    os.replace(attente, chemin)
    _dire_etat(chemin, complet)


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("reglages", help="signe, avec un secours, les réglages d'une zone : administrateurs et choix du propriétaire")
    c.add_argument("zone")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    c.add_argument("--secours", type=Path, required=True, help="dossier du secours")
    c.add_argument("--administrateur", type=Path, action="append", default=[], help="fiche administrateur-….json à ajouter")
    c.add_argument("--retirer-administrateur", action="append", default=[], metavar="NOM")
    c.add_argument("--regler", action="append", default=[], metavar="NOM=VALEUR", help=f"parmi {', '.join(REGLABLES)}")
    c.set_defaults(faire=_reglages)
    c = commandes.add_parser("accorder", help="montre un document qui attend une seconde clé, puis le signe")
    c.add_argument("document", type=Path)
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    qui = c.add_mutually_exclusive_group(required=True)
    qui.add_argument("--cle", type=Path, help="clé administrateur-….cle")
    qui.add_argument("--secours", type=Path, help="dossier d'un autre secours")
    c.set_defaults(faire=_accorder)
