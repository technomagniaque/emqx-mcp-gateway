"""Ce qu'une zone doit savoir avant son premier document (contrat § 15) : qui la gère, et qui y donne son accord.

``creer-zone`` écrit ``confiance.json`` (certificats publics seulement). ``creer-cle`` écrit la clé d'un administrateur sans téléphone, fermée par une
phrase, et sa fiche publique, que le secours recopiera dans les réglages de la zone."""
from __future__ import annotations

import argparse
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import administration as ad
from . import lecture as l
from . import phrase as ph
from .confiance import Confiance
from .certificats import courte
from .demandes import ecrire_tous
from .erreurs import ErreurFederation
from .numeros import CLE_MATERIELLE, PHRASE
from .preuves import empreinte_cle

CRITICITES = ("standard", "critique", "production_critique")


def confiance_de_zone(autorites: Path, zone: str, criticite: str, controleur: str) -> str:
    """Texte de ``confiance.json``, relu comme les services le reliront."""
    certs = {nom: ad.lire_autorite(autorites, nom)[0] for nom in ad.AUTORITES}
    organisation = l.identifiant(certs["organisation"].subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, "organisation")
    pem = {nom: c.public_bytes(serialization.Encoding.PEM).decode("ascii") for nom, c in certs.items()}
    texte = l.ecrire_json({"v": 1, "organisations": {organisation: {"ac_pem": pem["organisation"], "ac_appareils_pem": pem["appareils-1"] + pem["appareils-2"],
                                                                    "revoquee": False}},
                           "zones": {l.identifiant(zone, "zone"): {"organisations": [organisation], "criticite": criticite, "controleurs": {organisation: controleur}}},
                           "certificats_revoques": []})
    Confiance.lire(texte)
    return texte


def cle_d_administrateur(nom: str, phrase: str) -> tuple[dict[str, str], str]:
    """({fichier: texte}, empreinte de la clé publique)."""
    l.machine_origine(nom, "nom")
    cle = ec.generate_private_key(ec.SECP256R1())
    empreinte = empreinte_cle(cle.public_key())
    fiche = {nom: {"genre": PHRASE, "groupe": None, "cle": empreinte}}
    return {f"administrateur-{nom}.cle": ph.fermer(cle, phrase), f"administrateur-{nom}.json": l.ecrire_json(fiche)}, empreinte


def _ranger(dossier: Path, textes: dict[str, str]) -> None:
    try:
        dossier.mkdir(mode=0o700, exist_ok=True)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename} : {exc.strerror}") from exc
    ecrire_tous({dossier / f: t for f, t in textes.items()})


def _creer_zone(args: argparse.Namespace) -> None:
    dossier = args.dossier.expanduser().absolute()
    _ranger(dossier, {"confiance.json": confiance_de_zone(args.autorites.expanduser().absolute(), args.nom, args.criticite, args.controleur)})
    print(f"{dossier / 'confiance.json'} : à copier sur chaque machine de la zone {args.nom}. Aucun secret, mais il ne doit pas pouvoir être changé en route.")


def _creer_cle(args: argparse.Namespace) -> None:
    if args.genre == CLE_MATERIELLE:
        raise ErreurFederation("pas_encore_code", "la clé matérielle est prévue mais pas encore codée ; « --genre phrase » marche dès maintenant")
    dossier = args.dossier.expanduser().absolute()
    l.machine_origine(args.nom, "nom")
    for suffixe in ("cle", "json"):                # avant de faire recopier une phrase pour rien
        if (dossier / f"administrateur-{args.nom}.{suffixe}").exists():
            raise ErreurFederation("deja_present", f"administrateur-{args.nom}.{suffixe} existe déjà dans {dossier} : rien n'est écrasé")
    textes, empreinte = cle_d_administrateur(args.nom, ad.phrase_neuve())
    _ranger(dossier, textes)
    print(f"Clé de l'administrateur {args.nom} écrite dans {dossier}, fermée par la phrase. Empreinte : {courte(bytes.fromhex(empreinte))}\n"
          f"Pour le nommer, le secours a besoin de administrateur-{args.nom}.json (aucun secret) ; il doit y voir la même empreinte.\n"
          "Ne gardez pas cette clé sur la machine du contrôleur : volée, elle emporterait les deux.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("creer-zone", help="écrit confiance.json : l'organisation, la zone et son contrôleur")
    c.add_argument("nom", help="nom neutre de la zone, unique parmi ses partenaires")
    c.add_argument("--autorites", type=Path, required=True, help="une des copies de l'organisation")
    c.add_argument("--criticite", choices=CRITICITES, required=True, help="« critique » : tout droit demande l'accord d'un administrateur")
    c.add_argument("--controleur", required=True, help="adresse du contrôleur, par exemple claude@serveur-a")
    c.add_argument("--dossier", type=Path, required=True, help="dossier où écrire confiance.json")
    c.set_defaults(faire=_creer_zone)
    c = commandes.add_parser("creer-cle", help="crée la clé d'un administrateur qui n'utilise pas de téléphone")
    c.add_argument("nom", help="nom neutre, jamais celui d'une personne")
    c.add_argument("--genre", choices=(PHRASE, CLE_MATERIELLE), required=True)
    c.add_argument("--dossier", type=Path, required=True)
    c.set_defaults(faire=_creer_cle)
