"""``confier-appareils`` et ``preparer inscription`` : du dossier hors ligne au dossier du service d'inscription (contrat § 15).

La clé en ligne des appareils naît sous la phrase de l'organisation, qui ouvre aussi toutes les autres. Cette phrase ne se tape donc jamais sur la
passerelle : la clé voyage seule, sous une phrase neuve qui n'ouvre qu'elle."""
from __future__ import annotations

import argparse
import shlex
import shutil
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization as se

from ..federation import administration as ad
from ..federation import demandes as dm
from ..federation import documents as do
from ..federation import lecture as l
from ..federation import liens_admin as la
from ..federation import phrase as ph
from ..federation import preparer as pr
from ..federation.bloquer import faire
from ..federation.certificats import MAX_CERT_PEM, empreinte, empreinte_montree, lire_certificat
from ..federation.confiance import Confiance
from ..federation.erreurs import ErreurFederation
from . import attestation as aa
from .google import ADRESSE

NOM = "appareils"                      # dans le dossier de transport : appareils.crt, appareils.cle (coffre)
MAX_RACINES_PEM = 256 * 1024


def _confier(a: argparse.Namespace) -> None:
    ad.exiger_terminal()
    source, vers = dm._chemin(a.autorites), dm._chemin(a.vers)
    ad.exiger_neufs([vers])
    nom = f"appareils-{a.rang}"
    cert, coffre = ad.lire_autorite(source, nom)
    print(f"Clé à confier au service d'inscription : {l.propre(cert.subject.rfc4514_string()[3:])}, {empreinte_montree(cert)}")
    phrase = ad.phrase_tapee("Phrase de l'organisation (rien ne s'affiche) : ", lambda p: ph.ouvrir(coffre, p))
    _, cle = ad.ouvrir_autorite(source, nom, phrase)
    print("Voici une phrase neuve, pour ce voyage seulement. La phrase de l'organisation ne se tape jamais sur la passerelle.")
    transport = ph.fermer(cle, ad.phrase_neuve())
    vers.mkdir(mode=0o700)
    try:
        dm.ecrire_tous({vers / f"{NOM}.crt": cert.public_bytes(se.Encoding.PEM).decode(), vers / f"{NOM}.cle": transport})
    except BaseException:
        shutil.rmtree(vers, ignore_errors=True)      # ce dossier vient d'être créé ici
        raise
    print(f"{vers} : à porter sur la machine de la passerelle, puis « preparer inscription --autorite … », qui demandera la phrase neuve.\n"
          "Ensuite, détruisez ce dossier et le papier de cette phrase : le service garde sa propre copie.\n"
          "Si la machine de la passerelle est volée : révoquez cette autorité avec un secours, par son empreinte entière\n"
          f"   {empreinte(cert)}\n"
          + ("puis « confier-appareils --rang 2 » sur la nouvelle machine : la seconde autorité est déjà connue de tous. Les appareils seront à réinviter."
             if a.rang == 1 else "mais aucune troisième autorité n'est prête d'avance, et l'outil ne sait pas encore en créer une."))


def _couple(texte: str, forme: str) -> tuple[str, str]:
    avant, egal, apres = texte.partition("=")
    if not egal or not avant or not apres:
        raise ErreurFederation("champ_invalide", f"{texte!r} : il faut {forme}")
    return avant, apres


def applications(textes: list[str]) -> dict[str, list[str]]:
    trouvees: dict[str, list[str]] = {}
    for x in textes:
        paquet, marque = _couple(x, "paquet=empreinte SHA-256 de sa signature")
        trouvees.setdefault(paquet, []).append(marque.replace(":", "").lower())
    return trouvees


def _acces(textes: list[str]) -> list[dict[str, object]]:
    rendu = []
    for n, texte in enumerate(textes, 1):
        chemin, egal, ou = texte.partition("=")
        hote, port = pr.adresse(ou if egal else texte)
        rendu.append({"hote": hote, "port": port, "chemin": chemin if egal else "WAN_SANS_VPN", "priorite": n})
    return rendu


def fichiers(a: argparse.Namespace, identite: Path, confiance: Path, final: Path, maintenant: datetime) -> dict[str, pr.Fichiers]:
    """Appelé par ``preparer``, qui juge ensuite le résultat comme le service le jugera."""
    manque = [nom for nom, x in (("--port", a.port), ("--base", a.base), ("--inscription", a.inscription), ("--autorite", a.autorite), ("--nom-serveur", a.nom_serveur),
                                 ("--acces", a.acces), ("--application", a.application), ("--racines", a.racines)) if not x]
    if manque:
        raise ErreurFederation("champ_invalide", f"le service d'inscription demande aussi {', '.join(manque)}")
    organisation, _, cn = la.identite_de(identite).partition("/")
    if cn != dm.ROLES["passerelle"] + a.nom:
        raise ErreurFederation("membre_inconnu", f"{identite} est l'identité de {cn}")
    c, voyage = Confiance.charger(confiance), dm._chemin(a.autorite)
    miennes = [nom for nom, z in c.zones.items() if organisation in z.organisations]
    noms = dict(_couple(x, "zone=nom affiché") for x in a.nom_zone)
    ac = do.lire_fichier(voyage / f"{NOM}.crt", MAX_CERT_PEM)
    if c.ancre_des_appareils(organisation, empreinte(lire_certificat(ac))) is not True:
        raise ErreurFederation("autorite_non_permise", f"{voyage} : ce n'est pas une autorité des appareils de {organisation} dans confiance.json")
    contenu: pr.Fichiers = {"confiance.json": do.lire_fichier(confiance), "appareils.crt": ac, "racines.pem": do.lire_fichier(a.racines.expanduser(), MAX_RACINES_PEM)}
    corps = {"v": 1, "organisation": organisation, "nom_organisation": a.nom_organisation or organisation, "noms_zones": {z: noms.pop(z, z) for z in miennes},
             "confiance": "confiance.json", "base": str(a.base), "documents": str(a.inscription), "autorite": {"certificat": "appareils.crt", "cle": "appareils.cle"},
             "ecoute": {"hote": a.ecoute, "port": a.port}, "noms": list(dict.fromkeys(a.nom_serveur)), "acces": _acces(a.acces),
             "android": {"applications": applications(a.application), "niveaux": list(aa.NOMS_NIVEAUX.values()), "racines": "racines.pem", "liste": str(a.base.with_name("google.json"))}}
    if noms:
        raise ErreurFederation("zone_inconnue", f"--nom-zone {next(iter(noms))} : pas une zone de {organisation}")
    contenu["inscription.json"] = l.ecrire_json(corps)
    coffre = do.lire_fichier(voyage / f"{NOM}.cle", ph.MAX_COFFRE)       # la phrase en dernier : rien d'autre ne peut plus manquer
    phrase = ad.phrase_tapee("Phrase du voyage, donnée par « confier-appareils » (rien ne s'affiche) : ", lambda p: ph.ouvrir(coffre, p))
    contenu["appareils.cle"] = ph.ouvrir(coffre, phrase).private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()).decode()
    return {"inscription": contenu}


def dire(a: argparse.Namespace) -> None:
    print(f"La passerelle doit déposer ses documents là où ce service les lit : la préparer avec « --inscription {shlex.quote(str(a.inscription))} ».\n"
          f"Détruisez maintenant {a.autorite} et le papier de sa phrase.\n"
          f"Ce service lit une fois par jour {ADRESSE} : sans accès à ce site pendant 7 jours, aucun téléphone ne s'inscrit.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("confier-appareils", help="hors ligne : sort la seule clé des appareils, sous une phrase neuve, pour le service d'inscription")
    c.add_argument("--autorites", type=Path, required=True, help="une copie de l'organisation")
    c.add_argument("--vers", type=Path, required=True, help="dossier neuf à porter sur la machine de la passerelle")
    c.add_argument("--rang", type=int, choices=(1, 2), default=1, help="2 : la seconde autorité, quand la première est volée ou finie")
    c.set_defaults(faire=lambda a: faire(_confier, a))


def ajouter_options(c: argparse.ArgumentParser) -> None:
    """Celles de ``preparer inscription``."""
    c.add_argument("--autorite", type=Path, metavar="DOSSIER", help="inscription : dossier rendu par « confier-appareils »")
    c.add_argument("--ecoute", default="::", help="inscription : adresse d'écoute (sans elle, IPv4 et IPv6)")
    c.add_argument("--nom-serveur", action="append", default=[], metavar="NOM", help="inscription : chaque nom ou adresse IP par lequel on joint ce service")
    c.add_argument("--acces", action="append", default=[], metavar="[VPN=]HOTE:PORT", help="inscription : où l'appareil joint ensuite la passerelle, par ordre de préférence")
    c.add_argument("--application", action="append", default=[], metavar="PAQUET=EMPREINTE", help="inscription : application Android admise, et l'empreinte SHA-256 de sa signature")
    c.add_argument("--racines", type=Path, help="inscription : racines d'attestation publiées par Google (PEM)")
    c.add_argument("--nom-organisation", help="inscription : nom affiché sur l'appareil")
    c.add_argument("--nom-zone", action="append", default=[], metavar="ZONE=NOM", help="inscription : nom affiché d'une zone")
