"""``preparer`` : les fichiers des services, à partir de ce que ``installer`` et ``installer-lien`` ont rangé sur cette machine (contrat § 15).

    <sortie>/passerelle/   passerelle.json et ce qu'il nomme        <sortie>/mosquitto/   mosquitto.conf et ce qu'il nomme
    <sortie>/connecteur/   connecteur.json et ce qu'il nomme         <sortie>/inscription/ inscription.json et ce qu'il nomme

Un dossier par service, complet et à donner au compte de ce service : aucun n'a à lire la clé d'un autre. Toujours un dossier neuf, jugé comme le service le jugera, puis renommé :
rien n'est écrasé, et l'ancien reste pour revenir en arrière. Rien n'est démarré ici."""
from __future__ import annotations

import argparse
import os
import shutil
import ssl
import tempfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography import x509

from ..auth import AuthError
from . import demandes as dm
from . import documents as do
from . import lecture as l
from . import liens as li
from . import liens_admin as la
from . import entree, entree_zone, mosquitto, vues
from .bloquer import faire
from .certificats import MAX_CERT_PEM, lire_certificat, valide_a
from .confiance import Confiance
from .erreurs import ErreurFederation
from .membres import PRINCIPAL, Type, lire_cn
from .reseau import maintenant_utc

ROLES = ("passerelle", "connecteur", "serveur-de-zone", "inscription")
MAX_LISTE = 16 * 1024 * 1024
Fichiers = dict[str, str]
COMPTES = {"mosquitto": "Mosquitto", "inscription": "mqtt-agent-bus-inscription, à part de celui de la passerelle"}


def adresse(texte: str) -> tuple[str, int]:
    """``nom:port``, ``192.0.2.1:port`` ou ``[2001:db8::1]:port``."""
    hote, deux_points, port = texte.rpartition(":")
    crochets = hote.startswith("[") and hote.endswith("]")
    hote = hote[1:-1] if crochets else hote
    try:
        if not deux_points or not port.isascii() or not port.isdecimal() or not 0 < int(port) < 65536 or (":" in hote) != crochets:
            raise ValueError
        dm.nom_de_serveur(hote)
    except ValueError as exc:
        raise ErreurFederation("champ_invalide", f"{texte!r} : il faut nom:port, ou [adresse IPv6]:port") from exc
    return hote, int(port)


def _nommee(texte: str) -> tuple[str, tuple[str, int]]:
    nom, egal, ou = texte.partition("=")
    if not egal:
        raise ErreurFederation("champ_invalide", f"{texte!r} : il faut organisation/passerelle-x=nom:port")
    if "/" not in nom:
        raise ErreurFederation("champ_invalide", f"{nom!r} : il faut le nom complet, organisation/passerelle-x")
    lire_cn(l.nom_qualifie(nom, "passerelle").partition("/")[2], (Type.PASSERELLE,))
    return nom, adresse(ou)


def _paire(base: Path, vers: str, fichiers: Fichiers, cle: str = "cle", cert: str = "crt") -> dict[str, str]:
    """Copie un certificat et sa clé ; rend leurs noms dans le nouveau dossier."""
    noms = {"certificat": f"{vers}.{cert}", "cle": f"{vers}.{cle}"}
    fichiers[noms["certificat"]] = do.lire_fichier(base.with_name(base.name + ".crt"), MAX_CERT_PEM)
    fichiers[noms["cle"]] = do.lire_fichier(base.with_name(base.name + ".cle"), 4096)
    return noms


def _en_service(identite: Path, lien: li.Lien | li.Service) -> Path:
    ici = identite / la.LIENS / la.nom_de_fichier(lien) / la.ACTUEL
    if not ici.is_symlink():
        raise ErreurFederation("lien_absent", f"{identite} : aucun certificat de {lien.membre} vers {lien.passerelle} ; faire « demander-lien », « certifier-liens », puis « installer-lien »")
    return ici.resolve()                           # une seule paire, même si un renouvellement passe pendant la lecture


def _liaison(identite: Path, lien: li.Lien | li.Service, ou: tuple[str, int], fichiers: Fichiers) -> dict[str, Any]:
    ici, nom = _en_service(identite, lien), "service" if isinstance(lien, li.Service) else f"vers-{lien.passerelle.replace('/', '+')}"
    fichiers[f"{nom}-ac.crt"] = do.lire_fichier(ici / la.SERVEUR_AC, MAX_CERT_PEM)
    return {"hote": ou[0], "port": ou[1], "ac": f"{nom}-ac.crt", **_paire(ici / la.LIEN, nom, fichiers)}


def _nommees(identite: Path, moi: str, textes: list[str], fichiers: Fichiers) -> list[dict[str, Any]]:
    return [{"nom": nom, **_liaison(identite, li.Lien(moi, nom), ou, fichiers)} for nom, ou in map(_nommee, textes)]


def _serveur(base: Path, ac: str, acl: str, port: int, final: Path, liste: str | None, maintenant: datetime, telephones: tuple[int, str] | None = None) -> Fichiers:
    """Dossier du Mosquitto. ``final`` : là où il vivra, car il lui faut des chemins entiers. ``telephones`` : port de leur écoute, et leurs autorités."""
    fichiers: Fichiers = {"ac.pem": ac, "acl": acl, "mosquitto.conf": mosquitto.configuration(port, str(final), liste is not None, telephones and telephones[0])}
    if telephones:
        fichiers[mosquitto.AC_APPAREILS] = fichiers[entree.ORIGINE] = telephones[1]
        fichiers[entree.FERMEE], fichiers[mosquitto.TELEPHONES] = entree.porte_fermee()
    _paire(base, "serveur", fichiers, "key", "pem")
    if not valide_a(lire_certificat(fichiers["serveur.pem"]), maintenant):
        raise ErreurFederation("certificat_expire", f"{base}.crt : certificat du serveur hors de ses dates")
    if any(c in str(final) for c in "\r\n"):
        raise ErreurFederation("champ_invalide", "ce chemin ne peut pas s'écrire dans mosquitto.conf")
    if liste is not None:
        _juger_liste(liste, lire_certificat(ac), maintenant)
        fichiers["revoques.crl"] = liste
    return fichiers


def _juger_liste(pem: str, ac: x509.Certificate, maintenant: datetime) -> None:
    """Une liste fausse ou expirée fermerait la porte à tous."""
    try:
        crl = x509.load_pem_x509_crl(pem.encode("ascii"))
        juste = crl.issuer == ac.subject and crl.is_signature_valid(ac.public_key())
    except (ValueError, TypeError) as exc:
        raise ErreurFederation("liste_refusee", "liste de révocation illisible") from exc
    if not juste:
        raise ErreurFederation("liste_refusee", "cette liste ne vient pas de l'autorité des liens de cette passerelle")
    if crl.next_update_utc is None or crl.next_update_utc <= maintenant:
        raise ErreurFederation("liste_refusee", "cette liste est expirée : Mosquitto refuserait tout le monde. En signer une autre (revoquer-lien)")


def _passerelle(a: argparse.Namespace, identite: Path, confiance: Path, final: Path, maintenant: datetime) -> dict[str, Fichiers]:
    if a.port is None or a.base is None or not a.gestion:
        raise ErreurFederation("champ_invalide", "une passerelle demande --port, --base et au moins une --gestion : sans elle, aucune « configuration » signée ne serait acceptée")
    moi = la.identite_de(identite)
    organisation, _, cn = moi.partition("/")
    if cn != dm.ROLES["passerelle"] + a.nom:
        raise ErreurFederation("membre_inconnu", f"{identite} est l'identité de {cn}")
    service, serveur = li.Service(moi), identite / f"{cn}+serveur"
    ac = _en_service(identite, service) / la.MEMBRES_AC
    if not ac.exists():
        raise ErreurFederation("lien_absent", f"{ac} manque : certificat de service installé par une ancienne version ; le renouveler (« demander-lien --refaire »)")
    depot = a.listes or (a.inscription.parent if a.inscription else None)
    fichiers: Fichiers = {"confiance.json": do.lire_fichier(confiance)}
    hote = _hote(a.hote, do.lire_fichier(serveur.with_name(serveur.name + ".crt"), MAX_CERT_PEM))
    corps = {"v": 1, "organisation": organisation, "confiance": "confiance.json", "base": str(a.base), "identite": _paire(identite / cn, "identite", fichiers),
             "serveur": _liaison(identite, service, (hote, a.port), fichiers),
             "membres": [{"nom": f"{organisation}/{dm.ROLES['connecteur']}{z}", "zones": [z], "groupe": None, "par": None} for z in dict.fromkeys(a.gestion)],
             "gestion": list(dict.fromkeys(a.gestion)), "voisines": _nommees(identite, moi, a.voisine, fichiers),
             "inscription": str(a.inscription) if a.inscription else None, "listes": str(depot) if depot else None}
    liste = do.lire_fichier(a.liste.expanduser(), MAX_LISTE) if a.liste else None
    telephones = None
    if a.port_telephones is not None:
        if a.port_telephones == a.port:
            raise ErreurFederation("champ_invalide", "--port-telephones : un autre port que --port, car les deux écoutes n'admettent pas les mêmes autorités")
        if not (autorites := Confiance.charger(confiance).pem_des_appareils(organisation)):
            raise ErreurFederation("autorite_non_permise", f"--port-telephones : confiance.json ne donne aucune autorité des appareils à {organisation}")
        if depot is None:
            raise ErreurFederation("champ_invalide", "--port-telephones demande --inscription : sans la liste que ce service y dépose, aucun téléphone n'entrerait")
        telephones = a.port_telephones, autorites
    entrant = _serveur(serveur, do.lire_fichier(ac, MAX_CERT_PEM), mosquitto.acl_passerelle(cn), a.port, final / "mosquitto", liste, maintenant, telephones)
    if depot:
        entrant["entree.json"] = l.ecrire_json({"v": 1, "depot": str(depot), "port": a.port, "telephones": a.port_telephones, "final": str(final / "mosquitto")})
    return {"passerelle": {**fichiers, "passerelle.json": l.ecrire_json(corps)}, "mosquitto": entrant}


def _hote(voulu: str | None, pem: str) -> str:
    """Nom par lequel la passerelle joint son propre serveur. ``localhost`` d'abord : beaucoup de routeurs ne renvoient pas vers l'intérieur une connexion qui en part."""
    noms = [str(n.value) for n in lire_certificat(pem).extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    if voulu is None:
        return dm.BOUCLE if dm.BOUCLE in noms else noms[0]
    try:
        nom = str(dm.nom_de_serveur(voulu).value)       # une adresse IPv6 a plusieurs écritures
    except ValueError:
        nom = ""
    if nom not in noms:
        raise ErreurFederation("champ_invalide", f"--hote {voulu} : le certificat de ce serveur ne le prouve pas. Possibles : {', '.join(noms)}")
    return nom


def _connecteur(a: argparse.Namespace, identite: Path, confiance: Path, final: Path, maintenant: datetime) -> dict[str, Fichiers]:
    if a.serveur is None or a.base is None or not a.passerelle:
        raise ErreurFederation("champ_invalide", "un connecteur demande --serveur (celui de sa zone), --base et au moins une --passerelle")
    moi = la.identite_de(identite)
    organisation, _, cn = moi.partition("/")
    if cn != dm.ROLES["connecteur"] + a.nom:
        raise ErreurFederation("membre_inconnu", f"{identite} est l'identité de {cn}")
    if (a.zone_certificat is None) != (a.zone_cle is None):
        raise ErreurFederation("champ_invalide", "--zone-certificat et --zone-cle vont ensemble")
    ac_zone = a.zone_ac.expanduser() if a.zone_ac else identite / dm.AC
    fichiers: Fichiers = {"confiance.json": do.lire_fichier(confiance), "zone-ac.crt": do.lire_fichier(ac_zone, 10 * MAX_CERT_PEM)}
    paire, (hote, port) = _paire(identite / cn, "identite", fichiers), adresse(a.serveur)
    pour_la_zone = paire
    if a.zone_certificat:
        pour_la_zone = {"certificat": "zone.crt", "cle": "zone.cle"}
        fichiers |= {"zone.crt": do.lire_fichier(a.zone_certificat.expanduser(), MAX_CERT_PEM), "zone.cle": do.lire_fichier(a.zone_cle.expanduser(), 4096)}
    corps = {"v": 1, "organisation": organisation, "confiance": "confiance.json", "base": str(a.base), "identite": paire,
             "zone": {"hote": hote, "port": port, "ac": "zone-ac.crt", **pour_la_zone}, "passerelles": _nommees(identite, moi, a.passerelle, fichiers),
             "prefixe": a.prefixe, "avis_non_lu": True, "avis_de_relais": ["administrateurs", "controleurs"], "presence": "accords",
             "entree": str(a.entree) if a.entree else None}
    return {"connecteur": {**fichiers, "connecteur.json": l.ecrire_json(corps)}}


def _machines(textes: list[str], option: str) -> dict[str, str]:
    """machine -> groupe, celui de son certificat."""
    lues = dict[str, str]()
    for texte in textes:
        machine, _, groupe = texte.partition("=")
        machine, groupe = l.machine(machine, option), l.machine_origine(groupe or PRINCIPAL, option)
        if lues.setdefault(machine, groupe) != groupe:
            raise ErreurFederation("identifiant_en_double", f"{option} {machine} : deux groupes différents")
    return lues


def _serveur_de_zone(a: argparse.Namespace, identite: Path, confiance: Path, final: Path, maintenant: datetime) -> dict[str, Fichiers]:
    if a.port is None:
        raise ErreurFederation("champ_invalide", "un serveur de zone demande --port")
    c, sienne = Confiance.charger(confiance), dm._organisation(lire_certificat(do.lire_fichier(identite / dm.AC, MAX_CERT_PEM)))
    if vues.organisation_de(c, a.nom) != sienne:
        raise ErreurFederation("organisation_hors_zone", f"{sienne} ne gère pas {a.nom}")
    machines, invitees = _machines(a.machine, "--machine"), _machines(a.machine_invitee, "--machine-invitee")
    if doubles := machines.keys() & invitees.keys():
        raise ErreurFederation("identifiant_en_double", f"{', '.join(sorted(doubles))} : certifiée hors ligne (--machine) ou invitée (--machine-invitee), pas les deux")
    autorites = c.pem_des_appareils(sienne)
    if (a.port_appareils is None) != (not invitees) or a.port_appareils == a.port or invitees and not autorites:
        raise ErreurFederation("champ_invalide", "--port-appareils, un autre port que --port, va avec --machine-invitee, et confiance.json doit donner une autorité des appareils")
    acl = mosquitto.acl_zone(dm.ROLES["connecteur"] + a.nom, machines, a.prefixe, invitees)
    de_zone = _serveur(identite / (dm.ROLES["serveur-de-zone"] + a.nom), mosquitto.autorites_zone(c.organisations[sienne]), acl, a.port, final / "mosquitto", None, maintenant)
    if invitees:
        de_zone |= {mosquitto.CONF: mosquitto.configuration(a.port, str(final / "mosquitto"), appareils=a.port_appareils), mosquitto.AC_APPAREILS: autorites, entree.FERMEE: entree.porte_fermee()[0]}
    if a.entree:
        de_zone |= entree_zone.fichiers(a.entree, sienne, a.nom, do.lire_fichier(confiance), acl, machines | invitees, coupure=not a.sans_coupure)
    return {"mosquitto": de_zone}


def _inscription(*mots: Any) -> dict[str, Fichiers]:
    from ..inscription import preparation          # elle se sert de ce module

    return preparation.fichiers(*mots)


FAIRE: dict[str, Callable[..., dict[str, Fichiers]]] = {"passerelle": _passerelle, "connecteur": _connecteur, "serveur-de-zone": _serveur_de_zone, "inscription": _inscription}


def _juger(dossier: Path, services: dict[str, Fichiers]) -> None:
    from ..inscription import lancement as inscription
    from .lancement import preparer as juger       # le jugement du service lui-même, sans ouvrir sa base

    for role in services:
        if role == "inscription":
            inscription.preparer(dossier / role / "inscription.json", essai=True)
            continue
        if role != "mosquitto":
            try:
                juger(role, dossier / role / f"{role}.json", essai=True)
            except AuthError as exc:               # la paire présentée à la zone signe aussi les messages du bus
                raise ErreurFederation("cle_refusee", f"certificat présenté à la zone : {exc}") from exc
            continue
        try:
            if (dossier / role / "entree.json").exists():
                entree.preparer(dossier / role / "entree.json", essai=True)
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(dossier / role / "serveur.pem", dossier / role / "serveur.key")
        except (ssl.SSLError, ValueError) as exc:
            raise ErreurFederation("cle_refusee", "la clé du serveur n'est pas celle de son certificat") from exc


def _preparer(a: argparse.Namespace) -> None:
    sortie, identite, confiance = (dm._chemin(x) for x in (a.sortie, a.dossier, a.confiance))
    final = a.final or sortie
    if not all(x is None or x.is_absolute() for x in (final, a.base, a.inscription, a.listes, a.entree)):
        raise ErreurFederation("champ_invalide", "--base, --final, --inscription, --listes et --entree : des chemins entiers, qui commencent par « / »")
    if sortie.exists() or sortie.is_symlink():
        raise ErreurFederation("deja_present", f"{sortie} existe déjà : rien n'est écrasé, donner un dossier neuf")
    services = FAIRE[a.role](a, identite, confiance, final, maintenant_utc())
    attente = Path(tempfile.mkdtemp(prefix=f".{sortie.name}.", dir=sortie.parent))       # 0700
    try:
        for service, fichiers in services.items():
            (attente / service).mkdir(mode=0o700)
            dm.ecrire_tous({attente / service / nom: texte for nom, texte in fichiers.items()})
        _juger(attente, services)
        os.rename(attente, sortie)
    except BaseException:
        shutil.rmtree(attente, ignore_errors=True)   # ce dossier d'attente vient d'être créé ici
        raise
    print(f"{sortie} : prêt, et rien n'est démarré. Chaque dossier appartient au compte de son service, lui seul doit le lire :")
    for service in services:
        print(f"   {final / service}   → le compte de {COMPTES.get(service, 'mqtt-agent-bus')}")
    if a.role == "passerelle":
        print(f"Au départ, seuls entrent les connecteurs de : {', '.join(dict.fromkeys(a.gestion))}. Tout autre membre s'ajoute par « configuration », signée.")
        print(f"Téléphones : écoute à part, port {a.port_telephones}, à ouvrir vers l'extérieur comme le port {a.port}." if a.port_telephones else
              "Téléphones : aucune écoute, ils n'entreront pas (--port-telephones).")
        if a.liste is None:
            print("Aucune liste de révocation : un lien révoqué entrerait encore. Après « revoquer-lien », " + (
                f"configuration … --liste, signée puis déposée : la passerelle la pose dans {a.listes or a.inscription.parent}, et « entree » la met en service." if a.listes or a.inscription else "préparer de nouveau avec --liste."))
        if a.listes or a.inscription:
            print(f"À lancer aussi, sous le compte de Mosquitto : mqtt-agent-bus entree --fichier {final / 'mosquitto' / 'entree.json'}. Il pose les listes de révocation, puis redémarre ce serveur.")
    if a.role == "inscription":
        from ..inscription import preparation

        preparation.dire(a)
    if a.role == "connecteur" and a.zone_certificat:
        print("Le certificat présenté à la zone signe aussi les messages remis sur son bus : les hubs de la zone doivent reconnaître son autorité.")
    if a.role == "serveur-de-zone":
        print("Machines qui ont un hub ici : " + (", ".join(dict.fromkeys(a.machine)) or "aucune (--machine)")
              + (f" ; invitées, par le port {a.port_appareils} : {', '.join(a.machine_invitee)}" if a.machine_invitee else ""))
        print(f"À lancer aussi, sous le compte de Mosquitto : mqtt-agent-bus entree --fichier {final / 'mosquitto' / 'entree.json'}. Préparer le connecteur avec le même --entree."
              + ("\nATTENTION : avec --sans-coupure, une machine encore reliée au moment d'un blocage peut recevoir ce qui l'attendait déjà." if a.sans_coupure else "")
              + ("\nCelles d'un groupe n'entrent qu'une fois la liste de ce groupe signée et arrivée (« attribuer », puis « deposer »)." if any("=" in x for x in (*a.machine, *a.machine_invitee)) else "") if a.entree else
              "ATTENTION : sans --entree, une machine bloquée lit encore son courrier dans la zone, jusqu'à la fin de son certificat.")
    print("Ces dossiers contiennent des clés : ne pas les copier ailleurs. Après un renouvellement, préparer un dossier neuf, puis redémarrer le service.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    from ..config import DEFAULT_PREFIX

    c = commandes.add_parser("preparer", help="écrit les fichiers d'un service dans un dossier neuf, sans rien démarrer")
    c.add_argument("role", choices=ROLES)
    c.add_argument("nom", help="le même que pour « demander »")
    c.add_argument("--dossier", type=Path, required=True, help="dossier d'identité de cette machine")
    c.add_argument("--confiance", type=Path, required=True, help="confiance.json")
    c.add_argument("--sortie", type=Path, required=True, help="dossier neuf à écrire")
    c.add_argument("--final", type=Path, help="où ce dossier vivra, s'il est déplacé ensuite")
    c.add_argument("--base", type=Path, help="base du service, sur un disque de cette machine")
    c.add_argument("--port", type=int, help="port d'écoute du Mosquitto de cette machine")
    c.add_argument("--port-telephones", type=int, help="passerelle : port de l'écoute à part des téléphones (sans lui, aucun téléphone n'entre)")
    c.add_argument("--hote", help="passerelle : nom de son propre serveur, parmi ceux de son certificat (sans lui, localhost)")
    c.add_argument("--gestion", action="append", default=[], metavar="ZONE", help="passerelle : zone dont le contrôleur la configure")
    c.add_argument("--voisine", action="append", default=[], metavar="ORGANISATION/PASSERELLE=HOTE:PORT", help="passerelle qu'elle appelle")
    c.add_argument("--inscription", type=Path, metavar="FICHIER", help="passerelle et inscription : où la première dépose ses documents signés pour le service d'inscription")
    c.add_argument("--entree", type=Path, metavar="FICHIER", help="connecteur et serveur de zone : où le premier dépose ses documents signés pour le second")
    c.add_argument("--sans-coupure", action="store_true", help="serveur de zone : ne pas redémarrer Mosquitto lors d'un blocage (une machine encore reliée peut recevoir ce qui l'attendait déjà)")
    c.add_argument("--listes", type=Path, metavar="DOSSIER", help="passerelle : où se déposent les listes de révocation (sans lui, le dossier de --inscription)")
    c.add_argument("--liste", type=Path, help="passerelle : liste rendue par « revoquer-lien »")
    c.add_argument("--serveur", metavar="HOTE:PORT", help="connecteur : serveur MQTT de sa zone")
    c.add_argument("--zone-ac", type=Path, help="connecteur : autorité du serveur de la zone, si ce n'est pas l'organisation")
    c.add_argument("--zone-certificat", type=Path, help="connecteur : certificat présenté à la zone, si elle a sa propre autorité ; même nom que le connecteur")
    c.add_argument("--zone-cle", type=Path, help="connecteur : clé de ce certificat")
    c.add_argument("--passerelle", action="append", default=[], metavar="ORGANISATION/PASSERELLE=HOTE:PORT", help="connecteur : par ordre de préférence")
    c.add_argument("--machine", action="append", default=[], metavar="NOM[=GROUPE]",
                   help="serveur de zone : machine qui a un hub, au nom et au groupe de son certificat en vigueur (poste-a.r2 pour une remplaçante)")
    c.add_argument("--machine-invitee", action="append", default=[], metavar="NOM[=GROUPE]", help="serveur de zone : machine qui a un hub, inscrite par une invitation")
    c.add_argument("--port-appareils", type=int, help="serveur de zone : port de l'écoute à part des machines invitées")
    c.add_argument("--prefixe", default=DEFAULT_PREFIX, help="préfixe des sujets de la zone")
    from ..inscription import preparation

    preparation.ajouter_options(c)
    c.set_defaults(faire=lambda a: faire(_preparer, a))
