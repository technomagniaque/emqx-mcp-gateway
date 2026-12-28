"""``inviter`` et ``annuler-invitation`` : seules commandes de l'outil qui parlent au réseau, et seulement au service d'inscription de l'organisation (contrat § 7
et § 15). Le contrôleur tire le code ; la passerelle ne reçoit que de quoi le reconnaître. Le code ne se montre qu'une fois la demande acceptée."""
from __future__ import annotations

import argparse
import base64
import http.client
import io
import os
import ssl
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..federation import administration as ad
from ..federation import confiance_appareil as ca
from ..federation import demandes as dm
from ..federation import documents as do
from ..federation import invitation as inv
from ..federation import lecture as l
from ..federation import vues
from ..federation.bloquer import faire
from ..federation.certificats import Signataire
from ..federation.confiance import MAX_CONFIANCE, Confiance
from ..federation.erreurs import ErreurFederation
from ..federation.membres import PRINCIPAL, Type, lire_cn
from ..federation.reseau import maintenant_utc
from .service import CODES_PUBLICS, DUREE_MAX_S, DUREE_MIN_S, signer_annulation, signer_demande

NOTES = "invitations"                  # dans le dossier d'identité : ce qui servira à juger les clés de l'appareil
ESSAIS, DELAI_S, MAX_REPONSE, MAX_NOTE = 5, 20, 256 * 1024, 4096
MINUTES = 60
_GENRES = {"telephone": "téléphone", "agent": "agent"}


class SansReponse(Exception):
    """La demande est partie, la réponse n'est pas revenue : on ne sait pas si elle a été acceptée."""


def envoyer(adresse: str, chemin: str, corps: str, ac_pem: str) -> dict[str, Any]:
    """``ac_pem`` : autorités des appareils de l'organisation, les seules admises pour ce serveur ; son nom doit aussi être dans son certificat."""
    u = urlsplit(inv.valider_serveur(adresse, "adresse du service"))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_verify_locations(cadata=ac_pem)
    c = http.client.HTTPSConnection(u.hostname or "", u.port or 443, timeout=DELAI_S, context=tls)
    try:
        try:
            c.connect()
        except ssl.SSLCertVerificationError as exc:
            raise ErreurFederation("serveur_inattendu", f"{adresse} : pas le service de cette organisation, ou ce nom manque dans son certificat ({exc.verify_message})") from exc
        except OSError as exc:
            raise ErreurFederation("service_injoignable", f"{adresse} : {exc.strerror or type(exc).__name__} ; rien n'est parti") from exc
        try:
            c.request("POST", chemin, corps.encode("utf-8"), {"Content-Type": "application/json"})
            r = c.getresponse()
            brut = r.read(MAX_REPONSE + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise SansReponse from exc
    finally:
        c.close()
    objet = l.lire_objet(brut, MAX_REPONSE)
    if r.status == 200:
        return objet
    code = objet.get("erreur")                     # la passerelle peut être volée : son texte libre ne se montre pas
    raise ErreurFederation(code if code in CODES_PUBLICS | {"erreur_interne"} else "reponse_invalide", f"le service d'inscription refuse (HTTP {r.status}) ; le détail est dans son journal")


def _identite(a: argparse.Namespace) -> Path:
    return dm._chemin(a.secours or a.identite)


def _groupe_de(a: argparse.Namespace, zone: str) -> str | None:
    """Groupe du sous-contrôleur qui tient ce dossier ; ``None`` pour le contrôleur ou un secours. Aucune clé n'est ouverte."""
    if a.secours or (_identite(a) / f"controleur-{zone}.crt").exists():
        return None
    membre = lire_cn(vues.controleur(a.identite, zone).cn)
    return l.separer_numero(membre.nom)[0] if membre.type is Type.SOUSCONTROLEUR else None


def _certificat(a: argparse.Namespace, zone: str) -> str:
    """De qui signera, sans ouvrir sa clé si c'est un secours."""
    return do._secours(dm._chemin(a.secours))[1] if a.secours else vues.controleur(a.identite, zone).cert_pem


def _signataire(a: argparse.Namespace, zone: str) -> tuple[Signataire, Path]:
    if a.secours:
        dossier = dm._chemin(a.secours)
        return do._signataire(dossier), dossier
    return vues.controleur(a.identite, zone), dm._chemin(a.identite)


def _groupe(a: argparse.Namespace, signataire: Signataire) -> tuple[str, str | None]:
    """(groupe, ``controleur_groupe``)."""
    membre = lire_cn(signataire.cn)
    groupe = a.groupe or (l.separer_numero(membre.nom)[0] if membre.type is Type.SOUSCONTROLEUR else PRINCIPAL)
    if groupe == PRINCIPAL:
        return groupe, None
    if not a.genre:
        raise ErreurFederation("champ_invalide", f"--genre : quel agent dirige {groupe} ? (claude, codex…) L'appareil doit savoir à qui écrire")
    return groupe, inv.controleur_groupe(f"{a.genre}@{groupe}", "--genre et --groupe")


def _note(dossier: Path, public: str) -> Path:
    return dossier / NOTES / f"{public}.json"


def _code_neuf(dossier: Path) -> str:
    while _note(dossier, (code := inv.nouveau_code())[:4]).exists():
        pass
    return code


def _qr(texte: str) -> Any:
    """``None`` sans ``segno`` : l'adresse et le code suffisent."""
    try:
        import segno
    except ImportError:
        return None
    return segno.make(texte, error="m", micro=False)


def dessiner(qr: Any) -> str:
    """Noir sur blanc quel que soit le terminal, deux lignes de points par ligne de texte."""
    points = [[bool(p) for p in ligne] for ligne in qr.matrix_iter(border=4)]
    points += [[False] * len(points[0])] * (len(points) % 2)
    bloc = {(0, 0): " ", (1, 0): "▀", (0, 1): "▄", (1, 1): "█"}
    return "\n".join("\033[30;107m" + "".join(bloc[h, b] for h, b in zip(haut, bas)) + "\033[0m" for haut, bas in zip(points[::2], points[1::2]))


def _texte(a: argparse.Namespace, code: str, lien: str, machine: str, fin: datetime) -> str:
    return (f"Pour {machine}, une seule fois, avant le {fin:%Y-%m-%d à %H:%M} UTC :\n"
            f"   adresse : {a.serveur}\n   code    : {inv.afficher_code(code)}\n   lien    : {lien}")


def _inviter(a: argparse.Namespace) -> None:
    vers = dm._chemin(a.vers) if a.vers else None
    if vers is None:
        ad.exiger_terminal()                       # sans personne devant, le code finirait dans un journal
    else:
        ad.exiger_neufs([vers, vers.with_name(vers.name + ".svg")])
    if not DUREE_MIN_S <= a.minutes * 60 <= DUREE_MAX_S:
        raise ErreurFederation("champ_invalide", "--minutes : de 5 à 10080 (7 jours)")
    l.libelle(80, vide=True)(a.proprietaire, "--proprietaire")
    inv.creer_lien(a.serveur, inv.nouveau_code(), page=a.page)                       # jugés avant de signer quoi que ce soit
    dossier, maintenant = dm._chemin(a.dossier), maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    organisation = vues.organisation_de(confiance, a.zone)
    signataire, identite = _signataire(a, a.zone)
    confiance.verifier(signataire.cert_pem, organisation, maintenant)
    groupe, chef = _groupe(a, signataire)
    if groupe == PRINCIPAL and not a.machine:
        raise ErreurFederation("champ_invalide", "--machine : nom à donner à cet appareil, neutre et jamais celui d'une personne")
    texte = ca.reduire(do.lire_fichier(dossier / "confiance.json", MAX_CONFIANCE), a.zone)
    for _ in range(ESSAIS):
        try:
            code, r, fin = _demander(a, identite, signataire, organisation, groupe, chef, texte, confiance)
            break
        except ErreurFederation as refus:
            if refus.code != "code_deja_pris":
                raise
    else:
        raise ErreurFederation("code_deja_pris", "trop d'invitations en cours ; recommencer plus tard")
    lien = inv.creer_lien(a.serveur, code, r["ac"], a.page)
    qr, dit = _qr(lien), _texte(a, code, lien, r["machine"], fin)
    print(f"Invité : {r['machine']} ({_GENRES[a.type]}, groupe {groupe}, zone {a.zone}){f', {a.proprietaire}' if a.proprietaire else ''}\n"
          f"   par {organisation}/{signataire.cn}, jusqu'au {fin:%Y-%m-%d à %H:%M} UTC. Pour l'annuler : annuler-invitation {code[:4]}")
    if vers:
        fichiers = {vers: dit + "\n"}
        if qr:
            image = io.BytesIO()
            qr.save(image, kind="svg", scale=8, border=4)
            fichiers[vers.with_name(vers.name + ".svg")] = image.getvalue().decode("utf-8")
        dm.ecrire_tous(fichiers)
        print(f"{' et '.join(map(str, fichiers))} : à remettre à cette personne seulement, puis à détruire. Qui lit ce code avant elle s'inscrit à sa place.")
    else:
        _montrer(qr, dit)
    if a.type == "telephone":
        print(f"Une fois inscrit, il reste à l'ajouter aux membres de la passerelle (« configuration ») : {organisation}/telephone-{r['machine']}\n"
              f"et, pour qu'il puisse donner des ordres, à retenir sa clé avant 7 jours : retenir {a.zone} {code[:4]} --voir")


def _montrer(qr: Any, dit: str) -> None:
    if gardiens := [nom for variable, nom in ad.GARDENT_L_ECRAN.items() if os.environ.get(variable)]:
        print(f"ATTENTION : {' et '.join(gardiens)} garde ce qui s'affiche, donc ce code.")
    print(f"\n{dessiner(qr)}\n" if qr else "\n(Pas de QR : le module « segno » n'est pas installé. L'adresse et le code suffisent.)\n")
    print(f"{dit}\nCe code est un secret : le montrer à cette personne seulement. Qui le lit avant elle s'inscrit à sa place.")
    input("Quand l'appareil est inscrit, appuyez sur Entrée : l'écran s'efface. ")
    print(ad.EFFACER, end="", flush=True)


def _demander(a: argparse.Namespace, identite: Path, signataire: Signataire, organisation: str, groupe: str, chef: str | None, texte: str,
              confiance: Confiance) -> tuple[str, dict[str, Any], datetime]:
    """Un code, une demande. La note s'écrit avant l'envoi : une panne laisse au pire une note de trop, jamais un appareil dont les clés ne se jugeraient plus."""
    code, maintenant = _code_neuf(identite), maintenant_utc()
    (public, cle), cle_temoin, duree = inv.deriver_cle(code), inv.deriver_temoin(code), a.minutes * 60
    demande = signer_demande(l.ecrire_json({
        "v": 1, "id": f"invitation-{os.urandom(12).hex()}", "zone": a.zone, "type": a.type, "groupe": groupe, "identifiant": a.machine, "proprietaire": a.proprietaire,
        "emis": l.ecrire_date(maintenant), "duree_s": duree, "invitation": public, "cle": base64.b64encode(cle).decode("ascii"), "controleur_groupe": chef,
        "confiance": texte, "sceau": ca.sceller(cle_temoin, organisation, chef, texte)}), signataire)
    note = _note(identite, public)
    note.parent.mkdir(mode=0o700, exist_ok=True)
    contenu = {
        "v": 1, "invitation": public, "cle_temoin": base64.b64encode(cle_temoin).decode("ascii"), "organisation": organisation, "zone": a.zone, "type": a.type, "groupe": groupe,
        "identifiant": a.machine, "proprietaire": a.proprietaire, "fin": l.ecrire_date(maintenant + timedelta(seconds=duree)), "service": a.par or a.serveur}
    dm.ecrire_tous({note: l.ecrire_json(contenu)})
    try:
        r = envoyer(a.par or a.serveur, "/v1/invitation/creer", demande, confiance.pem_des_appareils(organisation))
    except SansReponse as exc:
        raise ErreurFederation("sans_reponse", f"la demande est partie, mais pas de réponse : l'invitation existe peut-être. L'annuler : annuler-invitation {public}, puis recommencer") from exc
    except ErreurFederation:
        note.unlink()                              # rien n'existe sous ce code
        raise
    c = l.lire_champs(r, {"machine": l.machine, "expire": l.date_utc, "ac": l.empreinte_sha256}, "réponse")
    if confiance.ancre_des_appareils(organisation, c["ac"]) is not True or a.machine and l.separer_numero(c["machine"])[0] != a.machine:
        raise ErreurFederation("reponse_invalide", f"le service annonce une autre machine ou une autre autorité que prévu. Ne pas donner de code ; annuler-invitation {public}, et vérifier la passerelle")
    ad.remplacer(note, l.ecrire_json({**contenu, "machine": c["machine"]}))
    return code, c, c["expire"]


def _annuler(a: argparse.Namespace) -> None:
    inv.identifiant_public(a.invitation, "invitation")      # jamais le code entier, qui resterait dans l'historique du terminal
    chemin = _note(dm._chemin(a.secours or a.identite), a.invitation)
    if not chemin.exists():
        raise ErreurFederation("invitation_inconnue", f"{chemin} : aucune invitation de ce nom faite d'ici")
    n = l.lire_objet(do.lire_fichier(chemin), do.MAX_REGLAGES)
    confiance = vues.confiance_du_dossier(dm._chemin(a.dossier), maintenant_utc())
    signataire, _ = _signataire(a, n["zone"])
    demande = signer_annulation(l.ecrire_json({"v": 1, "zone": n["zone"], "invitation": a.invitation, "emis": l.ecrire_date(maintenant_utc())}), signataire)
    try:
        r = envoyer(a.par or n["service"], "/v1/invitation/annuler", demande, confiance.pem_des_appareils(n["organisation"]))
    except SansReponse as exc:
        raise ErreurFederation("sans_reponse", "pas de réponse : recommencer, la même demande est sans danger") from exc
    c = l.lire_champs(r, {"etat": l.chaine(16), "machine": l.machine}, "réponse")
    if c["etat"] == "utilisee":
        print(f"Trop tard : {c['machine']} s'est déjà inscrit avec ce code. Si ce n'est pas le bon appareil, le bloquer tout de suite : bloquer {n['zone']} {c['machine']}")
        a.code = 1
        return
    chemin.unlink()                                # une réponse gardée puis rendue plus tard ne sera donc jamais crue
    print(f"Invitation {a.invitation} annulée : plus personne n'entre avec ce code. Le nom {c['machine']} est libre.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    def communs(c: argparse.ArgumentParser) -> None:
        c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
        qui = c.add_mutually_exclusive_group(required=True)
        qui.add_argument("--identite", type=Path, help="dossier d'identité du contrôleur, ou du sous-contrôleur pour son groupe")
        qui.add_argument("--secours", type=Path, help="dossier d'un secours, si le contrôleur est perdu")
        c.add_argument("--par", metavar="https://HOTE:PORT", help="joindre le service par cette adresse, par exemple celle du réseau local ; elle doit être dans son certificat")

    c = commandes.add_parser("inviter", help="invite un téléphone ou un agent : montre l'adresse, le code et le QR")
    c.add_argument("zone")
    c.add_argument("--type", choices=tuple(_GENRES), default="telephone")
    c.add_argument("--machine", type=lambda x: l.machine_origine(x, "--machine"), help="nom neutre à donner à l'appareil ; pour un sous-contrôleur, sans lui, le premier libre de sa liste")
    c.add_argument("--serveur", required=True, metavar="https://HOTE:PORT", help="adresse du service d'inscription, telle que l'appareil la joindra")
    c.add_argument("--groupe", help="sous-contrôleur qui dirigera l'appareil (sans lui, le contrôleur principal)")
    c.add_argument("--genre", help="agent qui tient ce sous-contrôleur : claude, codex…")
    c.add_argument("--minutes", type=int, default=MINUTES, help=f"durée de l'invitation (au départ {MINUTES})")
    c.add_argument("--proprietaire", default="", help="libellé, « téléphone de … », gardé seulement par l'organisation")
    c.add_argument("--page", metavar="https://SITE", help="site de confiance qui accueille le lien, jamais la passerelle")
    c.add_argument("--vers", type=Path, metavar="FICHIER", help="écrit le code dans un fichier neuf au lieu de l'afficher (obligatoire sans terminal)")
    communs(c)
    c.set_defaults(faire=lambda a: faire(_inviter, a))
    c = commandes.add_parser("annuler-invitation", help="ferme une invitation qui n'a pas encore servi")
    c.add_argument("invitation", help="les 4 premiers caractères du code")
    communs(c)
    c.set_defaults(faire=lambda a: faire(_annuler, a))
