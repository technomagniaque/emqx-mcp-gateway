"""``retenir`` : le contrôleur juge lui-même ce qu'a envoyé l'appareil invité, puis inscrit sa clé d'ordres (contrat § 3, § 7 et § 15). Avant cela, un téléphone parle, mais ne donne aucun ordre.

``--voir`` redemande la réponse au service et la juge avec la note de l'invitation, sans rien croire de la passerelle.
``--confirmer`` se fait par une personne, au terminal : cette clé prouve ensuite qu'un humain commande, donc un programme ne doit pas l'inscrire seul."""
from __future__ import annotations

import argparse
import base64
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography import x509

from ..federation import administration as ad
from ..federation import cles_ordres as co
from ..federation import documents as do
from ..federation import invitation as inv
from ..federation import lecture as l
from ..federation import vues
from ..federation.bloquer import faire
from ..federation.certificats import courte
from ..federation.confiance import Confiance
from ..federation.erreurs import ErreurFederation
from ..federation.membres import PRINCIPAL, Type
from ..federation.rejeu import Rejeu
from ..federation.reseau import maintenant_utc
from . import attestation as aa
from . import google as go
from .inviter import MAX_NOTE, SansReponse, _groupe_de, _identite, _note, _signataire, envoyer
from .preparation import MAX_RACINES_PEM, applications
from .service import MAX_REQUETE, signer_recuperation
from .temoin import Attendue, verifier_inscription

_NOTE = {"v": l.version_1, "invitation": inv.identifiant_public, "cle_temoin": l.base64_strict(32, exact=32), "organisation": l.identifiant, "zone": l.identifiant,
         "type": l.chaine(16), "groupe": l.machine_origine, "identifiant": l.facultatif(l.machine_origine), "fin": l.date_utc, "service": inv.valider_serveur,
         "proprietaire": l.chaine(80, vide=True), "machine": l.facultatif(l.machine), "retenue": l.facultatif(l.empreinte_sha256)}


@dataclass(frozen=True)
class Signes:
    """Ce que disent les versions signées de ce dossier, pour un groupe."""

    version: int = 0
    corps: str | None = None
    revoquees: tuple[int, ...] = ()
    manquent: int = 0
    mandat: int = 1

    @property
    def cles(self) -> dict[str, dict[str, str]]:
        return l.lire_objet(self.corps, co.MAX_CLES_ORDRES)["cles"] if self.corps else {}


def _fichier(groupe: str | None, version: int | str) -> str:
    return f"cles_ordres-{groupe}-{version}.json" if groupe else f"cles_ordres-{version}.json"


def signes(dossier: Path, zone: str, organisation: str, groupe: str | None, confiance: Confiance, maintenant: datetime) -> Signes:
    forme = re.compile(re.escape(_fichier(groupe, "@")).replace("@", r"([1-9]\d{0,9})"))
    trouves = {int(m[1]): p for p in (dossier / "documents").glob("cles_ordres-*.json") if (m := forme.fullmatch(p.name))}
    corps, revoquees, mandat, admis = None, list[int](), 1, vues.admission(dossier, maintenant)
    for version, chemin in sorted(trouves.items()):
        brut = do.lire_fichier(chemin, vues.taille(co.MAX_CLES_ORDRES))
        emis = min(maintenant, co.lire_cles_ordres(brut).emis)
        k, revoquee = vues.relire(lambda c, brut=brut, emis=emis: co.verifier_cles_ordres(brut, c, emis), confiance, lambda brut=brut: admis(brut))
        if (k.organisation, k.zone, k.groupe, k.version) != (organisation, zone, groupe, version):
            raise ErreurFederation("document_deplace", f"{chemin} : c'est la version {k.version} de {k.organisation}, zone {k.zone}, groupe {k.groupe or PRINCIPAL}")
        if revoquee or vues.du_voleur(brut, confiance):
            revoquees.append(version)
        corps, mandat = do.corps_de(brut), k.mandat
    return Signes(max(trouves, default=0), corps, tuple(revoquees), max(trouves, default=0) - len(trouves),
                  vues.mandat(dossier, confiance, organisation, zone, mandat, maintenant) if groupe is None else mandat)


@dataclass(frozen=True)
class _Ici:
    dossier: Path
    identite: Path
    confiance: Confiance
    organisation: str
    groupe: str | None
    deja: Signes
    maintenant: datetime


def _lire(a: argparse.Namespace) -> _Ici:
    dossier, maintenant = a.dossier.expanduser().absolute(), maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    organisation, identite = vues.organisation_de(confiance, a.zone), _identite(a)
    groupe = _groupe_de(a, a.zone)
    return _Ici(dossier, identite, confiance, organisation, groupe, signes(dossier, a.zone, organisation, groupe, confiance, maintenant), maintenant)


def _notes(identite: Path) -> dict[Path, dict[str, Any]]:
    return {p: _lire_note(p) for p in sorted(_note(identite, "x").parent.glob("*.json"))}


def _differences(avant: dict[str, dict[str, str]], apres: dict[str, dict[str, str]], notes: dict[Path, dict[str, Any]]) -> list[str]:
    """Machine, propriétaire et empreinte courte de tout ce qui change ; l'application montre la même empreinte."""
    a_qui = {n["retenue"]: n["proprietaire"] for n in notes.values() if n["retenue"]}
    lignes = [f"OUBLIÉE {m} : ses ordres seront refusés ; ses messages passent encore (« bloquer » l'arrête tout à fait)" for m in sorted(avant.keys() - apres.keys())]
    for m, c in sorted(apres.items()):
        vieille = avant.get(m)
        if vieille and vieille["cle"] == c["cle"]:
            continue
        lignes.append(f"{'REMPLACÉE' if vieille else 'RETENUE'} {m}, {a_qui.get(c['cle']) or 'propriétaire non précisé'} : clé d'ordres {_courte(c)}"
                      + (f"\n      avant : {_courte(vieille)}, depuis le {vieille['depuis']}" if vieille else ""))
    return lignes


def _courte(cle: dict[str, str]) -> str:
    return courte(bytes.fromhex(cle["cle"]))


def _dire(ici: _Ici, zone: str, cles: dict[str, dict[str, str]], lignes: list[str]) -> None:
    print(f"Clés d'ordres de {zone}, groupe {ici.groupe or PRINCIPAL}, version {ici.deja.version + 1}. Ce qui change :\n   " + "\n   ".join(lignes or ["rien"]))
    vues.dire_a_relire(ici.deja.revoquees, bool(ici.deja.revoquees), [f"{m} : {_courte(c)}, depuis le {c['depuis']}" for m, c in sorted(cles.items())])
    if ici.deja.manquent:
        print(f"ATTENTION : il manque {ici.deja.manquent} version(s) signée(s) dans {ici.dossier / 'documents'}. Ce qui change est compté depuis la dernière d'ici.")


def _lire_note(chemin: Path) -> dict[str, Any]:
    if not chemin.exists():
        raise ErreurFederation("invitation_inconnue", f"{chemin} : aucune invitation de ce nom faite d'ici, ou déjà finie")
    return l.lire_champs({"retenue": None, "machine": None, **l.lire_objet(do.lire_fichier(chemin), MAX_NOTE)}, _NOTE, str(chemin))


def _google(a: argparse.Namespace) -> Any:
    if a.racines is None or not a.application:
        raise ErreurFederation("champ_invalide", "un téléphone demande --racines et --application : ce poste juge lui-même l'attestation, sans croire la passerelle")
    try:
        racines = x509.load_pem_x509_certificates(do.lire_fichier(a.racines.expanduser(), MAX_RACINES_PEM).encode())
        politique = aa.Politique({nom: frozenset(e) for nom, e in applications(a.application).items()}, frozenset(aa.NOMS_NIVEAUX))
    except ValueError as exc:
        raise ErreurFederation("champ_invalide", f"--racines ou --application : {exc}") from exc
    try:
        brut = do.lire_fichier(a.liste_google.expanduser(), go.MAX_LISTE) if a.liste_google else go.telecharger()
    except OSError as exc:
        raise ErreurFederation("service_injoignable", f"{go.ADRESSE} : liste des téléphones douteux non lue ({exc}). La télécharger ailleurs, puis --liste-google <fichier>") from exc
    liste = go._exiger_liste(l.lire_objet(brut, go.MAX_LISTE))
    return politique, lambda: (racines, liste)


def _juger(a: argparse.Namespace, ici: _Ici, public: str, google: Any, vue: Rejeu) -> tuple[str, str | None]:
    """(machine, empreinte de sa clé d'ordres). ``None`` pour un agent : il n'en a pas."""
    chemin = _note(ici.identite, public)
    n = _lire_note(chemin)
    if (n["zone"], n["groupe"]) != (a.zone, ici.groupe or PRINCIPAL):
        raise ErreurFederation("document_deplace", f"{public} : invitation de la zone {n['zone']}, groupe {n['groupe']}")
    if n["machine"] is None:
        raise ErreurFederation("sans_reponse", f"{public} : la réponse du service s'était perdue. annuler-invitation {public}, puis inviter de nouveau")
    demande = signer_recuperation(l.ecrire_json({"v": 1, "zone": a.zone, "invitation": public, "emis": l.ecrire_date(ici.maintenant)}), _signataire(a, a.zone)[0])
    try:
        r = envoyer(a.par or n["service"], "/v1/invitation/recuperer", demande, ici.confiance.pem_des_appareils(ici.organisation))
    except SansReponse as exc:
        raise ErreurFederation("sans_reponse", "pas de réponse du service : recommencer, cette demande est sans danger") from exc
    c = l.lire_champs(r, {"corps": l.chaine(MAX_REQUETE), "temoin": l.base64_strict(32, exact=32)}, "réponse")
    type_ = Type(n["type"])
    attendue = Attendue(public, n["cle_temoin"], ici.organisation, a.zone, type_, n["groupe"], n["identifiant"], n["fin"])
    politique, liste = google if type_ is Type.TELEPHONE else (None, lambda: ([], {}))
    try:
        cles = verifier_inscription(c["corps"], c["temoin"], n["machine"], attendue, attributions=vue.etat.attributions(vue.confiance, ici.maintenant),
                                    identifiants=vue.etat.identifiants(vue.confiance, ici.maintenant), connues=ici.deja.cles, politique=politique, google=liste, maintenant=ici.maintenant)
    except ErreurFederation as exc:
        if exc.code == "temoin_invalide":
            raise ErreurFederation(exc.code, f"ALERTE, {n['machine']} : ces clés ne viennent pas de l'appareil qui a reçu le code. La passerelle ment, ou quelqu'un a changé la réponse. Bloquer ce "
                                             f"nom (bloquer {a.zone} {n['machine']}) et vérifier la passerelle") from exc
        raise ErreurFederation(exc.code, f"{public}, {n['machine']} : {exc.message}") from exc
    cle = cles.get("ordres")
    if cle:
        ad.remplacer(chemin, l.ecrire_json({**l.lire_objet(do.lire_fichier(chemin), MAX_NOTE), "retenue": cle}))
    else:
        chemin.unlink()                                # une seule inscription par invitation : la première juste
    return n["machine"], cle


def _voir(a: argparse.Namespace) -> None:
    if not a.invitations and not a.oublier:
        raise ErreurFederation("champ_invalide", "--voir demande au moins une invitation (les 4 premiers caractères de son code), ou --oublier")
    ici = _lire(a)
    cles = dict(ici.deja.cles)
    for nom in a.oublier:
        if cles.pop(nom, None) is None:
            raise ErreurFederation("identifiant_inconnu", f"--oublier {nom} : aucune clé retenue sous ce nom exact")
    types = {public: _lire_note(_note(ici.identite, inv.identifiant_public(public, "invitation")))["type"] for public in dict.fromkeys(a.invitations)}
    google = _google(a) if Type.TELEPHONE.value in types.values() else None
    vue = Rejeu([ici.dossier], ici.maintenant, tolerant=True)
    try:
        jugees = [_juger(a, ici, public, google, vue) for public in types]
    finally:
        vue.fermer()
    for machine, cle in jugees:
        if cle is None:
            print(f"{machine} : c'est bien l'agent invité. Il n'a pas de clé d'ordres : rien à retenir.")
            continue
        if machine not in cles or cles[machine]["cle"] != cle:
            cles[machine] = {"cle": cle, "depuis": l.ecrire_date(ici.maintenant)}
    lignes = _differences(ici.deja.cles, cles, _notes(ici.identite))
    if not lignes and not ici.deja.revoquees:
        if all(cle is None for _, cle in jugees):
            return
        raise ErreurFederation("rien_a_changer", "ces clés sont déjà dans la dernière version signée")
    corps = l.ecrire_json({"v": 1, "organisation": ici.organisation, "zone": a.zone, "groupe": ici.groupe, "mandat": ici.deja.mandat, "version": ici.deja.version + 1,
                           "emis": l.ecrire_date(ici.maintenant), "cles": cles})
    co._lire_corps(corps)
    vues.ecrire(ici.dossier, _fichier(ici.groupe, "a-voir"), vues.base(ici.deja.corps, ici.deja.revoquees), corps)
    _dire(ici, a.zone, cles, lignes)
    print("Signer donne à ces téléphones le droit de donner des ordres au nom d'une personne, dans les limites des droits de la zone.\n"
          f"Une personne le fait, au terminal, le téléphone sous les yeux. Empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def _confirmer(a: argparse.Namespace) -> None:
    if a.invitations or a.oublier:
        raise ErreurFederation("champ_invalide", "--confirmer signe ce que --voir a montré : ni invitation, ni --oublier")
    ad.exiger_terminal()
    ici = _lire(a)
    base, corps = vues.lire_montree(ici.dossier / "a-confirmer" / _fichier(ici.groupe, "a-voir"), co.MAX_CLES_ORDRES, a.confirmer)
    k = co._lire_corps(corps)
    vues.exiger_a_jour(base, vues.base(ici.deja.corps, ici.deja.revoquees), k.emis, ici.maintenant)
    if (k.organisation, k.zone, k.groupe) != (ici.organisation, a.zone, ici.groupe):
        raise ErreurFederation("document_deplace", "cette vue est celle d'une autre zone ou d'un autre groupe")
    cles, notes = l.lire_objet(corps, co.MAX_CLES_ORDRES)["cles"], _notes(ici.identite)
    _dire(ici, a.zone, cles, _differences(ici.deja.cles, cles, notes))
    do.demander_oui("Comparez chaque empreinte avec celle que montre l'application de ce téléphone, et vérifiez que c'est bien son propriétaire qui le tient.")
    signe = co.signer_cles_ordres(corps, _signataire(a, a.zone)[0])
    co.verifier_cles_ordres(signe, ici.confiance, ici.maintenant)
    chemin = vues.ranger(ici.dossier, _fichier(ici.groupe, k.version), signe)
    for note, n in notes.items():
        if n["retenue"] and k.cles.get(n["machine"]) == n["retenue"]:
            note.unlink()                              # finie : une réponse rendue plus tard ne changera plus cette clé
    print(f"{chemin} : signé, sans effet d'ici là : à déposer dans la zone (« deposer »), et chez les partenaires qui reçoivent des ordres de ces téléphones.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("retenir", help="juge un appareil inscrit et retient sa clé d'ordres : --voir, puis --confirmer")
    c.add_argument("zone")
    c.add_argument("invitations", nargs="*", help="les 4 premiers caractères du code de chaque invitation")
    c.add_argument("--dossier", type=Path, required=True, help="dossier de la zone, avec confiance.json")
    qui = c.add_mutually_exclusive_group(required=True)
    qui.add_argument("--identite", type=Path, help="dossier d'identité qui a fait l'invitation")
    qui.add_argument("--secours", type=Path, help="dossier du secours qui a fait l'invitation")
    c.add_argument("--par", metavar="https://HOTE:PORT", help="joindre le service par cette adresse ; elle doit être dans son certificat")
    c.add_argument("--application", action="append", default=[], metavar="PAQUET=EMPREINTE", help="application Android admise, comme pour « preparer inscription »")
    c.add_argument("--racines", type=Path, help="racines d'attestation publiées par Google (PEM)")
    c.add_argument("--liste-google", type=Path, help=f"copie de {go.ADRESSE}, si ce poste n'y a pas accès")
    c.add_argument("--oublier", action="append", default=[], metavar="TELEPHONE", help="retire la clé retenue de ce nom exact")
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")
    c.set_defaults(faire=lambda a: faire(_voir if a.voir else _confirmer, a))
