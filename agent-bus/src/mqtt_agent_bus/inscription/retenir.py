"""``retenir`` : le contrôleur juge lui-même ce qu'a envoyé l'appareil invité, puis inscrit sa clé d'ordres (contrat § 3, § 7 et § 15). Avant cela, un téléphone parle, mais ne donne aucun ordre.

``--voir`` redemande la réponse au service et la juge avec la note de l'invitation, sans rien croire de la passerelle.
Chaque clé attend l'accord d'un administrateur de la zone (``accorder``, puis ``--voir --accord``) : sans lui, aucune passerelle ne la compte.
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
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..federation import administration as ad
from ..federation import cles_ordres as co
from ..federation import documents as do
from ..federation import lancement as fl
from ..federation import invitation as inv
from ..federation import lecture as l
from ..federation import sortie_etat as se
from ..federation import vues
from ..federation.bloquer import faire
from ..federation.certificats import courte, lire_certificat
from ..federation.confiance import Confiance
from ..federation.demandes import ecrire_tous
from ..federation.erreurs import ErreurFederation
from ..federation.membres import PRINCIPAL, Type
from ..federation.preuves import empreinte_cle, empreinte_texte, preuve
from ..federation.rejeu import Rejeu
from ..federation.reseau import maintenant_utc
from . import attestation as aa
from . import google as go
from .inviter import MAX_NOTE, SansReponse, _certificat, _groupe_de, _identite, _note, _signataire, envoyer
from .preparation import MAX_RACINES_PEM, applications
from .service import MAX_REQUETE, signer_recuperation
from .temoin import Attendue, verifier_inscription

A_ACCORDER = "cles-"                    # dans a-confirmer/
_DEMANDEE = fl._objet({"machine": l.machine, "cle": l.empreinte_sha256, "proprietaire": l.libelle(80, vide=True)})
_NOTE = {"v": l.version_1, "invitation": inv.identifiant_public, "cle_temoin": l.base64_strict(32, exact=32), "organisation": l.identifiant, "zone": l.identifiant,
         "type": l.chaine(16), "groupe": l.machine_origine, "identifiant": l.facultatif(l.machine_origine), "fin": l.date_utc, "service": inv.valider_serveur,
         "proprietaire": l.libelle(80, vide=True), "machine": l.facultatif(l.machine), "retenue": l.facultatif(l.empreinte_sha256)}


@dataclass(frozen=True)
class Signes:
    """Ce que disent les versions signées de ce dossier, pour un groupe."""

    version: int = 0
    corps: str | None = None
    revoquees: tuple[int, ...] = ()
    manquent: int = 0
    mandat: int = 1

    @property
    def cles(self) -> dict[str, dict[str, Any]]:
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


def _differences(avant: dict[str, dict[str, Any]], apres: dict[str, dict[str, Any]], notes: dict[Path, dict[str, Any]]) -> list[str]:
    """Machine, propriétaire et empreinte courte de tout ce qui change ; l'application montre la même empreinte."""
    a_qui = {n["retenue"]: n["proprietaire"] for n in notes.values() if n["retenue"]}
    lignes = [f"OUBLIÉE {m} : ses ordres seront refusés ; ses messages passent encore (« bloquer » l'arrête tout à fait)" for m in sorted(avant.keys() - apres.keys())]
    for m, c in sorted(apres.items()):
        vieille = avant.get(m)
        if vieille and vieille["cle"] == c["cle"]:
            if vieille["accords"] != c["accords"]:
                lignes.append(f"ACCORD AJOUTÉ {m} : même clé, {_courte(c)}")
            continue
        lignes.append(f"{'REMPLACÉE' if vieille else 'RETENUE'} {m} : clé d'ordres {_courte(c)}"
                      + (f"\n      avant : {_courte(vieille)}, depuis le {vieille['depuis']}" if vieille else "")
                      + f"\n      propriétaire noté à l'invitation : « {a_qui.get(c['cle']) or 'aucun'} »")
    return lignes


def _courte(cle: dict[str, str]) -> str:
    return courte(bytes.fromhex(cle["cle"]))


def _sans_accord(ici: _Ici, zone: str, cles: dict[str, Any], vue: Rejeu, moi: str) -> list[str]:
    """Clés qui ne compteraient pas, jugées comme par une passerelle avec les réglages de ce dossier. ``moi`` : clé de qui signera, dont l'accord ne vaut rien."""
    juge, morts = vue.etat.identifiants(vue.confiance, ici.maintenant), vue.etat.accords_morts(vue.confiance, ici.maintenant)
    return [m for m, c in sorted(cles.items()) if not any(
        a.empreinte not in morts and a.cle != moi and juge.admise(ici.organisation, zone, a) for a in (co._accord(x, "accord")[1] for x in c["accords"]))]


def _reprendre(ici: _Ici, zone: str, fichiers: list[Path], cles: dict[str, Any]) -> None:
    """Ajoute chaque accord rendu à sa clé : déjà dans le document, ou jugée ici par une invitation."""
    jugees = {(n["machine"], n["retenue"]) for n in _notes(ici.identite).values() if n["retenue"]}
    for f in fichiers:
        lu = l.lire_champs(l.lire_objet(do.lire_fichier(f.expanduser(), co.MAX_CLES_ORDRES), co.MAX_CLES_ORDRES), {"accords": l.liste(l.quelconque, co.MAX_TELEPHONES)}, str(f))
        for signe in lu["accords"]:
            t, _ = co._accord(signe, "accord")
            if (t["organisation"], t["zone"], t["groupe"]) != (ici.organisation, zone, ici.groupe):
                raise ErreurFederation("document_deplace", f"{f} : accord donné pour une autre zone ou un autre groupe")
            m, cle = t["machine"], t["cle"]
            if m not in cles or cles[m]["cle"] != cle:
                if (m, cle) not in jugees:
                    raise ErreurFederation("accord_sans_cle", f"{f} : la clé accordée à {m} n'a été reconnue ici par aucune invitation")
                cles[m] = {"cle": cle, "depuis": l.ecrire_date(ici.maintenant), "accords": []}
            if signe not in cles[m]["accords"]:
                cles[m] = {**cles[m], "accords": [*cles[m]["accords"], signe][-co.MAX_ACCORDS:]}


def _demander_accord(ici: _Ici, zone: str, attendent: dict[str, str], *, afficher: bool = True) -> Path:
    a_qui = {n["retenue"]: n["proprietaire"] for n in _notes(ici.identite).values() if n["retenue"]}
    demande = l.ecrire_json({"v": 1, "organisation": ici.organisation, "zone": zone, "groupe": ici.groupe,
                             "cles": [{"machine": m, "cle": cle, "proprietaire": a_qui.get(cle, "")} for m, cle in sorted(attendent.items())]})
    chemin = ici.dossier / "a-confirmer" / f"{A_ACCORDER}{vues.sha(demande)[:16]}.json"
    chemin.parent.mkdir(mode=0o700, exist_ok=True)
    if not chemin.exists():
        ecrire_tous({chemin: demande})
    if afficher:
        print("Attendent l'accord d'un administrateur, sans effet d'ici là :\n   " + "\n   ".join(f"{m} : clé d'ordres {_courte({'cle': c})}" for m, c in sorted(attendent.items()))
              + f"\n1. accorder {chemin} --cle <clé de l'administrateur> --dossier <dossier de la zone>\n2. retenir {zone} --voir --accord <fichier rendu>")
    return chemin


def accorder_cles(chemin: Path, dossier: Path, cle: Path | None) -> None:
    """``accorder`` sur une demande de ``retenir``. Le terminal est déjà exigé."""
    if cle is None:
        raise ErreurFederation("champ_invalide", "une clé d'ordres demande la clé d'un administrateur (--cle)")
    maintenant = maintenant_utc()
    confiance = vues.confiance_du_dossier(dossier, maintenant)
    d = l.lire_champs(l.lire_objet(do.lire_fichier(chemin, co.MAX_CLES_ORDRES), co.MAX_CLES_ORDRES), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "groupe": l.facultatif(l.machine_origine), "cles": l.liste(_DEMANDEE, co.MAX_TELEPHONES)}, "demande")
    reglages = do.en_vigueur(dossier, d["zone"], confiance, maintenant)
    if vues.organisation_de(confiance, d["zone"]) != d["organisation"] or reglages is None or not d["cles"]:
        raise ErreurFederation("reglages_absents", f"{dossier} : pas de réglages en vigueur pour {d['zone']}, qui disent qui peut accorder")
    print(f"Ces téléphones pourront donner des ordres dans {d['zone']}, au nom de la personne qui les tient :\n   " + "\n   ".join(
        f"{c['machine']} : clé d'ordres {_courte(c)}\n      libellé écrit par le contrôleur, à ne pas croire sur parole : « {c['proprietaire'] or 'aucun'} »" for c in d["cles"]))
    do.demander_oui("Comparez chaque empreinte avec celle que montre l'application de ce téléphone, le téléphone sous les yeux ou de vive voix avec son propriétaire. Donner votre accord ?")
    ouverte = do.ouvrir_cle(cle.expanduser(), "Phrase de votre clé (rien ne s'affiche) : ")
    if empreinte_cle(ouverte.public_key()) not in do.comptent(reglages[0]):
        raise ErreurFederation("administrateur_inconnu", "cette clé n'est pas celle d'un administrateur de toute la zone, nommé dans les réglages en vigueur")
    textes = [co.ecrire_accord_cle(d["organisation"], d["zone"], d["groupe"], c["machine"], c["cle"], maintenant) for c in d["cles"]]
    sortie = chemin.with_name(f"accord-{empreinte_texte(''.join(textes))[:16]}.json")
    ecrire_tous({sortie: l.ecrire_json({"accords": [preuve(t, ouverte.public_key(), ouverte.sign(co.octets_accord_cle(t), ec.ECDSA(hashes.SHA256()))) for t in textes]})})
    print(f"{sortie} : à rendre au contrôleur, qui fait « retenir {d['zone']} --voir --accord {sortie} »")


def _dire(ici: _Ici, zone: str, cles: dict[str, dict[str, Any]], lignes: list[str]) -> None:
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


def _voir_dans(a: argparse.Namespace, avertissements: list[str] | None) -> None:
    if not a.invitations and not a.oublier and not a.accord:
        raise ErreurFederation("champ_invalide", "--voir demande au moins une invitation (les 4 premiers caractères de son code), --accord ou --oublier")
    ici = _lire(a)
    cles = dict(ici.deja.cles)
    for nom in a.oublier:
        if cles.pop(nom, None) is None:
            raise ErreurFederation("identifiant_inconnu", f"--oublier {nom} : aucune clé retenue sous ce nom exact")
    types = {public: _lire_note(_note(ici.identite, inv.identifiant_public(public, "invitation")))["type"] for public in dict.fromkeys(a.invitations)}
    google = _google(a) if Type.TELEPHONE.value in types.values() else None
    vue = Rejeu([ici.dossier], ici.maintenant, tolerant=True)
    agents_verifies: list[str] = []
    try:
        jugees = [_juger(a, ici, public, google, vue) for public in types]
        for machine, cle in jugees:
            if cle is None:
                msg = f"{machine} : c'est bien l'agent invité. Il n'a pas de clé d'ordres : rien à retenir."
                if avertissements is not None:
                    agents_verifies.append(msg)
                else:
                    print(msg)
        _reprendre(ici, a.zone, a.accord, cles)
        moi = empreinte_cle(lire_certificat(_certificat(a, a.zone)).public_key())
        muettes = _sans_accord(ici, a.zone, cles, vue, moi)
    finally:
        vue.fermer()
    attendent = {m: cles[m]["cle"] for m in muettes} | {m: cle for m, cle in jugees if cle and (m not in cles or cles[m]["cle"] != cle)}
    # Une clé neuve sans accord valable reste dehors ; une ancienne reste, sans effet : retirer un téléphone n'attend jamais personne.
    cles = {m: c for m, c in cles.items() if m not in muettes or ici.deja.cles.get(m, {}).get("cle") == c["cle"]}
    demande_chemin = _demander_accord(ici, a.zone, attendent, afficher=avertissements is None) if attendent else None
    demande_rel = f"a-confirmer/{demande_chemin.name}" if demande_chemin is not None else None
    if cles == ici.deja.cles and not ici.deja.revoquees and attendent:
        if avertissements is not None:
            differences = [*agents_verifies, *(f"ATTEND ACCORD {m} : clé d'ordres {_courte({'cle': c})}" for m, c in sorted(attendent.items()))]
            avertissements.append("Attendent l'accord d'un administrateur, sans effet d'ici là.")
            se.emettre_vue(
                "retenir",
                genre="demande",
                fichier=demande_rel,
                empreinte=None,
                differences=differences,
                avertissements=avertissements,
                peremption=None,
                accord_requis=True,
                demande_accord=demande_rel,
                caches=se.chemins_a_masquer(a),
            )
        return
    lignes = _differences(ici.deja.cles, cles, _notes(ici.identite))
    if cles == ici.deja.cles and not ici.deja.revoquees:
        if all(cle is None for _, cle in jugees):
            if avertissements is not None:
                se.emettre_vue(
                    "retenir",
                    genre="information",
                    fichier=None,
                    empreinte=None,
                    differences=agents_verifies,
                    avertissements=avertissements,
                    peremption=None,
                    accord_requis=False,
                    caches=se.chemins_a_masquer(a),
                )
            return
        raise ErreurFederation("rien_a_changer", "ces clés sont déjà dans la dernière version signée")
    corps = l.ecrire_json({"v": 1, "organisation": ici.organisation, "zone": a.zone, "groupe": ici.groupe, "mandat": ici.deja.mandat, "version": ici.deja.version + 1,
                           "emis": l.ecrire_date(ici.maintenant), "cles": cles})
    co._lire_corps(corps)
    nom_vue = _fichier(ici.groupe, "a-voir")
    vues.ecrire(ici.dossier, nom_vue, vues.base(ici.deja.corps, ici.deja.revoquees), corps)
    if avertissements is not None:
        vues.dire_a_relire(ici.deja.revoquees, bool(ici.deja.revoquees), [f"{m} : {_courte(c)}, depuis le {c['depuis']}" for m, c in sorted(cles.items())])
        if ici.deja.manquent:
            avertissements.append(f"ATTENTION : il manque {ici.deja.manquent} version(s) signée(s) dans documents/. Ce qui change est compté depuis la dernière d'ici.")
        if attendent:
            avertissements.append("Certaines clés attendent l'accord d'un administrateur, sans effet d'ici là.")
        avertissements.append("Signer donne à ces téléphones le droit de donner des ordres au nom d'une personne : une personne le fait au terminal, le téléphone sous les yeux.")
        se.emettre_vue(
            "retenir",
            genre="brouillon",
            fichier=f"a-confirmer/{nom_vue}",
            empreinte=vues.sha(corps),
            differences=[*agents_verifies, *lignes],
            avertissements=avertissements,
            peremption=l.ecrire_date(ici.maintenant + vues.VALABLE),
            accord_requis=bool(attendent),
            demande_accord=demande_rel,
            caches=se.chemins_a_masquer(a),
        )
        return
    _dire(ici, a.zone, cles, lignes)
    print("Signer donne à ces téléphones le droit de donner des ordres au nom d'une personne, dans les limites des droits de la zone.\n"
          f"Une personne le fait, au terminal, le téléphone sous les yeux. Empreinte de ce texte, pour le signer et rien d'autre :\n   --confirmer {vues.sha(corps)}")


def _voir(a: argparse.Namespace) -> None:
    if getattr(a, "etat", False):
        with se.collecter_avertissements() as avertissements:
            _voir_dans(a, avertissements)
    else:
        _voir_dans(a, None)


def _confirmer(a: argparse.Namespace) -> None:
    se.exiger_sans_etat_sur_confirmer(a)
    if a.invitations or a.oublier or a.accord:
        raise ErreurFederation("champ_invalide", "--confirmer signe ce que --voir a montré : ni invitation, ni --accord, ni --oublier")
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
    c.add_argument("--accord", type=Path, action="append", default=[], help="fichier rendu par « accorder »")
    c.add_argument("--oublier", action="append", default=[], metavar="TELEPHONE", help="retire la clé retenue de ce nom exact")
    quoi = c.add_mutually_exclusive_group(required=True)
    quoi.add_argument("--voir", action="store_true")
    quoi.add_argument("--confirmer", metavar="EMPREINTE")
    c.add_argument("--etat", action="store_true", help="avec --voir : une seule ligne de JSON sur la sortie standard")
    c.set_defaults(faire=lambda a: faire(_voir if a.voir else _confirmer, a))
