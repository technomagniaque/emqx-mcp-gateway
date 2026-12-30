"""Certificats de lien, au terminal : ``demander-lien`` sur la machine du membre, ``certifier-liens`` et ``revoquer-lien`` hors ligne, chez l'organisation de la passerelle,
``installer-lien`` de retour sur la machine (contrat § 2 et § 15).

    <identité>/liens/<lien>/<clé>/lien.cle                      clé, 0600, ne sort pas
    <identité>/liens/<lien>/<clé>/lien.crt, serveur-ac.crt      le certificat, et l'autorité qui prouve le serveur de la passerelle
    <identité>/liens/<lien>/actuel -> <clé>                     ce qui sert : les services nomment ``liens/<lien>/actuel/lien.crt``
    <identité>/liens-a-certifier/<lien>+<clé>.demande           seul dossier qui voyage, sans secret

``<lien>`` : ``<membre>+vers+<passerelle>``, chaque ``/`` remplacé par ``+``. ``<clé>`` : début de l'empreinte de la clé publique.

Renouveler, c'est redemander : la nouvelle clé se prépare à côté, l'ancienne sert jusqu'à ce que ``installer-lien`` bascule ``actuel`` d'un coup, et elle est gardée.

Le registre ``liens.json`` est dans les **deux** copies de l'organisation, écrit avant qu'un certificat soit rendu : une panne peut laisser un numéro inscrit pour rien, jamais un
certificat que personne ne pourrait révoquer."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..inscription.autorite import MAX_CSR, cle_de_csr
from . import administration as ad
from . import demandes as dm
from . import lecture as l
from . import liens as li
from .certificats import ILLISIBLE, MAX_CERT_PEM, controler_ac, empreinte_montree, lire_certificat, valide_a
from .confiance import Confiance
from .erreurs import ErreurFederation
from .membres import lire_cn
from .mosquitto import nom_de_service
from .reseau import maintenant_utc

LIENS, A_CERTIFIER, REGISTRE = "liens", "liens-a-certifier", ad.REGISTRE
AC_LIENS, AC_SERVEUR, REVOQUES = "liens.crt", "organisation.crt", "revoques.crl"
ACTUEL, LIEN, SERVEUR_AC = "actuel", "lien", "serveur-ac.crt"
MEMBRES_AC = "membres-ac.crt"                      # à côté du certificat de service : l'autorité que le Mosquitto de cette passerelle reconnaît
Demande = tuple[li.Lien | li.Service, ec.EllipticCurvePublicKey]


def nom_de_fichier(lien: li.Lien | li.Service) -> str:
    return f"{lien.membre}+vers+{lien.passerelle}".replace("/", "+")


def _nom_de_cle(cle: ec.EllipticCurvePublicKey) -> str:
    return dm._empreinte_cle(cle).hex()[:16]


def nom_du_voyage(lien: li.Lien | li.Service, cle: str) -> str:
    """Avec la clé : l'ancien certificat, resté sur la clé USB, ne se confond pas avec le nouveau."""
    return f"{nom_de_fichier(lien)}+{cle}"


def pourra(lien: li.Lien | li.Service) -> str:
    if isinstance(lien, li.Service):
        return f"fera fonctionner le serveur de {lien.passerelle} : il y voit passer le courrier de tous ses membres. À n'accepter que de la machine de cette passerelle"
    return f"entrera sur le serveur de {lien.passerelle}, pour y lire et y déposer son propre courrier, jamais celui d'un autre"


def _champ(lien: li.Lien | li.Service) -> x509.SubjectAlternativeName:
    return x509.SubjectAlternativeName([x509.UniformResourceIdentifier(lien.champ)])


def ecrire_demande(lien: li.Lien | li.Service, cle: ec.EllipticCurvePrivateKey) -> str:
    c = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, lien.cn)]))
    c = c.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False).add_extension(_champ(lien), critical=False)
    return c.sign(cle, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")


def lire_demande(texte: str) -> Demande:
    """Vient d'une autre machine, souvent d'une autre organisation : tout ce qui n'est pas prévu est refusé."""
    cle = cle_de_csr(texte)
    try:
        csr = x509.load_pem_x509_csr(texte.encode("ascii"))
        sujet, extensions = list(csr.subject), {type(e.value): e.value for e in csr.extensions}
        usages, champs = list(extensions.pop(x509.ExtendedKeyUsage, [])), list(extensions.pop(x509.SubjectAlternativeName, []))
    except ILLISIBLE as exc:
        raise ErreurFederation("demande_refusee", "demande de lien illisible") from exc
    if extensions or usages != [ExtendedKeyUsageOID.CLIENT_AUTH] or len(champs) != 1 or not isinstance(champs[0], x509.UniformResourceIdentifier):
        raise ErreurFederation("demande_refusee", "ce n'est pas une demande de lien, ou elle contient autre chose")
    lien = li.lire_champ(champs[0].value)
    if [(a.oid, a.value) for a in sujet] != [(NameOID.COMMON_NAME, lien.cn)]:
        raise ErreurFederation("demande_refusee", f"la demande dit être pour {lien.membre}, sous un autre nom")
    return lien, cle


def _membre_en_attente(dossier: Path) -> str:
    """CN d'un unique connecteur ou passerelle dont la demande attend encore dans ``a-certifier/``, prouvé par sa clé locale."""
    attente = dossier / dm.A_CERTIFIER
    demandes = dm._fichiers(attente, ".demande") if attente.is_dir() else []
    cns, complets = set[str](), set[str]()
    for p in demandes:
        identite, cle_demande = dm.lire_demande(dm._lire(p, MAX_CSR))
        try:
            lire_cn(identite.cn, li.MEMBRES)
        except ErreurFederation:
            continue
        if dm._der(dm._cle_locale(dossier, identite.nom)) != dm._der(cle_demande):
            raise ErreurFederation("cle_refusee", f"{identite.nom} : la demande ne correspond pas à la clé de ce dossier")
        cns.add(identite.cn)
        complets.add(identite.nom)
    if len(cns) != 1 or (cn := next(iter(cns))) not in complets:
        raise ErreurFederation(
            "fichier_illisible",
            f"{dossier} : il faut une seule demande en attente de connecteur ou de passerelle (trouvé : {', '.join(sorted(cns)) or 'aucune'})",
        )
    return cn


def _identite_pour_demande(dossier: Path, organisation: str | None = None) -> tuple[str, bool]:
    """(nom qualifié du membre, vrai si l'organisation vient d'une autorité installée)."""
    if organisation is not None:
        l.identifiant(organisation, "organisation")
    if os.path.lexists(dossier / dm.AC):
        inst = dm._organisation(lire_certificat(dm._lire(dossier / dm.AC, MAX_CERT_PEM)))
        if organisation is not None and organisation != inst:
            raise ErreurFederation("organisation_differente", f"{dossier / dm.AC} est de l'organisation {inst}, pas de {organisation}")
        trouves = []
        for p in dm._fichiers(dossier, ".crt"):
            try:
                lire_cn(p.stem, li.MEMBRES)
            except ErreurFederation:
                continue
            trouves.append(p.stem)
        if len(trouves) == 1:
            return f"{inst}/{trouves[0]}", True
        if trouves:
            raise ErreurFederation("fichier_illisible", f"{dossier} : un seul connecteur ou passerelle attendu (trouvé : {', '.join(trouves)})")
        if organisation is None:
            raise ErreurFederation(
                "fichier_illisible",
                f"{dossier} : aucun certificat installé de connecteur ou de passerelle ; s'il attend encore, ajouter --organisation {inst}",
            )
        return f"{inst}/{_membre_en_attente(dossier)}", True
    if organisation is None:
        raise ErreurFederation(
            "fichier_illisible",
            f"{dossier} : aucun certificat installé ; si le membre vient d'être demandé, ajouter --organisation <nom>",
        )
    return f"{organisation}/{_membre_en_attente(dossier)}", False


def identite_de(dossier: Path) -> str:
    """Nom qualifié du connecteur ou de la passerelle installé dans ce dossier."""
    organisation = dm._organisation(lire_certificat(dm._lire(dossier / dm.AC, MAX_CERT_PEM)))
    trouves = []
    for p in dm._fichiers(dossier, ".crt"):
        try:
            lire_cn(p.stem, li.MEMBRES)
        except ErreurFederation:
            continue                               # l'autorité, la clé ``+serveur``, ou un membre qui n'a pas de lien
        trouves.append(p.stem)
    if len(trouves) != 1:
        raise ErreurFederation("fichier_illisible", f"{dossier} : il faut le certificat installé d'un connecteur ou d'une passerelle, et d'un seul (trouvé : "
                                                    f"{', '.join(trouves) or 'aucun'})")
    return f"{organisation}/{trouves[0]}"


def demander(dossier: Path, passerelle: str, refaire: bool = False, organisation: str | None = None) -> tuple[li.Lien | li.Service, str, bool]:
    """Clé neuve et demande, à côté de ce qui sert déjà. Une passerelle qui demande un lien vers elle-même reçoit son certificat de service."""
    moi, prouvee = _identite_pour_demande(dossier, organisation)
    lien = li.porte(nom_de_service(moi) if moi == passerelle else moi, passerelle)
    cle = ec.generate_private_key(ec.SECP256R1())
    ici, court = dossier / LIENS / nom_de_fichier(lien), _nom_de_cle(cle.public_key())
    if not refaire and (attend := [g.name for g in _cles(ici) if not (g / f"{LIEN}.crt").exists()]):
        raise ErreurFederation("demande_en_attente", f"une demande attend déjà son certificat : {dossier / A_CERTIFIER / nom_du_voyage(lien, attend[0])}.demande ; "
                                                     "la porter, ou « --refaire » si elle est perdue")
    try:
        for d in (dossier / LIENS, dossier / A_CERTIFIER, ici, ici / court):
            d.mkdir(mode=0o700, exist_ok=True)
        dm.ecrire_tous({ici / court / f"{LIEN}.cle": cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"),
                        dossier / A_CERTIFIER / f"{nom_du_voyage(lien, court)}.demande": ecrire_demande(lien, cle)})
        for d in (ici / court, ici, dossier / LIENS, dossier / A_CERTIFIER):
            ad._synchroniser(d)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename or dossier} : {exc.strerror}") from exc
    return lien, dm.courte(dm._empreinte_cle(cle.public_key())), prouvee


def _cles(ici: Path) -> list[Path]:
    """Dossiers des clés d'un lien, sans ``actuel``."""
    return sorted(c.parent for c in ici.glob(f"*/{LIEN}.cle") if not c.parent.is_symlink())


def lire_demandes(dossier: Path, organisation: str) -> tuple[list[Demande], list[str]]:
    """(demandes jugées, demandes qui ont déjà leur certificat). Deux clés pour un même lien sont permises : une demande perdue se refait."""
    if dm._fichiers(dossier, ".cle"):
        raise ErreurFederation("cle_deplacee", f"{dossier} contient une clé : elle ne doit pas quitter sa machine, apporter seulement {A_CERTIFIER}/")
    neuves, deja = dict[str, Demande](), []
    for p in dm._fichiers(dossier, ".demande"):
        try:
            lien, cle = lire_demande(dm._lire(p, MAX_CSR))
            if lien.passerelle.partition("/")[0] != organisation:
                raise ErreurFederation("passerelle_etrangere", f"{lien.passerelle} n'est pas une passerelle de {organisation}")
        except ErreurFederation as refus:
            raise ErreurFederation(refus.code, f"{p.name!r} : {refus.message}") from refus
        nom = nom_du_voyage(lien, _nom_de_cle(cle))
        if (dossier / f"{nom}.crt").exists():
            deja.append(nom)
        elif nom in neuves:
            raise ErreurFederation("identifiant_en_double", f"{p.name!r} : cette clé est présentée deux fois")
        else:
            neuves[nom] = lien, cle
    if not neuves:
        raise ErreurFederation("rien_a_certifier", f"{dossier} : aucune demande de lien sans certificat")
    return list(neuves.values()), deja


def exiger_deux_copies(autorites: Path, copie: Path) -> x509.Certificate:
    """La même autorité ``liens`` des deux côtés, dans deux dossiers différents."""
    if autorites.resolve() == copie.resolve():
        raise ErreurFederation("meme_dossier", "la copie doit être ailleurs que l'original : le registre s'écrit dans les deux")
    ac, autre = (ad.lire_autorite(d, "liens")[0] for d in (autorites, copie))
    if ac != autre:
        raise ErreurFederation("copies_differentes", f"{autorites} et {copie} ne sont pas deux copies de la même organisation")
    return ac


def lire_registres(dossiers: tuple[Path, Path]) -> tuple[li.Registre, bool]:
    """(registre, vrai si les deux copies différaient). Après une panne entre les deux, on garde tout ce que l'une ou l'autre sait."""
    lus = [ad.lire_registre(d) for d in dossiers]
    return li.reunir(*lus), lus[0] != lus[1]


def ecrire_registres(dossiers: tuple[Path, Path], registre: li.Registre) -> None:
    """Chaque copie est remplacée d'un coup, puis relue."""
    texte = li.ecrire_registre(registre)
    for d in dossiers:
        try:
            ad.remplacer(d / REGISTRE, texte)
            relu = ad._relire(d / REGISTRE).decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ErreurFederation("ecriture_impossible", f"{d / REGISTRE} : le registre ne s'écrit pas ; aucun certificat n'est rendu") from exc
        if relu != texte:
            raise ErreurFederation("ecriture_impossible", f"{d / REGISTRE} : relu différent de ce qui a été écrit ; ce support est en panne")


def _age(cert: x509.Certificate) -> tuple[datetime, datetime]:
    """Par la date d'émission d'abord : la fin de l'autorité plafonne celle des liens, qui peut donc être la même pour l'ancien et le nouveau."""
    return cert.not_valid_before_utc, cert.not_valid_after_utc


def _en_service(ici: Path) -> tuple[datetime, datetime] | None:
    """``None`` : rien ne sert, ou ce qui sert est abîmé et doit pouvoir être remplacé."""
    try:
        return _age(lire_certificat(dm._lire(ici / ACTUEL / f"{LIEN}.crt", MAX_CERT_PEM)))
    except ErreurFederation:
        return None


def exiger_reconnue(organisation: str, cert: x509.Certificate, confiance: Confiance) -> None:
    connue = confiance.organisations.get(organisation)
    if connue is None:
        raise ErreurFederation("organisation_inconnue", f"confiance.json ne connaît pas {organisation}")
    if connue.revoquee:
        raise ErreurFederation("organisation_revoquee", f"organisation révoquée : {organisation}")
    if cert not in connue.ancres:
        raise ErreurFederation("autorite_changee", f"l'autorité venue avec le dossier (empreinte {empreinte_montree(cert)}) n'est pas celle que confiance.json donne à {organisation}")


def installer(source: Path, dossier: Path, maintenant: datetime,
              accepter: Callable[[str, x509.Certificate], None]) -> tuple[list[tuple[li.Lien | li.Service, datetime]], list[str]]:
    """Met en service les certificats des clés de cette machine, chacun jugé pour ce membre-ci et cette passerelle-là. L'autorité du serveur vient par le même voyage et ne se prouve
    pas elle-même : celle de ma propre organisation doit être celle déjà installée ici ; ``accepter`` juge celle d'une autre. Rien n'est écrit avant que tout soit jugé.
    (liens mis en service, certificats neufs mais émis avant celui en service)"""
    moi = identite_de(dossier)
    ac, pem_serveur = lire_certificat(dm._lire(source / AC_LIENS, MAX_CERT_PEM)), dm._lire(source / AC_SERVEUR, MAX_CERT_PEM)
    serveur, organisation = lire_certificat(pem_serveur), li.organisation_des_liens(ac)
    if dm._organisation(serveur) != organisation:
        raise ErreurFederation("autorite_changee", f"{source} : {AC_LIENS} et {AC_SERVEUR} ne sont pas de la même organisation")
    retards, choisis = [], dict[Path, tuple[tuple[tuple[datetime, datetime], bool], Path, str, li.Lien | li.Service]]()
    for g in (g for ici in sorted((dossier / LIENS).glob("*+vers+*")) for g in _cles(ici)):
        ici, venu = g.parent, source / f"{g.parent.name}+{g.name}.crt"
        if not venu.exists():
            continue
        pem = dm._lire(venu, MAX_CERT_PEM)
        cert, en_service = lire_certificat(pem), _en_service(ici)
        rang = _age(cert), not (g / f"{LIEN}.crt").exists()             # émis à la même seconde : celui qui n'a encore jamais été rangé
        if en_service and (g.name == (ici / ACTUEL).resolve().name or rang <= (en_service, False)):
            if rang[1] and rang[0] < en_service:
                retards.append(f"{venu.name} : émis le {cert.not_valid_before_utc:%Y-%m-%d %H:%M}, avant celui en service ({en_service[0]:%Y-%m-%d %H:%M}) : "
                               "l'horloge de la machine hors ligne retardait ? La régler, puis refaire une demande (--refaire)")
            continue                               # déjà en service, ou plus ancien : il ne revient jamais
        lien = li.lire_lien(pem)
        li.juger(pem, ac, nom_de_service(moi) if lien.passerelle == moi else moi, lien.passerelle, maintenant)
        if nom_de_fichier(lien) != ici.name or dm._der(cert.public_key()) != dm._der(dm._cle_locale(g, LIEN)):
            raise ErreurFederation("cle_refusee", f"{venu.name} n'est pas le certificat de la clé de cette machine")
        if ici not in choisis or rang > choisis[ici][0]:
            choisis[ici] = rang, g, pem, lien
    if not choisis:
        raise ErreurFederation("rien_a_installer", f"{source} : aucun certificat plus récent que ceux en service pour une clé de {dossier / LIENS}" + "".join(f"\n   {r}" for r in retards))
    if organisation != moi.partition("/")[0]:
        accepter(organisation, serveur)
    elif serveur != lire_certificat(dm._lire(dossier / dm.AC, MAX_CERT_PEM)):
        raise ErreurFederation("autorite_changee", f"{source / AC_SERVEUR} n'est pas l'autorité de {organisation} installée sur cette machine")
    try:
        for _, g, pem, lien in choisis.values():
            ad.remplacer(g / SERVEUR_AC, pem_serveur)
            if isinstance(lien, li.Service):
                ad.remplacer(g / MEMBRES_AC, ac.public_bytes(serialization.Encoding.PEM).decode("ascii"))
            ad.remplacer(g / f"{LIEN}.crt", pem)
        for ici, (_, g, _, _) in choisis.items():
            _basculer(ici, g.name)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename or dossier} : {exc.strerror} ; ce qui servait sert encore") from exc
    return [(lien, rang[0][1]) for rang, _, _, lien in choisis.values()], retards


def _basculer(ici: Path, cle: str) -> None:
    """Clé, certificat et autorité changent ensemble : un seul renommage."""
    attente = ici / f".{ACTUEL}"
    attente.unlink(missing_ok=True)                # reste d'une coupure
    os.symlink(cle, attente)
    os.replace(attente, ici / ACTUEL)
    ad._synchroniser(ici)


def _oui(question: str, rien: str) -> None:
    if input(f"\n{question} : ").strip().lower() != "oui":
        raise ErreurFederation("refuse", rien)


def _hors_ligne(args: argparse.Namespace) -> tuple[tuple[Path, Path], x509.Certificate, li.Registre, datetime]:
    ad.exiger_terminal()
    dossiers = dm._chemin(args.autorites), dm._chemin(args.copie)
    ac, maintenant = exiger_deux_copies(*dossiers), maintenant_utc()
    controler_ac(ac)
    if not valide_a(ac, maintenant):
        raise ErreurFederation("horloge_fausse", f"cette machine se croit le {maintenant:%Y-%m-%d}, hors de la vie de l'autorité : réglez sa date")
    registre, differaient = lire_registres(dossiers)
    if differaient:
        print("Les deux copies du registre différaient, sans doute après un arrêt au milieu : tout ce que l'une ou l'autre sait est gardé.")
    return dossiers, ac, registre, maintenant


def _ouvrir(dossier: Path) -> ec.EllipticCurvePrivateKey:
    ouverte: list[ec.EllipticCurvePrivateKey] = []
    ad.phrase_tapee("Phrase de l'organisation (rien ne s'affiche) : ", lambda p: ouverte.append(ad.ouvrir_autorite(dossier, "liens", p)[1]))
    return ouverte[-1]


def _date(maintenant: datetime) -> None:
    print(f"\nDate de cette machine : {maintenant:%Y-%m-%d %H:%M} (temps universel). Hors ligne, une horloge est souvent fausse : comparez avec une montre.")


def _demander(args: argparse.Namespace) -> None:
    dossier = dm._chemin(args.dossier)
    lien, vue, prouvee = demander(dossier, args.passerelle, args.refaire, args.organisation)
    autre_org = not prouvee and lien.membre.partition("/")[0] != lien.passerelle.partition("/")[0]
    avertissement = (
        "ATTENTION : vous vous dites d'une AUTRE organisation que cette passerelle. Si c'est une faute de frappe, ne portez pas cette demande : "
        "une fois certifiée, ce nom de membre serait pris pour toujours sur ses passerelles."
    )
    if args.etat:
        if autre_org:
            print(avertissement, file=sys.stderr)
        print(json.dumps({
            "v": 1,
            "membre": lien.membre,
            "passerelle": lien.passerelle,
            "empreinte": vue,
            "a_porter": str(dossier / A_CERTIFIER),
            "organisation_prouvee": prouvee,
        }, ensure_ascii=False, separators=(",", ":")))
        return
    print(f"{lien.membre} vers {lien.passerelle} — empreinte : {vue}\n"
          f"Apportez {dossier / A_CERTIFIER} à l'organisation de cette passerelle, pour « certifier-liens » (aucun secret dedans). La clé reste ici.\n"
          "Un lien déjà en service continue de servir jusqu'à « installer-lien ».")
    if not prouvee:
        print("L'organisation vient de --organisation : elle n'est pas encore prouvée. Au retour : « installer » d'abord, puis « installer-lien », qui revérifie tout.")
    if autre_org:
        print(avertissement)


def _certifier(args: argparse.Namespace) -> None:
    dossiers, ac, registre, maintenant = _hors_ligne(args)
    source, organisation = dm._chemin(args.demandes), li.organisation_des_liens(ac)
    demandes, deja = lire_demandes(source, organisation)
    pem_serveur = ad.lire_autorite(dossiers[0], "organisation")[0].public_bytes(serialization.Encoding.PEM).decode("ascii")
    pem_ac = ac.public_bytes(serialization.Encoding.PEM).decode("ascii")
    communs = {source / AC_LIENS: pem_ac, source / AC_SERVEUR: pem_serveur}
    for chemin, pem in list(communs.items()):
        if chemin.exists():
            if lire_certificat(dm._lire(chemin, MAX_CERT_PEM)) != lire_certificat(pem):
                raise ErreurFederation("autorite_changee", f"{chemin} : ce dossier contient déjà l'autorité d'une autre organisation")
            del communs[chemin]
    for nom in deja:
        print(f"{nom} a déjà son certificat : laissé tel quel.")
    li.exiger_noms_libres(registre, [x for x, _ in demandes])       # avant de faire taper une phrase pour rien
    print(f"Liens à certifier par {organisation}. Chaque empreinte doit être celle que la machine du membre a montrée ; pour une autre organisation, faites-la dire de vive voix :\n")
    for lien, cle in demandes:
        autre = "      ATTENTION : membre d'une AUTRE organisation\n" if lien.membre.partition("/")[0] != organisation else ""
        print(f"   {lien.membre}\n{autre}      {pourra(lien)}\n      empreinte : {dm.courte(dm._empreinte_cle(cle))}")
    _date(maintenant)
    _oui(f"Tapez « oui » pour certifier {f'ces {len(demandes)} liens' if len(demandes) > 1 else 'ce lien'}", "rien n'est certifié")
    cle_ac = _ouvrir(dossiers[0])
    rendus = {nom_du_voyage(lien, _nom_de_cle(cle)): li.emettre(ac, cle_ac, lien, cle, maintenant) for lien, cle in demandes}
    ecrire_registres(dossiers, li.inscrire(registre, rendus.values()))
    dm.ecrire_tous({**{source / f"{nom}.crt": pem for nom, pem in rendus.items()}, **communs})
    print(f"\n{len(rendus)} certificat(s) de lien dans {source}, valables {li.VIE.days} jours, inscrits au registre des deux copies.\n"
          f"Empreinte de l'autorité de {organisation} : {empreinte_montree(lire_certificat(pem_serveur))}. « installer-lien » la montrera à une autre organisation : dites-la-lui de vive voix.\n"
          "Rapportez ce dossier à la machine de chaque membre, pour « installer-lien ».")


def _accepter(organisation: str, cert: x509.Certificate, confiance: Confiance | None) -> None:
    """Autorité d'une autre organisation : jugée par ``confiance.json``, sinon par une personne."""
    vue = empreinte_montree(cert)
    if confiance:
        exiger_reconnue(organisation, cert, confiance)
        return
    ad.exiger_terminal()
    print(f"Le serveur de {organisation} sera reconnu par cette autorité, venue avec le dossier :\n   empreinte : {vue}\n"
          f"Faites-la dire de vive voix par {organisation} (« certifier-liens » et « verifier-copie » la montrent). Une autre empreinte : c'est le serveur d'un inconnu.")
    _oui("Tapez « oui » si c'est la même", "rien n'est installé")


def _installer(args: argparse.Namespace) -> None:
    dossier = dm._chemin(args.dossier)
    confiance = Confiance.charger(dm._chemin(args.confiance)) if args.confiance else None
    faits, retards = installer(dm._chemin(args.source), dossier, maintenant_utc(), lambda o, cert: _accepter(o, cert, confiance))
    for lien, fin in faits:
        print(f"{lien.membre} vers {lien.passerelle} : en service dans {dossier / LIENS / nom_de_fichier(lien) / ACTUEL}, jusqu'au {fin:%Y-%m-%d}")
    for r in retards:
        print(f"PAS mis en service, {r}")
    print("Redémarrez le service de cette machine : il lit ses certificats au démarrage. Les anciennes clés sont gardées.")


def _revoquer(args: argparse.Namespace) -> None:
    dossiers, ac, registre, maintenant = _hors_ligne(args)
    sortie = dm._chemin(args.sortie)
    dm._exiger_absents([sortie])
    vises = [e for e in registre.get(args.membre, ()) if args.passerelle in (None, e.passerelle)]
    if not vises:
        li.revoquer(registre, args.membre, maintenant, args.passerelle)          # lien_inconnu, dit comme ailleurs
    neufs = [e for e in vises if e.revoque is None]
    print(f"{args.membre} : {len(neufs)} lien(s) à révoquer, {len(vises) - len(neufs)} déjà révoqué(s).")
    for e in vises:
        print(f"   vers {e.passerelle}, jusqu'au {e.fin:%Y-%m-%d}, numéro {e.serie:x}" + (f", révoqué le {e.revoque:%Y-%m-%d}" if e.revoque else ""))
    if not neufs:
        print("Rien à ajouter au registre : la liste sera seulement refaite.")
    print("\nUne révocation est définitive. Pour revenir, ce membre devra demander un nouveau lien.")
    _date(maintenant)
    _oui("Tapez « oui » pour signer la nouvelle liste", "rien n'est révoqué")
    cle_ac = _ouvrir(dossiers[0])
    if neufs:
        registre = li.revoquer(registre, args.membre, maintenant, args.passerelle)
    ecrire_registres(dossiers, registre)
    dm.ecrire_tous({sortie: li.liste(ac, cle_ac, registre, maintenant)})
    print(f"\nListe signée dans {sortie}. Rien n'est encore fermé : sur chaque passerelle de {li.organisation_des_liens(ac)},\n"
          "   1. retirez ce membre de la table des membres, si plus aucun lien ne doit lui servir ;\n"
          "   2. chez le contrôleur : configuration <zone> <passerelle> --liste <cette liste> --voir, puis --confirmer et deposer. La passerelle la pose, « entree » la met en service et coupe ce membre ;\n"
          "   3. sans ce programme : mettez-la à la place de l'ancienne (crlfile de Mosquitto), puis redémarrez Mosquitto. Un simple rechargement laisse ouverte une connexion déjà établie.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    def deux_copies(c: argparse.ArgumentParser) -> None:
        c.add_argument("--autorites", type=Path, required=True, help="dossier de l'organisation, hors ligne")
        c.add_argument("--copie", type=Path, required=True, help="sa seconde copie : le registre des liens s'écrit dans les deux")
    c = commandes.add_parser("demander-lien", help="sur la machine d'un connecteur ou d'une passerelle : demande d'entrer sur le serveur d'une passerelle")
    c.add_argument("passerelle", help="<organisation>/passerelle-<id> ; la sienne, pour une passerelle : c'est son certificat de service")
    c.add_argument("--dossier", type=Path, required=True, help="dossier d'identité de cette machine")
    c.add_argument("--organisation", help="nom de l'organisation, quand le certificat de ce membre attend encore")
    c.add_argument("--refaire", action="store_true", help="une autre demande, quand la précédente est perdue")
    c.add_argument("--etat", action="store_true", help="une seule ligne de JSON sur la sortie standard")
    c.set_defaults(faire=_demander)
    c = commandes.add_parser("certifier-liens", help="hors ligne : signe les demandes de lien vers vos passerelles")
    c.add_argument("demandes", type=Path, help="dossier des demandes")
    deux_copies(c)
    c.set_defaults(faire=_certifier)
    c = commandes.add_parser("installer-lien", help="range les certificats de lien rendus, chacun à côté de sa clé")
    c.add_argument("source", type=Path)
    c.add_argument("--dossier", type=Path, required=True, help="dossier d'identité de cette machine")
    c.add_argument("--confiance", type=Path, help="confiance.json de cette machine : juge l'autorité d'une autre organisation ; sinon une personne compare son empreinte")
    c.set_defaults(faire=_installer)
    c = commandes.add_parser("revoquer-lien", help="hors ligne : révoque les liens d'un membre et signe la liste pour Mosquitto")
    c.add_argument("membre", help="<organisation>/<connecteur-… ou passerelle-…>, ou <organisation>/passerelle-<id>+service")
    c.add_argument("--passerelle", help="seulement vers celle-ci ; sinon vers toutes")
    c.add_argument("--sortie", type=Path, required=True, help=f"liste à écrire, par exemple {REVOQUES}")
    deux_copies(c)
    c.set_defaults(faire=_revoquer)
