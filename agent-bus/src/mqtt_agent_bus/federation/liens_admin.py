"""Certificats de lien, au terminal : ``demander-lien`` sur la machine du membre, ``certifier-liens`` et ``revoquer-lien`` hors ligne, chez l'organisation de la passerelle,
``installer-lien`` de retour sur la machine (contrat § 2 et § 15).

    <identité>/liens/<lien>.cle                       clé, 0600, ne sort pas
    <identité>/liens-a-certifier/<lien>.demande       seul dossier qui voyage, sans secret
    <identité>/liens/<lien>.crt, <lien>.serveur-ac.crt    le certificat, et l'autorité qui prouve le serveur de la passerelle

``<lien>`` : ``<membre>+vers+<passerelle>``, chaque ``/`` remplacé par ``+``.

Le registre ``liens.json`` est dans les **deux** copies de l'organisation, écrit avant qu'un certificat soit rendu : une panne peut laisser un numéro inscrit pour rien, jamais un
certificat que personne ne pourrait révoquer."""
from __future__ import annotations

import argparse
import os
import tempfile
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..inscription.autorite import MAX_CSR, cle_de_csr
from . import administration as ad
from . import demandes as dm
from . import liens as li
from .certificats import ILLISIBLE, MAX_CERT_PEM, controler_ac, lire_certificat, valide_a
from .erreurs import ErreurFederation
from .membres import lire_cn
from .mosquitto import nom_de_service
from .reseau import maintenant_utc

LIENS, A_CERTIFIER, REGISTRE = "liens", "liens-a-certifier", ad.REGISTRE
AC_LIENS, AC_SERVEUR, REVOQUES = "liens.crt", "organisation.crt", "revoques.crl"
Demande = tuple[li.Lien | li.Service, ec.EllipticCurvePublicKey]


def nom_de_fichier(lien: li.Lien | li.Service) -> str:
    return f"{lien.membre}+vers+{lien.passerelle}".replace("/", "+")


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


def demander(dossier: Path, passerelle: str) -> tuple[li.Lien | li.Service, str]:
    """Clé neuve et demande. Une passerelle qui demande un lien vers elle-même reçoit son certificat de service."""
    moi = identite_de(dossier)
    lien = li.porte(nom_de_service(moi) if moi == passerelle else moi, passerelle)
    cle, nom = ec.generate_private_key(ec.SECP256R1()), nom_de_fichier(lien)
    textes = {dossier / LIENS / f"{nom}.cle": cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"),
              dossier / A_CERTIFIER / f"{nom}.demande": ecrire_demande(lien, cle)}
    dm._exiger_absents(textes)
    try:
        for d in (dossier / LIENS, dossier / A_CERTIFIER):
            d.mkdir(mode=0o700, exist_ok=True)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename} : {exc.strerror}") from exc
    dm.ecrire_tous(textes)
    return lien, dm.courte(dm._empreinte_cle(cle.public_key()))


def lire_demandes(dossier: Path, organisation: str) -> tuple[list[Demande], list[str]]:
    """(demandes jugées, liens qui ont déjà leur certificat)."""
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
        nom = nom_de_fichier(lien)
        if (dossier / f"{nom}.crt").exists():
            deja.append(nom)
        elif nom in neuves:
            raise ErreurFederation("identifiant_en_double", f"{p.name!r} : ce lien est demandé deux fois")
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
            fd, attente = tempfile.mkstemp(dir=d, prefix=f".{REGISTRE}-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(texte)
                    f.flush()
                    ad._sur_le_support(f.fileno())
                os.replace(attente, d / REGISTRE)
            except BaseException:
                Path(attente).unlink(missing_ok=True)
                raise
            ad._synchroniser(d)
            relu = ad._relire(d / REGISTRE).decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ErreurFederation("ecriture_impossible", f"{d / REGISTRE} : le registre ne s'écrit pas ; aucun certificat n'est rendu") from exc
        if relu != texte:
            raise ErreurFederation("ecriture_impossible", f"{d / REGISTRE} : relu différent de ce qui a été écrit ; ce support est en panne")


def installer(source: Path, dossier: Path, maintenant: datetime) -> list[tuple[li.Lien | li.Service, datetime]]:
    """Range les certificats des clés de ``liens/``, chacun jugé pour ce membre-ci et cette passerelle-là."""
    moi, ici = identite_de(dossier), dossier / LIENS
    ac, pem_serveur = lire_certificat(dm._lire(source / AC_LIENS, MAX_CERT_PEM)), dm._lire(source / AC_SERVEUR, MAX_CERT_PEM)
    serveur = lire_certificat(pem_serveur)
    if dm._organisation(serveur) != li.organisation_des_liens(ac):
        raise ErreurFederation("autorite_changee", f"{source} : {AC_LIENS} et {AC_SERVEUR} ne sont pas de la même organisation")
    textes, ranges = dict[Path, str](), []
    for p in dm._fichiers(ici, ".cle"):
        nom = p.stem
        if (ici / f"{nom}.crt").exists() or not (source / f"{nom}.crt").exists():
            continue
        pem = dm._lire(source / f"{nom}.crt", MAX_CERT_PEM)
        lien = li.lire_lien(pem)
        li.juger(pem, ac, nom_de_service(moi) if lien.passerelle == moi else moi, lien.passerelle, maintenant)
        cert = lire_certificat(pem)
        if nom_de_fichier(lien) != nom or dm._der(cert.public_key()) != dm._der(dm._cle_locale(ici, nom)):
            raise ErreurFederation("cle_refusee", f"{nom}.crt n'est pas le certificat de la clé de cette machine")
        textes |= {ici / f"{nom}.crt": pem, ici / f"{nom}.serveur-ac.crt": pem_serveur}
        ranges.append((lien, cert.not_valid_after_utc))
    if not ranges:
        raise ErreurFederation("rien_a_installer", f"{source} : aucun certificat pour une clé de {ici} qui en attend un")
    dm.ecrire_tous(textes)
    return ranges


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
    lien, vue = demander(dossier, args.passerelle)
    print(f"{lien.membre} vers {lien.passerelle} — empreinte : {vue}\n"
          f"Apportez {dossier / A_CERTIFIER} à l'organisation de cette passerelle, pour « certifier-liens » (aucun secret dedans). La clé reste ici.")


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
        print(f"   {lien.membre}\n      {pourra(lien)}\n      empreinte : {dm.courte(dm._empreinte_cle(cle))}")
    _date(maintenant)
    _oui(f"Tapez « oui » pour certifier {f'ces {len(demandes)} liens' if len(demandes) > 1 else 'ce lien'}", "rien n'est certifié")
    cle_ac = _ouvrir(dossiers[0])
    rendus = {nom_de_fichier(lien): li.emettre(ac, cle_ac, lien, cle, maintenant) for lien, cle in demandes}
    ecrire_registres(dossiers, li.inscrire(registre, rendus.values()))
    dm.ecrire_tous({**{source / f"{nom}.crt": pem for nom, pem in rendus.items()}, **communs})
    print(f"\n{len(rendus)} certificat(s) de lien dans {source}, valables {li.VIE.days} jours, inscrits au registre des deux copies.\n"
          "Rapportez ce dossier à la machine de chaque membre, pour « installer-lien ».")


def _installer(args: argparse.Namespace) -> None:
    dossier = dm._chemin(args.dossier)
    for lien, fin in installer(dm._chemin(args.source), dossier, maintenant_utc()):
        print(f"{lien.membre} vers {lien.passerelle} : installé dans {dossier / LIENS}, jusqu'au {fin:%Y-%m-%d}")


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
          "   2. mettez cette liste à la place de l'ancienne (crlfile de Mosquitto) ;\n"
          "   3. redémarrez Mosquitto : un simple rechargement laisse ouverte une connexion déjà établie.")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    def deux_copies(c: argparse.ArgumentParser) -> None:
        c.add_argument("--autorites", type=Path, required=True, help="dossier de l'organisation, hors ligne")
        c.add_argument("--copie", type=Path, required=True, help="sa seconde copie : le registre des liens s'écrit dans les deux")
    c = commandes.add_parser("demander-lien", help="sur la machine d'un connecteur ou d'une passerelle : demande d'entrer sur le serveur d'une passerelle")
    c.add_argument("passerelle", help="<organisation>/passerelle-<id> ; la sienne, pour une passerelle : c'est son certificat de service")
    c.add_argument("--dossier", type=Path, required=True, help="dossier d'identité de cette machine")
    c.set_defaults(faire=_demander)
    c = commandes.add_parser("certifier-liens", help="hors ligne : signe les demandes de lien vers vos passerelles")
    c.add_argument("demandes", type=Path, help="dossier des demandes")
    deux_copies(c)
    c.set_defaults(faire=_certifier)
    c = commandes.add_parser("installer-lien", help="range les certificats de lien rendus, chacun à côté de sa clé")
    c.add_argument("source", type=Path)
    c.add_argument("--dossier", type=Path, required=True, help="dossier d'identité de cette machine")
    c.set_defaults(faire=_installer)
    c = commandes.add_parser("revoquer-lien", help="hors ligne : révoque les liens d'un membre et signe la liste pour Mosquitto")
    c.add_argument("membre", help="<organisation>/<connecteur-… ou passerelle-…>, ou <organisation>/passerelle-<id>+service")
    c.add_argument("--passerelle", help="seulement vers celle-ci ; sinon vers toutes")
    c.add_argument("--sortie", type=Path, required=True, help=f"liste à écrire, par exemple {REVOQUES}")
    deux_copies(c)
    c.set_defaults(faire=_revoquer)
