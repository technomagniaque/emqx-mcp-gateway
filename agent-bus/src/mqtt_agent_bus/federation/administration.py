"""Outil d'administration d'une organisation : ``mqtt-agent-bus admin <commande>`` (contrat § 15). Aucun réseau : il lit et écrit des fichiers.

``creer-organisation`` écrit deux dossiers neufs et identiques (0700), sur deux supports gardés hors ligne :

    ac/organisation.crt, .cle    émet les membres de confiance : passerelles, connecteurs, contrôleurs, secours
    ac/appareils-1.crt, .cle     émet agents et téléphones ; elle seule ira sur le service d'inscription
    ac/appareils-2.crt, .cle     prend la suite de la première, sans nouvelle invitation
    ac/liens.crt, .cle           émet les certificats de lien (§ 2) : ils ouvrent la porte d'un serveur MQTT et ne signent rien ; jamais dans ``confiance.json``
    liens.json                   registre des liens émis : à qui chaque nom a été donné, et de quoi révoquer ; vide au départ, donc absent veut dire perdu

Les clés (``phrase.fermer``) ne s'ouvrent qu'avec une phrase tirée au hasard, montrée une fois au terminal."""
from __future__ import annotations

import argparse
import fcntl
import getpass
import os
import shlex
import sys
import tempfile
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import lecture as l
from . import liens as li
from . import phrase as ph
from .certificats import controler_ac, empreinte_montree
from .erreurs import ErreurFederation
from .reseau import maintenant_utc

VIE_AUTORITE = timedelta(days=3650)
AUTORITES = {"organisation": "", "appareils-1": " appareils 1", "appareils-2": " appareils 2", "liens": " liens"}
REGISTRE = "liens.json"
ESSAIS = 3
GARDENT_L_ECRAN = {"TMUX": "tmux", "STY": "screen", "ZELLIJ": "zellij"}
EFFACER = "\033[3J\033[2J\033[H"                   # l'écran et ce qui a défilé, là où le terminal le permet


def _autorite(nom: str, phrase: str) -> tuple[str, str]:
    """(certificat, coffre de la clé) d'une autorité neuve, P-384."""
    cle, debut = ec.generate_private_key(ec.SECP384R1()), maintenant_utc()
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    cert = (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(cle.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(debut - timedelta(minutes=5)).not_valid_after(debut + VIE_AUTORITE)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(cle.public_key()), critical=False)
            .sign(cle, hashes.SHA384()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), ph.fermer(cle, phrase)


def _ecrire(chemin: Path, texte: str) -> None:
    """Fichier neuf, 0600, sur le disque au retour."""
    with os.fdopen(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(texte)
        f.flush()
        _sur_le_support(f.fileno())


def _sur_le_support(fd: int) -> None:
    """Sur Mac, ``fsync`` s'arrête au disque sans l'obliger à écrire ; ``F_FULLFSYNC`` l'y oblige, là où le support le connaît."""
    if hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass                                   # support qui ne le connaît pas : fsync, ci-dessous
    os.fsync(fd)


def _relire(chemin: Path) -> bytes:
    """Lit le support, pas la mémoire de la machine. Le support peut encore répondre de sa propre mémoire : seul ``verifier-copie``,
    après l'avoir débranché, prouve la copie."""
    with chemin.open("rb", buffering=0) as f:
        if hasattr(os, "posix_fadvise"):
            os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        elif hasattr(fcntl, "F_NOCACHE"):
            fcntl.fcntl(f.fileno(), fcntl.F_NOCACHE, 1)
        return f.readall()


def lire_autorite(dossier: Path, nom: str) -> tuple[x509.Certificate, str]:
    """(certificat jugé, coffre encore fermé)."""
    try:
        cert = x509.load_pem_x509_certificate(_relire(dossier / "ac" / f"{nom}.crt"))
        coffre = _relire(dossier / "ac" / f"{nom}.cle").decode("utf-8")
    except (OSError, ValueError) as exc:
        raise ErreurFederation("copie_illisible", f"{dossier} : l'autorité {nom} ne se relit pas") from exc
    controler_ac(cert)
    return cert, coffre


def ouvrir_autorite(dossier: Path, nom: str, phrase: str) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    """Relit une autorité comme elle servira : le certificat est jugé, et la clé doit être la sienne."""
    cert, coffre = lire_autorite(dossier, nom)
    cle = ph.ouvrir(coffre, phrase)
    if cle.public_key() != cert.public_key():
        raise ErreurFederation("copie_illisible", f"{dossier} : la clé {nom} n'est pas celle de son certificat")
    return cert, cle


def lire_registre(dossier: Path) -> li.Registre:
    chemin = dossier / REGISTRE
    try:
        return li.lire_registre(_relire(chemin).decode("utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ErreurFederation("copie_illisible", f"{chemin} : registre des liens absent ou illisible ; le recopier depuis l'autre copie de l'organisation") from exc
    except ErreurFederation as refus:
        raise ErreurFederation(refus.code, f"{chemin} : {refus.message}") from refus


def exiger_neufs(dossiers: list[Path]) -> None:
    for d in dossiers:
        if os.path.lexists(d):
            raise ErreurFederation("deja_present", f"{d} existe déjà : rien n'est écrasé")
    if len({d.resolve() for d in dossiers}) != len(dossiers):
        raise ErreurFederation("meme_dossier", "la copie doit être ailleurs que l'original")


def creer_organisation(dossiers: list[Path], nom: str, phrase: str) -> None:
    """Tout ou rien : chaque copie s'écrit à côté, se relit, puis prend son nom. En cas de panne, aucune ne reste."""
    l.identifiant(nom, "nom")
    exiger_neufs(dossiers)
    textes = {f: _autorite(nom + suite, phrase) for f, suite in AUTORITES.items()}
    attentes, places = list[tempfile.TemporaryDirectory](), list[tuple[Path, Path]]()
    try:
        for d in dossiers:
            attentes.append(tempfile.TemporaryDirectory(dir=d.parent, prefix=f".{d.name}-"))
            neuf = Path(attentes[-1].name) / "neuf"
            for x in (neuf, neuf / "ac"):
                x.mkdir(mode=0o700)
            for f, (cert, coffre) in textes.items():
                _ecrire(neuf / "ac" / f"{f}.crt", cert)
                _ecrire(neuf / "ac" / f"{f}.cle", coffre)
            _ecrire(neuf / REGISTRE, li.ecrire_registre({}))
            for f in textes:
                ouvrir_autorite(neuf, f, phrase)
            lire_registre(neuf)
        for d, a in zip(dossiers, attentes, strict=True):
            os.rename(Path(a.name) / "neuf", d)
            places.append((d, Path(a.name) / "neuf"))
            _synchroniser(d.parent)
    except (OSError, ErreurFederation) as exc:
        for d, retour in places:                   # la première copie retourne dans son dossier d'attente, effacé ci-dessous
            os.rename(d, retour)
        if isinstance(exc, ErreurFederation):
            raise
        raise ErreurFederation("ecriture_impossible", f"{exc.filename or 'copie'} : {exc.strerror}") from exc
    finally:
        for a in attentes:
            a.cleanup()


def remplacer(chemin: Path, texte: str) -> None:
    """D'un coup, et sur le disque au retour : on y lit l'ancien texte ou le nouveau, jamais un morceau."""
    fd, attente = tempfile.mkstemp(dir=chemin.parent, prefix=f".{chemin.name}-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
            f.flush()
            _sur_le_support(f.fileno())
        os.replace(attente, chemin)
    except BaseException:
        Path(attente).unlink(missing_ok=True)
        raise
    _synchroniser(chemin.parent)


def _synchroniser(dossier: Path) -> None:
    fd = os.open(dossier, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exiger_terminal() -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ErreurFederation("terminal_requis", "cette commande se fait par une personne, au terminal")


def phrase_tapee(invite: str, juger: Callable[[str], object]) -> str:
    """Phrase tapée sans écho, ``juger`` la refuse par ``phrase_fausse`` ; trois essais."""
    exiger_terminal()
    for _ in range(ESSAIS):
        try:
            phrase = ph.lire_phrase(getpass.getpass(invite))
            juger(phrase)
            return phrase
        except ErreurFederation as refus:
            if refus.code not in ("phrase_fausse", "phrase_incomplete", "mot_impossible"):
                raise
            print(refus.message)
    raise ErreurFederation("phrase_fausse", f"{ESSAIS} essais ratés ; rien n'est changé, recommencez")


def phrase_neuve() -> str:
    """Montre une phrase tirée au hasard, l'efface de l'écran, puis la redemande : ce qui compte est ce qui est sur le papier."""
    exiger_terminal()
    if gardiens := [nom for variable, nom in GARDENT_L_ECRAN.items() if os.environ.get(variable)]:
        print(f"ATTENTION : {' et '.join(gardiens)} garde ce qui s'affiche, et la phrase va s'afficher. Mieux vaut un terminal simple.")
        input("Ctrl-C pour arrêter là, Entrée pour continuer quand même. ")
    mots = ph.tirer()
    print("Recopiez ces mots sur papier, avec leur numéro. Ils ne seront plus jamais montrés. Aucun enregistrement du terminal ne doit tourner.\n")
    for n, mot in enumerate(mots, 1):
        print(f"   {n}.  {mot}")
    input("\nQuand c'est écrit, appuyez sur Entrée : l'écran s'efface. ")
    print(EFFACER, end="", flush=True)

    def juger(phrase: str) -> None:
        if phrase != "-".join(mots):
            raise ErreurFederation("phrase_fausse", "Ces mots ne sont pas ceux qui ont été montrés.")
    return phrase_tapee("Tapez les mots de votre papier (rien ne s'affiche) : ", juger)


def _lisible_par_d_autres(dossier: Path) -> bool:
    return any(p.stat().st_mode & 0o077 for p in (dossier, *(dossier / "ac").iterdir()))


def _creer_organisation(args: argparse.Namespace) -> None:
    dossiers = [d.expanduser().absolute() for d in (args.dossier, args.copie)]
    l.identifiant(args.nom, "nom")
    exiger_neufs(dossiers)                         # avant de faire recopier une phrase pour rien
    creer_organisation(dossiers, args.nom, phrase_neuve())
    print(f"Organisation {args.nom} créée et relue dans {dossiers[0]} et {dossiers[1]}.\n"
          "Gardez les deux copies hors ligne, à deux endroits, et le papier à part. Sans copie ou sans papier, il faudra tout refaire.")
    if len({d.stat().st_dev for d in dossiers}) == 1:
        print("ATTENTION : les deux copies sont sur le même support. S'il meurt, tout est perdu : placez-en une ailleurs.")
    for d in filter(_lisible_par_d_autres, dossiers):
        print(f"{d} : ce support ne protège pas ses fichiers (cas de FAT32 et d'exFAT). La phrase est alors leur seule protection.")
    print("Pour finir : éjectez chaque support, débranchez-le, rebranchez-le, puis vérifiez-le avec votre papier :")
    for d in dossiers:
        print(f"   mqtt-agent-bus admin verifier-copie {shlex.quote(str(d))}")


def _verifier_copie(args: argparse.Namespace) -> None:
    exiger_terminal()
    dossier = args.dossier.expanduser().absolute()
    certs = {nom: lire_autorite(dossier, nom)[0] for nom in AUTORITES}                      # illisible : dit avant de demander la phrase
    liens = [e for x in lire_registre(dossier).values() for e in x]
    phrase = phrase_tapee("Phrase de l'organisation (rien ne s'affiche) : ", lambda p: ouvrir_autorite(dossier, "organisation", p))
    for nom in AUTORITES:
        ouvrir_autorite(dossier, nom, phrase)
    print(f"{dossier} : les {len(certs)} autorités s'ouvrent avec votre papier. Les empreintes doivent être les mêmes sur l'autre copie.")
    for cert in certs.values():
        print(f"   {l.propre(cert.subject.rfc4514_string()[3:])} : {empreinte_montree(cert)}, jusqu'au {cert.not_valid_after_utc:%Y-%m-%d}")
    print(f"   registre des liens : {len(liens)} émis, {sum(1 for e in liens if e.revoque)} révoqué(s) ; les mêmes nombres sont attendus sur l'autre copie.")


def ajouter_commandes(p: argparse.ArgumentParser) -> argparse._SubParsersAction:
    commandes = p.add_subparsers(dest="commande", required=True)
    c = commandes.add_parser("creer-organisation", help="crée les autorités d'une organisation, en deux copies gardées hors ligne")
    c.add_argument("--nom", required=True, help="nom neutre : minuscules, chiffres et tirets")
    c.add_argument("--dossier", type=Path, required=True, help="dossier à créer, par exemple sur une clé USB")
    c.add_argument("--copie", type=Path, required=True, help="second dossier à créer, sur un autre support")
    c.set_defaults(faire=_creer_organisation)
    c = commandes.add_parser("verifier-copie", help="rouvre une copie avec la phrase du papier, après avoir débranché et rebranché le support")
    c.add_argument("dossier", type=Path)
    c.set_defaults(faire=_verifier_copie)
    return commandes
