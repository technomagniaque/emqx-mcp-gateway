"""Outil d'administration d'une organisation : ``mqtt-agent-bus admin <action>``. Aucun réseau : il lit et écrit des fichiers.

``creer-organisation`` écrit, dans un dossier neuf (0700) que le propriétaire choisit :

    ac/organisation.crt, .key    autorité hors ligne : passerelles, connecteurs, contrôleurs, administrateurs
    ac/appareils.crt, .key       autorité des agents et des téléphones ; elle seule ira un jour sur le service d'inscription

Les clés sont chiffrées par une phrase lue au terminal, jamais en argument ni dans une variable. PKCS#8 ordinaire : ``openssl pkey`` les rouvre sans cet
outil. Sa dérivation est rapide, donc c'est la longueur de la phrase qui protège une clé copiée."""
from __future__ import annotations

import argparse
import getpass
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import lecture as l
from .certificats import controler_ac
from .enveloppe import maintenant_utc
from .erreurs import ErreurFederation

MIN_PHRASE = 16
VIE_AUTORITE = timedelta(days=3650)


def _autorite(nom: str, phrase: str) -> tuple[str, str]:
    """(certificat, clé chiffrée) d'une autorité neuve, P-384."""
    cle, debut = ec.generate_private_key(ec.SECP384R1()), maintenant_utc()
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    cert = (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(cle.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(debut - timedelta(minutes=5)).not_valid_after(debut + VIE_AUTORITE)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(cle.public_key()), critical=False)
            .sign(cle, hashes.SHA384()))
    controler_ac(cert)
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.BestAvailableEncryption(phrase.encode())).decode())


def _ecrire(chemin: Path, texte: str) -> None:
    """Fichier neuf, 0600, sur le disque au retour."""
    with os.fdopen(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(texte)
        f.flush()
        os.fsync(f.fileno())


def creer_organisation(dossier: Path, nom: str, phrase: str) -> None:
    """Tout ou rien : les fichiers s'écrivent à côté, puis le dossier prend son nom d'un coup. Un dossier déjà là, même vide, est refusé."""
    l.identifiant(nom, "nom")
    if len(phrase) < MIN_PHRASE:
        raise ErreurFederation("phrase_trop_courte", f"la phrase doit avoir au moins {MIN_PHRASE} caractères")
    if os.path.lexists(dossier):
        raise ErreurFederation("deja_present", f"{dossier} existe déjà : rien n'est écrasé")
    try:
        with tempfile.TemporaryDirectory(dir=dossier.parent, prefix=f".{dossier.name}-") as attente:      # 0700
            neuf = Path(attente) / "neuf"
            (neuf / "ac").mkdir(parents=True)
            for d in (neuf, neuf / "ac"):
                d.chmod(0o700)
            for fichier, titre in (("organisation", nom), ("appareils", f"{nom} appareils")):
                cert, cle = _autorite(titre, phrase)
                _ecrire(neuf / "ac" / f"{fichier}.crt", cert)
                _ecrire(neuf / "ac" / f"{fichier}.key", cle)
            os.rename(neuf, dossier)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{dossier} : {exc.strerror}") from exc


def _phrase_neuve() -> str:
    if not sys.stdin.isatty():
        raise ErreurFederation("terminal_requis", "la phrase se tape au terminal, jamais par un tube ni un fichier")
    phrase = getpass.getpass(f"Phrase qui protège les clés ({MIN_PHRASE} caractères au moins) : ")
    if getpass.getpass("La même phrase, encore une fois : ") != phrase:
        raise ErreurFederation("phrases_differentes", "les deux phrases diffèrent ; rien n'est écrit")
    return phrase


def ajouter_actions(p: argparse.ArgumentParser) -> None:
    actions = p.add_subparsers(dest="action", required=True)
    a = actions.add_parser("creer-organisation", help="crée les deux autorités d'une organisation, dans un dossier neuf")
    a.add_argument("--dossier", type=Path, required=True, help="dossier à créer, sur une machine ou une clé gardée hors ligne")
    a.add_argument("--nom", required=True, help="nom neutre de l'organisation : minuscules, chiffres et tirets")


def lancer(args: argparse.Namespace) -> None:
    dossier = args.dossier.expanduser().absolute()
    if os.path.lexists(dossier):                   # avant de faire taper une phrase pour rien
        raise ErreurFederation("deja_present", f"{dossier} existe déjà : rien n'est écrasé")
    creer_organisation(dossier, args.nom, _phrase_neuve())
    print(f"Organisation {args.nom} créée dans {dossier}.\n"
          "Gardez ce dossier hors ligne et faites-en une copie : sans lui ou sans la phrase, il faudra tout recréer.")
