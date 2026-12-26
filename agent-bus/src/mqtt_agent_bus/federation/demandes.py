"""Certificats d'une organisation : ``demander`` sur la machine, ``certifier`` hors ligne, ``installer`` sur la machine (contrat § 15).

La clé naît dans le dossier d'identité de la machine et n'en sort pas. Seul ``a-certifier/`` voyage, sans secret :

    <identité>/<nom>.cle                      clé, 0600 ; celle d'un secours est fermée par une phrase
    <identité>/a-certifier/<nom>.demande      demande de certificat, signée par cette clé
    <identité>/<nom>.crt, organisation.crt    rendus par ``installer``

``<nom>`` est le CN du membre, suivi de ``+serveur`` pour la clé TLS d'une passerelle, qui ne signe jamais rien d'autre."""
from __future__ import annotations

import argparse
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..inscription.autorite import MAX_CSR, cle_de_csr, nom_de_serveur, signer_feuille
from . import administration as ad
from . import lecture as l
from . import phrase as ph
from .certificats import ILLISIBLE, MAX_CERT_PEM, controler_ac, courte, empreinte_montree, lire_certificat, valide_a, verifier_feuille
from .erreurs import ErreurFederation
from .liens import exiger_nom_court
from .membres import DE_GROUPE, PRINCIPAL, Type, est_secours, lire_cn
from .mosquitto import nom_de_service
from .reseau import maintenant_utc

VIE = timedelta(days=730)                          # § 3 ; ``verifier`` prévient 60 jours avant la fin
SERVEUR = "serveur-"                               # serveur MQTT d'une zone : ce n'est pas un membre
MAX_ADRESSES = 10
BOUCLE = "localhost"                                # le service d'une passerelle joint son propre serveur sans sortir de la machine, donc sans dépendre du routeur
ROLES = {"controleur": "controleur-", "souscontroleur": "souscontroleur-", "connecteur": "connecteur-", "passerelle": "passerelle-", "agent": "agent-",
         "secours": "admin-", "serveur-de-zone": SERVEUR}
# Pour qui signe sans être du métier : ce qui doit le faire réagir devant une demande anormale.
POURRA = {Type.CONTROLEUR: "pourra changer les droits de la zone, donner des ordres et bloquer des appareils : un seul par zone",
          Type.SOUSCONTROLEUR: "pourra diriger son groupe et y donner des ordres, jamais changer les droits de la zone",
          Type.CONNECTEUR: "pourra seulement transporter les messages entre la zone et ses passerelles",
          Type.PASSERELLE: "pourra seulement transporter les messages entre zones, et en attester le passage",
          Type.AGENT: "pourra écrire des messages dans la zone, et ailleurs seulement là où les droits le permettent",
          Type.ADMIN: "pourra remplacer le contrôleur et changer les réglages de la zone : à garder hors ligne, jamais sur une machine en service"}
A_CERTIFIER, AC = "a-certifier", "organisation.crt"


def _der(cle: ec.EllipticCurvePublicKey) -> bytes:
    return cle.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


@dataclass(frozen=True)
class Identite:
    """Ce qu'une demande nomme. Se construit seulement si tout y est permis."""

    cn: str
    groupe: str | None = None
    adresses: tuple[str, ...] = ()                 # non vide : usage serveur, et lui seul

    def __post_init__(self) -> None:
        if len(self.cn) > 64:
            raise ErreurFederation("champ_invalide", "nom trop long : un certificat en porte 64 caractères au plus")
        if self.cn.startswith(SERVEUR):
            l.identifiant(self.cn.removeprefix(SERVEUR), "zone")
            type_ = None
        else:
            type_ = lire_cn(self.cn).type
        if type_ is Type.TELEPHONE:
            raise ErreurFederation("type_inconnu", "un téléphone crée ses clés lui-même : il passe par une invitation")
        if self.adresses and type_ not in (None, Type.PASSERELLE) or type_ is None and not self.adresses:
            raise ErreurFederation("champ_invalide", "adresses : pour un serveur, au moins une ; pour les autres, aucune")
        if len(self.adresses) > MAX_ADRESSES:
            raise ErreurFederation("champ_invalide", f"adresses : {MAX_ADRESSES} au plus")
        for a in self.adresses:
            try:
                nom_de_serveur(a)
            except ValueError as exc:
                raise ErreurFederation("champ_invalide", "adresse : un nom complet en minuscules, une adresse IPv4 ou IPv6") from exc
        if (self.groupe is not None) != (type_ in DE_GROUPE):
            raise ErreurFederation("groupe_invalide", "un agent a un groupe et un seul ; les autres membres n'en ont pas")
        if self.groupe is not None:
            l.machine_origine(self.groupe, "groupe")

    @property
    def nom(self) -> str:
        return self.cn + ("+serveur" if self.adresses and not self.cn.startswith(SERVEUR) else "")

    @property
    def pourra(self) -> str:
        if self.adresses:
            return "pourra seulement prouver l'adresse de ce serveur, jamais signer un message"
        return POURRA[lire_cn(self.cn).type]

    @property
    def usage(self) -> x509.ObjectIdentifier:
        return ExtendedKeyUsageOID.SERVER_AUTH if self.adresses else ExtendedKeyUsageOID.CLIENT_AUTH

    @property
    def sujet(self) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.cn)]
                         + ([x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, self.groupe)] if self.groupe else []))

    @property
    def noms_serveur(self) -> x509.SubjectAlternativeName | None:
        return x509.SubjectAlternativeName([nom_de_serveur(a) for a in self.adresses]) if self.adresses else None

    def __str__(self) -> str:
        return self.nom + (f", groupe {self.groupe}" if self.groupe else "") + (f", serveur {', '.join(a + ' (cette machine elle-même, normal)' if a == BOUCLE else a for a in self.adresses)}" if self.adresses else "")


def identites(role: str, nom: str, groupe: str | None = None, adresses: Iterable[str] = (), numero: int | None = None) -> list[Identite]:
    """Une passerelle en a deux : celle qui signe les sauts, et celle de son serveur."""
    if nom.startswith(ROLES[role]):
        raise ErreurFederation("champ_invalide", f"nom : sans « {ROLES[role]} » devant, l'outil l'ajoute")
    cn, adresses = ROLES[role] + nom, tuple(adresses)
    if role == "agent":
        groupe = groupe or PRINCIPAL
    if numero is not None:
        cn += f"-{numero}"
    if numero is not None and role != "secours" or role == "secours" and not est_secours(cn, nom):
        raise ErreurFederation("champ_invalide", "numero : de 1 à 3, pour un secours seulement")
    if role != "passerelle":
        return [Identite(cn, groupe, adresses)]
    if not adresses:
        raise ErreurFederation("champ_invalide", "adresses : une passerelle est aussi un serveur, il en faut au moins une")
    exiger_nom_court(nom_de_service(cn))
    return [Identite(cn, groupe), Identite(cn, groupe, (*(a for a in adresses if a != BOUCLE), BOUCLE))]


def _demande(i: Identite, cle: ec.EllipticCurvePrivateKey) -> str:
    c = x509.CertificateSigningRequestBuilder().subject_name(i.sujet).add_extension(x509.ExtendedKeyUsage([i.usage]), critical=False)
    if i.noms_serveur is not None:
        c = c.add_extension(i.noms_serveur, critical=False)
    return c.sign(cle, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")


def lire_demande(texte: str) -> tuple[Identite, ec.EllipticCurvePublicKey]:
    """Une demande vient d'une autre machine : tout ce qui n'est pas prévu est refusé, jamais ignoré."""
    cle = cle_de_csr(texte)
    try:
        csr = x509.load_pem_x509_csr(texte.encode("ascii"))
        sujet, extensions = list(csr.subject), {type(e.value): e.value for e in csr.extensions}
        usages = list(extensions.pop(x509.ExtendedKeyUsage, []))
        noms = list(extensions.pop(x509.SubjectAlternativeName, []))
    except ILLISIBLE as exc:
        raise ErreurFederation("demande_refusee", "demande de certificat illisible") from exc
    cns, groupes = ([a.value for a in sujet if a.oid == oid] for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME))
    if extensions or len(cns) != 1 or len(groupes) > 1 or len(sujet) != 1 + len(groupes) or not all(isinstance(n, (x509.DNSName, x509.IPAddress)) for n in noms):
        raise ErreurFederation("demande_refusee", "la demande contient autre chose qu'un nom, un groupe et des adresses")
    i = Identite(cns[0], groupes[0] if groupes else None, tuple(str(n.value) for n in noms))
    if usages != [i.usage]:
        raise ErreurFederation("demande_refusee", "l'usage demandé n'est pas celui de ce rôle")
    return i, cle


def ecrire_tous(textes: dict[Path, str]) -> None:
    """Tout ou rien, sans jamais écraser."""
    faits: list[Path] = []
    try:
        for chemin, texte in textes.items():
            try:
                ad._ecrire(chemin, texte)
            except FileExistsError as exc:
                raise ErreurFederation("deja_present", f"{chemin} existe déjà : rien n'est écrasé") from exc
            except OSError:
                faits.append(chemin)               # créé, mais incomplet
                raise
            faits.append(chemin)
    except BaseException as exc:                   # Ctrl-C compris
        for chemin in faits:
            chemin.unlink(missing_ok=True)
        if isinstance(exc, OSError):
            raise ErreurFederation("ecriture_impossible", f"{exc.filename or 'dossier'} : {exc.strerror}") from exc
        raise


def demander(dossier: Path, role: str, nom: str, *, groupe: str | None = None, adresses: Iterable[str] = (), numero: int | None = None,
             phrase: str | None = None) -> list[tuple[Identite, str]]:
    """Clés neuves et demandes. Renvoie l'empreinte de chaque clé, que ``certifier`` montrera aussi."""
    textes, vues = dict[Path, str](), []
    for i in identites(role, nom, groupe, adresses, numero):
        cle = ec.generate_private_key(ec.SECP256R1())
        textes[dossier / f"{i.nom}.cle"] = ph.fermer(cle, phrase) if phrase else cle.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")
        textes[dossier / A_CERTIFIER / f"{i.nom}.demande"] = _demande(i, cle)
        vues.append((i, courte(_empreinte_cle(cle.public_key()))))
    _exiger_absents(textes)
    try:
        for d in (dossier, dossier / A_CERTIFIER):
            d.mkdir(mode=0o700, exist_ok=True)
    except OSError as exc:
        raise ErreurFederation("ecriture_impossible", f"{exc.filename} : {exc.strerror}") from exc
    ecrire_tous(textes)
    return vues


def _empreinte_cle(cle: ec.EllipticCurvePublicKey) -> bytes:
    h = hashes.Hash(hashes.SHA256())
    h.update(_der(cle))
    return h.finalize()


def _exiger_absents(chemins: Iterable[Path]) -> None:
    for c in chemins:
        if c.exists() or c.is_symlink():
            raise ErreurFederation("deja_present", f"{c} existe déjà : rien n'est écrasé")


def _lire(chemin: Path, maximum: int) -> str:
    try:
        with chemin.open("rb") as f:
            return f.read(maximum + 1).decode("ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise ErreurFederation("fichier_illisible", f"{chemin} : illisible") from exc


def _fichiers(dossier: Path, suffixe: str) -> list[Path]:
    """Sans les ``._…`` qu'un Mac laisse sur une clé FAT32."""
    return sorted(p for p in dossier.glob(f"*{suffixe}") if not p.name.startswith("."))


def lire_demandes(source: Path, organisation: str) -> tuple[Path, list[tuple[Identite, ec.EllipticCurvePublicKey]], list[str]]:
    """(dossier où rendre les certificats, demandes jugées, noms qui ont déjà leur certificat)."""
    dossier = source if source.is_dir() else source.parent
    if _fichiers(dossier, ".cle"):
        raise ErreurFederation("cle_deplacee", f"{dossier} contient une clé : elle ne doit pas quitter sa machine, apporter seulement {A_CERTIFIER}/")
    neuves, deja = dict[str, tuple[Identite, ec.EllipticCurvePublicKey]](), []
    for p in _fichiers(dossier, ".demande") if source.is_dir() else [source]:
        try:
            i, cle = lire_demande(_lire(p, MAX_CSR))
            if i.cn.startswith(ROLES["secours"]) and not est_secours(i.cn, organisation):
                raise ErreurFederation("demande_refusee", "c'est le secours d'une autre organisation")
        except ErreurFederation as refus:
            raise ErreurFederation(refus.code, f"{p.name!r} : {refus.message}") from refus
        if (dossier / f"{i.nom}.crt").exists():
            deja.append(i.nom)
        elif i.nom in neuves:
            raise ErreurFederation("identifiant_en_double", f"{p.name!r} : {i.nom} est demandé deux fois")
        else:
            neuves[i.nom] = i, cle
    if not neuves:
        raise ErreurFederation("rien_a_certifier", f"{source} : aucune demande sans certificat")
    return dossier, list(neuves.values()), deja


def _organisation(ac: x509.Certificate) -> str:
    controler_ac(ac)
    noms = ac.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return l.identifiant(noms[0].value if len(noms) == 1 else None, "organisation")


def certifier(ac: x509.Certificate, cle_ac: ec.EllipticCurvePrivateKey, demandes: list[tuple[Identite, ec.EllipticCurvePublicKey]],
              maintenant: datetime) -> dict[str, str]:
    """nom -> certificat, chacun jugé comme les services le jugeront."""
    organisation, rendus = _organisation(ac), {}
    for i, cle in demandes:
        rendus[i.nom] = signer_feuille(ac, cle_ac, cle, i.sujet, i.usage, maintenant, VIE, i.noms_serveur)
        verifier_feuille(rendus[i.nom], organisation, (ac,), (), frozenset(), maintenant, serveur=bool(i.adresses))
    return rendus


def _cle_locale(dossier: Path, nom: str) -> ec.EllipticCurvePublicKey:
    chemin = dossier / f"{nom}.cle"
    texte = _lire(chemin, ph.MAX_COFFRE)
    if texte.startswith("{"):                      # clé fermée par une phrase : sa demande, à côté, porte la même clé publique
        return lire_demande(_lire(dossier / A_CERTIFIER / f"{nom}.demande", MAX_CSR))[1]
    if chemin.stat().st_mode & 0o077:
        raise ErreurFederation("fichier_expose", f"{chemin} : une clé ne doit être lisible que par son propriétaire (chmod 600)")
    try:
        cle = serialization.load_pem_private_key(texte.encode(), None)
    except ILLISIBLE as exc:
        raise ErreurFederation("cle_refusee", f"{chemin} : clé illisible") from exc
    if not isinstance(cle, ec.EllipticCurvePrivateKey):
        raise ErreurFederation("cle_refusee", f"{chemin} : clé ECDSA attendue")
    return cle.public_key()


def installer(source: Path, dossier: Path, maintenant: datetime) -> tuple[x509.Certificate, list[str]]:
    """Range les certificats des clés de ce dossier. (autorité de l'organisation, noms installés)."""
    pem_ac = _lire(source / AC, MAX_CERT_PEM)
    ac = lire_certificat(pem_ac)
    organisation, textes = _organisation(ac), dict[Path, str]()
    if not (dossier / AC).exists():
        textes[dossier / AC] = pem_ac
    elif lire_certificat(_lire(dossier / AC, MAX_CERT_PEM)) != ac:
        raise ErreurFederation("autorite_changee", f"{dossier / AC} : une autre autorité est déjà installée ici")
    noms = [n for p in _fichiers(dossier, ".cle") if (source / f"{(n := p.name.removesuffix('.cle'))}.crt").exists() and not (dossier / f"{n}.crt").exists()]
    if not noms:
        raise ErreurFederation("rien_a_installer", f"{source} : aucun certificat pour une clé de {dossier} qui en attend un")
    for nom in noms:
        pem = _lire(source / f"{nom}.crt", MAX_CERT_PEM)
        v = verifier_feuille(pem, organisation, (ac,), (), frozenset(), maintenant, serveur="+" in nom or nom.startswith(SERVEUR))
        if v.cn != nom.partition("+")[0] or _der(v.cle) != _der(_cle_locale(dossier, nom)):
            raise ErreurFederation("cle_refusee", f"{nom}.crt n'est pas le certificat de la clé de cette machine")
        textes[dossier / f"{nom}.crt"] = pem
    ecrire_tous(textes)
    return ac, noms


def _chemin(d: Path) -> Path:
    return d.expanduser().absolute()


def _demander(args: argparse.Namespace) -> None:
    dossier, voulu = _chemin(args.dossier), dict(groupe=args.groupe, adresses=args.adresse, numero=args.numero)
    prevues, phrase = identites(args.role, args.nom, **voulu), None
    _exiger_absents(dossier / f"{i.nom}.cle" for i in prevues)
    if args.role == "secours":
        phrase = ad.phrase_neuve()
    for i, vue in demander(dossier, args.role, args.nom, **voulu, phrase=phrase):
        print(f"{i} — empreinte : {vue}")
    print(f"Apportez {dossier / A_CERTIFIER} hors ligne pour « certifier » (aucun secret dedans). Les clés restent ici.")


def _certifier(args: argparse.Namespace) -> None:
    ad.exiger_terminal()
    autorites = _chemin(args.autorites)
    ac, _ = ad.lire_autorite(autorites, "organisation")
    organisation, maintenant = _organisation(ac), maintenant_utc()
    if not valide_a(ac, maintenant):
        raise ErreurFederation("horloge_fausse", f"cette machine se croit le {maintenant:%Y-%m-%d}, hors de la vie de l'autorité "
                                                 f"({ac.not_valid_before_utc:%Y-%m-%d} à {ac.not_valid_after_utc:%Y-%m-%d}) : réglez sa date")
    dossier, demandes, deja = lire_demandes(_chemin(args.demandes), organisation)
    for nom in deja:
        print(f"{nom} a déjà son certificat : laissé tel quel.")
    print(f"À certifier pour {organisation}. Chaque empreinte doit être celle que la machine a montrée :\n")
    for i, cle in demandes:
        print(f"   {i}\n      {i.pourra}\n      empreinte : {courte(_empreinte_cle(cle))}")
    print(f"\nDate de cette machine : {maintenant:%Y-%m-%d %H:%M} (temps universel). Hors ligne, une horloge est souvent fausse, et les certificats avec elle :\n"
          "comparez avec une montre avant de continuer.")
    if input(f"\nTapez « oui » pour certifier {'ces ' + str(len(demandes)) + ' demandes' if len(demandes) > 1 else 'cette demande'} : ").strip().lower() != "oui":
        raise ErreurFederation("refuse", "rien n'est certifié")
    ouverte: list[ec.EllipticCurvePrivateKey] = []
    ad.phrase_tapee("Phrase de l'organisation (rien ne s'affiche) : ", lambda p: ouverte.append(ad.ouvrir_autorite(autorites, "organisation", p)[1]))
    rendus = certifier(ac, ouverte[0], demandes, maintenant)
    textes = {dossier / f"{nom}.crt": pem for nom, pem in rendus.items()}
    pem_ac = ac.public_bytes(serialization.Encoding.PEM).decode("ascii")
    if not (dossier / AC).exists():
        textes[dossier / AC] = pem_ac
    elif lire_certificat(_lire(dossier / AC, MAX_CERT_PEM)) != ac:
        raise ErreurFederation("autorite_changee", f"{dossier / AC} : ce dossier contient déjà l'autorité d'une autre organisation")
    ecrire_tous(textes)
    print(f"Certificats écrits dans {dossier}, valables jusqu'au {min(maintenant + VIE, ac.not_valid_after_utc):%Y-%m-%d}.\n"
          f"Empreinte de l'autorité, que « installer » montrera : {empreinte_montree(ac)}")


def _installer(args: argparse.Namespace) -> None:
    ac, noms = installer(_chemin(args.source), _chemin(args.dossier), maintenant_utc())
    print(f"Installés : {', '.join(noms)}.\nAutorité {_organisation(ac)}, empreinte : {empreinte_montree(ac)}. "
          "Elle doit être celle montrée par « certifier ».")


def ajouter_commandes(commandes: argparse._SubParsersAction) -> None:
    c = commandes.add_parser("demander", help="crée ici la clé d'un membre et sa demande de certificat")
    c.add_argument("role", choices=ROLES)
    c.add_argument("nom", help="zone, machine, passerelle ou organisation : un nom neutre")
    c.add_argument("--dossier", type=Path, required=True, help="dossier d'identité de cette machine")
    c.add_argument("--groupe", help="groupe d'un agent : celui de son sous-contrôleur (sans lui, le groupe du contrôleur)")
    c.add_argument("--adresse", action="append", default=[], help="nom ou adresse IP d'un serveur, autant de fois que nécessaire")
    c.add_argument("--numero", type=int, help="secours d'une organisation qui a des successeurs : 1, 2 ou 3")
    c.set_defaults(faire=_demander)
    c = commandes.add_parser("certifier", help="hors ligne : signe une demande, ou toutes celles d'un dossier")
    c.add_argument("demandes", type=Path, help="fichier .demande, ou dossier qui en contient")
    c.add_argument("--autorites", type=Path, required=True, help="une des copies de l'organisation")
    c.set_defaults(faire=_certifier)
    c = commandes.add_parser("installer", help="range les certificats rendus, à côté des clés de cette machine")
    c.add_argument("source", type=Path, help="dossier rendu par « certifier »")
    c.add_argument("--dossier", type=Path, required=True, help="dossier d'identité de cette machine")
    c.set_defaults(faire=_installer)
