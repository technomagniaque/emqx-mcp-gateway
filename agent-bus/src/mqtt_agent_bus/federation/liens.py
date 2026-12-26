"""Certificats de lien (contrat § 2) : ils ouvrent à **un** membre la porte du serveur MQTT d'**une** passerelle, et ne signent rien.

Mosquitto n'y lit que le CN. Notre code y lit en plus un champ (URI du ``subjectAltName``) qui nomme le membre en entier et la passerelle :

    agentbus-lien:v1:<organisation>/<CN du membre>:<organisation>/passerelle-<id>
    agentbus-service:v1:<organisation>/passerelle-<id>                               le service de la passerelle, sur son propre serveur

Deux organisations peuvent avoir un membre de même CN ; sur une même passerelle, l'un prendrait le sujet de l'autre. Le registre retient donc à qui chaque CN a été
donné, et le refuse à tout autre."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..inscription.autorite import MARGE_HORLOGE, signer_feuille
from . import lecture as l
from .certificats import ILLISIBLE, controler_ac, emis_par, lire_certificat, valide_a
from .erreurs import ErreurFederation
from .membres import Type, lire_cn
from .mosquitto import nom_de_service

VIE = timedelta(days=365)                          # la moitié d'un certificat de membre : volé et oublié, il s'éteint plus tôt
ENTETE, ENTETE_SERVICE = "agentbus-lien:v1:", "agentbus-service:v1:"
SUITE_AC = " liens"                                # CN de l'autorité : ``<organisation> liens``
MAX_CN = 64
PREVENIR = timedelta(days=60)                      # le renouveler demande un voyage hors ligne
MAX_REGISTRE = 1024 * 1024
MEMBRES = (Type.CONNECTEUR, Type.PASSERELLE)       # un appareil présente son propre certificat, sur une écoute à part


@dataclass(frozen=True)
class Lien:
    membre: str                                    # nom qualifié
    passerelle: str                                # nom qualifié

    def __post_init__(self) -> None:
        lire_cn(l.nom_qualifie(self.membre, "membre").partition("/")[2], MEMBRES)
        lire_cn(l.nom_qualifie(self.passerelle, "passerelle").partition("/")[2], (Type.PASSERELLE,))
        if self.membre == self.passerelle:
            raise ErreurFederation("lien_refuse", "une passerelle n'a pas de lien vers elle-même")

    @property
    def cn(self) -> str:
        return self.membre.partition("/")[2]

    @property
    def champ(self) -> str:
        return f"{ENTETE}{self.membre}:{self.passerelle}"


@dataclass(frozen=True)
class Service:
    """Le service d'une passerelle sur son propre serveur, où lui seul voit tout. Son nom n'est celui d'aucun membre possible."""

    passerelle: str                                # nom qualifié

    def __post_init__(self) -> None:
        lire_cn(l.nom_qualifie(self.passerelle, "passerelle").partition("/")[2], (Type.PASSERELLE,))
        exiger_nom_court(self.cn)

    @property
    def cn(self) -> str:
        return nom_de_service(self.passerelle.partition("/")[2])

    @property
    def membre(self) -> str:
        """Sa place au registre."""
        return nom_de_service(self.passerelle)

    @property
    def champ(self) -> str:
        return ENTETE_SERVICE + self.passerelle


def exiger_nom_court(cn: str) -> None:
    if len(cn) > MAX_CN:
        raise ErreurFederation("champ_invalide", f"nom de passerelle trop long : {MAX_CN - len(nom_de_service('passerelle-'))} caractères au plus après « passerelle- »")


def porte(membre: str, passerelle: str) -> Lien | Service:
    """Ce que ``membre`` peut avoir pour entrer sur le serveur de ``passerelle``."""
    return Service(passerelle) if membre == nom_de_service(passerelle) else Lien(membre, passerelle)


def organisation_des_liens(ac: x509.Certificate) -> str:
    noms = [a.value for a in ac.subject]
    if len(noms) != 1 or not isinstance(noms[0], str) or not noms[0].endswith(SUITE_AC):
        raise ErreurFederation("certificat_non_reconnu", "ce n'est pas l'autorité « liens » d'une organisation")
    return l.identifiant(noms[0].removesuffix(SUITE_AC), "organisation")


def emettre(ac: x509.Certificate, cle_ac: ec.EllipticCurvePrivateKey, lien: Lien | Service, cle: ec.EllipticCurvePublicKey, maintenant: datetime) -> str:
    champ = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(lien.champ)])
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, lien.cn)])
    pem = signer_feuille(ac, cle_ac, cle, nom, ExtendedKeyUsageOID.CLIENT_AUTH, maintenant, VIE, champ)
    juger(pem, ac, lien.membre, lien.passerelle, maintenant)
    return pem


def lire_champ(texte: str) -> Lien | Service:
    """Relu en reconstruisant le lien, puis comparé : une seule écriture par lien."""
    membre, _, passerelle = texte.removeprefix(ENTETE).partition(":")
    try:
        lien = Service(texte.removeprefix(ENTETE_SERVICE)) if texte.startswith(ENTETE_SERVICE) else Lien(membre, passerelle)
    except ErreurFederation as exc:
        raise ErreurFederation("lien_refuse", f"certificat de lien mal rempli ({exc.message})") from exc
    if lien.champ != texte:
        raise ErreurFederation("lien_refuse", "certificat de lien mal rempli")
    return lien


def lire_lien(pem: str) -> Lien | Service:
    """Ce que le certificat dit de lui-même ; ``juger`` vérifie qui le dit."""
    cert = lire_certificat(pem)
    try:
        champs = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        noms = [a.value for a in cert.subject]
    except x509.ExtensionNotFound:
        champs, noms = [], []
    except ILLISIBLE as exc:
        raise ErreurFederation("certificat_invalide", "certificat illisible") from exc
    if len(champs) != 1 or not isinstance(champs[0], x509.UniformResourceIdentifier) or not champs[0].value.startswith((ENTETE, ENTETE_SERVICE)):
        raise ErreurFederation("lien_refuse", "ce certificat n'est pas un certificat de lien : il ne dit pas pour quel membre ni pour quelle passerelle")
    lien = lire_champ(champs[0].value)
    if noms != [lien.cn]:
        raise ErreurFederation("lien_refuse", f"ce certificat de lien est au nom de {noms}, mais dit être pour {lien.membre}")
    return lien


def juger(pem: str, ac: x509.Certificate, membre: str, passerelle: str, maintenant: datetime) -> None:
    """Refuse un lien qui n'est pas de cette autorité, pas pour ce membre, pas pour cette passerelle, ou plus valable."""
    controler_ac(ac)
    if not emis_par(lire_certificat(pem), ac):
        raise ErreurFederation("certificat_non_reconnu", "certificat de lien d'une autre autorité")
    juger_sans_autorite(pem, membre, passerelle, maintenant)
    if passerelle.partition("/")[0] != (qui := organisation_des_liens(ac)):
        raise ErreurFederation("passerelle_etrangere", f"{passerelle} n'est pas une passerelle de {qui} : sa propre organisation doit émettre ce certificat")
    if not valide_a(ac, maintenant):
        raise ErreurFederation("certificat_expire", "autorité des liens expirée ou pas encore valide")


def juger_sans_autorite(pem: str, membre: str, passerelle: str, maintenant: datetime) -> datetime:
    """Au démarrage d'un membre : le serveur jugera l'autorité, mais ne dirait pas pourquoi il refuse le reste. Renvoie la fin du lien."""
    lien = lire_lien(pem)
    if lien.membre != membre:
        raise ErreurFederation("lien_d_un_autre_membre", f"ce certificat de lien est pour {lien.membre}, il faut {membre}")
    if lien.passerelle != passerelle:
        raise ErreurFederation("lien_d_une_autre_passerelle", f"ce certificat de lien ouvre {lien.passerelle}, il faut {passerelle}")
    if not valide_a(cert := lire_certificat(pem), maintenant):
        raise ErreurFederation("certificat_expire", "certificat de lien expiré ou pas encore valide")
    return cert.not_valid_after_utc


@dataclass(frozen=True)
class Emis:
    """Un lien émis. Son numéro suffit à le révoquer, même quand personne n'a gardé le certificat."""

    passerelle: str
    serie: int
    fin: datetime
    revoque: datetime | None = None


Registre = dict[str, tuple[Emis, ...]]             # nom qualifié du membre -> tous ses liens


def _serie(valeur: object, nom: str) -> int:
    if not isinstance(valeur, str) or not re.fullmatch(r"[1-9a-f][0-9a-f]{0,39}", valeur):
        raise ErreurFederation("champ_invalide", f"{nom} : numéro de certificat attendu")
    return int(valeur, 16)


_EMIS = {"passerelle": l.nom_qualifie, "serie": _serie, "fin": l.date_utc, "revoque": l.facultatif(l.date_utc)}


def lire_registre(texte: str) -> Registre:
    c = l.lire_champs(l.lire_objet(texte, MAX_REGISTRE), {"v": l.version_1, "liens": l.quelconque}, "registre des liens")["liens"]
    if not isinstance(c, dict):
        raise ErreurFederation("champ_invalide", "registre des liens : objet attendu")
    registre = {m: tuple(Emis(**l.lire_champs(e, _EMIS, "registre des liens")) for e in l.liste(l.quelconque, 1000)(x, "registre des liens")) for m, x in c.items()}
    series = [e.serie for x in registre.values() for e in x]
    noms = {porte(m, e.passerelle).cn for m, x in registre.items() for e in x}
    if len(set(series)) != len(series) or len(noms) != len(registre) or not all(registre.values()):
        raise ErreurFederation("registre_abime", "registre des liens incohérent : reprendre l'autre copie")
    return registre


def ecrire_registre(registre: Registre) -> str:
    texte = l.ecrire_json({"v": 1, "liens": {m: [{"passerelle": e.passerelle, "serie": f"{e.serie:x}", "fin": l.ecrire_date(e.fin),
                                                 "revoque": e.revoque and l.ecrire_date(e.revoque)} for e in x] for m, x in sorted(registre.items())}})
    lire_registre(texte)                           # trop grand ou incohérent, il ne se relirait plus : le dire avant de remplacer le bon
    return texte


def reunir(un: Registre, autre: Registre) -> Registre:
    """Tout ce que l'une ou l'autre copie sait. Une panne entre les deux écritures en laisse une en retard, jamais fausse ; une révocation l'emporte."""
    tous = dict[str, dict[int, Emis]]()
    for registre in (un, autre):
        for membre, liens in registre.items():
            for e in liens:
                connu = tous.setdefault(membre, {}).setdefault(e.serie, e)
                if replace(connu, revoque=None) != replace(e, revoque=None):
                    raise ErreurFederation("registre_abime", f"les deux copies se contredisent sur le lien {e.serie:x} de {membre}")
                dates = [d for d in (connu.revoque, e.revoque) if d]
                tous[membre][e.serie] = replace(connu, revoque=min(dates, default=None))
    return lire_registre(ecrire_registre({m: tuple(x.values()) for m, x in tous.items()}))


def exiger_noms_libres(registre: Registre, liens: Iterable[Lien | Service]) -> None:
    """Un nom donné ne se reprend jamais, même après la fin ou la révocation du lien."""
    qui = {m.partition("/")[2]: m for m in registre}
    for x in liens:
        if qui.setdefault(x.cn, x.membre) != x.membre:
            raise ErreurFederation("nom_deja_donne", f"{x.cn} est déjà le nom de {qui[x.cn]} sur vos passerelles : {x.membre} y prendrait ses messages. "
                                                     "Cette organisation doit donner un autre nom à ce membre")


def inscrire(registre: Registre, pems: Iterable[str]) -> Registre:
    """Registre complété, à écrire **avant** de rendre un certificat."""
    neuf, lus = dict(registre), [(lire_lien(p), lire_certificat(p)) for p in pems]
    exiger_noms_libres(registre, [x for x, _ in lus])
    for x, cert in lus:
        neuf[x.membre] = (*neuf.get(x.membre, ()), Emis(x.passerelle, cert.serial_number, cert.not_valid_after_utc))
    return neuf


def revoquer(registre: Registre, membre: str, maintenant: datetime, passerelle: str | None = None) -> Registre:
    """Révoque les liens de ce membre, vers une passerelle ou vers toutes. La date d'un lien déjà révoqué ne change pas."""
    def vise(e: Emis) -> bool:
        return e.revoque is None and passerelle in (None, e.passerelle)
    liens = registre.get(membre, ())
    if not any(map(vise, liens)):
        raise ErreurFederation("lien_inconnu", f"{membre} n'a aucun lien à révoquer" + (f" vers {passerelle}" if passerelle else ""))
    return {**registre, membre: tuple(replace(e, revoque=maintenant.replace(microsecond=0)) if vise(e) else e for e in liens)}


def liste(ac: x509.Certificate, cle_ac: ec.EllipticCurvePrivateKey, registre: Registre, maintenant: datetime) -> str:
    """Liste de révocation pour Mosquitto (``crlfile``). Expirée, elle fermerait la porte à **tous** : elle dure donc autant que l'autorité, et chaque
    révocation en donne une neuve."""
    c = x509.CertificateRevocationListBuilder().issuer_name(ac.subject).last_update(max(maintenant - MARGE_HORLOGE, ac.not_valid_before_utc)).next_update(ac.not_valid_after_utc)
    for e in (e for x in registre.values() for e in x if e.revoque):
        c = c.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(e.serie).revocation_date(e.revoque).build())
    c = c.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cle_ac.public_key()), critical=False)
    return c.sign(cle_ac, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
