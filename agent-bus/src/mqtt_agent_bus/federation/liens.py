"""Certificats de lien (contrat § 2) : ils ouvrent à **un** membre la porte du serveur MQTT d'**une** passerelle, et ne signent rien.

Mosquitto n'y lit que le CN. Notre code y lit en plus un champ (URI du ``subjectAltName``) qui nomme le membre en entier et la passerelle :

    agentbus-lien:v1:<organisation>/<CN du membre>:<organisation>/passerelle-<id>

Deux organisations peuvent avoir un membre de même CN ; sur une même passerelle, l'un prendrait le sujet de l'autre. Le registre retient donc à qui chaque CN a été
donné, et le refuse à tout autre."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..inscription.autorite import signer_feuille
from . import lecture as l
from .certificats import ILLISIBLE, controler_ac, emis_par, lire_certificat, valide_a
from .erreurs import ErreurFederation
from .membres import Type, lire_cn

VIE = timedelta(days=365)                          # la moitié d'un certificat de membre : volé et oublié, il s'éteint plus tôt
ENTETE = "agentbus-lien:v1:"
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


def emettre(ac: x509.Certificate, cle_ac: ec.EllipticCurvePrivateKey, lien: Lien, cle: ec.EllipticCurvePublicKey, maintenant: datetime) -> str:
    champ = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"{ENTETE}{lien.membre}:{lien.passerelle}")])
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, lien.cn)])
    pem = signer_feuille(ac, cle_ac, cle, nom, ExtendedKeyUsageOID.CLIENT_AUTH, maintenant, VIE, champ)
    juger(pem, ac, lien.membre, lien.passerelle, maintenant)
    return pem


def lire_lien(pem: str) -> Lien:
    """Ce que le certificat dit de lui-même ; ``juger`` vérifie qui le dit."""
    cert = lire_certificat(pem)
    try:
        champs = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        noms = [a.value for a in cert.subject]
    except x509.ExtensionNotFound:
        champs, noms = [], []
    except ILLISIBLE as exc:
        raise ErreurFederation("certificat_invalide", "certificat illisible") from exc
    if len(champs) != 1 or not isinstance(champs[0], x509.UniformResourceIdentifier) or not champs[0].value.startswith(ENTETE) \
            or champs[0].value.count(":") != 3:
        raise ErreurFederation("lien_refuse", "ce certificat n'est pas un certificat de lien : il ne dit pas pour quel membre ni pour quelle passerelle")
    membre, _, passerelle = champs[0].value.removeprefix(ENTETE).partition(":")
    lien = Lien(membre, passerelle)
    if noms != [lien.cn]:
        raise ErreurFederation("lien_refuse", f"ce certificat de lien est au nom de {noms}, mais dit être pour {membre}")
    return lien


def juger(pem: str, ac: x509.Certificate, membre: str, passerelle: str, maintenant: datetime) -> None:
    """Refuse un lien qui n'est pas de cette autorité, pas pour ce membre, pas pour cette passerelle, ou plus valable."""
    controler_ac(ac)
    cert = lire_certificat(pem)
    if not emis_par(cert, ac):
        raise ErreurFederation("certificat_non_reconnu", "certificat de lien d'une autre autorité")
    lien = lire_lien(pem)
    if lien.membre != membre:
        raise ErreurFederation("lien_d_un_autre_membre", f"ce certificat de lien est pour {lien.membre}, il faut {membre}")
    if lien.passerelle != passerelle:
        raise ErreurFederation("lien_d_une_autre_passerelle", f"ce certificat de lien ouvre {lien.passerelle}, il faut {passerelle}")
    if not valide_a(cert, maintenant) or not valide_a(ac, maintenant):
        raise ErreurFederation("certificat_expire", "certificat de lien expiré ou pas encore valide")


def lire_registre(texte: str | None) -> dict[str, str]:
    """nom qualifié -> CN. ``None`` : aucun lien n'a encore été émis."""
    if texte is None:
        return {}
    c = l.lire_champs(l.lire_objet(texte, MAX_REGISTRE), {"v": l.version_1, "liens": l.quelconque}, "registre des liens")["liens"]
    if not isinstance(c, dict) or any(l.nom_qualifie(m, "registre des liens").partition("/")[2] != cn for m, cn in c.items()) or len(set(c.values())) != len(c):
        raise ErreurFederation("registre_abime", "registre des liens incohérent : reprendre l'autre copie")
    return dict(c)


def ecrire_registre(registre: Mapping[str, str]) -> str:
    return l.ecrire_json({"v": 1, "liens": dict(sorted(registre.items()))})


def inscrire(registre: Mapping[str, str], liens: Iterable[Lien]) -> dict[str, str]:
    """Registre complété. Un nom donné ne se reprend jamais, même après la fin du certificat."""
    neuf, qui = dict(registre), {cn: m for m, cn in registre.items()}
    for x in liens:
        if qui.setdefault(x.cn, x.membre) != x.membre:
            raise ErreurFederation("nom_deja_donne", f"{x.cn} est déjà le nom de {qui[x.cn]} sur vos passerelles : {x.membre} y prendrait ses messages. "
                                                     "Cette organisation doit donner un autre nom à ce membre")
        neuf[x.membre] = x.cn
    return neuf
