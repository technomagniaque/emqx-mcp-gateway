"""``confiance.json`` : qui l'on connaît. Fichier local, jamais reçu du réseau (§ 2).

    {"v": 1,
     "organisations": {"organisation-a": {"ac_pem": "…", "ac_appareils_pem": "…", "revoquee": false}},
     "zones": {"zone-a": {"organisations": ["organisation-a"], "criticite": "standard",
                          "controleurs": {"organisation-a": "claude@serveur-a"}}},
     "certificats_revoques": ["<SHA-256 hex>"]}

``ac_pem`` : ancres hors ligne, qui émettent tout membre. ``ac_appareils_pem`` : ancres en ligne du service d'inscription, qui
n'émettent que des agents et des téléphones ; vide si l'organisation n'en a pas. Chacune est épinglée, aucune chaîne reçue du réseau n'est suivie.

Une zone ne déclare ici que les zones et les organisations avec lesquelles elle échange. Les listes de
révocation signées (``revocations.py``) s'ajoutent en mémoire à ``certificats_revoques``, sans rien en retirer.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import lecture as l
from .adresses import Adresse, correspond, lire_adresse
from .certificats import CertificatVerifie, controler_ac, empreinte, lire_certificat, verifier_feuille
from .erreurs import ErreurFederation
from .membres import Type, est_secours, lire_cn

MAX_CONFIANCE = 1024 * 1024
CRITICITES = ("standard", "critique", "production_critique")
_BLOC_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


@dataclass(frozen=True)
class Exclusions:
    """Contenu d'une liste de révocation vérifiée."""

    revoques: frozenset[str]       # empreintes de certificats
    groupes: frozenset[str]        # sous-contrôleurs révoqués : eux et tout leur groupe
    gardes: frozenset[str] = frozenset()     # documents qui survivent à la révocation de leur signataire
    agit: bool = True              # faux pour un secours révoqué : sa liste ne compte plus que pour juger un secours


@dataclass(frozen=True)
class Organisation:
    ancres: tuple[x509.Certificate, ...]                  # hors ligne
    ancres_appareils: tuple[x509.Certificate, ...]        # en ligne : agents et téléphones seulement
    revoquee: bool


@dataclass(frozen=True)
class Zone:
    organisations: tuple[str, ...]
    criticite: str
    controleurs: Mapping[str, Adresse]        # organisation -> adresse de son contrôleur dans la zone

    def est_controleur(self, adresse: Adresse, organisation: str | None = None) -> bool:
        return any(correspond(c, adresse) for o, c in self.controleurs.items() if organisation in (None, o))


def _ancres(valeur: Any, nom: str) -> tuple[x509.Certificate, ...]:
    pem = l.chaine(65536)(valeur, nom)
    blocs = _BLOC_PEM_RE.findall(pem)
    if not blocs or _BLOC_PEM_RE.sub("", pem).strip():
        raise ErreurFederation("certificat_invalide", f"{nom} : certificats PEM attendus, rien d'autre")
    ancres = tuple(lire_certificat(bloc) for bloc in blocs)
    for ancre in ancres:
        controler_ac(ancre)
    return ancres


def _ancres_ou_rien(valeur: Any, nom: str) -> tuple[x509.Certificate, ...]:
    return () if valeur == "" else _ancres(valeur, nom)


def _cles(ancres: Iterable[x509.Certificate]) -> set[bytes]:
    return {x509.SubjectKeyIdentifier.from_public_key(a.public_key()).digest for a in ancres}


def _criticite(valeur: Any, nom: str) -> str:
    if valeur not in CRITICITES:
        raise ErreurFederation("champ_invalide", f"{nom} : criticité inconnue")
    return valeur


def _controleur(valeur: Any, nom: str) -> Adresse:
    adresse = lire_adresse(valeur, nom)
    l.machine_origine(adresse.machine, nom)
    return adresse


def _table(valeur: Any, nom: str) -> dict[str, Any]:
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", f"{nom} : objet attendu")
    return {l.identifiant(cle, nom): v for cle, v in valeur.items()}


def _ecarte(cert: CertificatVerifie, signataire: str, liste: Exclusions) -> bool:
    auteur = lire_cn(signataire)
    if auteur.type is Type.SOUSCONTROLEUR:
        # Il ne révoque que dans son groupe, un appareil à la fois : ni lui-même, ni un contrôleur, ni une autorité.
        return cert.ou == l.separer_numero(auteur.nom)[0] and cert.empreinte in liste.revoques
    chef = l.separer_numero(cert.membre.nom)[0] if cert.membre.type is Type.SOUSCONTROLEUR else None
    return bool(({cert.empreinte} | cert.ac_appareils) & liste.revoques) or cert.ou in liste.groupes or chef in liste.groupes


class Confiance:
    def __init__(self, organisations: dict[str, Organisation], zones: dict[str, Zone], revoques: frozenset[str],
                 listes: Mapping[tuple[str, str, str | None], Exclusions] | None = None):
        self.organisations = organisations
        self.zones = zones
        self.revoques = revoques
        self.listes = dict(listes or {})

    def avec_revocations(self, organisation: str, signataire: str, revoques: Iterable[str],
                         groupes: Iterable[str] = (), *, gardes: Iterable[str] = (), pour_zone: str | None = None,
                         agit: bool = True) -> Confiance:
        """Copie qui tient compte d'une liste **déjà vérifiée**. Elle n'agit que sur les certificats de
        ``organisation`` : une organisation ne peut pas exclure les membres d'une autre."""
        return Confiance(self.organisations, self.zones, self.revoques,
                         {**self.listes, (organisation, signataire, pour_zone): Exclusions(
                             frozenset(revoques), frozenset(groupes), frozenset(gardes), agit)})

    @classmethod
    def lire(cls, brut: str | bytes) -> Confiance:
        champs = l.lire_champs(l.lire_objet(brut, MAX_CONFIANCE), {
            "v": l.version_1, "organisations": _table, "zones": _table,
            "certificats_revoques": l.liste(l.empreinte_sha256, 10000)}, "confiance")
        organisations: dict[str, Organisation] = {}
        cles_vues: set[bytes] = set()
        for nom, brute in champs["organisations"].items():
            o = l.lire_champs(brute, {"ac_pem": _ancres, "ac_appareils_pem": _ancres_ou_rien,
                                       "revoquee": l.booleen}, f"organisation {nom}")
            cles, cles_appareils = _cles(o["ac_pem"]), _cles(o["ac_appareils_pem"])
            if cles & cles_appareils:
                raise ErreurFederation("ac_partagee", "l'autorité hors ligne et celle des appareils ont chacune leur clé")
            cles |= cles_appareils
            if cles & cles_vues:
                # Une AC commune permettrait à une organisation de signer au nom de l'autre.
                raise ErreurFederation("ac_partagee", "deux organisations ne partagent jamais une autorité")
            cles_vues |= cles
            organisations[nom] = Organisation(o["ac_pem"], o["ac_appareils_pem"], o["revoquee"])
        zones: dict[str, Zone] = {}
        for nom, brute in champs["zones"].items():
            z = l.lire_champs(brute, {"organisations": l.liste(l.identifiant, 16), "criticite": _criticite,
                                      "controleurs": _table}, f"zone {nom}")
            gestionnaires = z["organisations"]
            if not gestionnaires or len(set(gestionnaires)) != len(gestionnaires):
                raise ErreurFederation("champ_invalide", f"zone {nom} : organisations absentes ou en double")
            if any(o not in organisations for o in gestionnaires):
                raise ErreurFederation("organisation_inconnue", f"zone {nom} : organisation non déclarée")
            if not z["controleurs"].keys() <= set(gestionnaires):
                raise ErreurFederation("organisation_hors_zone", f"zone {nom} : contrôleur d'une autre organisation")
            zones[nom] = Zone(gestionnaires, z["criticite"], {
                o: _controleur(a, f"zone {nom}.controleurs") for o, a in z["controleurs"].items()})
        return cls(organisations, zones, frozenset(champs["certificats_revoques"]))

    @classmethod
    def charger(cls, chemin: str | Path) -> Confiance:
        """Un fichier absent ou illisible est une erreur, jamais une configuration par défaut."""
        try:
            return cls.lire(Path(chemin).read_bytes())
        except OSError as exc:
            raise ErreurFederation("confiance_illisible", f"{chemin} : {exc.strerror}") from exc

    def zone(self, nom: str) -> Zone:
        if nom not in self.zones:
            raise ErreurFederation("zone_inconnue", f"zone inconnue : {nom}")
        return self.zones[nom]

    def verifier(self, cert_pem: str, organisation: str, maintenant: datetime,
                 document: str | None = None) -> CertificatVerifie:
        """``document`` : SHA-256 du corps signé, quand c'est un document qui peut survivre à son signataire."""
        o = self._organisation(organisation)
        cert = verifier_feuille(cert_pem, organisation, o.ancres, o.ancres_appareils, self.revoques, maintenant)
        return replace(cert, garde=self._garde(cert, document))

    def verifier_serveur(self, cert_pem: str, organisation: str, maintenant: datetime) -> str:
        """Nom qualifié de la passerelle qui présente ce certificat TLS : c'est lui que porte le dernier saut des messages qu'elle
        remet. Émis **hors ligne**, usage serveur seul : la clé du serveur MQTT, volée, ne signe aucun saut."""
        cert = verifier_feuille(cert_pem, organisation, self._organisation(organisation).ancres, (), self.revoques, maintenant, True)
        if cert.membre.type is not Type.PASSERELLE:
            raise ErreurFederation("type_refuse", "ce serveur n'est pas une passerelle")
        self._garde(cert, None)
        return cert.nom

    def _organisation(self, organisation: str) -> Organisation:
        o = self.organisations.get(organisation)
        if o is None:
            raise ErreurFederation("organisation_inconnue", f"organisation inconnue : {organisation}")
        if o.revoquee:
            raise ErreurFederation("organisation_revoquee", f"organisation révoquée : {organisation}")
        return o

    def _garde(self, cert: CertificatVerifie, document: str | None) -> bool:
        """Lève si une liste écarte ``cert``. Vrai s'il est écarté mais que **toutes** les listes qui comptent gardent
        ``document`` : une seule ne suffit pas, sinon une clé volée ferait garder les documents du voleur.

        Le secours passe avant les contrôleurs. Il faut deux **autres** noms de secours pour révoquer un secours, et un
        contrôleur volé n'écarte donc pas ce qui sert à le révoquer."""
        listes = [(s, x) for (o, s, _), x in self.listes.items() if o == cert.organisation]
        du_secours = [(s, x) for s, x in listes if est_secours(s, cert.organisation)]
        if est_secours(cert.cn, cert.organisation):
            contre = [(s, x) for s, x in du_secours if s != cert.cn and cert.empreinte in x.revoques]
            if len({s for s, _ in contre}) < 2:
                return False
        else:
            contre = [(s, x) for s, x in du_secours if x.agit and _ecarte(cert, s, x)]
            if not contre:
                contre = [(s, x) for s, x in listes if x.agit and _ecarte(cert, s, x)]
                if contre and cert.membre.type is not Type.SOUSCONTROLEUR:
                    document = None         # un contrôleur ne garde que les documents d'un sous-contrôleur
        for _, liste in contre:
            if document is None or document not in liste.gardes:
                if ({cert.empreinte} | cert.ac_appareils) & liste.revoques:
                    raise ErreurFederation("certificat_revoque", "certificat révoqué par son organisation")
                raise ErreurFederation("groupe_revoque", "sous-contrôleur révoqué, avec tout son groupe")
        return bool(contre)

    def groupe_exclu(self, organisation: str, groupe: str) -> bool:
        return any(o == organisation and x.agit and groupe in x.groupes for (o, _, _), x in self.listes.items())

    def signe_pour(self, cert: CertificatVerifie, zone: str, mandat: int) -> bool:
        """**Seul endroit** qui dit qui signe au nom de ``zone`` sous ce mandat : son contrôleur, ou le certificat
        de secours, pour leur organisation. ``mandat`` ne change rien en v1 ; il servira au relais d'un contrôleur
        en panne, et d'ici là un sous-contrôleur est toujours refusé."""
        return (cert.organisation in self.zone(zone).organisations
                and (cert.cn == f"controleur-{zone}" or est_secours(cert.cn, cert.organisation)))

    def revoque_pour(self, cert: CertificatVerifie, pour_zone: str | None) -> bool:
        """**Seul endroit** qui dit qui publie une liste de révocation : au nom d'une zone, son contrôleur ; en son
        propre nom, un secours ou un sous-contrôleur. Le relais d'un contrôleur s'ouvrira ici."""
        if pour_zone is None:
            return est_secours(cert.cn, cert.organisation) or cert.membre.type is Type.SOUSCONTROLEUR
        zone = self.zones.get(pour_zone)
        return zone is not None and cert.organisation in zone.organisations and cert.cn == f"controleur-{pour_zone}"

    def garde_des_documents(self, cert: CertificatVerifie) -> bool:
        """**Seul endroit** qui dit qui peut garder les documents d'un signataire révoqué : le secours, et un contrôleur
        pour ceux d'un sous-contrôleur (``_garde`` ignore le reste)."""
        return est_secours(cert.cn, cert.organisation) or cert.membre.type is Type.CONTROLEUR

    def signe_pour_groupe(self, cert: CertificatVerifie, zone: str, groupe: str | None, mandat: int) -> bool:
        """Toute la zone (``None``) : le contrôleur ou le secours. Un groupe : son sous-contrôleur seulement."""
        if groupe is None:
            return self.signe_pour(cert, zone, mandat)
        return cert.membre.type is Type.SOUSCONTROLEUR and l.separer_numero(cert.membre.nom)[0] == groupe

    def regle_la_zone(self, certs: Sequence[CertificatVerifie]) -> bool:
        """**Seul endroit** qui dit qui fixe les réglages d'une zone : des secours, sous des noms différents. Combien il en
        faut : ``reglages.exiger_seuil``."""
        return bool(certs) and all(est_secours(c.cn, c.organisation) for c in certs) and len({c.cn for c in certs}) == len(certs)

    def exiger_gestion(self, organisation: str, zone: str) -> None:
        if organisation not in self.zone(zone).organisations:
            raise ErreurFederation("organisation_hors_zone", f"{organisation} ne gère pas la zone {zone}")

    def ancre_des_appareils(self, organisation: str, marque: str) -> bool | None:
        """Vrai si cette autorité est épinglée pour les appareils, faux si elle l'est comme autorité hors ligne, sinon ``None``."""
        o = self.organisations[organisation]
        if marque in map(empreinte, o.ancres):
            return False
        return True if marque in map(empreinte, o.ancres_appareils) else None

    def pem_des_appareils(self, organisation: str) -> str:
        """Toutes les autorités d'appareils épinglées : pendant le passage à la suivante, les certificats des deux sont présentés."""
        return "".join(a.public_bytes(serialization.Encoding.PEM).decode("ascii") for a in self._organisation(organisation).ancres_appareils)
