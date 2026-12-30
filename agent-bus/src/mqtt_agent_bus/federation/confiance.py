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
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import lecture as l
from .adresses import Adresse, correspond, lire_adresse
from .certificats import CertificatVerifie, controler_ac, empreinte, lire_certificat, verifier_feuille
from .erreurs import ErreurFederation
from .membres import DE_GROUPE, PRINCIPAL, Type, est_secours, lire_cn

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
    limitee: bool = False          # intérim limité : téléphones et agents seulement
    de_panne: bool = False         # intérim fini ou pour panne : ni un contrôleur, ni un secours
    epargnes: frozenset[str] | None = None    # laissée sans être citée : elle n'écarte pas ces successeurs, et ne dit pas qui a tenu le rôle


@dataclass(frozen=True)
class Releve:
    """Vol déclaré et prouvé (``releve.py``) : qui est écarté pour toujours, et qui tient le rôle du principal."""

    organisation: str
    zone: str
    accuse: tuple[str, str]        # (CN, empreinte du certificat)
    secours: frozenset[tuple[str, str]]       # secours écartés avec lui
    gardes: frozenset[str]         # ses documents qui restent
    du_principal: bool             # faux si l'accusé est un successeur : sa chute désigne le suivant, ou rend le rôle
    titulaire: str | None = None   # nom d'origine du sous-contrôleur qui tient le rôle
    adresse: Adresse | None = None
    complet: bool = False          # sinon, intérim limité
    rendu: str | None = None       # empreinte du nouveau principal, une fois le rôle rendu
    gardes_du_retour: frozenset[str] = frozenset()
    limite: bool = False           # prouvé par le primaire seul, en mode 2
    # Histoire de la zone, la même pour chacun de ses principaux volés :
    tenus: Mapping[str, str] = field(default_factory=dict)    # successeur qui a tenu le rôle un moment -> son niveau
    nommes: frozenset[str] = frozenset()      # successeurs de la dernière succession
    moments: tuple[int, ...] = ()  # secondes Unix où le rôle a changé de mains, dans l'ordre

    def ecarte(self, cert: CertificatVerifie) -> bool:
        return cert.organisation == self.organisation and (cert.cn, cert.empreinte) in {self.accuse, *self.secours}

    def est_titulaire(self, cert: CertificatVerifie) -> bool:
        return cert.membre.type is Type.SOUSCONTROLEUR and l.separer_numero(cert.membre.nom)[0] == self.titulaire


COMPLET, LIMITE = "complet", "limite"


@dataclass(frozen=True)
class Relais:
    """Acte de relais **déjà jugé** (``panne.py``) : qui remplace un principal en panne, sous quel mandat et jusqu'à quand."""

    organisation: str
    zone: str
    nom: str                       # nom d'origine du successeur
    adresse: Adresse
    mandat: int
    fin: datetime
    complet: bool
    actif: bool                    # faux dès que le principal est revenu, ou que l'acte ne vaut plus
    gardes: frozenset[str] = frozenset()      # documents déjà acceptés : ils survivent à la fin de l'acte
    tardives: frozenset[str] = frozenset()    # listes de révocation reçues après l'acte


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
    interims: Mapping[str, Adresse | None] = field(default_factory=dict)      # principal volé -> qui le remplace, ``None`` : personne

    relais: tuple[Relais, ...] = ()           # pour panne : à côté du principal, sans l'écarter

    def est_controleur(self, adresse: Adresse, organisation: str | None = None) -> bool:
        tous = [*{**self.controleurs, **self.interims}.items(), *((r.organisation, r.adresse) for r in self.relais)]
        return any(c is not None and correspond(c, adresse) for o, c in tous if organisation in (None, o))

    def adresse_visee(self, adresse: Adresse) -> Adresse | None:
        """Adresse du principal que remplace cette machine : les droits écrits pour lui valent pour elle."""
        return next((replace(self.controleurs[o], instance=adresse.instance)
                     for o, c in [*self.interims.items(), *((r.organisation, r.adresse) for r in self.relais)]
                     if c is not None and o in self.controleurs and correspond(c, adresse)), None)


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


def _ecarte(cert: CertificatVerifie, signataire: str, pour_zone: str | None, liste: Exclusions) -> bool:
    auteur = lire_cn(signataire)
    if liste.de_panne and cert.membre.type in (Type.CONTROLEUR, Type.ADMIN):
        return False
    if cert.membre.type is Type.SOUSCONTROLEUR and l.separer_numero(cert.membre.nom)[0] in (liste.epargnes or ()):
        return False
    if liste.limitee:
        return cert.membre.type in DE_GROUPE and cert.empreinte in liste.revoques
    if auteur.type is Type.SOUSCONTROLEUR and pour_zone is None:
        # Il ne révoque que dans son groupe, un appareil à la fois : ni lui-même, ni un contrôleur, ni une autorité.
        return cert.ou == l.separer_numero(auteur.nom)[0] and cert.empreinte in liste.revoques
    chef = l.separer_numero(cert.membre.nom)[0] if cert.membre.type is Type.SOUSCONTROLEUR else None
    return bool(({cert.empreinte} | cert.ac_appareils) & liste.revoques) or cert.ou in liste.groupes or chef in liste.groupes


class Confiance:
    def __init__(self, organisations: dict[str, Organisation], zones: dict[str, Zone], revoques: frozenset[str],
                 listes: Mapping[tuple[str, str, str | None], Exclusions] | None = None, releves: Iterable[Releve] = (),
                 relais: Iterable[Relais] = ()):
        self.organisations = organisations
        self.zones = zones
        self.revoques = revoques
        self.listes = dict(listes or {})
        self.releves = tuple(releves)
        self.relais = tuple(relais)

    def avec_revocations(self, organisation: str, signataire: str, revoques: Iterable[str],
                         groupes: Iterable[str] = (), *, gardes: Iterable[str] = (), pour_zone: str | None = None,
                         agit: bool = True, limitee: bool = False, de_panne: bool = False, epargnes: frozenset[str] | None = None) -> Confiance:
        """Copie qui tient compte d'une liste **déjà vérifiée**. Elle n'agit que sur les certificats de
        ``organisation`` : une organisation ne peut pas exclure les membres d'une autre."""
        return Confiance(self.organisations, self.zones, self.revoques,
                         {**self.listes, (organisation, signataire, pour_zone): Exclusions(
                             frozenset(revoques), frozenset(groupes), frozenset(gardes), agit, limitee, de_panne, epargnes)}, self.releves, self.relais)

    def avec_releves(self, releves: Iterable[Releve]) -> Confiance:
        """Copie qui tient compte de vols **déjà jugés**. À faire avant d'appliquer les listes de révocation."""
        releves, zones = tuple(releves), dict(self.zones)
        for v in releves:
            if v.du_principal and v.rendu is None and v.zone in zones:
                z = zones[v.zone]
                zones[v.zone] = replace(z, interims={**z.interims, v.organisation: v.adresse or z.interims.get(v.organisation)})
        return Confiance(self.organisations, zones, self.revoques, self.listes, releves, self.relais)

    def principal_vole(self, organisation: str, zone: str) -> bool:
        """Principal volé, dont le rôle n'est pas encore rendu."""
        return any(v.du_principal and v.rendu is None and (v.organisation, v.zone) == (organisation, zone) for v in self.releves)

    def avec_relais(self, relais: Iterable[Relais]) -> Confiance:
        """Copie qui tient compte de ces actes, **déjà jugés**. À faire après les vols : un vol l'emporte toujours."""
        relais = tuple(replace(r, actif=r.actif and not self.principal_vole(r.organisation, r.zone)) for r in relais)
        zones = {n: replace(z, relais=tuple(r for r in relais if r.actif and r.zone == n)) for n, z in self.zones.items()}
        return Confiance(self.organisations, zones, self.revoques, self.listes, self.releves, relais)

    def a_l_heure(self, maintenant: datetime) -> Confiance:
        """Sans les actes finis depuis que cette confiance a été faite. À appeler avant de juger un message."""
        if all(r.fin > maintenant for r in self.relais if r.actif):
            return self
        return self.avec_relais(replace(r, actif=r.actif and r.fin > maintenant) for r in self.relais)

    def sans_revocation(self) -> Confiance:
        """Pour relire ce qu'un principal, volé depuis, avait signé : la succession qu'il a laissée compte encore."""
        return Confiance(self.organisations, self.zones, frozenset())

    def sous_chaque_interim(self) -> list[Confiance]:
        """Pour relire ce qu'un successeur du principal volé avait signé avant d'être écarté à son tour : ``sans_revocation``, puis avec chacun au rôle."""
        nue, vols = self.sans_revocation(), [v for v in self.releves if v.du_principal]
        noms = {l.separer_numero(lire_cn(v.accuse[0]).nom)[0] for v in self.releves if not v.du_principal}
        noms |= {g for x in self.listes.values() for g in x.groupes} | {n for v in vols if v.rendu for n in v.tenus}
        return [nue, *(nue.avec_releves(replace(v, titulaire=nom, complet=True, rendu=None) for v in vols) for nom in sorted(noms) if vols)]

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
        ecarte = self._garde(cert, document)
        cert = replace(cert, document=document, vu=maintenant)
        return replace(cert, garde=ecarte or document in self.cites(organisation))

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
        listes = [(s, z, x) for (o, s, z), x in self.listes.items() if o == cert.organisation]
        du_secours = [(s, z, x) for s, z, x in listes if est_secours(s, cert.organisation)]
        vols = [v for v in self.releves if v.ecarte(cert)]
        if any(document is None or document not in v.gardes for v in vols):
            raise ErreurFederation("certificat_revoque", "certificat déclaré volé")
        if est_secours(cert.cn, cert.organisation):
            contre = [(s, x) for s, _, x in du_secours if s != cert.cn and cert.empreinte in x.revoques]
            if len({s for s, _ in contre}) < 2:
                return bool(vols)
        else:
            contre = [(s, x) for s, z, x in du_secours if x.agit and _ecarte(cert, s, z, x)]
            if not contre:
                contre = [(s, x) for s, z, x in listes if x.agit and _ecarte(cert, s, z, x)]
                if contre and cert.membre.type is not Type.SOUSCONTROLEUR:
                    document = None         # un contrôleur ne garde que les documents d'un sous-contrôleur
        for _, liste in contre:
            if document is None or document not in liste.gardes:
                if ({cert.empreinte} | cert.ac_appareils) & liste.revoques:
                    raise ErreurFederation("certificat_revoque", "certificat révoqué par son organisation")
                raise ErreurFederation("groupe_revoque", "sous-contrôleur révoqué, avec tout son groupe")
        return bool(contre or vols)

    def document_garde_remplacement(self, cert_place_pem: str, organisation: str, maintenant: datetime, document: str) -> bool:
        """Vrai si au moins une liste active écarte ``cert_place_pem`` (sous-contrôleur) et cite ``document``."""
        o = self._organisation(organisation)
        try:
            cert = verifier_feuille(cert_place_pem, organisation, o.ancres, o.ancres_appareils, self.revoques, maintenant)
        except ErreurFederation:
            return False
        if cert.membre.type is not Type.SOUSCONTROLEUR:
            return False
        listes = [(s, z, x) for (org, s, z), x in self.listes.items() if org == organisation]
        du_secours = [(s, z, x) for s, z, x in listes if est_secours(s, organisation)]
        contre = [(s, x) for s, z, x in du_secours if x.agit and _ecarte(cert, s, z, x)]
        if not contre:
            contre = [(s, x) for s, z, x in listes if x.agit and _ecarte(cert, s, z, x)]
        return bool(contre) and all(document in liste.gardes for _, liste in contre)

    @property
    def relais_en_cours(self) -> dict[tuple[str, str], Relais]:
        """Par organisation et zone, l'intérimaire d'une panne qui agit maintenant."""
        return {(r.organisation, r.zone): replace(r, gardes=frozenset(), tardives=frozenset()) for r in self.relais if r.actif}

    def relais_de(self, cert: CertificatVerifie, zone: str, mandat: int | None = None) -> Relais | None:
        """Acte de relais sous lequel ce membre agit maintenant, ou sous lequel ce document **déjà gardé** a été accepté."""
        if cert.membre.type is not Type.SOUSCONTROLEUR:
            return None
        lieu = cert.organisation, zone, l.separer_numero(cert.membre.nom)[0]
        return next((r for r in self.relais if (r.organisation, r.zone, r.nom) == lieu and mandat in (None, r.mandat) and (
            r.actif and cert.vu is not None and cert.vu < r.fin or mandat is not None and cert.document in r.gardes)), None)

    def role(self, cert: CertificatVerifie, zone: str, mandat: int | None = None) -> str | None:
        """**Seul endroit** qui dit qui tient aujourd'hui le rôle du principal de ``zone`` : ``complet``, ``limite`` ou ``None``.
        Après un vol, le nom ``controleur-<zone>`` ne suffit plus : c'est le successeur, puis le certificat à qui le rôle est rendu.

        ``mandat`` : celui du document jugé. L'intérimaire d'une panne ne signe que sous le sien, et personne d'autre sous celui-là."""
        vols = [v for v in self.releves if v.du_principal and (v.organisation, v.zone) == (cert.organisation, zone)]
        if cert.cn == f"controleur-{zone}":
            if mandat is not None and any((r.organisation, r.zone, r.mandat) == (cert.organisation, zone, mandat) for r in self.relais):
                return None
            return COMPLET if not vols or cert.empreinte in {v.rendu for v in vols} else None
        tenus = [v for v in vols if v.rendu is None and v.est_titulaire(cert)]
        tenu = tenus or [r for r in [self.relais_de(cert, zone, mandat)] if r]
        return (COMPLET if any(x.complet for x in tenu) else LIMITE) if tenu else None

    def histoire(self, organisation: str, zone: str) -> Releve | None:
        return next((v for v in self.releves if v.du_principal and (v.organisation, v.zone) == (organisation, zone)), None)

    def epargnes(self, organisation: str, zone: str) -> frozenset[str]:
        """Successeurs qu'un retrait laissé et non cité n'arrête pas, tant que le rôle n'est pas rendu : un ancien titulaire prendrait sinon leur place."""
        v = self.histoire(organisation, zone)
        return v.nommes if v and v.rendu is None else frozenset()

    def cites(self, organisation: str, zone: str | None = None) -> frozenset[str]:
        """Empreintes de ce que gardent les déclarations de vol et le texte de retour."""
        return frozenset[str]().union(*(v.gardes | v.gardes_du_retour for v in self.releves if v.organisation == organisation and zone in (None, v.zone)))

    def a_tenu(self, cert: CertificatVerifie, zone: str) -> str | None:
        """Niveau auquel ce membre a tenu un jour le rôle du principal, dans une zone où ce rôle a changé de mains."""
        v = self.histoire(cert.organisation, zone)
        if v is None or cert.cn == f"controleur-{zone}":
            return v and COMPLET
        return v.tenus.get(l.separer_numero(cert.membre.nom)[0]) if cert.membre.type is Type.SOUSCONTROLEUR else None

    def laisse(self, cert: CertificatVerifie, zone: str, mandat: int) -> str | None:
        """**Seul endroit** qui dit si un retrait (révocation, blocage) compte encore quand son signataire n'a plus le rôle, et à quel niveau. Il l'a
        tenu, et le texte est cité ou son mandat ne dépasse pas le dernier changement de mains. Accusé, il lui faut la citation (``_garde``)."""
        niveau = self.a_tenu(cert, zone)
        return niveau if niveau and (mandat <= self.histoire(cert.organisation, zone).moments[-1] or cert.document in self.cites(cert.organisation, zone)) else None

    def ouvre(self, cert: CertificatVerifie, zone: str, mandat: int) -> bool:
        """**Seul endroit** qui dit si une ouverture (droits, nominations…) compte encore quand son signataire n'a plus le rôle : il l'a tenu en entier et
        le texte est cité. Le nom du principal ne suffit pas : ce certificat-là a eu le rôle. Le primaire seul, en mode 2, ne garde que les textes de l'accusé."""
        if self.a_tenu(cert, zone) != COMPLET:
            return False
        vols = [v for v in self.releves if (v.organisation, v.zone) == (cert.organisation, zone)]
        if any(cert.document in v.gardes_du_retour for v in vols):
            return True
        return any(cert.document in v.gardes and (not v.limite or v.ecarte(cert)) for v in vols) and (
            cert.cn != f"controleur-{zone}" or any(v.ecarte(cert) or v.rendu == cert.empreinte or v.du_principal and mandat <= v.moments[0] for v in vols))

    def groupe_exclu(self, organisation: str, groupe: str, laissees: bool = True) -> bool:
        return any(o == organisation and x.agit and groupe in x.groupes and groupe not in (x.epargnes or ()) and (laissees or x.epargnes is None) for (o, _, _), x in self.listes.items())

    def signe_pour(self, cert: CertificatVerifie, zone: str, mandat: int, blocages: bool = False) -> bool:
        """**Seul endroit** qui dit qui signe au nom de ``zone`` sous ce mandat : son contrôleur, ou le certificat
        de secours, pour leur organisation ; après un vol ou pendant une panne, le successeur qui tient le rôle en entier.

        ``blocages`` : ce texte est le document d'identifiants de toute la zone. Qui ne le dit pas reste au plus strict."""
        return cert.organisation in self.zone(zone).organisations and (
            est_secours(cert.cn, cert.organisation) or self.role(cert, zone, mandat) == COMPLET
            or (self.laisse(cert, zone, mandat) == COMPLET if blocages else self.ouvre(cert, zone, mandat)))

    def revoque_pour(self, cert: CertificatVerifie, pour_zone: str | None, mandat: int) -> bool:
        """**Seul endroit** qui dit qui publie une liste de révocation : au nom d'une zone, son contrôleur, ou le successeur qui
        tient son rôle ; en son propre nom, un secours ou un sous-contrôleur."""
        if pour_zone is None:
            return est_secours(cert.cn, cert.organisation) or cert.membre.type is Type.SOUSCONTROLEUR
        zone = self.zones.get(pour_zone)
        return zone is not None and cert.organisation in zone.organisations and (
            self.role(cert, pour_zone, mandat) or self.laisse(cert, pour_zone, mandat)) is not None

    def garde_des_documents(self, cert: CertificatVerifie, pour_zone: str | None, mandat: int) -> bool:
        """**Seul endroit** qui dit qui peut garder les documents d'un signataire révoqué : le secours, et un contrôleur
        pour ceux d'un sous-contrôleur (``_garde`` ignore le reste). Jamais un intérim limité."""
        return est_secours(cert.cn, cert.organisation) or pour_zone is not None and self.role(cert, pour_zone, mandat) == COMPLET

    def signe_pour_groupe(self, cert: CertificatVerifie, zone: str, groupe: str | None, mandat: int, blocages: bool = False) -> bool:
        """Toute la zone (``None``) : le contrôleur ou le secours. Un groupe : son sous-contrôleur seulement."""
        if groupe is None:
            return self.signe_pour(cert, zone, mandat, blocages)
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

    def autorites_ouvertes(self, organisation: str, maintenant: datetime) -> str:
        """Comme ``pem_des_appareils``, sans celles qu'une liste ou le fichier local a révoquées, jugées comme le serait un appareil qu'elles émettent."""
        ouvertes = []
        for a in self._organisation(organisation).ancres_appareils:
            marque = empreinte(a)
            try:
                self._garde(CertificatVerifie("telephone-x", organisation, "", maintenant, a.public_key(), PRINCIPAL, ac_appareils=frozenset({marque})), None)      # type: ignore[arg-type]
            except ErreurFederation:
                continue
            if marque not in self.revoques:
                ouvertes.append(a.public_bytes(serialization.Encoding.PEM).decode("ascii"))
        return "".join(ouvertes)

    def pem_des_appareils(self, organisation: str) -> str:
        """Toutes les autorités d'appareils épinglées : pendant le passage à la suivante, les certificats des deux sont présentés."""
        return "".join(a.public_bytes(serialization.Encoding.PEM).decode("ascii") for a in self._organisation(organisation).ancres_appareils)
