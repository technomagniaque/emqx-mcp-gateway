"""Succession du contrôleur principal, déclaration de vol et retour (§ 12).

Trois textes, sous la même forme : ``{"corps", "signatures", "accords"}``. ``accords`` : administrateurs, comme pour les réglages.

- **Succession**, signée par le principal seul : qui le remplace, et à quelle adresse.
- **Vol** : qui est écarté pour toujours. Porte aussi, dans ``succession``, le texte complet qu'il cite.
- **Retour** : certificat à qui le rôle du principal revient.

Règle de l'accusé : ce qu'il a signé **seul** ne compte ni pour écarter un juge, ni pour en ajouter un. C'est l'appelant qui juge
avec une confiance et des identifiants relus sans ses textes (``signe_par``). Une seule exception, la succession en vigueur.

Une déclaration est jugée une fois, à la réception, puis gardée : perdre ensuite l'administrateur qui l'a signée ne l'annule pas.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence, Set
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509
from cryptography.x509.oid import NameOID

from . import lecture as l
from .adresses import Adresse, lire_adresse
from .certificats import ILLISIBLE, CertificatVerifie, Signataire, empreinte, lire_certificat, verifier_signature
from .confiance import COMPLET, LIMITE, Confiance, Releve
from .droits import controler_dates, lire_signature, signer_document
from .erreurs import ErreurFederation
from .membres import Type, est_secours, lire_cn
from .numeros import PRINCIPAL_SEUL, Reglages
from .reglages import MAX_ACCORDS_REGLAGES, cles_des_accords, ecrire_accords, lire_accord_admin

MAX_CORPS = 64 * 1024
MAX_DOCUMENT = 512 * 1024
MAX_SIGNATURES = 4
MAX_GARDES = 1000
SEMAINE = 7 * 86400
JUGES, PRIMAIRE_COMPLET, PRIMAIRE_LIMITE = "juges", "complet", "limite"
NIVEAUX = (JUGES, PRIMAIRE_COMPLET, PRIMAIRE_LIMITE)          # du plus fort au plus faible
_SUCCESSION, _VOL, _RETOUR = "succession", "vol", "retour"
Accords = Collection[tuple[ec.EllipticCurvePublicKey, bytes]]
Machine = tuple[str, str]                                    # (CN, empreinte du certificat)


@dataclass(frozen=True)
class Successeur:
    nom: str                      # nom d'origine du sous-contrôleur : un certificat renouvelé ne change rien
    adresse: Adresse


@dataclass(frozen=True)
class Panne:
    """Relais prévu si le principal ne donne plus signe de vie (``panne.py``)."""

    arbitre: str                  # CN de la passerelle qui constate l'absence
    delai: timedelta
    duree: timedelta              # d'un acte de relais, renouvelable
    complet: bool                 # pouvoirs de l'intérimaire ; sinon, limités


@dataclass(frozen=True)
class Succession:
    organisation: str
    zone: str
    version: int
    emis: datetime
    primaire: Successeur | None
    secondaire: Successeur | None
    panne: Panne | None
    empreinte: str


@dataclass(frozen=True)
class Vol:
    organisation: str
    zone: str
    version: int
    emis: datetime
    succession: Succession
    texte: str                    # document de succession complet
    accuse: Machine
    secours: frozenset[str]       # empreintes
    gardes: frozenset[str]
    signataires: tuple[Machine, ...]
    empreinte: str

    @property
    def du_principal(self) -> bool:
        return self.accuse[0] == f"controleur-{self.zone}"


@dataclass(frozen=True)
class Retour:
    organisation: str
    zone: str
    version: int
    emis: datetime
    certificat: str
    gardes: frozenset[str]
    signataires: tuple[Machine, ...]
    empreinte: str


def _successeur(valeur: Any, nom: str) -> Successeur:
    c = l.lire_champs(valeur, {"nom": l.machine_origine, "adresse": lire_adresse}, nom)
    l.machine_origine(c["adresse"].machine, nom)
    return Successeur(**c)


def _duree(minimum: int) -> l.Validateur:
    def valider(valeur: Any, nom: str) -> timedelta:
        if not minimum <= l.entier_positif(valeur, nom) <= SEMAINE:
            raise ErreurFederation("champ_invalide", f"{nom} : de {minimum} à {SEMAINE} secondes")
        return timedelta(seconds=valeur)
    return valider


def _pouvoirs(valeur: Any, nom: str) -> str:
    if valeur not in (COMPLET, LIMITE):
        raise ErreurFederation("champ_invalide", f"{nom} : pouvoirs inconnus")
    return valeur


def _arbitre(valeur: Any, nom: str) -> str:
    lire_cn(l.chaine(200)(valeur, nom), (Type.PASSERELLE,))
    return valeur


def _panne(valeur: Any, nom: str) -> Panne:
    c = l.lire_champs(valeur, {"arbitre": _arbitre, "delai": _duree(60), "duree": _duree(300), "pouvoirs": _pouvoirs}, nom)
    return Panne(c["arbitre"], c["delai"], c["duree"], c["pouvoirs"] == COMPLET)


def _accuse(valeur: Any, nom: str) -> Machine:
    c = l.lire_champs(valeur, {"cn": l.chaine(200), "certificat": l.empreinte_sha256}, nom)
    lire_cn(c["cn"], (Type.CONTROLEUR, Type.SOUSCONTROLEUR))
    return c["cn"], c["certificat"]


_COMMUNS: dict[str, l.Validateur] = {
    "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "version": l.entier_positif, "emis": l.date_utc}
_CHAMPS: dict[str, dict[str, l.Validateur]] = {
    _SUCCESSION: {"primaire": l.facultatif(_successeur), "secondaire": l.facultatif(_successeur), "panne": l.facultatif(_panne)},
    _VOL: {"succession": l.empreinte_sha256, "accuse": _accuse, "secours": l.liste(l.empreinte_sha256, MAX_SIGNATURES),
           "documents_gardes": l.liste(l.empreinte_sha256, MAX_GARDES)},
    _RETOUR: {"certificat": l.empreinte_sha256, "documents_gardes": l.liste(l.empreinte_sha256, MAX_GARDES)}}


def _corps(genre: str, corps: str) -> dict[str, Any]:
    c = l.lire_champs(l.lire_objet(corps, MAX_CORPS), {**_COMMUNS, **_CHAMPS[genre]}, genre)
    del c["v"]
    if "documents_gardes" in c:
        c["gardes"] = frozenset(c.pop("documents_gardes"))
    return {**c, "empreinte": hashlib.sha256(corps.encode("utf-8")).hexdigest()}


def _octets(genre: str) -> Callable[..., bytes]:
    def octets(corps: str, *, accord: bool = False) -> bytes:
        return f"agentbus-{genre}{'-accord' if accord else ''}-v1\n{corps}".encode()
    return octets


octets_succession, octets_vol, octets_retour = _octets(_SUCCESSION), _octets(_VOL), _octets(_RETOUR)
_OCTETS = {_SUCCESSION: octets_succession, _VOL: octets_vol, _RETOUR: octets_retour}


def _signer(genre: str, corps: str, signataires: Iterable[Signataire], accords: Accords, **champs: str) -> str:
    organisation = _corps(genre, corps)["organisation"]
    signe = signer_document(corps, _OCTETS[genre](corps), [(organisation, s) for s in signataires])
    return l.ecrire_json({**l.lire_objet(signe, MAX_DOCUMENT), "accords": ecrire_accords(corps, accords), **champs})


def signer_succession(corps: str, principal: Signataire, accords: Accords = ()) -> str:
    return _signer(_SUCCESSION, corps, [principal], accords)


def signer_vol(corps: str, succession: str, signataires: Iterable[Signataire] = (), accords: Accords = ()) -> str:
    """``succession`` : document complet, tel qu'il a été reçu."""
    return _signer(_VOL, corps, signataires, accords, succession=succession)


def signer_retour(corps: str, signataires: Iterable[Signataire], accords: Accords = ()) -> str:
    return _signer(_RETOUR, corps, signataires, accords)


def _document(genre: str, brut: str | bytes) -> dict[str, Any]:
    return l.lire_champs(l.lire_objet(brut, MAX_DOCUMENT), {
        "corps": l.chaine(MAX_CORPS), "signatures": l.liste(lire_signature, MAX_SIGNATURES),
        "accords": l.liste(lire_accord_admin, MAX_ACCORDS_REGLAGES),
        **({"succession": l.chaine(MAX_DOCUMENT)} if genre == _VOL else {})}, genre)


def certificats_de(brut: str) -> list[x509.Certificate]:
    """Certificats joints à un document signé, quel que soit son genre, pas encore vérifiés."""
    d = l.lire_objet(brut, len(brut.encode("utf-8")))
    return [lire_certificat(s["cert_pem"]) for s in (d["signatures"] if "signatures" in d else [d])]


def signataires(brut: str) -> tuple[Machine, ...]:
    return _noms(certificats_de(brut))


def _signataires(document: dict[str, Any]) -> tuple[Machine, ...]:
    return _noms([lire_certificat(s["cert_pem"]) for s in document["signatures"]])


def _noms(certs: list[x509.Certificate]) -> tuple[Machine, ...]:
    """Noms annoncés, pas encore vérifiés."""
    try:
        return tuple((str(c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value), empreinte(c)) for c in certs)
    except (*ILLISIBLE, LookupError) as exc:             # sans nom, ou nom mal codé
        raise ErreurFederation("certificat_invalide", "nom de certificat illisible") from exc


def empreinte_du_corps(brut: str) -> str:
    return hashlib.sha256(l.lire_objet(brut, MAX_DOCUMENT)["corps"].encode("utf-8")).hexdigest()


def lire_succession(brut: str | bytes) -> Succession:
    """Forme seule. ``verifier_succession`` pour un texte reçu."""
    s = Succession(**_corps(_SUCCESSION, _document(_SUCCESSION, brut)["corps"]))
    noms = [x.nom for x in (s.primaire, s.secondaire) if x]
    if s.secondaire and not s.primaire or len(set(noms)) != len(noms):
        raise ErreurFederation("champ_invalide", "un secondaire suppose un primaire, différent de lui")
    if s.panne and not s.primaire:
        raise ErreurFederation("champ_invalide", "sans successeur, aucun relais n'est possible en cas de panne")
    return s


def lire_vol(brut: str | bytes) -> Vol:
    d = _document(_VOL, brut)
    c, s = _corps(_VOL, d["corps"]), lire_succession(d["succession"])
    if c["succession"] != s.empreinte or (c["organisation"], c["zone"]) != (s.organisation, s.zone):
        raise ErreurFederation("champ_invalide", "la déclaration cite une autre succession que celle qu'elle apporte")
    if lire_cn(c["accuse"][0]).type is Type.CONTROLEUR and c["accuse"][0] != f"controleur-{c['zone']}":
        raise ErreurFederation("champ_invalide", "l'accusé est le contrôleur d'une autre zone")
    return Vol(**{**c, "succession": s, "secours": frozenset(c["secours"])}, texte=d["succession"], signataires=_signataires(d))


def lire_retour(brut: str | bytes) -> Retour:
    d = _document(_RETOUR, brut)
    return Retour(**_corps(_RETOUR, d["corps"]), signataires=_signataires(d))


def _verifier(genre: str, brut: str | bytes, confiance: Confiance, maintenant: datetime) -> tuple[list[CertificatVerifie], frozenset[str]]:
    """Certificats et clés d'administrateurs dont la signature est juste. Qu'ils suffisent se juge ensuite."""
    d = _document(genre, brut)
    c = _corps(genre, d["corps"])
    organisation, zone = c["organisation"], c["zone"]
    confiance.exiger_gestion(organisation, zone)
    if any(s["organisation"] != organisation for s in d["signatures"]):
        raise ErreurFederation("champ_invalide", "seule l'organisation concernée signe ce texte")
    certs = [confiance.verifier(s["cert_pem"], organisation, maintenant, c["empreinte"]) for s in d["signatures"]]
    for s, cert in zip(d["signatures"], certs, strict=True):
        verifier_signature(cert.cle, s["sig"], _OCTETS[genre](d["corps"]))
    if len({x.cn for x in certs}) != len(certs):
        raise ErreurFederation("champ_invalide", "un signataire ne compte qu'une fois")
    accords = cles_des_accords(d["accords"], d["corps"], MAX_CORPS, lambda t: _OCTETS[genre](t, accord=True))
    controler_dates(c["emis"], maintenant, c["version"])
    return certs, accords


def verifier_succession(brut: str | bytes, confiance: Confiance, maintenant: datetime, r: Reglages | None,
                        administrateurs: Set[str]) -> Succession:
    """``administrateurs`` : clés en règle pour toute la zone. Sans réglages, leur accord est exigé : c'est le départ."""
    s = lire_succession(brut)
    certs, accords = _verifier(_SUCCESSION, brut, confiance, maintenant)
    if len(certs) != 1 or certs[0].cn != f"controleur-{s.zone}" or confiance.role(certs[0], s.zone) != COMPLET:
        raise ErreurFederation("succession_non_signee", "seul le contrôleur principal nomme ses successeurs")
    # Arbitre et successeur volés ensemble prendraient la zone : des pouvoirs complets demandent toujours un administrateur.
    if (r is None or r.successeur != PRINCIPAL_SEUL or s.panne and s.panne.complet) and not accords & administrateurs:
        raise ErreurFederation("accord_manquant", "un administrateur de la zone confirme la succession")
    z = confiance.zone(s.zone)
    pris = {a.machine for a in z.controleurs.values()} | {l.separer_numero(m)[0] for m in (r.administrateurs if r else ())}
    if any(x and {x.nom, x.adresse.machine} & pris for x in (s.primaire, s.secondaire)):
        raise ErreurFederation("champ_invalide", "un successeur n'est ni la machine d'un contrôleur, ni un administrateur")
    return s


def juger_vol(brut: str | bytes, confiance: Confiance, maintenant: datetime, r: Reglages | None, administrateurs: Set[str],
              ailleurs: Set[str] | None = None) -> str:
    """Niveau de preuve d'une déclaration. ``confiance``, ``r`` et ``administrateurs`` sont relus **sans** ce que l'accusé a signé seul.

    ``ailleurs`` : administrateurs des autres zones que sert le secours, s'il faut un second juge pour l'écarter ; sinon ``None``."""
    v = lire_vol(brut)
    certs, accords = _verifier(_VOL, brut, confiance, maintenant)
    administrateur = bool(accords & administrateurs)
    secours = {c.cn for c in certs if est_secours(c.cn, v.organisation) and c.empreinte not in v.secours}
    primaire = bool(v.du_principal and r is not None and r.vol > 1 and v.succession.primaire
                    and any(origine(c) == v.succession.primaire.nom for c in certs) and (r.vol == 3 or not v.secours))
    if len(secours) >= 2 or administrateur and (v.du_principal or secours):
        niveau = JUGES
    elif primaire:
        niveau = PRIMAIRE_COMPLET if r.vol == 3 else PRIMAIRE_LIMITE
    else:
        raise ErreurFederation("vol_non_prouve", "ces signatures ne suffisent pas pour déclarer ce vol")
    if v.du_principal and v.secours and ailleurs is not None:
        # Premier juge : un administrateur d'ici, ou le primaire. Une même clé ne compte qu'une fois.
        premier = None if primaire else min(accords & administrateurs - ailleurs or accords & administrateurs, default=None)
        if not secours and not accords & ailleurs - {premier}:
            possibles = "un administrateur d'une autre zone" if ailleurs - {premier} else "aucun administrateur d'une autre zone n'est connu ici"
            raise ErreurFederation("second_juge_manquant", f"ce secours sert à plusieurs zones : {possibles}, ou un autre secours, doit "
                                   "aussi signer. Sans viser le secours, la déclaration reste possible")
    return niveau


def verifier_retour(brut: str | bytes, confiance: Confiance, maintenant: datetime, administrateurs: Set[str]) -> Retour:
    """``confiance`` : celle qui tient déjà compte des vols et des listes."""
    x = lire_retour(brut)
    vols = [v for v in confiance.releves if v.du_principal and (v.organisation, v.zone) == (x.organisation, x.zone)]
    if not vols:
        raise ErreurFederation("retour_sans_vol", "aucun vol du principal n'est connu ici")
    if x.certificat in {v.accuse[1] for v in vols}:
        raise ErreurFederation("certificat_revoque", "un certificat déclaré volé ne reprend jamais le rôle")
    certs, accords = _verifier(_RETOUR, brut, confiance, maintenant)
    roles = {confiance.role(c, x.zone) for c in certs}
    secours = {c.cn for c in certs if est_secours(c.cn, x.organisation)}
    # Un intérimaire limité, volé, nommerait un complice : il lui faut un administrateur.
    if not (COMPLET in roles or len(secours) >= 2 or accords & administrateurs and (secours or LIMITE in roles)):
        raise ErreurFederation("retour_non_signe", "ces signatures ne rendent pas le rôle du principal")
    return x


def origine(cert: CertificatVerifie) -> str | None:
    """Nom d'origine d'un sous-contrôleur, ``None`` pour tout autre membre."""
    return l.separer_numero(cert.membre.nom)[0] if cert.membre.type is Type.SOUSCONTROLEUR else None


def role_de(cn: str) -> str:
    """``souscontroleur-machine-b.r2`` -> ``souscontroleur-machine-b`` : tous les certificats d'un même rôle, renouvelés ou remplacés."""
    return l.separer_numero(cn)[0]


def signe_par_role(brut: str, organisation: str, role: str, machines: Collection[str] = ()) -> bool:
    """Vrai si **toutes** les signatures de ce texte viennent de ce rôle, sous n'importe quel certificat, ou de ``machines`` (empreintes). Qui a volé une
    machine peut tenir plusieurs certificats de son rôle : aucun ne doit pouvoir faire taire ceux qui jugent l'autre."""
    d = l.lire_objet(brut, len(brut.encode("utf-8")))
    du_role = l.lire_objet(d["corps"], len(brut.encode("utf-8")))["organisation"] == organisation
    auteurs = _noms(certificats_de(brut))
    return bool(auteurs) and all(e in machines or du_role and role_de(cn) == role for cn, e in auteurs)


def signe_par(brut: str, machines: Collection[str]) -> bool:
    """Vrai si **toutes** les signatures de ce texte viennent de ces certificats (empreintes)."""
    d = l.lire_objet(brut, len(brut.encode("utf-8")))
    certs = [s["cert_pem"] for s in d["signatures"]] if "signatures" in d else [d["cert_pem"]]
    return bool(certs) and all(empreinte(lire_certificat(c)) in machines for c in certs)


def releves(vols: Iterable[tuple[str, Vol]], retours: Iterable[Retour], tombe: Callable[[str, str], bool]) -> list[Releve]:
    """Ce que donnent ensemble les déclarations gardées, avec leur niveau. L'ordre ne compte pas. Un certificat déclaré volé dans une
    zone l'est dans toutes celles de son organisation.

    ``tombe`` (organisation, nom d'origine) : ce sous-contrôleur est-il révoqué par une liste qui compte ?"""
    tous = list(vols)
    par_retour = {(x.organisation, x.zone): x for x in retours}

    def leve(v: Vol, niveau: str) -> bool:
        """Déclarée par un primaire seul, volé lui-même : elle tombe avec lui, sauf si son accusation la garde."""
        return niveau != JUGES and any(x.accuse in v.signataires and x.organisation == v.organisation and v.empreinte not in x.gardes
                                       for _, x in tous)
    meilleurs: dict[tuple[str, str, Machine], tuple[int, Vol]] = {}
    for niveau, v in tous:
        cle, rang = (v.organisation, v.zone, v.accuse), NIVEAUX.index(niveau)
        if not leve(v, niveau) and rang < meilleurs.get(cle, (len(NIVEAUX), v))[0]:
            meilleurs[cle] = rang, v
    finals = list[Releve]()
    for organisation in sorted({o for o, _, _ in meilleurs}):
        vols_o = [(NIVEAUX[n], v) for (o, _, _), (n, v) in meilleurs.items() if o == organisation]
        bruts = [Releve(v.organisation, v.zone, v.accuse, _secours(n, v), v.gardes, v.du_principal, limite=n == PRIMAIRE_LIMITE) for n, v in vols_o]
        for zone in sorted({v.zone for _, v in vols_o}):
            finals += _d_une_zone([(n, v) for n, v in vols_o if v.zone == zone], [b for b in bruts if b.zone == zone], bruts, vols_o,
                                  par_retour.get((organisation, zone)), tombe)
    return finals


def _secours(niveau: str, v: Vol) -> frozenset[Machine]:
    """Seul le secours du principal part avec lui, jamais sur la foi du primaire seul en mode 2."""
    noms = (f"admin-{v.organisation}", f"admin-{v.organisation}-1") if v.du_principal and niveau != PRIMAIRE_LIMITE else ()
    return frozenset((cn, e) for cn in noms for e in v.secours)


def _d_une_zone(vols: Sequence[tuple[str, Vol]], bruts: list[Releve], partout: Sequence[Releve], tous: Sequence[tuple[str, Vol]], retour: Retour | None,
                tombe: Callable[[str, str], bool]) -> list[Releve]:
    """``partout``, ``tous`` : les vols de l'organisation, dans toutes ses zones."""
    if retour and any(m in {b.accuse, *b.secours} and retour.empreinte not in b.gardes for m in retour.signataires for b in partout):
        retour = None                    # signé par un voleur
    rendu = retour.certificat if retour and retour.certificat not in {b.accuse[1] for b in bruts if b.du_principal} else None
    principaux = [(v.succession.version, -NIVEAUX.index(n), v) for n, v in vols if v.du_principal]
    if not principaux:
        return bruts
    # Plusieurs principaux volés l'un après l'autre : la dernière succession compte.
    _, rang, v = max(principaux, key=lambda x: x[:2])
    accuses = {l.separer_numero(lire_cn(x.accuse[0]).nom)[0]: (x.emis, x.version) for _, x in tous if not x.du_principal}

    def suite(x: Vol) -> Iterator[Successeur]:
        """Ceux qui ont tenu le rôle après ce vol, dans l'ordre ; le dernier le tient encore, s'il n'est ni accusé ni révoqué."""
        for s in (x.succession.primaire, x.succession.secondaire):
            if s and accuses.get(s.nom, (x.emis, x.version)) >= (x.emis, x.version):       # accusé avant ce vol, il ne l'a jamais tenu
                yield s
                if s.nom not in accuses and not tombe(x.organisation, s.nom):
                    return
    titulaire = next((s for s in suite(v) if s.nom not in accuses and not tombe(v.organisation, s.nom)), None)
    tenus = {s.nom: LIMITE for n, x in vols if x.du_principal for s in suite(x)}
    tenus |= {s.nom: COMPLET for n, x in vols if x.du_principal and n != PRIMAIRE_LIMITE for s in suite(x)}
    moments = sorted(int(x.emis.timestamp()) for x in [*(x for _, x in vols if x.du_principal), *([retour] if retour else [])])
    return [replace(b, titulaire=titulaire and titulaire.nom, adresse=titulaire and titulaire.adresse, complet=NIVEAUX[-rang] != PRIMAIRE_LIMITE,
                    rendu=rendu, gardes_du_retour=retour.gardes if retour else frozenset(), tenus=tenus, moments=tuple(moments),
                    nommes=frozenset(s.nom for s in (v.succession.primaire, v.succession.secondaire) if s)) if b.du_principal else b for b in bruts]
