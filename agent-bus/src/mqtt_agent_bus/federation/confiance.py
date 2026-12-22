"""``confiance.json`` : qui l'on connaît. Fichier local, jamais reçu du réseau (§ 2).

    {"v": 1,
     "organisations": {"organisation-a": {"ac_pem": "…", "revoquee": false}},
     "zones": {"zone-a": {"organisations": ["organisation-a"], "criticite": "standard",
                          "controleurs": {"organisation-a": "claude@serveur-a"}}},
     "certificats_revoques": ["<SHA-256 hex>"]}

``ac_pem`` contient une ou plusieurs ancres (par exemple l'AC racine et l'intermédiaire « appareils ») :
chacune est épinglée, aucune chaîne reçue du réseau n'est suivie.

Une zone ne déclare ici que les zones et les organisations avec lesquelles elle échange. Les listes de
révocation signées (``revocations.py``) s'ajoutent en mémoire à ``certificats_revoques``, sans rien en retirer.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography import x509

from . import lecture as l
from .adresses import Adresse, correspond, lire_adresse
from .certificats import CertificatVerifie, controler_ac, empreinte, lire_certificat, verifier_feuille
from .erreurs import ErreurFederation

MAX_CONFIANCE = 1024 * 1024
CRITICITES = ("standard", "critique", "production_critique")
_BLOC_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


@dataclass(frozen=True)
class Organisation:
    ancres: tuple[x509.Certificate, ...]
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


def _criticite(valeur: Any, nom: str) -> str:
    if valeur not in CRITICITES:
        raise ErreurFederation("champ_invalide", f"{nom} : criticité inconnue")
    return valeur


def _table(valeur: Any, nom: str) -> dict[str, Any]:
    if not isinstance(valeur, dict):
        raise ErreurFederation("champ_invalide", f"{nom} : objet attendu")
    return {l.identifiant(cle, nom): v for cle, v in valeur.items()}


class Confiance:
    def __init__(self, organisations: dict[str, Organisation], zones: dict[str, Zone], revoques: frozenset[str],
                 listes: Mapping[tuple[str, str], frozenset[str]] | None = None):
        self.organisations = organisations
        self.zones = zones
        self.revoques = revoques
        self.listes = dict(listes or {})

    def avec_revocations(self, organisation: str, signataire: str, revoques: Iterable[str]) -> Confiance:
        """Copie qui tient compte d'une liste **déjà vérifiée**. Elle n'agit que sur les certificats de
        ``organisation`` : une organisation ne peut pas exclure les membres d'une autre."""
        return Confiance(self.organisations, self.zones, self.revoques,
                         {**self.listes, (organisation, signataire): frozenset(revoques)})

    @classmethod
    def lire(cls, brut: str | bytes) -> Confiance:
        champs = l.lire_champs(l.lire_objet(brut, MAX_CONFIANCE), {
            "v": l.version_1, "organisations": _table, "zones": _table,
            "certificats_revoques": l.liste(l.empreinte_sha256, 10000)}, "confiance")
        organisations: dict[str, Organisation] = {}
        cles_vues: set[bytes] = set()
        for nom, brute in champs["organisations"].items():
            o = l.lire_champs(brute, {"ac_pem": _ancres, "revoquee": l.booleen}, f"organisation {nom}")
            cles = {x509.SubjectKeyIdentifier.from_public_key(a.public_key()).digest for a in o["ac_pem"]}
            if cles & cles_vues:
                # Une AC commune permettrait à une organisation de signer au nom de l'autre.
                raise ErreurFederation("ac_partagee", "deux organisations ne partagent jamais une autorité")
            cles_vues |= cles
            organisations[nom] = Organisation(o["ac_pem"], o["revoquee"])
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
                o: lire_adresse(a, f"zone {nom}.controleurs") for o, a in z["controleurs"].items()})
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

    def verifier(self, cert_pem: str, organisation: str, maintenant: datetime) -> CertificatVerifie:
        o = self.organisations.get(organisation)
        if o is None:
            raise ErreurFederation("organisation_inconnue", f"organisation inconnue : {organisation}")
        if o.revoquee:
            raise ErreurFederation("organisation_revoquee", f"organisation révoquée : {organisation}")
        cert = verifier_feuille(cert_pem, organisation, o.ancres, self.revoques, maintenant)
        secours = f"admin-{organisation}"
        for (org, signataire), revoques in self.listes.items():
            # Un contrôleur volé ne peut pas écarter le certificat de secours qui sert à le révoquer.
            if org == organisation and cert.empreinte in revoques and (cert.cn != secours or signataire == secours):
                raise ErreurFederation("certificat_revoque", "certificat révoqué par son organisation")
        return cert

    def signe_pour(self, cert: CertificatVerifie, zone: str) -> bool:
        """Contrôleur de ``zone`` pour son organisation, ou certificat de secours de cette organisation."""
        return (cert.organisation in self.zone(zone).organisations
                and cert.cn in (f"controleur-{zone}", f"admin-{cert.organisation}"))

    def exiger_gestion(self, organisation: str, zone: str) -> None:
        if organisation not in self.zone(zone).organisations:
            raise ErreurFederation("organisation_hors_zone", f"{organisation} ne gère pas la zone {zone}")

    def empreintes(self, organisation: str) -> tuple[str, ...]:
        return tuple(empreinte(a) for a in self.organisations[organisation].ancres)
