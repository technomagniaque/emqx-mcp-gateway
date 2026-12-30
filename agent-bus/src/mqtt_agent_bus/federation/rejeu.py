"""Rejoue les documents d'un dossier de zone dans une passerelle en mémoire (contrat § 15) : l'outil ne réinvente aucune règle, le juge est ``Etat``, le même qu'en service."""
from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from . import documents as do
from . import lecture as l
from .configuration import MAX_CONFIGURATION
from .confiance import Confiance
from .erreurs import ErreurFederation
from .etat import Etat
from .identifiants import MAX_IDENTIFIANTS, lire_identifiants
from .reglages import MAX_REGLAGES
from .releve import MAX_DOCUMENT, lire_vol
from .revocations import MAX_REVOCATIONS, lire_revocations

RECEVOIR = {"reglages": Etat.recevoir_reglages, "nominations": Etat.recevoir_nominations, "succession": Etat.recevoir_succession, "revocations": Etat.recevoir_revocations,
            "identifiants": Etat.recevoir_identifiants, "droits": Etat.recevoir_droits, "configuration": Etat.recevoir_configuration, "vol": Etat.recevoir_vol,
            "retour": Etat.recevoir_retour, "attributions": Etat.recevoir_attribution, "cles_ordres": Etat.recevoir_cles_ordres}
MAX_TEXTE = max(MAX_REVOCATIONS, MAX_IDENTIFIANTS, MAX_CONFIGURATION, MAX_REGLAGES, MAX_DOCUMENT)
DE_CONFIANCE = ("revocations", "vol", "retour")            # ceux-là changent la confiance : jugés avec celle du fichier


class Rejeu:
    """``dossiers`` : celui de la zone d'abord, puis ceux des autres zones de l'organisation. Un texte refusé est réessayé tant qu'un autre entre : ceux du successeur
    n'entrent qu'après la déclaration de vol."""

    def __init__(self, dossiers: Sequence[Path], maintenant: datetime, tolerant: bool = False):
        """``tolerant`` : pour regarder seulement ; un fichier illisible va dans ``illisibles`` au lieu de tout arrêter."""
        self.maintenant, self.etat = maintenant, Etat(":memory:", memoire_blocages=False)
        self.locale = Confiance.charger(dossiers[0] / "confiance.json")
        self.textes, self.illisibles, emis = dict[Path, str](), dict[Path, ErreurFederation](), dict[Path, datetime]()
        for p in (p for d in dossiers for p in sorted((d / "documents").glob("*.json")) if p.name.partition("-")[0] in RECEVOIR):
            try:
                brut = do.lire_fichier(p, 2 * MAX_TEXTE + 4096)                      # ses guillemets y sont doublés
                emis[p] = l.date_utc(l.lire_objet(do.corps_de(brut), MAX_TEXTE).get("emis"), str(p))
                self.textes[p] = brut
            except ErreurFederation as exc:
                if not tolerant:
                    raise
                self.illisibles[p] = exc
        self.refus: dict[Path, ErreurFederation] = {}
        rang = sorted(RECEVOIR, key=lambda g: g not in ("reglages", "nominations", "succession", "vol"))      # à la même seconde, ce qui désigne qui juge et qui tient le rôle d'abord
        restent = sorted(self.textes, key=lambda p: (emis[p], rang.index(p.name.partition("-")[0]), p.name))
        while restent:
            self.refus = {}
            for p in restent:
                try:
                    self.recevoir(p.name.partition("-")[0], self.textes[p], min(maintenant, emis[p]))
                except ErreurFederation as exc:
                    self.refus[p] = exc
            if len(self.refus) == len(restent):
                break
            restent = [p for p in restent if p in self.refus]
        self.confiance = self.etat.confiance(self.locale, maintenant)
        gardes = {e for p, b in self.admis.items() if p.name.startswith("revocations-") for e in lire_revocations(b).documents_gardes}
        for p, b in self.admis.items():
            if not p.name.startswith("identifiants-"):
                continue
            d = lire_identifiants(b)
            if (d.empreinte in gardes or d.empreinte in self.confiance.cites(d.organisation, d.zone)) and b not in self.etat.documents("identifiants"):
                try:
                    self.recevoir("identifiants", b, self.maintenant)
                except ErreurFederation:
                    pass

    def recevoir(self, genre: str, brut: str, quand: datetime) -> None:
        RECEVOIR[genre](self.etat, brut, self.locale if genre in DE_CONFIANCE else self.etat.confiance(self.locale, quand), quand)

    @property
    def admis(self) -> dict[Path, str]:
        """Textes acceptés à leur date, remplacés depuis ou non. Ce qui entre dans un texte à signer vient d'ici : un texte refusé peut mentir."""
        return {p: b for p, b in self.textes.items() if p not in self.refus}

    def fermer(self) -> None:
        self.etat.fermer()


def confiance_apres_vol(dossier: Path, maintenant: datetime) -> Confiance:
    """Un vol non admis est dit, jamais compté ; de même pour une liste ou un retour."""
    r = Rejeu([dossier], maintenant)
    r.fermer()
    for p, exc in r.refus.items():
        if p.name.partition("-")[0] in DE_CONFIANCE and exc.code != "document_ancien":
            print(f"ATTENTION : {p.name} n'est pas admis, donc pas compté ici : {exc}")
    return r.confiance


def vols_du_principal(dossier: Path, zone: str) -> list[tuple[int, str]]:
    """(seconde de la déclaration, certificat accusé), pour les vols du principal de ``zone`` écrits dans ce dossier."""
    vols = [lire_vol(do.lire_fichier(p, 2 * MAX_DOCUMENT)) for p in sorted((dossier / "documents").glob("vol-*.json"))]
    return [(int(v.emis.timestamp()), v.accuse[1]) for v in vols if v.du_principal and v.zone == zone]
