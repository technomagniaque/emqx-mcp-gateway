"""Programme ``mqtt-agent-bus inscription`` : fichier local jugé en entier, puis service HTTPS tenu jusqu'à l'arrêt (contrat § 7 et § 9).

    {"v": 1, "organisation": "organisation-a", "nom_organisation": "Organisation A", "noms_zones": {"zone-a": "Zone A"},
     "confiance": "confiance.json", "base": "/var/lib/…/inscription.db", "documents": "/var/lib/…/documents.json",
     "autorite": {"certificat": "…", "cle": "…"}, "ecoute": {"hote": "::", "port": 8443}, "noms": ["passerelle.exemple.org", "2001:db8::1"],
     "acces": [{"hote": "passerelle.exemple.org", "port": 8883, "chemin": "WAN_SANS_VPN", "priorite": 1}],
     "android": {"applications": {"org.exemple.agentbus": ["<SHA-256 de la signature>"]}, "niveaux": ["strongbox", "tee"],
                 "racines": "racines-google.pem", "liste": "/var/lib/…/google.json"}}

Tous les champs sont obligatoires ; un chemin relatif part du dossier de ce fichier. ``documents`` : ce que dépose la passerelle (``inscription`` de
``passerelle.json``). ``noms`` : ceux que porte le certificat HTTPS, donc tous ceux par lesquels on joint ce service. ``acces`` : où l'appareil joint ensuite
la passerelle. ``liste`` et ``<base>.documents`` sont écrits par ce service."""
from __future__ import annotations

import logging
import os
import ssl
import tempfile
import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509

from ..federation import lancement as fl
from ..federation import lecture as l
from ..federation.attributions import Attributions
from ..federation.certificats import ILLISIBLE, lire_certificat, valide_a
from ..federation.confiance import Confiance
from ..federation.configuration import MAX_CONFIGURATION, MAX_ZONES
from ..federation.erreurs import ErreurFederation
from ..federation.etat import Etat
from ..federation.entree import MAX_LISTE, POSEE, lire_listes
from ..federation.membres import Type
from ..federation.mosquitto import TELEPHONES
from ..federation.numeros import Identifiants
from ..federation.partage import Depot, ecrire, lire
from ..federation.reprise import Reprise
from ..federation.reseau import maintenant_utc
from . import attestation as aa
from .autorite import DUREE, AutoriteAppareils, nom_de_serveur
from .google import Liste
from .registre import Registre
from .serveur import Indisponible, Serveur, contexte_tls
from .service import Inscription, Reglages

journal = logging.getLogger(__name__)
PAS, TOUR = 5, 60                      # secondes : dépôt de la passerelle regardé ; tout rejugé, car un certificat expire
CHEMINS = ("WAN_SANS_VPN", "VPN")
_NIVEAUX = {nom: niveau for niveau, nom in aa.NOMS_NIVEAUX.items()}
MAX_NOMS, MAX_ACCES, MAX_APPLICATIONS, MAX_RACINES = 20, 20, 10, 20


def _parmi(*permis: str) -> l.Validateur:
    def lire(valeur: Any, nom: str) -> str:
        if valeur not in permis:
            raise ErreurFederation("champ_invalide", f"{nom} : parmi {', '.join(permis)}")
        return valeur
    return lire


def _hote(valeur: Any, nom: str) -> str:
    try:
        nom_de_serveur(l.chaine(253)(valeur, nom))
    except ValueError as exc:
        raise ErreurFederation("champ_invalide", f"{nom} : nom ou adresse IP attendu") from exc
    return valeur


def _table(cle: l.Validateur, valeur: l.Validateur, maximum: int) -> l.Validateur:
    def lire(objet: Any, nom: str) -> dict[str, Any]:
        if not isinstance(objet, dict) or len(objet) > maximum:
            raise ErreurFederation("champ_invalide", f"{nom} : objet de {maximum} champs au plus attendu")
        return {cle(k, nom): valeur(v, f"{nom}.{k}") for k, v in objet.items()}
    return lire


_ANDROID = {"applications": _table(l.chaine(255), l.liste(l.empreinte_sha256, 10), MAX_APPLICATIONS), "niveaux": l.liste(_parmi(*_NIVEAUX), len(_NIVEAUX)),
            "racines": fl._CHEMIN, "liste": fl._CHEMIN}
_SCHEMA = {
    "v": l.version_1, "organisation": l.identifiant, "nom_organisation": l.libelle(80), "noms_zones": _table(l.identifiant, l.libelle(80), MAX_ZONES),
    "confiance": fl._CHEMIN, "base": fl._CHEMIN, "documents": fl._CHEMIN, "autorite": fl._objet(fl._PAIRE),
    "ecoute": fl._objet({"hote": l.chaine(253), "port": fl._port}), "noms": l.liste(_hote, MAX_NOMS),
    "acces": l.liste(fl._objet({"hote": _hote, "port": fl._port, "chemin": _parmi(*CHEMINS), "priorite": l.entier_positif}), MAX_ACCES),
    "android": fl._objet(_ANDROID)}


class ServiceInscription:
    def __init__(self, c: dict[str, Any], depot: Path, locale: Confiance, autorite: AutoriteAppareils, politique: aa.Politique, google: Liste, etat: Etat,
                 registre: Registre, horloge: Callable[[], datetime], reprise: Reprise):
        self._locale, self._autorite, self._etat, self._registre, self._google, self._horloge = locale, autorite, etat, registre, google, horloge
        self._reprise = reprise
        self._organisation, self._noms, self._ecoute = c["organisation"], c["noms"], (c["ecoute"]["hote"], c["ecoute"]["port"])
        self._depot, self._panne, self._non_publiees = Depot(depot, etat, locale), "", list[str]()
        self._partage, self._listes, self._liste_fin = depot.parent, set[int](), horloge()
        self._vigueur = self._juger()
        reglages = Reglages(c["organisation"], c["nom_organisation"], c["noms_zones"], c["acces"], politique)
        try:
            self._inscription = Inscription(registre, autorite, reglages, lambda: self._vigueur, google, self._fermes)
        except ValueError as exc:
            raise ErreurFederation("autorite_non_permise", str(exc)) from exc
        self._tls, self._tls_fin = self._contexte_tls()
        self.serveur: Serveur | None = None
        self._arret = threading.Event()
        self._fils = [threading.Thread(target=self._suivre, name="documents", daemon=True)]

    def _fermes(self) -> frozenset[int]:
        """Lus dans la liste que ``entree`` dit en service. Signée par notre autorité : au pire, une ancienne garde un nom fermé trop longtemps."""
        try:
            texte = lire(self._partage / POSEE, MAX_LISTE).decode("ascii")
        except (OSError, ErreurFederation, UnicodeDecodeError):
            return frozenset()
        return frozenset(r.serial_number for crl, _ in lire_listes(texte, [self._autorite.cert], self._horloge()).values() for r in crl)

    def _deja_refuses(self) -> dict[int, datetime]:
        """Dans la dernière liste déposée, et dans celle que ``entree`` a mise en service."""
        refuses: dict[int, datetime] = {}
        for nom in (POSEE, TELEPHONES):
            try:
                texte = lire(self._partage / nom, MAX_LISTE).decode("ascii")
            except (OSError, ErreurFederation, UnicodeDecodeError):
                continue
            for crl, _ in lire_listes(texte, [self._autorite.cert], self._horloge()).values():
                for r in crl:
                    refuses[r.serial_number] = min(r.revocation_date_utc, refuses.get(r.serial_number, r.revocation_date_utc))
        return refuses

    def _refaire_liste(self, maintenant: datetime) -> None:
        """Pour l'écoute des téléphones, dès qu'un numéro s'ajoute, et chaque jour. Déposée à côté des documents de la passerelle."""
        with self._registre.transaction(maintenant) as r:
            numeros = {lire_certificat(m["pem"]).serial_number for m in r.revoques_en_cours(maintenant) if m["type"] == Type.TELEPHONE.value}
        # Une base restaurée a pu oublier un appareil : un numéro déjà refusé le reste jusqu'à la fin de tout certificat émis avant lui.
        dates = {n: d for n, d in self._deja_refuses().items() if n in numeros or d + DUREE + timedelta(days=1) > maintenant}
        numeros |= dates.keys()
        if numeros == self._listes and maintenant < self._liste_fin and (self._partage / TELEPHONES).exists():
            return
        try:
            ecrire(self._partage / TELEPHONES, self._autorite.signer_liste({n: dates.get(n, maintenant) for n in numeros}, maintenant))
        except OSError as exc:
            journal.error("%s : liste des appareils révoqués non déposée (%s)", self._partage / TELEPHONES, exc.strerror)
            return
        self._listes, self._liste_fin = numeros, maintenant + timedelta(days=1)

    def _juger(self) -> tuple[Confiance, Attributions, Identifiants]:
        maintenant = self._horloge()
        c = self._etat.confiance(self._locale, maintenant)
        return c, self._etat.attributions(c, maintenant), self._etat.identifiants(c, maintenant)

    def _contexte_tls(self) -> tuple[ssl.SSLContext, datetime]:
        """(contexte, quand le refaire). La clé HTTPS est neuve à chaque fois ; OpenSSL ne la lit que dans un fichier, effacé aussitôt."""
        maintenant = self._horloge()
        cert, cle = self._autorite.emettre_serveur(self._noms, maintenant)
        with tempfile.TemporaryDirectory() as ici:                       # 0700
            for nom, texte in (("tls.pem", cert), ("tls.key", cle)):
                (Path(ici) / nom).touch(0o600)
                (Path(ici) / nom).write_text(texte)
            contexte = contexte_tls(Path(ici) / "tls.pem", Path(ici) / "tls.key", self._locale.pem_des_appareils(self._organisation))
        return contexte, maintenant + (lire_certificat(cert).not_valid_after_utc - maintenant) / 2

    def exiger_pret(self) -> None:
        """Sans documents récents, une révocation a pu se perdre : personne n'entre, et chacun peut réessayer."""
        if self._reprise.active:
            raise Indisponible("base restaurée : attend un dépôt de la passerelle plus récent que la restauration")
        if not self._depot.frais(self._horloge()):
            raise Indisponible("les documents déposés par la passerelle manquent ou datent de plus de 10 minutes")

    def actualiser(self, tout: bool = False) -> None:
        maintenant = self._horloge()
        try:
            change, panne = self._depot.relire(maintenant), ""
        except ErreurFederation as exc:
            change, panne = False, f"{exc.code} : {exc.message}"
        if panne and panne != self._panne:
            journal.error("documents de la passerelle : %s", panne)
        self._panne = panne
        if self._reprise.active and not self._reprise.depot_neuf(self._depot.emis) and tout:
            journal.error("reprise après restauration : toujours fermé, attend un dépôt de la passerelle plus récent que la restauration")
        if change or tout:
            self._vigueur = self._juger()
            reste = self._inscription.suivre_revocations(maintenant)
            if reste and reste != self._non_publiees:
                journal.warning("certificats d'appareils révoqués à écrire dans une liste signée (admin revoquer) : %s", " ".join(reste))
            self._non_publiees = reste
            self._refaire_liste(maintenant)
        if maintenant >= self._tls_fin:
            self._tls, self._tls_fin = self._contexte_tls()
            if self.serveur:
                self.serveur.changer_tls(self._tls)

    def _suivre(self) -> None:
        tour = 0
        while not self._arret.wait(PAS):
            tour += 1
            try:
                self.actualiser(tout=tour % (TOUR // PAS) == 0)
            except Exception:                                            # base occupée ou disque plein : sans suite, exiger_pret finit par fermer
                journal.exception("documents non relus")

    def demarrer(self) -> None:
        self.actualiser(tout=True)
        self.serveur = Serveur(self._ecoute, self._inscription, self._tls, horloge=self._horloge, exiger_pret=self.exiger_pret)
        self._fils.append(threading.Thread(target=self.serveur.serve_forever, name="https", daemon=True))
        self._google.demarrer()
        for fil in self._fils:
            fil.start()

    def arreter(self) -> None:
        self._arret.set()
        self._google.arreter()
        if self.serveur:
            self.serveur.shutdown()
            self.serveur.server_close()
        for fil in self._fils:
            if fil.ident:
                fil.join(10)
        self._registre.fermer()
        self._etat.fermer()
        if self._etat.verrou is not None:
            os.close(self._etat.verrou)


def _autorite(d: fl._Dossier, paire: dict[str, str], maintenant: datetime) -> AutoriteAppareils:
    try:
        a = AutoriteAppareils(d.lire(paire["certificat"]), d.lire(paire["cle"], secret=True))
    except ILLISIBLE as exc:                                             # TypeError : clé encore fermée par une phrase
        raise ErreurFederation("cle_refusee", f"{d.chemin(paire['cle'])} : clé illisible, ou encore fermée par une phrase") from exc
    if not valide_a(a.cert, maintenant):
        raise ErreurFederation("certificat_expire", f"{d.chemin(paire['certificat'])} : autorité hors de ses dates")
    return a


def _android(d: fl._Dossier, c: dict[str, Any], horloge: Callable[[], datetime]) -> tuple[aa.Politique, Liste]:
    try:
        politique = aa.Politique({nom: frozenset(e) for nom, e in c["applications"].items()}, frozenset(_NIVEAUX[n] for n in c["niveaux"]))
    except ValueError as exc:
        raise ErreurFederation("champ_invalide", f"android : {exc}") from exc
    try:
        racines = x509.load_pem_x509_certificates(d.lire(c["racines"]).encode())
    except ValueError as exc:
        raise ErreurFederation("certificat_invalide", f"{d.chemin(c['racines'])} : racines illisibles") from exc
    if len(racines) > MAX_RACINES:
        raise ErreurFederation("champ_invalide", f"android.racines : {MAX_RACINES} au plus")
    return politique, Liste(racines, d.chemin(c["liste"]), horloge)


def preparer(fichier: Path, essai: bool = False, horloge: Callable[[], datetime] = maintenant_utc) -> ServiceInscription:
    """Service prêt à démarrer. ``essai`` : tout est jugé, sans créer de base ni écouter."""
    d = fl._Dossier(fichier.absolute().parent)
    c = fl._champs(l.lire_objet(d.lire(fichier.name), MAX_CONFIGURATION), _SCHEMA, str(fichier))
    for nom in ("noms", "acces"):
        if not c[nom]:
            raise ErreurFederation("champ_invalide", f"{nom} : au moins un, sinon aucun appareil ne joint la passerelle")
    fl._exiger_base(d, c)
    d.lire(c["confiance"])
    locale = Confiance.charger(d.chemin(c["confiance"]))
    for zone in c["noms_zones"]:
        locale.exiger_gestion(c["organisation"], zone)
    autorite, (politique, google) = _autorite(d, c["autorite"], horloge()), _android(d, c["android"], horloge)
    base = d.chemin(c["base"])
    # La seconde base suit la première : un seul verrou suffit.
    etat = Etat(":memory:") if essai else fl._ouvrir(Path(f"{base}.documents"))
    registre = Registre(":memory:" if essai else base)
    try:
        return ServiceInscription(c, d.chemin(c["documents"]), locale, autorite, politique, google, etat, registre, horloge, Reprise(":memory:" if essai else base))
    except BaseException:
        registre.fermer()
        etat.fermer()
        raise
