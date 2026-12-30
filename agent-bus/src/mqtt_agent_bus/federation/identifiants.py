"""Document signé des identifiants bloqués, remplacés ou suspendus (§ 3).

    {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "groupe": null, "mandat": 1, "version": 4, "emis": "…",
     "brules": {"mobile-g": 1}, "preuves": [{"texte": "…", "cle": "…", "sig": "…"}], "suspendus": ["mobile-h"]}

    texte d'une preuve : {"v": 1, "organisation": "organisation-a", "zone": "zone-a", "machine": "mobile-g",
                          "brule": 1, "valable": 2}

Le contrôleur ou le secours signe pour toute la zone (``groupe`` nul), un sous-contrôleur pour son groupe seulement.
Un document n'agit que sur les machines de son organisation, dans sa zone.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable, Iterable, Set
from dataclasses import replace
from datetime import datetime
from typing import Any

from . import lecture as l
from .attributions import verifier_attribution
from .certificats import MAX_CERT_PEM, MAX_SIGNATURE, CertificatVerifie, Signataire, verifier_signature
from .cles_ordres import verifier_cles_ordres
from .confiance import Confiance
from .droits import controler_dates
from .erreurs import ErreurFederation
from .membres import est_secours, lire_groupe
from .numeros import Document, Identifiants, Preuve
from .nominations import verifier_nominations
from .preuves import empreinte_texte, lire_signee
from .reglages import verifier_reglages

MAX_IDENTIFIANTS = 1024 * 1024
MAX_ENTREES = 10000
MAX_AUTORISATION = 1024
PREFIXE_AUTORISATION = b"agentbus-autorisation-v1\n"
PREFIXE_IDENTIFIANTS = b"agentbus-identifiants-v1\n"


def _brules(valeur: Any, nom: str) -> dict[str, int]:
    if not isinstance(valeur, dict) or len(valeur) > MAX_ENTREES:
        raise ErreurFederation("champ_invalide", f"{nom} : table de {MAX_ENTREES} noms au plus attendue")
    for machine, numero in valeur.items():
        l.machine_origine(machine, nom)
        _numero(numero, nom)
    return valeur


def _numero(valeur: Any, nom: str) -> int:
    if l.entier_positif(valeur, nom) > l.NUMERO_MAX:
        raise ErreurFederation("champ_invalide", f"{nom} : numéro de 1 à {l.NUMERO_MAX} attendu")
    return valeur


# --- preuves -----------------------------------------------------------------------------------------
def lire_autorisation(texte: str) -> tuple[str, str, Preuve]:
    """(organisation, zone, preuve). L'application affiche la machine, la zone et l'action tirées de **cette** lecture."""
    c = l.lire_champs(l.lire_objet(texte, MAX_AUTORISATION), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "machine": l.machine_origine,
        "brule": _numero, "valable": _numero}, "autorisation")
    if c["valable"] not in (1, c["brule"] + 1):
        raise ErreurFederation("champ_invalide", "valable : le numéro suivant, ou 1 pour lever le vol")
    return c["organisation"], c["zone"], Preuve(c["machine"], c["brule"], c["valable"],
                                                empreinte_texte(texte))


def octets_autorisation(texte: str) -> bytes:
    return PREFIXE_AUTORISATION + texte.encode("utf-8")


def lire_preuve(valeur: Any, nom: str = "preuve") -> tuple[str, str, Preuve]:
    texte, cle = lire_signee(valeur, nom, MAX_AUTORISATION, octets_autorisation)
    organisation, zone, p = lire_autorisation(texte)
    return organisation, zone, replace(p, cle=cle)


# --- document ----------------------------------------------------------------------------------------
def _lire_corps(corps: str) -> Document:
    c = l.lire_champs(l.lire_objet(corps, MAX_IDENTIFIANTS), {
        "v": l.version_1, "organisation": l.identifiant, "zone": l.identifiant, "groupe": l.facultatif(lire_groupe),
        "mandat": l.entier_positif, "version": l.entier_positif, "emis": l.date_utc, "brules": _brules,
        "preuves": l.liste(lire_preuve, MAX_ENTREES),
        "suspendus": l.liste(l.machine_origine, MAX_ENTREES)}, "identifiants")
    del c["v"]
    if any((o, z) != (c["organisation"], c["zone"]) for o, z, _ in c["preuves"]):
        raise ErreurFederation("champ_invalide", "preuve donnée pour une autre zone ou une autre organisation")
    c["preuves"] = tuple(p for _, _, p in c["preuves"])
    c["suspendus"] = frozenset(c["suspendus"])
    return Document(**c, empreinte=hashlib.sha256(corps.encode("utf-8")).hexdigest())


def lire_identifiants(brut: str) -> Document:
    """Contenu d'un document déjà vérifié et gardé."""
    return _lire_corps(l.lire_objet(brut, MAX_IDENTIFIANTS)["corps"])


def octets_identifiants(corps: str) -> bytes:
    return PREFIXE_IDENTIFIANTS + corps.encode("utf-8")


def signer_identifiants(corps: str, signataire: Signataire) -> str:
    _lire_corps(corps)
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets_identifiants(corps))).decode("ascii")})


def _exiger_signataire(d: Document, cert: CertificatVerifie, confiance: Confiance) -> None:
    if not confiance.signe_pour_groupe(cert, d.zone, d.groupe, d.mandat, blocages=d.groupe is None):
        raise ErreurFederation("identifiants_non_signes", "ce signataire ne décide pas pour ces machines")


def verifier_identifiants(brut: str | bytes, confiance: Confiance, maintenant: datetime) -> Document:
    """Signature et dates ; l'oubli d'un vol déjà déclaré : ``etat.py``."""
    c = l.lire_champs(l.lire_objet(brut, MAX_IDENTIFIANTS), {
        "corps": l.chaine(MAX_IDENTIFIANTS), "cert_pem": l.chaine(MAX_CERT_PEM),
        "sig": l.base64_strict(MAX_SIGNATURE)}, "document d'identifiants")
    d = _lire_corps(c["corps"])
    confiance.exiger_gestion(d.organisation, d.zone)
    cert = confiance.verifier(c["cert_pem"], d.organisation, maintenant, d.empreinte)
    _exiger_signataire(d, cert, confiance)
    verifier_signature(cert.cle, c["sig"], octets_identifiants(c["corps"]))
    controler_dates(d.emis, maintenant, d.version, d.mandat)
    if d.suspendus & {a.machine for a in confiance.zone(d.zone).controleurs.values()}:
        raise ErreurFederation("champ_invalide", "la machine d'un contrôleur ne se suspend pas")
    if d.groupe is None and confiance.relais_de(cert, d.zone, d.mandat) and any(
            l.separer_numero(m)[0] in {a.machine for a in confiance.zone(d.zone).controleurs.values()} for m in d.brules):
        raise ErreurFederation("champ_invalide", "pendant une panne, la machine d'un contrôleur ne se bloque pas")
    if d.groupe is None and not est_secours(cert.cn, cert.organisation) and not confiance.role(cert, d.zone, d.mandat):
        d = replace(d, laisse=True)
        if d.empreinte not in confiance.cites(d.organisation, d.zone):       # sinon, un ancien titulaire arrêterait celui qui a pris sa place
            nommes = confiance.epargnes(d.organisation, d.zone)
            d = replace(d, brules={m: n for m, n in d.brules.items() if m not in nommes}, suspendus=d.suspendus - nommes)
    return replace(d, signataire=cert.cn, garde=cert.garde)


def exiger_suite(nouveau: Document, ancien: Document) -> None:
    """Un numéro mort le reste. Sinon, une simple omission rendrait ses droits à la machine volée."""
    for machine, numero in ancien.brules.items():
        if nouveau.brules.get(machine, 0) < numero:
            raise ErreurFederation("identifiant_oublie", f"le blocage de {machine} n'est plus déclaré")


def en_vigueur(documents: Iterable[str], reglages: Iterable[str], confiance: Confiance, maintenant: datetime,
               memoire: Iterable[tuple[str, str, str]] = (), nominations: Iterable[str] = (),
               cles_ordres: Iterable[str] = (), attributions: Iterable[str] = (), accords_morts: Set[str] = frozenset(),
               traces: Iterable[Document] = ()) -> tuple[Identifiants, dict[str, ErreurFederation]]:
    """À refaire à chaque nouveau document **et** à chaque nouvelle révocation.

    ``memoire`` : (empreinte d'une preuve déjà admise, sa portée, réglages de ce moment-là). Perdre un administrateur ne coupe pas les
    machines qu'il a remplacées. Mais si le secours qui l'avait nommé est révoqué, tout ce qu'il a permis tombe."""
    ecartes = dict[str, ErreurFederation]()

    def retenir(bruts: Iterable[str], verifier: Callable[[str, Confiance, datetime], Any]) -> list[Any]:
        retenus = []
        for brut in bruts:
            try:
                retenus.append(verifier(brut, confiance, maintenant))
            except ErreurFederation as exc:
                ecartes[brut] = exc
        return retenus

    admises = list[tuple[str, str, str, str]]()
    for empreinte, portee, brut in memoire:
        try:
            r = verifier_reglages(brut, confiance, maintenant)
        except ErreurFederation:
            continue
        admises.append((r.organisation, r.zone, empreinte, portee))
    lus = retenir(documents, verifier_identifiants)
    tenues = {(d.organisation, d.zone) for d in lus if d.groupe is None and not d.laisse}        # le titulaire a publié : ses suspensions remplacent les autres
    lus = [replace(d, suspendus=frozenset()) if d.laisse and (d.organisation, d.zone) in tenues else d for d in lus]
    return Identifiants(lus, retenir(reglages, verifier_reglages), admises,
                        retenir(nominations, verifier_nominations), retenir(cles_ordres, verifier_cles_ordres),
                        [(a.zone, a.souscontroleur, t) for a in retenir(attributions, verifier_attribution) for t in a.telephones], accords_morts, traces), ecartes
