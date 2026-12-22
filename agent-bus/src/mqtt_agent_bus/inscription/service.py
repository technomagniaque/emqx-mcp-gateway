"""Règles de l'inscription (§ 7), sans réseau : inviter, ouvrir, inscrire, renouveler, suivre les révocations."""
from __future__ import annotations

import base64
import hashlib
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ..federation import invitation as inv
from ..federation import lecture as l
from ..federation.attributions import Attributions
from ..federation.certificats import MAX_CERT_PEM, MAX_SIGNATURE, Signataire, empreinte, lire_certificat, verifier_signature
from ..federation.confiance import Confiance
from ..federation.enveloppe import TOLERANCE_HORLOGE
from ..federation.erreurs import ErreurFederation
from ..federation.membres import DE_GROUPE, PRINCIPAL, SUFFIXE_ORDRES, Type
from . import attestation as aa
from .autorite import AutoriteAppareils, cle_de_csr, exiger_p256
from .registre import Registre

MAX_REQUETE = 64 * 1024
PREFIXE_DEMANDE = b"agentbus-invitation-v1\n"
VALIDITE_DEMANDE = timedelta(minutes=10)
DUREE_MIN_S, DUREE_MAX_S = 300, 7 * 24 * 3600
RENOUVELER_SOUS = timedelta(days=45)      # au-dessus, on redonne le certificat déjà émis
_ROLES = {Type.TELEPHONE: ("tls", "ordres"), Type.AGENT: ("tls",)}
_REVOQUE = {"certificat_revoque", "groupe_revoque", "organisation_revoquee"}
# Seuls ces codes sortent du service ; tout autre refus devient « requete_invalide ».
CODES_PUBLICS = {"invitation_inconnue", "preuve_invalide", "attestation_refusee", "cle_refusee", "trop_de_demandes",
                 "appareil_revoque", "requete_invalide", "aucun_identifiant_libre", "demande_refusee"}


@dataclass(frozen=True)
class Reglages:
    """Ce que l'appareil affiche avant l'accord de l'utilisateur. ``acces`` : où joindre la passerelle ensuite."""

    organisation: str
    nom_organisation: str
    noms_zones: dict[str, str]
    serveur: str                  # https://hôte:port de ce service
    acces: tuple[dict[str, Any], ...]
    politique: aa.Politique


def octets_demande(corps: str) -> bytes:
    return PREFIXE_DEMANDE + corps.encode("utf-8")


def signer_demande(corps: str, signataire: Signataire) -> str:
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets_demande(corps))).decode("ascii")})


def _type_invite(valeur: Any, nom: str) -> Type:
    type_ = next((t for t in DE_GROUPE if t.value == valeur), None)
    if type_ is None:
        raise ErreurFederation("champ_invalide", f"{nom} : « telephone » ou « agent » attendu")
    return type_


def _duree(valeur: Any, nom: str) -> int:
    if not DUREE_MIN_S <= l.entier_positif(valeur, nom) <= DUREE_MAX_S:
        raise ErreurFederation("champ_invalide", f"{nom} : de 5 minutes à 7 jours")
    return valeur


def _roles(valeur: Any, nom: str) -> tuple[str, ...]:
    roles = l.liste(l.chaine(16), 2)(valeur, nom)
    if not roles or len(set(roles)) != len(roles):
        raise ErreurFederation("champ_invalide", f"{nom} : rôles absents ou en double")
    return roles


def _inconnue() -> ErreurFederation:
    return ErreurFederation("invitation_inconnue", "invitation inconnue, expirée ou déjà utilisée")


def _revoque() -> ErreurFederation:
    return ErreurFederation("appareil_revoque", "cet appareil n'est plus autorisé ; il faut une nouvelle invitation")


class Inscription:
    """``contexte`` rend la confiance et les attributions **en vigueur** : une révocation agit à la demande suivante."""

    def __init__(self, registre: Registre, autorite: AutoriteAppareils, reglages: Reglages,
                 contexte: Callable[[], tuple[Confiance, Attributions]],
                 google: Callable[[], tuple[list[x509.Certificate], Any]]):
        inv.valider_serveur(reglages.serveur)
        if empreinte(autorite.cert) not in contexte()[0].empreintes(reglages.organisation):
            raise ValueError("l'autorité des appareils n'est pas épinglée pour cette organisation")
        self._registre, self._autorite, self._reglages = registre, autorite, reglages
        self._contexte, self._google = contexte, google

    # --- inviter ---------------------------------------------------------------------------------
    def inviter(self, brut: str | bytes, maintenant: datetime) -> dict[str, Any]:
        """Demande signée du contrôleur de la zone, ou d'un sous-contrôleur pour **son** groupe."""
        confiance, attributions = self._contexte()
        organisation = self._reglages.organisation
        d = l.lire_champs(l.lire_objet(brut, MAX_REQUETE), {
            "corps": l.chaine(4096), "cert_pem": l.chaine(MAX_CERT_PEM), "sig": l.base64_strict(MAX_SIGNATURE)}, "demande")
        cert = confiance.verifier(d["cert_pem"], organisation, maintenant)
        verifier_signature(cert.cle, d["sig"], octets_demande(d["corps"]))
        c = l.lire_champs(l.lire_objet(d["corps"], 4096), {
            "v": l.version_1, "id": l.message_id, "zone": l.identifiant, "type": _type_invite, "groupe": l.machine,
            "identifiant": l.facultatif(l.machine), "proprietaire": l.chaine(80, vide=True), "emis": l.date_utc,
            "duree_s": _duree}, "demande")
        confiance.exiger_gestion(organisation, c["zone"])
        if not confiance.signe_pour(cert, c["zone"], 1) and not (
                cert.membre.type is Type.SOUSCONTROLEUR and cert.membre.nom == c["groupe"]):
            raise ErreurFederation("demande_refusee", "ce membre n'invite pas dans ce groupe")
        if not maintenant - VALIDITE_DEMANDE < c["emis"] <= maintenant + TOLERANCE_HORLOGE:
            raise ErreurFederation("demande_refusee", "demande trop ancienne ou datée dans le futur")
        if confiance.groupe_exclu(organisation, c["groupe"]):
            raise ErreurFederation("demande_refusee", "ce groupe est révoqué")
        expire = maintenant + timedelta(seconds=c["duree_s"])
        with self._registre.transaction(maintenant) as r:
            if not r.demande_nouvelle(f"{cert.nom}/{c['id']}", c["emis"] + VALIDITE_DEMANDE):
                raise ErreurFederation("demande_refusee", "demande déjà reçue")
            machine = self._choisir(c, attributions, r.occupes(c["zone"]))
            code = inv.nouveau_code()
            while r.id_pris(code[:4]):
                code = inv.nouveau_code()
            public, cle = inv.deriver_cle(code)
            r.ajouter_invitation(id=public, cle=cle, defi=secrets.token_bytes(32), zone=c["zone"], type=c["type"].value,
                                 groupe=c["groupe"], identifiant=machine, proprietaire=c["proprietaire"],
                                 demandeur=cert.nom, expire=int(expire.timestamp()))
            r.journaliser(maintenant, "invitation", zone=c["zone"], groupe=c["groupe"], machine=machine, par=cert.nom)
        return {"machine": machine, "code": inv.afficher_code(code), "expire": l.ecrire_date(expire),
                "lien": inv.creer_lien(self._reglages.serveur, code, empreinte(self._autorite.cert))}

    def _choisir(self, c: dict[str, Any], attributions: Attributions, occupes: set[str]) -> str:
        demande, groupe = c["identifiant"], f"{self._reglages.organisation}/{c['groupe']}"
        if c["groupe"] == PRINCIPAL:
            chefs = {g.partition("/")[2] for z, g in attributions.documents if z == c["zone"]}
            if demande is None or demande == PRINCIPAL or demande.endswith(SUFFIXE_ORDRES) or demande in chefs:
                raise ErreurFederation("requete_invalide", "identifiant absent ou réservé")
            candidats: tuple[str, ...] = (demande,)
        else:
            candidats = attributions.identifiants(c["zone"], groupe, c["type"])
            if demande is not None:
                candidats = tuple(x for x in candidats if x == demande)
        libre = next((x for x in candidats if x not in occupes), None)
        if libre is None:
            raise ErreurFederation("aucun_identifiant_libre", "aucun identifiant libre pour ce groupe et ce type")
        attributions.exiger(c["zone"], libre, c["type"], groupe)
        return libre

    # --- s'inscrire ------------------------------------------------------------------------------
    def ouvrir(self, brut: str | bytes, maintenant: datetime) -> dict[str, str]:
        c = l.lire_champs(l.lire_objet(brut, MAX_REQUETE), {
            "v": inv.version_2, "id": l.chaine(4), "nonce": l.base64_strict(32, exact=32)}, "ouverture")
        with self._registre.transaction(maintenant) as r:
            i = r.invitation(c["id"])
        if i is None:
            raise _inconnue()
        reglages, zone = self._reglages, self._contexte()[0].zone(i["zone"])
        type_ = Type(i["type"])
        corps = l.ecrire_json({
            "id": i["id"], "nonce": base64.b64encode(c["nonce"]).decode(), "defi": base64.b64encode(i["defi"]).decode(),
            "expire": l.ecrire_date(_instant(i["expire"], maintenant)), "type": i["type"], "machine": i["identifiant"],
            "ca_pem": self._autorite.cert_pem, "zone": i["zone"], "nom_zone": reglages.noms_zones.get(i["zone"], i["zone"]),
            "organisation": reglages.organisation, "nom_organisation": reglages.nom_organisation,
            "criticite": zone.criticite, "controleur": str(zone.controleurs.get(reglages.organisation, "")),
            "acces": list(reglages.acces), "attestation": "requise" if type_ is Type.TELEPHONE else "facultative",
            "roles": list(_ROLES[type_])})
        return {"corps": corps, "preuve": base64.b64encode(inv.preuve_serveur(i["cle"], corps)).decode("ascii")}

    def inscrire(self, brut: str | bytes, maintenant: datetime) -> dict[str, Any]:
        d = l.lire_champs(l.lire_objet(brut, MAX_REQUETE), {
            "corps": l.chaine(MAX_REQUETE), "preuve": l.base64_strict(32, exact=32)}, "inscription")
        objet = l.lire_objet(d["corps"], MAX_REQUETE)
        public = l.chaine(4)(objet.get("id"), "id")
        with self._registre.transaction(maintenant) as r:
            i = r.invitation(public)
        if i is None:
            raise _inconnue()
        # Avant toute analyse coûteuse. Une preuve fausse ne brûle pas le code (§ 7).
        if not inv.preuve_valide(inv.preuve_appareil(i["cle"], d["corps"]), d["preuve"]):
            raise ErreurFederation("preuve_invalide", "le code d'invitation ne correspond pas")
        marque = hashlib.sha256(d["corps"].encode("utf-8")).hexdigest()
        if i["etat"] == "active":
            appareil, cles = self._lire_inscription(objet, i, maintenant)
            self._enregistrer(i, marque, appareil, cles, maintenant)
        with self._registre.transaction(maintenant) as r:
            i = r.invitation(public)
        # Réponse perdue en route : la même demande reçoit la même réponse ; toute autre est refusée.
        if i is None or i["demande"] != marque:
            raise _inconnue()
        return l.lire_objet(i["reponse"], 256 * 1024)

    def _lire_inscription(self, objet: dict[str, Any], i: sqlite3.Row,
                          maintenant: datetime) -> tuple[str, dict[str, ec.EllipticCurvePublicKey]]:
        c = l.lire_champs(objet, {
            "id": l.quelconque, "defi": l.base64_strict(32, exact=32), "appareil": l.quelconque,
            "cles": l.liste(l.quelconque, 2)}, "inscription")
        appareil = l.lire_champs(c["appareil"], {"nom": l.chaine(80)}, "appareil")["nom"]
        if c["defi"] != i["defi"]:
            raise ErreurFederation("requete_invalide", "réponse au défi d'une autre invitation")
        type_ = Type(i["type"])
        cles: dict[str, ec.EllipticCurvePublicKey] = {}
        for brute, role in zip(c["cles"], _ROLES[type_]):
            schema = {"role": l.chaine(16)}
            if role == "tls":
                schema["csr_pem"] = l.quelconque
            if type_ is Type.TELEPHONE:
                schema["attestation_pem"] = l.quelconque
            k = l.lire_champs(brute, schema, f"clé {role}")
            if k["role"] != role:
                raise ErreurFederation("requete_invalide", "clés absentes ou dans un autre ordre que « roles »")
            cle = cle_de_csr(k["csr_pem"]) if role == "tls" else None
            if type_ is Type.TELEPHONE:
                racines, statut = self._google()
                attestee = aa.verifier(k["attestation_pem"], role, defi=i["defi"], politique=self._reglages.politique,
                                       racines=racines, statut=statut, maintenant=maintenant).cle
                if cle is not None and cle != attestee:
                    raise ErreurFederation("cle_refusee", "l'attestation porte sur une autre clé")
                cle = attestee
            cles[role] = exiger_p256(cle)
        if len(c["cles"]) != len(_ROLES[type_]) or len(set(map(aa.spki, cles.values()))) != len(cles):
            raise ErreurFederation("cle_refusee", "il faut une clé distincte par rôle")
        return appareil, cles

    def _enregistrer(self, i: sqlite3.Row, marque: str, appareil: str, cles: dict[str, ec.EllipticCurvePublicKey],
                     maintenant: datetime) -> None:
        with self._registre.transaction(maintenant) as r:
            courante = r.invitation(i["id"])
            if courante is None or courante["num"] != i["num"] or courante["etat"] != "active":
                return             # une autre demande est passée entre-temps : l'appelant compare les marques
            confiance, attributions = self._contexte()
            groupe = f"{self._reglages.organisation}/{i['groupe']}"
            attributions.exiger(i["zone"], i["identifiant"], Type(i["type"]), groupe)
            membre = r.ajouter_membre(zone=i["zone"], identifiant=i["identifiant"], type=i["type"], groupe=i["groupe"],
                                      proprietaire=i["proprietaire"], demandeur=i["demandeur"], appareil=appareil, depuis=int(maintenant.timestamp()))
            certificats = {role: self._emettre(r, confiance, membre, i, role, cle, maintenant) for role, cle in cles.items()}
            r.utiliser(i["num"], marque, l.ecrire_json(self._reponse(i["identifiant"], certificats)))
            r.journaliser(maintenant, "inscription", zone=i["zone"], groupe=i["groupe"], machine=i["identifiant"])

    def _emettre(self, r: Registre, confiance: Confiance, membre: int, m: sqlite3.Row, role: str,
                 cle: ec.EllipticCurvePublicKey, maintenant: datetime) -> str:
        cn = f"{m['type']}-{m['identifiant']}" + (SUFFIXE_ORDRES if role == "ordres" else "")
        pem = self._autorite.emettre(cle, cn, m["groupe"], maintenant)
        # Jugé comme le fera n'importe quel membre : un groupe révoqué entre-temps ne reçoit rien.
        verifie = confiance.verifier(pem, self._reglages.organisation, maintenant)
        r.ajouter_certificat(empreinte=verifie.empreinte, membre=membre, role=role, pem=pem, fin=int(verifie.fin.timestamp()))
        return pem

    def _reponse(self, machine: str, certificats: dict[str, str]) -> dict[str, Any]:
        fin = min(lire_certificat(p).not_valid_after_utc for p in certificats.values())
        return {"machine": machine, "ca_pem": self._autorite.cert_pem, "certificats": certificats, "expire": l.ecrire_date(fin)}

    # --- renouveler, révoquer ----------------------------------------------------------------------
    def renouveler(self, cert_pem: str, brut: str | bytes, maintenant: datetime) -> dict[str, Any]:
        """``cert_pem`` : certificat présenté dans la connexion mTLS. Mêmes clés, nouvelles dates."""
        roles = l.lire_champs(l.lire_objet(brut, MAX_REQUETE), {"roles": _roles}, "renouvellement")["roles"]
        confiance, attributions = self._contexte()
        with self._registre.transaction(maintenant) as r:
            m = r.membre_de(empreinte(lire_certificat(cert_pem)))
            if m is None or m["role"] != "tls" or self._est_revoque(r, confiance, m, maintenant):
                raise _revoque()
            try:
                attributions.exiger(m["zone"], m["identifiant"], Type(m["type"]), f"{self._reglages.organisation}/{m['groupe']}")
            except ErreurFederation as exc:
                raise _revoque() from exc
            derniers: dict[str, sqlite3.Row] = {}
            for c in r.certificats_valides(m["num"], maintenant):
                derniers.setdefault(c["role"], c)
            if not set(roles) <= derniers.keys():
                raise ErreurFederation("requete_invalide", "rôle inconnu, ou certificat déjà expiré pour ce rôle")
            certificats = {}
            for role in roles:
                pem, fin = derniers[role]["pem"], derniers[role]["fin"]
                if fin - maintenant.timestamp() < RENOUVELER_SOUS.total_seconds():
                    cle = exiger_p256(lire_certificat(pem).public_key())
                    pem = self._emettre(r, confiance, m["num"], m, role, cle, maintenant)
                    r.journaliser(maintenant, "renouvellement", zone=m["zone"], machine=m["identifiant"], role=role)
                certificats[role] = pem
        return self._reponse(m["identifiant"], certificats)

    def _est_revoque(self, r: Registre, confiance: Confiance, m: sqlite3.Row, maintenant: datetime) -> bool:
        """Un seul certificat révoqué suffit : un voleur a pu renouveler juste avant la révocation."""
        for c in r.certificats_valides(m["num"], maintenant):
            try:
                confiance.verifier(c["pem"], self._reglages.organisation, maintenant)
            except ErreurFederation as exc:
                if exc.code in _REVOQUE:
                    return True
                raise
        return False

    def suivre_revocations(self, maintenant: datetime) -> list[str]:
        """À appeler après chaque nouvelle liste ou attribution : libère les identifiants des membres révoqués et annule
        les invitations devenues impossibles. Rend les empreintes encore valides des membres révoqués, que la liste de
        révocation doit **toutes** contenir."""
        confiance, attributions = self._contexte()
        restantes: list[str] = []
        with self._registre.transaction(maintenant) as r:
            for m in r.membres_actifs():
                if self._est_revoque(r, confiance, m, maintenant):
                    restantes += [c["empreinte"] for c in r.certificats_valides(m["num"], maintenant)]
                    r.revoquer(m["num"])
                    r.journaliser(maintenant, "revocation", zone=m["zone"], groupe=m["groupe"], machine=m["identifiant"])
            for i in r.invitations_actives():
                try:
                    if confiance.groupe_exclu(self._reglages.organisation, i["groupe"]):
                        raise _revoque()
                    attributions.exiger(i["zone"], i["identifiant"], Type(i["type"]),
                                        f"{self._reglages.organisation}/{i['groupe']}")
                except ErreurFederation:
                    r.annuler(i["num"])
                    r.journaliser(maintenant, "invitation_annulee", zone=i["zone"], groupe=i["groupe"], machine=i["identifiant"])
        return restantes


def _instant(secondes: int, modele: datetime) -> datetime:
    return datetime.fromtimestamp(secondes, tz=modele.tzinfo)


def erreur_publique(exc: ErreurFederation) -> dict[str, str]:
    """Le détail d'un refus reste au journal : dehors, un code connu et une phrase simple."""
    if exc.code in CODES_PUBLICS:
        return {"erreur": exc.code, "message": exc.message}
    if exc.code in _REVOQUE:
        return {"erreur": "appareil_revoque", "message": _revoque().message}
    return {"erreur": "requete_invalide", "message": "demande refusée ou mal formée"}
