"""Règles de l'inscription (§ 7), sans réseau : inviter, ouvrir, inscrire, renouveler, suivre les révocations."""
from __future__ import annotations

import base64
import hashlib
import secrets
import sqlite3
from collections.abc import Callable, Container
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ..federation import confiance_appareil as ca
from ..federation import invitation as inv
from ..federation import lecture as l
from ..federation.attributions import Attributions
from ..federation.certificats import (MAX_CERT_PEM, MAX_SIGNATURE, CertificatVerifie, Signataire, empreinte, lire_certificat,
                                     verifier_signature)
from ..federation.confiance import Confiance
from ..federation.enveloppe import TOLERANCE_HORLOGE
from ..federation.erreurs import ErreurFederation
from ..federation.membres import DE_GROUPE, PRINCIPAL, SUFFIXE_ORDRES, Type, exiger_nom_creable
from ..federation.numeros import Identifiants
from . import attestation as aa
from .autorite import AutoriteAppareils, cle_de_csr, exiger_p256
from .registre import Registre

MAX_REQUETE = 64 * 1024
PREFIXE_DEMANDE = b"agentbus-invitation-v1\n"
PREFIXE_RECUPERATION = b"agentbus-recuperation-v1\n"
PREFIXE_ANNULATION = b"agentbus-annulation-v1\n"
VALIDITE_DEMANDE = timedelta(minutes=10)
DUREE_MIN_S, DUREE_MAX_S = 300, 7 * 24 * 3600
RENOUVELER_SOUS = timedelta(days=45)      # au-dessus, on redonne le certificat déjà émis
_ROLES = {Type.TELEPHONE: ("tls", "ordres"), Type.AGENT: ("tls",)}
Google = Callable[[], tuple[list[x509.Certificate], Any]]      # racines, état de révocation
_REVOQUE = {"certificat_revoque", "groupe_revoque", "organisation_revoquee", "identifiant_perime"}
# Seuls ces codes sortent du service ; tout autre refus devient « requete_invalide ».
CODES_PUBLICS = {"invitation_inconnue", "preuve_invalide", "attestation_refusee", "cle_refusee", "trop_de_demandes",
                 "appareil_revoque", "requete_invalide", "aucun_identifiant_libre", "demande_refusee",
                 "identifiant_suspendu", "attestation_non_prise_en_charge", "code_deja_pris", "pas_encore_inscrit", "nom_a_liberer"}


@dataclass(frozen=True)
class Reglages:
    """Ce que l'appareil affiche avant l'accord de l'utilisateur. ``acces`` : où joindre la passerelle ensuite."""

    organisation: str
    nom_organisation: str
    noms_zones: dict[str, str]
    acces: tuple[dict[str, Any], ...]
    politique: aa.Politique


def octets_demande(corps: str) -> bytes:
    return PREFIXE_DEMANDE + corps.encode("utf-8")


def octets_recuperation(corps: str) -> bytes:
    return PREFIXE_RECUPERATION + corps.encode("utf-8")


def octets_annulation(corps: str) -> bytes:
    return PREFIXE_ANNULATION + corps.encode("utf-8")


def _signer(corps: str, octets: bytes, signataire: Signataire) -> str:
    return l.ecrire_json({"corps": corps, "cert_pem": signataire.cert_pem,
                          "sig": base64.b64encode(signataire.signer(octets)).decode("ascii")})


def signer_demande(corps: str, signataire: Signataire) -> str:
    return _signer(corps, octets_demande(corps), signataire)


def signer_recuperation(corps: str, signataire: Signataire) -> str:
    return _signer(corps, octets_recuperation(corps), signataire)


def signer_annulation(corps: str, signataire: Signataire) -> str:
    return _signer(corps, octets_annulation(corps), signataire)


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


def lire_inscription(objet: dict[str, Any], type_: Type, politique: aa.Politique, google: Google,
                     maintenant: datetime) -> tuple[str, dict[str, ec.EllipticCurvePublicKey]]:
    """(libellé, clé par rôle). Même jugement à la passerelle et chez le contrôleur, qui ne croit pas la première."""
    c = l.lire_champs(objet, {
        "id": l.quelconque, "defi": l.base64_strict(32, exact=32), "appareil": l.quelconque,
        "cles": l.liste(l.quelconque, 2)}, "inscription")
    appareil = l.lire_champs(c["appareil"], {"nom": l.chaine(80)}, "appareil")["nom"]
    cles: dict[str, ec.EllipticCurvePublicKey] = {}
    for brute, role in zip(c["cles"], _ROLES[type_]):
        schema = {"role": l.chaine(16)}
        if role == "tls":
            schema["csr_pem"] = l.quelconque
        if type_ is Type.TELEPHONE:
            schema["attestation"] = l.quelconque
        k = l.lire_champs(brute, schema, f"clé {role}")
        if k["role"] != role:
            raise ErreurFederation("requete_invalide", "clés absentes ou dans un autre ordre que « roles »")
        cle = cle_de_csr(k["csr_pem"]) if role == "tls" else None
        if type_ is Type.TELEPHONE:
            racines, statut = google()
            attestee = aa.verifier(k["attestation"], role, defi=c["defi"], politique=politique,
                                   racines=racines, statut=statut, maintenant=maintenant).cle
            if cle is not None and cle != attestee:
                raise ErreurFederation("cle_refusee", "l'attestation porte sur une autre clé")
            cle = attestee
        cles[role] = exiger_p256(cle)
    if len(c["cles"]) != len(_ROLES[type_]) or len(set(map(aa.spki, cles.values()))) != len(cles):
        raise ErreurFederation("cle_refusee", "il faut une clé distincte par rôle")
    return appareil, cles


class Inscription:
    """``contexte`` rend la confiance, les attributions et les identifiants **en vigueur** : une révocation agit à la demande suivante."""

    def __init__(self, registre: Registre, autorite: AutoriteAppareils, reglages: Reglages,
                 contexte: Callable[[], tuple[Confiance, Attributions, Identifiants]],
                 google: Google, fermes: Callable[[], Container[int]] = frozenset):
        """``fermes`` : numéros des certificats que le serveur MQTT des téléphones refuse déjà, connexions d'avant coupées."""
        self._fermes = fermes
        rang = contexte()[0].ancre_des_appareils(reglages.organisation, empreinte(autorite.cert))
        if rang is None:
            raise ValueError("l'autorité des appareils n'est pas épinglée pour cette organisation (ac_appareils_pem)")
        if not rang:
            raise ValueError("autorité épinglée comme hors ligne (ac_pem) : volée ici, elle émettrait un contrôleur ou un secours")
        self._registre, self._autorite, self._reglages = registre, autorite, reglages
        self._contexte, self._google = contexte, google

    # --- inviter ---------------------------------------------------------------------------------
    def inviter(self, brut: str | bytes, maintenant: datetime) -> dict[str, Any]:
        """Demande signée du contrôleur de la zone, ou d'un sous-contrôleur pour **son** groupe."""
        confiance, attributions, identifiants = self._contexte()
        organisation = self._reglages.organisation
        c, cert, cert_pem = self._signee(brut, octets_demande, confiance, maintenant, {
            "id": l.message_id, "zone": l.identifiant, "type": _type_invite, "groupe": l.machine_origine,
            "identifiant": l.facultatif(l.chaine(64)), "proprietaire": l.libelle(80, vide=True), "emis": l.date_utc,
            "duree_s": _duree, "invitation": inv.identifiant_public, "cle": l.base64_strict(32, exact=32),
            "controleur_groupe": inv.controleur_groupe, "confiance": l.chaine(ca.MAX_APPAREIL), "sceau": l.base64_strict(32, exact=32)})
        ca.exiger_groupe(c["controleur_groupe"], c["groupe"])
        self._exiger_chef(confiance, identifiants, cert, c["zone"], c["groupe"])
        if confiance.groupe_exclu(organisation, c["groupe"]):
            raise ErreurFederation("demande_refusee", "ce groupe est révoqué")
        if not self._confiance_a_jour(confiance, c["confiance"], c["zone"]):
            raise ErreurFederation("demande_refusee", "la confiance à remettre à l'appareil n'est pas celle de la passerelle")
        expire = maintenant + timedelta(seconds=c["duree_s"])
        with self._registre.transaction(maintenant) as r:
            if not r.demande_nouvelle(f"{cert.nom}/{c['id']}", c["emis"] + VALIDITE_DEMANDE):
                raise ErreurFederation("demande_refusee", "demande déjà reçue")
            machine = self._choisir(c, confiance, attributions, identifiants, r, maintenant)
            if r.invitation_connue(c["invitation"]):
                raise ErreurFederation("code_deja_pris", "ce code sert déjà : en tirer un autre, en entier")
            r.ajouter_invitation(id=c["invitation"], cle=c["cle"], controleur_groupe=c["controleur_groupe"], confiance=c["confiance"], sceau=c["sceau"], defi=secrets.token_bytes(32), zone=c["zone"], type=c["type"].value,
                                 groupe=c["groupe"], identifiant=machine, proprietaire=c["proprietaire"],
                                 demandeur=cert.nom, signataire=cert.empreinte, signataire_pem=cert_pem,
                                 cree=int(maintenant.timestamp()), expire=int(expire.timestamp()))
            r.journaliser(maintenant, "invitation", zone=c["zone"], groupe=c["groupe"], machine=machine, par=cert.nom)
        return {"machine": machine, "expire": l.ecrire_date(expire), "ac": empreinte(self._autorite.cert)}

    def recuperer(self, brut: str | bytes, maintenant: datetime) -> dict[str, str]:
        """Rend au contrôleur ce que l'appareil a envoyé, avec son témoin : lui seul peut le juger."""
        demande = self._signee_pour(brut, octets_recuperation, maintenant)
        with self._registre.transaction(maintenant) as r:
            i = self._designee(r, *demande, maintenant)
        if i["corps"] is None:
            raise ErreurFederation("pas_encore_inscrit", "aucun appareil n'a encore utilisé cette invitation")
        return {"corps": i["corps"], "temoin": base64.b64encode(i["temoin"]).decode("ascii")}

    def annuler(self, brut: str | bytes, maintenant: datetime) -> dict[str, str]:
        """Ferme une invitation qui n'a pas servi. Déjà utilisée, rien ne change : l'appareil a ses certificats, il faut le bloquer."""
        demande = self._signee_pour(brut, octets_annulation, maintenant)
        with self._registre.transaction(maintenant) as r:
            i = self._designee(r, *demande, maintenant)
            if i["etat"] == "active":
                r.annuler(i["num"])
                r.journaliser(maintenant, "invitation_annulee", zone=i["zone"], groupe=i["groupe"], machine=i["identifiant"], par=demande[2].nom)
        return {"etat": "annulee" if i["etat"] == "active" else "utilisee", "machine": i["identifiant"]}

    def _signee_pour(self, brut: str | bytes, octets: Callable[[str], bytes], maintenant: datetime) -> tuple[str, str, CertificatVerifie]:
        """(zone, invitation, signataire). Hors de la transaction : la base n'attend pas un inconnu."""
        c, cert, _ = self._signee(brut, octets, self._contexte()[0], maintenant, {"zone": l.identifiant, "invitation": inv.identifiant_public, "emis": l.date_utc})
        return c["zone"], c["invitation"], cert

    def _designee(self, r: Registre, zone: str, public: str, cert: CertificatVerifie, maintenant: datetime) -> sqlite3.Row:
        """Cette invitation, si le signataire dirige son groupe."""
        confiance, _, identifiants = self._contexte()
        i = r.invitation_connue(public)
        if i is None or i["zone"] != zone or not self._signataire_valable(confiance, i, maintenant):
            raise _inconnue()
        self._exiger_chef(confiance, identifiants, cert, i["zone"], i["groupe"])
        return i

    def _signee(self, brut: str | bytes, octets: Callable[[str], bytes], confiance: Confiance, maintenant: datetime,
                champs: dict[str, l.Validateur]) -> tuple[dict[str, Any], CertificatVerifie, str]:
        """Demande signée et récente, pour une zone de cette organisation : (champs, signataire, son certificat)."""
        d = l.lire_champs(l.lire_objet(brut, MAX_REQUETE), {
            "corps": l.chaine(MAX_REQUETE), "cert_pem": l.chaine(MAX_CERT_PEM), "sig": l.base64_strict(MAX_SIGNATURE)}, "demande")
        cert = confiance.verifier(d["cert_pem"], self._reglages.organisation, maintenant)
        verifier_signature(cert.cle, d["sig"], octets(d["corps"]))
        c = l.lire_champs(l.lire_objet(d["corps"], MAX_REQUETE), {"v": l.version_1, **champs}, "demande")
        confiance.exiger_gestion(self._reglages.organisation, c["zone"])
        if not maintenant - VALIDITE_DEMANDE < c["emis"] <= maintenant + TOLERANCE_HORLOGE:
            raise ErreurFederation("demande_refusee", "demande trop ancienne ou datée dans le futur")
        return c, cert, d["cert_pem"]

    def _exiger_chef(self, confiance: Confiance, identifiants: Identifiants, cert: CertificatVerifie, zone: str, groupe: str) -> None:
        chef = self._chef(identifiants, cert, zone)
        if not confiance.signe_pour(cert, zone, 1) and chef != groupe:
            raise ErreurFederation("demande_refusee", "ce membre n'invite pas dans ce groupe")

    def _chef(self, identifiants: Identifiants, cert: CertificatVerifie, zone: str) -> str | None:
        """Groupe que dirige ce signataire, si c'est un sous-contrôleur ni remplacé ni suspendu."""
        if cert.membre.type is not Type.SOUSCONTROLEUR:
            return None
        return identifiants.exiger(zone, cert.membre.nom, f"{cert.organisation}/{PRINCIPAL}")

    def _choisir(self, c: dict[str, Any], confiance: Confiance, attributions: Attributions, identifiants: Identifiants,
                 r: Registre, maintenant: datetime) -> str:
        """Choisit un nom d'origine, puis rend le nom à inscrire : celui de son remplaçant s'il a été volé."""
        demande = c["identifiant"] and exiger_nom_creable(c["identifiant"], c["type"], "identifiant")
        groupe = f"{self._reglages.organisation}/{c['groupe']}"
        if c["groupe"] == PRINCIPAL:
            chefs = {g.partition("/")[2] for z, g in attributions.documents if z == c["zone"]}
            if demande is None or demande == PRINCIPAL or demande.endswith(SUFFIXE_ORDRES) or demande in chefs:
                raise ErreurFederation("requete_invalide", "identifiant absent ou réservé")
            candidats: tuple[str, ...] = (demande,)
        else:
            candidats = attributions.identifiants(c["zone"], groupe, c["type"])
            if demande is not None:
                candidats = tuple(x for x in candidats if x == demande)
        # La machine d'un contrôleur est un agent du groupe principal, jamais un téléphone ni le membre d'un autre groupe.
        machines = {a.machine for a in confiance.zone(c["zone"]).controleurs.values()}
        reservees = machines if c["type"] is Type.TELEPHONE or c["groupe"] != PRINCIPAL else set[str]()
        if demande in reservees:
            raise ErreurFederation("requete_invalide", "identifiant réservé à la machine d'un contrôleur")
        zone = c["zone"]
        pris = r.occupes(zone) | (r.reserves(zone) if demande is None else set[str]())
        noms = {x: identifiants.nom_en_vigueur(zone, groupe, x) for x in candidats
                if x not in reservees and not identifiants.suspendu(zone, groupe, x)
                and not identifiants.est_une_cle(zone, groupe, x)}
        encore = self._noms_ouverts(r, zone, maintenant)
        if demande is not None and noms.get(demande) in encore:
            raise ErreurFederation("nom_a_liberer", "ce nom est celui d'un appareil révoqué, qui peut encore se connecter ; attendre que la liste soit en place, ou choisir un autre nom")
        pris |= encore
        libre, nom = next(((x, nom) for x, nom in noms.items() if nom and nom not in pris), ("", ""))
        if not nom:
            raise ErreurFederation("aucun_identifiant_libre", "aucun identifiant libre pour ce groupe et ce type")
        attributions.exiger(zone, libre, c["type"], groupe)
        return nom

    def _noms_ouverts(self, r: Registre, zone: str, maintenant: datetime) -> set[str]:
        """Noms d'appareils révoqués dont un certificat ouvre encore une connexion : leur suivant partagerait son courrier. Le serveur MQTT d'une zone, où entrent les agents,
        ne reçoit pas ces listes : un nom d'agent attend la fin de ses certificats."""
        fermes = self._fermes()
        return {m["identifiant"] for m in r.revoques_en_cours(maintenant, zone)
                if m["type"] != Type.TELEPHONE.value or lire_certificat(m["pem"]).serial_number not in fermes}

    def _exiger_membre(self, attributions: Attributions, identifiants: Identifiants, m: sqlite3.Row) -> None:
        """Le numéro d'abord, puis l'attribution du nom d'origine. ``m`` : ligne d'une invitation ou d'un membre."""
        groupe = f"{self._reglages.organisation}/{m['groupe']}"
        attributions.exiger(m["zone"], identifiants.exiger(m["zone"], m["identifiant"], groupe), Type(m["type"]), groupe)

    def _signataire_valable(self, confiance: Confiance, i: sqlite3.Row, maintenant: datetime) -> bool:
        """Une invitation tombe avec le **certificat** qui l'a signée ; le nom ne suffit pas, un contrôleur restauré garde
        le sien. Jugé à la date de l'invitation : un certificat simplement expiré depuis ne l'annule pas."""
        try:
            cert = confiance.verifier(i["signataire_pem"], self._reglages.organisation, _instant(i["cree"], maintenant))
            self._chef(self._contexte()[2], cert, i["zone"])
        except ErreurFederation as exc:
            return exc.code == "identifiant_suspendu"      # suspendre un sous-contrôleur n'arrête pas son groupe
        return True

    def _confiance_a_jour(self, confiance: Confiance, texte: str, zone: str) -> bool:
        """La passerelle ne peut pas juger le sceau. Elle compare : un sous-contrôleur volé, qui scelle avec son propre code, ne
        donne donc pas d'autres autorités à un appareil, et personne n'en reçoit de périmées. Les certificats révoqués de la
        passerelle doivent tous y être ; le contrôleur peut en connaître d'autres."""
        remise, nom = ca.lire(texte)
        return nom == zone and remise.zone(nom) == confiance.zone(nom) and remise.revoques >= confiance.revoques and all(
            o == confiance.organisations[x] for x, o in remise.organisations.items())

    def _invitation(self, r: Registre, confiance: Confiance, public: str, maintenant: datetime) -> sqlite3.Row | None:
        """**Seule lecture** d'une invitation présentée par un appareil."""
        i = r.invitation(public)
        return i if (i is not None and self._signataire_valable(confiance, i, maintenant)
                     and self._confiance_a_jour(confiance, i["confiance"], i["zone"])) else None

    # --- s'inscrire ------------------------------------------------------------------------------
    def ouvrir(self, brut: str | bytes, maintenant: datetime) -> dict[str, str]:
        c = l.lire_champs(l.lire_objet(brut, MAX_REQUETE), {
            "v": inv.version_2, "id": l.chaine(4), "nonce": l.base64_strict(32, exact=32)}, "ouverture")
        with self._registre.transaction(maintenant) as r:
            confiance = self._contexte()[0]
            i = self._invitation(r, confiance, c["id"], maintenant)
        if i is None:
            raise _inconnue()
        reglages, zone = self._reglages, confiance.zone(i["zone"])
        type_ = Type(i["type"])
        corps = l.ecrire_json({
            "id": i["id"], "nonce": base64.b64encode(c["nonce"]).decode(), "defi": base64.b64encode(i["defi"]).decode(),
            "expire": l.ecrire_date(_instant(i["expire"], maintenant)), "type": i["type"], "machine": i["identifiant"],
            "ca_pem": self._autorite.cert_pem, "zone": i["zone"], "nom_zone": reglages.noms_zones.get(i["zone"], i["zone"]),
            "organisation": reglages.organisation, "nom_organisation": reglages.nom_organisation,
            "criticite": zone.criticite, "controleur": str(zone.controleurs.get(reglages.organisation, "")), "controleur_groupe": i["controleur_groupe"],
            "acces": list(reglages.acces), "attestations": list(aa.GENRES_ACCEPTES) if type_ is Type.TELEPHONE else [],
            "roles": list(_ROLES[type_]), "confiance": i["confiance"], "sceau": base64.b64encode(i["sceau"]).decode("ascii")})
        return {"corps": corps, "preuve": base64.b64encode(inv.preuve_serveur(i["cle"], corps)).decode("ascii")}

    def inscrire(self, brut: str | bytes, maintenant: datetime) -> dict[str, Any]:
        d = l.lire_champs(l.lire_objet(brut, MAX_REQUETE), {
            "corps": l.chaine(MAX_REQUETE), "preuve": l.base64_strict(32, exact=32), "temoin": l.base64_strict(32, exact=32)},
            "inscription")
        objet = l.lire_objet(d["corps"], MAX_REQUETE)
        public = l.chaine(4)(objet.get("id"), "id")
        with self._registre.transaction(maintenant) as r:
            i = self._invitation(r, self._contexte()[0], public, maintenant)
        if i is None:
            raise _inconnue()
        # Avant toute analyse coûteuse. Une preuve fausse ne brûle pas le code (§ 7).
        if not inv.preuve_valide(inv.preuve_appareil(i["cle"], d["corps"]), d["preuve"]):
            raise ErreurFederation("preuve_invalide", "le code d'invitation ne correspond pas")
        marque = hashlib.sha256(d["corps"].encode("utf-8")).hexdigest()
        if i["etat"] == "active":
            if objet.get("defi") != base64.b64encode(i["defi"]).decode("ascii"):
                raise ErreurFederation("requete_invalide", "réponse au défi d'une autre invitation")
            appareil, cles = lire_inscription(objet, Type(i["type"]), self._reglages.politique, self._google, maintenant)
            self._enregistrer(i, marque, appareil, cles, d, maintenant)
        with self._registre.transaction(maintenant) as r:
            i = self._invitation(r, self._contexte()[0], public, maintenant)
        # Réponse perdue en route : la même demande reçoit la même réponse ; toute autre est refusée.
        if i is None or i["demande"] != marque:
            raise _inconnue()
        return l.lire_objet(i["reponse"], 256 * 1024)

    def _enregistrer(self, i: sqlite3.Row, marque: str, appareil: str, cles: dict[str, ec.EllipticCurvePublicKey],
                     recu: dict[str, Any], maintenant: datetime) -> None:
        with self._registre.transaction(maintenant) as r:
            confiance, attributions, identifiants = self._contexte()
            courante = self._invitation(r, confiance, i["id"], maintenant)
            if courante is None or courante["num"] != i["num"] or courante["etat"] != "active":
                return             # utilisée ou annulée entre-temps : l'appelant relit et compare les marques
            self._exiger_membre(attributions, identifiants, i)
            membre = r.ajouter_membre(zone=i["zone"], identifiant=i["identifiant"], type=i["type"], groupe=i["groupe"],
                                      proprietaire=i["proprietaire"], demandeur=i["demandeur"], signataire=i["signataire"],
                                      appareil=appareil, depuis=int(maintenant.timestamp()))
            certificats = {role: self._emettre(r, confiance, membre, i, role, cle, maintenant) for role, cle in cles.items()}
            r.utiliser(i["num"], marque, l.ecrire_json(self._reponse(i["identifiant"], certificats)),
                       recu["corps"], recu["temoin"])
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
        confiance, attributions, identifiants = self._contexte()
        with self._registre.transaction(maintenant) as r:
            m = r.membre_de(empreinte(lire_certificat(cert_pem)))
            if m is None or m["role"] != "tls" or self._est_revoque(r, confiance, m, maintenant):
                raise _revoque()
            try:
                self._exiger_membre(attributions, identifiants, m)
            except ErreurFederation as exc:
                if exc.code == "identifiant_suspendu":
                    raise                  # réversible : ses clés, son identifiant et ses droits restent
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
        """Un seul certificat révoqué suffit : un voleur a pu renouveler juste avant la révocation. Un autre refus est une
        anomalie, levée seulement si aucun des certificats n'est révoqué."""
        refus = [x for c in r.certificats_valides(m["num"], maintenant) if (x := self._refus(confiance, c, maintenant))]
        if any(x.code in _REVOQUE for x in refus):
            return True
        if refus:
            raise refus[0]
        return False

    def _refus(self, confiance: Confiance, certificat: sqlite3.Row, maintenant: datetime) -> ErreurFederation | None:
        try:
            confiance.verifier(certificat["pem"], self._reglages.organisation, maintenant)
        except ErreurFederation as exc:
            return exc
        return None

    def suivre_revocations(self, maintenant: datetime) -> list[str]:
        """À appeler après chaque nouvelle liste ou attribution : libère les identifiants des membres révoqués et annule
        les invitations devenues impossibles. Rend, **à chaque appel**, les empreintes encore valides des membres révoqués
        que les listes en vigueur ne couvrent pas : à publier toutes. Un membre illisible est signalé sans arrêter le reste."""
        confiance, attributions, identifiants = self._contexte()
        with self._registre.transaction(maintenant) as r:
            for m in r.membres_actifs():
                groupe = f"{self._reglages.organisation}/{m['groupe']}"
                refus = identifiants.juger(m["zone"], m["identifiant"], [groupe], trancher=True).refus
                r.suspendre(m["num"], refus is not None and refus.code == "identifiant_suspendu")
                try:
                    revoque = refus is not None and refus.code in _REVOQUE or self._est_revoque(r, confiance, m, maintenant)
                except ErreurFederation as exc:
                    r.signaler(maintenant, "anomalie", zone=m["zone"], machine=m["identifiant"], raison=exc.code)
                    continue
                if revoque:
                    r.revoquer(m["num"])
                    r.journaliser(maintenant, "revocation", zone=m["zone"], groupe=m["groupe"], machine=m["identifiant"])
            for i in r.invitations_actives():
                try:
                    if (confiance.groupe_exclu(self._reglages.organisation, i["groupe"])
                            or not self._signataire_valable(confiance, i, maintenant)
                            or not self._confiance_a_jour(confiance, i["confiance"], i["zone"])):
                        raise _revoque()
                    self._exiger_membre(attributions, identifiants, i)
                except ErreurFederation:
                    r.annuler(i["num"])
                    r.journaliser(maintenant, "invitation_annulee", zone=i["zone"], groupe=i["groupe"], machine=i["identifiant"])
            return [c["empreinte"] for m in r.membres_revoques() for c in r.certificats_valides(m["num"], maintenant)
                    if (x := self._refus(confiance, c, maintenant)) is None or x.code not in _REVOQUE]


def _instant(secondes: int, modele: datetime) -> datetime:
    return datetime.fromtimestamp(secondes, tz=modele.tzinfo)


def erreur_publique(exc: ErreurFederation) -> dict[str, str]:
    """Le détail d'un refus reste au journal : dehors, un code connu et une phrase simple."""
    if exc.code in CODES_PUBLICS:
        return {"erreur": exc.code, "message": exc.message}
    if exc.code in _REVOQUE:
        return {"erreur": "appareil_revoque", "message": _revoque().message}
    return {"erreur": "requete_invalide", "message": "demande refusée ou mal formée"}
