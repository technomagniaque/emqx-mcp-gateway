"""Génération et validation des invitations 1-clic du proxy MQTT (100 % Google Play, sans adb).

Format identique à ``InvitationProxy.kt`` côté Android :
- code court à usage unique (16 à 32 caractères de l'alphabet sans ambiguïté ``0/O/1/I/L``,
  groupés par 4 : ``XXXX-XXXX-XXXX-XXXX``) ;
- lien profond ``agentbus://join?d=<base64url(JSON compact v1)>`` scannable directement par
  l'appareil photo natif d'Android ou partageable par SMS/courriel.

Aucune valeur secrète n'est affichée par ``__repr__``.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

VERSION_ACTUELLE = 1
SCHEME = "agentbus"
HOST_JOIN = "join"
ALPHABET_HUMAIN = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
MAX_ENTREE_BYTES = 4096

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CHEMINS_VALIDES = {"WAN_SANS_VPN", "VPN"}
_CRITICITES_VALIDES = {"STANDARD", "CRITIQUE", "PRODUCTION_CRITIQUE"}


def generer_code_court(longueur: int = 16) -> str:
    """Génère un code à usage unique cryptographiquement sûr, lisible par un humain."""
    if not (16 <= longueur <= 32) or longueur % 4 != 0:
        raise ValueError("longueur du code court doit être un multiple de 4 entre 16 et 32")
    brut = "".join(secrets.choice(ALPHABET_HUMAIN) for _ in range(longueur))
    return "-".join(brut[i : i + 4] for i in range(0, longueur, 4))


def normaliser_code_court(raw: str) -> str:
    """Normalise et valide un code court saisi par un utilisateur."""
    nettoye = "".join(ch for ch in raw.upper() if ch != "-" and not ch.isspace())
    if not (16 <= len(nettoye) <= 32):
        raise ValueError(f"code court invalide : 16..32 caractères attendus (reçu {len(nettoye)})")
    if any(ch not in ALPHABET_HUMAIN for ch in nettoye):
        raise ValueError("code court invalide : caractères ambigus (0, O, 1, I, L) ou interdits")
    return "-".join(nettoye[i : i + 4] for i in range(0, len(nettoye), 4))


@dataclass(frozen=True)
class InvitationProxy:
    """Invitation d'enrôlement 1-clic produite par un proxy MQTT de zone."""

    service_inscription_url: str
    proxy_host: str
    ca_sha256: str
    code_court: str
    expire: datetime
    zone_id: str
    nom_zone: str
    organisation_id: str
    nom_organisation: str
    proxy_port: int = 8883
    chemin_lien: str = "WAN_SANS_VPN"
    criticite: str = "STANDARD"
    coordinateur_host: str | None = None
    version: int = VERSION_ACTUELLE

    def __post_init__(self) -> None:
        if self.version != VERSION_ACTUELLE:
            raise ValueError(f"version non supportée : {self.version}")
        parsed = urlparse(self.service_inscription_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError("service_inscription_url doit être en HTTPS avec un hôte valide")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("identifiants, query ou fragment interdits dans service_inscription_url")
        if not self.proxy_host or any(c.isspace() for c in self.proxy_host):
            raise ValueError("proxy_host invalide")
        if not (1 <= self.proxy_port <= 65535):
            raise ValueError(f"proxy_port hors bornes : {self.proxy_port}")
        if self.chemin_lien not in _CHEMINS_VALIDES:
            raise ValueError(f"chemin_lien invalide : {self.chemin_lien}")
        if self.criticite not in _CRITICITES_VALIDES:
            raise ValueError(f"criticite invalide : {self.criticite}")
        if not _HEX64_RE.match(self.ca_sha256.lower()):
            raise ValueError("ca_sha256 doit contenir exactement 64 hexadécimaux")
        normaliser_code_court(self.code_court)
        if not _SLUG_RE.match(self.zone_id):
            raise ValueError(f"zone_id invalide : {self.zone_id}")
        if not self.nom_zone.strip():
            raise ValueError("nom_zone vide")
        if not _SLUG_RE.match(self.organisation_id):
            raise ValueError(f"organisation_id invalide : {self.organisation_id}")
        if not self.nom_organisation.strip():
            raise ValueError("nom_organisation vide")
        if self.coordinateur_host is not None and not _SLUG_RE.match(self.coordinateur_host):
            raise ValueError(f"coordinateur_host invalide : {self.coordinateur_host}")
        if self.expire.tzinfo is None:
            raise ValueError("expire doit être horodaté en UTC")

    def __repr__(self) -> str:
        return (
            f"InvitationProxy(zone={self.zone_id!r}, org={self.organisation_id!r}, "
            f"proxy={self.proxy_host}:{self.proxy_port}, ca={self.ca_sha256[:12]}…, "
            f"code='***REMOVED***', expire={self.expire.isoformat()!r})"
        )

    def est_expiree(self, now: datetime | None = None) -> bool:
        ref = now or datetime.now(timezone.utc)
        return ref >= self.expire

    def vers_lien_profond(self) -> str:
        """Encode l'invitation au format exact ``agentbus://join?d=<base64url>`` attendu par Android."""
        expire_utc = self.expire.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        charge = {
            "v": self.version,
            "service": self.service_inscription_url,
            "proxy_host": self.proxy_host,
            "proxy_port": self.proxy_port,
            "chemin": self.chemin_lien,
            "ca_sha256": self.ca_sha256.lower(),
            "code": normaliser_code_court(self.code_court),
            "expire": expire_utc,
            "zone": self.zone_id,
            "nom_zone": self.nom_zone,
            "organisation": self.organisation_id,
            "nom_organisation": self.nom_organisation,
            "criticite": self.criticite,
            "coordinateur": self.coordinateur_host,
        }
        brut = json.dumps(charge, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        encoded = base64.urlsafe_b64encode(brut).decode("ascii").rstrip("=")
        return f"{SCHEME}://{HOST_JOIN}?d={encoded}"


def creer_invitation_rapide(
    *,
    service_inscription_url: str,
    proxy_host: str,
    ca_sha256: str,
    zone_id: str,
    nom_zone: str,
    organisation_id: str,
    nom_organisation: str,
    proxy_port: int = 8883,
    chemin_lien: str = "WAN_SANS_VPN",
    criticite: str = "STANDARD",
    coordinateur_host: str | None = None,
    duree_minutes: int = 15,
    now: datetime | None = None,
) -> InvitationProxy:
    """Crée une invitation prête à afficher en QR code ou envoyer par lien, valable ``duree_minutes``."""
    if not (1 <= duree_minutes <= 1440):
        raise ValueError("duree_minutes doit être comprise entre 1 et 1440 (24 h max)")
    ref = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    return InvitationProxy(
        service_inscription_url=service_inscription_url,
        proxy_host=proxy_host,
        proxy_port=proxy_port,
        chemin_lien=chemin_lien,
        ca_sha256=ca_sha256.lower(),
        code_court=generer_code_court(16),
        expire=ref + timedelta(minutes=duree_minutes),
        zone_id=zone_id,
        nom_zone=nom_zone,
        organisation_id=organisation_id,
        nom_organisation=nom_organisation,
        criticite=criticite,
        coordinateur_host=coordinateur_host,
    )


def analyser_lien_profond(lien: str) -> InvitationProxy:
    """Décode et valide un lien ``agentbus://join?d=...``."""
    texte = lien.strip()
    if not texte or len(texte.encode("utf-8")) > MAX_ENTREE_BYTES:
        raise ValueError("lien d'invitation vide ou trop volumineux")
    parsed = urlparse(texte)
    if parsed.scheme.lower() != SCHEME or (parsed.hostname or "").lower() != HOST_JOIN:
        raise ValueError("schéma/hôte invalide (attendu agentbus://join)")
    params = parse_qs(parsed.query, strict_parsing=True)
    valeurs = params.get("d")
    if not valeurs or len(valeurs) != 1:
        raise ValueError("paramètre 'd' unique attendu")
    token = valeurs[0]
    pad = "=" * (-len(token) % 4)
    brut = base64.urlsafe_b64decode(token + pad)
    if len(brut) > MAX_ENTREE_BYTES:
        raise ValueError("charge JSON trop volumineuse")
    obj = json.loads(brut.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("objet JSON attendu")
    expire_str = str(obj["expire"]).replace("Z", "+00:00")
    return InvitationProxy(
        version=int(obj["v"]),
        service_inscription_url=str(obj["service"]),
        proxy_host=str(obj["proxy_host"]),
        proxy_port=int(obj.get("proxy_port", 8883)),
        chemin_lien=str(obj.get("chemin", "WAN_SANS_VPN")),
        ca_sha256=str(obj["ca_sha256"]),
        code_court=str(obj["code"]),
        expire=datetime.fromisoformat(expire_str),
        zone_id=str(obj["zone"]),
        nom_zone=str(obj.get("nom_zone") or obj["zone"]),
        organisation_id=str(obj["organisation"]),
        nom_organisation=str(obj.get("nom_organisation") or obj["organisation"]),
        criticite=str(obj.get("criticite", "STANDARD")),
        coordinateur_host=obj.get("coordinateur"),
    )
