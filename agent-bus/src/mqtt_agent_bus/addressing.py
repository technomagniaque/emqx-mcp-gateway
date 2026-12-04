"""Adresses d'agents et topics MQTT associés.

Une adresse s'écrit ``kind@host/instance`` (ex. ``claude@etituxedo/daemon``).
Le joker ``*`` désigne « tous ». Chaque agent s'abonne à cinq topics littéraux,
ce qui permet d'adresser :

=======================  =========================================
``claude@etituxedo/x``    une instance précise
``claude@etituxedo``      toutes les instances Claude d'une machine
``*@etituxedo``           tous les agents d'une machine
``claude`` / ``claude@*`` toutes les instances Claude, partout
``*`` / ``*@*``           tout le monde (diffusion)
=======================  =========================================
"""

from __future__ import annotations

import re
from dataclasses import dataclass

WILDCARD = "*"
_ALIASES_ALL = {"*", "all", "tous", "everyone", "broadcast"}
_SEGMENT_RE = re.compile(r"[^a-z0-9._-]+")
_MAX_SEGMENT_LEN = 64


class AddressError(ValueError):
    """Adresse d'agent invalide."""


def sanitize_segment(value: str) -> str:
    """Normalise un segment (kind, host, instance) pour l'utiliser dans un topic MQTT."""
    cleaned = _SEGMENT_RE.sub("-", value.strip().lower()).strip("-.")
    cleaned = cleaned[:_MAX_SEGMENT_LEN]
    if not cleaned:
        raise AddressError(f"segment vide ou invalide : {value!r}")
    return cleaned


def _segment_or_wildcard(value: str) -> str:
    value = value.strip()
    if value == "" or value.lower() in _ALIASES_ALL:
        return WILDCARD
    return sanitize_segment(value)


@dataclass(frozen=True)
class Address:
    kind: str
    host: str
    instance: str

    def __str__(self) -> str:
        return f"{self.kind}@{self.host}/{self.instance}"

    @property
    def is_exact(self) -> bool:
        return WILDCARD not in (self.kind, self.host, self.instance)


# Combinaisons autorisées : (host, kind, instance) ; True = segment précis.
_ALLOWED_PATTERNS = {
    (True, True, True),
    (True, True, False),
    (True, False, False),
    (False, True, False),
    (False, False, False),
}


def parse_address(raw: str) -> Address:
    """Analyse ``kind@host/instance`` (chaque partie est optionnelle)."""
    if not isinstance(raw, str) or not raw.strip():
        raise AddressError("adresse vide")
    text = raw.strip()
    if text.lower() in _ALIASES_ALL:
        return Address(WILDCARD, WILDCARD, WILDCARD)

    kind_part, _, rest = text.partition("@")
    host_part, _, instance_part = rest.partition("/")
    address = Address(
        kind=_segment_or_wildcard(kind_part),
        host=_segment_or_wildcard(host_part),
        instance=_segment_or_wildcard(instance_part),
    )
    pattern = (
        address.host != WILDCARD,
        address.kind != WILDCARD,
        address.instance != WILDCARD,
    )
    if pattern not in _ALLOWED_PATTERNS:
        raise AddressError(
            f"adresse {raw!r} non routable : une instance exige kind et host, "
            "et un host précis avec kind '*' exige instance '*'"
        )
    return address


def message_topic(prefix: str, address: Address, sender_account: str) -> str:
    """Le dernier niveau est le compte MQTT de l'émetteur : l'ACL d'EMQX n'autorise un
    compte à publier que sous son propre nom, ce qui authentifie l'expéditeur."""
    return f"{prefix}/msg/{address.host}/{address.kind}/{address.instance}/{sender_account}"


def sender_account_from_topic(topic: str) -> str:
    return topic.rsplit("/", 1)[-1]


def account_for_host(host: str) -> str:
    """Convention de nommage des comptes MQTT créés par deploy/emqx/emqx_setup.py."""
    return f"agent-{host}"


def presence_topic(prefix: str, address: Address) -> str:
    if not address.is_exact:
        raise AddressError("la présence exige une adresse exacte")
    return f"{prefix}/presence/{address.host}/{address.kind}/{address.instance}"


def presence_filter(prefix: str) -> str:
    return f"{prefix}/presence/+/+/+"


def inbox_topics(prefix: str, me: Address) -> list[str]:
    """Les cinq filtres auxquels une instance s'abonne pour recevoir son courrier."""
    if not me.is_exact:
        raise AddressError("une instance doit avoir une adresse exacte")
    w = WILDCARD
    combos = [
        (me.host, me.kind, me.instance),
        (me.host, me.kind, w),
        (me.host, w, w),
        (w, me.kind, w),
        (w, w, w),
    ]
    return [f"{prefix}/msg/{h}/{k}/{i}/+" for h, k, i in combos]


def validate_publish_topic(topic: str) -> str:
    """Vérifie qu'un topic est publiable (pas de joker MQTT, pas de topic système)."""
    if not isinstance(topic, str) or not topic:
        raise AddressError("topic vide")
    if "+" in topic or "#" in topic:
        raise AddressError("un topic de publication ne peut pas contenir '+' ou '#'")
    if topic.startswith("$"):
        raise AddressError("publication interdite sur les topics système ($...)")
    if "\x00" in topic or len(topic.encode()) > 65535:
        raise AddressError("topic invalide")
    return topic


def validate_topic_filter(topic_filter: str) -> str:
    """Vérifie la syntaxe d'un filtre d'abonnement MQTT."""
    if not isinstance(topic_filter, str) or not topic_filter:
        raise AddressError("filtre vide")
    levels = topic_filter.split("/")
    for index, level in enumerate(levels):
        if "#" in level and (level != "#" or index != len(levels) - 1):
            raise AddressError("'#' doit occuper seul le dernier niveau")
        if "+" in level and level != "+":
            raise AddressError("'+' doit occuper seul un niveau")
    return topic_filter
