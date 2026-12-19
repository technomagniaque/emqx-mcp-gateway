#!/usr/bin/env python3
"""Configure EMQX (5.x/6.x, add-on HAOS compris) pour mqtt-agent-bus, via l'API REST.

Idempotent. Ce que fait le script :
  1. authentification par mot de passe (base intégrée) si absente ;
  2. un compte MQTT par machine (``agent-<machine>``), mot de passe aléatoire écrit
     dans ``<out>/<machine>.env`` (mode 600) — rien n'est affiché à l'écran ;
  3. source d'autorisation « built_in_database » placée EN TÊTE, avec des règles
     par compte limitées à la machine (expéditeur authentifié sur le bus, noms de
     serveurs MCP agents/<machine>/… et tools/<machine>/…, sessions MCP liées au
     clientid) et l'accès aux périphériques choisi par --device-access ;
  4. règles EMQX qui publient en retenu l'annuaire des clients MQTT
     (``emqx/clients/<clientid>``, expiration 7 jours après déconnexion) ;
  5. événements $SYS de connexion/déconnexion et détection de flapping activés.

Ne modifie PAS ``no_match`` ni les comptes existants (Home Assistant, Zigbee2MQTT...).

Exemple :
  python3 emqx_setup.py --api http://192.168.0.20:18083 --login admin \\
      --machines etituxedo,pixel11pro --mqtt-host <nom DDNS> --gpg-recipient <clé GPG> --out <dossier>
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

AUTHN_ID = "password_based:built_in_database"
CLIENTS_TOPIC = "emqx/clients"
RECORD_EXPIRY = 7 * 24 * 3600
MACHINE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")


def _rule(permission: str, action: str, topic: str) -> dict:
    return {"permission": permission, "action": action, "topic": topic}


def agent_rules(machine: str, device_access: str) -> list[dict]:
    """ACL du compte agent-<machine>. Ordre significatif : la première règle qui
    correspond l'emporte ; les refus explicites empêchent de retomber sur la source
    'file' par défaut d'EMQX (qui autorise tout en profil legacy)."""
    account = f"agent-{machine}"
    rules = [
        # Bus des agents : l'expéditeur est authentifié par le dernier niveau du topic.
        _rule("allow", "publish", f"agents/msg/+/+/+/{account}"),
        _rule("allow", "subscribe", f"agents/msg/{machine}/#"),
        _rule("allow", "subscribe", "agents/msg/*/#"),
        _rule("allow", "publish", f"agents/presence/{machine}/#"),
        _rule("allow", "subscribe", "agents/presence/#"),
        _rule("deny", "all", "agents/#"),
        # MCP over MQTT, rôle serveur : noms limités à agents/<machine>/… et tools/<machine>/…
        _rule("allow", "publish", f"$mcp-server/presence/${{clientid}}/agents/{machine}/#"),
        _rule("allow", "publish", f"$mcp-server/presence/${{clientid}}/tools/{machine}/#"),
        _rule("allow", "publish", "$mcp-server/capability/${clientid}/#"),
        _rule("allow", "subscribe", "$mcp-server/${clientid}/#"),
        _rule("allow", "all", "$mcp-rpc/+/${clientid}/#"),
        # MCP over MQTT, rôle client
        _rule("allow", "subscribe", "$mcp-server/presence/#"),
        _rule("allow", "subscribe", "$mcp-server/capability/#"),
        _rule("deny", "publish", "$mcp-server/presence/#"),
        _rule("deny", "publish", "$mcp-server/capability/#"),
        _rule("allow", "publish", "$mcp-server/#"),
        _rule("allow", "all", "$mcp-rpc/${clientid}/#"),
        _rule("allow", "publish", "$mcp-client/presence/${clientid}"),
        _rule("allow", "publish", "$mcp-client/capability/${clientid}"),
        _rule("allow", "subscribe", "$mcp-client/presence/+"),
        _rule("allow", "subscribe", "$mcp-client/capability/+"),
        _rule("deny", "all", "$mcp-server/#"),
        _rule("deny", "all", "$mcp-client/#"),
        _rule("deny", "all", "$mcp-rpc/#"),
        # Annuaire (écrit uniquement par les règles EMQX) et événements de connexion
        _rule("allow", "subscribe", f"{CLIENTS_TOPIC}/#"),
        _rule("deny", "all", f"{CLIENTS_TOPIC}/#"),
        _rule("allow", "subscribe", "$SYS/brokers/+/clients/#"),
        _rule("deny", "all", "$SYS/#"),
    ]
    # Périphériques (tous les autres topics)
    if device_access == "readwrite":
        rules.append(_rule("allow", "all", "#"))
    elif device_access == "readonly":
        rules += [_rule("allow", "subscribe", "#"), _rule("deny", "publish", "#")]
    else:
        rules.append(_rule("deny", "all", "#"))
    return rules


RULES = {
    "agent_bus_client_connected": {
        "sql": (
            "SELECT clientid, username, peername, proto_name, proto_ver, keepalive, "
            "connected_at, true as online FROM \"$events/client_connected\" "
            "WHERE not regex_match(clientid, '^mcp[cs]-') and not regex_match(clientid, '[/+#]')"
        ),
        "properties": {},
    },
    "agent_bus_client_disconnected": {
        "sql": (
            "SELECT clientid, username, reason, disconnected_at, false as online "
            "FROM \"$events/client_disconnected\" "
            "WHERE not regex_match(clientid, '^mcp[cs]-') and not regex_match(clientid, '[/+#]')"
        ),
        "properties": {"Message-Expiry-Interval": RECORD_EXPIRY},
    },
}


class Api:
    def __init__(self, base: str, context: ssl.SSLContext | None, dry_run: bool) -> None:
        self.base = base.rstrip("/") + "/api/v5"
        self.context = context
        self.dry_run = dry_run
        self.headers = {"Content-Type": "application/json"}

    def login_password(self, username: str, password: str) -> None:
        token = self.call("POST", "/login", {"username": username, "password": password}, write=False)
        self.headers["Authorization"] = f"Bearer {token['token']}"

    def login_key(self, key: str, secret: str) -> None:
        raw = base64.b64encode(f"{key}:{secret}".encode()).decode()
        self.headers["Authorization"] = f"Basic {raw}"

    def call(self, method: str, path: str, body=None, write: bool = True, ok_missing: bool = False):
        if write and self.dry_run and method != "GET":
            print(f"[dry-run] {method} {path}")
            return {}
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=self.headers)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=20) as response:
                text = response.read().decode() or "{}"
                return json.loads(text)
        except urllib.error.HTTPError as exc:
            if ok_missing and exc.code == 404:
                return None
            detail = exc.read().decode(errors="replace")[:500]
            raise SystemExit(f"Erreur API {method} {path} : HTTP {exc.code} {detail}") from exc
        except urllib.error.URLError as exc:
            raise SystemExit(f"API EMQX injoignable ({self.base}) : {exc.reason}") from exc


def ensure_authentication(api: Api, allow_create: bool) -> None:
    existing = api.call("GET", "/authentication")
    if any(a.get("id") == AUTHN_ID for a in existing):
        print("✓ authentification par mot de passe déjà présente")
        return
    if not allow_create:
        others = ", ".join(a.get("id", "?") for a in existing) or "aucune"
        raise SystemExit(
            "Aucune authentification « password_based:built_in_database » dans EMQX "
            f"(authentifications actuelles : {others}).\n"
            "La créer change le comportement pour TOUS les clients : sans autre méthode, "
            "les clients qui se connectent sans identifiants (Home Assistant, Zigbee2MQTT, "
            "appareils…) seraient refusés. Vérifier d'abord comment ils se connectent, "
            "puis relancer avec --create-authentication."
        )
    api.call("POST", "/authentication", {
        "mechanism": "password_based",
        "backend": "built_in_database",
        "user_id_type": "username",
        "password_hash_algorithm": {"name": "pbkdf2", "mac_fun": "sha256", "iterations": 4096},
    })
    print("✓ authentification par mot de passe créée")


def ensure_user(api: Api, username: str, rotate: bool, save) -> bool:
    quoted = urllib.parse.quote(username, safe="")
    path = f"/authentication/{urllib.parse.quote(AUTHN_ID, safe='')}/users"
    exists = api.call("GET", f"{path}/{quoted}", ok_missing=True) is not None
    if exists and not rotate:
        print(f"✓ compte {username} existant (conservé ; --rotate pour changer le mot de passe)")
        return False
    password = secrets.token_urlsafe(24)
    save(password)  # écrit AVANT l'appel API : un échec ne fait jamais perdre le mot de passe
    if exists:
        api.call("PUT", f"{path}/{quoted}", {"password": password, "is_superuser": False})
        print(f"✓ compte {username} : mot de passe renouvelé")
    else:
        api.call("POST", path, {"user_id": username, "password": password, "is_superuser": False})
        print(f"✓ compte {username} créé")
    return True


def ensure_authorization(api: Api, machines: list[str], device_access: str) -> None:
    sources = api.call("GET", "/authorization/sources").get("sources", [])
    if not any(s.get("type") == "built_in_database" for s in sources):
        api.call("POST", "/authorization/sources", {"type": "built_in_database", "enable": True})
        print("✓ source d'autorisation built_in_database créée")
    api.call("POST", "/authorization/sources/built_in_database/move", {"position": "front"})
    print("✓ built_in_database placée en tête des sources d'autorisation")
    base = "/authorization/sources/built_in_database/rules/users"
    for machine in machines:
        username = f"agent-{machine}"
        quoted = urllib.parse.quote(username, safe="")
        body = {"username": username, "rules": agent_rules(machine, device_access)}
        if api.call("GET", f"{base}/{quoted}", ok_missing=True) is None:
            api.call("POST", base, [body])
        else:
            api.call("PUT", f"{base}/{quoted}", body)
        print(f"✓ ACL appliquées pour {username} (périphériques : {device_access})")


def ensure_rules(api: Api) -> None:
    for rule_id, spec in RULES.items():
        body = {
            "id": rule_id,
            "enable": True,
            "description": "mqtt-agent-bus : annuaire retenu des clients MQTT",
            "sql": spec["sql"],
            "actions": [{
                "function": "republish",
                "args": {
                    "topic": f"{CLIENTS_TOPIC}/${{clientid}}",
                    "qos": 1,
                    "retain": True,
                    "payload": "${.}",
                    "mqtt_properties": spec["properties"],
                    "user_properties": "",
                },
            }],
        }
        if api.call("GET", f"/rules/{rule_id}", ok_missing=True) is None:
            api.call("POST", "/rules", body)
        else:
            body.pop("id")
            api.call("PUT", f"/rules/{rule_id}", body)
        print(f"✓ règle {rule_id}")


def ensure_sys_events(api: Api) -> None:
    current = api.call("GET", "/configs/sys_topics")
    events = dict(current.get("sys_event_messages", {}))
    events.update({"client_connected": True, "client_disconnected": True})
    api.call("PUT", "/configs/sys_topics", {**current, "sys_event_messages": events})
    print("✓ événements $SYS de connexion/déconnexion activés")


def ensure_flapping_detect(api: Api) -> None:
    current = api.call("GET", "/configs/flapping_detect", ok_missing=True)
    if current is None:
        print("! détection de flapping non disponible via l'API : ignorée")
        return
    api.call("PUT", "/configs/flapping_detect", {**current, "enable": True})
    print("✓ détection de flapping (bannissement des clients qui se reconnectent en boucle) activée")


_READ_ONLY_LISTENER_FIELDS = ("current_connections", "running", "resolved_address",
                              "resolved_address_from", "node_status", "status", "name")
LOCAL_LISTENERS = ("tcp:default", "ws:default", "wss:default")


def read_secret_file(path: str) -> str:
    """Lit un fichier PEM, en le déchiffrant (gpg-agent/pinentry) s'il se termine par .gpg."""
    if path.endswith(".gpg"):
        result = subprocess.run(["gpg", "--quiet", "--decrypt", path], check=True, capture_output=True)
        return result.stdout.decode()
    return Path(path).expanduser().read_text()


def _put_listener(api: Api, listener_id: str, listener: dict) -> None:
    body = {k: v for k, v in listener.items() if k not in _READ_ONLY_LISTENER_FIELDS}
    api.call("PUT", f"/listeners/{listener_id}", body)


def ensure_listeners(api: Api, cert_pem: str, key_pem: str, ca_pem: str, lan_port: int) -> None:
    """Listeners selon la provenance (le routeur choisit) :
    - ssl:default 8883 (Internet) : certificat homelab-ca, mTLS obligatoire, authentification ;
    - ssl:lan <lan_port> (LAN, WireGuard) : même certificat, sans certificat client ni authentification ;
    - tcp/ws/wss par défaut (locaux) : authentification désactivée, comportement actuel conservé.
    Appelé AVANT la création de l'authentification : aucun client local n'est jamais refusé."""
    for listener_id in LOCAL_LISTENERS:
        current = api.call("GET", f"/listeners/{listener_id}", ok_missing=True)
        if current is None:
            continue
        if current.get("enable_authn") is not False:
            _put_listener(api, listener_id, {**current, "enable_authn": False})
        print(f"✓ {listener_id} : sans authentification (local)")

    tls = {"certfile": cert_pem, "keyfile": key_pem, "cacertfile": ca_pem}
    default = api.call("GET", "/listeners/ssl:default")
    ssl_default = {**default.get("ssl_options", {}), **tls, "verify": "verify_peer",
                   "fail_if_no_peer_cert": True}
    _put_listener(api, "ssl:default", {**default, "enable_authn": True, "ssl_options": ssl_default})
    print("✓ ssl:default (8883, Internet) : certificat homelab-ca, mTLS + authentification")

    lan = api.call("GET", "/listeners/ssl:lan", ok_missing=True)
    lan_ssl = {**default.get("ssl_options", {}), **tls, "verify": "verify_none", "fail_if_no_peer_cert": False}
    lan_body = {"type": "ssl", "name": "lan", "enable": True, "bind": f"0.0.0.0:{lan_port}",
                "enable_authn": False, "ssl_options": lan_ssl}
    if lan is None:
        api.call("POST", "/listeners", lan_body)
    else:
        _put_listener(api, "ssl:lan", {**lan, **lan_body, "id": "ssl:lan"})
    print(f"✓ ssl:lan ({lan_port}, LAN/WireGuard) : même certificat, sans authentification")


def write_env(
    out: Path, machine: str, username: str, password: str, host: str, port: int, gpg_recipient: str | None
) -> Path:
    """Écrit les identifiants : chiffrés GPG (``<machine>.env.gpg``, jamais en clair sur le
    disque) si ``gpg_recipient`` est donné, sinon en clair en mode 600."""
    if not out.exists():
        out.mkdir(parents=True, mode=0o700)
    content = (
        f"# mqtt-agent-bus — identifiants de la machine {machine}\n"
        f"MQTT_HOST={host}\nMQTT_PORT={port}\n"
        f"MQTT_USERNAME={username}\nMQTT_PASSWORD={password}\n"
        f"AGENT_HOST={machine}\n"
    )
    if gpg_recipient:
        path = out / f"{machine}.env.gpg"
        subprocess.run(
            ["gpg", "--batch", "--yes", "--encrypt", "--recipient", gpg_recipient, "--output", str(path)],
            input=content.encode(), check=True,
        )
        return path
    path = out / f"{machine}.env"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", required=True, help="URL du dashboard EMQX, ex. http://192.168.0.20:18083")
    parser.add_argument("--login", help="utilisateur du dashboard (mot de passe demandé)")
    parser.add_argument("--password-env", default="EMQX_DASHBOARD_PASSWORD",
                        help="variable d'environnement contenant le mot de passe du dashboard")
    parser.add_argument("--machines", required=True, help="liste séparée par des virgules")
    parser.add_argument("--mqtt-host", required=True, help="nom DNS du broker présent dans le certificat")
    parser.add_argument("--mqtt-port", type=int, default=8883)
    parser.add_argument("--out", default="./emqx-agents", help="dossier des fichiers .env générés")
    parser.add_argument("--cacert", help="CA pour vérifier l'API si elle est en HTTPS")
    parser.add_argument("--rotate", action="store_true", help="renouvelle les mots de passe existants")
    parser.add_argument("--create-authentication", action="store_true",
                        help="autorise la création de l'authentification par mot de passe si absente")
    parser.add_argument("--server-cert", help="fullchain PEM du listener TLS (homelab-ca : emqx-haos.fullchain.pem)")
    parser.add_argument("--server-key", help="clé du certificat serveur (.gpg accepté, déchiffré par pinentry)")
    parser.add_argument("--ca", help="certificat de la CA homelab (vérifie les certificats clients)")
    parser.add_argument("--lan-port", type=int, default=8885, help="port du listener LAN sans authentification")
    parser.add_argument("--gpg-recipient",
                        help="chiffre les identifiants pour cette clé GPG (ex. <ID_CLE_GPG>)")
    parser.add_argument("--device-access", choices=["readwrite", "readonly", "none"], default="readwrite",
                        help="droits des agents sur les topics des périphériques (défaut : readwrite)")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    machines = [m.strip().lower() for m in args.machines.split(",") if m.strip()]
    invalid = [m for m in machines if not MACHINE_RE.match(m)]
    if not machines or invalid:
        raise SystemExit(f"noms de machine invalides : {invalid or '(aucun)'}")

    context = ssl.create_default_context(cafile=args.cacert) if args.api.startswith("https") else None
    api = Api(args.api, context, args.dry_run)
    key, secret = os.environ.get("EMQX_API_KEY"), os.environ.get("EMQX_API_SECRET")
    if key and secret:
        api.login_key(key, secret)
    elif args.login:
        password = os.environ.get(args.password_env) or getpass.getpass(f"Mot de passe dashboard {args.login} : ")
        api.login_password(args.login, password)
    else:
        raise SystemExit("fournir --login ou EMQX_API_KEY/EMQX_API_SECRET")

    tls_args = (args.server_cert, args.server_key, args.ca)
    if any(tls_args) and not all(tls_args):
        raise SystemExit("--server-cert, --server-key et --ca vont ensemble")
    if all(tls_args):
        ensure_listeners(
            api,
            Path(args.server_cert).expanduser().read_text(),
            read_secret_file(args.server_key),
            Path(args.ca).expanduser().read_text(),
            args.lan_port,
        )
    ensure_authentication(api, args.create_authentication)
    out = Path(args.out).expanduser()
    for machine in machines:
        username = f"agent-{machine}"

        def save(password: str, machine=machine, username=username) -> None:
            if not args.dry_run:
                path = write_env(out, machine, username, password, args.mqtt_host, args.mqtt_port,
                                 args.gpg_recipient)
                print(f"  → identifiants écrits dans {path}")

        ensure_user(api, username, args.rotate, save)
    ensure_authorization(api, machines, args.device_access)
    ensure_rules(api)
    ensure_sys_events(api)
    ensure_flapping_detect(api)
    print("Terminé.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
