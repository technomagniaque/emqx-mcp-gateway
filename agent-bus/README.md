# mqtt-agent-bus — agents IA + périphériques MQTT sur un même EMQX, en MQTTS

Adaptation de `emqx-mcp-gateway` pour un usage « maison » : toutes les instances
**Claude Code, Gemini CLI et Antigravity** de toutes les machines (téléphone compris)
se parlent entre elles et parlent à **tous les périphériques MQTT**, via un seul
broker **EMQX sur Home Assistant OS** (add-on `hassio-addons/app-emqx`, EMQX 6.x).
**Tout passe en MQTT over TLS (8883)**, il n'y a aucune option pour désactiver le TLS.

```
 Claude Code ─┐                                        ┌─ Zigbee2MQTT, ESPHome, Tasmota…
 Gemini CLI  ─┼─ stdio ─ mqtt-agent-bus ═ MQTTS 8883 ═ EMQX (HAOS) ─┼─ Home Assistant
 Antigravity ─┘   (MCP)   (une instance par agent)     │           └─ serveurs MCP over MQTT
                                                       └─ mqtt-agent-bus gateway (serveurs
 téléphone : Termux + Gemini CLI ─ stdio ─ mqtt-agent-bus      MCP stdio locaux publiés en MCP/MQTT)
```

## Pourquoi pas le plugin Erlang tel quel ?

* il cible EMQX `~> 5.9` alors que l'add-on HAOS embarque **EMQX 6.3** ;
* ses serveurs stdio tournent *dans* le conteneur EMQX, qui n'a ni Python ni Node ;
* aucun agent (Claude, Gemini, Antigravity) ne parle nativement MQTT : il faut un
  pont local côté agent dans tous les cas.

Le plugin reste dans le dépôt (dossier racine). `mqtt-agent-bus` reprend ses deux
rôles en Python, côté machines : **client** MCP over MQTT pour les agents, et
**passerelle** (`gateway`) qui publie des serveurs MCP stdio locaux en MCP over MQTT.
Seule dépendance : `paho-mqtt`. Le noyau MCP est intégré, sans SDK, pour que
l'installation fonctionne partout, y compris dans Termux sur Android.

## Ce que voit un agent (outils MCP)

| Outil | Rôle |
|---|---|
| `agents_list`, `agent_send`, `agent_inbox`, `agent_reply`, `agent_set_status` | messagerie entre agents |
| `discover_all`, `mqtt_clients`, `ha_entities` | **découverte automatique** de tout ce qui est connecté |
| `mcp_servers`, `mcp_tools`, `mcp_call` | **MCP over MQTT** (spécification mqtt.ai / EMQX) |
| `mqtt_read`, `mqtt_publish` (+ écoute de réponse), `mqtt_discover_topics` | **MQTT classique** |
| `bus_status` | état de la connexion |

Adresses d'agents : `kind@machine/instance`, joker `*`.
`claude@portable` (tous les Claude de `portable`), `gemini@*` (tous les Gemini),
`*@mobile1` (tout le téléphone), `*` (tout le monde).
Chaque agent est **aussi publié comme serveur MCP over MQTT** (`agents/<machine>/<kind>/<instance>`,
outils `send_message`, `get_status`), donc joignable par n'importe quel client MCP over MQTT.
Chaque message reçu indique si son expéditeur est **authentifié** (`verified`, voir Sécurité).

### Découverte automatique (100 % MQTT)

L'annuaire est alimenté en permanence, sans attente au moment de la requête, par :

| Source | Contenu |
|---|---|
| `$mcp-server/presence/+/#` (retenu) | serveurs MCP over MQTT (agents, passerelles, appareils ESP32…) |
| `emqx/clients/<clientid>` (retenu, règles EMQX) | tous les clients MQTT, y compris ceux connectés **avant** l'agent |
| `$SYS/brokers/+/clients/+/(dis)connected` | connexions et déconnexions en temps réel |
| `homeassistant/+/+/config` | entités MQTT discovery (topics d'état et de commande) |
| `agents/presence/+/+/+` (retenu) | agents IA en ligne |

## Topics

| Topic | Usage |
|---|---|
| `agents/presence/<machine>/<kind>/<instance>` | présence retenue (effacée à la déconnexion, LWT) |
| `agents/msg/<machine|*>/<kind|*>/<instance|*>/agent-<machine émettrice>` | messages (JSON, QoS 1, expiration 24 h) |
| `$mcp-server/…`, `$mcp-client/…`, `$mcp-rpc/…` | MCP over MQTT (MQTT 5, session expiry 0) |
| `emqx/clients/<clientid>` | annuaire des clients (écrit uniquement par les règles EMQX) |

Avec `AGENT_INSTANCE` fixé (ex. `daemon`), la session MQTT est persistante (7 jours) :
les messages envoyés pendant l'absence de l'agent lui sont remis à son retour.
Sans `AGENT_INSTANCE`, chaque processus reçoit un identifiant aléatoire.

---

## Mise en place

### 1. Certificat TLS du broker (CA privée)

Le certificat est signé par votre autorité privée (commande `ac-exemple` ci-dessous, à remplacer par la
vôtre), sur la machine `regie`, seul endroit où se trouve la clé de l'autorité :

```bash
# sur regie
ac-exemple sign emqx-haos --dns bus.example --ip 192.0.2.20
```

Il produit les extensions exigées par les clients stricts (Python ≥ 3.13, Android), ce qui
a été vérifié avec EMQX 6.3.2. Fichiers produits : `emqx-haos.fullchain.pem`, `emqx-haos.key`, et la CA `ca.crt`.
Les copier dans `/ssl/emqx/` sur HAOS (app Samba ou SSH) sous les noms `server.crt`
(= fullchain), `server.key` et `ca.crt`, puis dans **Paramètres → Apps → EMQX → Configuration** :

```yaml
env_vars:
  - name: EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__CERTFILE
    value: /ssl/emqx/server.crt
  - name: EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__KEYFILE
    value: /ssl/emqx/server.key
  - name: EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__CACERTFILE
    value: /ssl/emqx/ca.crt
  # mTLS obligatoire sur 8883 : chaque client présente un certificat signé par ac-exemple
  - name: EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__VERIFY
    value: verify_peer
  - name: EMQX_LISTENERS__SSL__DEFAULT__SSL_OPTIONS__FAIL_IF_NO_PEER_CERT
    value: "true"
  # listener « LAN » 8885 (LAN + WireGuard, via le routeur) : TLS sans authentification
  - name: EMQX_LISTENERS__SSL__LAN__BIND
    value: "0.0.0.0:8885"
  - name: EMQX_LISTENERS__SSL__LAN__ENABLE_AUTHN
    value: "false"
  - name: EMQX_LISTENERS__SSL__LAN__SSL_OPTIONS__CERTFILE
    value: /ssl/emqx/server.crt
  - name: EMQX_LISTENERS__SSL__LAN__SSL_OPTIONS__KEYFILE
    value: /ssl/emqx/server.key
  - name: EMQX_LISTENERS__SSL__LAN__SSL_OPTIONS__CACERTFILE
    value: /ssl/emqx/ca.crt
  - name: EMQX_LISTENERS__SSL__LAN__SSL_OPTIONS__VERIFY
    value: verify_none
```

**Deux listeners, une seule adresse.** Les clients utilisent partout `<DDNS>:8883` ;
c'est le routeur qui choisit le listener :

| Provenance | Listener EMQX | Exigé |
|---|---|---|
| Internet (`pppoe-out1`) | `ssl:default` 8883 | certificat client **et** mot de passe |
| LAN, `wireguard1`, `back-to-home-vpn` | `ssl:lan` 8885 | TLS seul (certificat serveur vérifié) |

Le port 1883 en clair, utilisé localement par Home Assistant, Zigbee2MQTT et les appareils,
n'est pas concerné, et il n'est pas redirigé depuis Internet. Avant d'activer le mTLS,
vérifier qu'aucun client existant n'utilise déjà 8883 sans certificat.

**Certificat client de chaque machine** (sur `regie`, même outil, usage `client`) :

```bash
for m in portable atelier1 regie mobile1; do
  ac-exemple sign "agent-$m" --usage client --dns "$m"
  gpg --encrypt --recipient <ID_CLE_GPG> \
      -o "agent-$m.key.gpg" "/etc/ac-exemple/certs/agent-$m/agent-$m.key"
done
```

Le `.crt` (public) et le `.key.gpg` vont dans le dossier des secrets chiffrés avec le `.env.gpg`.

Redémarrer l'add-on. Le nom DDNS sert **partout** (LAN, WireGuard, Internet) : c'est lui
qui figure dans le certificat, et la vérification du nom reste active.

### 2. RouterOS (192.0.2.1) : DDNS IP Cloud + redirection 8883 + hairpin

`deploy/routeros/emqx-mqtts.rsc` (relire, puis `/import file-name=emqx-mqtts.rsc`).
Variables en tête : IP de HAOS, LAN, ports, interface WAN (`pppoe-out1`). Le script
redirige 8883 vers le listener 8883 (WAN) ou 8885 (liste `LAN`), selon la provenance.
Détail :
il active IP Cloud ; il redirige TCP/8883 arrivant de `pppoe-out1` vers HAOS:8883 et
celui de la liste `LAN` (`bridge`, `wireguard1`, `back-to-home-vpn`) vers HAOS:8885
(`dst-address-type=local`, ce qui couvre le hairpin) ; il ajoute la masquerade de hairpin
pour le LAN 192.0.2.0/24 ; il met en liste noire pendant 1 h toute source qui ouvre plus
de 20 connexions simultanées depuis le WAN.

On utilise le hairpin plutôt qu'un DNS statique local : Android (DNS privé),
WireGuard et les navigateurs en DoH ignorent souvent le DNS du routeur. Conséquence :
depuis le LAN, EMQX voit l'IP du routeur comme adresse source.

### 3. EMQX : comptes, ACL, annuaire, événements

```bash
python3 deploy/emqx/emqx_setup.py --api http://192.0.2.20:18083 --login admin \
    --machines portable,atelier1,regie,mobile1 --mqtt-host bus.example \
    --gpg-recipient <ID_CLE_GPG> --out <dossier des secrets chiffrés>
```

Avec `--gpg-recipient`, chaque `<machine>.env.gpg` est chiffré directement (jamais en clair
sur le disque), donc versionnable dans un dépôt de secrets et réutilisable sur toute machine où la
clé GPG est restaurée. `install.sh` le déchiffre au déploiement.

Si EMQX n'a pas encore d'authentification par mot de passe, le script refuse de la créer
sans `--create-authentication` : la créer ferait refuser les clients qui se connectent
aujourd'hui sans identifiants (Home Assistant, Zigbee2MQTT, appareils). Vérifier d'abord.

Un compte `agent-<machine>` par machine. Les identifiants sont écrits dans
`<out>/<machine>.env.gpg` (ou `.env` en mode 600 sans `--gpg-recipient`) **avant** la création du compte. Le script est
idempotent (`--rotate` pour renouveler les mots de passe, `--dry-run` pour voir ce qu'il
ferait). Il ne touche ni aux comptes existants (Home Assistant, Zigbee2MQTT…) ni à `no_match`.
L'accès des agents aux topics des périphériques se règle avec `--device-access` :
`readwrite` (défaut, pilotage), `readonly` ou `none`.

ACL posées pour chaque compte `agent-<machine>`, avec la source `built_in_database`
placée en tête et terminée par des refus explicites, sinon EMQX retombe sur sa source
`file` qui autorise tout :

* bus : publier seulement sous son propre nom (`agents/msg/+/+/+/agent-<machine>`,
  `agents/presence/<machine>/…`), et lire seulement son courrier ;
* MCP over MQTT : sessions liées au `${clientid}` (impossible d'écouter ou d'injecter
  dans la session d'un autre), noms de serveurs limités à `agents/<machine>/…` et
  `tools/<machine>/…` ;
* annuaire `emqx/clients/#` et `$SYS/brokers/+/clients/#` en lecture seule.

### 4. Chaque machine (Linux / macOS)

```bash
C=<dossier des secrets chiffrés>
./install.sh --env $C/<machine>.env.gpg --ca ~/ac-exemple.crt \
    --cert $C/agent-<machine>.crt --key $C/agent-<machine>.key.gpg
```

La clé client est déchiffrée par gpg-agent/pinentry, comme le `.env`, et écrite dans
`~/.config/mqtt-agent-bus/client.key` en mode 600.

Il installe un venv dans `~/.local/share/mqtt-agent-bus`, écrit la configuration dans
`~/.config/mqtt-agent-bus/config.env` (600), teste la connexion, puis enregistre
le serveur MCP `mqtt-bus` dans Claude Code (`claude mcp add -s user`), Gemini CLI
(`~/.gemini/settings.json`) et Antigravity (`agy mcp add`, sinon `~/.gemini/config/mcp_config.json`).
Chaque fichier JSON modifié est sauvegardé au préalable.

Vérification : `~/.local/share/mqtt-agent-bus/venv/bin/mqtt-agent-bus check`.

### 5. Téléphone (Android)

**L'application Gemini (« Gemini Intelligence ») ne peut pas utiliser ce bus.** Ses
connecteurs MCP personnalisés ne s'ajoutent que depuis gemini.google.com, sont réservés
aux comptes **aux États-Unis**, en anglais, et sont appelés par les serveurs de Google en
HTTP. Il faudrait donc exposer un point d'accès HTTP public, ce qui est contraire à la
règle « tout en MQTTS ».

La solution retenue sur le téléphone est **Gemini CLI dans Termux**, avec le même pont en
MQTTS, en Wi-Fi comme en données mobiles :

```bash
bash /sdcard/Download/agent-bus/deploy/termux/install-termux.sh \
     /sdcard/Download/mobile1.env /sdcard/Download/ac-exemple.crt \
     /sdcard/Download/agent-mobile1.crt /sdcard/Download/agent-mobile1.key
```

Le `.env` et la `.key` sont déchiffrés sur un PC avant le `adb push`, puis supprimés de
`/sdcard` par le script à la fin de l'installation.

### 6. Passerelle (optionnelle) : publier des serveurs MCP stdio locaux

`~/.config/mqtt-agent-bus/gateway.json` (modèle : `deploy/gateway.example.json`), puis :

```bash
cp deploy/systemd/mqtt-agent-bus-gateway.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now mqtt-agent-bus-gateway
```

Chaque client MCP over MQTT obtient son propre sous-processus (max `max_sessions`).
`server_name` doit commencer par `tools/<AGENT_HOST>/` (seul nom autorisé par l'ACL).
⚠ Tout compte `agent-*` peut appeler les serveurs publiés : n'exporter que ce que
tous les agents ont le droit d'utiliser.

## Configuration (`~/.config/mqtt-agent-bus/config.env` ou variables d'environnement)

| Variable | Défaut | Rôle |
|---|---|---|
| `MQTT_HOST` | — (obligatoire) | nom DNS du broker (doit figurer dans le certificat) |
| `MQTT_PORT` | `8883` | port MQTTS |
| `MQTT_USERNAME` / `MQTT_PASSWORD` / `MQTT_PASSWORD_FILE` | — | identifiants |
| `MQTT_CA_FILE` | magasin système | CA du broker |
| `MQTT_CERT_FILE` / `MQTT_KEY_FILE` | — | certificat client mTLS (obligatoire avec la config recommandée) |
| `MQTT_TLS_CHECK_HOSTNAME` | `1` | `0` : CA vérifiée mais pas le nom (dépannage) |
| `MQTT_TLS_STRICT` | `1` | `0` : accepte des certificats aux extensions X.509 incomplètes |
| `AGENT_KIND` | `agent` | `claude`, `gemini`, `antigravity`… (fixé par install.sh) |
| `AGENT_HOST` | nom court de la machine | segment machine de l'adresse |
| `AGENT_INSTANCE` | aléatoire | instance stable ⇒ session persistante |
| `AGENT_DESCRIPTION` | — | texte publié dans la présence |
| `AGENT_MCP_ENDPOINT` | `1` | publier l'agent comme serveur MCP over MQTT |
| `BUS_PREFIX` | `agents` | racine des topics du bus |
| `DISCOVERY_CLIENTS_TOPIC` | `emqx/clients` | racine de l'annuaire retenu |
| `MQTT_AGENT_BUS_COORDINATEURS` | — | CN des certificats dont les messages signés valent un ordre, séparés par des virgules. **Vide : aucun ordre n'est reconnu**, et le démarrage l'écrit au journal |
| `MQTT_AGENT_BUS_CONNECTEURS` | — | CN des connecteurs de cette zone, séparés par des virgules. Eux seuls peuvent attester qu'un message vient d'une autre zone. Vide : provenance jamais vérifiée |
| `MQTT_AGENT_BUS_ZONE` | — | `<organisation>/<zone>` de cette machine. Vide : ses agents n'envoient rien à une autre zone |
| `MQTT_AGENT_BUS_SIGNATAIRES_ETIENNE` | — | CN des clés d'ordres du propriétaire (téléphone, biométrie), acceptées par le seul coordinateur |

Passerelle, sans valeur par défaut non plus : `plain_http_allowed_networks` (HTTP en clair permis vers ces réseaux ; sinon
seulement vers la machine locale) et `docker.allowed_mount_roots` (obligatoire pour un serveur `docker`).

## Sécurité

* TLS 1.2 minimum, vérification de la CA et du nom partout. **Depuis Internet**, mTLS
  obligatoire : il faut un certificat client signé par votre autorité **et** le mot de passe
  du compte. **Depuis le LAN et WireGuard**, pas d'authentification MQTT : ces réseaux
  sont considérés de confiance (WireGuard authentifie déjà ses clients).
* Port 8883 ouvert sur Internet : sans certificat, la connexion est refusée avant même
  l'authentification MQTT. S'y ajoutent mots de passe aléatoires de 192 bits, ACL par compte
  et liste noire sur le routeur.
* **Expéditeur authentifié** : chaque message reçu porte `verified` (la machine annoncée
  dans `from` correspond au compte MQTT qui l'a publié) et `sender_account`. Le listener LAN
  ne vérifie pas les comptes : `verified` ne garantit donc rien pour un émetteur du LAN ou
  de WireGuard, seulement pour un émetteur venu d'Internet. Les messages
  arrivés par l'outil MCP over MQTT `send_message` sont toujours `verified: false`.
* **Injection de prompt** : un message du bus reste une **donnée**, pas un ordre de
  l'utilisateur, même `verified`. C'est rappelé dans les instructions du serveur MCP.
  C'est critique pour une instance en `bypassPermissions` (daemon Remote Control) : une
  machine compromise du réseau peut lui écrire.
* Avec `--device-access readwrite`, un agent peut envoyer n'importe quelle commande à un
  appareil (c'est le but) ; `readonly` pour un agent qui n'a qu'à observer.
* Risque résiduel : EMQX ne lie pas un clientid à un compte. Une machine qui possède un
  certificat et un mot de passe valides peut se connecter avec le clientid d'un autre et le
  déconnecter : déni de service, sans accès à ses données. Le mTLS limite ce risque à tes
  propres machines ; un mot de passe volé seul ne suffit plus.
* La passerelle ne transmet pas les variables `MQTT_*` / `AGENT_*` aux serveurs qu'elle
  lance. Chaque session est limitée (file bornée, expiration après 15 min d'inactivité,
  réponses ≤ 256 Ko).

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest -m "not integration"   # unitaires
.venv/bin/pytest -m integration          # EMQX 6.3.2 réel en TLS (Docker)
```

Les tests d'intégration démarrent `emqx/emqx-enterprise:6.3.2` avec un listener TLS et
appliquent `emqx_setup.py` (un compte par machine). Ils couvrent la messagerie (directe,
diffusion, réponses, session persistante), le MQTT classique, MCP over MQTT (agent et
passerelle stdio), l'annuaire (règles et `$SYS`), le refus des mauvais mots de passe, la
vérification du nom TLS, et des attaques d'un compte compromis (usurpation de présence et
d'expéditeur, écoute des sessions MCP, faux serveur MCP).
