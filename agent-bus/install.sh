#!/usr/bin/env bash
# Installe mqtt-agent-bus sur une machine (Linux, macOS, Termux/Android) et l'enregistre
# comme serveur MCP dans Claude Code, Gemini CLI et Antigravity.
#
#   ./install.sh --env <dossier>/etituxedo.env.gpg --ca ~/homelab-ca.crt [--clients claude,gemini,antigravity]
#
# --env : fichier produit par deploy/emqx/emqx_setup.py (MQTT_HOST, identifiants, AGENT_HOST),
#         en clair (.env) ou chiffré GPG (.env.gpg, déchiffré ici sans fichier intermédiaire)
# --ca  : certificat de l'autorité qui a signé le certificat TLS d'EMQX
# --cert / --key : certificat client mTLS de la machine (homelab-ca sign agent-<machine>
#         --usage client) ; la clé peut être chiffrée GPG (.key.gpg)
# --host / --port : imposent MQTT_HOST / MQTT_PORT (nom, IPv4 ou IPv6) à la place des valeurs du --env
# --config-only : écrit seulement config.env, ca.crt, client.crt et client.key (sauvegarde préalable,
#         retour par --retour) sans réinstaller le code, l'unité ni les clients ; redémarrer ensuite le hub
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# (pas "PREFIX" : sous Termux cette variable désigne la racine du système)
INSTALL_HOME="${MQTT_AGENT_BUS_HOME:-$HOME/.local/share/mqtt-agent-bus}"
CONF_DIR="$HOME/.config/mqtt-agent-bus"
UNIT_DIR="$HOME/.config/systemd/user"
BACKUP_DIR="$HOME/.local/state/mqtt-agent-bus/backups"
SERVER_NAME="mqtt-bus"
ENV_FILE="" CA_FILE="" CERT_FILE="" KEY_FILE="" CLIENTS="claude,gemini,antigravity" SKIP_CHECK=0 ROLLBACK=0
HOST_OVERRIDE="" PORT_OVERRIDE="" CONFIG_ONLY=0

die() { echo "ERREUR : $*" >&2; exit 1; }
info() { echo "==> $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env) ENV_FILE="$2"; shift 2 ;;
    --ca) CA_FILE="$2"; shift 2 ;;
    --cert) CERT_FILE="$2"; shift 2 ;;
    --key) KEY_FILE="$2"; shift 2 ;;
    --clients) CLIENTS="$2"; shift 2 ;;
    --skip-check) SKIP_CHECK=1; shift ;;
    --host) HOST_OVERRIDE="$2"; shift 2 ;;
    --port) PORT_OVERRIDE="$2"; shift 2 ;;
    --config-only) CONFIG_ONLY=1; shift ;;
    --retour) ROLLBACK=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; echo "#   ./install.sh --retour   # restaure la sauvegarde précédente sans rien supprimer"; exit 0 ;;
    *) die "option inconnue : $1" ;;
  esac
done

if [[ $ROLLBACK -eq 1 ]]; then
  LATEST="$BACKUP_DIR/latest"
  [[ -f "$LATEST" ]] || die "aucune sauvegarde trouvée dans $BACKUP_DIR"
  BDIR="$(cat "$LATEST")"
  [[ -d "$BDIR" ]] || die "dossier de sauvegarde introuvable : $BDIR"
  info "Restauration depuis $BDIR (code + configuration + unité, aucune suppression)"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now mqtt-agent-bus-hub.service >/dev/null 2>&1 || true
  fi
  if [[ -f "$BDIR/prev_pkg.tar.gz" && -x "$INSTALL_HOME/venv/bin/python" ]]; then
    "$INSTALL_HOME/venv/bin/python" - "$BDIR" "$INSTALL_HOME/venv" <<'PY'
import pathlib, shutil, sys, sysconfig, tarfile
bdir, venv = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
sp = pathlib.Path(sysconfig.get_paths()["purelib"])
archive_dir = bdir / "rolled-back-current"
archive_dir.mkdir(exist_ok=True)
for p in list(sp.glob("mqtt_agent_bus")) + list(sp.glob("mqtt_agent_bus-*.dist-info")):
    dest = archive_dir / p.name
    if dest.exists():
        if dest.is_dir():
            shutil.rmtree(dest)
        else:
            dest.unlink()
    shutil.move(str(p), str(dest))
with tarfile.open(bdir / "prev_pkg.tar.gz", "r:gz") as tf:
    tf.extractall(sp, filter="data")
print(f"    Paquet mqtt_agent_bus restauré dans {sp}")
PY
  fi
  [[ -d "$BDIR/config" ]] && cp -a "$BDIR/config/." "$CONF_DIR/"
  if [[ -f "$BDIR/mqtt-agent-bus-hub.service" ]]; then
    mkdir -p "$UNIT_DIR"
    cp -a "$BDIR/mqtt-agent-bus-hub.service" "$UNIT_DIR/mqtt-agent-bus-hub.service"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  # Relance le hub restauré (avant ce correctif, --retour le laissait arrêté et désactivé)
  if [[ -f "$UNIT_DIR/mqtt-agent-bus-hub.service" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl --user enable --now mqtt-agent-bus-hub.service >/dev/null 2>&1 || \
      echo "    ATTENTION : relancer à la main : systemctl --user enable --now mqtt-agent-bus-hub.service" >&2
  fi
  info "Retour arrière terminé (version précédente du code et configuration restaurées)."
  exit 0
fi

[[ -f "$ENV_FILE" ]] || die "--env obligatoire (fichier d'identifiants de la machine)"
[[ -f "$CA_FILE" ]] || die "--ca obligatoire (certificat de la CA du broker)"
if [[ -n "$CERT_FILE$KEY_FILE" ]]; then
  [[ -f "$CERT_FILE" && -f "$KEY_FILE" ]] || die "--cert et --key vont ensemble (fichiers existants)"
fi
if [[ -n "$HOST_OVERRIDE" ]]; then
  # nom DNS ou IPv4 (lettres, chiffres, points, tirets) ; IPv6 littérale (au moins un « : »)
  [[ "$HOST_OVERRIDE" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ || \
     "$HOST_OVERRIDE" =~ ^[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*$ ]] || die "--host invalide : $HOST_OVERRIDE"
fi
if [[ -n "$PORT_OVERRIDE" ]]; then
  [[ "$PORT_OVERRIDE" =~ ^[0-9]{1,5}$ ]] && (( PORT_OVERRIDE >= 1 && PORT_OVERRIDE <= 65535 )) || \
    die "--port invalide : $PORT_OVERRIDE"
fi
PYTHON="$(command -v python3 || command -v python || true)"
[[ -n "$PYTHON" ]] || die "python3 introuvable"
"$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python >= 3.10 requis"

# Sauvegarde préalable idempotente (config + unité + code installé dans le venv) (E10 / M2)
STAMP="$(date +%Y%m%d-%H%M%S)"
BDIR="$BACKUP_DIR/install-$STAMP"
mkdir -p "$BDIR" && chmod 700 "$BDIR"
[[ -d "$CONF_DIR" ]] && cp -a "$CONF_DIR" "$BDIR/config"
[[ -f "$UNIT_DIR/mqtt-agent-bus-hub.service" ]] && cp -a "$UNIT_DIR/mqtt-agent-bus-hub.service" "$BDIR/"
if [[ -x "$INSTALL_HOME/venv/bin/python" ]]; then
  "$INSTALL_HOME/venv/bin/python" - "$BDIR/prev_pkg.tar.gz" <<'PY' || true
import pathlib, sys, sysconfig, tarfile
out = pathlib.Path(sys.argv[1])
sp = pathlib.Path(sysconfig.get_paths()["purelib"])
items = list(sp.glob("mqtt_agent_bus")) + list(sp.glob("mqtt_agent_bus-*.dist-info"))
if items:
    with tarfile.open(out, "w:gz") as tf:
        for p in items:
            tf.add(p, arcname=p.name)
    print(f"    Sauvegarde du code précédent : {out}")
PY
fi
echo "$BDIR" > "$BACKUP_DIR/latest"

BIN="$INSTALL_HOME/venv/bin/mqtt-agent-bus"
if [[ $CONFIG_ONLY -eq 0 ]]; then
  info "Environnement Python : $INSTALL_HOME/venv"
  mkdir -p "$INSTALL_HOME"
  [[ -x "$INSTALL_HOME/venv/bin/python" ]] || "$PYTHON" -m venv "$INSTALL_HOME/venv"
  "$INSTALL_HOME/venv/bin/python" -m pip install --quiet --upgrade pip
  "$INSTALL_HOME/venv/bin/python" -m pip install --quiet --upgrade "$SRC_DIR"
fi

info "Configuration : $CONF_DIR"
mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR"
install -m 644 "$CA_FILE" "$CONF_DIR/ca.crt"
umask 077
# Lit un fichier, en le déchiffrant s'il se termine par .gpg.
read_secret() {
  local file="$1"
  if [[ "$file" == *.gpg ]]; then
    # Trousseau habituel (~/.gnupg, géré par KGpg) : le mot de passe passe par gpg-agent et
    # pinentry (fenêtre Qt sur le bureau, ou invite dans le terminal grâce à GPG_TTY).
    if [[ -t 0 ]]; then GPG_TTY="$(tty)"; export GPG_TTY; fi
    gpg --quiet --decrypt "$file"
  else
    cat "$file"
  fi
}
ENV_CONTENT="$(read_secret "$ENV_FILE")" || die "lecture de $ENV_FILE impossible (clé GPG absente ?)"
{
  echo "# Généré par install.sh le $(date "+%Y-%m-%dT%H:%M:%S")"
  # les valeurs de --host / --port remplacent celles du fichier d'identifiants
  awk -v h="$HOST_OVERRIDE" -v p="$PORT_OVERRIDE" '/^[A-Z_]+=/ {
    if (h != "" && /^MQTT_HOST=/) next
    if (p != "" && /^MQTT_PORT=/) next
    print }' <<< "$ENV_CONTENT"
  if [[ -n "$HOST_OVERRIDE" ]]; then echo "MQTT_HOST=$HOST_OVERRIDE"; fi
  if [[ -n "$PORT_OVERRIDE" ]]; then echo "MQTT_PORT=$PORT_OVERRIDE"; fi
  echo "MQTT_CA_FILE=$CONF_DIR/ca.crt"
  if [[ -n "$CERT_FILE" ]]; then
    echo "MQTT_CERT_FILE=$CONF_DIR/client.crt"
    echo "MQTT_KEY_FILE=$CONF_DIR/client.key"
  fi
} > "$CONF_DIR/config.env"
if [[ -n "$CERT_FILE" ]]; then
  install -m 644 "$CERT_FILE" "$CONF_DIR/client.crt"
  read_secret "$KEY_FILE" > "$CONF_DIR/client.key" || die "lecture de $KEY_FILE impossible"
  chmod 600 "$CONF_DIR/client.key"
fi
unset ENV_CONTENT
chmod 600 "$CONF_DIR/config.env"
umask 022

if [[ $CONFIG_ONLY -eq 1 ]]; then
  info "Configuration seule écrite (code, unité et clients inchangés ; sauvegarde : $BDIR)."
  echo "    Redémarrer le hub : systemctl --user restart mqtt-agent-bus-hub.service ; retour : $0 --retour"
  exit 0
fi

# Service systemd utilisateur du hub unique par machine (E1 / E10)
if [[ -f "$SRC_DIR/deploy/systemd/mqtt-agent-bus-hub.service" ]] && command -v systemctl >/dev/null 2>&1; then
  info "Service systemd utilisateur : $UNIT_DIR/mqtt-agent-bus-hub.service"
  mkdir -p "$UNIT_DIR"
  sed "s|%h/.local/share/mqtt-agent-bus/venv/bin/mqtt-agent-bus|$BIN|g" \
    "$SRC_DIR/deploy/systemd/mqtt-agent-bus-hub.service" > "$UNIT_DIR/mqtt-agent-bus-hub.service"
  if systemctl --user daemon-reload >/dev/null 2>&1; then
    systemctl --user enable --now mqtt-agent-bus-hub.service >/dev/null 2>&1 || \
      echo "    ATTENTION : impossible de démarrer mqtt-agent-bus-hub.service via systemctl --user (activer loginctl enable-linger si headless)." >&2
  fi
fi

if [[ $SKIP_CHECK -eq 0 ]]; then
  info "Test de connexion MQTTS"
  if ! AGENT_KIND=installer "$BIN" check --timeout 10; then
    echo "ATTENTION : connexion impossible pour l'instant (VPN, DNS, pare-feu ?). L'installation continue." >&2
  fi
fi

# Fusionne une entrée mcpServers dans un fichier JSON (sauvegarde + écriture atomique).
# Un fichier illisible (JSON avec commentaires, etc.) n'est pas modifié : l'entrée à
# ajouter à la main est affichée et l'installation continue.
merge_json() {
  local file="$1" kind="$2" style="$3"
  mkdir -p "$(dirname "$file")"
  "$PYTHON" - "$file" "$kind" "$style" "$BIN" "$SERVER_NAME" <<'PY' || true
import json, os, shutil, sys, pathlib, time
path, kind, style, binary, name = sys.argv[1:]
p = pathlib.Path(path)
entry = {"command": binary, "args": ["serve"], "env": {"AGENT_KIND": kind}}
if style == "antigravity":
    entry["disabled"] = False
try:
    data = json.loads(p.read_text() or "{}") if p.exists() else {}
    if not isinstance(data, dict):
        raise ValueError("objet JSON attendu")
except ValueError as exc:
    print(f"    ATTENTION : {p} illisible ({exc}) ; ajouter à la main dans mcpServers :", file=sys.stderr)
    print(json.dumps({name: entry}, indent=2), file=sys.stderr)
    sys.exit(1)
if p.exists():
    shutil.copy2(p, f"{p}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
data.setdefault("mcpServers", {})[name] = entry
tmp = p.with_name(p.name + ".tmp")
tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
os.replace(tmp, p)
print(f"    {p} mis à jour")
PY
}

IFS=',' read -r -a WANTED <<< "$CLIENTS"
for client in "${WANTED[@]}"; do
  case "$client" in
    claude)
      if command -v claude >/dev/null; then
        info "Claude Code (portée utilisateur)"
        claude mcp remove -s user "$SERVER_NAME" >/dev/null 2>&1 || true
        claude mcp add -s user "$SERVER_NAME" -e AGENT_KIND=claude -- "$BIN" serve
      else
        echo "    Claude Code absent : ignoré"
      fi ;;
    gemini)
      info "Gemini CLI (~/.gemini/settings.json)"
      merge_json "$HOME/.gemini/settings.json" gemini gemini ;;
    antigravity)
      if command -v agy >/dev/null; then
        info "Antigravity (agy mcp add)"
        agy mcp remove mqtt-bus >/dev/null 2>&1 || true
        agy mcp add -e AGENT_KIND=antigravity "$SERVER_NAME" "$BIN" serve
        continue
      fi
      target=""
      for candidate in "$HOME/.gemini/config/mcp_config.json" "$HOME/.gemini/antigravity/mcp_config.json"; do
        [[ -f "$candidate" ]] && { target="$candidate"; break; }
      done
      if [[ -z "$target" && -d "$HOME/.gemini/antigravity" ]]; then
        target="$HOME/.gemini/config/mcp_config.json"
      fi
      if [[ -n "$target" ]]; then
        info "Antigravity ($target)"
        merge_json "$target" antigravity antigravity
      else
        echo "    Antigravity absent : ignoré"
      fi ;;
    *) die "client inconnu : $client (claude, gemini, antigravity)" ;;
  esac
done

info "Terminé. Redémarrer les agents pour charger le serveur MCP « $SERVER_NAME »."
echo "    Passerelle optionnelle (serveurs MCP stdio locaux -> MCP over MQTT) : voir README, section Passerelle."
