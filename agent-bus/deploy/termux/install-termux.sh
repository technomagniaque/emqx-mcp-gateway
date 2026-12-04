#!/data/data/com.termux/files/usr/bin/bash
# Pixel / Android : Gemini CLI + mqtt-agent-bus dans Termux (installé depuis F-Droid ou GitHub,
# pas depuis le Play Store qui distribue une version obsolète).
#
# 1. Copier sur le téléphone : ce dépôt (dossier agent-bus), <machine>.env et la CA :
#      adb push agent-bus /sdcard/Download/agent-bus
#      adb push pixel11pro.env homelab-ca.crt agent-pixel11pro.crt agent-pixel11pro.key /sdcard/Download/
#    (.env et .key en clair, déchiffrés sur un PC ; supprimés de /sdcard après installation)
# 2. Dans Termux :  termux-setup-storage
#      bash /sdcard/Download/agent-bus/deploy/termux/install-termux.sh \
#           /sdcard/Download/pixel11pro.env /sdcard/Download/homelab-ca.crt \
#           /sdcard/Download/agent-pixel11pro.crt /sdcard/Download/agent-pixel11pro.key
set -euo pipefail
USAGE="usage: install-termux.sh <machine.env> <ca.crt> <client.crt> <client.key>"
ENV_FILE="${1:?$USAGE}"
CA_FILE="${2:?$USAGE}"
CERT_FILE="${3:?$USAGE}"
KEY_FILE="${4:?$USAGE}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

[[ -n "${PREFIX:-}" && -d "$PREFIX" && "$PREFIX" == *com.termux* ]] || {
  echo "Ce script doit être lancé dans Termux." >&2; exit 1; }

umask 077
pkg update -y
pkg install -y python nodejs-lts openssl-tool

# Copie locale (le stockage partagé /sdcard ne permet pas d'exécuter ni les droits 600)
WORK="$HOME/mqtt-agent-bus-src"
rm -rf "$WORK" && cp -r "$SRC" "$WORK"
cp "$ENV_FILE" "$HOME/.mqtt-agent-bus.env" && chmod 600 "$HOME/.mqtt-agent-bus.env"
cp "$KEY_FILE" "$HOME/.mqtt-agent-bus.key" && chmod 600 "$HOME/.mqtt-agent-bus.key"

command -v gemini >/dev/null || npm install -g @google/gemini-cli

bash "$WORK/install.sh" --env "$HOME/.mqtt-agent-bus.env" --ca "$CA_FILE" \
  --cert "$CERT_FILE" --key "$HOME/.mqtt-agent-bus.key" --clients gemini
rm -f "$HOME/.mqtt-agent-bus.env" "$HOME/.mqtt-agent-bus.key"
rm -f "$KEY_FILE" && echo "Copie de $KEY_FILE supprimée du stockage partagé."
# Le stockage partagé est lisible par d'autres applications : ne pas y laisser le mot de passe.
rm -f "$ENV_FILE" && echo "Copie de $ENV_FILE supprimée du stockage partagé."

echo
echo "Lancer « gemini » puis « /mcp » : le serveur mqtt-bus doit apparaître."
echo "Fonctionne en Wi-Fi comme en 4G/5G grâce au nom DDNS (voir README, section RouterOS)."
