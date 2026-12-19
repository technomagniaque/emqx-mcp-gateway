#!/usr/bin/env bash
# Chiffre la clé de signature de l'APK (agentbus-debug.p12 + keystore.pass) dans le dépôt pve, pour la
# retrouver après la perte d'une machine (décision d'Étienne du 2026-12-13). Le chiffrement n'utilise que
# la clé PUBLIQUE GPG d'Étienne : aucune YubiKey ni phrase de passe. Rien n'est supprimé ni committé.
#   ./sauvegarder-cle-signature.sh [dossier pve]
set -euo pipefail
STATE_DIR="${AGENTBUS_STATE_DIR:-${HOME}/.local/state/agentbus-android}"
GPG_ID="${AGENTBUS_GPG_ID:-037E358744A4D547}"
PVE="${1:-}"
if [[ -z "$PVE" ]]; then
    for d in "${HOME}/Documents/pve/pve" "${HOME}/Documents/GitHub/pve"; do [[ -d "$d/cles" ]] && { PVE="$d"; break; }; done
fi
[[ -n "$PVE" && -d "$PVE/cles" ]] || { echo "dépôt pve introuvable (donner son chemin)" >&2; exit 1; }
for f in agentbus-debug.p12 keystore.pass; do
    [[ -f "${STATE_DIR}/$f" ]] || { echo "${STATE_DIR}/$f absent" >&2; exit 1; }
done
SORTIE="$PVE/cles/android/agentbus-signature.tar.gpg"
install -d -m 0755 "$PVE/cles/android"
if [[ -e "$SORTIE" ]]; then
    mv "$SORTIE" "${SORTIE}.avant-$(date +%Y%m%d-%H%M%S)"
fi
tar -c -C "${STATE_DIR}" agentbus-debug.p12 keystore.pass \
    | gpg --batch --yes --trust-model always --encrypt --recipient "$GPG_ID" --output "$SORTIE"
echo "Clé de signature chiffrée : $SORTIE (destinataire $GPG_ID)"
gpg --list-packets "$SORTIE" 2>/dev/null | grep -m1 -E 'pubkey enc packet' || true
echo "Empreinte SHA-256 du certificat de signature (à comparer à homelab-ca/android-applications.conf) :"
openssl pkcs12 -in "${STATE_DIR}/agentbus-debug.p12" -nokeys -passin "file:${STATE_DIR}/keystore.pass" 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 | tr -d ':' | tr 'A-F' 'a-f'
echo "À committer dans pve : git -C \"$PVE\" add cles/android && git -C \"$PVE\" commit -m 'cles: clé de signature de l APK agentbus (chiffrée)'"
