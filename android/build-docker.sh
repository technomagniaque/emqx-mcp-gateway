#!/usr/bin/env bash
set -euo pipefail

# Compilation reproductible dans Docker sur le Tuxedo/Z640 (aucun SDK Android sur l'hôte).
# Génère si besoin une clé de signature d'APK ECDSA P-256 hors Git dans ~/.local/state/agentbus-android/.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="agentbus-android-builder:latest"
STATE_DIR="${AGENTBUS_STATE_DIR:-${HOME}/.local/state/agentbus-android}"
CACHE_DIR="${AGENTBUS_GRADLE_CACHE:-${HOME}/.cache/agentbus-gradle}"
KEYSTORE_HOST="${STATE_DIR}/agentbus-debug.p12"
PASS_HOST="${STATE_DIR}/keystore.pass"
KEY_ALIAS="agentbus-debug"

mkdir -p "${STATE_DIR}" "${CACHE_DIR}/home" "${CACHE_DIR}/android"
chmod 0700 "${STATE_DIR}"

echo "[1/4] Construction de l'image Docker ${IMAGE_NAME}..."
docker build -t "${IMAGE_NAME}" "${SCRIPT_DIR}"

if [[ ! -f "${KEYSTORE_HOST}" ]]; then
    echo "[2/4] Génération de la clé de signature d'APK ECDSA P-256 hors Git (${KEYSTORE_HOST})..."
    umask 077
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "${PASS_HOST}"
    chmod 0600 "${PASS_HOST}"
    PASS="$(cat "${PASS_HOST}")"
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        -v "${STATE_DIR}:/signing" \
        -e "PASS=${PASS}" \
        "${IMAGE_NAME}" \
        bash -c 'keytool -genkeypair \
            -keystore /signing/agentbus-debug.p12 \
            -storetype PKCS12 \
            -storepass:env PASS \
            -alias "'"${KEY_ALIAS}"'" \
            -keyalg EC \
            -groupname secp256r1 \
            -sigalg SHA256withECDSA \
            -validity 3650 \
            -dname "CN=AgentBus Debug, O=Homelab"'
    chmod 0600 "${KEYSTORE_HOST}"
else
    echo "[2/4] Clé de signature d'APK existante réutilisée (${KEYSTORE_HOST})."
fi

PASS="$(cat "${PASS_HOST}")"

echo "[3/4] Tests unitaires + compilation APK dans Docker..."
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -v "${SCRIPT_DIR}:/workspace" \
    -v "${CACHE_DIR}:/gradle-cache" \
    -v "${STATE_DIR}:/signing:ro" \
    -e "HOME=/gradle-cache/home" \
    -e "ANDROID_USER_HOME=/gradle-cache/android" \
    -e "AGENTBUS_SIGNING_STORE_FILE=/signing/agentbus-debug.p12" \
    -e "AGENTBUS_SIGNING_STORE_PASSWORD=${PASS}" \
    -e "AGENTBUS_SIGNING_KEY_ALIAS=${KEY_ALIAS}" \
    -e "AGENTBUS_SIGNING_KEY_PASSWORD=${PASS}" \
    "${IMAGE_NAME}" \
    gradle --no-daemon testDebugUnitTest assembleDebug

APK_PATH="${SCRIPT_DIR}/app/build/outputs/apk/debug/app-debug.apk"
echo "[4/4] Vérification de la signature de l'APK..."
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -v "${SCRIPT_DIR}:/workspace:ro" \
    "${IMAGE_NAME}" \
    apksigner verify --print-certs /workspace/app/build/outputs/apk/debug/app-debug.apk

echo "APK prêt : ${APK_PATH}"
sha256sum "${APK_PATH}"
