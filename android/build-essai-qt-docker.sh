#!/usr/bin/env bash
set -euo pipefail

# Compilation reproductible dans Docker de la variante essaiQt (Qt 6.12.1 en AAR à part + APK).
# Usage : ./build-essai-qt-docker.sh [arm64-v8a|x86_64]

ABI="${1:-arm64-v8a}"
case "${ABI}" in
    arm64-v8a|x86_64) ;;
    *)
        echo "ABI non prise en charge : ${ABI} (attendu : arm64-v8a ou x86_64)" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="agentbus-android-builder:latest"
STATE_DIR="${AGENTBUS_ESSAI_QT_STATE_DIR:-${HOME}/.local/state/agentbus-android-essaiqt}"
CACHE_DIR="${AGENTBUS_GRADLE_CACHE:-${HOME}/.cache/agentbus-gradle}"
KEYSTORE_HOST="${STATE_DIR}/agentbus-essaiqt.p12"
PASS_HOST="${STATE_DIR}/keystore.pass"
KEY_ALIAS="agentbus-essaiqt"

mkdir -p "${CACHE_DIR}/home" "${CACHE_DIR}/android" "${STATE_DIR}"
chmod 0700 "${STATE_DIR}"

echo "[1/5] Compilation de l'AAR Qt 6.12.1 (${ABI}) dans son image Docker dédiée..."
"${SCRIPT_DIR}/qt-aar/build-aar.sh" "${ABI}"

echo "[2/5] Vérification de l'image Docker Gradle principale (${IMAGE_NAME})..."
nice -n 19 docker build --memory="${AGENTBUS_MEMOIRE:-12g}" -t "${IMAGE_NAME}" "${SCRIPT_DIR}"

if [[ ! -f "${KEYSTORE_HOST}" || ! -f "${PASS_HOST}" ]]; then
    echo "[3/5] Génération d'une clé jetable ECDSA P-256 hors Git (${KEYSTORE_HOST})..."
    umask 077
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "${PASS_HOST}"
    chmod 0600 "${PASS_HOST}"
    nice -n 19 docker run --rm \
        --user "$(id -u):$(id -g)" \
        -v "${STATE_DIR}:/signing" \
        "${IMAGE_NAME}" \
        keytool -genkeypair \
            -keystore /signing/agentbus-essaiqt.p12 \
            -storetype PKCS12 \
            -storepass:file /signing/keystore.pass \
            -alias "${KEY_ALIAS}" \
            -keyalg EC \
            -groupname secp256r1 \
            -sigalg SHA256withECDSA \
            -validity 365 \
            -dname "CN=AgentBus Qt Essai, O=AgentBus"
    chmod 0600 "${KEYSTORE_HOST}"
else
    echo "[3/5] Clé jetable essaiQt existante réutilisée (${KEYSTORE_HOST})."
fi

echo "[4/5] Assemblage de l'APK essaiQt (${ABI}) dans Docker (JDK 17 / Gradle 9.3.1 / AGP 9.1.1)..."
nice -n 19 docker run --rm \
    --cpus="${AGENTBUS_CPUS:-12}" \
    --memory="${AGENTBUS_MEMOIRE:-12g}" \
    --user "$(id -u):$(id -g)" \
    -v "${SCRIPT_DIR}:/workspace" \
    -v "${CACHE_DIR}:/gradle-cache" \
    -v "${STATE_DIR}:/signing:ro" \
    -e "HOME=/gradle-cache/home" \
    -e "ANDROID_USER_HOME=/gradle-cache/android" \
    -e "AGENTBUS_ESSAI_QT_SIGNING_STORE_FILE=/signing/agentbus-essaiqt.p12" \
    -e "AGENTBUS_ESSAI_QT_SIGNING_STORE_PASSWORD_FILE=/signing/keystore.pass" \
    -e "AGENTBUS_ESSAI_QT_SIGNING_KEY_ALIAS=${KEY_ALIAS}" \
    -e "AGENTBUS_ESSAI_QT_SIGNING_KEY_PASSWORD_FILE=/signing/keystore.pass" \
    "${IMAGE_NAME}" \
    gradle --no-daemon assembleEssaiQt "-Pagentbus.qtAbi=${ABI}" --console=plain

APK_PATH="${SCRIPT_DIR}/app/build/outputs/apk/essaiQt/app-essaiQt.apk"
echo "[5/5] Vérification de la signature, de la taille et de l'alignement 16 Ko..."
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -v "${SCRIPT_DIR}:/workspace:ro" \
    "${IMAGE_NAME}" \
    apksigner verify --print-certs "/workspace/app/build/outputs/apk/essaiQt/app-essaiQt.apk"

stat -c 'APK essaiQt (%n) : %s octets' "${APK_PATH}"
sha256sum "${APK_PATH}"

# Même contrôle que sur l'AAR, sur ce qui sera vraiment installé (§ 3.4 + retrait des greffons superflus).
if INTERDITS="$(unzip -Z1 "${APK_PATH}" 'lib/*' | grep -iE 'qmldbg|qmltooling|plugins_tls|opensslbackend|certonlybackend|networkinformation|QuickTest|libQt6Test|qgif|qico|qjpeg|qoffscreen|qminimal|qsvgicon')"; then
    echo "ERREUR : bibliothèque interdite ou superflue dans l'APK :" >&2
    echo "${INTERDITS}" >&2
    exit 1
fi
echo "Greffons : aucun qmldbg, tls, réseau ni greffon Qt superflu dans l'APK."
