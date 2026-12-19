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

# Clé de signature de l'APK : celle du dépôt pve (chiffrée GPG, décision d'Étienne du 2026-12-13), pour que
# l'app garde le même signataire d'une machine à l'autre (`adb install -r` sans désinstaller, et empreinte
# épinglée sur le CT 100 dans homelab-ca/android-applications.conf).
PVE_CANDIDATS=("${PVE_DIR:-}" "${HOME}/Documents/pve/pve" "${HOME}/Documents/GitHub/pve")
SIGNATURE_GPG="${AGENTBUS_SIGNATURE_GPG:-}"
if [[ -z "${SIGNATURE_GPG}" ]]; then
    for d in "${PVE_CANDIDATS[@]}"; do
        [[ -n "$d" && -f "$d/cles/android/agentbus-signature.tar.gpg" ]] && { SIGNATURE_GPG="$d/cles/android/agentbus-signature.tar.gpg"; break; }
    done
fi

if [[ -f "${KEYSTORE_HOST}" && -f "${PASS_HOST}" ]]; then
    echo "[2/4] Clé de signature d'APK existante réutilisée (${KEYSTORE_HOST})."
elif [[ -n "${SIGNATURE_GPG}" ]]; then
    echo "[2/4] Restauration de la clé de signature depuis ${SIGNATURE_GPG} (GPG : YubiKey ou phrase de passe)..."
    umask 077
    gpg --decrypt "${SIGNATURE_GPG}" | tar -x -C "${STATE_DIR}" agentbus-debug.p12 keystore.pass
    chmod 0600 "${KEYSTORE_HOST}" "${PASS_HOST}"
elif [[ "${AGENTBUS_NOUVELLE_CLE:-0}" == "1" ]]; then
    echo "[2/4] Génération d'une NOUVELLE clé de signature d'APK ECDSA P-256 hors Git (${KEYSTORE_HOST})..."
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
    echo "ATTENTION : nouveau signataire. Le sauvegarder (sauvegarder-cle-signature.sh) et mettre à jour" \
         "l'empreinte épinglée sur le CT 100 (homelab-ca/android-applications.conf)." >&2
else
    echo "ERREUR : aucune clé de signature (ni ${KEYSTORE_HOST}, ni pve/cles/android/agentbus-signature.tar.gpg)." >&2
    echo "Une nouvelle clé (AGENTBUS_NOUVELLE_CLE=1) changerait le signataire : l'app installée ne pourrait plus" >&2
    echo "être mise à jour sans désinstallation et le CT 100 refuserait ses attestations." >&2
    exit 1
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
    gradle --no-daemon testDebugUnitTest assembleDebug assembleDebugAndroidTest

APK_PATH="${SCRIPT_DIR}/app/build/outputs/apk/debug/app-debug.apk"
APK_TEST_PATH="${SCRIPT_DIR}/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
echo "[4/4] Vérification de la signature des deux APK (app + instrumentation adb)..."
for apk in app/build/outputs/apk/debug/app-debug.apk app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk; do
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        -v "${SCRIPT_DIR}:/workspace:ro" \
        "${IMAGE_NAME}" \
        apksigner verify --print-certs "/workspace/${apk}"
done

echo "APK prêts : ${APK_PATH}"
echo "            ${APK_TEST_PATH}"
sha256sum "${APK_PATH}" "${APK_TEST_PATH}"
