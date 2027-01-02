#!/usr/bin/env bash
set -euo pipefail

# Compile l'AAR Qt Quick for Android (Qt 6.12.1 officiel) dans Docker,
# séparément du projet Gradle principal.
# Usage : ./build-aar.sh [arm64-v8a|x86_64]

ABI="${1:-arm64-v8a}"
case "${ABI}" in
    arm64-v8a) QT_TARGET_DIR="android_arm64_v8a" ;;
    x86_64)    QT_TARGET_DIR="android_x86_64" ;;
    *)
        echo "ABI non prise en charge : ${ABI} (attendu : arm64-v8a ou x86_64)" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="agentbus-android-qt-aar-builder:6.12.1"
CACHE_DIR="${AGENTBUS_QT_GRADLE_CACHE:-${HOME}/.cache/agentbus-qt-gradle}"
OUT_DIR="${SCRIPT_DIR}/out"

mkdir -p "${CACHE_DIR}/home" "${CACHE_DIR}/android" "${OUT_DIR}"

echo "[1/3] Construction de l'image Docker ${IMAGE_NAME}..."
nice -n 19 docker build --memory="${AGENTBUS_MEMOIRE:-12g}" -t "${IMAGE_NAME}" "${SCRIPT_DIR}"

echo "[2/3] Compilation CMake + AAR Qt 6.12.1 (${ABI}, Release, sans débogage QML)..."
nice -n 19 docker run --rm -i \
    --cpus="${AGENTBUS_CPUS:-12}" \
    --memory="${AGENTBUS_MEMOIRE:-12g}" \
    --user "$(id -u):$(id -g)" \
    -v "${SCRIPT_DIR}:/qt-aar" \
    -v "${CACHE_DIR}:/gradle-cache" \
    -e "HOME=/gradle-cache/home" \
    -e "ANDROID_USER_HOME=/gradle-cache/android" \
    "${IMAGE_NAME}" \
    bash -euo pipefail -s -- "${ABI}" "${QT_TARGET_DIR}" <<'EOF'
ABI="$1"
QT_TARGET_DIR="$2"
BUILD="/tmp/build-${ABI}"
mkdir -p "${BUILD}"
cmake -S /qt-aar -B "${BUILD}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_ROOT}/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="${ABI}" \
    -DANDROID_PLATFORM=android-35 \
    -DANDROID_STL=c++_shared \
    -DANDROID_SDK_ROOT="${ANDROID_SDK_ROOT}" \
    -DANDROID_NDK_ROOT="${ANDROID_NDK_ROOT}" \
    -DQT_HOST_PATH="${QT_ROOT}/gcc_64" \
    -DCMAKE_PREFIX_PATH="${QT_ROOT}/${QT_TARGET_DIR}" \
    -DCMAKE_FIND_ROOT_PATH="${QT_ROOT}/${QT_TARGET_DIR}" \
    -DQT_ANDROID_ABIS="${ABI}" \
    -DQT_ANDROID_BUILD_ALL_ABIS=OFF
cmake --build "${BUILD}" --target aar --parallel 12
AAR_SRC="$(find "${BUILD}" -name "*.aar" -type f | head -n 1)"
if [[ -z "${AAR_SRC}" || ! -f "${AAR_SRC}" ]]; then
    echo "ERREUR : aucun fichier AAR produit dans ${BUILD}" >&2
    exit 1
fi
cp -f "${AAR_SRC}" "/qt-aar/out/agentbus-qt-${ABI}.aar"

# Contrôle de sécurité (§ 3.4) et alignement 16 Ko (§ 4) sur l'AAR produit.
CHECK_DIR="/tmp/check-${ABI}"
mkdir -p "${CHECK_DIR}"
unzip -q "/qt-aar/out/agentbus-qt-${ABI}.aar" -d "${CHECK_DIR}"
# libQt6Network vient avec libQt6Qml officiel ; aucun greffon TLS, réseau ou superflu ne doit l'accompagner.
INTERDITS="$(find "${CHECK_DIR}/jni" \( -iname '*qmldbg*' -o -iname '*qmltooling*' -o -iname '*plugins_tls*' \
    -o -iname '*backend*tls*' -o -iname '*opensslbackend*' -o -iname '*certonlybackend*' -o -iname '*networkinformation*' \
    -o -iname '*QuickTest*' -o -iname 'libQt6Test*' -o -iname '*qgif*' -o -iname '*qico*' -o -iname '*qjpeg*' \
    -o -iname '*qoffscreen*' -o -iname '*qminimal*' -o -iname '*qsvgicon*' \) -print)"
if [[ -n "${INTERDITS}" ]]; then
    echo "ERREUR : bibliothèque interdite ou superflue (débogage/essais QML, TLS, réseau, greffons inutilisés) dans l'AAR :" >&2
    echo "${INTERDITS}" >&2
    exit 1
fi
BAD=0
while IFS= read -r so; do
    while IFS= read -r align; do
        if (( align < 0x4000 )); then
            echo "ERREUR alignement < 16 Ko : ${so} (${align})" >&2
            BAD=$((BAD + 1))
        fi
    done < <(readelf -lW "${so}" | awk '$1=="LOAD"{print $NF}')
done < <(find "${CHECK_DIR}/jni" -name '*.so' | sort)
if (( BAD > 0 )); then
    echo "ERREUR : ${BAD} segments .so non alignés sur 16 Ko" >&2
    exit 1
fi
SO_COUNT="$(find "${CHECK_DIR}/jni" -name '*.so' | wc -l)"
echo "Vérification AAR OK : ${SO_COUNT} fichiers .so alignés >= 16 Ko, 0 greffon qmldbg, tls ou réseau."
EOF

AAR_OUT="${OUT_DIR}/agentbus-qt-${ABI}.aar"
echo "[3/3] Vérification de l'AAR et de l'alignement 16 Ko : ${AAR_OUT}"
ls -lh "${AAR_OUT}"
sha256sum "${AAR_OUT}"
