#!/usr/bin/env bash
set -euo pipefail

# Lance les essais Qt Quick Test dans Docker, sans écran et sans rien compiler.
# Usage : ./essais-qml.sh [dossier des captures]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CAPTURES="${1:-${SCRIPT_DIR}/out/captures-qml}"
IMAGE_NAME="agentbus-android-qt-essais-qml:6.12.1"
mkdir -p "${CAPTURES}"

nice -n 19 docker build -q --memory=4g -t "${IMAGE_NAME}" "${SCRIPT_DIR}/essais" >/dev/null
nice -n 19 docker run --rm -i --network=none --cpus=4 --memory=4g --user "$(id -u):$(id -g)" \
    -v "${SCRIPT_DIR}:/qt-aar:ro" -v "${CAPTURES}:/captures" \
    -e HOME=/tmp -e LC_ALL=C.UTF-8 -e QT_QPA_PLATFORM=offscreen -e QT_QUICK_BACKEND=software \
    "${IMAGE_NAME}" bash -euo pipefail -s <<'INTERNE'
# Module QML assemblé depuis la liste de CMakeLists.txt, comme dans l'AAR.
MODULE=/tmp/imports/AgentBusQt
mkdir -p "${MODULE}"
cp -r /qt-aar/qml "${MODULE}/"
{
    echo "module AgentBusQt"
    grep -oE 'qml/[A-Za-z/]+\.qml$' /qt-aar/CMakeLists.txt | sort -u | while read -r f; do
        nom="$(basename "${f}" .qml)"
        if grep -q '^pragma Singleton' "/qt-aar/${f}"; then printf 'singleton '; fi
        echo "${nom} 1.0 ${f}"
    done
} > "${MODULE}/qmldir"
"${QT_ROOT}/gcc_64/bin/qmllint" --unqualified disable -I /tmp/imports -I "${QT_ROOT}/gcc_64/qml" $(find "${MODULE}/qml" -name '*.qml') || true
mkdir -p /tmp/essais && cd /tmp/essais && ln -s /captures captures
cp /qt-aar/essais/*.qml .
"${QT_ROOT}/gcc_64/bin/qmltestrunner" -import /tmp/imports -input /tmp/essais
INTERNE
