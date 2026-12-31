# Image de compilation dédiée à l'AAR Qt Quick for Android (Qt 6.12.1 officiel, sans compte Qt).
# Isolée du projet Gradle principal (qui reste en JDK 17 / Gradle 9.3.1 / AGP 9.1.1).
FROM debian:13

ARG DEBIAN_FRONTEND=noninteractive
ARG CMDLINE_TOOLS_VERSION=11076708
ARG CMDLINE_TOOLS_SHA256=2d2d50857e4eb553af5a6dc3ad507a17adf43d115264b1afc116f95c92e5e258
ARG ANDROID_PLATFORM=android-37.0
ARG ANDROID_BUILD_TOOLS=37.0.0
ARG ANDROID_NDK_VERSION=30.0.16248370

ARG QT_VERSION=6.12.1
ARG QT_HOST_BASE_URL=https://download.qt.io/online/qtsdkrepository/linux_x64/desktop/qt6_6121/qt6_6121/qt.qt6.6121.linux_gcc_64
ARG QT_ARM64_BASE_URL=https://download.qt.io/online/qtsdkrepository/all_os/android/qt6_6121/qt6_6121_arm64_v8a/qt.qt6.6121.android_arm64_v8a
ARG QT_X86_64_BASE_URL=https://download.qt.io/online/qtsdkrepository/all_os/android/qt6_6121/qt6_6121_x86_64/qt.qt6.6121.android_x86_64

ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
    ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    ANDROID_NDK_ROOT=/opt/android-sdk/ndk/${ANDROID_NDK_VERSION} \
    QT_ROOT=/opt/qt/${QT_VERSION} \
    GRADLE_USER_HOME=/gradle-cache
ENV PATH="${JAVA_HOME}/bin:${ANDROID_HOME}/cmdline-tools/latest/bin:${ANDROID_HOME}/platform-tools:${ANDROID_HOME}/build-tools/${ANDROID_BUILD_TOOLS}:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        7zip \
        binutils \
        ca-certificates \
        cmake \
        curl \
        libdbus-1-3 \
        libfontconfig1 \
        libglib2.0-0 \
        libxkbcommon0 \
        libzstd1 \
        ninja-build \
        openjdk-21-jdk-headless \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# Android Command-Line Tools (SHA-256 épinglé) + SDK API 37 + NDK r30 officiel pour Qt 6.12
RUN mkdir -p "${ANDROID_HOME}/cmdline-tools" \
    && curl -fsSL "https://dl.google.com/android/repository/commandlinetools-linux-${CMDLINE_TOOLS_VERSION}_latest.zip" -o /tmp/cmdline-tools.zip \
    && echo "${CMDLINE_TOOLS_SHA256}  /tmp/cmdline-tools.zip" | sha256sum -c - \
    && unzip -q /tmp/cmdline-tools.zip -d "${ANDROID_HOME}/cmdline-tools" \
    && mv "${ANDROID_HOME}/cmdline-tools/cmdline-tools" "${ANDROID_HOME}/cmdline-tools/latest" \
    && rm -f /tmp/cmdline-tools.zip \
    && yes | sdkmanager --licenses >/dev/null \
    && sdkmanager \
        "platform-tools" \
        "platforms;${ANDROID_PLATFORM}" \
        "build-tools;${ANDROID_BUILD_TOOLS}" \
        "ndk;${ANDROID_NDK_VERSION}"

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# Qt 6.12.1 officiel (sans compte Qt) : uniquement modules LGPLv3 permis (qtbase, qtdeclarative, qtsvg) + icu hôte.
# Toutes les empreintes SHA-256 sont vérifiées avant extraction.
RUN mkdir -p /tmp/qt "${QT_ROOT}/gcc_64" "${QT_ROOT}/android_arm64_v8a" "${QT_ROOT}/android_x86_64"; \
    fetch_extract() { \
        local url="$1" sha256="$2" dest="$3"; \
        local fn="/tmp/qt/$(basename "$url")"; \
        curl -fsSL "$url" -o "$fn"; \
        echo "${sha256}  ${fn}" | sha256sum -c -; \
        7z x -y -bd -snld20 "-o${dest}" "$fn" >/dev/null; \
        rm -f "$fn"; \
    }; \
    # Outils hôte Linux x86_64
    fetch_extract "${QT_HOST_BASE_URL}/6.12.1-0-202611180427qtbase-Linux-RHEL_9_6-GCC-Linux-RHEL_9_6-X86_64.7z" \
        "4d788ab11c38af56f0d6fead23cf6e133e5fb9c8c31ffe41bfc1df2a21c1dc39" "${QT_ROOT}/gcc_64"; \
    fetch_extract "${QT_HOST_BASE_URL}/6.12.1-0-202611180427qtdeclarative-Linux-RHEL_9_6-GCC-Linux-RHEL_9_6-X86_64.7z" \
        "f1099a9debf5c610ea4d59504dda85b62536febc62e68f47e47cb65c870f08d5" "${QT_ROOT}/gcc_64"; \
    fetch_extract "${QT_HOST_BASE_URL}/6.12.1-0-202611180427qtsvg-Linux-RHEL_9_6-GCC-Linux-RHEL_9_6-X86_64.7z" \
        "7f1be015cf4adb403e671410931605da3ec4d446cd18407fdac16199dab2e75e" "${QT_ROOT}/gcc_64"; \
    fetch_extract "${QT_HOST_BASE_URL}/6.12.1-0-202611180427icu-linux-Rhel8.6-x86_64.7z" \
        "5e2f2e0016e4c3264a2eb38073e65f4a39b7aea8d48424e205551b3ac44c5937" "${QT_ROOT}/gcc_64/lib"; \
    # Cible Android arm64-v8a
    fetch_extract "${QT_ARM64_BASE_URL}/6.12.1-0-202611180426qtbase-MacOS-MacOS_15-Clang-Android-Android_ANY-ARM64.7z" \
        "143bc567c75539ac2e0bbe1030eb30ae124ee49ca5f4e61708d21f8fce47c0c6" "${QT_ROOT}/android_arm64_v8a"; \
    fetch_extract "${QT_ARM64_BASE_URL}/6.12.1-0-202611180426qtdeclarative-MacOS-MacOS_15-Clang-Android-Android_ANY-ARM64.7z" \
        "eb02abcb7819a99c14eb2126b64a9ae13ecef8950dd43f659841f81cae41e94b" "${QT_ROOT}/android_arm64_v8a"; \
    fetch_extract "${QT_ARM64_BASE_URL}/6.12.1-0-202611180426qtsvg-MacOS-MacOS_15-Clang-Android-Android_ANY-ARM64.7z" \
        "a1848f2e4205a8edbf1d40622c8d207c647a335105d30ba176ec1e0c5f3eb203" "${QT_ROOT}/android_arm64_v8a"; \
    # Cible Android x86_64 (émulateur uniquement)
    fetch_extract "${QT_X86_64_BASE_URL}/6.12.1-0-202611180426qtbase-Linux-RHEL_9_6-Clang-Android-Android_ANY-X86_64.7z" \
        "0df4dca9c41ecb720cac5822baa26d008acaf838ccc4e63ecb3221efbcc71740" "${QT_ROOT}/android_x86_64"; \
    fetch_extract "${QT_X86_64_BASE_URL}/6.12.1-0-202611180426qtdeclarative-Linux-RHEL_9_6-Clang-Android-Android_ANY-X86_64.7z" \
        "4c1a521bd1a43c432af41ef1731810e20538b67b9e05f77980db63f49605a2af" "${QT_ROOT}/android_x86_64"; \
    fetch_extract "${QT_X86_64_BASE_URL}/6.12.1-0-202611180426qtsvg-Linux-RHEL_9_6-Clang-Android-Android_ANY-X86_64.7z" \
        "10bd3c61e1fcb270a47a1142ef316d71fe9b29ba4184b0eca0a06f878b040d9b" "${QT_ROOT}/android_x86_64"; \
    rm -rf /tmp/qt

RUN "${QT_ROOT}/gcc_64/bin/qmake" --version \
    && test -x "${QT_ROOT}/gcc_64/bin/androiddeployqt" \
    && ! ldd "${QT_ROOT}/gcc_64/bin/androiddeployqt" | grep -q "not found"

WORKDIR /qt-aar
