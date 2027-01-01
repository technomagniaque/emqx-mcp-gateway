# Image de l'AAR, avec en plus les bibliothèques graphiques que qmltestrunner charge sur un ordinateur.
FROM agentbus-android-qt-aar-builder:6.12.1
RUN apt-get update && apt-get install -y --no-install-recommends libegl1 libgl1 libopengl0 libx11-6 \
    && rm -rf /var/lib/apt/lists/*
