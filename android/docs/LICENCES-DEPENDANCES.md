# Audit des licences des dépendances livrées dans l'APK (Lot 0)

- Licence de l'application Android (`android/LICENSE`) : **GPL-3.0-or-later** (uniquement pour `android/` ; aucune licence ajoutée à la racine du dépôt).
- Méthode : licences lues directement dans les paquets résolus de `:app:releaseRuntimeClasspath` (fichiers `.pom` et `META-INF/LICENSE*` dans les JAR/AAR) et dans les fichiers SPDX SBOM embarqués dans les archives officielles Qt `6.12.1` (`download.qt.io`).
- **Verdict global : 0 incompatibilité GPL-3.0** (106 dépendances Maven/AndroidX + 14 modules Qt `6.12.1` vérifiés).

## 1. Synthèse par famille de dépendances

| Famille | Exemples de paquets | Licence lue dans les paquets | Compatibilité GPL-3.0 |
|---|---|---|---|
| **AndroidX** | `androidx.core:core-ktx:1.15.0`, `appcompat:1.7.0`, `biometric:1.1.0`, `work-runtime-ktx:2.10.0`, `appfunctions:1.0.0`, etc. | Apache-2.0 | **Compatible GPL-3.0** |
| **Material** | `com.google.android.material:material:1.12.0` | Apache-2.0 | **Compatible GPL-3.0** |
| **HiveMQ** | `com.hivemq:hivemq-mqtt-client:1.3.3` | Apache-2.0 | **Compatible GPL-3.0** |
| **Netty** | `io.netty:netty-handler:4.1.99.Final` (+ 6 modules Netty) | Apache-2.0 | **Compatible GPL-3.0** |
| **Bouncy Castle** | `org.bouncycastle:{bcprov,bctls,bcutil}-jdk18on:1.87` | MIT (`META-INF/LICENSE.md` / Bouncy Castle Licence) | **Compatible GPL-3.0** |
| **zxing-cpp** | `io.github.zxing-cpp:android:3.1.1` | Apache-2.0 | **Compatible GPL-3.0** |
| **Kotlin / Guava / RxJava / Dagger** | `kotlin-stdlib:2.2.20`, `kotlinx-coroutines:1.9.0`, `guava:32.0.1-android`, `rxjava:2.2.21`, `dagger:2.27` | Apache-2.0 | **Compatible GPL-3.0** |
| **Utilitaires divers** | `checker-qual:3.33.0` (MIT), `reactive-streams:1.0.4` (MIT-0) | MIT / MIT-0 | **Compatible GPL-3.0** |
| **Qt 6.12.1 (modules permis)** | `Core`, `Gui`, `Qml`, `Quick`, `QuickControls2`, `QuickLayouts`, `Svg` (+ dépendances transitives `OpenGL`, `Network` liées par `libQt6Qml` officiel) | `LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | **Compatible GPL-3.0** |
| **Thème de l'interface Qt** | composants QML tirés de https://github.com/Raye-Linux/theme `18a7a98`, modifiés (`qt-aar/qml/theme/ORIGINE.md`) | GPL-3.0-or-later (`debian/copyright`) | **Compatible GPL-3.0** |
| **Icônes de l'interface Qt** | 8 icônes de la même source, modifiées | CC BY-SA 4.0 (compatible vers GPL-3.0) | **Compatible GPL-3.0** |
| **Police Inter 4.1** | `Inter-Regular.ttf`, `Inter-SemiBold.ttf`, non modifiées | SIL OFL 1.1 (texte joint) | **Compatible GPL-3.0** (police livrée avec l'application) |
| **Thème Raye Linux (`18a7a98`, prévu au lot 1)** | Composants QML + tokens (`techoraye`), icônes (`techoraye`, hors `style/`) | Composants : `GPL-3.0-or-later` ; icônes : `CC BY-SA 4.0` (compatible vers GPL-3.0) | **Compatible GPL-3.0** (non encore intégré au lot 0) |

## 2. Obligations LGPLv3 / GPLv3 pour Google Play et point ouvert App Store

- **Google Play (Android)** :
  - Les bibliothèques Qt sont livrées dynamiquement (`.so`) et **non modifiées**, issues des archives officielles `download.qt.io` (`6.12.1`).
  - Fournir dans l'application (écran « Licences ») : les mentions de droits d'auteur, le texte complet de la **GPL-3.0** et de la **LGPL-3.0**, les attributions des bibliothèques tierces, et l'adresse publique du code source correspondant (notre dépôt + les sources officielles Qt `https://download.qt.io/official_releases/qt/6.12/6.12.1/`).
  - Sous **GPL-3.0** (application complète Android) comme sous **LGPL-3.0** (bibliothèques Qt liées dynamiquement), Google Play autorise la distribution tant que l'utilisateur obtient le code source correspondant (ou une offre écrite valable 3 ans) et que les utilisateurs peuvent reconstruire et réinstaller une version modifiée sur Android (APK / sideloading permis sur Android).
  - Concernant **Raye Linux** (lot 1) : ne jamais inclure le nom « Raye » de manière visible comme marque de l'application ni le logo œil ; indiquer dans « Licences » : « Interface basée sur le thème de Raye Linux, modifié », lien vers `https://github.com/Raye-Linux/theme`, texte GPL-3.0, auteur et mention CC BY-SA 4.0 pour les icônes reprises.
- **Point ouvert pour l'App Store d'Apple (iOS / iPhone, sans conclure)** :
  - L'App Store d'Apple impose des conditions de distribution (chiffrement DRM FairPlay, limites de redistribution et de reliaison dynamique sur iOS) qui entrent en tension documentée avec la **GPL-3.0** (clause anti-tivoïsation / interdiction de restrictions supplémentaires) et avec l'exigence de reliaison de la **LGPL-3.0** en cas d'édition de liens statique.
  - Ce point reste ouvert pour la décision ultérieure concernant iPhone (choix de licence avec l'auteur du thème Raye ou réécriture/reprise des couleurs seules, et lien dynamique vs licence Qt).

## 3. Modules Qt 6.12.1 (lus dans les fichiers SPDX des archives officielles)

| Module Qt | Version | Licence SPDX lue dans le paquet | Source | Verdict |
|---|---|---|---|---|
| `Qt6::Core` (qtbase) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtbase-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::Network` (qtbase) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtbase-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::Gui` (qtbase) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtbase-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::OpenGL` (qtbase) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtbase-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::Qml` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QmlModels` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QmlWorkerScript` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QmlMeta` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::Quick` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QuickLayouts` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QuickTemplates2` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QuickControls2Basic` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QuickControls2BasicStyleImpl` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QuickControls2Impl` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QuickControls2` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::QuickShapes` (qtdeclarative) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtdeclarative-6.12.1.spdx` | **Compatible GPL-3.0** |
| `Qt6::Svg` (qtsvg) | `6.12.1` | `LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only` | `sbom/qtsvg-6.12.1.spdx` | **Compatible GPL-3.0** |
| `libc++_shared.so` (Android NDK LLVM) | `30.0.16248370` | `Apache-2.0 WITH LLVM-exception` | `ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64/NOTICE` | **Compatible GPL-3.0** |

> Note (écart à signaler au § 3.4) : dans les binaires officiels non modifiés de Qt `6.12.1`, `libQt6Qml_arm64-v8a.so` et `libQt6Quick_arm64-v8a.so` déclarent `DT_NEEDED: libQt6Network_arm64-v8a.so` (et `libQt6OpenGL_arm64-v8a.so`). Notre code ne lie jamais `Qt6::Network` et ne charge aucun QML par réseau, mais la bibliothèque partagée `libQt6Network` est tirée transitivement par `libQt6Qml` officiel non modifié. Aucun module interdit sous GPLv3 seul (`QtMqtt`, `QtGraphs`, `QtQuick3D`, `QtVirtualKeyboard`, `QtLottie`, `QtQuickTimeline`, `QtNetworkAuth`, `QtCanvasPainter`, `QtHttpServer`, `QtGrpc`, `QtCoap`) n'est inclus.

## 4. Liste exhaustive des 106 dépendances Maven/AndroidX résolues (`releaseRuntimeClasspath`)

| Artefact | Version | Licence lue | Preuve dans le paquet | Verdict |
|---|---|---|---|---|
| `androidx.activity:activity` | `1.8.0` | Apache-2.0 | `activity-1.8.0.pom` | **Compatible GPL-3.0** |
| `androidx.annotation:annotation` | `1.8.1` | Apache-2.0 | `annotation-1.8.1.pom` | **Compatible GPL-3.0** |
| `androidx.annotation:annotation-experimental` | `1.4.1` | Apache-2.0 | `annotation-experimental-1.4.1.pom` | **Compatible GPL-3.0** |
| `androidx.annotation:annotation-jvm` | `1.8.1` | Apache-2.0 | `annotation-jvm-1.8.1.pom` | **Compatible GPL-3.0** |
| `androidx.appcompat:appcompat` | `1.7.0` | Apache-2.0 | `appcompat-1.7.0.pom` | **Compatible GPL-3.0** |
| `androidx.appcompat:appcompat-resources` | `1.7.0` | Apache-2.0 | `appcompat-resources-1.7.0.pom` | **Compatible GPL-3.0** |
| `androidx.appfunctions:appfunctions` | `1.0.0` | Apache-2.0 | `appfunctions-1.0.0.pom + META-INF/androidx/appfunctions/appfunctions/LICENSE.txt` | **Compatible GPL-3.0** |
| `androidx.appsearch:appsearch` | `1.1.0` | Apache-2.0 | `appsearch-1.1.0.pom + META-INF/androidx/appsearch/appsearch/LICENSE.txt` | **Compatible GPL-3.0** |
| `androidx.appsearch:appsearch-platform-storage` | `1.1.0` | Apache-2.0 | `appsearch-platform-storage-1.1.0.pom + META-INF/androidx/appsearch/appsearch-platform-storage/LICENSE.txt` | **Compatible GPL-3.0** |
| `androidx.arch.core:core-common` | `2.2.0` | Apache-2.0 | `core-common-2.2.0.pom` | **Compatible GPL-3.0** |
| `androidx.arch.core:core-runtime` | `2.2.0` | Apache-2.0 | `core-runtime-2.2.0.pom` | **Compatible GPL-3.0** |
| `androidx.biometric:biometric` | `1.1.0` | Apache-2.0 | `biometric-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.cardview:cardview` | `1.0.0` | Apache-2.0 | `cardview-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.collection:collection` | `1.4.2` | Apache-2.0 | `collection-1.4.2.pom` | **Compatible GPL-3.0** |
| `androidx.collection:collection-jvm` | `1.4.2` | Apache-2.0 | `collection-jvm-1.4.2.pom` | **Compatible GPL-3.0** |
| `androidx.concurrent:concurrent-futures` | `1.1.0` | Apache-2.0 | `concurrent-futures-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.concurrent:concurrent-futures-ktx` | `1.1.0` | Apache-2.0 | `concurrent-futures-ktx-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.constraintlayout:constraintlayout` | `2.0.1` | Apache-2.0 | `constraintlayout-2.0.1.pom` | **Compatible GPL-3.0** |
| `androidx.constraintlayout:constraintlayout-solver` | `2.0.1` | Apache-2.0 | `constraintlayout-solver-2.0.1.pom` | **Compatible GPL-3.0** |
| `androidx.coordinatorlayout:coordinatorlayout` | `1.1.0` | Apache-2.0 | `coordinatorlayout-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.core:core` | `1.15.0` | Apache-2.0 | `core-1.15.0.pom + META-INF/androidx/core/core/LICENSE.txt` | **Compatible GPL-3.0** |
| `androidx.core:core-ktx` | `1.15.0` | Apache-2.0 | `core-ktx-1.15.0.pom + META-INF/androidx/core/core-ktx/LICENSE.txt` | **Compatible GPL-3.0** |
| `androidx.cursoradapter:cursoradapter` | `1.0.0` | Apache-2.0 | `cursoradapter-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.customview:customview` | `1.1.0` | Apache-2.0 | `customview-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.documentfile:documentfile` | `1.0.0` | Apache-2.0 | `documentfile-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.drawerlayout:drawerlayout` | `1.1.1` | Apache-2.0 | `drawerlayout-1.1.1.pom` | **Compatible GPL-3.0** |
| `androidx.dynamicanimation:dynamicanimation` | `1.0.0` | Apache-2.0 | `dynamicanimation-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.emoji2:emoji2` | `1.3.0` | Apache-2.0 | `emoji2-1.3.0.pom` | **Compatible GPL-3.0** |
| `androidx.emoji2:emoji2-views-helper` | `1.3.0` | Apache-2.0 | `emoji2-views-helper-1.3.0.pom` | **Compatible GPL-3.0** |
| `androidx.fragment:fragment` | `1.5.4` | Apache-2.0 | `fragment-1.5.4.pom` | **Compatible GPL-3.0** |
| `androidx.interpolator:interpolator` | `1.0.0` | Apache-2.0 | `interpolator-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.legacy:legacy-support-core-utils` | `1.0.0` | Apache-2.0 | `legacy-support-core-utils-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-common` | `2.8.7` | Apache-2.0 | `lifecycle-common-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-common-jvm` | `2.8.7` | Apache-2.0 | `lifecycle-common-jvm-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-livedata` | `2.8.7` | Apache-2.0 | `lifecycle-livedata-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-livedata-core` | `2.8.7` | Apache-2.0 | `lifecycle-livedata-core-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-livedata-core-ktx` | `2.8.7` | Apache-2.0 | `lifecycle-livedata-core-ktx-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-process` | `2.8.7` | Apache-2.0 | `lifecycle-process-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-runtime` | `2.8.7` | Apache-2.0 | `lifecycle-runtime-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-runtime-android` | `2.8.7` | Apache-2.0 | `lifecycle-runtime-android-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-runtime-ktx` | `2.8.7` | Apache-2.0 | `lifecycle-runtime-ktx-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-runtime-ktx-android` | `2.8.7` | Apache-2.0 | `lifecycle-runtime-ktx-android-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-service` | `2.8.7` | Apache-2.0 | `lifecycle-service-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-viewmodel` | `2.8.7` | Apache-2.0 | `lifecycle-viewmodel-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-viewmodel-android` | `2.8.7` | Apache-2.0 | `lifecycle-viewmodel-android-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.lifecycle:lifecycle-viewmodel-savedstate` | `2.8.7` | Apache-2.0 | `lifecycle-viewmodel-savedstate-2.8.7.pom` | **Compatible GPL-3.0** |
| `androidx.loader:loader` | `1.0.0` | Apache-2.0 | `loader-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.localbroadcastmanager:localbroadcastmanager` | `1.0.0` | Apache-2.0 | `localbroadcastmanager-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.print:print` | `1.0.0` | Apache-2.0 | `print-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.profileinstaller:profileinstaller` | `1.3.1` | Apache-2.0 | `profileinstaller-1.3.1.pom` | **Compatible GPL-3.0** |
| `androidx.recyclerview:recyclerview` | `1.1.0` | Apache-2.0 | `recyclerview-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.resourceinspection:resourceinspection-annotation` | `1.0.1` | Apache-2.0 | `resourceinspection-annotation-1.0.1.pom` | **Compatible GPL-3.0** |
| `androidx.room:room-common` | `2.6.1` | Apache-2.0 | `room-common-2.6.1.pom` | **Compatible GPL-3.0** |
| `androidx.room:room-ktx` | `2.6.1` | Apache-2.0 | `room-ktx-2.6.1.pom` | **Compatible GPL-3.0** |
| `androidx.room:room-runtime` | `2.6.1` | Apache-2.0 | `room-runtime-2.6.1.pom` | **Compatible GPL-3.0** |
| `androidx.savedstate:savedstate` | `1.2.1` | Apache-2.0 | `savedstate-1.2.1.pom` | **Compatible GPL-3.0** |
| `androidx.sqlite:sqlite` | `2.4.0` | Apache-2.0 | `sqlite-2.4.0.pom` | **Compatible GPL-3.0** |
| `androidx.sqlite:sqlite-framework` | `2.4.0` | Apache-2.0 | `sqlite-framework-2.4.0.pom` | **Compatible GPL-3.0** |
| `androidx.startup:startup-runtime` | `1.1.1` | Apache-2.0 | `startup-runtime-1.1.1.pom` | **Compatible GPL-3.0** |
| `androidx.tracing:tracing` | `1.2.0` | Apache-2.0 | `tracing-1.2.0.pom` | **Compatible GPL-3.0** |
| `androidx.tracing:tracing-ktx` | `1.2.0` | Apache-2.0 | `tracing-ktx-1.2.0.pom` | **Compatible GPL-3.0** |
| `androidx.transition:transition` | `1.5.0` | Apache-2.0 | `transition-1.5.0.pom` | **Compatible GPL-3.0** |
| `androidx.vectordrawable:vectordrawable` | `1.1.0` | Apache-2.0 | `vectordrawable-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.vectordrawable:vectordrawable-animated` | `1.1.0` | Apache-2.0 | `vectordrawable-animated-1.1.0.pom` | **Compatible GPL-3.0** |
| `androidx.versionedparcelable:versionedparcelable` | `1.1.1` | Apache-2.0 | `versionedparcelable-1.1.1.pom` | **Compatible GPL-3.0** |
| `androidx.viewpager:viewpager` | `1.0.0` | Apache-2.0 | `viewpager-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.viewpager2:viewpager2` | `1.0.0` | Apache-2.0 | `viewpager2-1.0.0.pom` | **Compatible GPL-3.0** |
| `androidx.work:work-runtime` | `2.10.0` | Apache-2.0 | `work-runtime-2.10.0.pom + META-INF/androidx/work/work-runtime/LICENSE.txt` | **Compatible GPL-3.0** |
| `androidx.work:work-runtime-ktx` | `2.10.0` | Apache-2.0 | `work-runtime-ktx-2.10.0.pom + META-INF/androidx/work/work-runtime-ktx/LICENSE.txt` | **Compatible GPL-3.0** |
| `com.google.android.material:material` | `1.12.0` | Apache-2.0 | `material-1.12.0.pom` | **Compatible GPL-3.0** |
| `com.google.auto.service:auto-service-annotations` | `1.0-rc6` | Apache-2.0 | `auto-service-annotations-1.0-rc6.pom` | **Compatible GPL-3.0** |
| `com.google.code.findbugs:jsr305` | `3.0.2` | Apache-2.0 | `jsr305-3.0.2.pom` | **Compatible GPL-3.0** |
| `com.google.dagger:dagger` | `2.27` | Apache-2.0 | `dagger-2.27.pom` | **Compatible GPL-3.0** |
| `com.google.errorprone:error_prone_annotations` | `2.30.0` | Apache-2.0 | `error_prone_annotations-2.30.0.pom` | **Compatible GPL-3.0** |
| `com.google.guava:failureaccess` | `1.0.1` | Apache-2.0 | `failureaccess-1.0.1.pom` | **Compatible GPL-3.0** |
| `com.google.guava:guava` | `32.0.1-android` | Apache-2.0 | `guava-32.0.1-android.pom` | **Compatible GPL-3.0** |
| `com.google.guava:listenablefuture` | `9999.0-empty-to-avoid-conflict-with-guava` | Apache-2.0 | `listenablefuture-9999.0-empty-to-avoid-conflict-with-guava.pom` | **Compatible GPL-3.0** |
| `com.google.j2objc:j2objc-annotations` | `2.8` | Apache-2.0 | `j2objc-annotations-2.8.pom` | **Compatible GPL-3.0** |
| `com.hivemq:hivemq-mqtt-client` | `1.3.3` | Apache-2.0 | `hivemq-mqtt-client-1.3.3.pom` | **Compatible GPL-3.0** |
| `io.github.zxing-cpp:android` | `3.1.1` | Apache-2.0 | `android-3.1.1.pom` | **Compatible GPL-3.0** |
| `io.netty:netty-buffer` | `4.1.99.Final` | Apache-2.0 | `netty-buffer-4.1.99.Final.pom` | **Compatible GPL-3.0** |
| `io.netty:netty-codec` | `4.1.99.Final` | Apache-2.0 | `netty-codec-4.1.99.Final.pom` | **Compatible GPL-3.0** |
| `io.netty:netty-common` | `4.1.99.Final` | Apache-2.0 | `netty-common-4.1.99.Final.pom` | **Compatible GPL-3.0** |
| `io.netty:netty-handler` | `4.1.99.Final` | Apache-2.0 | `netty-handler-4.1.99.Final.pom` | **Compatible GPL-3.0** |
| `io.netty:netty-resolver` | `4.1.99.Final` | Apache-2.0 | `netty-resolver-4.1.99.Final.pom` | **Compatible GPL-3.0** |
| `io.netty:netty-transport` | `4.1.99.Final` | Apache-2.0 | `netty-transport-4.1.99.Final.pom` | **Compatible GPL-3.0** |
| `io.netty:netty-transport-native-unix-common` | `4.1.99.Final` | Apache-2.0 | `netty-transport-native-unix-common-4.1.99.Final.pom` | **Compatible GPL-3.0** |
| `io.reactivex.rxjava2:rxjava` | `2.2.21` | Apache-2.0 | `rxjava-2.2.21.pom` | **Compatible GPL-3.0** |
| `javax.inject:javax.inject` | `1` | Apache-2.0 | `javax.inject-1.pom` | **Compatible GPL-3.0** |
| `org.bouncycastle:bcprov-jdk18on` | `1.87` | MIT (Bouncy Castle Licence) | `bcprov-jdk18on-1.87.pom + META-INF/LICENSE.md` | **Compatible GPL-3.0** |
| `org.bouncycastle:bctls-jdk18on` | `1.87` | MIT (Bouncy Castle Licence) | `bctls-jdk18on-1.87.pom + META-INF/LICENSE.md` | **Compatible GPL-3.0** |
| `org.bouncycastle:bcutil-jdk18on` | `1.87` | MIT (Bouncy Castle Licence) | `bcutil-jdk18on-1.87.pom + META-INF/LICENSE.md` | **Compatible GPL-3.0** |
| `org.checkerframework:checker-qual` | `3.33.0` | MIT | `checker-qual-3.33.0.pom + META-INF/LICENSE.txt` | **Compatible GPL-3.0** |
| `org.jctools:jctools-core` | `2.1.2` | Apache-2.0 | `jctools-core-2.1.2.pom` | **Compatible GPL-3.0** |
| `org.jetbrains:annotations` | `23.0.0` | Apache-2.0 | `annotations-23.0.0.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlin:kotlin-bom` | `1.8.22` | Apache-2.0 | `kotlin-bom-1.8.22.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlin:kotlin-stdlib` | `2.2.20` | Apache-2.0 | `kotlin-stdlib-2.2.20.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlin:kotlin-stdlib-jdk7` | `1.8.22` | Apache-2.0 | `kotlin-stdlib-jdk7-1.8.22.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlin:kotlin-stdlib-jdk8` | `1.8.22` | Apache-2.0 | `kotlin-stdlib-jdk8-1.8.22.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlinx:kotlinx-coroutines-android` | `1.9.0` | Apache-2.0 | `kotlinx-coroutines-android-1.9.0.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlinx:kotlinx-coroutines-bom` | `1.9.0` | Apache-2.0 | `kotlinx-coroutines-bom-1.9.0.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlinx:kotlinx-coroutines-core` | `1.9.0` | Apache-2.0 | `kotlinx-coroutines-core-1.9.0.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm` | `1.9.0` | Apache-2.0 | `kotlinx-coroutines-core-jvm-1.9.0.pom` | **Compatible GPL-3.0** |
| `org.jetbrains.kotlinx:kotlinx-coroutines-guava` | `1.9.0` | Apache-2.0 | `kotlinx-coroutines-guava-1.9.0.pom` | **Compatible GPL-3.0** |
| `org.jspecify:jspecify` | `1.0.0` | Apache-2.0 | `jspecify-1.0.0.pom` | **Compatible GPL-3.0** |
| `org.reactivestreams:reactive-streams` | `1.0.4` | MIT-0 | `reactive-streams-1.0.4.pom` | **Compatible GPL-3.0** |

