# Mesures et vérifications — Lot 0 (interface Qt Quick for Android)

## 1. Chaîne de compilation (aucun changement au projet principal)

| Élément | Projet Android principal (`android/`) | AAR Qt isolé (`android/qt-aar/`) |
|---|---|---|
| JDK | **OpenJDK 17** (inchangé) | OpenJDK 21 (conteneur Docker dédié) |
| Gradle | **9.3.1** (inchangé) | 9.5.1 (wrapper Qt 6.12.1, SHA-256 vérifié) |
| AGP | **9.1.1** (inchangé) | 9.2.1 (modèle Qt 6.12.1) |
| Qt officiel | Consomme l'AAR (`essaiQtImplementation`) | **Qt 6.12.1** (`download.qt.io`, 10 archives `.7z` SHA-256 épinglés, sans compte Qt) |
| NDK | — | **30.0.16248370** |
| `verification-metadata.xml` | **Actif, inchangé, non désactivé** | — |

## 2. Taille de l'APK avant / après (critère d'arrêt : +60 Mo)

| Artefact | ABI | Taille exacte | Taille (Mio / Mo) | Écart vs référence | Verdict |
|---|---|---|---|---|---|
| `app-release-unsigned.apk` (avant Qt) | universel (4 ABI zxing-cpp) | `33 176 751` octets | `31,64 Mio` (`33,18 Mo`) | référence | — |
| `app-essai-baseline.apk` (avant Qt, signé) | universel (4 ABI zxing-cpp) | `33 184 963` octets | `31,65 Mio` (`33,18 Mo`) | référence signée | — |
| Estimation `arm64-v8a` seul avant Qt | `arm64-v8a` seul (sans les 3 autres ABI stockés : `4 896 508` octets) | `~28 280 243` octets | `~26,97 Mio` (`~28,28 Mo`) | référence `arm64` | — |
| `agentbus-qt-arm64-v8a.aar` (AAR Qt seul) | `arm64-v8a` | `~15 Mio` (compressé) | `~15 Mio` | — | — |
| **`app-essaiQt.apk` (après Qt, signé)** | **`arm64-v8a` uniquement** | **`69 323 425` octets** | **`66,11 Mio` (`69,32 Mo`)** | **+36,15 Mo** (vs universel) / **+41,04 Mo** (vs `arm64` seul) | **PASS** (< +60 Mo) |
| `app-essaiQt.apk` (émulateur uniquement) | `x86_64` uniquement | `68 621 499` octets | `65,44 Mio` (`68,62 Mo`) | émulateur seul | **PASS** |

> Note : avec `minSdk = 35` et l'alignement 16 Ko, les `.so` sont empaquetés sans compression (`STORED`) dans l'APK pour permettre le chargement direct par `mmap()`.

## 3. Alignement 16 Ko et contrôle de sécurité de l'APK `arm64-v8a`

- `zipalign -c -P 16 4 app-essaiQt-arm64-v8a.apk` : **Verification successful**.
- `zipalign -c -P 16 4 app-essaiQt-x86_64.apk` : **Verification successful**.
- `readelf -lW` sur les **38 fichiers `.so`** de `app-essaiQt-arm64-v8a.apk` : **38/38 alignés sur `0x4000` (16 Ko), 0 non aligné**.
- Greffons de débogage QML (`qmldbg` / `qmltooling`) dans l'AAR et dans l'APK : **0** (`qt_import_plugins(... EXCLUDE_BY_TYPE qmltooling tls networkinformation)` + filtre `packaging.jniLibs.excludes` en défense en profondeur).
- Permissions fusionnées (`aapt2 dump permissions`) : **strictement identiques à `release`** (`WRITE_EXTERNAL_STORAGE` et `READ_EXTERNAL_STORAGE` retirées par `tools:node="remove"`).
- Identifiant et cohabitation : `ca.technomagniaque.agentbus.essaiqt` (« AgentBus Qt »), vérifié installable côte à côte avec `ca.technomagniaque.agentbus.essai`.

<details>
<summary>Liste complète des 38 bibliothèques natives de <code>app-essaiQt-arm64-v8a.apk</code></summary>

| Bibliothèque (`lib/arm64-v8a/`) | Taille (octets) | Alignement `LOAD` |
|---|---:|---|
| `libagentbus_qt_essai_arm64-v8a.so` | 144832 | `0x4000` |
| `libc++_shared.so` | 1423696 | `0x4000` |
| `libplugins_iconengines_qsvgicon_arm64-v8a.so` | 51096 | `0x4000` |
| `libplugins_imageformats_qgif_arm64-v8a.so` | 25088 | `0x4000` |
| `libplugins_imageformats_qico_arm64-v8a.so` | 30560 | `0x4000` |
| `libplugins_imageformats_qjpeg_arm64-v8a.so` | 377008 | `0x4000` |
| `libplugins_imageformats_qsvg_arm64-v8a.so` | 23392 | `0x4000` |
| `libplugins_platforms_qoffscreen_arm64-v8a.so` | 100472 | `0x4000` |
| `libplugins_platforms_qtforandroid_arm64-v8a.so` | 716312 | `0x4000` |
| `libqml_QtQml_Models_modelsplugin_arm64-v8a.so` | 10856 | `0x4000` |
| `libqml_QtQml_qmlplugin_arm64-v8a.so` | 10904 | `0x4000` |
| `libqml_QtQml_WorkerScript_workerscriptplugin_arm64-v8a.so` | 10920 | `0x4000` |
| `libqml_QtQuick_Controls_Basic_impl_qtquickcontrols2basicstyleimplplugin_arm64-v8a.so` | 11048 | `0x4000` |
| `libqml_QtQuick_Controls_Basic_qtquickcontrols2basicstyleplugin_arm64-v8a.so` | 12224 | `0x4000` |
| `libqml_QtQuick_Controls_impl_qtquickcontrols2implplugin_arm64-v8a.so` | 11128 | `0x4000` |
| `libqml_QtQuick_Layouts_qquicklayoutsplugin_arm64-v8a.so` | 10904 | `0x4000` |
| `libqml_QtQuick_qtquick2plugin_arm64-v8a.so` | 11232 | `0x4000` |
| `libqml_QtQuick_Shapes_qmlshapesplugin_arm64-v8a.so` | 11312 | `0x4000` |
| `libqml_QtQuick_Templates_qtquicktemplates2plugin_arm64-v8a.so` | 11824 | `0x4000` |
| `libqml_QtQuick_Window_quickwindowplugin_arm64-v8a.so` | 12400 | `0x4000` |
| `libQt6Core_arm64-v8a.so` | 6370960 | `0x4000` |
| `libQt6Gui_arm64-v8a.so` | 8128640 | `0x4000` |
| `libQt6Network_arm64-v8a.so` | 1812440 | `0x4000` |
| `libQt6OpenGL_arm64-v8a.so` | 508752 | `0x4000` |
| `libQt6Qml_arm64-v8a.so` | 5521352 | `0x4000` |
| `libQt6QmlMeta_arm64-v8a.so` | 169504 | `0x4000` |
| `libQt6QmlModels_arm64-v8a.so` | 1132048 | `0x4000` |
| `libQt6QmlWorkerScript_arm64-v8a.so` | 78264 | `0x4000` |
| `libQt6Quick_arm64-v8a.so` | 7220824 | `0x4000` |
| `libQt6QuickControls2_arm64-v8a.so` | 87896 | `0x4000` |
| `libQt6QuickControls2Basic_arm64-v8a.so` | 2213496 | `0x4000` |
| `libQt6QuickControls2BasicStyleImpl_arm64-v8a.so` | 92032 | `0x4000` |
| `libQt6QuickControls2Impl_arm64-v8a.so` | 366080 | `0x4000` |
| `libQt6QuickLayouts_arm64-v8a.so` | 318040 | `0x4000` |
| `libQt6QuickShapes_arm64-v8a.so` | 354376 | `0x4000` |
| `libQt6QuickTemplates2_arm64-v8a.so` | 2508864 | `0x4000` |
| `libQt6Svg_arm64-v8a.so` | 599760 | `0x4000` |
| `libzxingcpp_android.so` | 1746848 | `0x4000` |

</details>

## 4. Mesures sur émulateur Android 16 (API 36, `x86_64`, 1080×2400, 420 dpi)

Installations effectuées avec `adb install -r -g` pour éviter l'interception par la boîte de demande de permission système au premier lancement.

### Ouverture à froid (5 mesures, critère d'arrêt : +2 000 ms)

| Essai | Avant Qt (`essai`, `TotalTime`) | Après Qt (`essaiQt`, `TotalTime`) | Après Qt (`essaiQt`, jusqu'à `QtQmlStatus.READY`) |
|---|---:|---:|---:|
| #1 | 1241 ms | 1234 ms | 2082 ms |
| #2 | 1678 ms | 1144 ms | 2075 ms |
| #3 | 859 ms | 645 ms | 1127 ms |
| #4 | 746 ms | 550 ms | 964 ms |
| #5 | 663 ms | 452 ms | 887 ms |
| **Médiane** | **859 ms** | **645 ms (-214 ms)** | **1127 ms (+268 ms)** |
| **Moyenne** | **1037 ms** | **805 ms (-232 ms)** | **1427 ms (+390 ms)** |

**Verdict critère d'arrêt ouverture à froid** : **PASS** (+268 ms médiane / +390 ms moyenne jusqu'à QML prêt, largement sous +2 000 ms).

### Mémoire (`dumpsys meminfo`, après ouverture)

| Variante | `TOTAL PSS` | `TOTAL RSS` | `TOTAL SWAP PSS` |
|---|---:|---:|---:|
| Avant Qt (`essai`) | `33 927 Ko` (~33,1 Mio) | `160 488 Ko` (~156,7 Mio) | `35 Ko` |
| Après Qt (`essaiQt`, QML prêt) | `76 596 Ko` (~74,8 Mio) | `205 144 Ko` (~200,3 Mio) | `35 Ko` |
| **Écart** | **+42 669 Ko (+41,7 Mio)** | **+44 656 Ko (+43,6 Mio)** | `0 Ko` |

### Vérifications fonctionnelles sur émulateur Android 16

- **Aller-retour Kotlin ↔ QML** : nom d'application (`AgentBus Qt`) et valeur Kotlin (`Android API 36 (x86_64)`) affichés dans QML ; appui sur le bouton QML (`input tap 540 560`) reçu dans Kotlin (`Signal QML boutonAppuye reçu dans Kotlin (1)`) et affiché en retour dans QML et dans la barre native Kotlin.
- **Modes sombre et clair** : bascule vérifiée en direct (`cmd uimode night yes/no`), rendu net sans artefact sous `-gpu guest` (sous `-gpu swiftshader_indirect`, le pilote logiciel de l'émulateur tronque un triangle sur les rectangles OpenGL ES ; aucun défaut sous `-gpu guest`).
- **Bouton « Ancienne interface »** : ouvre `MainActivity` (`topResumedActivity=.../ca.technomagniaque.agentbus.ui.MainActivity`).

## 5. Essais unitaires JVM

- Avant modifications (`ef0015e`) : **247/247 réussis** (82 suites, 0 échec, 0 erreur, 0 sauté).
- Après lot 0 : **251/251 réussis** (247 existants + 4 nouveaux essais `EtatEssaiQtTest`, 83 suites, 0 échec, 0 erreur, 0 sauté).

## 6. Écarts constatés avec le cahier des charges

1. **§ 3.4 (« aucun module Qt Network »)** : dans les binaires officiels non modifiés de Qt `6.12.1`, `libQt6Qml_arm64-v8a.so` et `libQt6Quick_arm64-v8a.so` déclarent `DT_NEEDED: libQt6Network_arm64-v8a.so`. Notre code ne lie jamais `Qt6::Network`, ne charge aucun QML par réseau et exclut explicitement les greffons `qmltooling`, `tls` et `networkinformation`, mais la bibliothèque partagée `libQt6Network` reste embarquée par dépendance dynamique de `libQt6Qml` officiel non modifié. Retirer `libQt6Network` exigerait de recompiler Qt depuis les sources en désactivant `QT_FEATURE_qml_network`, ce qui irait à l'encontre du § 3.6 (bibliothèques Qt officielles non modifiées).
2. **§ 3.5 (`Qt6QuickShapes` / `Qt6OpenGL`)** : tirés transitivement par `Qt6::Quick` / `Qt6::QuickControls2` (licence vérifiée `LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only`, aucun module interdit sous GPLv3 seul).
3. **Mise à l'échelle DPI dans `QtQuickView`** : sous Android 16 (420 dpi), `QtQuickView` ne mettait pas automatiquement les coordonnées QML à l'échelle `dp` (`Screen.devicePixelRatio` à 1) ; résolu en transmettant `resources.displayMetrics.density` de Kotlin vers QML (`densiteAndroid`).
