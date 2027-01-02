# Mesures et vérifications — Lot 1 (interface Qt, bêta)

Code mesuré : `b7a22a1`. Émulateur Android 16 (API 36, `x86_64`, 1080×2400, 420 dpi, `-gpu guest`, sans réseau),
zone fictive, machine partagée avec d'autres travaux.

## Essais

| Suite | Résultat |
|---|---|
| Essais JVM | **295 réussis**, 0 échec, 0 erreur, 0 sauté (251 du lot 0 et 44 nouveaux) |
| Essais QML (Qt Quick Test, hors écran) | **30 réussis**, 0 échec, 0 sauté |

## Taille de l'APK (arrêt : +60 Mo)

| APK | Octets | Écart |
|---|---:|---:|
| `app-essai.apk` (sans Qt, 4 architectures) | 33 184 963 | référence |
| `app-essaiQt.apk` `arm64-v8a` | **69 107 925** | **+35,9 Mo** |

`zipalign -c -P 16 4` réussi, 32 bibliothèques sur 32 alignées sur 16 Ko, signature valide, aucun greffon
`qmldbg`, `tls` ou réseau, aucune bibliothèque QtTest.

## Ouverture à froid (arrêt : +2 000 ms)

Cinq ouvertures de chaque interface, dans le même APK.

| Interface | Mesure | Valeurs (ms) | Médiane |
|---|---|---|---:|
| Ancienne | `TotalTime` | 1827, 2037, 1923, 1731, 1689 | 1827 |
| Qt | `TotalTime` | 2223, 2084, 2279, 1490, 1597 | 2084 |
| Qt | jusqu'à `READY` | 3289, 3011, 3324, 2785, 2519 | **3011** |

Écart jusqu'à l'écran prêt : **+1 184 ms**. Les valeurs absolues ne se comparent pas à celles du lot 0 : la
machine était chargée. À refaire sur un vrai téléphone.

## Vu sur l'émulateur

| Point | Résultat |
|---|---|
| Rejoindre, Accueil, Messages, Réglages, en clair et en sombre | bon |
| Clavier virtuel : champ visible, frappe, Effacer, Entrée | bon |
| Clavier physique : lettres, Effacer, flèches, Entrée | bon ; touches mortes essayées en JVM seulement |
| Rotation, texte à 200 % | bon |
| Retour : clavier, conversation, Messages, Accueil, sortie | bon |
| Processus tué en arrière-plan avec un message commencé | conversation et texte retrouvés |
| Envoi sans connexion | refus affiché, texte gardé |
| `libQt6Quick` retirée de l'APK | ancienne interface ouverte, **après 20 s d'écran vide** |
| **Sortie par Retour, puis réouverture** | **plantage** (voir ci-dessous) |

## Plantage à la réouverture (code mesuré `b7a22a1`)

- **Comment le voir** : ouvrir l'application avec une zone, sortir par Retour, rouvrir. Le processus s'arrête
  (`SIGABRT`, « JNI DETECTED ERROR IN APPLICATION: java_class == null »). L'ouverture suivante fonctionne.
- **Cause dans Qt 6.12.1** : à la destruction de l'activité, `terminateQtNativeApplication()` libère la classe
  `m_qtActivityClass`. La fin de `startQtNativeApplication()` est confiée à `runOnAndroidMainThread()`, mais
  `QtNative.runAction()` la garde en attente, car l'application n'est plus visible. Elle s'exécute à la
  réouverture : `isQtApplication()` appelle alors `IsInstanceOf` avec une classe nulle.
- **Dans Qt 6.13** : `isQtApplication()` n'utilise plus cette classe (commit `76ba4fab5711`, non repris dans 6.12),
  mais l'étape retardée existe encore. Non essayé.
- **Contournement** (`dbf10e8`) : Retour depuis l'accueil garde l'activité en arrière-plan ; si Android la détruit quand
  même, l'ancienne interface s'ouvre (`VieQt`). Une seule activité peut utiliser Qt à la fois.

### Essais du contournement (code `dbf10e8`, même émulateur)

Essais JVM : 301 réussis, 0 échec, 0 sauté. APK arm64 : 69 107 925 octets, 32 bibliothèques sur 32 alignées à 16 Ko.
**0 plantage et 0 blocage** dans tous les cas ci-dessous.

| Essai | Résultat |
|---|---|
| Retour puis réouverture, 5 fois | même processus, écran Qt, service présent |
| « Ne pas conserver les activités », fermeture 5 s après l'ouverture | ancienne interface à la réouverture |
| Même option, fermeture à 0,3, 0,8 et 1,5 s (les deux premières avant la fin du démarrage de Qt) | ancienne interface |
| Deuxième activité Qt, ancienne interface ouverte depuis Réglages | ancienne interface ; la première activité Qt reste utilisable |
| Ordre des Retour, touche et geste | conversation, messages, accueil, arrière-plan ; aperçu du geste affiché |
| Message commencé : rotation, puis arrière-plan et réouverture | gardé |
| Message commencé, activité détruite par Android | **perdu** : l'ancienne interface ne le reprend pas |

Android 15 (autre branche du code pour Retour) : **non essayé** dans le lot 1 initial ; essayé après réunion ci-dessous.

## Réunion avec `feat/android-finitions`, allégement et accessibilité (2027-01-02)

Branche `feat/android-reunion` (fusion locale de `5d970e3` dans `d79fef5`), `VieQt` et B+C inchangés :

- **Essais** : **320/320 JVM** (97 suites, 0 échec, 0 sauté), **32/32 QML** (0 échec, 0 sauté), `lintRelease` **0 erreur** (118 Warning, 1 Hint), `bundleRelease` `13 324 804` octets.
- **Greffons Qt superflus retirés** (`qgif`, `qico`, `qjpeg`, `qoffscreen`, `qminimal`, `qsvgicon`) :
  - `app-essaiQt.apk` `arm64-v8a` : **68 484 821 octets** (-623 Ko), **27 `.so`** alignées 16 Ko (`zipalign -c -P 16 4` OK).
  - `app-essaiQt.apk` `x86_64` : **67 602 757 octets** (-721 Ko), **27 `.so`** alignées 16 Ko.
  - Rendu des icônes SVG vérifié net sans `qsvgicon` sur émulateurs Android 15 et 16 (clair et sombre).
- **Notifications et cohérence** : `BusService` et `RenouvellementWorker` ouvrent l'activité lanceur (`EssaiQtActivity` en `essaiQt`, `MainActivity` ailleurs ; ordres signés inchangés sur `MainActivity`) ; heures locales (A131, sans faux 1969 sur date invalide) et états liste d'agents (A132) unifiés via `HeureLocale` et `LogiqueInterface.etatListeAgents`.
- **Composants/icônes inutilisés signalés** : `Interrupteur.qml` (testé en QML) et `coche.svg` documentés dans `ORIGINE.md` et gardés sous contrôle dans `ThemeQmlTest`.
- **Accessibilité TalkBack — constat critique Qt 6.12.1** : les 4 écrans QML, `EcranLicences` et `BarreBas` exposent rôles et noms complets (32/32 QML + `ThemeQmlTest`), **mais sur Android 15 et 16, `uiautomator` voit 0 nœud texte/description dans `QtQuickView`**. Cause vérifiée dans `libs/Qt6Android.jar` : `QtActivityDelegate` (voie B) implémente `QtAccessibilityInterface`, alors que `QtEmbeddedDelegate` (voie A, `QtQuickView`) n'a aucune référence à `QtAccessibilityDelegate`.
- **Émulateurs Android 16 (API 36) et Android 15 (API 35)** (`x86_64`, KVM, `-gpu guest`, `-no-audio`, `--network=none`, **0 crash, 0 blocage**) :
  - Zone A + `READY` + clair/sombre (Essai 5), Retour + réouverture **5/5** même PID + `BusService` actif sur API 36 et **API 35** (Essai 6, branche `OnBackPressedCallback` vérifiée), deux activités Qt repliées sur `MainActivity` (Essai 9), rotation 0→1→0 + brouillon `brouillon123` conservé (Essai 11), arrière-plan + réouverture gardant `brouillon123` (Essai 12 B).
  - Restent à rejouer sur émulateur : interrupteur « Ne pas conserver les activités » (Essais 7 et 8, non trouvé par défilement auto dans Paramètres), geste Retour latéral avec navigation gestuelle activée (Essai 10, barre 3 boutons restée active) et clic tiroir sur la notification.

## Non vérifié

Vrai téléphone, changement de densité à chaud, échange réel avec une passerelle, Essais 7/8/10-geste sur émulateur.
