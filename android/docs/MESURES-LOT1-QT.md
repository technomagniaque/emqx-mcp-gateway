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

Android 15 (autre branche du code pour Retour) : **non essayé**.

## Non vérifié

TalkBack, vrai téléphone, changement de densité à chaud, échange réel avec une passerelle.
