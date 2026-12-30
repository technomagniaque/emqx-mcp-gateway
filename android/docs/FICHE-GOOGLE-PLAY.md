# Préparation Google Play & Connected Apps — AgentBus

> **Statut** : état à jour sur `feat/pixel-produit` ; aucune publication ni téléversement effectué sans validation explicite de l'éditeur.

## 1. Positionnement produit
- **Appareils visés** : tout appareil Android compatible (détection dynamique à l'exécution d'Android 16+ AppFunctions, d'AICore / Gemini Nano, de la biométrie forte et du niveau matériel Keystore / StrongBox — aucune liste figée de modèles).
- **Architecture fédérée multi-zones et multi-organisations** :
  - Modèle unique de zone du propriétaire reçu à l'inscription (`MaZone`) ; les échanges inter-zones transitent par la passerelle fédérée de l'organisation, dont les documents de droits signés arbitrent tout.
  - Passerelles redondantes joignables par **WAN sans VPN et/ou VPN**, en TLS 1.3 hybride post-quantique (`X25519MLKEM768`), mTLS et double pile IPv4 + IPv6.
  - Enveloppes signées d'origine, chemin anti-boucle vérifié à chaque saut, listes de révocations vérifiées localement et conservées sur disque.

## 2. Exigences Google Play & Connected Apps

| Élément | État actuel dans le dépôt | Reste avant publication |
|---|---|---|
| `targetSdk` / `compileSdk` | **`targetSdk = 36`**, **`compileSdk = 37`** (`app/build.gradle.kts`) | Conforme aux exigences Play et Android 16+ AppFunctions |
| Chaîne de construction | **Gradle `9.3.1`**, **AGP `9.1.1`**, **KSP `2.3.6`**, `androidx.appfunctions:1.0.0`, vérification SHA-256 (`Dockerfile`, `gradle/verification-metadata.xml`) | Maintenir les empreintes à jour |
| Permissions & extraction (`AndroidManifest.xml`) | Minimales (`INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_REMOTE_MESSAGING`, `POST_NOTIFICATIONS`, `USE_BIOMETRIC`, `RECEIVE_BOOT_COMPLETED`, `CAMERA` optionnelle sans `required` ; `allowBackup="false"`, `dataExtractionRules="@xml/data_extraction_rules"` excluant sauvegarde et transfert direct, `usesCleartextTraffic="false"`) | Justifier la permission optionnelle `CAMERA` (scan QR d'invitation intégré, sans envoi d'images) et `FOREGROUND_SERVICE_REMOTE_MESSAGING` |
| Façade AppFunctions | `AgentBusAppFunctionsEntryPoint` → service `AgentBusAppFunctionsService` généré par KSP, protégé par `BIND_APP_FUNCTION_SERVICE` et désactivé sous API < 36 | Vérifier sur vrai appareil Android 16+ avec Gemini |
| Icône de l'application & fiche Play | Icône adaptative provisoire (proposition 1) avec couche monochrome (`res/mipmap-anydpi-v26/ic_launcher*.xml`, mipmaps) | Retenir l'icône définitive parmi les propositions, finaliser le PNG 512×512 px et les captures avant piste fermée |
| Politique de confidentialité | Brouillon mis à jour dans `android/docs/POLITIQUE-CONFIDENTIALITE.md` (FR et EN, date et contact à compléter) | Compléter date et contact, relecture finale et hébergement HTTPS public |
| Formulaire de sécurité des données (*Data safety*) | Non rempli dans Play Console (aucune collecte vers l'éditeur ; trafic TLS 1.3 / mTLS ; échanges AppFunctions décrits dans la politique) | Facultatif en test interne ; **obligatoire avant la piste fermée et la production** |
| Déclaration service au premier plan (`remoteMessaging`) | Utilisé par `BusService` (`foregroundServiceType="remoteMessaging"`) pour la session MQTT persistante | Préparer la déclaration Play Console, la description d'impact utilisateur et une **vidéo de démonstration** avant la piste fermée ; **risque de refus en révision Play** (usage prévu pour le relais de messages entre appareils) |
| Construction & signature AAB (`bundleRelease`) | `build-docker.sh --sans-cle` construit l'AAB non signé sans clé ; `build.gradle.kts` lit `AGENTBUS_RELEASE_SIGNING_*_FILE` hors Git pour la signature d'envoi | Clé d'envoi chiffrée hors dépôt + Play App Signing ; relever le SHA-256 Play App Signing pour le service d'inscription |

## 3. Capacités et exemples de demandes (Connected Apps)

### Capacités déclarées (`CatalogueOutilsFerme` & `AgentBusAppFunctionsEntryPoint`)
1. **`listerZones`** (`lister_zones`) — lecture seule : résume la zone configurée, le groupe, les liens et la criticité.
2. **`lireMessages`** (`lire_messages`) — lecture seule : retourne les derniers messages reçus encadrés comme données passives non fiables (`estDonneePassive = true`), sans aucune empreinte ni confirmation de signature trompeuse.
3. **`interrogerAgent`** (`interroger_agent`) — envoi automatique depuis l'assistant **désactivé** sans appui humain dans l'application (décrit honnêtement dans `app_functions.xml`).
4. **`preparerOrdreBiometrique`** (`preparer_ordre_biometrique`) — n'exécute et ne signe jamais d'ordre : dépose une demande éphémère à jeton aléatoire, ouvre l'écran de vérification du texte complet et exige un appui explicite puis l'empreinte biométrique forte sur la clé d'ordres (vers le seul contrôleur ou sous-contrôleur du groupe).

### Exemples de demandes utilisateur
1. « Quelle est ma zone AgentBus et son niveau de criticité ? »
2. « Lis les derniers messages reçus dans AgentBus. »
3. « Prépare un ordre pour `controleur@serveur-a` afin de vérifier les sauvegardes (confirmation biométrique dans AgentBus). »
