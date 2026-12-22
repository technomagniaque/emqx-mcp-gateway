# Préparation Google Play & Connected Apps — AgentBus (brouillon, E5 + E6)

> **Statut** : brouillon préparé le 2026-12-22, aucune publication ni téléversement effectué (validation explicite de l'éditeur obligatoire).

## 1. Positionnement produit
- **Public / appareils visés** : **tout appareil Android compatible Gemini Intelligence** (détection dynamique à l'exécution d'Android 16+ AppFunctions, d'AICore / Gemini Nano `Feature.FUNCTION_CALLING`, de la biométrie forte et du niveau matériel Keystore/StrongBox — aucune liste figée de modèles).
- **Architecture fédérée multi-zones et multi-organisations** :
  - Modèle unique de zone du propriétaire reçu à l'inscription ; les autres zones sont jointes via la passerelle fédérée de l'organisation, dont la configuration signée régit les droits.
  - Multi-passerelles redondantes joignables par **WAN sans VPN et/ou VPN**, toujours en TLS 1.3 hybride post-quantique (`X25519MLKEM768`), mTLS et double pile IPv4 + IPv6.
  - Table de droits par couple de zones en **refus par défaut**, accord bilatéral (et conjoint si zone partagée), ancres d'AC par organisation révocables, trace de chemin anti-boucle et conservation de la signature d'origine.

## 2. Exigences Google Play & Connected Apps vérifiées

| Élément | État actuel dans le dépôt | Reste à décider / faire (lot 4e / publication + accord éditeur) |
|---|---|---|
| `targetSdk` | **`36`** (`build.gradle.kts`) | Conforme aux exigences Play actuelles |
| `compileSdk` / AGP pour `androidx.appfunctions:1.0.0` | `compileSdk = 36`, `AGP = 8.9.1` ; façade prête dans `AdaptateurAppFunctions.kt` | **Vérifié le 2026-12-22** (`appfunctions-1.0.0.aar` → `aar-metadata.properties`) : `androidx.appfunctions:1.0.0` exige **`minCompileSdk = 37`** et **`minAndroidGradlePluginVersion = 9.1.0`**. Migration `android/Dockerfile` + Gradle 9 / AGP 9.1 / KSP planifiée au lot 4e |
| Permissions (`AndroidManifest.xml`) | Minimales (6 permissions, aucune localisation ni caméra, `allowBackup="false"`, `usesCleartextTraffic="false"`) | Conforme |
| Politique de confidentialité | Brouillon prêt dans `android/docs/POLITIQUE-CONFIDENTIALITE.md` (FR + EN) | Relecture par l'éditeur + hébergement à une URL HTTPS publique avant soumission |
| Signature AAB (`bundleRelease`) | `build.gradle.kts` lit `AGENTBUS_RELEASE_SIGNING_*_FILE` (fichiers montés hors Git, 0 secret en env) | Générer/stocker la clé d'envoi chiffrée GPG hors dépôt + ajouter l'empreinte Play App Signing côté passerelle/AC |
| Icône 512×512 px & visuels fiche Play | Non créés | À fournir avant création de la piste de test fermée |
| Candidature Connected Apps Platform | Non soumise | Nécessite compte développeur Google Play + piste de test + 3 capacités + 3 exemples ci-dessous |

## 3. Capacités et exemples de demandes (dossier Connected Apps)

### Capacités déclarées (liste fermée, `CatalogueOutilsFerme`)
1. **État des agents et des zones fédérées** (`lister_agents`, `lister_zones`) — lecture seule, sans biométrie.
2. **Lecture de boîte de réception et supervision en lecture seule** (`lire_messages`, `lire_supervision` restreint à `*.get`) — lecture seule, signale explicitement les traversées inter-zones.
3. **Questions aux agents et préparation d'ordres biométriques** (`interroger_agent` en donnée, `preparer_ordre_biometrique` exigeant systématiquement `BiometricPrompt` + plan + seconde empreinte).

### Exemples de demandes utilisateur
1. « Quel est le statut de ma zone et des agents en ligne ? »
2. « Lis les derniers messages reçus et indique ceux qui viennent d'une autre zone. »
3. « Prépare un ordre pour `controleur@coord.example` afin de vérifier l'état des sauvegardes (confirmation biométrique dans AgentBus). »

## 4. Points ouverts à trancher avant publication
1. **Migration toolchain (lot 4e)** : passage de `android/Dockerfile` à `compileSdk = 37` + `AGP 9.1.0` + KSP pour activer la génération KSP de `androidx.appfunctions:1.0.0`.
2. **Politique matérielle multi-Android** : StrongBox d'abord, repli TEE matériel accepté localement (jamais logiciel), avec niveau transmis à l'inscription pour décision de la zone.
3. **Protocole d'inscription et fédération** : branchement réseau du protocole d'inscription et des enveloppes signées (lots 4b / 4d).
