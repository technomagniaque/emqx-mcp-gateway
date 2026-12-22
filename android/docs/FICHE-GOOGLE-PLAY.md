# Préparation Google Play & Connected Apps — AgentBus (brouillon, E5 + E6)

> **Statut** : brouillon préparé le 2026-12-22, aucune publication ni téléversement effectué (feu vert d'Étienne obligatoire).

## 1. Positionnement produit
- **Public / appareils visés** : **tout appareil Android compatible Gemini Intelligence** (détection dynamique à l'exécution d'Android 16+ AppFunctions, d'AICore / Gemini Nano `Feature.FUNCTION_CALLING`, de la biométrie forte et du niveau matériel Keystore/StrongBox — aucune liste figée de modèles).
- **Architecture fédérée multi-zones et multi-organisations** :
  - Zones extensibles par simple configuration JSON (ex. de départ : `apart-lab`, `ffjd`, `homelab` en gestion conjointe, `raye` en production critique gérée par un tiers ; toute nouvelle zone s'ajoute sans modifier de code).
  - Multi-passerelles redondantes joignables par **WAN sans VPN et/ou VPN**, toujours en TLS 1.3 hybride post-quantique (`X25519MLKEM768`), mTLS et double pile IPv4 + IPv6.
  - Table de droits par couple de zones en **refus par défaut**, accord bilatéral (et conjoint si zone partagée), ancres d'AC par organisation révocables, trace de chemin anti-boucle et conservation de la signature d'origine.

## 2. Exigences Google Play & Connected Apps vérifiées

| Élément | État actuel dans le dépôt | Reste à décider / faire (étape C + accord Étienne) |
|---|---|---|
| `targetSdk` | **`36`** (`build.gradle.kts`) | Conforme aux exigences Play actuelles |
| `compileSdk` / AGP pour `androidx.appfunctions:1.0.0` | `compileSdk = 36`, `AGP = 8.9.1` ; façade prête dans `AdaptateurAppFunctions.kt` | **Vérifié le 2026-12-22** (`appfunctions-1.0.0.aar` → `aar-metadata.properties`) : `androidx.appfunctions:1.0.0` exige **`minCompileSdk = 37`** et **`minAndroidGradlePluginVersion = 9.1.0`**. Migration `android/Dockerfile` + Gradle 9 / AGP 9.1 / KSP à planifier avec Étienne/Claude |
| Permissions (`AndroidManifest.xml`) | Minimales (6 permissions, aucune localisation ni caméra, `allowBackup="false"`, `usesCleartextTraffic="false"`) | Conforme |
| Politique de confidentialité | Brouillon prêt dans `android/docs/POLITIQUE-CONFIDENTIALITE.md` (FR + EN) | Relecture par Étienne + hébergement à une URL HTTPS publique avant soumission |
| Signature AAB (`bundleRelease`) | `build.gradle.kts` lit `AGENTBUS_RELEASE_SIGNING_*_FILE` (fichiers montés hors Git, 0 secret en env) | Générer/stocker la clé d'envoi chiffrée GPG dans `pve/cles/android/` + ajouter l'empreinte Play App Signing à l'épinglage des AC/services d'inscription |
| Icône 512×512 px & visuels fiche Play | Non créés | À fournir avant création de la piste de test fermée |
| Candidature Connected Apps Platform | Non soumise | Nécessite compte développeur Google Play + piste de test + 3 capacités + 3 exemples ci-dessous |

## 3. Capacités et exemples de demandes (dossier Connected Apps)

### Capacités déclarées (liste fermée, `CatalogueOutilsFerme`)
1. **État des agents et des zones fédérées** (`lister_agents`, `lister_zones`) — lecture seule, sans biométrie.
2. **Lecture de boîte de réception et supervision en lecture seule** (`lire_messages`, `lire_supervision` restreint à `*.get`) — lecture seule, signale explicitement les traversées inter-zones.
3. **Questions aux agents et préparation d'ordres biométriques** (`interroger_agent` en donnée, `preparer_ordre_biometrique` exigeant systématiquement `BiometricPrompt` + plan + seconde empreinte).

### Exemples de demandes utilisateur
1. « Liste les agents IA en ligne dans la zone `apart-lab`. »
2. « Lis les derniers messages reçus et indique ceux qui viennent d'une autre zone. »
3. « Prépare un ordre pour `claude@agy-cli` afin de vérifier l'état des sauvegardes (confirmation biométrique dans AgentBus). »

## 4. Points ouverts à trancher avec Étienne (étape C)
1. **Migration toolchain** : passage de `android/Dockerfile` à `compileSdk = 37` + `AGP 9.1.0` + KSP pour activer la génération KSP de `androidx.appfunctions:1.0.0`.
2. **Politique matérielle multi-Android** : conserver StrongBox strictement obligatoire sur tout appareil (`exigerStrongBox = true`, défaut actuel) ou autoriser un mode TEE matériel explicitement distingué dans l'attestation pour les appareils Android sans StrongBox.
3. **Protocole d'inscription et fédération** : emplacement des passerelles (VPS vs sur un site), protocole réseau de `ServiceInscription`, décision `ordres` (attestation seule vs CSR PKCS#10).
