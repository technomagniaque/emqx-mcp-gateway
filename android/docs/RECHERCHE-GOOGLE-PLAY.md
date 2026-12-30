# Recherche Google Play — Compte personnel (Canada) et distribution produit

Date de consultation : **2026-12-22**.  
Périmètre : application Android neutre (`ca.technomagniaque.agentbus`), `minSdk = 35`, `targetSdk = 36` dans [`android/app/build.gradle.kts`](../app/build.gradle.kts).  
Méthode : recherches Web sur la documentation officielle Google Play Console, Android Developers et Google for Developers. Aucun compte Google n'a été ouvert ni créé. Les points non trouvés publiquement dans les pages officielles consultées sont explicitement marqués **`non trouvé`**.

---

## Partie I — Création d'un compte développeur Google Play PERSONNEL au Canada (a–e)

### a) Étapes de création, frais, pièces d'identité, vérification et délai

1. Créer ou utiliser un compte Google dédié à la gestion de la Play Console et activer la validation en deux étapes (2SV).  
   - Source : [Get started with Play Console](https://support.google.com/googleplay/android-developer/answer/11346986) (consultée le 2026-12-22).
2. Choisir le type de compte **Personnel (Individual / Personal)** lors de l'inscription sur Google Play Console.  
   - Source : [Choose a developer account type](https://support.google.com/googleplay/android-developer/answer/9859455) (consultée le 2026-12-22).
3. Renseigner le profil développeur et le profil de paiements Google associé : **nom légal complet**, **adresse postale réelle** au Canada (les boîtes postales ne sont pas acceptées pour un compte personnel), **adresse courriel** de contact et **numéro de téléphone** vérifiés par code.  
   - Sources : [Verify your Play Console developer account](https://support.google.com/googleplay/android-developer/answer/13628312), [Get started with Play Console](https://support.google.com/googleplay/android-developer/answer/11346986) (consultées le 2026-12-22).
4. Payer les **frais d'inscription uniques de 25 USD**.  
   - Source : [Get started with Play Console](https://support.google.com/googleplay/android-developer/answer/11346986) (consultée le 2026-12-22).
5. **Vérification d'identité et d'appareil** :
   - Téléverser une pièce d'identité gouvernementale avec photo en cours de validité au Canada (passeport, permis de conduire ou carte d'identité gouvernementale — le nom et l'adresse doivent correspondre exactement au profil).
   - Un justificatif de domicile peut aussi être demandé si l'adresse n'est pas corroborée automatiquement.
   - Depuis les nouvelles exigences de compte personnel, l'inscription demande également de vérifier l'accès à un **appareil Android physique** via l'application mobile Play Console (vérification d'appareil) lors du processus d'accès à la production / validation du compte selon le flux en place : détail exact de l'étape d'appareil dans la fiche canadienne au 2026-12-22 **`non trouvé`** dans le détail écran par écran sans compte ouvert.
   - Source générale vérification identité : [Verify your Play Console developer account](https://support.google.com/googleplay/android-developer/answer/13628312) (consultée le 2026-12-22).
6. **Délai habituel de validation d'identité** : délai exact garanti au Canada **`non trouvé`** dans les pages publiques consultées (généralement quelques jours ouvrables ; si des documents complémentaires sont demandés, cela prolonge).

---

### b) Ce qui devient PUBLIC sur la fiche Play Store (gratuite vs payante) et nom de développeur

- **Nom public vs nom légal** : le **nom de développeur public** affiché sur Google Play peut être choisi dans Play Console (`Account details`), mais pour un compte personnel les règles d'affichage public et de transparence évoluent vers l'affichage de l'identité vérifiée et des coordonnées de contact selon le statut commercial.  
  - Sources : [Verify your Play Console developer account](https://support.google.com/googleplay/android-developer/answer/13628312), [Account details / Play Console Help](https://support.google.com/googleplay/android-developer/answer/9859455) (consultées le 2026-12-22).
- **Application GRATUITE sans monétisation (statut non-commerçant / *non-trader*)** :
  - Sont affichés sur la fiche publique : **nom légal ou nom du profil développeur**, **pays** (Canada, sans adresse civique complète publiée dans le cas non-commerçant gratuit) et **adresse courriel de contact** (le courriel de support public de la fiche).
- **Application PAYANTE, avec achats intégrés, abonnements ou publicités (ou statut *trader*)** :
  - L'**adresse physique complète** (qui est l'adresse personnelle de domicile sur un compte personnel, les boîtes postales étant refusées) et le **numéro de téléphone** vérifié deviennent **publics** sur la fiche Google Play afin de satisfaire aux obligations de transparence commerciale.
  - Sources : [Verify your Play Console developer account](https://support.google.com/googleplay/android-developer/answer/13628312) (consultée le 2026-12-22).

---

### c) Règle de test avant la production (compte personnel récent) et piste interne

- **Règle obligatoire pour tout compte personnel créé après le 13 novembre 2023** :
  - Avant de pouvoir demander l'accès à la **production**, il faut exécuter un **test fermé** (*closed testing*) avec **au moins 12 testeurs inscrits de façon continue pendant au moins 14 jours consécutifs**.
  - Source : [App testing requirements for new personal developer accounts](https://support.google.com/googleplay/android-developer/answer/14151465) (consultée le 2026-12-22).
- **Piste de test interne (*internal testing*)** :
  - Utilisable **dès que le compte développeur est vérifié et actif**, sans attendre les 14 jours ni les 12 testeurs (jusqu'à 100 testeurs par liste de courriels, déploiement quasi immédiat pour les versions suivantes ; le tout premier envoi d'une application neuve peut subir un contrôle technique initial).
  - Selon l'aide Google Play vérifiée le **2026-12-30**, le **formulaire de sécurité des données** (*Data safety*) n'est pas exigé tant que l'application reste uniquement sur la piste interne, mais la déclaration d'une permission restreinte ou d'un service au premier plan peut tout de même bloquer les changements.
  - La piste de test interne permet donc au développeur d'installer et de tester l'application via Play dès l'ouverture vérifiée du compte, mais **ne remplace pas** la piste de **test fermé** (12 testeurs × 14 jours) requise pour débloquer la production.
  - Sources : [Set up an open, closed, or internal test](https://support.google.com/googleplay/android-developer/answer/9845334), [App testing requirements for new personal developer accounts](https://support.google.com/googleplay/android-developer/answer/14151465), [Provide information for Google Play's Data safety section](https://support.google.com/googleplay/android-developer/answer/10787469), [Permissions policy](https://support.google.com/googleplay/android-developer/answer/9214102) (consultées les 2026-12-22 et 2026-12-30).

---

### d) Passage ultérieur à un compte d'organisation ou transfert d'application

- **Conversion directe du même compte personnel en organisation** : le changement en place dépend des vérifications du profil de paiements et peut ne pas être proposé directement une fois le compte vérifié comme personnel (Google recommande généralement de créer un compte d'organisation distinct vérifié avec D-U-N-S, puis de transférer les applications). Détail exact du bouton « conversion en place » au Canada **`non trouvé`**.
- **Transfert d'une application vers un autre compte développeur (ex. compte d'organisation)** : **oui, c'est possible**, sous conditions documentées :
  - Les deux comptes doivent être en règle (vérifiés et actifs).
  - Il faut connaître l'ID de transaction du paiement d'inscription des comptes et l'application doit être publiée (ou avoir au moins un AAB/APK envoyé selon les règles courantes — vérifier avant transfert si la piste interne suffit ou s'il faut une version publiée).
  - Si l'application utilise des services liés (Google Play App Signing reste géré par Google ; certaines API, Firebase, Play Games Services ou achats/abonnements nécessitent des étapes préalables).
  - Le transfert s'effectue via le formulaire / flux officiel de transfert de Play Console.
  - Sources : [Transfer apps to a different developer account](https://support.google.com/googleplay/android-developer/answer/6230247), [Transferring ownership of a Play Console developer account](https://support.google.com/googleplay/android-developer/answer/14959144) (consultées le 2026-12-22).

---

### e) Limites d'un compte personnel pour une app réseau d'organisation ou Connected Apps

1. **Test fermé bloquant avant la production** : 12 testeurs inscrits × 14 jours consécutifs obligatoire avant toute publication publique (exempté pour un compte d'organisation avec numéro D-U-N-S).  
   - Source : [App testing requirements for new personal developer accounts](https://support.google.com/googleplay/android-developer/answer/14151465) (consultée le 2026-12-22).
2. **Catégories réservées aux comptes d'organisation** : Google Play réserve certains types d'applications ou permissions sensibles aux comptes d'organisation vérifiés (finance, santé/médical, services gouvernementaux, ou utilisation de `VpnService`). Notre application AgentBus n'utilise pas `VpnService`, n'est ni bancaire, ni médicale, ni gouvernementale : elle ne tombe pas sous ces interdictions explicites.  
   - Source : [Choose a developer account type](https://support.google.com/googleplay/android-developer/answer/9859455) (consultée le 2026-12-22).
3. **Gestion d'équipe et marque** : un compte personnel affiche une identité de personne physique plutôt qu'une personne morale/entreprise, et n'a pas vocation à représenter une organisation tierce.
4. **Programme Connected Apps** : voir la question 6 de la Partie II ci-dessous (les conditions d'administration dans Google Connected Console mentionnent explicitement un « organization's account owner or administrator » lors du premier accès, ce qui crée un **risque d'inéligibilité ou de blocage administratif** avec un compte personnel).

---

## Partie II — Réponses aux 6 questions du cahier (`lot 4c`)

### 1. Appareils « Gemini Intelligence » : critères officiels, ciblage sur Google Play et pertinence de `minSdk = 35`

- **Critère Google Play nommé exactement « Gemini Intelligence »** : **`non trouvé`** en tant que drapeau matériel `<uses-feature>` ou filtre système dans le Play Console Device Catalog. Dans la communication produit Google (Pixel / Android), « Gemini Intelligence » désigne l'ensemble des capacités IA système intégrées sur les appareils compatibles, reposant techniquement sur **AICore** + **Gemini Nano** et/ou les API **AppFunctions**.
  - Sources : [Gemini Nano | Android Developers](https://developer.android.com/ai/gemini-nano), [Build agentic workflows with Gemini Nano](https://developer.android.com/ai/agentic-workflows), [Overview of AppFunctions](https://developer.android.com/ai/appfunctions) (consultées le 2026-12-22).
- **Critères officiels des composants IA embarqués (AICore / Gemini Nano / AppFunctions)** :
  - **ML Kit GenAI (Prompt / Agent APIs sur Gemini Nano via AICore)** : la bibliothèque exige **`minSdk = 26`** pour compiler l'application, mais le service système **AICore** et les modèles **Gemini Nano** ne fonctionnent que sur **Android 14 (API 34) ou supérieur** sur une liste restreinte d'appareils matériels compatibles (NPU / RAM suffisante, notamment Pixel 8 Pro / 9 / 10+ et partenaires OEM listés).
  - **Jetpack `androidx.appfunctions` / API plateforme AppFunctions** : les API système `android.app.appfunctions` sont introduites dans **Android 16 (API 36)** (`@RequiresApi(36)`).
  - Sources : [Gemini Nano | Android Developers](https://developer.android.com/ai/gemini-nano), [Overview of AppFunctions](https://developer.android.com/ai/appfunctions) (consultées le 2026-12-22).
- **Moyen de cibler ces appareils sur Google Play** :
  - Google ne fournit **pas** de balise manifeste `<uses-feature>` dédiée « Gemini Intelligence » pour filtrer automatiquement sur Play Store.
  - Les recommandations officielles d'Android Developers demandent de **vérifier la disponibilité à l'exécution** via les API du SDK (statut de fonctionnalité AICore / Gemini Nano / téléchargement du modèle à la demande) avec dégradation gracieuse.
  - Si on veut restreindre la diffusion Play Store à certains modèles précis uniquement (ex. gammes Pixel / appareils certifiés AICore), le seul mécanisme Play Console existant est l'exclusion/sélection manuelle d'appareils dans le **Device Catalog** (*Release > Reach and devices > Device catalog*), ce qui est lourd et doit être maintenu manuellement à chaque nouveau modèle.
  - Sources : [View and restrict your app's compatible devices (Device catalog)](https://support.google.com/googleplay/android-developer/answer/7353403), [Build agentic workflows with Gemini Nano](https://developer.android.com/ai/agentic-workflows) (consultées le 2026-12-22).
- **Notre `minSdk = 35` (Android 15) convient-il ?**
  - **Oui pour restreindre aux appareils récents**, et cela reste cohérent avec **AICore** (qui demande >= API 34) et avec StrongBox / Android Keystore récents.
  - **Limite importante** : si l'application dépend des API système natives `android.app.appfunctions` (introduites en **Android 16 / API 36**), ces API ne seront actives que sur API 36+ (ou nécessiteront des gardes `@RequiresApi(36)` / repli sur API 35, ou de passer `minSdk = 36` si on ne vise qu'Android 16+). Par ailleurs, `minSdk = 35` n'exclut pas les téléphones Android 15 d'entrée/milieu de gamme sans AICore/Gemini Nano, et exclut les Pixel sous Android 14 qui ne seraient pas mis à jour vers 15+.
  - Sources : [Overview of AppFunctions](https://developer.android.com/ai/appfunctions), [Gemini Nano | Android Developers](https://developer.android.com/ai/gemini-nano) (consultées le 2026-12-22).

---

### 2. `targetSdk` exigé aujourd'hui (2026-12-22) et prochaine échéance

- **Exigé aujourd'hui (`2026-12-22`) pour toute nouvelle application et toute mise à jour** : **Android 16 (API level 36)** minimum (échéance entrée en vigueur le **31 août 2026**, fenêtre d'extension close le **1er novembre 2026**).
  - Notre configuration actuelle dans [`android/app/build.gradle.kts`](../app/build.gradle.kts) définit **`compileSdk = 37`** (requis par `androidx.appfunctions:appfunctions:1.0.0`) et **`targetSdk = 36`** : elle est conforme aux exigences Google Play actuelles.
- **Maintien de visibilité des applications existantes** : les applications existantes doivent cibler au moins **Android 15 (API level 35)** pour rester installables par les nouveaux utilisateurs sur les versions récentes d'Android.
- **Prochaine échéance** : d'après la cadence annuelle officielle de Google Play (cibler dans l'année suivant la dernière version majeure), l'exigence de passage à **Android 17 (API level 37)** pour les nouvelles applications et mises à jour est attendue autour du **31 août 2027** (date exacte 2027 non encore figée au centième près dans la fiche d'aide Play consultée, calendrier officiel annuel fin août).
- Sources : [Target API level requirements for Google Play apps](https://support.google.com/googleplay/android-developer/answer/11926878) (consultée le 2026-12-22).

---

### 3. Application neuve signée par Play App Signing : empreinte vue par Android Key Attestation et possibilité de changement

- **Quelle clé signe l'APK réellement installé sur le téléphone ?**
  - Avec **Play App Signing** (obligatoire pour les nouvelles applications publiées en `.aab`), la clé locale du développeur est uniquement la **clé d'upload** (*Upload key certificate*). Google Play retire cette signature et **re-signe** les APK distribués aux utilisateurs avec l'**App signing key** gérée par Google.
  - Dans **Android Key Attestation**, l'extension ASN.1 `AttestationApplicationId` (`signature_digests`) contient le **condensat SHA-256 du certificat de signature de l'APK présent sur l'appareil** — donc **le SHA-256 de l'App signing key certificate de Google Play**, et **non** celui de la clé d'upload locale.
  - Sources : [Use Play App Signing](https://support.google.com/googleplay/android-developer/answer/9842756), [Verify hardware-backed key pairs with Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation) (consultées le 2026-12-22).
- **Comment connaître cette empreinte SHA-256 ?**
  - Dans Google Play Console, après création de l'application et activation de Play App Signing : **Release > Setup > App integrity** (ou *Play App Signing* / *App signing* selon la vue Console) -> section **App signing key certificate** -> champ **SHA-256 certificate fingerprint**.
  - On peut la connaître **dès que la clé générée par Google a été initialisée pour l'application** dans *App integrity* (y compris avant la mise en production, lors de la configuration / du premier envoi en test interne).
  - Source : [Use Play App Signing](https://support.google.com/googleplay/android-developer/answer/9842756) (consultée le 2026-12-22).
- **Cette empreinte peut-elle changer ?**
  - **En usage normal : non**, elle reste stable d'une version à l'autre (même si l'on réinitialise l'*upload key*).
  - **Exception : oui, en cas de mise à niveau de clé (*App signing key upgrade*)** demandée dans Play Console (compromission, transfert, migration algorithmique — limitée en principe à une fois par an). Après un *key upgrade*, les **nouvelles installations** et les appareils sous **Android 13+ (API 33+)** reçoivent la **nouvelle empreinte SHA-256** (tandis que les anciens appareils peuvent garder la continuité de l'ancienne clé).
  - **Conséquence directe pour notre passerelle / CA** : lors d'un premier déploiement, il faut relever le SHA-256 de l'**App signing key certificate** dans Play Console (pas la clé d'upload) pour la vérification d'attestation côté passerelle, et prévoir la possibilité d'ajouter une seconde empreinte autorisée en cas de *key upgrade* futur.
  - Sources : [Use Play App Signing](https://support.google.com/googleplay/android-developer/answer/9842756) (consultée le 2026-12-22).

---

### 4. Formulaire de sécurité des données (*Data safety*) et service au premier plan (`remoteMessaging`)

- **Déclaration de service au premier plan (*Foreground service permissions*) dans Play Console** :
  - Notre manifeste ([`AndroidManifest.xml`](../app/src/main/AndroidManifest.xml)) déclare `FOREGROUND_SERVICE` et `FOREGROUND_SERVICE_REMOTE_MESSAGING` pour [`BusService`](../app/src/main/java/ca/technomagniaque/agentbus/mqtt/BusService.kt) (`android:foregroundServiceType="remoteMessaging"`).
  - Pour cibler Android 14+ (ici `targetSdk = 36`), Play Console (*App content > Foreground service permissions*) impose de déclarer chaque type utilisé et de fournir :
    1. une description claire de la fonctionnalité déclenchant le service ;
    2. l'impact utilisateur si la tâche est différée ou interrompue par le système ;
    3. un **lien vidéo** (ex. YouTube non répertorié) démontrant dans l'application réelle le parcours utilisateur qui active le service et la notification persistante visible.
  - **Point de vigilance critique à vérifier avant la piste fermée** : la documentation Google Play précise que le type `remoteMessaging` est destiné au transfert de messages texte vers un autre appareil pour assurer la continuité d'une tâche de messagerie. Or notre service maintient une session MQTT persistante pour recevoir des messages/ordres du bus — un usage qui s'en approche sans y correspondre exactement, d'où un **risque de refus en révision Play**. Il faudra préparer une description précise, le choix du cas d'usage et le lien vidéo avant la piste fermée (sinon, envisager FCM + réveil court ou un type autorisé).
  - Sources : [Understanding foreground service and full-screen intent requirements](https://support.google.com/googleplay/android-developer/answer/14188267), [Foreground service permissions](https://support.google.com/googleplay/android-developer/answer/13392821), [Foreground service types](https://developer.android.com/develop/background-work/services/fgs/service-types) (consultées les 2026-12-22 et 2026-12-30).
- **Formulaire de sécurité des données (*Data safety*)** :
  - **Obligatoire** même si aucune donnée n'est collectée vers un serveur du développeur (il faut soumettre le formulaire et une URL de **politique de confidentialité**).
  - Ce qui doit être déclaré exactement en cohérence avec notre architecture produit neutre :
    - **Chiffrement en transit** : oui (TLS 1.3 / mTLS sur les connexions passerelle).
    - **Collecte / partage vers les serveurs du développeur** : si l'application AgentBus ne transmet **aucune** donnée à un serveur contrôlé par l'éditeur, et se connecte uniquement à la passerelle de la zone choisie par l'utilisateur final (données hébergées chez l'organisation utilisatrice, pas chez le développeur), il faut analyser attentivement la définition officielle « Collecte » / « Partage » (notamment pour les identifiants techniques ou journaux envoyés à des tiers / SDK, et le transfert de messages utilisateur via `remoteMessaging`).
    - Aucun SDK publicitaire/analytique tiers n'est inclus dans [`android/app/build.gradle.kts`](../app/build.gradle.kts) (seulement bibliothèques réseau/crypto locales) : aucun SDK tiers à déclarer en collecte.
  - Source : [Provide information for Google Play's Data safety section](https://support.google.com/googleplay/android-developer/answer/10787469) (consultée le 2026-12-22).

---

### 5. Ce qui devient définitif au premier envoi sur Google Play Console

Dès le **premier envoi** d'un `.aab` (ou `.apk`) dans une fiche d'application Google Play Console — **y compris en piste de test interne** sans publication en production :

1. **L'identifiant de paquet (`applicationId` / `packageName`)** : `ca.technomagniaque.agentbus` devient **définitif et irréversible** pour cette fiche d'application. Pour changer d'`applicationId`, il faut créer une toute nouvelle application dans Play Console et dépublier l'ancienne.  
   - Sources : [Create and set up your app](https://support.google.com/googleplay/android-developer/answer/9859567) (consultée le 2026-12-22).
2. **L'inscription à Play App Signing et la clé de signature d'application (*App signing key*)** : une fois l'application inscrite / générée avec Play App Signing, le retrait du programme Play App Signing est **impossible** (les clés ne sont pas retirées des serveurs Google ; seule une opération contrôlée de *key upgrade* reste possible ultérieurement).  
   - Source : [Use Play App Signing](https://support.google.com/googleplay/android-developer/answer/9842756) (consultée le 2026-12-22).
3. **À distinguer (modifiables ensuite)** : le nom public de l'application sur la fiche (*App name*), les descriptions, captures d'écran, `versionCode`/`versionName` (uniquement croissants pour `versionCode`), et les listes de testeurs restent modifiables. (Pour `minSdk` : on peut l'abaisser ou l'augmenter entre versions tant que la cohérence des `versionCode` multi-APK est respectée ; le changement de pays/monnaie de prix de base d'une app gratuite vers payante a aussi des contraintes : si elle est créée gratuite, elle ne peut pas devenir payante plus tard — détail exact de la règle gratuit->payant à re-vérifier au moment de créer la fiche si une monétisation était envisagée un jour).

---

### 6. Connected Apps : un compte personnel est-il admis, et que peut faire l'app avec Gemini sans être admise ?

- **Un compte personnel est-il admis dans Connected Apps ?**
  - **Statut dans les conditions publiques consultées : `non trouvé` (ambigu / orienté organisation)**.
  - Dans la documentation publique du portail *Connected Apps Platform* (`developers.google.com/connected-apps`), il est indiqué que lors du premier accès dans **Google Connected Console**, **« an organization's account owner or administrator must review and accept the Connected Apps Terms of Service »** avant que des membres puissent créer ou configurer des applications connectées, et que l'inscription demande l'accès au *Connected Apps Platform developer preview* relié à une application Google Play.
  - Le texte intégral des **Connected Apps Terms of Service** (conditions juridiques exactes affichées dans la console authentifiée lors de l'inscription) n'a **pas** été trouvé en libre accès sans connexion : impossible donc de confirmer si un compte Google Play **personnel** est formellement accepté ou refusé par le contrat Preview.
  - Sources : [Connected Apps Platform](https://developers.google.com/connected-apps), [Connected Apps Platform Policies](https://developers.google.com/connected-apps/policies) (consultées le 2026-12-22).
- **Que peut faire notre application avec Gemini sans être admise dans Connected Apps ?**
  1. **En sens inverse (l'application AgentBus appelle Gemini localement)** :
     - Utiliser **Gemini Nano via AICore / ML Kit GenAI** (`genai-prompt`, `genai-agent` avec `AppFunctionTools` internes à l'application) fonctionne **entièrement en local dans l'application**, sans admission au programme Connected Apps : AgentBus peut ainsi exposer **ses propres outils internes** (ici notre catalogue fermé d'outils AgentBus) à un agent Gemini Nano embarqué dans l'application elle-même, sur appareil compatible.
     - Sources : [Gemini Nano | Android Developers](https://developer.android.com/ai/gemini-nano), [Build agentic workflows with Gemini Nano](https://developer.android.com/ai/agentic-workflows) (consultées le 2026-12-22).
  2. **Sans Connected Apps, côté assistant système Gemini global** :
     - L'application ne sera **pas enregistrée / découverte publiquement dans les surfaces Google (app Gemini / Recherche Google)** via le registre **Connected Apps / Android MCP** pour que l'utilisateur appelle AgentBus directement depuis l'interface système Gemini en production sans passer par l'application ou des tests développeur locaux (*AppFunctions Testing Agent* / préversion).
     - Sources : [Overview of AppFunctions](https://developer.android.com/ai/appfunctions), [Connected Apps Platform](https://developers.google.com/connected-apps) (consultées le 2026-12-22).

---

## Partie III — Chaîne de compilation AppFunctions retenue au lot 4e (2026-12-23)

Écart par rapport à l'état précédent (`compileSdk = 36`, AGP `8.9.1`, Gradle `8.11.1`) :

- **`compileSdk = 37`** (`platforms;android-37.0`, `build-tools;36.0.0`), **`minSdk = 35` et `targetSdk = 36` inchangés** : `targetSdk = 36` reste conforme aux exigences Google Play actuelles (question 2 ci-dessus) et `minSdk = 35` préserve la compatibilité sans AppFunctions sur Android 15 ; seul `compileSdk` est monté à `37` parce que l'AAR stable `androidx.appfunctions:appfunctions:1.0.0` déclare `minCompileSdk=37` et `minAndroidGradlePluginVersion=9.1.0` dans son `aar-metadata.properties`.
- **Android Gradle Plugin `9.1.1`** (série 9.1 exigée >= `9.1.0`), **Gradle `9.3.1`** (version minimale officielle pour AGP 9.1) et **KSP `2.3.6`** (`com.google.devtools.ksp`) avec Kotlin intégré d'AGP 9.1.
- **`androidx.appfunctions:appfunctions:1.0.0` et `androidx.appfunctions:appfunctions-compiler:1.0.0`** (sortis en version stable le 2026-11-18) : l'artefact alpha `appfunctions-service` n'existe plus en `1.0.0` (retiré à partir d'`alpha10` en juillet 2026 et fusionné dans `androidx.appfunctions:appfunctions` via `@AppFunctionServiceEntryPoint` / `AppFunctionService` / `@AppFunctionDeclaration`).
- Sources consultées le **2026-12-23** :
  - [Jetpack AppFunctions releases (1.0.0)](https://developer.android.com/jetpack/androidx/releases/appfunctions#1.0.0) (et métadonnées Maven `dl.google.com/dl/android/maven2/androidx/appfunctions/appfunctions/1.0.0/appfunctions-1.0.0.pom`)
  - [Android Gradle plugin 9.1 release notes](https://developer.android.com/build/releases/gradle-plugin)
  - [KSP Gradle Plugin Portal (`com.google.devtools.ksp`)](https://plugins.gradle.org/plugin/com.google.devtools.ksp)

---

## Partie IV — Vérification des développeurs Android hors Google Play (ajout du 2026-12-30)

- **Déploiement mondial annoncé pour 2027** (dès janvier 2027 selon la presse spécialisée ; date spécifique pour le Canada **`non trouvé`** dans la documentation officielle consultée).
- **Effet sur l'installation directe (APK hors Play Store)** : un APK signé par un développeur non vérifié deviendrait plus difficile à installer hors de Google Play (délai supplémentaire de 24 h annoncé).
- **Conséquence** : un essai privé immédiat sur un téléphone de test n'est pas concerné, mais les installations ultérieures hors Play Store pourraient l'être une fois la mesure déployée.
- Sources : [Android developer verification](https://developer.android.com/developer-verification), [Android sideloading rules / developer verification global timeline (presse)](https://androidauthority.com/android-sideloading-rules-developer-verification-global-3737188) (consultées le 2026-12-30).
