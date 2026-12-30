# Politique de confidentialité — AgentBus (brouillon Google Play, bêta)

> **Statut** : brouillon mis à jour pour la bêta, à relire et valider par l'éditeur avant toute publication externe.

## Français

### 1. Objet de l'application
**AgentBus** est un client Android permettant de connecter un appareil Android compatible (y compris avec Gemini Intelligence / AICore et AppFunctions sous Android 16+) à une zone fédérée auto-hébergée par l'utilisateur ou son organisation.

### 2. Données collectées et destination
- **Aucune donnée n'est collectée par l'éditeur** (`technomagniaque`) : pas de serveur tiers d'analytique, pas de publicité, pas de télémétrie, pas de pistage.
- **Trafic réseau exclusivement vers les points d'accès configurés par l'utilisateur** : tous les échanges utilisent TLS 1.3 hybride post-quantique (`X25519MLKEM768`) et authentification mutuelle par certificats (mTLS), en double pile IPv4 + IPv6.
- **Cas particulier de l'assistant système Gemini (Connected Apps / AppFunctions, Android 16+)** : sur Android 16+, le service AppFunctions de l'application est activé par défaut (sans interrupteur interne à l'application ; son accès dépend des autorisations système de l'assistant Android/Gemini). Lorsque l'assistant système appelle les outils déclarés par l'application (`listerZones`, `lireMessages`, `interrogerAgent`, `preparerOrdreBiometrique`), non seulement les requêtes formulées à l'assistant, mais aussi les réponses retournées par ces outils — notamment le **contenu des messages reçus** lu par `lireMessages` et l'état de la zone retourné par `listerZones` — sont transmises aux services Google selon les conditions de Google. Aucun envoi automatique ni aucune signature d'ordre n'ont lieu depuis l'assistant sans un appui explicite et une validation humaine dans l'application. En mode **Gemini Nano local** (au premier plan sur l'appareil), aucun texte n'est transmis à Google.

### 3. Clés cryptographiques et secrets
- Les clés privées TLS et de signature d'ordres sont générées dans le matériel sécurisé de l'appareil (Android Keystore / StrongBox) et **ne quittent jamais l'appareil**.
- Les ordres d'action exigent systématiquement un appui explicite, la relecture complète du texte et une **authentification biométrique forte** (`BiometricPrompt`).
- Les codes d'inscription à usage unique (QR code ou saisie manuelle) ne sont ni persistés ni journalisés.
- Les images de la caméra utilisées pour scanner un QR code d'invitation sont analysées uniquement en mémoire vive sur l'appareil et ne sont jamais enregistrées ni transmises.
- La sauvegarde automatique Android (`android:allowBackup`) est désactivée (`false`).

### 4. Permissions demandées (principe du moindre privilège)
| Permission | Raison |
|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE` | Connexion mTLS double pile à la passerelle de zone configurée |
| `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_REMOTE_MESSAGING` | Maintien fiable de la session MQTT 5 persistante |
| `POST_NOTIFICATIONS` | Notification de service au premier plan et invitations à relire/signer un ordre |
| `USE_BIOMETRIC` | Signature matérielle des ordres par empreinte ou visage |
| `RECEIVE_BOOT_COMPLETED` | Relance du service de messagerie au redémarrage si une zone est jointe |
| `CAMERA` | Lecture locale des codes QR d'invitation dans l'application (aucune image enregistrée ou envoyée) |

Aucune permission de localisation, de contacts ou de microphone n'est demandée.

### 5. Stockage local, conservation et suppression
Sont conservés localement sur votre téléphone, dans le stockage privé de l'application (avec sauvegarde automatique Android désactivée, `android:allowBackup="false"`) :
- les données de configuration de votre zone et de confiance associée ;
- **les 200 derniers messages reçus** et les identifiants nécessaires à la détection des doublons (anti-rejeu) ;
- les listes de révocations signées reçues de votre passerelle (ainsi que d'éventuelles copies conservées à l'écart si un fichier local s'avérait illisible).

Vous pouvez effacer l'ensemble de ces messages reçus, réglages, révocations et clés à tout moment :
- depuis l'application via le bouton **« Quitter cette zone »** (ou « Effacer et recommencer » en cas de configuration illisible) ;
- dans les **réglages Android** de l'application (Stockage → Effacer les données) ;
- ou par la **désinstallation de l'application**.

---

## English (Google Play listing draft)

### 1. Overview
**AgentBus** connects compatible Android devices (including Android 16+ devices with Gemini Intelligence / AICore and Android AppFunctions) to a user-configured, self-hosted or federated zone gateway.

### 2. Data Collection & Sharing
- **No developer telemetry, ads, or analytics**: AgentBus does not transmit any data to the developer or third-party tracking servers.
- **User-configured destinations only**: Network traffic is sent exclusively to the mTLS TLS 1.3 post-quantum (`X25519MLKEM768`) endpoints configured by the user, over IPv4 and IPv6.
- **System Assistant Integration (Gemini Connected Apps / AppFunctions, Android 16+)**: On Android 16+, AgentBus's AppFunctions service is enabled by default (there is no in-app toggle; access is governed by Android/Gemini system settings). When the system assistant invokes AgentBus AppFunctions (`listerZones`, `lireMessages`, `interrogerAgent`, `preparerOrdreBiometrique`), both your prompts and the data returned by those tools — including the **contents of received messages** read via `lireMessages` and zone details from `listerZones` — are transmitted to Google services under Google's privacy policy. No message or signed order is ever sent automatically by the assistant without explicit user action inside the app. On-device **Gemini Nano** inference stays on the device.

### 3. Security, Camera & Biometrics
- Private keys are generated inside Android Keystore / StrongBox and are non-exportable.
- Privileged orders always require explicit user confirmation, full-text review, and strong biometric authentication (`BiometricPrompt`).
- Camera frames used to scan an enrollment QR code are processed solely in memory on the device and are never saved or transmitted.
- One-time enrollment codes are never logged or stored. Cloud backup (`allowBackup`) is disabled.

### 4. Permissions
`INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_REMOTE_MESSAGING`, `POST_NOTIFICATIONS`, `USE_BIOMETRIC`, `RECEIVE_BOOT_COMPLETED`, and `CAMERA` (local QR scanning only) are requested. No location, contacts, or microphone permissions are used.

### 5. Local Storage, Retention & Deletion
The following data remains stored locally on your device inside the app's private storage (with Android cloud backup disabled, `android:allowBackup="false"`):
- your joined zone configuration and trust store;
- **the last 200 received messages** (message text and metadata) along with anti-replay identifiers;
- signed revocation lists received from your gateway (and any local backup kept aside if a local file is unreadable).

You can delete all locally stored messages, configuration, revocation lists, and keys at any time by:
- using **« Quitter cette zone »** inside the app (or clearing unreadable state);
- clearing the app's **storage** in **Android** system settings; or
- **uninstalling** the application.
