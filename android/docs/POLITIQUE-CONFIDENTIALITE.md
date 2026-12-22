# Politique de confidentialité — AgentBus (brouillon Google Play, E5)

> **Statut** : brouillon préparé le 2026-12-22, à relire et valider par l'éditeur avant toute publication externe.

## Français

### 1. Objet de l'application
**AgentBus** est un client Android permettant de connecter un appareil Android compatible (y compris avec Gemini Intelligence / AICore et AppFunctions) à un ou plusieurs brokers MQTT fédérés et auto-hébergés par l'utilisateur ou son organisation.

### 2. Données collectées et destination
- **Aucune donnée n'est collectée par l'éditeur** (`technomagniaque`) : pas de serveur tiers d'analytique, pas de publicité, pas de télémétrie, pas de pistage.
- **Trafic réseau exclusivement vers les points d'accès configurés par l'utilisateur** : tous les échanges utilisent TLS 1.3 hybride post-quantique (`X25519MLKEM768`) et authentification mutuelle par certificats (mTLS), en double pile IPv4 + IPv6.
- **Cas particulier de l'assistant système Gemini (Connected Apps / AppFunctions)** : si l'utilisateur choisit d'activer l'intégration avec l'assistant Gemini du système, les requêtes formulées à l'assistant système transitent par les services Google conformément aux conditions Google avant d'invoquer les outils en lecture seule exposés par l'application. En mode **Gemini Nano local** (au premier plan sur l'appareil), aucun texte n'est transmis à Google.

### 3. Clés cryptographiques et secrets
- Les clés privées TLS et de signature d'ordres sont générées dans le matériel sécurisé de l'appareil (Android Keystore / StrongBox) et **ne quittent jamais l'appareil**.
- Les ordres d'action exigent systématiquement une **authentification biométrique forte** (`BiometricPrompt`) affichant le destinataire, la zone cible et le texte exact.
- Les codes d'inscription à usage unique (QR code) ne sont ni persistés ni journalisés.
- La sauvegarde automatique Android (`android:allowBackup`) est désactivée (`false`).

### 4. Permissions demandées (principe du moindre privilège)
| Permission | Raison |
|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE` | Connexion mTLS double pile au(x) broker(s) configuré(s) |
| `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_REMOTE_MESSAGING` | Maintien fiable de la session MQTT 5 persistante |
| `POST_NOTIFICATIONS` | Notification de service au premier plan et alertes d'ordres/messages |
| `USE_BIOMETRIC` | Signature matérielle des ordres critiques par empreinte ou visage |

Aucune permission de localisation, de contacts, de microphone ou de caméra n'est demandée.

### 5. Contact et suppression
Toutes les données de configuration restent stockées localement sur l'appareil et sont effacées lors de la désinstallation de l'application ou de l'effacement du stockage dans les réglages Android.

---

## English (Google Play listing draft)

### 1. Overview
**AgentBus** connects compatible Android devices (including devices with Gemini Intelligence / AICore and Android AppFunctions) to user-configured, self-hosted or federated MQTT agent brokers.

### 2. Data Collection & Sharing
- **No developer telemetry, ads, or analytics**: AgentBus does not transmit any data to the developer or third-party tracking servers.
- **User-configured destinations only**: Network traffic is sent exclusively to the mTLS TLS 1.3 post-quantum (`X25519MLKEM768`) endpoints configured by the user, over IPv4 and IPv6.
- **Optional System Assistant (Gemini Connected Apps / AppFunctions)**: If enabled by the user, voice/text prompts handled by the system Gemini assistant are processed by Google under Google's privacy policy before calling AgentBus read-only AppFunctions. On-device **Gemini Nano** inference stays on the device.

### 3. Security & Biometrics
- Private keys are generated inside Android Keystore / StrongBox and are non-exportable.
- Privileged orders always require explicit strong biometric confirmation (`BiometricPrompt`) showing the target zone, recipient, and exact command text.
- One-time enrollment codes are never logged or stored. Cloud backup (`allowBackup`) is disabled.

### 4. Permissions
Only `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_REMOTE_MESSAGING`, `POST_NOTIFICATIONS`, and `USE_BIOMETRIC` are requested. No location, contacts, or camera permissions are used.
