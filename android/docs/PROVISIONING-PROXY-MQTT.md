# Provisioning 100 % Google Play (sans `adb`) — contrat du nouveau proxy MQTT

> **Statut** : proposition testable prête pour l'étape C (protocole HTTP/transport exact à figer avec Étienne et Claude).

## 1. Objectif utilisateur (« 1 clic, zéro jargon, zéro `adb` »)
Un utilisateur qui télécharge **AgentBus** sur Google Play ne doit **jamais** :
- brancher un câble USB ou lancer `adb` ;
- copier-coller du JSON, un certificat PEM ou une empreinte SHA-256 ;
- connaître le port `8883`, le format CSR PKCS#10 ou un mot de passe EMQX.

## 2. Parcours en 3 gestes (côté proxy MQTT + application Android)

1. **L'administrateur d'une zone** clique « Inviter un appareil » sur le proxy MQTT (ou la passerelle de zone).
   - Le proxy génère un **code à usage unique** (durée courte, ex. 15 min, alphabet humain sans `0/O/1/I/L`, groupé par 4 : `ABCD-EFGH-JKLM-NPQR`) et affiche un **QR code** contenant le lien profond :
     `agentbus://join?d=<base64url(JSON compact v1)>`
   - Champs encodés dans `d` (`InvitationProxy.kt`) :
     - `v` (`1`), `service` (`https://…` inscription), `proxy_host`, `proxy_port` (`8883`), `chemin` (`WAN_SANS_VPN` ou `VPN`), `ca_sha256` (empreinte AC épinglée), `code` (à usage unique), `expire` (ISO-8601 UTC), `zone`, `nom_zone`, `organisation`, `nom_organisation`, `criticite` (`STANDARD` / `CRITIQUE` / `PRODUCTION_CRITIQUE`), `coordinateur` (optionnel).
2. **L'utilisateur scanne le QR code avec l'appareil photo natif d'Android** (ou clique le lien envoyé par son admin).
   - Android ouvre directement **AgentBus** via l'`intent-filter` `agentbus://join` (**aucune permission `CAMERA`** demandée dans AgentBus).
   - L'écran d'accueil affiche un résumé en français clair (nom de la zone, organisation gestionnaire, avertissement fort si zone critique/production comme `raye` ou `ffjd`) et **un seul bouton** d'activation.
3. **Activation automatique et transparente** (`AssistantConfigurationSimple` + `ProvisionnementManager`) :
   - Création des clés matérielles non exportables dans l'Android Keystore (StrongBox), attestation Android + CSR ECDSA P-256 (jamais de RSA) ;
   - Échange avec le service d'inscription HTTPS (certificat serveur vérifié contre `ca_sha256` épinglé) ;
   - Validation atomique de la chaîne reçue (`CertificateChainValidator`) et import dans le Keystore ;
   - Configuration automatique du broker mTLS (`EndpointSelector` double pile IPv4 + IPv6, TLS 1.3 `X25519MLKEM768`, certificat seul sans mot de passe EMQX) ;
   - Ajout automatique de la zone et de l'ancre d'AC de son organisation dans la fédération locale, en **refus par défaut** vers les autres zones ;
   - Planification silencieuse du **renouvellement automatique** par mTLS avant expiration.

## 3. Repli manuel (sans caméra)
Si l'utilisateur ne peut pas scanner le QR code, l'application accepte un lien collé ou une saisie manuelle minimale (`InvitationProxy.depuisSaisieManuelle`) avec le code court humain (`XXXX-XXXX-XXXX-XXXX`, insensible à la casse, aux espaces et aux tirets).

## 4. Garde-fous de sécurité
- **Aucun `adb`** requis pour l'installation, l'enrôlement, l'ajout de zone ou le renouvellement.
- **Zéro secret persisté ni journalisé** : le champ d'invitation est vidé immédiatement après lecture et `InvitationProxy.toString()` affiche `code=***REMOVED***`.
- **Refus par défaut inter-zones** : rejoindre une seconde zone par lien n'ouvre aucune traversée tant que les deux organisations (et les deux admins pour une zone conjointe comme `homelab`) n'ont pas approuvé la règle.
- **Options techniques préservées** : l'outillage avancé existant (`adb`, diagnostic, JSON, mot de passe de transition E4) reste accessible sous un bouton replié « Options avancées (technique) », sans rien supprimer.
