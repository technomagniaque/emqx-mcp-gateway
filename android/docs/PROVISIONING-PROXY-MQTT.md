# Provisioning sans câble ni outil de débogage — contrat passerelle actuel

> **Statut** : document aligné sur l'implémentation courante (`feat/pixel-produit`). Le protocole normatif est défini dans `agent-bus/docs/PROTOCOLE-PASSERELLE.md` et `tests/vecteurs/federation-v1.json`.

## 1. Objectif utilisateur
Un utilisateur qui installe **AgentBus** ne doit **jamais** :
- brancher un câble USB ou utiliser un outil de débogage ;
- manipuler manuellement du JSON, un certificat PEM ou un CSR PKCS#10 ;
- configurer un port MQTT ou un mot de passe serveur.

## 2. Parcours d'inscription en 3 étapes (`InvitationLien`, `ClientInscription`)

1. **L'administrateur génère une invitation** (`ouvrir` + code secret humain à 16 caractères groupés par 4, ex. `ABCD-EFGH-JKLM-NPQR`, durée courte).
   - Le lien transporté dans le QR code ou partagé par message est un **lien HTTPS standard** (`https://<hote>/join#d=…` portant le fragment `#d=<base64url>` contenant l'URL d'inscription, l'identifiant d'invitation `id` et le nom affiché facultatif) ou le texte complet d'invitation.
   - Aucun schéma applicatif personnalisé ni lien profond déclaré dans `AndroidManifest.xml` : l'application reçoit le lien via le lecteur QR intégré (`QrScannerActivity`), le presse-papiers ou l'action système `ACTION_SEND` (« Partager → AgentBus »).
2. **L'utilisateur confirme l'aperçu** (`MainActivity`) :
   - Ouverture de l'invitation (`ouvrir`) en vérifiant le sceau HMAC-SHA256 `agentbus-confiance-v2` lié au code secret, les certificats racines `ac_pem` / `ac_appareils_pem` et le champ `controleur_groupe`.
   - Affichage en français clair de l'organisation, du nom de la zone, du groupe, de sa criticité et du serveur avant tout geste définitif.
3. **Activation matérielle et mTLS** (`ClientInscription`) :
   - Création des deux clés ECDSA P-256 non exportables dans Android Keystore (StrongBox en priorité, sinon TEE matériel ; jamais logiciel) :
     - `telephone-<machine>` (transport TLS 1.3 + signature des données, avec CSR) ;
     - `telephone-<machine>-ordres` (biométrie forte `AUTH_BIOMETRIC_STRONG`, invalidée en cas d'ajout biométrique, attestée sans CSR ; empreinte SHA-256 sur 24 caractères hexadécimaux affichée dans « Ma clé d'ordres » pour comparaison de vive voix avant accord d'un administrateur).
   - Validation stricte de la chaîne émise par une des autorités d'appareils non révoquées de la confiance (`ac_appareils_pem`), vérification de l'`OU` du groupe et enregistrement atomique de l'unique zone (`MaZoneStore`).
   - En cas d'erreur `500 erreur_interne`, le code d'invitation n'est pas brûlé et l'application conserve les clés pour réessayer.
   - Renouvellement silencieux par mTLS avant expiration avec support de la rotation d'autorité d'appareils (`ac_appareils_pem`), des listes de révocations signées et de la distinction entre révocation et expiration d'horloge.

## 3. Garde-fous
- **Zéro secret journalisé ou conservé** : le champ d'invitation est effacé après lecture ; le code secret sert uniquement à la dérivation PBKDF2/HMAC mémoire le temps de l'inscription.
- **Une seule zone active** : rejoindre une autre zone exige « Quitter cette zone » (ou « Effacer et recommencer » si les données chiffrées sont illisibles) avec confirmation explicite, supprimant clés et préférences.
