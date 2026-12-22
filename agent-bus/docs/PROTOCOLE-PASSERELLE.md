# Passerelle de zones et inscription des appareils — protocole v1

> **Statut** : contrat commun à la passerelle (Python, `mqtt_agent_bus.federation`) et à l'application Android.
> Préparé, **non déployé**. Référence des exigences : `apart-lab/docs/decisions-pour-plus-tard.md`,
> « Bus MQTT des agents par zone » (Étienne, 2026-12-21), et demande du 2026-12-22 : la passerelle fonctionne
> **aussi bien sur un site (redirection de port UPnP ou manuelle) que sur un VPS**.
> Vecteurs d'essai partagés Python ↔ Kotlin : `agent-bus/tests/vecteurs/federation-v1.json`.

## 1. Pièces

| Pièce | Où | Rôle |
|---|---|---|
| Serveur MQTT de la zone | dans chaque zone (EMQX aujourd'hui) | inchangé, ne sort pas de la zone |
| **Connecteur de zone** | une VM ou un conteneur de la zone | client du serveur MQTT de la zone **et** des passerelles ; applique les droits de **sa** zone, à la sortie et à l'entrée |
| **Passerelle** | VPS ou site | serveur MQTT dédié (Mosquitto, mTLS) + relais ; transporte et atteste, ne décide d'aucun droit à la place des organisations |
| **Inscription** | avec la passerelle | HTTPS ; délivre les certificats aux appareils et aux connecteurs, par invitation |

Un connecteur ouvre **toujours** la connexion vers la passerelle : une zone n'a aucun port à ouvrir. Seule la
passerelle est joignable (VPS, ou site avec redirection de port). Plusieurs passerelles et plusieurs chemins
(`WAN_SANS_VPN`, `VPN`) par connecteur, essayés par priorité.

## 2. Identités et confiance

- Chaque **organisation** a sa propre autorité de certification (AC). Aucune AC commune.
- Certificats **ECDSA P-256** seulement (jamais RSA), usage `clientAuth`.
- Noms (CN) : agent `agent-<machine>` ; passerelle `passerelle-<id>` ; connecteur `connecteur-<zone>` ;
  administrateur d'organisation `admin-<organisation>`.
- **Certificat de lien** : le serveur MQTT de la passerelle ne fait confiance qu'à l'AC de **cette** passerelle ;
  chaque membre reçoit d'elle un certificat de lien à l'inscription. Deux organisations ne peuvent donc jamais
  présenter le même nom à la passerelle.
- **Certificat d'organisation** : signe les messages de bout en bout ; vérifié par la zone de destination avec
  l'AC de l'organisation d'origine, épinglée dans son fichier de confiance.
- `confiance.json` (local à chaque connecteur, jamais reçu du réseau) : organisations (AC, `revoquee`), zones
  (organisations gestionnaires, criticité, coordinateur), certificats révoqués (SHA-256).
- **Une invitation ou un message ne modifie jamais une organisation ou une zone déjà connue.**

## 3. Droits : documents signés

Chaque zone publie **un** document de droits. Il n'est valable que signé par **toutes** ses organisations
gestionnaires (une pour `ffjd`, deux pour `homelab`), chacune avec son certificat `admin-<organisation>`.

```json
{ "corps": "<chaîne JSON exacte>", "signatures": [ {"organisation": "...", "cert_pem": "...", "sig": "<b64>"} ] }
```

`corps` : `{"v":1,"zone":"raye","version":3,"emis":"…Z","sortie":[règle…],"entree":[règle…]}` ; règle :
`{"zone":"apart-lab","donnees":true,"ordres":false,"sujets":["questions/*"],"signataires_ordres":[],"destinataires":["claude@*"]}`.

- **Refus par défaut** ; `sujets` ou `destinataires` vide ou absent = **rien** n'est permis (`"*"` pour tout permettre, explicitement).
- La passerelle applique **aussi** les deux documents (`sortie` de l'origine, `entree` de la destination) et refuse si l'un
  manque : comme ils sont signés, elle peut les vérifier mais pas les fabriquer.
- Un **ordre** exige `ordres: true` **et** le CN de l'auteur dans `signataires_ordres` **et** l'adresse du
  coordinateur de la zone de destination.
- L'accord des deux côtés découle de la structure : le connecteur d'origine applique `sortie`, celui de destination
  applique `entree` ; aucun ne peut accorder le droit de l'autre.
- `version` ne fait que croître : un document plus ancien que le dernier vu est refusé.
- Signature : ECDSA-SHA256 (DER) de `agentbus-droits-v1\n` + `corps` (UTF-8).

## 4. Enveloppe d'un message entre zones

```json
{ "v": 1,
  "corps": "<chaîne JSON exacte>",
  "signature": { "cert_pem": "…", "sig": "<b64>" },
  "chemin": [ { "saut": "<chaîne JSON exacte>", "cert_pem": "…", "sig": "<b64>" } ] }
```

`corps` (signé par l'agent d'origine, **jamais modifié ensuite**) :
`{"v":1,"id","zone_origine","organisation","zone_destination","nature":"donnee"|"ordre","sujet","de","vers","texte","fil","reponse_a","donnees","emis","expire"}`.

- On signe et on transporte la **chaîne exacte** : aucune mise en forme canonique à reproduire entre langages.
  Une clé JSON en double est un refus.
- Signature d'origine : ECDSA-SHA256 de `agentbus-message-v1\n` + `corps`.
- `saut` : `{"passerelle","organisation","suivant","horodatage"}` ; signature de
  `agentbus-saut-v1\n` + `hex(SHA256(corps))` + `\n` + `hex(SHA256(signature précédente))` + `\n` + `saut`
  (« signature précédente » : celle de l'origine pour le premier saut). Le chemin ne peut être ni réordonné, ni
  raccourci au milieu, ni attribué à un autre message.
- Le premier saut est le connecteur de la zone d'origine (il atteste la permission de sortie).
- Refus : passerelle déjà présente dans le chemin (boucle), plus de **8** sauts, message expiré, durée de vie de
  plus de 10 minutes, `id` déjà vu (mémoire conservée au redémarrage), enveloppe de plus de **60 Kio**, destinataire
  avec joker (`*`), CN de l'auteur qui ne correspond pas à la machine de `de` (`agent-<machine>` ou `agent-<machine>-ordres`),
  organisation qui ne gère pas la zone d'origine, premier saut qui n'est pas `connecteur-<zone_origine>`.
- L'identité mTLS du membre qui dépose l'enveloppe doit être celle du **dernier saut**, et `suivant` doit désigner celui
  qui la reçoit.
- **Avis de refus** : la passerelle répond sur `descente` au connecteur d'origine
  `{"v":1,"avis":{"id","code","raison"}}` ; le connecteur le transmet à l'agent, qui sait donc pourquoi rien n'est arrivé.
- Aucun champ du genre « signature vérifiée » n'est transporté : **chacun vérifie lui-même**.

## 5. Sujets MQTT sur la passerelle

| Sujet | Qui publie | Qui lit |
|---|---|---|
| `federation/v1/montee/<cn>` | le membre `<cn>` seulement | la passerelle |
| `federation/v1/descente/<cn>` | la passerelle | le membre `<cn>` seulement |
| `federation/v1/presence/<cn>` | le membre `<cn>` (retenu, testament) | tous les membres |

Une passerelle voisine est un membre comme un autre. La table des membres dit quelles zones chaque membre peut
**représenter** : une enveloppe dont la zone d'origine n'est pas représentée par ce membre est refusée.

## 6. Arrivée dans la zone

Le connecteur vérifie tout (§ 3, § 4), puis dépose le message dans la boîte de l'agent, signé par lui, avec
`data.federation` = `{zone_origine, zone_destination, organisation, de, signe_par, nature, sujet, chemin, enveloppe_id}`.
L'agent voit donc toujours qu'un message vient d'une autre zone. Ce bloc n'est affiché comme vérifié que si le
message est signé par un connecteur déclaré ; sinon il est affiché « **provenance non vérifiée** ».
Un ordre d'une autre zone n'est remis qu'au **coordinateur**, qui décide ; il ne vaut jamais ordre du coordinateur local.

## 7. Inscription

HTTPS, TLS 1.3 (`X25519MLKEM768` quand l'appareil le permet), port **8443** par défaut. Corps JSON, 64 Kio au plus.

**Code d'invitation** : 16 caractères de `ABCDEFGHJKMNPQRSTVWXYZ23456789`, groupés par 4. Les **4 premiers** sont
l'identifiant public, les **12 derniers** le secret. Clé dérivée des deux côtés :
`K = PBKDF2-HMAC-SHA256(secret, sel="agentbus-invitation-v1:"+identifiant, 600000, 32 octets)`.
**Le secret ne circule jamais** ; la passerelle ne garde que `K`.

Lien : `agentbus://join?d=<base64url(JSON)>`, JSON v2 minimal :
`{"v":2,"s":"https://hote:8443","c":"ABCDEFGHJKMNPQRS","a":"<SHA-256 hex de l'AC, facultatif>"}`.
Saisie à la main : **adresse + code, rien d'autre** (la preuve du serveur remplace l'empreinte).

1. `POST /v1/invitation/ouvrir` `{"v":2,"id":"ABCD","nonce":"<b64, 32 octets>"}` →
   `{"corps":"<chaîne JSON>","preuve":"<b64>"}`, `corps` =
   `{"id","nonce","defi":"<b64, 32 octets>","expire","ca_pem","zone","nom_zone","organisation","nom_organisation","criticite","coordinateur","acces":[{"hote","port","chemin","priorite"}],"attestation":"requise"|"facultative","roles":["tls","ordres"]}` ;
   `preuve` = `HMAC-SHA256(K, "agentbus-serveur-v1\n" + corps)`.
   L'appareil vérifie la preuve, son `nonce`, l'empreinte `a` si le lien la donne, **et que l'AC reçue a bien émis
   le certificat TLS de la connexion**. Ensuite seulement, il affiche le résumé et demande l'accord de l'utilisateur.
2. `POST /v1/invitation/inscrire` `{"corps":"<chaîne JSON>","preuve":"<b64>"}`, `corps` =
   `{"id","defi","appareil":{"nom"},"cles":[{"role":"tls","csr_pem","attestation_pem"},{"role":"ordres","attestation_pem"}]}`,
   `preuve` = `HMAC-SHA256(K, "agentbus-appareil-v1\n" + corps)` →
   `{"machine":"pixel-x7k2","ca_pem","certificats":{"tls":"…","ordres":"…"},"expire"}`.
   - Clé d'ordres : **attestation seule**, sans CSR ni empreinte (décision d'Étienne du 2026-12-13).
   - La passerelle choisit le nom de la machine ; l'appareil propose seulement un libellé.
   - Code à **usage unique**, brûlé après succès ou après **5** preuves fausses.
3. `POST /v1/renouveler` en **mTLS** avec le certificat courant : `{"roles":["tls","ordres"]}` →
   mêmes champs que l'étape 2. Même clé publique, donc **aucune empreinte ni CSR** : le renouvellement est vraiment
   silencieux, pour les deux clés. Refusé si l'appareil est révoqué.

Erreurs : `{"erreur":"<code>","message":"<français simple>"}` ; codes `invitation_inconnue` (aussi pour expirée,
utilisée ou brûlée : on ne distingue pas), `preuve_invalide`, `attestation_refusee`, `cle_refusee`, `trop_de_demandes`,
`appareil_revoque`, `requete_invalide`.

## 8. Exposition

| Mode | Quand | Ce que fait la passerelle |
|---|---|---|
| `upnp` | sur un site, routeur avec UPnP | ouvre 8883 et 8443 (autres ports externes si déjà pris), renouvelle le bail, retire **ses** règles à l'arrêt |
| `statique` | redirection faite à la main | vérifie et affiche l'adresse |
| `direct` | VPS | rien à ouvrir |

Une adresse externe privée ou `100.64.0.0/10` (NAT d'opérateur) est signalée clairement : la redirection ne peut pas
marcher, il faut un VPS ou un VPN. IPv6 : ouverture de transfert (`AddPinhole`) quand le routeur le permet.

## 9. Conception de la partie Python (`agent-bus/src/mqtt_agent_bus/federation/`)

- **Identité propre du connecteur (sécurité)** : le connecteur se connecte au serveur MQTT de sa zone avec **son**
  certificat, jamais avec celui de la machine qui l'héberge. Sur le CT 100, le certificat de la machine est celui du
  **coordinateur** : un message venu d'une autre zone deviendrait un ordre. Le programme refuse de démarrer si le CN
  utilisé dans la zone figure parmi les coordinateurs ou les signataires d'ordres.
- **Réutiliser** `MachineHub` (connexion, signature, vérification, présence) avec la configuration du connecteur, plutôt
  qu'un nouveau client. L'agent dépose l'enveloppe qu'il a signée par son hub dans le champ `text` d'un message ordinaire
  adressé au connecteur (`data` est limité à 16 Kio).
- **Outils des agents** : `agent_send` reçoit `zone` et `sujet` (facultatifs) ; `agent_reply` à un message d'une autre zone
  repart automatiquement vers elle ; `agent_inbox` montre un bloc `zone` calculé par le hub (`inter_zone`, `verifiee`,
  `raison`…), vérifié seulement si le message est signé par un connecteur déclaré (`MQTT_AGENT_BUS_CONNECTEURS`).
  Aucun changement de comportement pour les échanges dans une même zone.
- **Existant éprouvé** : Mosquitto (paquet Debian) pour le serveur MQTT de la passerelle, `upnpc` (paquet `miniupnpc`) pour
  UPnP, SQLite pour l'anti-rejeu et les invitations, `cryptography` pour les certificats, vérification d'attestation reprise
  de `apart-lab/vms/agy-cli/homelab-ca/attestation_android.py`.
- **Défaut trouvé dans ce vérificateur, à corriger dans la reprise et dans l'original** : une clé attestée peut signer un
  faux certificat ajouté en tête de chaîne, avec une fausse description. Il faut refuser toute chaîne où l'extension
  d'attestation apparaît ailleurs que dans la feuille, et exiger `BasicConstraints` AC pour les émetteurs quand elle existe.
- **AC de la passerelle** : créée à l'installation, ou intermédiaire « appareils » signée par l'AC de l'organisation
  (décision d'Étienne du 2026-12-19) ; certificats courts (90 jours) renouvelés seuls.
- **Durcissement** : utilisateur dédié sans droits, unités systemd fermées, fichiers secrets `0600`, limites de débit par
  adresse et par membre, double pile IPv4 et IPv6, journal d'audit sans texte de message ni code.
- **Installation** : un script idempotent pour Debian 13 (VPS, VM ou conteneur), modes `upnp`, `statique`, `direct`,
  `--simuler`, `--verifier`, `--retour` (sans suppression de données). Jamais lancé sur une machine réelle dans ce lot.
