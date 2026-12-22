# Passerelle de zones et inscription des appareils — protocole v1

> **Statut** : contrat commun à la passerelle (Python, `mqtt_agent_bus.federation`) et à l'application Android.
> Préparé, **non déployé**. C'est un **produit** : rien de propre à une installation dans le code, les vecteurs ou les valeurs
> par défaut. La passerelle fonctionne **aussi bien sur un site (redirection de port UPnP ou manuelle) que sur un VPS**.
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

- Chaque **organisation** a sa propre autorité de certification (AC). Aucune AC commune : deux organisations qui déclarent
  la même AC sont refusées.
- Certificats de membres : **ECDSA P-256**, usage `clientAuth`. Autorités : **ECDSA P-256 ou P-384**. Jamais RSA.
- Un certificat doit être émis **directement** par une ancre épinglée. Une organisation peut épingler plusieurs ancres
  (racine et intermédiaire « appareils ») ; aucune chaîne reçue du réseau n'est suivie.
- **Le type d'un membre est prouvé par le préfixe du CN**, jamais déclaré par le client ni lu dans un message :

| CN | Type | Rôle |
|---|---|---|
| `agent-<machine>` | agent | agent IA |
| `controleur-<zone>` | contrôleur | signe les droits de sa zone et les ordres entre zones |
| `telephone-<machine>`, `telephone-<machine>-ordres` | téléphone | clé de transport ; clé d'ordres, qui exige le propriétaire à chaque usage |
| `connecteur-<zone>`, `passerelle-<id>` | pièces techniques | n'écrivent jamais de message |
| `admin-<organisation>` | secours | gardé **hors ligne** : signe droits et révocations si un contrôleur est perdu ou volé |

  Tout autre CN est refusé. L'invitation fixe le type ; ni l'appareil ni son CSR ne le choisissent.
- **Nom qualifié** : `<organisation>/<CN>`. Un CN seul ne dit pas quelle autorité l'a donné ; dès qu'un nom sert à décider, il
  est qualifié. Les deux clés d'un téléphone désignent le même membre, `<organisation>/telephone-<machine>`.
- **Noms de zone et d'organisation** : uniques dans la fédération, opaques pour le vérificateur, 48 caractères au plus
  (`[a-z0-9._-]`). L'installateur ajoute un suffixe aléatoire (`maison-x7k2m9qd`) et garde un nom affiché à part ; un nom de
  domaine que l'on possède convient aussi. Une passerelle refuse un nom déjà pris par d'autres organisations.
- **Certificat de lien** : le serveur MQTT de la passerelle ne fait confiance qu'à l'AC de **cette** passerelle ;
  chaque membre reçoit d'elle un certificat de lien à l'inscription. Deux organisations ne peuvent donc jamais
  présenter le même nom à la passerelle.
- **Certificat d'organisation** : signe les messages de bout en bout ; vérifié par la zone de destination avec
  l'AC de l'organisation d'origine, épinglée dans son fichier de confiance.
- **Une invitation ou un message ne modifie jamais une organisation ou une zone déjà connue.**

**`confiance.json`** : local, jamais reçu du réseau. Une zone n'y déclare que ce avec quoi elle échange.

```json
{ "v": 1,
  "organisations": { "organisation-a": { "ac_pem": "…", "revoquee": false } },
  "zones": { "zone-a": { "organisations": ["organisation-a"], "criticite": "standard|critique|production_critique",
                         "controleurs": { "organisation-a": "claude@serveur-a" } } },
  "certificats_revoques": ["<SHA-256 hex>"] }
```

`controleurs` donne l'adresse du contrôleur de **chaque** organisation de la zone : une zone gérée à deux en a deux. Un message
signé par `controleur-<zone>` doit venir de cette adresse.

**Appareils (téléphones)** : un appareil appartient à **une** zone et à **une** organisation, celle de son propriétaire, même dans
une zone gérée à deux. Seule cette organisation l'invite, le renouvelle et le révoque. Il joint les autres zones uniquement par
le connecteur de sa zone, jamais par une inscription chez elles. Changer de propriétaire ou de zone : révocation, puis nouvelle
invitation avec de nouvelles clés.

**Listes de révocation** : `{"corps","cert_pem","sig"}`, `corps` =
`{"v":1,"organisation","version","emis","revoques":["<SHA-256 hex>"]}` ; signature ECDSA-SHA256 (DER) de
`agentbus-revocations-v1\n` + `corps`, par `controleur-<zone>` (zone gérée par l'organisation) ou `admin-<organisation>`.

- Chaque signataire a **sa** liste. Elles s'additionnent, et s'ajoutent à `certificats_revoques` sans rien en retirer.
- Une liste n'agit que sur les certificats de **sa** organisation.
- La liste d'un contrôleur n'a aucun effet sur `admin-<organisation>` : un contrôleur volé ne peut pas écarter le secours.
- Si un contrôleur est révoqué, sa liste ne vaut plus rien : la liste de secours doit reprendre ses entrées.
- Version croissante, conservée avec le texte au redémarrage. Avertissement si une organisation n'a rien republié depuis
  **30 jours** : une passerelle retient peut-être une nouvelle liste.
- Un certificat expiré peut quitter la liste.

## 3. Droits : documents signés

**Les droits sont dans la configuration de la passerelle**, sous forme de documents signés. C'est elle qui bloque ou laisse passer
tout ce qui va d'une zone à une autre ; les connecteurs revérifient, en seconde barrière. Son exploitant peut toujours
**refuser plus** (couper une zone ou un membre, sans signature), jamais accorder un droit qu'une organisation n'a pas signé.
Un appareil ne contient aucun droit : il reçoit l'avis de refus et l'affiche. Un changement prend effet sans redémarrage.

Il y a **un document par couple de zones** et par sens de responsabilité : ce que `zone` permet avec `avec`. Il n'est transmis qu'à
la passerelle et à ces deux zones.

```json
{ "corps": "<chaîne JSON exacte>",
  "signatures": [ {"role": "autorite", "organisation": "...", "cert_pem": "...", "sig": "<b64>"} ] }
```

`corps` : `{"v":1,"zone":"zone-a","avec":"zone-b","version":3,"emis":"…Z","sortie":[règle…],"entree":[règle…]}`. Règle :

```json
{ "types": ["agent"], "auteurs": ["organisation-a/agent-serveur-a"], "donnees": true, "ordres": false,
  "sujets": ["questions/*"], "signataires_ordres": [], "destinataires": ["claude@*"] }
```

| Champ | Sens | Vide ou absent |
|---|---|---|
| `types` | `agent`, `controleur`, `telephone` ; pas de `*`, il faut les nommer | rien n'est permis |
| `auteurs` | noms qualifiés de clients (sans `-ordres`), ou `*` ; s'ajoute à `types` | rien n'est permis |
| `sujets` | `*`, un sujet exact, ou `préfixe/*` (qui ne couvre pas `préfixe` seul) | rien n'est permis |
| `destinataires` | `*`, `claude@*`, `claude@serveur-b`… Un motif avec instance n'accepte pas une adresse sans instance | rien n'est permis |
| `signataires_ordres` | noms qualifiés de **contrôleurs** seulement | aucun ordre |

- **Refus par défaut.** Une règle est jugée **en entier** : on ne combine jamais des morceaux de deux règles. Le refus annoncé est
  celui de la première règle.
- **Signatures** : une par organisation gestionnaire, sans doublon ni tiers, par `controleur-<zone>` ou en secours
  `admin-<organisation>`. Ces certificats durent 2 ans ; leur validité est jugée à la date du jour, donc un certificat expiré
  arrête les échanges. Avertissement **60 jours avant**, dans la zone et chez ses partenaires.
- `role: "confirmation"` : place gardée pour l'accord d'une personne. En v1, une telle signature est admise, mais ni comptée ni
  vérifiée ; elle ne remplace jamais une signature `autorite`.
- La passerelle applique les deux documents (`sortie` de l'origine, `entree` de la destination) et refuse si l'un manque. Le
  connecteur d'origine applique `sortie`, celui de destination `entree` : aucun ne peut accorder le droit de l'autre.
- `version` ne fait que croître ; un même numéro avec un autre texte est refusé. Elle ne dépasse **jamais `emis` en secondes**
  (époque Unix) : sinon un contrôleur volé publierait le plus grand numéro possible, et plus aucun document honnête ne serait
  accepté après sa révocation. Même règle pour les listes de révocation.
- Signature : ECDSA-SHA256 (DER) de `agentbus-droits-v1\n` + `corps` (UTF-8).

**Ordres** :

| Qui | Vers | Conditions |
|---|---|---|
| contrôleur d'une zone | contrôleur d'une **autre** zone | `ordres: true` et `signataires_ordres`, des deux côtés |
| téléphone, avec sa clé `-ordres` | contrôleur de **sa** zone | celui-ci décide de relayer, sous sa propre signature |
| agent | personne | un agent ne signe jamais d'ordre dans une enveloppe |

Un ordre n'est **jamais** remis à un appareil.

## 4. Enveloppe d'un message entre zones

```json
{ "v": 1,
  "corps": "<chaîne JSON exacte>",
  "signature": { "cert_pem": "…", "sig": "<b64>" },
  "chemin": [ { "saut": "<chaîne JSON exacte>", "cert_pem": "…", "sig": "<b64>" } ] }
```

`corps` (signé par l'auteur, **jamais modifié ensuite**) :
`{"v":1,"id","zone_origine","organisation","zone_destination","nature":"donnee"|"ordre","sujet","de","vers","texte","fil","reponse_a","donnees","emis","expire"}`.

- On signe et on transporte la **chaîne exacte** : aucune mise en forme canonique à reproduire entre langages.
- Signature d'origine : ECDSA-SHA256 de `agentbus-message-v1\n` + `corps`.
- `saut` : `{"passerelle","organisation","suivant","horodatage"}`. `passerelle` est le CN complet, égal à celui du certificat du
  saut ; `suivant` est un **nom qualifié**. Signature de
  `agentbus-saut-v1\n` + `hex(SHA256(corps))` + `\n` + `hex(SHA256(signature précédente))` + `\n` + `saut`.
  « Signature précédente » : les **octets DER** (pas leur base64) de celle de l'origine pour le premier saut, du saut précédent
  ensuite. Le chemin ne peut être ni réordonné, ni raccourci au milieu, ni attribué à un autre message.
- Aucun champ du genre « signature vérifiée » n'est transporté : **chacun vérifie lui-même**.

**Lecture stricte** (`lecture_json` dans les vecteurs) :

- champs exacts : absent ou inconnu = refus (`fil`, `reponse_a` et `donnees` s'écrivent `null`) ; seules les listes d'une règle de
  droits et l'empreinte `a` d'un lien peuvent manquer ;
- clé en double, plus de 16 niveaux, entier de plus de 64 bits, nombre infini, caractère NUL, demi-caractère Unicode : refus ;
- dates `AAAA-MM-JJTHH:MM:SSZ` seulement ; base64 standard avec remplissage, écriture unique ; un seul certificat par PEM ;
- `id` : 8 à 64 caractères `[A-Za-z0-9_-]` ; sujet : `[A-Za-z0-9._-]`, segments séparés par `/`, 128 caractères au plus ;
- adresse `kind@machine[/instance]`, en minuscules ; sans instance : toutes les instances de ce `kind` sur cette machine ;
  `*`, `all`, `tous`, `everyone` et `broadcast` sont refusés.

**Trois passages**, chacun avec sa forme de chemin. L'anti-rejeu les distingue : un message a droit à un seul passage de chaque sorte.

| Passage | De → vers | Chemin | Règle propre |
|---|---|---|---|
| **dépôt** | agent ou appareil → connecteur de **sa** zone | `[]` | la zone d'origine est celle du déposant ; pour un appareil, l'identité mTLS est celle de l'auteur |
| **transit** | zone → autre zone | `connecteur-<zone_origine>`, puis des passerelles | l'origine est toujours vérifiée ; les droits s'appliquent |
| **remise** | connecteur → appareil de **sa** zone | **nouveau** chemin de deux sauts : connecteur, puis une passerelle | le dernier `suivant` est l'appareil ; `vers` le désigne |

- La passerelle transmet un dépôt au connecteur de la zone **sans y ajouter de saut et sans juger de la destination** : la zone
  décide. Le connecteur livre sur place, ou applique `sortie` et ajoute le premier saut.
- `zone_origine` = `zone_destination` n'est admis que pour un dépôt ou une remise.
- Avant une remise, le connecteur a vérifié l'origine, appliqué `entree` et noté l'ancien chemin dans son journal.
- Pendant une remise, l'appareil et la passerelle ne connaissent pas forcément l'organisation d'origine. Ils vérifient tout ce
  qu'ils connaissent (fausse signature d'une organisation connue, organisation révoquée : refus) et s'en remettent sinon à
  l'attestation du connecteur, dont la signature couvre le corps. L'appareil affiche alors « **attesté par ta zone, signature
  d'origine non vérifiée** ».
- *Limite connue et acceptée* : le connecteur d'une zone pourrait inventer un message d'une autre zone à destination de ses
  propres téléphones, jamais un ordre. Il appartient à la même zone qu'eux.

**Refus communs** : passerelle déjà présente dans le chemin (nom qualifié), plus de **8** sauts, message expiré (tolérance
d'horloge : **120 s**), durée de vie de plus de 10 minutes, enveloppe de plus de **60 Kio**, auteur qui ne correspond pas au
certificat, organisation qui ne gère pas la zone d'origine **ou celle du premier saut**, identité mTLS du déposant différente du
dernier saut, `suivant` qui n'est pas celui qui reçoit, et rejeu. Clé d'anti-rejeu : passage, organisation, zone d'origine et
`id` ; elle est gardée jusqu'à `expire` + 120 s, redémarrage compris.

**Avis de refus** : la passerelle répond sur `descente` au connecteur d'origine
`{"v":1,"avis":{"id","code","raison"}}` ; le connecteur le transmet à l'auteur, qui sait donc pourquoi rien n'est arrivé.

## 5. Sujets MQTT sur la passerelle

| Sujet | Qui publie | Qui lit |
|---|---|---|
| `federation/v1/montee/<cn>` | le membre `<cn>` seulement | la passerelle |
| `federation/v1/descente/<cn>` | la passerelle | le membre `<cn>` seulement |
| `federation/v1/presence/<cn>` | le membre `<cn>` (retenu, testament) | **la passerelle seulement** |

La passerelle ne communique la présence d'une zone à une autre que si un document de droits existe **dans les deux sens** entre
elles : personne ne voit la liste des clients.

Une passerelle voisine est un membre comme un autre. La table des membres dit quelles zones chaque membre peut
**représenter** : une enveloppe dont la zone d'origine n'est pas représentée par ce membre est refusée. Un appareil y est
rattaché à une seule zone ; un nom de machine n'y sert qu'une fois par zone, tous types confondus.

**Propriétaire** : une passerelle appartient à une organisation, inscrite dans sa configuration. Seuls les contrôleurs de cette
organisation changent ses réglages (membres, coupures, limites), par demande signée, avec anti-rejeu et journal. Le contrôleur
d'une autre organisation n'y dépose que **ses** documents signés.

## 6. Arrivée dans la zone

Le connecteur vérifie tout (§ 3, § 4), puis dépose le message dans la boîte de l'agent, signé par lui, avec
`data.federation` = `{zone_origine, zone_destination, organisation, de, signe_par, nature, sujet, chemin, enveloppe_id}`.
L'agent voit donc toujours qu'un message vient d'une autre zone. Ce bloc n'est affiché comme vérifié que si le
message est signé par un connecteur déclaré ; sinon il est affiché « **provenance non vérifiée** ».
Un ordre d'une autre zone n'est remis qu'au **contrôleur**, qui décide ; il ne vaut jamais ordre du contrôleur local.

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
   `{"id","nonce","defi":"<b64, 32 octets>","expire","type":"telephone"|"agent","ca_pem","zone","nom_zone","organisation","nom_organisation","criticite","controleur","acces":[{"hote","port","chemin","priorite"}],"attestation":"requise"|"facultative","roles":["tls","ordres"]}` ;
   `preuve` = `HMAC-SHA256(K, "agentbus-serveur-v1\n" + corps)`.
   L'appareil vérifie la preuve, son `nonce`, l'empreinte `a` si le lien la donne, **et que l'AC reçue a bien émis
   le certificat TLS de la connexion**. Ensuite seulement, il affiche le résumé et demande l'accord de l'utilisateur.
2. `POST /v1/invitation/inscrire` `{"corps":"<chaîne JSON>","preuve":"<b64>"}`, `corps` =
   `{"id","defi","appareil":{"nom"},"cles":[{"role":"tls","csr_pem","attestation_pem"},{"role":"ordres","attestation_pem"}]}`,
   `preuve` = `HMAC-SHA256(K, "agentbus-appareil-v1\n" + corps)` →
   `{"machine":"pixel-x7k2","ca_pem","certificats":{"tls":"…","ordres":"…"},"expire"}`.
   - Clé d'ordres : **attestation seule**, sans CSR ni empreinte.
   - La passerelle choisit le nom de la machine (jamais terminé par `-ordres`) ; l'appareil propose seulement un libellé.
   - Code à **usage unique**, brûlé après succès, et de courte durée. Une preuve fausse ne brûle **pas** le code : l'identifiant
     public n'a que 810 000 valeurs, un inconnu pourrait sinon détruire toutes les invitations. Le secret (environ 59 bits) ne se
     devine pas en ligne ; s'y ajoutent une limite de débit par adresse (par préfixe /64 en IPv6) et globale, et une alerte au
     journal. L'identifiant est tiré sans collision parmi les invitations actives.
3. `POST /v1/renouveler` en **mTLS** avec le certificat courant : `{"roles":["tls","ordres"]}` →
   mêmes champs que l'étape 2. Même clé publique, donc **aucune empreinte ni CSR** : le renouvellement est vraiment
   silencieux, pour les deux clés. Refusé si l'appareil est révoqué.

**Qui peut inviter** : une passerelle n'inscrit des appareils que pour l'organisation qui l'exploite, sinon un hébergeur pourrait
fabriquer des membres d'un client. Aux autres organisations, elle ne donne que des certificats de lien (limite de la v1).
L'invitation porte un libellé de propriétaire (« téléphone de … »), donnée personnelle gardée seulement dans le registre de
l'organisation : jamais dans le certificat, jamais transmise aux autres zones.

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
  certificat, jamais avec celui de la machine qui l'héberge. Si cette machine est celle du contrôleur, un message venu d'une autre zone deviendrait un ordre. Le programme refuse de démarrer si le CN
  utilisé dans la zone figure parmi les contrôleurs ou les signataires d'ordres.
- **Réutiliser** `MachineHub` (connexion, signature, vérification, présence) avec la configuration du connecteur, plutôt
  qu'un nouveau client. L'agent dépose l'enveloppe qu'il a signée par son hub dans le champ `text` d'un message ordinaire
  adressé au connecteur (`data` est limité à 16 Kio).
- **Outils des agents** : `agent_send` reçoit `zone` et `sujet` (facultatifs) ; `agent_reply` à un message d'une autre zone
  repart automatiquement vers elle ; `agent_inbox` montre un bloc `zone` calculé par le hub (`inter_zone`, `verifiee`,
  `raison`…), vérifié seulement si le message est signé par un connecteur déclaré (`MQTT_AGENT_BUS_CONNECTEURS`).
  Aucun changement de comportement pour les échanges dans une même zone.
- **Existant éprouvé** : Mosquitto (paquet Debian) pour le serveur MQTT de la passerelle, `upnpc` (paquet `miniupnpc`) pour
  UPnP, SQLite pour l'anti-rejeu et les invitations, `cryptography` pour les certificats, vérification d'attestation reprise
  d'un outil existant (version corrigée, `verifier_emetteurs`).
- **Défaut trouvé dans ce vérificateur, à corriger dans la reprise et dans l'original** : une clé attestée peut signer un
  faux certificat ajouté en tête de chaîne, avec une fausse description. Il faut refuser toute chaîne où l'extension
  d'attestation apparaît ailleurs que dans la feuille, et exiger `BasicConstraints` AC pour les émetteurs quand elle existe.
- **AC de la passerelle** : créée à l'installation, ou intermédiaire « appareils » signée par l'AC de l'organisation ;
  certificats courts (90 jours) renouvelés seuls.
- **Durcissement** : utilisateur dédié sans droits, unités systemd fermées, fichiers secrets `0600`, limites de débit par
  adresse et par membre, double pile IPv4 et IPv6, journal d'audit sans texte de message ni code.
- **Installation** : un script idempotent pour Debian 13 (VPS, VM ou conteneur), modes `upnp`, `statique`, `direct`,
  `--simuler`, `--verifier`, `--retour` (sans suppression de données). Jamais lancé sur une machine réelle dans ce lot.

## 10. Ce qui grandit avec la fédération

Ajouter une zone ne demande **aucun** changement aux zones qui n'échangent pas avec elle.

| Élément | Grandit avec | Limite actuelle | Ce qui casserait en premier |
|---|---|---|---|
| Documents de droits | couples de zones qui échangent, deux par couple | 256 Kio, 500 règles par sens | rien pour une zone ; la passerelle les garde tous |
| `confiance.json` d'un connecteur | ses partenaires seulement | 1 Mio | rien |
| `confiance.json` de la passerelle | toutes ses zones et organisations | 1 Mio, soit de l'ordre de 1 000 organisations | la taille du fichier, à découper alors par organisation |
| Listes de révocation | certificats révoqués **et non expirés** | 10 000 par liste | la durée de 90 jours borne la liste |
| Anti-rejeu | messages des 12 dernières minutes | aucune | **l'écriture sur disque à chaque message** : sans doute la première limite |
| Présence | membres (une seule lectrice, la passerelle) | aucune | rien |
| Invitations | invitations **actives** | 810 000 identifiants | rien, avec une durée courte |
| ACL Mosquitto | rien : motif `%u`, une ligne pour tous | aucune | rien |
| Renouvellement | appareils / 60 jours environ | aucune | rien : environ 170 par jour pour 10 000 appareils |

Ces limites sont **raisonnées, pas mesurées** ; l'étape des essais réels les mesurera. Objectif d'essai proposé, à confirmer : 100
zones et 10 000 appareils inscrits sur une passerelle.

## 11. Vecteurs d'essai

`agent-bus/tests/vecteurs/federation-v1.json`, produit par `generer_federation_v1.py` avec des clés **jetables** et des dates fixes
(champ `maintenant`). Chaque section donne des cas valides et des cas hostiles, avec le **code** de refus attendu. Une réécriture
dans un autre langage doit donner le même verdict **et le même code**. `octets_signes` donne les valeurs intermédiaires, pour
trouver où deux réalisations divergent.
