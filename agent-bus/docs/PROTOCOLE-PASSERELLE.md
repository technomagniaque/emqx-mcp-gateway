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
- Un certificat doit être émis **directement** par une ancre épinglée ; aucune chaîne reçue du réseau n'est suivie. Une organisation a
  deux rangs d'autorités, dans deux champs, avec des clés différentes (`ac_partagee` sinon) :

  | Champ de `confiance.json` | Où est la clé | Ce qu'elle émet |
  |---|---|---|
  | `ac_pem` | **hors ligne**, jamais sur une machine de la zone | tout membre ; aussi des appareils, pour une petite zone sans service d'inscription |
  | `ac_appareils_pem` (obligatoire, `""` s'il n'y en a pas) | en ligne, avec le service d'inscription | `agent-*` et `telephone-*` **seulement** ; tout autre CN : `autorite_non_permise` |

  Le service d'inscription ne démarre pas si son autorité est dans `ac_pem`, ou absente de `ac_appareils_pem`. Contrôleur, sous-contrôleur,
  secours, passerelle et connecteur demandent donc toujours un geste hors ligne.
- **Le type d'un membre est prouvé par le préfixe du CN**, jamais déclaré par le client ni lu dans un message :

| CN | Type | Rôle |
|---|---|---|
| `agent-<machine>` | agent | agent IA |
| `controleur-<zone>` | contrôleur (« principal ») | signe les droits de sa zone et les ordres entre zones |
| `souscontroleur-<machine>` | sous-contrôleur | dirige un **groupe** dans sa zone ; ne signe jamais de droits, ne règle jamais une passerelle, ne donne aucun ordre à une autre zone |
| `telephone-<machine>`, `telephone-<machine>-ordres` | téléphone | clé de transport ; clé d'ordres, qui exige le propriétaire à chaque usage |
| `connecteur-<zone>`, `passerelle-<id>` | pièces techniques | n'écrivent jamais de message |
| `admin-<organisation>`, `admin-<organisation>-<n>` | secours | gardé **hors ligne** : signe droits et révocations si un contrôleur est perdu ou volé |

  Tout autre CN est refusé. L'invitation fixe le type ; ni l'appareil ni son CSR ne le choisissent.
- **Nom qualifié** : `<organisation>/<CN>`. Un CN seul ne dit pas quelle autorité l'a donné ; dès qu'un nom sert à décider, il
  est qualifié. Les deux clés d'un téléphone désignent le même membre, `<organisation>/telephone-<machine>`.
- **Groupe d'un téléphone ou d'un agent** : prouvé par **une seule** valeur `OU` dans ses certificats, `principal` ou le nom de la machine d'un
  sous-contrôleur de son organisation. Absent, double ou mal écrit : certificat refusé (`groupe_invalide`). Dans les droits, un groupe est
  **qualifié** : `<organisation>/<groupe>`. `principal` est un nom réservé : aucun sous-contrôleur ne le porte.
- Les noms de groupes et de sous-contrôleurs suivent la même règle que les zones : identifiant neutre à suffixe aléatoire, nom affiché
  gardé dans la zone. **Jamais un nom de personne** : les zones partenaires voient ces identifiants dans les documents de droits.
- **Noms de zone et d'organisation** : uniques dans la fédération, opaques pour le vérificateur, 48 caractères au plus
  (`[a-z0-9._-]`). L'installateur ajoute un suffixe aléatoire (`maison-x7k2m9qd`) et garde un nom affiché à part ; un nom de
  domaine que l'on possède convient aussi. Une passerelle refuse un nom déjà pris par d'autres organisations.
- **Certificat de lien** : pour ses membres qui ne sont pas des appareils (connecteurs, passerelles voisines), le serveur MQTT de la
  passerelle ne fait confiance qu'à l'AC de **cette** passerelle, qui leur donne un certificat de lien. Deux organisations ne peuvent
  donc jamais présenter le même nom à la passerelle.
  - Il est émis hors ligne par l'autorité `liens` de l'organisation, valable un an. Il nomme le membre en entier et la passerelle, dans un champ `subjectAltName`
    (`agentbus-lien:v1:<organisation>/<CN>:<organisation>/passerelle-<id>`). Un registre retient à qui chaque CN a été donné et le refuse à tout autre.
  - **Mosquitto n'en lit que le CN.** Notre code lit le champ là où il tient le certificat : à l'émission, à l'installation et au démarrage du membre. Au démarrage (et par `--verifier`), un lien d'un autre membre,
    d'une autre passerelle ou expiré est refusé avec sa raison ; il prévient 60 jours avant la fin. La passerelle, elle, ne reçoit
    qu'un nom : un lien fait pour une passerelle ouvre aussi les autres de la **même** organisation, et seule la table des membres de chacune décide de ce qu'elle remet.
  - **Volé**, il permet au pire de lire et de bloquer le courrier de ce membre sur son propre sujet, jamais de signer à sa place ni de lire celui d'un autre.
  - **Le révoquer** : le retirer de la table des membres, ce qui arrête aussitôt ce qui lui est remis ; puis donner à Mosquitto une liste signée par l'autorité `liens` (`crlfile`). Un
    rechargement (`SIGHUP`) ferme la porte sans déranger les autres, mais **ne coupe pas une connexion déjà ouverte** : redémarrer Mosquitto la coupe.
  - **Une liste expirée ferme la porte à tous.** Il lui faut une longue durée et un avertissement bien avant. Si c'est arrivé : la refaire hors ligne, puis recharger.
  - **Le service de la passerelle** entre sur son propre serveur sous un nom réservé, `passerelle-<id>+service`, seul à tout voir. Aucun membre ne peut le porter : une voisine de même CN, venue
    d'une autre organisation, n'a que les droits d'un membre.
    Son certificat vient de la même autorité `liens`, avec son propre champ (`agentbus-service:v1:<organisation>/passerelle-<id>`), et s'inscrit au même registre : il se révoque donc
    comme un lien. Jamais un lien ne passe pour un service, ni l'inverse. Le nom entier tient dans les 64 caractères d'un CN : 45 au plus après `passerelle-`.
  - Une autorité `liens` n'émet que pour les passerelles de sa propre organisation.
  - **L'organisation de toute passerelle visée figure dans `confiance.json`**, même si cette passerelle ne fait que transmettre : l'autorité de son serveur doit être celle écrite là, sinon
    le service ne démarre pas. Le serveur MQTT de la **zone** n'est pas comparé ainsi : il peut avoir une autorité propre au site, étrangère à la fédération.
  - `preparer` (§ 15) écrit les fichiers de Mosquitto et y met la liste. **Pas terminé, ne pas déployer** : la liste arrive avec la configuration signée et `entree` la met en service (§ 5) ; il reste à la refaire avant sa fin, et `verifier`
    prévient avant qu'elle expire.
- **Un appareil n'a pas de certificat de lien.** Il présente son certificat `tls` (§ 7) sur une écoute à part (§ 5), qui n'admet que
  l'autorité des appareils de l'organisation propriétaire : une seule organisation, donc aucun nom en double.
- **Certificat du serveur MQTT d'une passerelle** : CN `passerelle-<id>`, usage `serverAuth` **seul**, émis **hors ligne** par `ac_pem`, avec
  une autre clé que celle qui signe les sauts. Volée, la clé du serveur ne signe donc aucun saut. Pour couper une passerelle, l'outil
  révoque **ses deux** certificats.
- **Certificat d'organisation** : signe les messages de bout en bout ; vérifié par la zone de destination avec
  l'AC de l'organisation d'origine, épinglée dans son fichier de confiance.
- **Une invitation ou un message ne modifie jamais une organisation ou une zone déjà connue.**

**`confiance.json`** : local, jamais reçu du réseau, sauf par un appareil, qui la reçoit scellée avec son invitation (§ 7). Une zone n'y déclare que ce avec quoi elle échange.

```json
{ "v": 1,
  "organisations": { "organisation-a": { "ac_pem": "…", "ac_appareils_pem": "…", "revoquee": false } },
  "zones": { "zone-a": { "organisations": ["organisation-a"], "criticite": "standard|critique|production_critique",
                         "controleurs": { "organisation-a": "claude@serveur-a" } } },
  "certificats_revoques": ["<SHA-256 hex>"] }
```

`controleurs` donne l'adresse du contrôleur de **chaque** organisation de la zone : une zone gérée à deux en a deux. Un message
signé par `controleur-<zone>` doit venir de cette adresse.

**Appareils (téléphones)** : un appareil appartient à **une** zone et à **une** organisation, celle de son propriétaire, même dans
une zone gérée à deux. Seule cette organisation l'invite, le renouvelle et le révoque. Il parle uniquement à une passerelle de son
organisation, jamais par une inscription dans une autre zone. Un agent, lui, parle au serveur MQTT de sa zone. Changer de propriétaire ou de zone : révocation, puis nouvelle
invitation avec de nouvelles clés.

**Listes de révocation** : `{"corps","cert_pem","sig"}`, `corps` =
`{"v":1,"organisation","mandat","version","emis","revoques":["<SHA-256 hex>"],"groupes":["<sous-contrôleur>"],
"pour_zone":"<zone>"|null,"documents_gardes":["<SHA-256 du corps>"]}` ; signature
ECDSA-SHA256 (DER) de `agentbus-revocations-v1\n` + `corps`.

| Signataire | Effet de sa liste |
|---|---|
| `admin-<organisation>` (secours) | tout certificat de l'organisation ; `groupes` admis |
| `controleur-<zone>` | de même, sauf le secours : un contrôleur volé ne peut pas écarter ce qui sert à le révoquer |
| `souscontroleur-<nom>` | seulement les téléphones et agents dont le certificat nomme **son** groupe ; ni lui-même, ni un contrôleur ; `groupes` doit être vide |

- `groupes` : sous-contrôleurs révoqués. Le sous-contrôleur nommé **et tout son groupe** sont refusés aussitôt, partout, zones
  partenaires comprises (`groupe_revoque`). Une empreinte seule ne dirait pas quel groupe couper : pour révoquer un sous-contrôleur,
  l'outil écrit toujours les deux. `principal` y est interdit.
- **Autorité des appareils volée** : un secours ou un contrôleur écrit son empreinte dans `revoques`, et tout ce qu'elle a émis est refusé
  aussitôt, même ce que personne n'a encore vu. Un sous-contrôleur ne le peut pas. L'empreinte d'une ancre de `ac_pem` n'a aucun effet dans
  une liste signée : elle ne s'écarte que dans `confiance.json`. *Coût* : tous les appareils de cette autorité sont à réinscrire, et chaque
  partenaire doit recevoir la nouvelle ancre.
- Chaque signataire a **sa** liste. Elles s'additionnent, et s'ajoutent à `certificats_revoques` sans rien en retirer. Une liste n'agit
  que sur les certificats de **sa** organisation.
- **Un seul résultat, quel que soit l'ordre d'arrivée** : à chaque nouvelle liste, on repart du fichier local et on applique le secours,
  puis les contrôleurs, puis les sous-contrôleurs. La liste d'un signataire révoqué par un rang **supérieur** cesse aussitôt d'agir. Deux
  contrôleurs qui se révoquent l'un l'autre restent révoqués tous les deux ; seul le secours tranche.
- `pour_zone` : la zone au nom de laquelle un contrôleur publie, dont la liste suit alors le mandat ; `null` pour un secours ou un
  sous-contrôleur, en son propre nom. Ce sont deux documents distincts.
- `documents_gardes` : documents honnêtes d'un signataire révoqué, qui restent en vigueur. Un secours en garde de tout signataire ; un
  contrôleur, seulement ceux d'un **sous-contrôleur**. Un document tient si **toutes** les listes qui écartent son signataire le gardent ;
  si un secours l'écarte, seules les listes des secours comptent.
- **Secours volé** : il faut **deux autres** secours, sous deux noms différents, pour le révoquer. Trois clés sont donc recommandées, hors
  ligne, dans des lieux différents, jamais sur la machine qu'elles servent à restaurer. Avec une ou deux clés, un secours volé ne se
  révoque que dans `confiance.json`, chez chacun ; tant qu'il ne l'est pas, il garde tous ses pouvoirs.
- Révoquer un appareil invalide son **certificat**. Son identifiant redevient libre, **sauf en cas de vol** : il est alors bloqué (§ 3).
  Un seul certificat actif par identifiant.
- **Une révocation est définitive.** Ce qu'une liste a écarté le reste, même si la suivante du même signataire ne le redit pas, et même après la fin du certificat qui
  l'a signée (jugé alors à la date `emis`, pour `revoques` et `groupes` seulement). Révoqué par erreur : faire un certificat neuf. Pour une coupure réversible : `suspendus` (§ 3).
  - Elle reste attachée à son signataire : elle tombe s'il est révoqué, et suit les règles du § 12 s'il est déclaré volé. Qui révoque un signataire recopie donc ce qui doit rester.
  - Le membre garde, à côté de la dernière liste, celles qui disent encore quelque chose qu'elle ne redit pas. Une liste plus ancienne arrivée en retard y entre
    aussi : l'ordre d'arrivée ne compte pas. Une ancienne liste entièrement redite s'efface. `documents_gardes` et `listes_levees` ouvrent : seule la plus récente a la parole.
  - *Coût* : la clé d'un ancien certificat de secours, de contrôleur ou de sous-contrôleur, même **expiré**, peut encore signer une liste antidatée et écarter des
    membres, jamais rien ouvrir. Remède, à chaque renouvellement : redire tout dans une liste neuve, révoquer l'ancien certificat (ses listes s'arrêtent), détruire
    l'ancienne clé.
- Version croissante, conservée avec le texte au redémarrage. Avertissement si une organisation n'a rien republié depuis
  **30 jours** : une passerelle retient peut-être une nouvelle liste.
- Un certificat expiré peut quitter la liste, **sauf celui d'un signataire** (secours, contrôleur, sous-contrôleur) : il y reste sans fin. Sinon, un membre neuf, qui ne l'a jamais vu
  révoqué, accepterait de nouveau ses listes antidatées.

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

`corps` : `{"v":1,"zone":"zone-a","avec":"zone-b","mandats":{"organisation-a":1},"version":3,"emis":"…Z","sortie":[règle…],"entree":[règle…],"ouvertures":[accord…]}`,
512 Kio, 500 règles par sens et 2 000 accords au plus. Règle :

```json
{ "types": ["agent"], "auteurs": ["organisation-a/agent-serveur-a"], "groupes": [], "donnees": true, "ordres": false,
  "sujets": ["questions/*"], "signataires_ordres": [], "destinataires": ["claude@*"] }
```

| Champ | Sens | Vide ou absent |
|---|---|---|
| `types` | `agent`, `controleur`, `souscontroleur`, `telephone` ; pas de `*`, il faut les nommer | rien n'est permis |
| `auteurs` | noms qualifiés de clients (sans `-ordres`), ou `*` ; s'ajoute à `types` | rien n'est permis |
| `groupes` | groupes qualifiés de **tout téléphone ou agent de l'échange**, auteur ou destinataire, ou `*` ; la règle doit les nommer tous | rien pour les téléphones et les agents |
| `sujets` | `*`, un sujet exact, ou `préfixe/*` (qui ne couvre pas `préfixe` seul) | rien n'est permis |
| `destinataires` | `*`, `claude@*`, `claude@serveur-b`… Un motif avec instance n'accepte pas une adresse sans instance. `@mon-groupe`, en droits internes seulement : les membres du groupe de l'auteur et leur sous-contrôleur (rien pour le groupe `principal`) | rien n'est permis |
| `signataires_ordres` | noms qualifiés de **contrôleurs** ; dans un document interne, aussi de sous-contrôleurs | aucun ordre, sauf d'un téléphone à son contrôleur |

- **Refus par défaut.** Une règle est jugée **en entier** : on ne combine jamais des morceaux de deux règles. Le refus annoncé est
  celui de la première règle.
- **Signatures** : une par organisation gestionnaire, sans doublon ni tiers, par `controleur-<zone>` ou en secours
  `admin-<organisation>`. Ces certificats durent 2 ans ; leur validité est jugée à la date du jour, donc un certificat expiré
  arrête les échanges. Avertissement **60 jours avant**, dans la zone et chez ses partenaires.
- `role` vaut toujours `autorite`. L'accord d'une personne est dans `ouvertures`, ci-dessous ; l'ancien rôle `confirmation` est refusé.
- La passerelle applique les deux documents (`sortie` de l'origine, `entree` de la destination) et refuse si l'un manque. Le
  connecteur d'origine applique `sortie`, celui de destination `entree` : aucun ne peut accorder le droit de l'autre.
- `version` ne fait que croître ; un même numéro avec un autre texte est refusé.
- **Mandats** : `mandats` donne, pour **exactement** les organisations de la zone, le mandat de leur contrôleur (à partir de 1 ; il augmentera
  quand un autre contrôleur prend le relais, § 12). Le dernier mandat vu est retenu par zone **et** organisation, tous documents
  confondus : un document **nouveau** signé sous un mandat plus petit est refusé (`mandat_depasse`), même s'il n'avait jamais été vu. Un
  document **déjà accepté** reste en vigueur, redémarrage compris. Un mandat plus grand repart avec sa propre suite de versions. Seule exception :
  pendant un relais pour panne, le dernier mandat du principal reste accepté (§ 12).
- Une liste de révocation porte un seul `mandat`. Celle d'un contrôleur suit le mandat de sa zone ; celles du secours et d'un
  sous-contrôleur, qui n'exercent aucun mandat, ne sont comparées qu'à elles-mêmes.
- Version et mandat ne dépassent **jamais `emis` en secondes** (époque Unix) : sinon un contrôleur volé publierait le plus grand numéro
  possible, et plus aucun document honnête ne serait accepté après sa révocation. `emis` ne dépasse pas l'heure locale de plus de 120 s.
- Signature : ECDSA-SHA256 (DER) de `agentbus-droits-v1\n` + `corps` (UTF-8).

**Ouvrir un droit demande l'accord d'un administrateur, règle par règle ; le retirer est immédiat.** Un accord :
`{"texte","cle","sig"}`, comme une preuve (plus bas), préfixe `agentbus-ouverture-v1\n`, `texte` =
`{"v":1,"organisation","zone","avec","emis","sens":"sortie"|"entree","regle":{règle}}`, 64 Kio au plus. `emis` : date UTC de l'accord ; deux
accords pour la même règle ont ainsi deux textes. Daté plus de 120 s après le document qui le contient, il le fait refuser
(`dates_incoherentes`).

| `ouverture` (réglages de la zone) | Règles qui demandent un accord |
|---|---|
| `sensible` (départ, et valeur sans réglages en vigueur) | `ordres: true`, échange avec une **autre** zone, ou zone `critique` ou `production_critique` |
| `toujours` | toutes |
| `jamais` | aucune |

- L'accord vaut pour la règle **exacte**, une liste absente valant une liste vide. Élargir une règle demande donc un nouvel accord.
- Une règle sans accord valable reste dans le document **sans effet** ; l'outil la montre comme « en attente ». Le document entier n'est pas
  refusé : sinon, sans administrateur, on ne pourrait plus rien retirer.
- Zone gérée à deux : chaque organisation juge selon **ses** réglages, et l'accord de chacune est nécessaire.
- Administrateur, `decisions`, perte d'un administrateur, secours révoqué : mêmes règles que pour une preuve. Les accords sont recopiés à
  chaque version. Un partenaire juge lui-même, avec les réglages de la zone ; sans eux, les droits sensibles restent fermés.
- À rejuger dès que les réglages, les identifiants ou les révocations changent. Un document jamais jugé est refusé (`droits_non_confirmes`).
- Un accord pour une autre zone, un autre partenaire ou une organisation étrangère fait refuser le document.
- **Retirer un accord, c'est ne plus l'écrire.** La passerelle retient chaque accord vu (SHA-256 de son texte). Absent d'un document suivant
  du même couple de zones, il est mort : le remettre ne rouvre rien, même signé par le secours. Rouvrir demande un nouvel accord, avec un
  autre `emis`. Un contrôleur volé ne remet donc pas une règle retirée.
- Un retrait vaut par ses signataires. **Révoquer** l'un d'eux annule ses retraits, sauf ceux d'un document gardé : volé, il aurait pu tuer des
  accords honnêtes. L'expiration d'un certificat n'annule rien. L'ordre d'arrivée entre révocation et documents ne change pas le résultat.
- Chaque document redit le retrait de tous les accords qu'il ne contient plus : le premier document d'un nouveau contrôleur reprend ainsi les
  retraits honnêtes du précédent.
- 20 000 accords différents retenus par couple de zones, hors signataires révoqués ; au-delà, `trop_d_accords`. Retirer marche toujours.
- L'outil d'administration **recopie** les accords d'une version à l'autre et prévient avant d'en laisser un.
- *Limites* : une passerelle qui n'a jamais vu l'accord (neuve, base perdue, ou document manqué) ne sait pas qu'il est mort. Entre la
  révocation d'un contrôleur et le premier document de son successeur, seul son propre dernier document pourrait rouvrir une règle, et la
  révocation l'écarte. Une règle avec `*` couvre aussi les futurs membres : l'application le dit avant la signature.

**Droits internes** : même document, avec `avec` égal à `zone`. Tout s'écrit dans `sortie` ; `entree` doit être vide. Il règle ce que les
téléphones et les sous-contrôleurs peuvent faire **dans** la zone. Refus par défaut ; mêmes signatures : un sous-contrôleur ne signe rien.

**Attributions** : un document par sous-contrôleur, signé **comme les droits de la zone**, jamais par lui.
`corps` = `{"v":1,"zone","souscontroleur":"<organisation>/<nom>","mandats","version","emis","telephones":["<id>"],"agents":["<id>"]}`,
préfixe de signature `agentbus-attributions-v1\n`, 1 Mio et 10 000 identifiants au plus.

- L'identifiant **est** le nom de machine du certificat : `telephone-<id>`, `agent-<id>`. L'outil du contrôleur principal le crée, avec un
  suffixe aléatoire. Il est unique dans la zone, tous groupes et types confondus ; un doublon est refusé (`identifiant_en_double`).
- Document absent ou listes vides : le sous-contrôleur n'a aucun membre. Le groupe `principal` n'a pas d'attribution.
- **À chaque message**, la passerelle et le connecteur de la zone d'origine vérifient que l'identifiant est encore confié au groupe écrit dans
  le certificat (`identifiant_non_attribue`). Le retirer de la liste coupe donc son porteur aussitôt. Même contrôle pour un téléphone
  destinataire. Un certificat `principal` dont l'identifiant est attribué à un sous-contrôleur est refusé aussi.
- Passer un identifiant d'un groupe à l'autre se fait en deux temps : retiré du premier, puis ajouté au second.
- Ce document ne sort pas de la zone et de sa passerelle : une zone partenaire ne fait pas ce contrôle.

**Identifiants bloqués, remplacés, suspendus** : `{"corps","cert_pem","sig"}`, préfixe `agentbus-identifiants-v1\n`, 1 Mio au plus.
`corps` = `{"v":1,"organisation","zone","groupe":null|"<nom>","mandat","version","emis","brules":{"mobile-g":1},"preuves":[…],"suspendus":[]}`

- Une machine volée garde un nom bloqué. Sa remplaçante s'appelle `<nom>.r2`, puis `.r3`, jusqu'à `.r9999`. Une autre fin en
  `.r<chiffres>` est refusée partout. Droits, attributions, groupes (`OU` compris), `brules` et `suspendus` ne citent que le nom
  **d'origine** : les droits passent à la remplaçante sans être refaits.
- `groupe` nul : signé par le contrôleur ou un secours, pour toute la zone. Sinon, signé par le sous-contrôleur de ce groupe, pour ses
  membres seulement. Un document n'agit que sur les machines de **son** organisation. Tout autre signataire : `identifiants_non_signes`.
- `brules` : plus grand numéro **mort**. Le plus grand de tous les documents en vigueur compte. Il agit tout de suite, sans preuve, et ne
  redescend pas d'une version à la suivante (`identifiant_oublie`). Sans preuve admise, **aucun** numéro de la machine n'est accepté.
- `suspendus` : réversible ; identifiant, droits et clés restent. La machine d'un contrôleur ne se suspend pas.
- Refus : `identifiant_perime`, `identifiant_suspendu`. Le nom valable n'est donné qu'à l'auteur d'un message qui a le droit d'écrire à
  cette machine ; rien n'est redirigé. Si la zone d'origine ne sait pas de quelle organisation est le destinataire, elle laisse passer ;
  la zone de destination, elle, refuse (`identifiant_indetermine`).

**Preuve** : `{"texte","cle","sig"}`. `texte` = `{"v":1,"organisation","zone","machine":"mobile-g","brule":1,"valable":2}` ; `cle` = clé
publique P-256 (SubjectPublicKeyInfo DER, base64) ; `sig` = ECDSA-SHA256 (DER, base64) de `agentbus-autorisation-v1\n` + `texte`.

- `valable` : `brule` + 1 pour un remplacement, 1 pour lever le vol ; toute autre valeur est refusée. L'application affiche machine, zone et
  action d'après le texte qu'elle a **elle-même** analysé, jamais d'après une phrase reçue.
- Elle ne compte que si `brule` est exactement le plus grand numéro mort : un nouveau vol la rend sans effet. On la recopie à chaque
  publication, sans redemander l'accord. Si un remplacement et une levée portent sur le même numéro, le remplacement l'emporte ; une levée qui ne vient que du document du groupe (ou d'une trace) ne compte pas tant que le contrôleur bloque la machine sans avoir lui-même accepté une levée à son propre plus grand numéro (un accord de responsable recopié dans le document du contrôleur vaut pour lui dans ce seul groupe).
- `cle` et `sig` nuls ensemble : la preuve ne vaut que par `decisions`, ci-dessous. Une seule signature fausse fait refuser le document.

**Réglages de la zone** : `{"corps","signatures","accords"}`, préfixe `agentbus-reglages-v1\n`, signés par des **secours** seulement
(`reglages_non_signes`), un ou deux selon `seuil`. Les zones partenaires les reçoivent aussi. `corps` =
`{"v":1,"organisation","zone","version","emis","levee":true,"ouverture":"sensible","nomination":"secours","seuil":1,"successeur":"principal_et_administrateur","vol":1,"secours_partage":"deux_juges","genres":["telephone","cle_materielle"],
"administrateurs":{"<nom exact>":{"genre","groupe":null,"cle":"<SHA-256 de la clé publique DER>"}},"decisions":["<SHA-256 du texte d'une preuve>"]}`

| Champ | Effet | Départ conseillé |
|---|---|---|
| `levee` | `false` : aucun vol n'est levé, **même ceux qui l'étaient déjà** | `true` |
| `genres` | genres dont la preuve compte : `telephone`, `cle_materielle`, `phrase` (clé dans un fichier chiffré) ; liste vide refusée | les deux premiers |
| `administrateurs` | clés dont la preuve compte ; une clé n'a qu'un nom | téléphone ou clé, au choix |
| `decisions` | textes de preuve que le secours accepte lui-même | vide |
| `ouverture` | droits qui demandent l'accord d'un administrateur : `sensible`, `toujours`, `jamais` | `sensible` |
| `nomination` | qui **ajoute** un administrateur : `secours` seul, ou aussi `principal_et_administrateur` (plus bas) | `secours` |
| `seuil` | clés à réunir pour changer ces réglages : `1`, un secours ; `2`, deux secours, ou un secours et un administrateur | `1` ; `2` dès qu'un primaire est nommé |
| `successeur` | qui confirme les successeurs du principal : `principal_et_administrateur`, ou `principal` seul (§ 12) | `principal_et_administrateur` |
| `vol` | qui déclare le principal volé : `1`, `2` ou `3` (§ 12) | `1` |
| `secours_partage` | qui écarte un secours servant à plusieurs zones : `deux_juges`, ou `un_administrateur` d'une seule zone (§ 12) | `deux_juges` |
| `groupe` (d'un administrateur) | `null` : toute la zone ; un nom : **responsable** de ce groupe seulement | `null` |

- **Seuil de deux clés** (`seuil_non_atteint`). `accords` : quatre au plus, `{"cle","sig"}`, signature du même `corps` avec le préfixe
  `agentbus-reglages-accord-v1\n`. Il s'ajoute à un secours et ne le remplace jamais. Seul compte un administrateur en règle, nommé **par le
  secours** pour toute la zone dans les réglages **en place** : ni un nommé à deux, ni un responsable de groupe, ni celui que le nouveau document
  ajoute.
  - Le seuil **en place** juge le document suivant, même pour revenir à `1`. Monter à `2` demande aussi les deux clés : sinon une zone qui n'en a
    qu'une se fermerait elle-même.
  - Aucune révocation ne le fait descendre. Si les réglages en place tombent avec leur secours, leur seuil reste, mais leurs administrateurs ne
    comptent plus : il faut alors deux secours. S'il n'en reste qu'**un** de valable, il peut encore révoquer, mais plus régler la zone : il faut
    d'abord un nouveau certificat de secours, fait avec l'AC hors ligne. L'outil l'annonce **avant** la révocation.
  - Révoquer un contrôleur demande toujours un seul secours.
  - *Limite* : une passerelle qui n'a jamais vu les réglages croit les premiers reçus. Les partenaires s'échangent donc les réglages en
    vigueur en même temps que `confiance.json`.
- **Responsable d'un groupe** : sa preuve remplace ou lève une machine de son groupe, publiée par le contrôleur ou par son sous-contrôleur. Elle
  ne compte ni ailleurs, ni pour ouvrir un droit, ni pour nommer. Son sous-contrôleur peut aussi le bloquer. La passerelle retient cette
  portée avec la preuve : recopiée après sa perte, elle ne s'étend pas. `principal` est refusé : `null` désigne toute la zone.
- Sans réglages en vigueur : ni remplacement, ni levée. Bloquer et suspendre marchent toujours.
- Le contrôleur seul ne remet donc rien en service : volé, il pourrait inscrire le téléphone du voleur dans le groupe `principal`.
- Un administrateur se juge sur `brules` et `suspendus` de la zone, jamais sur une preuve. Bloqué, il ne revient que par le secours, sous un
  nouveau numéro. Une clé sans téléphone n'est membre de rien : aucune machine ne porte son nom (`nom_de_cle`).
- **Administrateur perdu** : une preuve déjà admise tient, même après un redémarrage ; une preuve jamais vue est refusée. Une passerelle neuve
  refuse donc ce que les autres acceptent, jusqu'à la reprise dans `decisions`. Une preuve douteuse se tue en bloquant son numéro.
- **Secours révoqué** : ses réglages tombent, et avec eux toutes les preuves admises grâce à eux, sauf s'ils sont gardés.
- *Limite* : pour le document d'un contrôleur, si son signataire est révoqué sans que le document soit gardé ni recopié, ses blocages tombent.
  Pour le document d'un groupe déjà admis (`groupe` non nul), la passerelle garde en mémoire le dernier document admis par certificat signataire (`traces_groupe`) : lorsque le certificat ou son groupe est révoqué ou qu'il expire, il ne peut que fermer et s'efface au-delà d'un document gardé (`--garder`) de la même série (même nom de signataire) ; machine par machine, les documents en vigueur l'emportent s'ils bloquent un numéro au moins égal, sinon le plus grand numéro des traces (puis la trace la plus récente à égalité) avec sa seule preuve — sans reprendre une levée si la machine a déjà un numéro mort dans les documents en vigueur (jamais les suspensions, ni les machines hors du groupe). Un vol s'écrit donc toujours
  **aussi** dans une liste de révocation.
- **Taille** : 1 Mio, soit environ 2 300 machines remplacées à la fois. Seule la preuve du **dernier** blocage d'une machine sert : l'outil
  retire les plus anciennes, et celles des machines qui ne reviendront pas ; leur blocage reste (`brules` : 10 000 noms). L'outil avertit aux
  trois quarts. Au-delà, le propriétaire confie des machines à des sous-contrôleurs, dont chacun a son propre document, ou donne un nom
  neuf à certaines.
- `controleur-<zone>` ne porte pas de nom de machine : l'empreinte révoquée et le mandat le bloquent, pas le numéro.

**Nominations** (`principal_et_administrateur`) : `{"corps","cert_pem","sig"}`, préfixe `agentbus-nominations-v1\n`, 256 Kio et 100
nominations au plus, signé par le contrôleur ou un secours (`nominations_non_signees`). Les zones partenaires les reçoivent aussi.
`corps` = `{"v":1,"organisation","zone","mandat","version","emis","nominations":[{"texte","cle","sig"}]}` ; chaque `texte` =
`{"v":1,"organisation","zone","nom","genre","cle","groupe","emis"}`, 4 Kio au plus, signé par un administrateur en place avec le préfixe
`agentbus-nomination-v1\n`. Le `cle` du texte est l'empreinte de la clé **nommée**. `emis` : même règle que pour un accord.

- Il faut les deux : contrôleur et administrateur. Volé seul, aucun ne nomme personne. Avec le réglage `secours`, le document est sans effet.
- Seul un administrateur nommé **par le secours**, pour toute la zone, peut accepter : un nommé n'en nomme pas d'autre.
- Le document **ajoute** seulement. Un nom d'origine ou une clé déjà nommés par le secours y sont ignorés : un administrateur bloqué ne revient
  que par le secours. Un nom ou une clé cités deux fois font refuser le document.
- **Retirer** un nommé : bloquer son nom. L'enlever du document ne suffit pas contre un contrôleur volé, qui peut le remettre.
- **Ce qu'un nommé a signé tombe avec sa nomination.** Preuves et accords admis grâce à lui ne comptent que tant qu'un document qui le nommait
  tient : signataire non révoqué, ou document gardé. La même nomination reprise par le secours ou par le nouveau contrôleur les fait
  compter de nouveau. Un nommé seulement perdu ou bloqué garde ses anciennes signatures, comme tout administrateur.
- **Un retrait garde la voix.** Signé par le contrôleur seul, il enlève aussitôt tous les droits du nommé, mais celui-ci peut encore déclarer le vol
  de ce contrôleur-là (§ 12), et rien d'autre. Un secours, ou un autre administrateur de toute la zone, enlève aussi la voix : champ facultatif
  `accords`, comme pour les réglages, préfixe `agentbus-nominations-accord-v1\n`. L'intéressé ne confirme pas son propre retrait.
- Administrateur qui a accepté, puis perdu : le nommé reste, comme pour une preuve. Contrôleur révoqué : son document tombe, et tous les nommés
  avec, jusqu'à ce que son remplaçant ou le secours le reprenne. L'outil montre alors chaque nommé avant de le reprendre.
- *Limite* : contrôleur **et** administrateur volés ensemble nomment un complice. Révoquer le contrôleur le retire, avec tout
  ce qu'il a signé. L'outil ne reprend donc un nommé qu'après avoir demandé qui il est.

**Clés d'ordres des téléphones** : `{"corps","cert_pem","sig"}`, préfixe `agentbus-cles-ordres-v1\n`, 1 Mio et 1 000 téléphones au plus.
`corps` = `{"v":1,"organisation","zone","groupe":null,"mandat","version","emis","cles":{"<nom exact>":{"cle":"<SHA-256 de la clé publique DER>","depuis","accords":[accord…]}}}`.
`groupe` : `null`, signé par le contrôleur ou un secours ; sinon le groupe du **sous-contrôleur** qui signe (`cles_ordres_non_signees`).

- **Une clé ne compte qu'avec l'accord d'un administrateur**, vérifié par chaque passerelle **et** par le destinataire de l'ordre (vecteurs `cles_accordees`). Le contrôleur seul pourrait sinon inscrire la sienne et
  donner des ordres présentés comme ceux d'une personne. Accord : `{"texte","cle","sig"}`, comme une preuve, préfixe `agentbus-cle-ordres-accord-v1\n`, `texte` =
  `{"v":1,"organisation","zone","groupe","machine","cle","emis"}`, 4 par clé au plus.
  - Qui accorde : la même règle que pour ouvrir un droit (plus haut) : un administrateur de **toute** la zone, ou le secours par `decisions`. Sans réglages en vigueur, aucune clé ne compte. **Toujours exigé**, même si
    `ouverture` vaut `jamais`, et même dans un document signé par un secours.
  - Un accord signé avec la clé qui signe le document ne vaut rien, même si cette clé est aussi nommée administrateur.
  - Une clé sans accord valable reste dans le document, sans effet (`cle_ordres_inconnue`) ; les autres comptent. Un accord pour une autre clé, machine, zone, organisation ou un autre groupe fait refuser le
    document (`champ_invalide`), une signature fausse aussi (`signature_invalide`).
  - **Retirer une clé n'attend personne.** Un accord absent d'une version suivante est mort, comme pour un droit : remettre la clé demande un nouvel accord. Un accord vu avant la perte de son
    administrateur compte encore.
- L'autorité des appareils est en ligne : son certificat ne suffit pas pour un ordre. Un ordre signé par un téléphone dont la clé n'est pas ici est
  refusé (`cle_ordres_inconnue`). Le **destinataire** le vérifie toujours lui-même ; la passerelle aussi, sans que cela le remplace.
- Le contrôleur n'inscrit qu'une clé dont il a vérifié le témoin (§ 7). Pour un téléphone certifié hors ligne, l'outil d'administration l'ajoute.
- Le document d'un sous-contrôleur ne compte que pour les téléphones de **sa liste d'attribution en vigueur** ; il est ignoré pour tout autre nom.
  Sans cette liste, il ne compte pour aucun : le destinataire doit donc l'avoir aussi.
- Un téléphone nommé dans les deux documents : la clé du **contrôleur** l'emporte. Si elles diffèrent, c'est une alerte qui nomme la machine et les
  deux signataires (`desaccords_de_cles`). Un sous-contrôleur qui réinscrit son téléphone peut être bloqué par une vieille entrée du
  contrôleur : le refus le dit, et le contrôleur la retire en publiant son document suivant sans ce téléphone.
- **Une clé ne change que par une nouvelle invitation.** Le renouvellement garde la même clé. Mais la clé d'ordres d'un téléphone Android meurt quand on
  y ajoute une empreinte ou un visage : il faut alors une nouvelle invitation.
- Contrôleur éteint pendant l'inscription : l'appareil est inscrit, ses ordres sont refusés jusqu'à la publication de sa clé.
- Contrôleur révoqué : son document tombe. L'outil montre chaque clé, avec sa date, avant de la reprendre. Les listes d'attribution qu'il a signées
  tombent aussi : les ordres des téléphones de chaque groupe attendent que le secours ou le nouveau contrôleur les reprenne.
- *Limite* : seuls les **ordres** sont protégés. Qui vole l'autorité des appareils peut encore envoyer des **données** au nom d'un agent ou d'un
  téléphone, jusqu'à la révocation de cette autorité.

**Groupes et héritage** : un téléphone ou un agent n'a jamais plus de droits que le sous-contrôleur de son groupe.

1. La demande telle quelle doit être permise par une règle.
2. Si l'auteur est du groupe G, le même message **écrit par `souscontroleur-G`** doit l'être aussi.
3. Si le destinataire est du groupe G, le même message **adressé à la machine G** doit l'être aussi. Seule la machine est comparée : le
   sous-contrôleur peut faire tourner un autre programme (`kind`) que le téléphone.

- Chaque point demande une règle **entière**. Un échec des points 2 ou 3 donne `heritage_refuse`.
- Groupe `principal` : point 1 seulement. Entre un membre et **son** sous-contrôleur, dans leur zone : point 1 seulement.
- Une zone ne juge que **ses** groupes : le groupe d'un auteur étranger n'est pas comparé à `groupes`. L'héritage de l'auteur (point 2)
  vaut par contre des deux côtés, `sortie` et `entree`.
- Le groupe d'un auteur vient de son certificat. Celui d'un destinataire vient des attributions ou, pour un téléphone, de la table des
  membres de la passerelle.
- *Limite* : un agent destinataire qui n'est dans aucune attribution n'est pas jugé par `groupes`, seulement par `destinataires`.

**Ordres** :

| Qui | Vers | Conditions |
|---|---|---|
| contrôleur d'une zone | contrôleur d'une **autre** zone | `ordres: true` et `signataires_ordres`, des deux côtés |
| contrôleur ou sous-contrôleur | client de **sa** zone, sauf téléphone | `ordres: true` et `signataires_ordres` dans le document interne |
| téléphone, avec sa clé `-ordres` | **son** contrôleur seulement : celui de son organisation (groupe `principal`), ou la machine de son sous-contrôleur | `ordres: true` pour son groupe dans le document interne ; `signataires_ordres` n'est pas consulté |
| agent | personne | un agent ne signe jamais d'ordre dans une enveloppe |

Un ordre n'est **jamais** remis à un téléphone. Avant d'accepter l'ordre d'un sous-contrôleur, le hub de l'agent vérifie **lui-même**
l'enveloppe et le document interne signé (exigence de l'étape du relais).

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

**Chemins** : la forme dépend de l'auteur et du destinataire.

| De | Vers | Chemin complet | Droits appliqués |
|---|---|---|---|
| agent, contrôleur | autre zone | `connecteur-<origine>` → passerelle(s) → `connecteur-<destination>` | `sortie` : connecteur d'origine et passerelle ; `entree` : passerelle et connecteur de destination |
| téléphone | autre zone | **sa** passerelle → … → `connecteur-<destination>` | `sortie` et `entree` : passerelle, puis de nouveau connecteur de destination |
| téléphone | sa zone | sa passerelle → `connecteur-<zone>` | document interne : passerelle et connecteur |
| agent, contrôleur | téléphone de sa zone | `connecteur-<zone>` → passerelle → téléphone | document interne : passerelle |
| autre zone | téléphone | `connecteur-<origine>` ou passerelle du téléphone d'origine → … → **sa** passerelle → téléphone | `sortie` et `entree` : passerelle |
| téléphone | téléphone de sa zone | sa passerelle → téléphone | document interne : passerelle |

- **Dépôt** : l'auteur remet l'enveloppe avec `chemin: []`. Un téléphone la dépose à sa passerelle, son identité mTLS étant celle de
  l'auteur ; les autres clients la déposent à leur connecteur.
- **Premier saut** : `connecteur-<zone_origine>`, d'une organisation qui gère cette zone. Si l'auteur est un téléphone, c'est
  obligatoirement une passerelle de la **même organisation** que lui, et jamais un connecteur. Ensuite, seulement des passerelles.
- **Un connecteur refuse** un message dont `zone_destination` n'est pas sa zone.
- `zone_origine` = `zone_destination` n'est admis en chemin que si l'auteur ou le destinataire est un téléphone.
- **Nom de sa passerelle** : le téléphone le lit dans le certificat du serveur MQTT auquel il est connecté, vérifié par `ac_pem`
  (`Confiance.verifier_serveur`, vecteurs `serveurs_mqtt`) : `<organisation>/<CN>`. C'est le « déposant », que le dernier saut doit
  nommer. L'adresse jointe (`acces`) n'est pas comparée au certificat : elle peut changer, et le nom prouvé suffit.
- **Chez le téléphone** : le dernier saut est une passerelle de **son** organisation, `zone_destination` est sa zone, `vers` le désigne. Il
  vérifie tout ce qu'il connaît (fausse signature d'une organisation connue, organisation révoquée : refus). Si l'origine lui est inconnue,
  il s'en remet à sa passerelle, dont la signature couvre le corps et la suite des sauts ; il affiche alors « **attesté par ta
  passerelle, signature d'origine non vérifiée** ».
- *Limite connue et acceptée* : la passerelle de son organisation pourrait inventer un message d'une autre zone vers ce téléphone, jamais
  un ordre.

**Refus communs** : passerelle déjà présente dans le chemin (nom qualifié), plus de **8** sauts, message expiré (tolérance
d'horloge : **120 s**), durée de vie de plus de 10 minutes, enveloppe de plus de **60 Kio**, auteur qui ne correspond pas au
certificat, organisation qui ne gère pas la zone d'origine **ou celle du premier saut**, identité mTLS du déposant différente du
dernier saut, `suivant` qui n'est pas celui qui reçoit, et rejeu. Clé d'anti-rejeu : organisation, zone d'origine et
`id`, un seul passage par récepteur ; elle est gardée jusqu'à `expire` + 120 s, redémarrage compris.

**Avis de refus** : la passerelle répond sur `descente` au **déposant** `{"v":1,"avis":{"id","code","raison"}}` (`id` : `null` si le texte est
illisible) ; le connecteur le transmet à l'auteur, qui sait donc pourquoi rien n'est arrivé. Une passerelle qui reçoit l'avis d'une voisine le
rend à celui qui lui avait déposé le message, une seule fois, et seulement si elle avait confié ce message à **cette** voisine. Elle garde le `code` et remplace
le texte libre par le sien. Un avis n'a jamais de réponse : deux passerelles s'en renverraient sans fin.

- Ce que refusent les documents de la zone d'**arrivée** donne toujours `destinataire_refuse`, sans dire si le destinataire existe ; la vraie raison
  reste dans le journal de la passerelle. Seule exception : le nouveau numéro d'une machine remplacée, dit à qui a le droit de lui écrire.
- Une zone inconnue et une zone sans accord avec la sienne donnent toutes deux `droits_absents`.
- `rejeu` n'est pas un échec : le message était déjà pris en charge. `file_pleine` : à représenter plus tard, avant `expire`.

**Connecteur** (`connecteur.py`) :

- Il ne signe son saut qu'au moment de l'envoi, car le saut nomme la passerelle : si elle ne répond pas, il signe pour une autre. La taille, saut
  compris, est contrôlée dès le dépôt.
- Il remet un avis à l'auteur **une seule fois**, et seulement pour un message que cet auteur a déposé. Il n'en garde que le `code`
  (`[a-z][a-z0-9_]*`, 64 caractères au plus) : la `raison` est un texte libre d'un tiers, elle n'est **jamais** montrée à un agent IA.
- Pour l'auteur `telephone` d'une autre zone, il juge aussi `sortie` : aucun connecteur ne l'a fait avant lui.

**Plusieurs passerelles** (`relais.py`) : celle à qui l'origine dépose applique `sortie`, celle qui remet au connecteur ou au téléphone applique
`entree`, et une passerelle de passage n'applique aucun droit, car elle n'a pas les attributions de ces zones. Le premier saut prouve que `sortie` a été
jugée. Toutes vérifient signatures, chemin, dates et rejeu, et que le déposant représente la zone d'origine (`zone_non_representee`).

### Remise des documents signés

Sur les mêmes sujets que les messages (`montee`, `descente`), au plus 8 Mio par texte. Un téléphone n'échange pas de documents (`type_refuse`) : il reçoit les
révocations (§ 7).

1. À chaque connexion, puis toutes les dix minutes, **chacun** envoie sa liste : `{"v":1,"inventaire":{"<emplacement>":["<empreinte du corps>","<SHA-256 du
   texte>"],…}}`.
2. L'autre renvoie ce qui manque ou diffère : `{"v":1,"documents":[{"genre":"droits","texte":"<document signé>"},…]}`, un nouveau texte après 1 Mio.
3. Un document nouveau et juste repart aussitôt vers les autres membres qui ont le droit de le voir ; un texte déjà connu ne repart pas.

- **Celui qui apporte ne prouve rien** : chaque document se juge sur ses signatures et ses numéros.
- **L'ordre d'arrivée ne compte pas.** Les documents se jugent par date de signature ; un document refusé parce qu'une pièce manque attend, et se représente
  à chaque lot suivant : 200 documents, 16 Mio et 40 essais au plus par membre qui les apporte. L'attente n'est qu'en mémoire : la liste suivante redemande.
- **Un nouveau venu fait confiance aux mêmes que les autres** : ce qui a servi à juger voyage aussi. L'acte accompagne la liste de l'intérimaire ;
  d'anciennes nominations (`anciennes_nominations`) laissent à un administrateur retiré par l'accusé seul sa voix contre lui, et rien d'autre ; un retour du
  principal se juge sans la déclaration ou la liste qui le garde.
- **Chacun ne voit que ses zones** : tout de sa zone ; d'une autre zone, seulement si des droits existent **dans les deux sens**, ce qui sert à juger
  ses messages, jamais ses attributions ni ses droits avec elle-même ou avec d'autres. Un connecteur ne donne jamais à une passerelle les documents d'une zone partenaire.
- **Au plus 50 documents par message.** Un document en attente n'est rejugé qu'à un envoi du même membre, ou quand une pièce nouvelle est acceptée. Une signature
  fausse est refusée pour de bon.
- **Débit par membre** (`Debit`) : réserve de 1000, remplie de 30 par seconde. Un message coûte 1, plus 1 par 16 Kio, plus 1 par document, ou 10 pour une liste. Réserve
  vide : `debit_depasse`, sans réponse, sauf à un téléphone. Les autres membres ne sont pas gênés. Le propriétaire règle ces deux nombres dans la configuration signée (§ 5).
- **Entre passerelles** : une voisine reçoit aussi la moitié d'accord signée **avec** une zone qu'elle représente. Sinon, deux passerelles qui ont chacune une moitié
  attendraient l'autre pour toujours. Un connecteur ne voit rien d'une autre zone avant l'accord complet.
  **À dire au propriétaire quand il signe** : « La passerelle qui dessert zone-b apprend tout de suite que votre zone existe, et tout le contenu de cet accord :
  auteurs, sujets et destinataires permis. » Le document ne va qu'aux passerelles inscrites comme représentant zone-b, de proche en proche jusqu'à elle.
- **Accord neuf** : dès que les droits existent dans les deux sens, chacun reçoit aussi ce que l'autre zone avait déjà déposé.
- **Passerelle qui retient** : elle ne peut rien inventer. Si une liste ne montre toujours pas un document déjà remis après la liste précédente, le connecteur le
  signale à son contrôleur, avec le nom de la passerelle.

## 5. Sujets MQTT sur la passerelle

| Sujet | Qui publie | Qui lit |
|---|---|---|
| `federation/v1/montee/<cn>` | le membre `<cn>` seulement | la passerelle |
| `federation/v1/descente/<cn>` | la passerelle | le membre `<cn>` seulement |
| `federation/v1/presence/<cn>` | le membre `<cn>` (retenu, testament) : `1`, `1 pris` (§ 9) ou `0` | **la passerelle seulement** |

**Téléphone** : dans ces trois sujets, `<cn>` est le sujet entier de son certificat `tls`, écrit `OU=<groupe>,CN=telephone-<machine>`, par exemple
`federation/v1/descente/OU=principal,CN=telephone-mobile-g`. Partout ailleurs (enveloppes, `chemin`, configuration), c'est son CN. Essais `test_telephone_ailleurs.py`.

- Les téléphones entrent par une écoute **à part**, avec son propre port, qui n'admet que les autorités des appareils de l'organisation. Mosquitto y prend pour nom le sujet entier
  (`use_subject_as_username`), et le CN seul sur l'écoute des liens. Les deux formes ne se confondent jamais : l'autorité des appareils ne peut donner à personne le nom d'un connecteur, d'une
  voisine ou du service. **Un nom dit donc aussi quelle autorité l'a donné.**
- La passerelle n'écoute un téléphone que sous ce nom, avec le groupe inscrit dans sa table et dans sa propre organisation. Un nom nu `telephone-…` est ignoré.
- L'identifiant MQTT est imposé, comme pour tous : celui que l'application propose ne compte pas.

**Révocation à l'entrée** (`entree.py`, essais `test_entree.py` sur un vrai Mosquitto) : `mqtt-agent-bus entree --fichier entree.json`, sous le compte du Mosquitto de la passerelle, met en service ce qui est
déposé dans le dossier commun, regardé toutes les 5 secondes.

| Fichier déposé | Écrit par | Vaut par |
|---|---|---|
| `telephones.crl` | service d'inscription, à chaque appareil révoqué et chaque jour | signature de l'autorité des appareils |
| `revoques.crl` | passerelle, d'après sa configuration signée (`liste_des_liens`, plus bas) | signature de l'autorité `liens` |
| `ac-appareils.pem` | passerelle, sans une autorité des appareils révoquée | ne peut que **retirer** des autorités données par `preparer` |

- Une liste fausse, expirée, datée dans le futur ou plus ancienne que celle en place ne change rien. Qui écrit dans ce dossier peut au pire fermer une porte.
- La porte se ferme tout de suite (rechargement). Pour couper une connexion déjà ouverte, ce Mosquitto **redémarre** : tous les membres se relient de nouveau en quelques secondes. Seulement pour un numéro
  révoqué de plus ou une autorité retirée, et une fois par minute au plus. systemd ou launchd doit donc le relancer toujours (modèles `mqtt-agent-bus-mosquitto`).
- Sans aucune liste encore, l'écoute des téléphones reste **fermée** ; celle des liens est ouverte. Une liste vit 91 jours, plus que tout certificat d'appareil. *Limite* : 91 jours sans service d'inscription, et
  plus aucun téléphone n'entre ; il aurait déjà fallu renouveler leurs certificats.
- **`telephones.posee.crl`** : rendu au dossier une fois la liste en service et les anciennes connexions coupées. **Un nom de téléphone révoqué ne se redonne qu'ensuite** (`nom_a_liberer`, § 7), sinon l'ancien
  lirait le courrier du nouveau. Sans ce programme, il attend la fin des certificats.
- *Limites* : un nom d'agent révoqué attend toujours la fin de son certificat, car le serveur d'une zone ne lit pas ces listes.

**Serveur MQTT d'une zone** (`entree_zone.py`, essais `test_entree_zone.py` sur un vrai Mosquitto) : le même programme `entree`, avec le dossier écrit par `preparer serveur-de-zone --entree <fichier>`. Le
connecteur, préparé avec le même `--entree`, y dépose ses documents signés, comme la passerelle pour l'inscription (§ 9).

- Une machine **bloquée**, **suspendue**, d'un groupe révoqué ou **retirée de la liste de son groupe** perd tout droit de lire et d'écrire (`topic deny #`), en quelques secondes et **même déjà reliée**. Aucune autre n'est coupée. Cela vaut quelle que
  soit l'autorité qui l'a certifiée. Un sous-contrôleur n'arrête ainsi que les agents de sa liste d'attribution. Une suspension levée rend l'accès.
- **Groupe de chaque machine** : `preparer` l'écrit dans `entree.json` (`machines`), tel qu'il est dans son certificat. La règle est celle de la passerelle (§ 3) : ce groupe doit être celui de la liste
  d'attribution en vigueur, `principal` pour une machine qui n'est dans aucune. Sans liste, un groupe est **fermé** : dès le dossier préparé, après une perte de la base, et après une restauration, jusqu'à un
  dépôt neuf du connecteur. Remise dans la liste, la machine revient. Une remplaçante suit le nom d'origine. Ce qui attendait une machine **absente** au moment du retrait ne lui est pas remis.
- *Coupure au blocage* (`coupure` dans `entree.json`, `true` par défaut ; `--sans-coupure` à `preparer serveur-de-zone`) : une machine encore **reliée** au moment du retrait ou du blocage, et en retard dans sa lecture, pourrait recevoir ce qui l'attendait déjà : 1000 messages ou 32 Mio au plus, la première limite atteinte
  (`max_queued_messages`, `max_queued_bytes`). Ils lui étaient permis à leur envoi. **Rien d'écrit après ne lui parvient**, et ce reste est perdu dès que sa connexion est coupée. Mosquitto ne sait pas couper une seule connexion par sa configuration :
  - avec `coupure: true` (défaut), dès qu'un numéro bloqué de plus (`Identifiants.blocages`, clé `organisation/machine` pour les membres concernés) ou un groupe révoqué de plus apparaît (même si `acl` n'a pas changé), `entree` ferme d'abord la porte (`SIGHUP`) tout de suite, note la coupure due et les blocages (suivant aussi ceux qui tombent, hors base restaurée) avec l'identité du serveur en marche dans `entree-etat.json` **avant** d'envoyer `SIGTERM` (une fois par minute au plus, sans double arrêt avec le retrait d'autorité des appareils), et considère la file vide dès que ce serveur n'est plus en marche (comparaison par égalité). Jamais de coupure pour un retrait de liste (`attribuer`), une suspension, une levée, une remplaçante ou un redémarrage d'`entree` ;
  - avec `--sans-coupure` (`coupure: false`), `entree` ne redémarre pas Mosquitto et journalise la machine concernée avec la limite (« une machine encore reliée peut recevoir ce qui l'attendait déjà »). `bloquer` rappelle ces deux comportements, et `attribuer --retirer` dit la limite.
- **Un agent révoqué par l'empreinte de son certificat ne l'est pas ici** : ce serveur ne lit que des noms, et une liste ne dit que des empreintes. Il faut aussi `bloquer` son nom ; `revoquer` le rappelle.
- Ces documents sont rejugés ici, avec leurs numéros : le dépôt ne rouvre rien. S'il vieillit de plus de 10 minutes, les refus restent et le journal le dit ; la zone n'est pas fermée.
- Le connecteur et ce serveur doivent être sur la même machine, ou partager ce dossier.
- **EMQX, ou tout autre serveur** : ce programme n'y peut rien. À **chaque** blocage, suspension ou révocation d'un agent, son administrateur doit : 1. refuser le nom `agent-<machine>` (dans EMQX, le bannir comme
  *username*, sans date de fin, ou au moins jusqu'à la fin de son certificat) ; 2. couper sa connexion en cours ; 3. vérifier qu'il ne revient pas ; 4. lever le refus si la suspension l'est. Le
  serveur doit prendre pour nom le CN du certificat, sinon ce refus ne vise rien. *D'après la documentation connue, non essayé ici.*

La passerelle ne communique la présence d'une zone à une autre que si un document de droits existe **dans les deux sens** entre
elles : personne ne voit la liste des clients.

Une zone est **présente** quand son connecteur est relié à une passerelle. Aucun téléphone, agent ni machine n'est nommé, et un téléphone ne reçoit
rien. La liste est toujours complète : une zone partenaire qui n'y est pas n'est pas là.

| Destinataire, sur `descente` (ou `montee` chez une voisine) | Message | Contenu |
|---|---|---|
| Connecteur | `{"v":1,"presentes":["zone-b"]}` | les partenaires de sa zone qui sont là |
| Passerelle voisine | `{"v":1,"presentes":{"zone-b":["organisation-b/passerelle-3","organisation-b/passerelle-2"]}}` | les partenaires des zones qu'elle représente, avec le chemin de la nouvelle |

- Le chemin finit par la passerelle qui parle, 8 au plus. Une passerelle ignore un chemin où elle figure déjà : une zone partie ne survit donc pas dans
  une boucle. Elle ignore aussi toute zone que cette voisine ne représente pas dans sa table.
- Annoncé à chaque changement et à chaque connexion, et redit à qui envoie son inventaire (§ 4) : une annonce faite avant que l'autre ne soit abonné se perd. Le chemin apprend à une voisine le nom des passerelles traversées,
  comme le font déjà les messages (`chemin`).
- C'est une **indication**, non signée : elle ne donne ni ne retire aucun droit, et un message se dépose de la même façon quand l'autre zone est absente.
- Lien coupé : le connecteur oublie ce que cette passerelle disait. Sans aucune passerelle, la réponse est « inconnu », pas « absente ».
- *Prévu, non codé* : la montrer aux agents de la zone, et un réglage du propriétaire pour ne pas dire sa présence.

**Le serveur de la zone n'admet que les autorités d'une seule organisation**, celle qui le tient (`mosquitto.autorites_zone`). Mosquitto ne lit que le CN, et chaque organisation donne les
siens comme elle veut. *Pas codé* : faire entrer sur ce serveur les machines d'une seconde organisation qui gère la même zone ; l'outil refuse une telle zone.
Une machine n'y a qu'**une** connexion, celle de son hub, par où passent tous ses agents et ses sessions MCP. Les modes sans hub (`gateway`, `check --direct`) couperaient ce hub : ils n'ont
pas leur place sur ce serveur.

**Sur le serveur de la zone**, le connecteur a ses propres sujets :

| Sujet | Qui publie | Qui lit |
|---|---|---|
| `federation/v1/depot/<cn>` | le client `<cn>` seulement, une enveloppe signée | le connecteur |
| `federation/v1/documents/<cn>` | le client `<cn>` seulement, un lot de documents signés (§ 4) | le connecteur |
| `federation/v1/refus/<cn>` | le connecteur : `{"v":1,"code":"…","id":"<id refusé>"}`, `pris` (§ 9), ou la réponse à un lot de documents | le client `<cn>` seulement |
| `federation/v1/remise/<cn>` | le connecteur, des documents signés demandés par une liste (§ 12) | le client `<cn>` seulement |
| `<préfixe>/msg/<machine>/…/<cn du connecteur>` | le connecteur, un message ou un avis pour un agent, sous la forme ordinaire du bus (§ 6) | le hub de cette machine |

**Alertes** (essais `test_alertes.py`) : relais, blocage tardif, configuration refusée ou à relire. Le connecteur en fait un message ordinaire pour l'agent
contrôleur de la zone, signé comme les autres (§ 6) et sans sujet à part ; le hub montre `zone.alerte` avec `verifiee`.

- Écrite en base avant l'envoi, représentée au plus toutes les six minutes, elle survit à l'arrêt du connecteur, du serveur et du hub. Elle ne s'oublie que
  **lue par l'agent**, ou après sept jours (le journal du connecteur le dit alors).
- Un relais se dit à tous ceux qui gèrent la zone, le remplaçant compris ; le reste, à l'organisation concernée. Un principal volé et remplacé ne reçoit rien.
- **Une seule attend par objet** (cette passerelle, cette zone relayée, cette liste) : la nouvelle remplace l'ancienne, au plus une par dix minutes. Leur file est
  à part, cent par contrôleur : elles ne prennent jamais la place d'un message.
- Une passerelle n'est crue que sur la configuration que la zone garde pour elle. Seule exception, une fois par passerelle : `a_relire` chez un connecteur neuf,
  qui ne peut pas garder une configuration au signataire déjà révoqué. Un code qui n'est pas dans `erreurs.CODES` se montre `code_inconnu`, dans
  une alerte comme dans un avis : aucun texte choisi ailleurs n'arrive devant un agent.
- *Limites* : les administrateurs, sur leur téléphone, ne reçoivent encore rien ; un hub sans `MQTT_AGENT_BUS_CONNECTEURS` la montre sans provenance et ne dit
  jamais `pris` ; une alerte retenue en mémoire se perd si le connecteur s'arrête.

**Remettre un document signé** (essais `test_documents_de_zone.py`) : droits, attributions, réglages, révocations, configuration… Le lot a la forme de la
remise (§ 4) : `{"v":1,"documents":[{"genre":"droits","texte":"…"}]}`. Le connecteur juge chaque document comme s'il venait d'une passerelle, le garde,
puis le remet à toutes ses passerelles. **Celui qui le remet ne prouve rien** : seules comptent les signatures, donc un agent peut porter un document signé
hors ligne. Réponse sur `refus/<cn>`, dans l'ordre du lot :

```json
{"v": 1, "documents": {"code": null, "resultats": [{"genre": "droits", "empreinte": "<SHA-256 du texte>", "code": null}]}}
```

- `code` d'un résultat : `null` = en vigueur ici et en route vers les passerelles. Sinon, le refus de ce document ; les autres du lot comptent quand même. S'il
  lui manquait une autre pièce, il est rejugé quand elle arrive, sans nouvelle réponse : le remettre donne l'état du moment.
- `code` du lot : illisible, ou `debit_depasse`. Débit par client : réserve de 200, un par seconde ; chaque document compte 1, et chaque tranche de
  16 Kio aussi. 8 Mio au plus par lot.
- *Limite* : `null` ne dit pas que les passerelles l'ont accepté. Pour une configuration (§ 5), l'alerte `configuration_acceptee` le dit.

**Lancer** (`lancement.py`, essais `test_lancement.py`) : `mqtt-agent-bus passerelle --fichier F`, `connecteur --fichier F`, `inscription --fichier F` et `entree --fichier F`, un programme par rôle.
Forme du fichier : en tête de `lancement.py`, et de `inscription/lancement.py` pour le troisième ; `preparer` écrit les quatre. Tout y est obligatoire, donc aucun réglage n'est supposé en silence.

- `--verifier` juge tout (champs, clés, certificats, noms des liens) sans ouvrir la base ni le réseau. Code de sortie : 0 juste, 78 à corriger.
  systemd ne relance pas sur 78 ; launchd ne sait pas l'excepter, d'où l'option `--launchd` : l'erreur est écrite, puis le programme sort en 0.
- Refus de démarrer : clé lisible par un autre compte, fichier que d'autres peuvent écrire ou qui n'est ni à ce compte ni à root, champ ou valeur inconnus, certificat au mauvais nom, base sur un
  partage réseau ou un montage FUSE, base déjà utilisée par un autre programme.
- Réglages prévus mais pas codés, refusés (`reglage_pas_encore_code`) : `presence` = `personne` ; et dans le fichier des signes de vie, `retour_du_principal` = `manuel`.
- SIGTERM ou SIGINT : arrêt propre, code 0. Tué net, le programme reprend où il en était.
- `confiance.json` n'est relu qu'au démarrage. Modèles : `deploy/systemd/` et `deploy/launchd/`. Passerelle et connecteur essayés avec systemd 257 dans un conteneur Debian 13 (montage
  `tests/essai_systemd.py`). *Non essayés* : `inscription`, `entree` et `mosquitto` sous systemd ; macOS et launchd.

| Service | Compte (Linux ; Mac) | Relancé | Groupe du dossier commun |
|---|---|---|---|
| `passerelle`, `connecteur` | `mqtt-agent-bus` ; `_mqttagentbus` | sur erreur, sauf 78 | la passerelle |
| `inscription` | `mqtt-agent-bus-inscription` ; `_mqttinscription` | de même | oui |
| `mosquitto`, celui de la passerelle | `mosquitto` ; `_mosquitto` | **toujours** : `entree` l'arrête pour couper une connexion | non |
| `entree` | celui de `mosquitto` | sur erreur, sauf 78 | oui |

  Dossier commun : à root, groupe `mqtt-agent-bus-partage`, mode 3770. Chaque compte n'y remplace que ses propres fichiers. Il peut être en mémoire (`/run`) : tout s'y refait seul en une minute. **Sur Mac, `--launchd` va dans les arguments de chaque programme de ce tableau, sauf `mosquitto`.**

**Service d'inscription** (`inscription/lancement.py`, essais `test_inscription_lancement.py`), sur la machine de la passerelle mais sous **son propre compte** : il parle à des inconnus et
tient la clé en ligne des appareils ; il ne lit ni la clé de la passerelle, ni sa base, ni un message.

- **Documents** (`partage.py`) : la passerelle dépose dans un fichier, au plus tard chaque minute et dès qu'un document change, les documents signés des zones de son organisation, sans les droits
  ni la configuration : `{"v":1,"emis":"…","lots":["<lot de la remise, § 4>",…]}`, 64 Mio au plus, remplacé d'un coup, 0640. Le service les juge avec sa propre `confiance.json` et garde ses numéros
  de version sur son disque : ce fichier peut retenir un document, jamais en inventer un ni en ramener un ancien. Champ `inscription` de `passerelle.json`, `null` sans ce service.
- **Fraîcheur** : dépôt absent, daté dans le futur ou de plus de **10 minutes** à l'horloge du service : toute demande reçoit `erreur_interne` (500), rien n'est brûlé, et la même demande passe ensuite.
- **Certificat HTTPS** : émis par l'autorité des appareils pour tous les `noms` du fichier, clé neuve à chaque démarrage, refait à mi-vie sans arrêt.
- **Attestation Android** : racines dans un fichier fourni ; liste des clés révoquées relue chaque jour chez Google, la dernière bonne gardée sur le disque. Absente ou de plus de 7 jours :
  un téléphone reçoit `erreur_interne` et réessaie ; un agent s'inscrit quand même.
- Chaque minute, il libère les identifiants des appareils révoqués, annule les invitations tombées, et écrit au journal les empreintes qu'il reste à publier dans une liste signée.
- `confier-appareils` et `preparer inscription` (§ 15) écrivent son dossier. Modèles : `deploy/systemd/` et `deploy/launchd/`, non essayés sur une vraie machine.

`mosquitto.py` écrit les réglages et les règles d'accès des deux serveurs : TLS 1.3 seulement, certificat exigé, et le nom d'un client est toujours celui de son
certificat, tout comme son identifiant MQTT (`use_username_as_clientid`, essais `test_identifiant_mqtt.py`) : un membre ne peut ni couper un autre membre, ni vider sa file. Il
n'a donc qu'une connexion par serveur. Une écoute sans adresse vaut pour IPv4 et IPv6. MQTT 5, qualité de service 1, session gardée une heure.

Une passerelle voisine est un membre comme un autre. La table des membres dit quelles zones chaque membre peut
**représenter** : une enveloppe dont la zone d'origine n'est pas représentée par ce membre est refusée. Un appareil y est
rattaché à une seule zone ; un nom de machine n'y sert qu'une fois par zone, tous types confondus.

**Téléphone rattaché à une autre passerelle** (essais `test_telephone_ailleurs.py`) : les passerelles d'une même organisation peuvent se partager les
téléphones d'une zone. Celle qui n'a pas le téléphone l'inscrit quand même, avec son groupe et `par` = le nom de la passerelle voisine qui l'a. Elle
sait ainsi que ce destinataire est un téléphone (jamais d'ordre) et par où passer. Pour elle, il n'est pas un membre : il n'y dépose rien et n'en
reçoit aucun document. `par` doit être une passerelle de **son** organisation, inscrite pour sa zone, sinon la table est refusée. Sans cette ligne,
un message pour lui irait au connecteur, qui le refuserait. *Limite* : déplacer un téléphone demande de changer la table des deux passerelles.

**Propriétaire** : une passerelle appartient à une organisation, inscrite dans sa configuration. Seuls les contrôleurs de cette
organisation changent ses réglages (membres, coupures, limites), par demande signée, avec anti-rejeu et journal. Le contrôleur
d'une autre organisation n'y dépose que **ses** documents signés.

**Configuration signée** (`configuration.py`, essais `test_configuration.py`) : un document **complet**, qui remplace le précédent. Genre `configuration`
de la remise (§ 4), préfixe `agentbus-passerelle-v1\n`, 1 Mio et 10 000 membres au plus. `corps` :

```json
{"v": 1, "organisation": "organisation-a", "passerelle": "passerelle-1", "zone": "zone-a", "mandat": 1, "version": 1, "emis": "…",
 "membres": [{"nom": "organisation-a/connecteur-zone-a", "zones": ["zone-a"], "groupe": null, "par": null}],
 "coupures": ["organisation-b/passerelle-2"], "limites": {"reserve": 1000, "par_seconde": 30}, "liste_des_liens": null}
```

- **Qui signe** : une seule signature, de l'organisation propriétaire : le contrôleur de `zone`, ou un secours. `zone` doit être une **zone de gestion**,
  nommée dans le fichier local de la passerelle, jamais dans ce document : une configuration ne change donc pas qui peut configurer. Sans zone de
  gestion (réglage de départ), tout message de configuration est refusé, et seul le fichier local compte.
- **Rejeu** : une seule suite de versions par passerelle, quel que soit le signataire ; le mandat du contrôleur compte aussi.
- **Effet** : tout de suite et sans redémarrage. Elle passe avant la table du fichier local, qui ne sert que jusqu'à la première.
- **`coupures`** : membres inscrits mais suspendus. Rien n'est accepté d'eux et rien ne part vers eux, même par un autre chemin : un message
  dont l'auteur ou un saut est suspendu ici est refusé (`membre_coupe`), et une voisine n'apprend que `destinataire_refuse`. Les documents signés
  circulent toujours, car une révocation doit passer. *Limite* : la voisine peut encore annoncer présente la zone d'un membre suspendu.
- **`liste_des_liens`** : `null`, ou la liste de révocation (PEM, 256 Kio au plus) rendue par `revoquer-lien`. La passerelle la pose dans le dossier commun (`listes` de `passerelle.json`), et `entree` la met en
  service. Elle voyage dans ce document, mais **ne vaut que par la signature de l'autorité des liens** : un contrôleur volé peut la retenir ou en renvoyer une ancienne, ce qui ne rouvre rien.
- **`limites`** : débit par membre. `reserve` de 10 à 100 000 messages, `par_seconde` de 1 à 10 000.
- **Jamais s'enfermer** : refusée (`passerelle_fermee`) si aucun connecteur d'une zone de gestion ne reste en service.
- **Signataire révoqué ou expiré** : la configuration **reste en vigueur** jusqu'à la suivante, contrairement aux droits. La faire tomber couperait tous
  les membres d'un coup. Après le vol d'un contrôleur de gestion, le successeur ou un secours doit donc la relire et en signer une nouvelle. Tant que
  ce n'est pas fait, la passerelle répond `a_relire` aux connecteurs des zones de gestion, tout de suite puis avec chaque liste ; chacun en fait
  **une** alerte `configuration_a_relire` par configuration (une de plus après son redémarrage).
- **Zone retirée de la gestion** dans le fichier local : elle ne signe plus rien, mais la configuration qu'elle avait signée reste en vigueur. Pour
  revenir à la table du fichier local, vider la liste des zones de gestion et redémarrer la passerelle.
- **Secret** : elle nomme tous les membres. Seuls les connecteurs des zones de gestion, de cette organisation, la reçoivent.
- **Réponse** au déposant : `{"v":1,"configuration":{"empreinte":"…","code":null}}`, ou le code du refus ; son connecteur en fait l'alerte
  `configuration_acceptee` ou `configuration_refusee`.
- **Journal** : table `configurations` de la base (date, version, signataire, membres ajoutés, retirés, modifiés, coupés, rétablis), jamais effacée.
- *Limites* : l'adresse et le certificat d'une voisine appelée restent dans le fichier local. Inscrire un téléphone demande une nouvelle configuration.

**Le type se lie aussi à l'autorité sur les serveurs MQTT**. Une ACL par `%u` ne regarde que le nom, pas l'autorité qui l'a donné. Sur le serveur d'une passerelle, c'est **codé** : les
téléphones y ont leur écoute et leur forme de nom (plus haut). Sur celui d'une zone aussi (`acl_zone`, essais `test_entree_zone.py`) :

- **une écoute par autorité**. La première n'admet que l'autorité hors ligne, et prend le CN : connecteur, machines passées par `certifier`. La seconde, facultative, n'admet que les autorités des appareils et
  prend le sujet entier : agents **invités**. Chacun y a ses propres règles, nommées une à une, sur les mêmes sujets qu'ailleurs (`…/agent-<machine>`) : un hub n'a que son port à changer. Volée, l'autorité en
  ligne peut imiter un agent invité, jamais le connecteur, ni une machine certifiée hors ligne ;
- révoquée, elle quitte cette écoute (`entree`, qui redémarre alors ce Mosquitto) ;
- un EMQX, ou un autre serveur, doit faire la même séparation : deux écoutes, et sur celle des appareils, seulement les noms `agent-…` invités ;
- le serveur de la passerelle, qui n'admet que ses propres certificats de lien (§ 2), n'en émet un que pour le CN et le type déjà
  prouvés par le certificat d'organisation ;
- le hub n'accepte un signataire d'ordres que si l'autorité **hors ligne** a émis son certificat.

## 6. Arrivée dans la zone

Le connecteur vérifie tout (§ 3, § 4), puis dépose dans la boîte de l'agent un message ordinaire du bus, signé par lui. `from` est
`connecteur@<zone>/federation`, jamais l'auteur : son adresse peut exister aussi dans cette zone. `data` =
`{"donnees","federation":{zone_origine, zone_destination, organisation, de, signe_par, nature, sujet, chemin, enveloppe_id, cle}}` ;
un avis de refus porte `avis` = `{id, code, definitif}` et `cle` seulement.

Le hub en tire le bloc **`zone`** du message, le seul qu'un agent doive croire ; un bloc `zone` déjà présent est jeté.

- Signé par un certificat nommé dans `MQTT_AGENT_BUS_CONNECTEURS` : les mêmes champs, et `verifiee: true`.
- Sinon : `{"verifiee": false, "raison": "provenance non vérifiée"}`, sans rien de ce que l'expéditeur affirme. Liste vide : jamais vérifié.
- Un connecteur ne peut être ni coordinateur ni signataire du propriétaire : le hub refuse de démarrer.
- **`pris`** (§ 9) part quand un agent **lit** le message, pas quand il arrive : la boîte est en mémoire. Si le hub ou le serveur MQTT meurt avant, le
  connecteur le représente. Un message à plusieurs agents est pris dès que le premier l'a lu.

Un ordre d'une autre zone n'est remis qu'au **contrôleur**, qui décide ; il ne vaut jamais ordre du contrôleur local.

## 7. Inscription

HTTPS, TLS 1.3 (`X25519MLKEM768` quand l'appareil le permet), port **8443** par défaut. Corps JSON, 64 Kio au plus.

**Code d'invitation** : 16 caractères de `ABCDEFGHJKMNPQRSTVWXYZ23456789`, groupés par 4. Les **4 premiers** sont
l'identifiant public, les **12 derniers** le secret. Clé dérivée des deux côtés :
`K = PBKDF2-HMAC-SHA256(secret, sel="agentbus-invitation-v1:"+identifiant, 600000, 32 octets)`.
Seconde clé, même calcul : `K2`, avec le sel `"agentbus-temoin-v1:"+identifiant`. Elle sert au témoin de l'appareil et au sceau de la confiance.

**Le contrôleur** (ou le sous-contrôleur, pour son groupe) tire le code en entier et construit lui-même le lien et le QR. La passerelle ne reçoit que
l'identifiant public et `K`, jamais le code ni `K2`. Trouver le secret à partir de `K` demande d'essayer jusqu'à 30^12 codes (environ 2^59), à
600 000 tours chacun.

Lien : `https://<site>/join#d=<base64url(JSON)>`, JSON v2 minimal :
`{"v":2,"s":"https://hote:8443","c":"ABCDEFGHJKMNPQRS","a":"<SHA-256 hex de l'AC, facultatif>"}`.
Saisie à la main : **adresse + code, rien d'autre** (la preuve du serveur remplace l'empreinte).

- Le contenu est après le `#` : un navigateur ne l'envoie jamais au site. **Mais un script de la page peut le lire.** La page n'est donc jamais sur
  l'hôte de la passerelle : l'outil le refuse. Sans site choisi, `<site>` vaut `invitation.invalid`, un nom qui n'existe jamais : ouvert
  dans un navigateur, le lien échoue sans rien livrer. *Limite* : un site choisi pour la page voit le code de ceux qui l'ouvrent dans un
  navigateur ; il faut lui faire confiance, et le tenir sur une autre machine que la passerelle. Un lien avec `?d=` est donc refusé, comme `agentbus://` et `http://`.
- `<site>` : un site choisi par l'organisation, ou `invitation.invalid`. L'appareil n'en tire **rien** ; la passerelle est celle de `s`.
- *Limite* : Android et iOS n'ouvrent l'application tout seuls que pour un site déclaré dans l'application. Pour une organisation qui
  s'héberge elle-même, on lit le QR **depuis l'application**. La page `/join` n'existe pas encore ; et le certificat de la passerelle n'est pas
  connu des navigateurs, alors que personne ne doit apprendre à passer outre leur avertissement.

1. `POST /v1/invitation/ouvrir` `{"v":2,"id":"ABCD","nonce":"<b64, 32 octets>"}` →
   `{"corps":"<chaîne JSON>","preuve":"<b64>"}`, `corps` =
   `{"id","nonce","defi":"<b64, 32 octets>","expire","type":"telephone"|"agent","machine","ca_pem","zone","nom_zone","organisation","nom_organisation","criticite","controleur","controleur_groupe":"<genre>@<machine>"|null,"acces":[{"hote","port","chemin","priorite"}],"attestations":["android"],"roles":["tls","ordres"],"confiance":"<chaîne JSON>","sceau":"<b64>"}` ;
   `preuve` = `HMAC-SHA256(K, "agentbus-serveur-v1\n" + corps)`.
   L'appareil vérifie la preuve, son `nonce`, l'empreinte `a` si le lien la donne, **et que l'AC reçue a bien émis
   le certificat TLS de la connexion**, puis la **confiance scellée** (ci-dessous). Ensuite seulement, il affiche le résumé, demande
   l'accord de l'utilisateur et crée ses clés.
2. `POST /v1/invitation/inscrire` `{"corps":"<chaîne JSON>","preuve":"<b64>","temoin":"<b64>"}`, `corps` =
   `{"id","defi","appareil":{"nom"},"cles":[{"role":"tls","csr_pem","attestation"},{"role":"ordres","attestation"}]}`,
   `preuve` = `HMAC-SHA256(K, "agentbus-appareil-v1\n" + corps)`, `temoin` = `HMAC-SHA256(K2, "agentbus-temoin-v1\n" + corps)` →
   `{"machine":"mobile-x7k2","ca_pem","certificats":{"tls":"…","ordres":"…"},"expire"}`.
   - `temoin` est **obligatoire**, agent compris. La passerelle ne peut pas le vérifier : elle le garde pour le contrôleur (point 5).
   - `attestation` = `{"genre","donnees"}`. `attestations`, à l'étape 1, dit quels genres sont acceptés ; vide pour un agent, qui
     n'envoie pas ce champ. Chaque genre définit ses `donnees` ; un faux genre échoue, rien n'est cru sur parole.
   - `android` : `donnees` = chaîne de certificats PEM, feuille d'abord. Clé d'ordres : **attestation seule**, sans CSR ni empreinte.
   - `apple` : **réservé**, refusé par `attestation_non_prise_en_charge`. À vérifier avant de le coder : l'attestation d'Apple porterait
     sur une clé à part, donc les clés `tls` et `ordres` devraient être liées au défi, et la biométrie exigée à chaque signature
     reposerait sur l'application attestée, pas sur une preuve du matériel.
   - Clés, noms, textes signés et certificats sont les mêmes pour tous les genres : P-256 partout.
   - Le nom de la machine est **fixé par l'invitation** (jamais terminé par `-ordres`) ; l'appareil propose seulement un libellé.
   - Le nom et les extensions de la CSR sont ignorés : elle ne sert qu'à prouver la possession de la clé. Clés dans l'ordre de `roles`,
     toutes différentes.
   - Réponse perdue : la **même** demande, à l'octet près, reçoit la même réponse jusqu'à l'expiration de l'invitation.
   - Code à **usage unique**, brûlé après succès, et de courte durée. Une preuve fausse ne brûle **pas** le code : l'identifiant
     public n'a que 810 000 valeurs, un inconnu pourrait sinon détruire toutes les invitations. Le secret (environ 59 bits) ne se
     devine pas en ligne ; s'y ajoutent une limite de débit (ci-dessous) et une alerte au
     journal. L'identifiant est tiré sans collision parmi les invitations actives.
   - *Remplaçante* : l'invitation porte le nom **en vigueur**. Pour `mobile-g` volé une fois et remplacé, `machine` vaut `mobile-g.r2`, et le
     certificat aussi ; la demande signée et les attributions citent toujours `mobile-g`. Sans preuve admise, l'identifiant est réservé et
     personne ne le reçoit. Après une levée, l'appareil déjà révoqué doit être réinvité.
3. `POST /v1/renouveler` en **mTLS** avec le certificat courant : `{"roles":["tls","ordres"]}` →
   mêmes champs que l'étape 2. Même clé publique, donc **aucune empreinte ni CSR** : le renouvellement est vraiment
   silencieux, pour les deux clés. Refusé si l'appareil est révoqué : **un seul** de ses certificats encore valides dans la liste suffit,
   car un voleur a pu renouveler juste avant. Certificats de 90 jours, renouvelés à partir de 45 jours avant la fin ; plus tôt, la
   passerelle redonne ceux déjà émis.
4. `POST /v1/invitation/creer`, sans certificat client : la demande est signée. `{"corps","cert_pem","sig"}`, `corps` =
   `{"v":1,"id","zone","type":"telephone"|"agent","groupe","identifiant":"<nom>"|null,"proprietaire","emis","duree_s","invitation":"ABCD","cle":"<K, b64>","controleur_groupe":"<genre>@<machine>"|null,"confiance":"<chaîne JSON>","sceau":"<b64>"}` ;
   signature ECDSA-SHA256 (DER) de `agentbus-invitation-v1\n` + `corps` → `{"machine","expire","ac"}`. `ac` : empreinte de l'autorité des appareils,
   pour le champ `a` du lien ; le contrôleur vérifie qu'elle est dans son `confiance.json`.
   - Identifiant public déjà pris : `code_deja_pris`. Le contrôleur tire un autre code **en entier** et signe une nouvelle demande.
   - `K` n'est jamais écrit au journal ; il est effacé à la fin de l'invitation.
   - Signataire : le contrôleur de la zone ou le secours ; un sous-contrôleur pour **son** groupe seulement.
   - Groupe d'un sous-contrôleur : l'identifiant vient de **sa** liste d'attribution, type compris. `null` : le premier libre. Groupe
     `principal` : identifiant obligatoire, absent des listes d'attribution. La machine d'un contrôleur (`controleurs` de
     `confiance.json`) n'est jamais donnée à un téléphone, ni à un membre d'un autre groupe que `principal`.
   - Choix et réservation dans la même transaction. L'invitation expirée ou annulée libère l'identifiant ; la révocation de l'appareil aussi, mais seulement quand le serveur MQTT ne le laisse
     plus entrer (§ 5) : d'ici là, `nom_a_liberer` si ce nom est demandé, sinon le suivant de la liste.
   - Durée de 5 minutes à 7 jours. Demande de plus de 10 minutes, ou déjà reçue : refusée. Tout est journalisé.
   - Le droit d'inviter est revérifié à l'inscription : groupe révoqué ou identifiant retiré entre-temps, aucun certificat.
   - Une invitation tombe avec le **certificat** qui l'a signée, dès sa révocation : sinon un voleur préparerait des invitations pour
     entrer après la déclaration du vol. C'est l'empreinte qui compte, pas le nom, qu'un contrôleur restauré garde. Un certificat
     simplement expiré n'annule rien. Le registre garde cette empreinte sur chaque membre, pour lister à un humain les appareils
     inscrits par un certificat volé ; aucun n'est révoqué d'office, car la date du vol ne prouve rien.
   - Suivi des révocations : le service redonne à chaque passage les empreintes encore valides des appareils révoqués que les listes en
     vigueur ne couvrent pas. L'outil les publie toutes. Un membre illisible est signalé au journal sans arrêter les autres.

5. `POST /v1/invitation/recuperer`, demande signée comme au point 4, préfixe `agentbus-recuperation-v1\n`, `corps` =
   `{"v":1,"zone","invitation":"ABCD","emis"}` → `{"corps","temoin"}`, à l'octet près ce que l'appareil a envoyé.
   - Réservé au contrôleur de la zone, au secours, et au sous-contrôleur du groupe. `pas_encore_inscrit` : redemander plus tard.
   - Gardé jusqu'à **sept jours après la fin de l'invitation** : un contrôleur éteint pendant l'inscription se rétablit seul à son retour.
     L'identifiant public reste pris pendant ce temps. La révocation de l'appareil ou du signataire l'efface.

6. `POST /v1/invitation/annuler`, demande signée comme au point 5, préfixe `agentbus-annulation-v1\n`, même `corps` → `{"etat":"annulee"|"utilisee","machine"}`. Mêmes signataires qu'au point 5.
   - `annulee` : l'invitation ne sert plus et son identifiant est libre aussitôt. `utilisee` : trop tard, rien n'a changé ; l'appareil a ses certificats et se bloque (§ 3).

**Ce que le contrôleur vérifie** (`inscription/temoin.py`) avant d'inscrire la clé dans son document de clés d'ordres (§ 3). Il ne croit rien de ce que la passerelle dit de l'invitation : il compare à ce
qu'il a noté en tirant le code (`K2`, zone, type, groupe, machine, fin).

- `temoin` juste, calculé sur le `corps` reçu ; même `id`. Il couvre toutes les clés et leurs attestations. Absent ou faux (`temoin_invalide`) : clé refusée et alerte.
- Forme du `corps` et attestations jugées par lui-même, selon le type **qu'il a demandé**, avec le `defi` du `corps`. L'appareil a signé ce `defi` avec
  ses clés : une passerelle qui en choisit un autre n'y gagne rien.
- **Machine** : si la demande laissait `identifiant` à `null`, le nom rendu par la passerelle doit être dans la liste d'attribution du groupe et ne
  désigner aucune machine déjà connue de lui (`machine_inattendue`). Remplacer la clé d'une machine existante demande de la **nommer** dans l'invitation.
- L'outil d'administration garde ces notes sur disque (`inviter`) et les efface après la première inscription juste (`retenir`) ou l'annulation (§ 15).
- Une seule inscription par invitation, la première juste. Invitation annulée ou remplacée par une autre pour la même machine, machine bloquée ou
  suspendue, ou plus de sept jours après la fin : refusée. Une réponse retenue puis rendue plus tard ne vaut donc rien de plus.
- *Limite* : le témoin prouve que la clé vient d'un appareil **qui connaissait le code**. Qui photographie le QR avant son destinataire peut donc
  s'inscrire à sa place ; le vrai appareil échoue alors avec `invitation_inconnue`, ce qui doit alerter.

**Confiance de l'appareil** (`federation/confiance_appareil.py`, vecteurs `confiance_appareil`). L'appareil vérifie lui-même les messages : il lui
faut l'autorité hors ligne de son organisation, que la passerelle ne doit pas pouvoir choisir à sa place.

- `confiance` : même forme que `confiance.json`, réduite à **une** zone et aux organisations qui la gèrent, 32 Kio au plus. Les certificats
  révoqués y restent **tous** ; s'il y en a trop (`confiance_trop_grande`), les publier dans une liste signée.
- `controleur_groupe` : adresse du sous-contrôleur qui dirige l'appareil, `null` pour le groupe `principal`. Sans elle, un téléphone connaîtrait la machine de son
  sous-contrôleur (son `OU`), pas le genre d'agent à qui écrire. Champ toujours présent ; nom d'origine, sans joker ni numéro de remplaçant. Une chaîne vide est refusée
  (`champ_invalide`), un joker aussi (`destinataire_joker`). Le service refuse une demande où il ne désigne pas le sous-contrôleur du `groupe` invité.
- `sceau` = `HMAC-SHA256(K2, "agentbus-confiance-v2\n" + organisation + "\n" + controleur_groupe + "\n" + confiance)`, chaîne vide à la place de `null`, fait par celui qui tire le code. `organisation` est celle
  de l'appareil : dans une zone gérée à deux, le texte seul ne la dirait pas.
- L'appareil, téléphone ou agent, vérifie dans l'ordre : `sceau` (`sceau_invalide`) ; forme ; `zone`, `criticite` et `controleur` annoncés égaux à
  ceux du texte ; `ca_pem` présent dans `ac_appareils_pem` de son organisation, jamais dans `ac_pem` (`confiance_incoherente`). Un champ absent ou un
  refus : pas d'inscription, aucune clé créée. Il garde ce texte comme son `confiance.json`.
- Il vérifie ensuite chaque certificat reçu, à l'inscription et au renouvellement, avec **cette** confiance : sa propre clé, le CN attendu, et un `OU` égal à la machine de
  `controleur_groupe`, ou à `principal` s'il vaut `null` (`confiance_incoherente`, vecteurs `certificats`). `ca_pem`
  n'ajoute jamais une autorité. Au renouvellement, un refus laisse les certificats en place et avertit.
- La saisie à la main suffit : le sceau ne dépend que du code. Un préfixe par usage : ni un témoin, ni une preuve du serveur ne vaut sceau.
- Pour chercher le code hors ligne, `K`, `preuve`, `temoin` et `sceau` se valent : un essai coûte 600 000 tours, sur environ 2^59 codes.
- La passerelle ne peut pas juger le sceau. Elle **compare** le texte à sa propre confiance et refuse une différence d'autorité ou de zone, ou
  un certificat révoqué qu'elle connaît et que le texte oublie (`demande_refusee`) : un sous-contrôleur volé, qui scelle avec son propre code, ne donne donc pas de fausses autorités à son groupe.
  Si la confiance de la passerelle change avant l'inscription, l'invitation tombe. *Limite* : un sous-contrôleur **et** une passerelle volés
  ensemble trompent les nouveaux appareils de ce groupe.

**Changements après l'inscription** :

- **Autorité, adresse du contrôleur ou du sous-contrôleur, criticité : nouvelle invitation**, dans cette version. Aucun message reçu n'ajoute ni ne remplace une ancre.
- **Autorité des appareils suivante, épinglée d'avance** : l'installateur en crée **deux** dès le départ, dans `ac_appareils_pem`. La clé de la
  seconde reste **hors ligne**. Pour un renouvellement prévu, le service passe à la seconde : les appareils se renouvellent sans nouvelle
  invitation, et le service TLS admet pendant ce temps les certificats des deux (`Confiance.pem_des_appareils`).
  - La première **volée** : l'outil révoque son empreinte et met la seconde en service. Les appareils qu'elle a émis sont à réinviter, car rien ne
    distingue les vrais des faux ; tout le reste continue.
  - *Limite* : une troisième autorité n'est connue que des appareils invités après sa création. L'installateur propose donc de la créer dès
    que la seconde entre en service.
- **Révocations** (codé côté passerelle, `relais.py`) : la passerelle remet sur `descente`, à chaque connexion et à chaque changement,
  `{"v":1,"revocations":["<liste signée, texte exact>",…]}`, et en plus, seulement s'il y en a, `"revocations_de_panne":[{"acte":"<acte de
  relais>","liste":"<liste signée>"},…]` : la liste d'un intérimaire ne se juge qu'avec son acte (§ 12). L'appareil les juge comme tout membre (§ 2), avec les mêmes numéros de mandat et de version, et les
  garde au redémarrage. *Limite* : une passerelle volée peut les **retenir**, jamais les inventer ; l'appareil affiche la date de la dernière reçue.

**Limites** (valeurs de départ, par minute) : 30 demandes par adresse IPv4 ou /64, 60 par /48, 300 en tout. Un appareil qui présente un
certificat de l'autorité a sa **propre** limite, par certificat (30) et sur une réserve à part (300) : une attaque sur les invitations n'use
pas la limite des renouvellements. Connexions en même temps : 64, dont un huitième au plus par /64 et un quart par /48 ou adresse IPv4.
*Limite* : avant la fin de la négociation TLS, on ne distingue pas un membre ; quatre adresses IPv4 peuvent donc occuper toutes les
connexions. Un appareil a 45 jours pour réessayer.

**Réveil d'un téléphone — PRÉVU, NON CODÉ** : `POST /v1/reveil` en mTLS, à part de l'inscription, car le jeton change au cours de la vie de
l'appareil. La notification ne dit **rien** : ni zone, ni auteur, ni sujet. L'application se connecte alors à sa passerelle. Google ou Apple
savent seulement qu'un appareil a été réveillé, et quand. Facultatif : sans lui, l'application garde sa connexion.

**Qui peut inviter** : une passerelle n'inscrit des appareils que pour l'organisation qui l'exploite, sinon un hébergeur pourrait
fabriquer des membres d'un client. Aux autres organisations, elle ne donne que des certificats de lien (limite de la v1).
**Un seul service d'inscription par zone** (limite de la v1) : deux services ne partageraient pas leurs réservations d'identifiants.
L'invitation fixe le groupe, comme le type. Elle porte un libellé de propriétaire (« téléphone de … »), donnée personnelle gardée seulement dans le registre de
l'organisation : jamais dans le certificat, jamais transmise aux autres zones.

Erreurs : `{"erreur":"<code>","message":"<français simple>"}` ; codes `invitation_inconnue` (aussi pour expirée,
utilisée ou brûlée : on ne distingue pas), `preuve_invalide`, `attestation_refusee`, `cle_refusee`, `trop_de_demandes`,
`appareil_revoque`, `requete_invalide`, `aucun_identifiant_libre`, `demande_refusee`, `identifiant_suspendu` (réversible : l'appareil
garde ses clés et réessaie), `attestation_non_prise_en_charge`, `code_deja_pris`, `pas_encore_inscrit`, `nom_a_liberer`, `erreur_interne`. HTTP : 404 `invitation_inconnue`, 409 `aucun_identifiant_libre`,
`code_deja_pris`, `pas_encore_inscrit` et `nom_a_liberer`, 429 `trop_de_demandes`,
500 `erreur_interne`, 403 pour preuve, attestation, révocation, suspension et `demande_refusee`, 400 sinon. Tout autre refus devient `requete_invalide` ;
le détail reste au journal de la passerelle.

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
- **File de sortie** (`Etat.marquer`, `a_envoyer`, `envoye`, CODÉE) : un message est marqué comme vu et mis dans la file dans **une seule** écriture
  SQLite. Il quitte la file quand son destinataire dit `pris` (plus bas), ou à son `expire`. Un arrêt brutal ne perd donc rien ; au pire, le message part deux fois et
  le suivant refuse le doublon (`rejeu`). Au plus 1000 messages et 16 Mio par destinataire ; au-delà, `file_pleine` : le message n'est pas marqué,
  il peut être représenté, et les autres destinataires ne sont pas gênés.
- **Base SQLite** : `journal_mode=WAL` avec `synchronous=FULL`, jamais `NORMAL` : une ligne validée doit survivre à une coupure de courant. Toujours sur
  un disque **local**, jamais sur un partage réseau (NFS, SMB). Sauvegarde par `Etat.sauvegarder` (API de SQLite) ou `VACUUM INTO`, **jamais** par
  copie de fichiers : une partie des données est dans `-wal`. Une sauvegarde ancienne remise en place oublie les derniers numéros vus : voir
  *Reprise*, ci-dessous.
- **Reprise après une restauration** (`reprise.py`, essais `test_reprise.py`) : qui remet une base en place pose d'abord `<base>.reprise_requise`. Seule sa **présence** compte : illisible, elle ferme aussi.
  - Passerelle et connecteur : tout message est refusé par `service_en_reprise`, passager, donc représenté ensuite ; ni envoi, ni dépôt, ni acte de relais. Ils redemandent les listes de documents
    (`{"v":1,"liste_demandee":true}`, à laquelle un connecteur ou une passerelle répond par la sienne) et relisent ce qui manque. Le marqueur s'efface quand chaque voisin **joint** a donné sa liste et que
    chacun de ses textes est tenu ou a été jugé ici, deux battements de suite.
  - Aucun voisin joignable : le service **reste fermé**, et l'écrit au journal. Arrêté au milieu, il recommence. Marqueur impossible à effacer : fermé.
  - Inscription (`<base>`) et `entree` d'une zone (`entree.db`) : fermées, ou sans lever aucun refus, jusqu'à un dépôt daté **après** la restauration ; il vient donc d'un service qui a fini sa propre reprise.
    Un certificat déjà refusé aux téléphones le reste 91 jours, même si la base restaurée a oublié l'appareil. L'`entree` d'une passerelle n'a pas de base.
  - *Limites* : un voisin absent pendant la reprise n'est pas attendu ; ses documents arrivent quand il revient. L'anti-rejeu d'avant est perdu : un message encore dans ses dates peut passer une seconde fois. Un nom
    donné par l'inscription après la sauvegarde est oublié : le comparer aux membres de la passerelle avant d'inviter.
- **Outils des agents** (`depots.py`, CODÉS) : `agent_send` reçoit `zone` et `sujet`, ensemble ; `agent_reply` à un message vérifié d'une autre zone
  y repart tout seul, sur le même sujet et le même fil ; `agent_inbox` montre le bloc `zone` (§ 6). Le hub signe l'enveloppe avec le certificat de sa
  machine, la dépose, et la garde jusqu'au `pris` du connecteur : renvoi à la reconnexion, sinon après 60, 120, puis 240 secondes. L'agent apprend le
  premier refus passager, tout refus définitif, puis `expire` si le message n'est finalement pas passé, ou `sans_reponse` si le connecteur n'a rien dit en 10 minutes. Toujours
  `nature: donnee`. Réglage `MQTT_AGENT_BUS_ZONE` = `<organisation>/<zone>` ; vide, rien ne part vers une autre zone.
  Sans fil donné, l'`id` de l'enveloppe devient le fil : la réponse revient sur un fil que l'auteur connaît.
  `pris` veut dire que le connecteur d'origine a gardé le message, pas qu'un agent l'a lu : voir `non_lu`.
- **Avis `non_lu`** (essais `test_non_lu.py`) : un message arrivé dans l'autre zone, puis expiré sans qu'un hub ait dit `pris`. 30 s après `expire`, le
  connecteur d'arrivée dépose `{"v":1,"avis":{"id":"…","code":"non_lu","raison":""}}` sur sa `montee` ; l'avis revient par le même chemin que les
  refus, **une seule fois**. C'est le seul avis qu'une passerelle accepte d'un connecteur, et seulement pour un message qu'elle lui a confié.
  - Il ne dit **jamais pourquoi** (absent, occupé, boîte pleine) ni depuis quand. Il se lit « lecture non confirmée » : un `pris` a pu se perdre.
  - **Réglage de la zone d'arrivée** (`avis_non_lu`) : au départ, seulement aux zones qui ont avec elle un accord dans les deux sens ; autre valeur, à
    aucune. À l'intérieur d'une même zone, il est toujours envoyé.
  - **Boîte pleine** (1000 messages) : un message d'une autre zone n'en chasse plus aucun ; il attend, et son connecteur le représente. Chassé par un
    message local, il revient de même. Le partenaire n'apprend donc rien de plus qu'à l'expiration.
  - *Limites* : pas d'avis si l'auteur a déjà reçu un avis « pas encore remis » pour ce message, si la passerelle d'arrivée reste injoignable
    jusqu'à 2 min après `expire`, ou si le destinataire est un téléphone.
  *Limites* : 1000 messages en attente ; ils sont en mémoire, donc perdus si le hub s'arrête avant `pris`. Une réponse du connecteur n'est pas
  signée : c'est la règle d'accès du serveur MQTT qui garantit que lui seul l'écrit.
  Aucun changement de comportement pour les échanges dans une même zone.
- **Existant éprouvé** : Mosquitto (paquet Debian) pour le serveur MQTT de la passerelle, `upnpc` (paquet `miniupnpc`) pour
  UPnP, SQLite pour l'anti-rejeu et les invitations, `cryptography` pour les certificats, vérification d'attestation reprise
  d'un outil existant (version corrigée, `verifier_emetteurs`).
- **Défaut trouvé dans ce vérificateur, à corriger dans la reprise et dans l'original** : une clé attestée peut signer un
  faux certificat ajouté en tête de chaîne, avec une fausse description. Il faut refuser toute chaîne où l'extension
  d'attestation apparaît ailleurs que dans la feuille, et exiger `BasicConstraints` AC pour les émetteurs quand elle existe.
- **AC de la passerelle** : créée à l'installation, ou intermédiaire « appareils » signée par l'AC de l'organisation, épinglée dans
  `ac_appareils_pem` seulement ;
  certificats courts (90 jours) renouvelés seuls.
- **Durcissement** : utilisateur dédié sans droits, unités systemd fermées, fichiers secrets `0600`, limites de débit par
  adresse et par membre, double pile IPv4 et IPv6, journal d'audit sans texte de message ni code.
- **Installation** : un script idempotent pour Debian 13 (VPS, VM ou conteneur), modes `upnp`, `statique`, `direct`,
  `--simuler`, `--verifier`, `--retour` (sans suppression de données). Jamais lancé sur une machine réelle dans ce lot.

**Réseau** (`reseau.py`, essais `test_reseau.py` sur de vrais Mosquitto) : `ServicePasserelle` et `ServiceConnecteur`. Un seul fil juge et écrit ; l'accusé MQTT d'un
message reçu ne part qu'après son écriture sur le disque.

- Le connecteur vérifie le certificat du serveur (CN `passerelle-<id>`, § 2) dès que TLS est établi, **avant** d'envoyer CONNECT : un serveur au
  mauvais nom n'apprend même pas qui se connecte.
- La passerelle n'envoie qu'aux membres présents ; les messages des autres attendent dans sa file jusqu'à `expire`.
- Une base illisible ou un disque plein : le message n'est pas accusé, donc le serveur MQTT le représente. Un texte qui fait échouer le code est accusé et noté au journal.
- Personne à l'écoute d'un sujet : le message est renvoyé 5 secondes plus tard.

**Accusé du destinataire, `pris`** (essais `test_pris.py` et `test_reseau.py`). L'accusé MQTT ne suffit pas : Mosquitto accuse en mémoire et n'écrit sa base que
toutes les 30 secondes. Celui qui reçoit une enveloppe répond donc lui-même : `{"v":1,"pris":["<organisation>/<zone d'origine>/<id>"]}`, 1 à 100 clés de
300 caractères au plus. L'organisation et la zone en font partie, car deux organisations peuvent choisir le même `id`.

- **Quand** : après l'écriture validée sur le disque, après un refus définitif, et pour un `rejeu`. Jamais si l'écriture a échoué, ni sur un refus passager.
- **Refus passagers** (`PASSAGERS`) : `file_pleine`, `debit_depasse`, `droits_absents`, `droits_refuses`, `identifiant_non_attribue`, `identifiant_indetermine`,
  `cle_ordres_inconnue`, `service_en_reprise`, et `destinataire_refuse` d'une passerelle. Il manque peut-être un document ou de la place : pas de `pris`, l'émetteur garde le message et le
  renvoie jusqu'à `expire`. **Tout autre refus est définitif.** `destinataire_refuse` cache la vraie raison, donc il est toujours traité comme passager : sinon, la
  présence de `pris` dirait si la zone d'en face existe. L'auteur est prévenu dès le premier refus, une seule fois, avec `definitif` à `false` et la phrase
  « pas encore remis, il sera représenté jusqu'à son expiration ». *Limite* : aucun second avis ne lui dit la suite.
- **Effet** : le message quitte la file de l'émetteur, seulement s'il était destiné à ce membre (nom lu dans le sujet) ou confié à cette passerelle. Une clé
  inconnue, ou d'un message destiné à un autre, est ignorée sans réponse.
- **Renvoi** sans `pris` : dès que le destinataire revient, par lots de 200, sinon après 60 secondes, puis 120, puis 240, plus un hasard de 0 à 50 %. Jamais après `expire`.
- Un renvoi reste valable tel quel : un saut déjà signé est accepté jusqu'à `expire` + 120 secondes, et la trace qui arrête un double dure exactement autant. Le
  connecteur signe un nouveau saut à chaque envoi, car il peut changer de passerelle ; l'enveloppe de l'auteur ne change jamais.
- Un message accepté puis jugé autrement à son renvoi (droits retirés, expiration) donne l'avis `rejeu`, jamais un faux « non remis ».
- **Téléphones** : l'application annonce elle-même qu'elle dit `pris`, en publiant `1 pris` au lieu de `1` sur `federation/v1/presence/<cn>`. Elle le dit alors pour
  chaque enveloppe **enregistrée** sur le téléphone, et reçoit `pris` pour les siennes. Avec `1`, rien ne change : accusé MQTT, et aucun texte `pris` ne lui est envoyé.
  Un connecteur ou une passerelle le dit toujours.
- *Limite* : un renvoi resté plus de 2 minutes après `expire` dans le serveur
  MQTT peut donner un avis `expire` pour un message déjà accepté.
- **Passerelles voisines** (essais `test_deux_passerelles.py` : appel simple, appel mutuel, trois en chaîne) : l'une se connecte au serveur MQTT de l'autre avec un certificat de lien, comme un membre ordinaire, et le
  lien sert dans les deux sens. Il suffit donc qu'une seule des deux soit joignable de l'extérieur. Si chacune appelle l'autre, chacune envoie par le lien
  qu'elle a ouvert, et repasse par son propre serveur s'il tombe.

## 10. Ce qui grandit avec la fédération

Ajouter une zone ne demande **aucun** changement aux zones qui n'échangent pas avec elle.

| Élément | Grandit avec | Limite actuelle | Ce qui casserait en premier |
|---|---|---|---|
| Documents de droits | couples de zones qui échangent, deux par couple | 512 Kio, 500 règles par sens | rien pour une zone ; la passerelle les garde tous |
| `confiance.json` d'un connecteur | ses partenaires seulement | 1 Mio | rien |
| `confiance.json` de la passerelle | toutes ses zones et organisations | 1 Mio, soit de l'ordre de 1 000 organisations | la taille du fichier, à découper alors par organisation |
| Listes de révocation | tout ce qui a été révoqué, sans fin | 10 000 par liste ; par signataire, la dernière et 16 anciennes au plus (`trop_de_listes` ensuite, sauf pour une liste qui redit tout) | rien ; l'outil n'enlève qu'un certificat qu'il sait expiré, jamais celui d'un signataire |
| Anti-rejeu | messages des 12 dernières minutes | aucune | **l'écriture sur disque à chaque message** : sans doute la première limite |
| Attributions | téléphones et agents des sous-contrôleurs | 1 Mio et 10 000 identifiants par sous-contrôleur | rien |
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
trouver où deux réalisations divergent. `vols` donne des scénarios : des textes reçus dans l'ordre, le refus attendu ou `null`, puis qui tient
le rôle du principal à la fin (`complet`, `limite`, `null`, ou le code qui refuse son certificat). `pannes` : de même, avec l'heure de réception de
chaque texte (`recu`) et celle où les rôles se lisent (`fin`).

## 12. Relais du contrôleur principal — vol et panne, CODÉS

`Confiance.role` dit seule qui tient le rôle du principal, et `Confiance.signe_pour` qui signe pour une zone. **Hors vol déclaré et hors acte de
relais, un sous-contrôleur est toujours refusé.**

**Principal en panne** (`panne.py`, essais `test_panne.py`, vecteurs `pannes`). Le principal n'est pas écarté : quelqu'un agit à côté de lui, un
temps, sous un mandat à part. Trois pièces, sans nouvelle clé :

```json
succession, champ panne : {"arbitre": "passerelle-1", "delai": 900, "duree": 86400, "pouvoirs": "limite"}
signe de vie            : {"v": 1, "organisation", "zone", "mandat": 1, "version", "emis"}
acte de relais          : {"v": 1, "organisation", "zone", "version", "emis", "succession": "<empreinte>", "rang": "primaire", "mandat": 2,
                           "debut", "fin"}
```

Vie et acte : `{"corps", "cert_pem", "sig"}` ; l'acte porte en plus, dans `succession`, le texte complet de la succession qu'il cite. Octets signés :
`agentbus-vie-v1\n` + `corps`, et `agentbus-relais-v1\n` + `corps`.

*Champ `panne` de la succession* — `null` : aucun relais.

- `arbitre` : CN d'une passerelle de l'organisation. `delai` : absence tolérée, de 60 s à 7 jours (15 minutes proposées). `duree` : d'un acte, de
  300 s à 7 jours (un jour proposé). `pouvoirs` : `limite` au départ, ou `complet`. Il faut un `primaire`.
- `complet` exige **toujours** l'accord d'un administrateur sur la succession, même si `successeur` vaut `principal` : arbitre et primaire volés
  ensemble prendraient sinon la zone. Cet accord est donné d'avance, donc le relais reste automatique.

*Signe de vie* — du principal, ou d'un successeur nommé dans la succession en vigueur (`vie_non_signee`), que l'arbitre doit savoir présent. Celui d'un
successeur ne touche pas au mandat de la zone.

*Acte de relais* — signé par l'arbitre nommé (`relais_non_signe`), qui n'est cru que sur l'absence du principal. Noms, adresses, durée et pouvoirs se
lisent dans la succession, **jamais dans l'acte**.

| Refus | Raison |
|---|---|
| `relais_non_prevu` | `panne` vaut `null` |
| `champ_invalide` | personne à ce rang ; `debut` ≤ `emis` < `fin` ≤ `emis` + `duree` non respecté ; mandat 1, réservé au principal |
| `relais_termine` | `fin` est passée |
| `mandat_depasse` | mandat déjà vu pour cette zone |
| `relais_contradictoire` | même mandat, mais autre rang, autre `debut` ou autre succession |
| `succession_depassee` | une succession plus récente est en vigueur |
| `principal_vole` | un vol déclaré l'emporte toujours ; il dit déjà qui tient le rôle |

- **Renouvellement** : même mandat, même `debut`, version et `fin` plus grandes. Autre successeur : mandat plus grand.
- L'acte cesse à `fin`, ou dès qu'un document plus grand en mandat est vu pour la zone, ou si la succession change, ou si l'arbitre est révoqué.
- **Retour** : la seule signature du principal, sous un mandat plus grand que celui de l'acte ; son signe de vie suffit. Sous le mandat de l'acte ou
  un plus petit, son signe de vie est refusé (`mandat_depasse`) : il lit donc l'acte, puis prend le mandat suivant.
- **Documents de l'intérimaire** : sous le mandat de l'acte, et aucun autre. Un document **nouveau** n'est accepté qu'avant `fin` ; celui déjà gardé
  vaut jusqu'à ce que le principal en publie un autre. L'outil du principal lui montre ce que l'intérimaire a signé. Une passerelle éteinte pendant l'acte refuse ensuite ces documents, sauf les blocages (ci-dessous).
- **Un appareil bloqué pendant la panne le reste.** La liste de révocation de l'intérimaire compte encore après le retour et après un autre relais. Pour
  l'écarter, le principal cite son empreinte dans `listes_levees` (champ facultatif de sa propre liste, au nom de la zone ; tout autre signataire :
  `revocations_non_signees`), et recopie ce qui doit rester. Il redit cette levée dans chaque liste suivante : un oubli bloque, il ne réadmet jamais.
  De même, un document d'identifiants qui oublie un numéro brûlé par l'intérimaire est refusé (`identifiant_oublie`).
- **Blocage arrivé après l'acte.** Une liste de l'intérimaire voyage toujours avec son acte. Chez un membre qui n'avait rien reçu à temps, elle compte si
  l'acte est juste, s'il vient de l'arbitre que nomme la succession, et si `debut` ≤ `emis` < `fin` (sinon `revocations_hors_relais`). Elle ne vise alors que des
  **téléphones et des agents**, même si les pouvoirs étaient `complet`. Elle **s'ajoute** aux autres sans en remplacer aucune, 16 au plus par acte
  (`trop_de_listes`). Rien d'autre de l'intérimaire n'est accepté en retard, et l'acte passé ne redonne aucun rôle. Une clé d'intérimaire volée plus tard peut
  donc antidater un blocage, jamais en effacer un : le connecteur de la zone la **signale** (`revocation_tardive`), et le principal la lève par `listes_levees`.
- **Documents du principal arrivés en retard** : signés sous son dernier mandat, ils sont encore acceptés pendant l'acte, jamais par-dessus un document
  de l'intérimaire. Sinon, sa dernière liste de révocation, partie juste avant la panne, serait perdue.
- Pendant l'acte, l'intérimaire a **aussi** l'adresse et le rang du principal pour les messages ; le principal garde les siens.

| Pouvoirs | Il signe | Jamais |
|---|---|---|
| `limite` | ordres ; révocation de téléphones et d'agents, un par un | droits, attributions, identifiants, groupes révoqués |
| `complet` | comme le principal | voir ci-dessous |

Dans les deux cas, aucun chemin ne doit lui donner la zone pour de bon. Il ne peut pas :

- changer la succession (`succession_non_signee`) ni les réglages, que signent le principal et le secours ;
- écarter un contrôleur ou un secours : sa liste de révocation est acceptée, mais **sans effet sur eux** ;
- mettre la machine d'un contrôleur dans `brules` (`champ_invalide`) ;
- publier des nominations (`nominations_non_signees`) : un complice nommé administrateur déclarerait ensuite le principal volé ;
- inviter hors de son propre groupe : la réserve d'identifiants n'est pas codée, ni le document de coupures.

*Arbitre* (`Etat.decider_relais`, à appeler chaque minute ; il rend le texte à signer, ou rien)

- Il ne juge une absence qu'après avoir écouté **sans coupure** pendant au moins `delai`. Le compte repart de zéro à chaque démarrage et à chaque
  perte du serveur MQTT : sinon, revenu d'une panne, il prendrait son propre silence pour celui du principal.
- Absent : dernier signe de vie daté de plus de `delai`. S'il n'a **jamais** vu celui du principal, il ne décide rien.
- Il choisit le premier successeur présent et non révoqué : le secondaire si le primaire est absent, puis de nouveau le primaire dès qu'il revient,
  même avant le principal. Personne de présent : aucun acte, les documents signés restent en vigueur.
- Il renouvelle l'acte à la moitié de sa durée. **Pas de va-et-vient** : deux relais par successeur et par 24 heures au plus ; il attend ensuite que
  le principal reste, ou qu'un administrateur corrige la panne. Seul l'arbitre compte ; les autres jugent chaque acte sur sa seule valeur.
- Arbitre volé seul : il donne le rôle à un successeur honnête et oblige le principal à changer de mandat. Il dérange, il ne prend rien ; on le révoque.

*Signes de vie et avis* (`presence.py`, `Passerelle.arbitrer`, `Connecteur.prendre_alertes`)

- Le principal et ses successeurs signent un signe de vie tous les tiers de `delai`. Il monte par le connecteur ; une passerelle ne le fait suivre qu'aux autres
  passerelles, car l'arbitre est peut-être derrière l'une d'elles. Les zones ne reçoivent aussitôt que celui qui met fin à un relais.
- Un principal qui revient se tait tant qu'il n'a pas reçu les documents d'une passerelle : il lit l'acte, puis reprend sous le mandat suivant. **Reprise** :
  automatique au départ, ou à la main (il reste muet, et l'intérim continue, jusqu'à la décision d'une personne). Ce choix se règle sur sa machine : une règle signée n'obligerait
  pas un principal volé à la suivre.
- **Dans le hub** (`signes.py`, essais `test_signes.py`), sur la machine du principal et de chaque successeur, sans service de plus : `MQTT_AGENT_BUS_SIGNES` nomme son
  fichier (forme en tête de `lancement.py`). À la connexion puis chaque minute, il dépose sa liste (`inventaire`, § 4) dans `documents/<cn>` ; le connecteur lui
  rend sur `remise/<cn>` les documents qui manquent, `{"v":1,"a_jour":…,"documents":[…]}`. Le hub **juge lui-même** chaque signature et garde sa propre base : un
  connecteur volé peut retenir un document, pas faire signer un mandat de son choix. Le connecteur ne répond qu'aux machines du principal et de ses successeurs,
  et dit `a_jour` seulement si une passerelle a montré sa liste depuis la connexion. Le dernier lot reçu fait
  foi. Une base illisible fait taire le principal, sans toucher au reste du hub : un successeur prend la place. Le signe part ensuite dans `documents/<cn>`.
- **Avis** `relais_debut` et `relais_fin`, aux administrateurs et aux contrôleurs de la zone au départ (réglable, vide : personne). Une zone partenaire apprend qui
  remplace, **jamais le motif**. Un renouvellement n'en donne pas. *Limite* : un relais fini pendant que le connecteur était éteint ne donne aucun avis de fin.

*Limites*

- Une liste tombe avec le certificat de son signataire, s'il est révoqué. S'il est seulement expiré, ses révocations restent, mais ce qu'elle gardait ou levait s'arrête. L'outil fait donc reprendre celle de l'intérimaire par le principal avant.
- Après un vol, le successeur en fonction n'a pas de relais pour panne : il faut d'abord rendre le rôle à un principal.
- Un relais déjà en cours au moment du vol n'est pas annulé par le retour : il tient jusqu'au premier texte du principal rendu, ou jusqu'à sa `fin`.
- L'heure du principal, de l'arbitre et des successeurs doit être juste : une horloge en retard de plus de `delai` passe pour une absence.
- L'installateur avertit si l'arbitre partage la machine ou le courant du principal : ils tomberaient ensemble, sans relais possible.
- **Transfert définitif**, hors vol : décision humaine. Principal perdu : le secours en recrée un, qui nomme ensuite ses successeurs.
- Zone gérée à deux : une succession par organisation, sans effet sur l'autre.
- *Prévu, non codé* : la remise des avis ci-dessous aux téléphones.
- *Prévu, non codé* — **taille de la zone** : primaire et secondaire sont facultatifs, mais au-delà de **100 contrôleurs** (principal et
  sous-contrôleurs non révoqués), le primaire est obligatoire. L'outil refuse d'ajouter le 101e sans primaire, et de retirer le primaire au-dessus de
  100 ; la passerelle le signale, sans jamais couper une zone qui fonctionne.

**Principal volé** — différent d'une panne, et **codé** (`releve.py`, essais `test_releve.py`, vecteurs `vols`) :

- Le primaire devient le principal **aussitôt**, sans délai ni arbitre, et c'est lui qui restaure la machine volée.
- Principal, primaire et secondaire ont chacun un secours, pour tout restaurer à la main s'ils tombent tous.

Trois textes, sous la même forme : `{"corps", "signatures", "accords"}`. `signatures` et `accords` comme pour les réglages (§ 3), 4 au plus. Octets
signés : `agentbus-<texte>-v1\n` + `corps`, et `agentbus-<texte>-accord-v1\n` + `corps` pour un administrateur, avec `<texte>` = `succession`, `vol`
ou `retour`. Tous ont `v`, `organisation`, `zone`, `version`, `emis`, sans mandat : seul un numéro de version plus grand remplace.

```json
succession : {"primaire": {"nom": "serveur-g", "adresse": "claude@serveur-g"}, "secondaire": null, "panne": null}
vol        : {"succession": "<empreinte>", "accuse": {"cn": "controleur-zone-a", "certificat": "<empreinte>"},
              "secours": ["<empreinte>"], "documents_gardes": ["<empreinte>"]}
retour     : {"certificat": "<empreinte du nouveau principal>", "documents_gardes": []}
```

*Succession*

- Signée par le principal **seul**. Un administrateur de toute la zone la confirme, selon le réglage `successeur`, **y compris pour retirer** le
  primaire (`accord_manquant`). Sans réglages connus, l'accord est exigé.
- `nom` : nom d'origine d'un **sous-contrôleur**, donc un certificat renouvelé ne change rien. Ni la machine d'un contrôleur, ni un
  administrateur. Pas de secondaire sans primaire. `panne` : voir plus haut.
- Une fois acceptée, elle compte même si le certificat de son signataire est écarté ensuite.

*Déclaration de vol* — porte aussi, dans `succession`, le texte complet de la succession qu'elle cite : un partenaire peut ne l'avoir jamais vue.
Une succession plus récente en vigueur la fait refuser (`succession_depassee`), sauf comme
histoire : contre le principal, si un vol du principal citant une succession plus récente est déjà admis, et si des juges la prouvent (jamais le
primaire seul). Elle dit alors seulement qui a tenu le rôle : ni le titulaire, ni la succession en place, ni les réglages ne changent. Ce refus n'est
donc pas définitif : le texte se représente quand un autre entre.

| Accusé | Qui le prouve (sinon `vol_non_prouve`) |
|---|---|
| le principal | un administrateur de toute la zone ; ou deux secours non visés ; ou le primaire seul, selon le réglage `vol` |
| un successeur, en fonction ou non | un secours **et** un administrateur ; ou deux secours |

- Elle est jugée **une fois**, à la réception, puis gardée : perdre l'administrateur qui l'a signée ne l'annule pas.
- `accuse` est écarté **pour toujours et dans toutes les zones** de l'organisation. `secours` : seulement ceux nommés `admin-<organisation>` ou
  `admin-<organisation>-1`, et seulement si l'accusé est le principal. C'est la seule exception au § 2, qui interdit à un contrôleur d'écarter un
  secours. Le format des listes de révocation ne change pas.
- **Secours partagé** : si l'organisation a plusieurs zones connues de la passerelle, écarter son secours demande un **second juge**
  (`second_juge_manquant`) : un administrateur de toute une autre zone, ou un autre secours. Une même clé ne compte qu'une fois. Le réglage
  `secours_partage` = `un_administrateur` lève cette exigence s'il est choisi dans **toutes** ces zones. L'erreur dit quand aucun administrateur
  d'une autre zone n'est connu. Écarter le principal seul, sans viser le secours, reste toujours possible aussitôt.
- `documents_gardes` : ce que les écartés avaient signé et qui reste. Les réglages signés par un secours visé, **de toutes les zones**, y sont
  obligatoires (`reglages_a_garder`) : sinon la zone perdrait ses administrateurs.
- Après elle, le nom `controleur-<zone>` ne suffit plus : un autre certificat du même nom n'a pas le rôle sans acte de retour ; seuls ses retraits passés comptent encore (*Retrait*, plus bas). Le rôle revient au
  premier successeur ni déclaré volé, ni exclu par une liste qui compte. Sans successeur valable, personne ne le tient.
- Le titulaire a les droits, l'adresse et le rang du principal. En mode `2` et sans preuve, l'intérim est `limite` : il révoque des téléphones et
  des agents, rien d'autre.
- **Règle de l'accusé** : ce que son **rôle** a signé seul, sous n'importe quel certificat (`controleur-<zone>`, ou le successeur et ses remplaçants), ne compte ni pour écarter un juge, ni
  pour en ajouter un (blocages, listes, déclarations). Qui a volé une machine peut en tenir plusieurs. L'ordre d'arrivée et la date annoncée n'y changent rien. Le
  dernier blocage signé par un secours compte toujours, même si l'accusé a publié ensuite. Exception : la succession en vigueur.
- Déclaration faite par un primaire seul, lui-même déclaré volé ensuite : elle **tombe**, et le principal revient avec son secours. Prouvée par
  d'autres, elle reste, et le secondaire prend la suite.

*Retour* — nomme le certificat du nouveau principal, dont les clés sont neuves. Un certificat déclaré volé n'y figure jamais.

- Signé par celui qui tient le rôle en entier (primaire, ou principal rétabli qui renouvelle son certificat) ; ou deux secours ; ou un administrateur
  avec un secours ou avec l'intérimaire `limite` (`retour_non_signe`). Un intérimaire limité ne signe jamais seul : volé, il nommerait un complice.
- **Retrait** (révocation, blocage), après un vol comme après un retour. Il compte si son signataire **a tenu le rôle** dans la zone, et si le texte est **cité** (par une déclaration de vol
  ou par le texte de retour) ou si son mandat ne dépasse pas la seconde `emis` du **dernier changement de mains** connu (vol du principal ou retour). Toute déclaration qui accuse ce
  certificat-là doit en plus citer ce texte. L'ordre d'arrivée des vols ne compte pas.
  - Ont tenu le rôle : tout certificat `controleur-<zone>` ; le primaire de la succession citée par chaque vol du principal ; son secondaire, si le primaire est accusé ou révoqué. Un successeur
    accusé avant ce vol ne l'a jamais tenu. Un intérim limité le reste.
  - Une telle liste n'écarte ni un contrôleur, ni un secours ; ses `documents_gardes` et ses `listes_levees` sont ignorés. Le titulaire la lève par `listes_levees`.
  - **Non cité**, et tant que le rôle n'est pas rendu, un retrait n'arrête aucun successeur de la dernière succession : un ancien titulaire prendrait sinon la place de celui qui l'a remplacé.
  - Un blocage cité **s'ajoute** à ceux en place, sans rien remplacer. Aucun texte suivant ne peut l'oublier (`identifiant_oublie`). Ses suspensions cessent quand le titulaire publie les siennes.
- **Ouverture** (droits, nominations, clés d'ordres) : elle ne reste que **citée**, et si son signataire a tenu le rôle en entier. Le nom du principal ne suffit pas : ce certificat doit avoir été
  accusé, ou rendu, ou cité par le texte de retour, ou avoir signé sous un mandat qui ne dépasse pas le premier vol. Citée par le primaire seul en mode 2, elle ne reste que si elle vient de l'accusé.
- **Premier texte du titulaire** : son mandat doit être **plus grand** que la seconde du dernier changement de mains. Une passerelle qui l'a reçu refuse ensuite tout retrait non cité
  (`mandat_depasse`), même honnête, même antidaté. **Avant**, un ancien titulaire peut encore révoquer des téléphones, des agents, des passerelles et des sous-contrôleurs qui ne succèdent pas,
  et bloquer des machines, administrateurs compris. Il n'ouvre rien et ne prend pas le rôle. Le titulaire signe donc ce premier texte tout de suite.

*Limites*

- Modes `2` et `3` : un primaire volé, et révoqué par le seul principal, peut revenir par sa propre déclaration. Il faut aussi le faire révoquer par
  un secours, ou publier une succession sans lui.
- La voix d'un administrateur retiré (§ 3) est notée par la passerelle qui a vu sa nomination **avant** le retrait. Une passerelle qui n'a jamais reçu
  cette nomination refuse sa déclaration. Un administrateur nommé par le secours n'a pas cette limite.
- Cette voix ne vaut que contre le certificat qui a signé le retrait, pas contre un autre certificat du même rôle : un administrateur renvoyé honnêtement ne juge pas les
  principaux suivants. Recours : un administrateur inscrit dans les réglages, signés par un secours, ou deux secours.
- Un administrateur volé et bloqué par le seul principal peut encore l'accuser, même après un changement de certificat du principal. Il ne prend pas la zone, mais il la dérange : l'outil propose de
  faire signer aussi ce blocage par un secours.
- Déclaration tombée : un certificat `controleur-<zone>` émis entre-temps par l'AC redevient valable par son nom seul ; l'outil le révoque.

**Réglages de la zone** (signés par le secours, jamais dans la succession : le principal ne doit pas pouvoir les affaiblir) :

| Réglage | Valeurs | Départ |
|---|---|---|
| Nommer un successeur : toujours le principal | un administrateur confirme ; ou le principal seul, avec un avertissement qui décrit l'attaque : le voleur du principal nomme son complice **avant** la déclaration, et les partenaires refusent ensuite le vrai primaire | un administrateur confirme |
| Déclarer le principal volé | `1` : un administrateur ; `2` : un administrateur, ou le primaire seul avec l'intérim `limite`, sans écarter le secours ; `3` : un administrateur, ou le primaire seul avec tous les pouvoirs, secours écarté compris, avec un avertissement | `1` |

En `2`, la preuve d'un administrateur complète ensuite la déclaration du primaire.

**Règles fixes** :

- Les blocages et suspensions signés par l'accusé ne comptent pas pour juger la déclaration qui le vise : le voleur du principal bloquerait
  d'abord tous les administrateurs. Un administrateur réellement volé avant : son blocage signé **aussi** par un secours continue de compter.
- Dès qu'un primaire est nommé, aucun secours ne suffit seul. Celui du primaire demande en plus un administrateur ou le secours du principal.

**Se rétablir** — clés touchées (perdues ou volées), avec **un seul** administrateur, avec ou sans téléphone : le genre de sa clé ne change rien.
Avec un primaire, une décision de zone demande deux secours, ou un secours et un administrateur : `seuil` à `2` (§ 3). L'outil le monte en
nommant le primaire, et affiche que la nomination n'est pas terminée tant que ce n'est pas fait.

| Clés touchées | Sans primaire | Primaire | Primaire et secondaire |
|---|---|---|---|
| le principal | son secours | un administrateur, ou deux secours | de même |
| le seul administrateur | le secours en nomme un autre | deux secours | deux secours |
| un secours perdu | **AC hors ligne** | l'autre secours et un administrateur | de même |
| un secours volé | **zone prise** ; AC et fichier de confiance | rien à lui seul | rien à lui seul |
| le primaire volé, modes `1` et `2` | — | rien, ou un intérim limité | de même |
| le primaire volé, mode `3` | — | **zone prise** ; reprise par un secours et un administrateur | de même |
| le principal et le seul administrateur | le secours | deux secours | deux secours |
| le principal et son secours, volés ensemble | **zone prise** ; AC et fichier de confiance | un administrateur | un administrateur |
| deux clés parmi les secours et l'administrateur | **AC hors ligne** | **AC hors ligne** ; volées : zone prise | les autres suffisent ; volées : zone prise, puis contestée |

- Avec un primaire, **une** clé touchée ne demande jamais l'AC. L'outil fait donc remplacer une clé dès la première perte.
- L'AC de l'organisation est le dernier recours de toute zone, et toute nouvelle machine en a besoin. Elle reste hors ligne, jamais sur une
  machine de la zone ; l'installateur l'exige.
- *Zone contestée* : voleur et propriétaire réunissent chacun deux clés. Rien de signé ne les départage ; il reste le fichier de confiance.
- La règle de l'accusé s'étend à **tout** ce qu'il a signé seul, secours écarté compris, et à un primaire devenu principal : c'est ce qui rend
  possible la reprise du mode `3`.

## 13. Tout faire sans téléphone

Un téléphone n'est jamais obligatoire. Administrateur sans téléphone : même texte, même signature P-256, autre endroit où la clé est rangée.

| Action | Avec un téléphone | Sans téléphone |
|---|---|---|
| Créer une zone et ses réglages | installateur, secours | le même |
| Inviter un appareil | contrôleur ; QR lu par l'appareil | contrôleur ; adresse et code tapés |
| Attribuer un identifiant | contrôleur | le même |
| Ouvrir un droit | contrôleur, puis accord dans l'application | contrôleur, puis accord par clé matérielle ou phrase, sur un ordinateur |
| Retirer un droit, bloquer, suspendre | contrôleur seul, tout de suite | le même |
| Donner un ordre | téléphone à son contrôleur | agent ou contrôleur de la zone, en ligne de commande |
| Remplacer une machine volée, lever un vol | contrôleur, puis preuve dans l'application | contrôleur, puis preuve par clé matérielle ou phrase |
| Déclarer le principal volé | preuve dans l'application | preuve par clé matérielle ou phrase, ou primaire seul (modes `2` et `3`) |
| Restaurer le principal | primaire, ou secours hors ligne | le même |

**Genres de clé** (l'outil vient avec l'installateur ; la passerelle ne voit qu'une clé P-256 et le genre déclaré par le secours) :

- `cle_materielle` : fonction **PIV**, clé créée dedans, code **et** toucher exigés à chaque signature. L'outil le contrôle par l'attestation PIV
  avant que le secours nomme la clé. Une marque sans attestation équivalente est refusée. *D'après une recherche, à vérifier sur une vraie
  clé* : YubiKey 5, 5 FIPS, et 4 depuis 4.3.0 ; pas OpenPGP, ni les clés FIDO seules. Deux clés conseillées.
- `phrase` : clé dans un fichier chiffré ; huit mots **tirés au hasard** par l'outil (96 bits, § 15), jamais choisis. Dérivation lente (Argon2id ou
  scrypt), paramètres dans le fichier, avec un plancher **et** un plafond à la lecture : un fichier modifié ne doit ni affaiblir la clé, ni
  épuiser la mémoire. Avertissement si le fichier est sur la machine du principal.
- Secours sur papier : QR et texte imprimés ensemble, avec une somme de contrôle.

## 14. Ce que le hub suppose aujourd'hui de Linux

Relevé dans le code, rien n'est essayé sur un Mac.

| Endroit | Sous Linux | Sur un Mac |
|---|---|---|
| Socket local (`ipc.py`) | `$XDG_RUNTIME_DIR`, sinon `/run/user/<uid>` | se replie sur `/tmp/mqtt-agent-bus-<uid>`, que le système nettoie ; à placer dans le dossier de l'utilisateur, chemin de 103 octets au plus |
| **Contrôle de l'utilisateur au bout du socket** | `SO_PEERCRED` | `LOCAL_PEERCRED` (`ipc.py`, essais `test_ipc_pair.py`), *non essayé sur un vrai Mac*. Identité inconnue, ou autre système : **refusé** |
| Service du hub | unités systemd, `systemctl --user` | rien ; à écrire pour launchd |
| `install.sh` | Bash, `cp -a`, `install`, `systemctl` | à revoir : bash **et** zsh, sans outils GNU |
| Docker (`mcp_docker.py`) | `/var/run/docker.sock` | dépend du logiciel installé |

Règle pour tout script du produit : bash **et** zsh, Linux **et** Mac ; dans un autre shell, arrêt immédiat avec un message clair.

## 15. Outil d'administration — EN COURS : `creer-organisation`, `verifier-copie`, `demander`, `certifier`, `installer`, les quatre commandes des liens, `creer-zone`, `creer-cle --genre phrase`, `reglages`, `accorder`, `confier-appareils`, `inviter`, `annuler-invitation`, `retenir` et celles qui ont leur paragraphe plus bas avec un fichier d'essais sont codées ; le reste est la conception

`mqtt-agent-bus admin <commande>`, en ligne de commande, sur Linux et Mac. Il lit et écrit des fichiers. Seules `deposer`, qui parle au hub de la machine, `inviter`,
`annuler-invitation` et `retenir`, qui parlent au service d'inscription, se connectent à quelque chose. Tout se fait **sans téléphone** ; un téléphone remplace seulement l'étape « accorder ».

**Où sont les clés**

| Clé | Où | Protégée par | Pourquoi là |
|---|---|---|---|
| Autorité de l'organisation | dossier hors ligne (clé USB, deux copies) | phrase | sert à chaque nouvelle machine de confiance, jamais entre les deux |
| Deux autorités des appareils | la première avec le service d'inscription ; la seconde hors ligne | phrase ; en ligne, fichier 0600 | la seconde permet un renouvellement sans nouvelle invitation (§ 7) |
| Secours de la zone, et celui de chaque successeur | hors ligne, chacun à part de l'autorité | phrase, ou clé matérielle | signe réglages et révocations |
| Administrateur | sur lui | clé matérielle (deux conseillées), phrase, ou téléphone | donne son accord, déclare un vol |
| Contrôleur (principal, successeurs) | sur sa machine, fichier 0600 | les droits du fichier seulement | signe seul les signes de vie, plusieurs fois par heure : ni phrase ni toucher possibles. Volée avec la machine, d'où le secours et l'administrateur |
| Passerelle, connecteur, agent, serveur MQTT | sur sa machine, fichier 0600 | les droits du fichier seulement | services sans personne devant |

Une clé naît là où elle sert et n'en sort pas : la machine écrit une **demande** (sans secret), le dossier hors ligne rend un **certificat**.

**Commandes**

| Commande | Où | Qui signe |
|---|---|---|
| `creer-organisation` | hors ligne | personne : crée les quatre autorités (membres, appareils 1 et 2, liens), en **deux copies** relues avant de finir |
| `verifier-copie <dossier>` | hors ligne, après avoir débranché et rebranché le support | personne : rouvre les quatre autorités avec le papier, montre leurs empreintes |
| `demander <rôle> <nom>` | la machine concernée | la clé neuve prouve qu'elle est là |
| `certifier <demande ou dossier>` | hors ligne | autorité de l'organisation, après avoir montré nom, rôle et empreinte |
| `installer <dossier rendu>` | la machine concernée | personne : contrôle, puis range |
| `demander-lien <passerelle>` | la machine d'un connecteur ou d'une passerelle | la clé neuve prouve qu'elle est là ; vers sa propre passerelle, c'est le certificat de service ; avec `--organisation <nom>` si le certificat du membre attend encore (rien n'y est prouvé avant `installer-lien`) ; `--etat` rend une ligne de JSON |
| `certifier-liens <dossier>` | hors ligne, chez l'organisation de la passerelle, avec ses **deux** copies | personne au terminal, puis l'autorité `liens`, après avoir montré chaque membre, ce qu'il pourra et son empreinte |
| `installer-lien <dossier rendu>` | la machine du membre | juge chaque lien pour ce membre et cette passerelle, et l'autorité du serveur ; vers une autre organisation, `--confiance`, sinon une personne au terminal ; puis met en service |
| `revoquer-lien <membre>` | hors ligne, avec les **deux** copies | personne au terminal, puis l'autorité `liens` : signe la liste pour Mosquitto, et dit ce qu'il reste à faire pour fermer |
| `creer-zone <zone>` | hors ligne | personne : écrit `confiance.json` (certificats publics), sans quoi aucun document ne se juge |
| `creer-cle <nom> --genre phrase` ou `cle_materielle` | poste de l'administrateur | personne : donne la clé publique à nommer |
| `reglages` | poste du secours | secours ; second accord si `seuil` vaut `2` |
| `revoquer` | poste du secours | un secours, au terminal ; un seul suffit, même si `seuil` vaut `2` : fermer est immédiat |
| `droits`, `bloquer`, `remplacer`, `configuration` | machine du contrôleur | contrôleur |
| `nommer-successeur` | machine du principal | principal, puis accord d'un administrateur selon `successeur` ; rappelle de passer `seuil` à `2`, ce que signe un secours |
| `accorder <document>` | poste de l'administrateur | administrateur : montre le texte en clair, puis signe |
| `declarer-vol`, `rendre` | poste d'un administrateur, du primaire ou du secours | selon `vol` (§ 12) |
| `montrer`, `verifier` | partout | personne : documents en vigueur, certificats qui expirent bientôt, ce qui manque ; `verifier` redit que la clé du contrôleur se vole avec sa machine |
| `preparer` | la machine concernée | personne : fichiers de la passerelle, du connecteur, du hub et de Mosquitto (0600) |
| `confier-appareils --vers <dossier>` | hors ligne | personne au terminal : sort la seule clé des appareils, sous une phrase neuve, pour le service d'inscription |
| `inviter <zone>` | machine du contrôleur, ou du sous-contrôleur pour son groupe | contrôleur ; parle au service d'inscription (§ 7) |
| `annuler-invitation <4 caractères>` | la même | contrôleur |
| `attribuer <zone> <sous-contrôleur>` | machine du contrôleur | contrôleur : noms que ce sous-contrôleur peut inviter |
| `retenir <zone> <4 caractères>…` | la même | contrôleur, après avoir jugé l'appareil : retient sa clé d'ordres |
| `deposer <document>` | une machine de la zone | personne : le document est déjà signé |

**Demandes et certificats** : `demander` écrit la clé (0600) dans le dossier d'identité de la machine, et la demande dans `a-certifier/`, seul dossier qui voyage. Une passerelle
en reçoit deux, `passerelle-<id>` et `passerelle-<id>+serveur` (§ 2) ; `serveur-de-zone` fait celui du Mosquitto de la zone, au nom `serveur-<zone>`, qui n'est pas un membre.
`certifier` refuse tout le dossier si une seule demande contient autre chose qu'un nom, un groupe ou des adresses, ou si une clé s'y trouve ; il montre l'empreinte de chaque
clé (96 bits), la même que sur la machine. Durée : 2 ans. `installer` ne range un certificat qu'à côté de sa clé, et ne change jamais l'autorité déjà en place. Un téléphone ne passe pas par là :
il lui faut une invitation. *Pas encore prévu* : le renouvellement, sauf celui des liens.

**Liens** (§ 2) : le registre `liens.json` est dans chaque copie de l'organisation, vide dès le départ : absent, il est perdu, et l'outil s'arrête. Il s'écrit dans les deux copies, relu,
**avant** qu'un certificat soit rendu : une panne laisse au pire un numéro inscrit pour rien, jamais un certificat que personne ne saurait révoquer. Si une copie est en retard, l'outil garde
tout ce que l'une ou l'autre sait, et refuse si elles se contredisent. La liste d'un membre déjà révoqué peut se refaire. Révoquer ne ferme rien tout seul : il reste à porter la liste sur
chaque passerelle et à y redémarrer Mosquitto.

- **Renouveler un lien, ou en reprendre un après révocation** : les mêmes commandes. La nouvelle clé se prépare à côté, dans `liens/<lien>/<clé>/` ; l'ancienne sert jusqu'à ce que
  `installer-lien` bascule `liens/<lien>/actuel` d'un seul renommage, clé, certificat et autorité ensemble. Une coupure laisse l'une ou l'autre paire, jamais un mélange, et relancer
  finit. L'ancienne paire est gardée, un certificat plus ancien ne revient pas, et chaque numéro émis reste révocable. Les services lisent leurs certificats au démarrage : les redémarrer.
- Un certificat neuf mais émis **avant** celui en service n'est pas pris, et l'outil le dit : l'horloge de la machine hors ligne retardait sans doute.
- **Une autorité se montre toujours de la même façon**, 96 bits, dans `certifier`, `installer`, `verifier-copie`, `certifier-liens` et `installer-lien` : on la compare de vive voix.
- **`demander-lien --organisation <nom> [--etat]`** : permet de demander un lien avant que le certificat du membre soit revenu, s'il y a exactement un connecteur ou une passerelle
  en attente dans `a-certifier/` (clé locale vérifiée). Si une autorité (`organisation.crt`) est déjà installée, elle fait foi ; un nom différent sort en `78` (`organisation_differente`) sans rien écrire.
  Sans autorité installée, l'organisation n'est pas encore prouvée (`installer` puis `installer-lien` revérifient tout au retour) ; si elle diffère de celle de la passerelle, `demander-lien` et `certifier-liens` préviennent avant d'inscrire le nom au registre (`nom_deja_donne`).
  `--etat` écrit une ligne JSON `{"v":1,"membre":"…","passerelle":"…","empreinte":"…","a_porter":"…","organisation_prouvee":true|false}` (avertissement éventuel sur `stderr`), sorties `0`, `78` (`code : message` sur `stderr`, rien sur `stdout`) ou `130`.
- **L'autorité du serveur** vient par le même voyage que le certificat, et ne se prouve pas elle-même. Pour la propre organisation du membre, elle doit être celle déjà installée sur la
  machine. Pour une autre, `--confiance confiance.json` la juge ; sinon l'outil montre son empreinte et attend « oui » d'une personne au terminal. Au démarrage, passerelle et connecteur
  refusent un lien dont l'autorité n'est pas celle que `confiance.json` donne à l'organisation de la passerelle visée : cette organisation doit donc y figurer.

**Réglages** : le dossier d'une zone contient `confiance.json` et `documents/reglages-<version>.json`, une version par fichier. L'outil part de la dernière version **en vigueur**, en garde
tout ce qu'on ne change pas, et montre la différence avant de signer. Une version qui attend une seconde clé (`seuil`) n'est pas en vigueur ; dépassée par une autre, elle ne
s'accorde plus. L'outil refuse de nommer un administrateur dont le genre de clé n'est pas admis : son accord ne compterait pas. *Pas encore* : zone gérée par plusieurs organisations.

**Droits** : `droits <zone> --avec <zone> --regles <fichier> --voir` écrit le texte exact dans `a-confirmer/`, dit chaque règle en une phrase et montre celles qui attendent un accord.
`--confirmer <empreinte>` signe ce texte et rien d'autre, sans terminal : refus si la version en vigueur a changé ou si la vue a plus d'un jour. `accorder`, au terminal, rend un fichier que
le contrôleur reprend par `--accord`. L'accord d'une règle gardée est recopié ; celui d'une règle retirée est mort, comme à la passerelle (`accord_retire`). L'outil le sait par les versions
signées de `documents/` : s'il en manque, il le dit, car un retrait fait par l'une d'elles lui échapperait. *Pas encore* : zone gérée par plusieurs organisations.

**Signataire révoqué depuis** : `bloquer`, `remplacer`, `droits`, `configuration` et `nommer-successeur` appliquent `confiance.json` et les listes `documents/revocations-*.json`. Une version
dont le signataire est révoqué depuis sert encore de base : sa signature est vérifiée comme les autres, ses blocages comptent (le plus grand numéro), tout ce qui sera signé est montré en
entier, et la même chose se signe de nouveau. Elle n'est jamais dite en vigueur, sauf si la liste garde ce document. Une révocation survenue après `--voir` oblige à le refaire.
Noms des fichiers de `documents/` : `revocations-<…>.json` pour les listes, `vol-<version>.json` pour les vols ; `declarer-vol` écrit les seconds, `revoquer` les premiers.
*Pas encore* : réglages signés par un secours révoqué par une liste, qui arrêtent toujours l'outil.

**Déclarer un vol** : `declarer-vol <zone> <controleur-zone | successeur> [--certificat <fichier.crt>] [--viser-le-secours] [--autre-zone <dossier>]… [--garder <empreinte>]…
[--blocages garder|laisser]` montre tout et écrit le texte dans `a-confirmer/vol-….json`, sans rien signer. Chaque personne le signe ensuite par `accorder` (`--cle`, `--secours`, ou
`--identite` pour le primaire), qui remontre tout. Terminal obligatoire pour les deux. `documents/vol-<version>.json` n'est écrit que lorsqu'une passerelle l'accepte : l'outil rejoue le
dossier dans une passerelle en mémoire, et n'a aucune règle à lui. Sinon, il dit quelle signature manque.

- *Montré* : l'accusé et les zones où il est écarté ; qui prend sa place, ou `PERSONNE` ; si la succession citée n'a été signée que par le principal ; ce qui reste et ce qui tombe de ce
  qu'il a signé, avec l'effet ; ses textes que les passerelles refusent ; les blocages disparus et les suspensions levées, administrateurs en tête, à vérifier un par un.
- *Gardés d'office* : la dernière version **admise** des blocages, les réglages signés par un secours visé, et les retraits laissés par un signataire que personne n'accuse. Si l'un de ces textes
  touche un administrateur ou un successeur, ou écarte un certificat inconnu du dossier, `--blocages` est obligatoire (`choix_requis`) : tous restent, ou tous tombent, sauf ceux que `--garder` nomme. Les droits tombent sauf `--garder` ; l'outil dit quelles règles portent un accord encore bon, que le successeur recopie.
- *Ce qu'une garde peut garder* : un texte cité par son empreinte, selon les règles *Retrait* et *Ouverture* de la partie sur le retour. Pour chaque texte, l'outil
  dit quel certificat l'a signé et si c'est l'accusé. Prouvée par le primaire seul en mode 2, une déclaration garde ce qu'a signé le certificat accusé et, d'un autre certificat, les blocages de la zone
  seulement, qui n'ouvrent rien ; l'outil dit ce qui tomberait.
- *Ce qu'une garde ne fait pas* : elle ne lève ni une révocation par une liste, ni une autre déclaration, et ne prolonge jamais un certificat expiré. Des blocages gardés s'ajoutent à ceux que
  le successeur a déjà signés, sans rien en effacer. Une liste de révocation de l'accusé tombe, sauf `--garder` : relire d'abord qui elle écarte. La table d'une passerelle reste toujours en place : à relire.
- *Retrait qui reste sans être cité* : l'outil le dit (`NON CITÉ`), avec le nom des successeurs sur lesquels il est sans effet et les documents qu'une liste ne garde plus.
- *Blocage d'un juge par un ancien titulaire* : repris par le titulaire dans son premier texte, il devient le sien, et l'administrateur bloqué ne peut plus accuser celui qui l'avait voulu ; il ne
  resterait que deux secours. `bloquer` et `remplacer` refusent donc (`choix_requis`) tant qu'un blocage non cité vise un administrateur ou un successeur : accuser d'abord son auteur, ou
  `--reprendre-les-blocages`. Si le dossier contient un vol du principal qui n'est pas admis, l'outil s'arrête (`vol_non_prouve`).
- *Limite des droits gardés* : cette protection ne couvre pas des droits cités par `--garder`. Si le successeur a signé les siens sans avoir dans son dossier ce texte cité, et que celui-ci porte un mandat plus
  grand, ou le même mandat et une version plus grande, une passerelle qui le reçoit ensuite le met à la place des droits du successeur, qui en signe alors de nouveaux.
- *Ce que l'accordant ne peut pas signer sans le voir* : `accorder` refuse, avant d'ouvrir la clé, une garde (`garde_inconnue`) ou un secours (`secours_inconnu`) absent du dossier, et un certificat accusé
  qui n'y a rien signé (`certificat_introuvable`), sauf s'il est donné par `--certificat`. L'outil dit d'où vient le certificat accusé et sa validité : renouvelé depuis, ce n'est peut-être pas le bon.
- *Limite* : l'outil ne connaît que les documents du dossier. Il donne la date du dernier texte de l'accusé qu'il a vu.

- *Successeur accusé qui avait rendu le rôle* : si la déclaration fait tomber ce retour, `--retour garder|laisser` est obligatoire (`choix_requis`). L'outil dit s'il l'avait signé seul, et qui tiendrait le
  rôle dans chaque cas, ou `PERSONNE`. Garder un retour honnête laisse sa place au principal ; le laisser la retire à un complice qu'un successeur volé aurait nommé.

**Rendre le rôle** : `rendre <zone> --certificat <neuf.crt> [--autre-zone <dossier>]… [--garder <empreinte>]… [--blocages garder|laisser]` montre et prépare `a-confirmer/retour-<début de l'empreinte>.json`, sans rien signer ;
`accorder` remontre tout et signe (`--identite`, `--secours` ou `--cle`, avec `--certificat`). `documents/retour-<version>.json` n'est écrit que lorsqu'une passerelle en mémoire l'accepte.

- *Plusieurs zones* : si le vol visait aussi un secours, `rendre` et `accorder` demandent les mêmes `--autre-zone` que `declarer-vol`. Sans eux, le vol n'est pas admis et l'outil s'arrête
  (`vol_non_prouve`). Les autres commandes lisent un seul dossier : y recopier les réglages de l'autre zone, sous un nom `reglages-….json` libre.
- *Qui signe* : celui qui tient le rôle en entier, seul ; ou deux secours ; ou un administrateur avec un secours ou avec un intérimaire limité.
- *Le certificat rendu* : `controleur-<zone>`, en règle, jamais déclaré volé (`certificat_revoque`), et dont la **clé** n'est celle d'aucun certificat volé, ni d'aucun autre certificat du principal, connu du
  dossier (`cle_deja_volee`). *Limites* : `certifier` ne garde aucune trace des clés certifiées, donc il ne refuse pas une clé déjà certifiée ou volée ; comparer l'empreinte et n'accepter
  que la demande d'une clé qui vient de naître. Et une passerelle ne voit qu'une empreinte de certificat, donc elle ne fait pas ce contrôle. Un certificat volé absent du dossier ne peut pas être comparé : l'outil le dit.
- *Cités d'office* : les blocages et les listes de l'intérim. Si ces blocages touchent un administrateur, un successeur ou la machine du principal, `--blocages` est obligatoire (`choix_requis`). Droits et
  nominations tombent, sauf `--garder`. La table d'une passerelle reste : à relire.
- *Ensuite* : le premier texte du principal rendu a un mandat plus grand que la seconde du retour ; dans cette même seconde, l'outil demande d'attendre (`horloge_en_avance`). La succession en vigueur
  vient du principal volé : la relire et la signer de nouveau.

**Après un vol**, `bloquer`, `remplacer`, `droits` et `configuration` acceptent l'identité du successeur et changent de mandat. Le premier texte prend pour mandat la seconde présente (époque
Unix) : un mandat ne dépasse jamais `emis` (§ 3), donc elle dépasse ce que le voleur a publié avant, à la tolérance près. Les suivants gardent ce mandat. Les horloges ont 120 s de tolérance (§ 3) : si un texte du
voleur connu du dossier est daté plus loin que l'heure présente, l'outil refuse et dit combien attendre (`horloge_en_avance`) ; sinon, il avertit pendant les 120 s qui suivent la déclaration. Un
texte publié après, avant le dépôt de la déclaration, doit être copié dans `documents/` pour être dépassé. `bloquer … --suspendre <machine>` reprend une suspension qu'une version signée avait levée.

**Nommer un successeur** : `nommer-successeur <zone> [--primaire <agent@machine>] [--secondaire <agent@machine>] [--retirer primaire|secondaire] --voir`, puis `--confirmer <empreinte>`
sur la machine du principal. Ce qui n'est pas cité ne change pas ; le relais en cas de panne est recopié et montré, aucune option ne le règle encore. L'outil ne propose aucun nom.
Le document `succession-<version>.json` n'est en vigueur qu'après `accorder`, avec la clé d'un administrateur. Si le réglage `successeur` vaut `principal`, plus personne ne passe après :
le terminal est obligatoire et l'avertissement est dit en entier. Un successeur bloqué, suspendu, écarté par une liste de révocation (`groupes`) ou déclaré volé est refusé, d'après le
dossier seulement. Tant que `seuil` n'est pas à `2`, l'outil dit que la nomination n'est **pas terminée** : ce réglage reste à changer avec un secours. Il rappelle le secours de chacun.

**Bloquer** : `bloquer <zone> <machine>… --voir`, puis `--confirmer <empreinte>`, comme `droits`. Le contrôleur suffit, sans accord. Le document reprend tout le reste (preuves, suspendus) et,
pour chaque machine, le plus grand numéro bloqué de **toutes** les versions signées du dossier. On donne le nom exact, `mobile-g.r2` pour un remplaçant. Si un vol levé avait rendu
son premier nom à la machine, le blocage monte d'un numéro : la levée ne sert plus jamais, et le remplaçant suivant est `.r3`. La machine d'un contrôleur est refusée : son vol se
déclare (§ 9). L'outil ne connaît pas la liste des machines : il demande de vérifier chaque nom. Signer ne bloque rien tant que le document n'est pas déposé dans la zone.

- *À faire dans `deposer`* : un dossier auquel manquent les **dernières** versions ne peut pas le savoir, et signe une version déjà dépassée, que la passerelle ignore. `deposer` devra
  comparer avec la version que la zone tient, et refuser bruyamment. D'ici là, `--confirmer` demande de le vérifier.
- **Tous les documents comptent** : l'outil réunit, comme la passerelle, celui de toute la zone et ceux des groupes, numéros et levées (documents tombés compris pour le choix du plus grand numéro, si la signature et la portée sont valables ; au numéro maximal `9999` déjà levé, la machine est suspendue). Bloquer dans l'un ce que l'autre bloque déjà est permis : le blocage tient alors même si
  l'autre signataire est révoqué. Une série d'un autre groupe illisible ou mal signée est dite, et n'empêche pas de bloquer.
  Lorsqu'un contrôleur bloque un sous-contrôleur (`bloquer <zone> <sous-contrôleur> --voir`), il reprend dans son document les blocages, suspensions et preuves de ce groupe (montrés un par un avant l'accord), sans reprendre ceux d'autres groupes ; si un autre blocage du même groupe arrive ensuite, la même commande le reprend. Lorsqu'un contrôleur bloque une machine dont le blocage vient d'un document de groupe, il reprend aussi la preuve de sa remplaçante. Une preuve recopiée garde sa portée : celle d'un responsable de groupe ne vaut que pour son groupe.

**Un sous-contrôleur bloque et remplace dans son groupe** : `--groupe <sous-contrôleur>` avec `bloquer` et `remplacer`, à `--voir` comme à `--confirmer`, et `--identite` = **son** dossier d'identité. Lui seul signe pour son
groupe ; le contrôleur bloque les mêmes machines sans `--groupe`. Ses fichiers sont `documents/identifiants-<sous-contrôleur>-<version>.json`, avec leur propre suite de versions.

- Son dossier de zone contient des copies : `confiance.json`, les révocations, les réglages, le document `identifiants-<version>.json` du contrôleur, et sa liste `attributions-<sous-contrôleur>-<version>.json`. Le document signé se
  dépose ensuite dans la zone, et se recopie dans le dossier du contrôleur.
- Refus, code de sortie 78 comme partout : `hors_du_groupe` (machine absente de sa liste en vigueur dans ce dossier), `sous_controleur_lui_meme` (lui-même, sous n'importe quel numéro), `sous_controleur_arrete` (bloqué, suspendu, ou
  sous un nom qui n'est plus le sien), `groupe_revoque`, `certificat_revoque`, `identite_absente` (l'identité donnée n'est pas la sienne). Tout est revérifié à `--confirmer`, même si la vue a été modifiée.
- La passerelle ne compte pas sur ces refus : un texte signé sans l'outil n'agit que sur les membres de son groupe. Un sous-contrôleur **volé** se bloque **et** se révoque.
- **Remplacer** y demande la preuve d'un administrateur de toute la zone ou du **responsable de ce groupe** (§ 3), jamais celle d'un autre groupe. Le certificat de la remplaçante se demande avec le groupe
  (`demander agent <nom>.r2 --groupe <sous-contrôleur>`), et `preparer` reçoit `--machine <nom>.r2=<sous-contrôleur>` : l'outil affiche les deux.

**Remplacer** une machine bloquée, ou lever le vol, demande la preuve d'un administrateur ; le contrôleur seul n'y peut rien. Quatre gestes :

1. `remplacer <zone> <machine>… --voir` écrit les textes à autoriser dans `a-confirmer/remplacement-….json`. Avec `--lever`, la machine retrouvée reprend son nom.
2. `accorder <ce fichier> --cle <clé>`, **au terminal**, montre ce que chaque texte autorise, puis le signe et rend `accord-….json`.
3. `remplacer <zone> --accord <fichier> --voir` montre le document complet et son empreinte.
4. `remplacer <zone> --confirmer <empreinte>` signe ce texte-là, comme `bloquer`.

- La remplaçante porte le numéro qui suit le plus grand numéro bloqué, et reprend les droits du nom d'origine : aucun document de droits n'est refait. L'ancienne reste bloquée pour toujours.
- L'outil refuse ce que les passerelles ne suivraient pas : machine non bloquée, déjà remplacée, levée interdite par les réglages, administrateur bloqué ou absent des réglages en vigueur.
- **Le document ne suffit pas à faire entrer la remplaçante** : il lui faut une clé neuve et un certificat à son nouveau nom, signé hors ligne (`demander`, `certifier`, `installer` ; une
  invitation pour un téléphone). L'outil le dit avec le nom exact. Une levée n'en demande pas.
- **Un accord ne sert que pour le numéro bloqué qu'il nomme.** Si la machine est bloquée de nouveau entre-temps, il ne vaut plus rien et il faut en demander un autre.
- **Bloquer l'administrateur qui avait accordé** éteint ses accords chez une passerelle neuve ; celles qui les ont déjà vus les gardent (§ 3). `bloquer --voir` nomme les machines touchées et la
  commande à lancer **après** ce blocage : un autre administrateur signe le même texte, et les deux preuves restent côte à côte.
- Une machine qui a déjà une remplaçante ne se lève plus, même si l'accord de cette remplaçante est mort : une passerelle suivrait l'une, une autre la seconde.
- `accorder` prévient quand le dossier de l'administrateur ne connaît pas le blocage : sa copie est peut-être en retard, mais l'accord servira ensuite sans lui.
- La clé d'un administrateur ne se remplace pas ainsi : le secours en nomme une autre, sous un autre nom.
- Le responsable d'un groupe ne donne son accord que pour les machines de la liste de ce groupe (`hors_du_groupe`), que le contrôleur ou le sous-contrôleur publie ensuite.

**Configurer une passerelle** : `configuration <zone de gestion> <passerelle> --table <fichier> --voir`, puis `--confirmer <empreinte>`, comme `droits`. Le fichier donne l'état voulu en entier :
`{"membres":[…],"coupures":[…],"limites":{…}}` (§ 5). `--liste <revoques.crl>`, avec ou sans `--table`, y ajoute la liste des liens rendue par `revoquer-lien` ; les versions suivantes la recopient.

- L'outil montre **tous** les membres ajoutés, retirés, modifiés, coupés ou rétablis, sans abréger. La première version remplace toute la table du fichier local : il le dit.
- Il refuse une table qui met hors service le connecteur de la zone qui signe, même si une autre zone de gestion restait : le contrôleur de celle-ci peut le faire.
- **Signataire révoqué** : la version en place vaut encore à la passerelle. L'outil montre alors **toute** la table à relire, et accepte de signer de nouveau la même. Il le fait dès qu'**une**
  version du dossier vient d'un signataire révoqué, même remplacée : la suivante a pu recopier un membre du voleur sans le montrer.
- *Limite* : l'outil ne connaît ni les zones de gestion ni l'adresse des voisines, écrites dans le fichier local de la passerelle. Le résultat se lit dans l'alerte `configuration_acceptee`
  ou `configuration_refusee`. Une copie en retard du dossier a la même limite que pour `bloquer`.

**Préparer les services** : `preparer passerelle | connecteur | serveur-de-zone <nom> --dossier <identité> --confiance confiance.json --sortie <dossier neuf>`, avec les adresses et les ports.

- Un dossier par service, `passerelle/`, `connecteur/` ou `mosquitto/`, complet et à donner au compte de ce service : aucun n'a à lire la clé d'un autre. Tout y est en 0600.
- Toujours un dossier neuf, jugé comme le service le jugera avant de prendre son nom : rien n'est écrasé, l'ancien permet de revenir en arrière, et rien n'est démarré. `--final` dit où il vivra.
- **Serveur de zone** : `--machine <nom>[=<groupe>]` pour une machine certifiée hors ligne ; `--machine-invitee <nom>[=<groupe>]`, avec `--port-appareils`, pour un agent invité (§ 5). Un nom n'est que d'un
  côté. Le groupe est celui du certificat, `principal` sans lui ; une machine d'un groupe n'entre qu'une fois sa liste arrivée (`attribuer`, puis `deposer`). **Nommer toutes les machines de la zone.**
- **`--entree <fichier>`**, le même pour `connecteur` et `serveur-de-zone` : une machine bloquée est aussi refusée par le serveur de la zone (§ 5). Sans lui, l'outil prévient.
- **Une passerelle ne connaît au départ que les connecteurs de ses zones de gestion** (`--gestion`). Tout autre membre s'ajoute par `configuration`, signée.
- L'autorité que reconnaît le Mosquitto d'une passerelle vient avec son certificat de service (`membres-ac.crt`). Une liste de révocation (`--liste`) qui n'est pas de cette autorité, ou expirée, est refusée.
- **Téléphones** : `--port-telephones <port>` ajoute leur écoute (§ 5), avec les autorités des appareils de `confiance.json`. Sans elle, aucun n'entre. Elle demande `--inscription`, dont le dossier est
  aussi celui des listes de révocation (`--listes` pour un autre, ou sans téléphones) ; `mosquitto/entree.json` règle le programme `entree` (§ 5). Ce port s'ouvre vers l'extérieur comme
  l'autre, et c'est celui à donner à `preparer inscription --acces`.
- **La passerelle joint son propre serveur par `localhost`**, que `demander passerelle` ajoute toujours à son certificat : beaucoup de routeurs ne renvoient pas vers l'intérieur une connexion
  qui en part. `--hote` en choisit un autre, parmi les noms de ce certificat seulement. *Limite* : sur une même machine, `localhost` ne distingue pas deux passerelles de l'organisation ; il ne protège
  pas d'un programme déjà installé là avec la clé de l'une d'elles.
- **Zone qui a déjà son serveur et son autorité** : `preparer connecteur` prend `--zone-ac`, et `--zone-certificat` avec `--zone-cle` pour la paire présentée à cette zone, au nom du connecteur.
  Cette paire signe aussi les messages remis sur le bus : les hubs de la zone doivent reconnaître son autorité. Sans ces options, tout vient de l'organisation.
- **Service d'inscription** (essais `test_inscription_preparation.py`) : `preparer inscription <passerelle>`, sur la machine de celle-ci, avec `--autorite` (dossier rendu par `confier-appareils`), chaque nom du
  service (`--nom-serveur`), les adresses de la passerelle (`--acces`), l'application admise (`--application <paquet>=<empreinte>`) et les racines de Google (`--racines`). `--inscription` donne le
  même fichier de dépôt à la passerelle et à ce service.
  - La clé des appareils naît sous la phrase de l'organisation, qui ouvre aussi toutes les autres : cette phrase ne se tape **jamais** sur la passerelle. `confier-appareils` tire une phrase pour ce seul
    voyage ; le dossier et le papier se détruisent ensuite.
  - Passerelle volée : révoquer cette autorité par son empreinte, que l'outil a montrée, puis `confier-appareils --rang 2`. Les appareils sont à réinviter (§ 7).
- Les clés y sont copiées : après un renouvellement, préparer un dossier neuf, puis redémarrer le service. *Pas encore* : le hub, écrire les unités (modèles dans `deploy/`), et poser les dossiers à leur place.

**Inviter** (`inscription/inviter.py`, essais `test_inviter.py`) : `inviter <zone> --machine <nom> --serveur https://<hôte>:8443 --dossier <zone> --identite <dossier>`.

- La signature du contrôleur suffit : inviter n'ouvre aucun droit. L'outil dit toujours qui est invité, dans quel groupe, et par qui.
- L'adresse, le code et le QR ne se montrent qu'**après** l'acceptation, au terminal ; l'écran s'efface ensuite. Sans terminal, `--vers <fichier neuf>` est obligatoire : le code n'est jamais écrit dans
  la sortie. Le QR contient le lien du § 7 et rien d'autre ; il demande le module facultatif `segno`, sans lequel tout marche.
- Durée : une heure au départ (`--minutes`, de 5 à 10 080). `--par` : autre adresse du même service, pour un routeur qui ne renvoie pas vers l'intérieur ; elle doit être dans son certificat.
- Le service n'est cru que s'il présente un certificat de l'autorité des appareils épinglée dans `confiance.json`, à ce nom. S'il annonce une autre machine ou une autre autorité, aucun code n'est
  montré. Son texte libre non plus.
- **Note** : `invitations/<4 caractères>.json` (0600), dans le dossier d'identité, écrite avant l'envoi : `K2` et ce qui a été demandé, jamais le code ni `K`. Réponse perdue : elle reste, pour annuler.
- `--genre` : agent qui tient le sous-contrôleur (`claude`, `codex`…), obligatoire hors du groupe `principal` (`controleur_groupe`, § 7).
- L'ajouter ensuite aux membres de la passerelle se fait par `configuration`.

**Retenir sa clé d'ordres** (`inscription/retenir.py`, essais `test_retenir.py`) : `retenir <zone> <4 caractères>… --voir`, puis `--confirmer <empreinte>`. Avant, un téléphone inscrit envoie des
messages, mais aucun ordre n'est accepté de lui (§ 3).

- **Accord** : `--voir` écrit d'abord une demande dans `a-confirmer/cles-….json`. Un administrateur fait `accorder <ce fichier> --cle <clé>`, au terminal : l'outil lui montre la machine et l'empreinte courte, puis, à
  part, le libellé écrit par le contrôleur, qui peut mentir. Puis `retenir <zone> --voir --accord <fichier rendu>`, et `--confirmer`. Une clé sans accord n'entre pas dans le document ; `--oublier` n'attend rien.
- L'outil redemande au service ce que l'appareil a envoyé (§ 7, point 5) et le juge lui-même : témoin, machine, clés, attestation. Il lui faut donc aussi `--application`, `--racines`, et la liste de Google
  (téléchargée, ou `--liste-google`). Témoin faux : **alerte**, avec la commande pour bloquer ce nom ; rien n'est écrit.
- **`--confirmer` se fait par une personne, au terminal** : la clé prouvera ensuite qu'un humain commande. L'outil montre la machine, l'empreinte courte et le propriétaire de chaque clé, puis attend « oui ».
  **L'application montre la même empreinte**, à comparer à l'œil : les 24 premiers chiffres hexadécimaux du SHA-256 de la clé publique (DER, SubjectPublicKeyInfo), par groupes de 4.
- Une clé qui en remplace une autre est montrée à côté de l'ancienne. `--oublier <nom>` en retire une.
- Le document `cles_ordres-<version>.json` (`cles_ordres-<groupe>-<version>.json` pour un sous-contrôleur) reprend toutes les autres clés ; il se dépose comme les autres. Sa signature efface la note : une
  réponse rendue plus tard ne change plus rien. À faire dans les 7 jours qui suivent la fin de l'invitation.
- Un sous-contrôleur dont le service a choisi la machine doit avoir sa liste d'attribution dans `documents/` (`attribuer`, plus bas), sinon `machine_inattendue`.
- Signataire révoqué depuis : toutes les clés sont à relire, comme pour `configuration`. `montrer`, `declarer-vol` et `rendre` comptent aussi ces documents.
- Agent : il est reconnu de la même façon, sans clé à retenir.

**Confier des noms à un sous-contrôleur** (`attribuer.py`, essais `test_attribuer.py`) : `attribuer <zone> <sous-contrôleur> [--telephone <nom>]… [--agent <nom>]… [--retirer <nom>]… --voir`, puis
`--confirmer <empreinte>`, comme `configuration`. Signé par le contrôleur ; le document `attributions-<sous-contrôleur>-<version>.json` se dépose dans la zone et se copie dans le dossier du
sous-contrôleur, qui n'invite que sous ces noms (§ 7).

- Un nom n'est que dans une liste : pour changer de groupe, le retirer de la première et déposer, puis l'ajouter à la seconde. La machine d'un contrôleur n'est dans aucune.
- Retirer un nom fait refuser ses messages et ses ordres, sans le bloquer. *Pas encore* : zone gérée par plusieurs organisations.

**Vérifier** : `verifier <dossier>… [--jours 60] [--copie <dossier>]`, sur tout dossier écrit par l'outil. Il lit seulement, sans réseau, et ne montre aucune clé.

- Code de sortie, pour une surveillance : 0 rien, 1 à prévoir, 3 à corriger maintenant, 78 commande impossible, 2 commande mal tapée. Un dossier absent, ou sans rien de reconnu, est « à corriger ».
- **Dates** : certificats et liens 60 jours avant la fin ; autorités un an avant, celles de `confiance.json` comprises, car elles se changent partout à la fois ; liste de révocation un dixième
  de sa vie avant, un an au plus. Une clé d'avant un renouvellement, gardée à côté, ne compte plus.
- **Rangement** : clé lisible par d'autres comptes (à prévoir seulement si une phrase la ferme), fichier ou dossier modifiable par un autre compte, clé qui n'est pas celle de son certificat.
- **Service préparé avant un renouvellement** : dit quand l'identité et le dossier préparé sont donnés ensemble.
- **Versions signées** : dit celles qui manquent au milieu. *Limite* : il ne sait pas qu'une version plus récente existe ailleurs ; `--copie` montre ce qui diffère entre deux copies.
- **Administrateurs** : « à prévoir » si la dernière version des réglages d'une zone n'en compte aucun pour toute la zone. Il en faut un pour remplacer une machine bloquée et
  lever un vol. Clé d'administrateur donnée sans dossier de zone avec ses réglages : simple rappel, car un vol se déclare avec les deux.
- **Blocages d'un groupe** : sur un dossier de zone, « À CORRIGER » (code 3) si un signataire de groupe est révoqué et qu'un blocage de son document n'est repris nulle part (ni document du contrôleur, ni `--garder`), avec la commande `bloquer <zone> <nom_d_origine> --voir` ; « À PRÉVOIR » (code 1) si le sous-contrôleur est bloqué mais pas encore révoqué et qu'un blocage ou une suspension du groupe n'est pas encore repris, avec `bloquer <zone> <sous-contrôleur> --voir`.
- Il ne juge pas si le service en marche a relu ses fichiers ; les signatures et droits complets sont dans `montrer`.

**Montrer** : `montrer <dossier de zone> [--zone z] [--autre-zone <dossier>]…`. Il lit seulement, partout, sans réseau, sans clé ni terminal, et juge le dossier comme le ferait une passerelle neuve.

- Par zone : qui tient le rôle et pourquoi, successeurs, administrateurs (et ceux qui ne comptent pas), réglages, droits ouverts et droits sans accord valable, machines bloquées ou suspendues.
- Pour tout le dossier : listes de révocation, configurations, signataires qui expirent d'ici 60 jours, et chaque document qui ne compte pas avec sa raison : illisible, refusé, ou admis à sa date puis
  tombé. Aucun n'arrête la lecture. Code de sortie : 0, ou 1 s'il y en a un.
- *Limites*, la première dite en tête et à la fin : il ne connaît que ce dossier, une version plus récente peut exister ailleurs. Un relais en cours pour une panne ne s'écrit pas dans un dossier : il
  ne s'y voit pas. Un secours déclaré volé par une autre zone ne se voit qu'avec `--autre-zone`.
- **Groupe** : `montrer <dossier de zone> --zone <zone> --groupe <sous-contrôleur> [--etat]`. Lecture seule, sans clé ni terminal.
  Affiche l'état du sous-contrôleur (`en_service`, `bloque`, `suspendu` ou `groupe_revoque` — bloquer ou suspendre le sous-contrôleur ne bloque pas ses membres),
  les membres de sa liste d'attribution en vigueur triés par nom (avec leur nom en vigueur après remplacement, ou « aucun membre »), et pour chaque règle visant le groupe
  ce qui en reste réellement après jugement par `droits._obstacle` (« SANS EFFET : le sous-contrôleur n'a pas ce droit », « SANS ACCORD VALABLE, donc fermé », ou mention explicite lorsqu'elle ne vaut que pour une partie du groupe sans l'étendre à tout le type).
  Tant que le réglage 25 n'existe pas, `montrer` et `montrer --groupe` disent que la séparation des groupes dans la zone n'est pas encore disponible :
  les agents d'une même zone peuvent s'écrire directement, quel que soit leur groupe.
  Un groupe révoqué a `droits` vide. En cas de doute sur un droit, la commande annonce moins, jamais plus.
  - `--etat` : une seule ligne de JSON sans date, déterministe :
    `{"v":1,"zone":"…","organisation":"…","groupe":"…","souscontroleur":{"nom":"…","etat":"…","nom_en_vigueur":"…|null"},"membres":[{"nom":"…","genre":"agent|telephone","etat":"…","nom_en_vigueur":"…|null"}],"droits":[{"avec":"…","sens":"sortie|entree","role":"auteur|destinataire","regle":{…},"permis":[{"types":[…],"sujets":[…],"destinataires":[…],"donnees":true,"ordres":false}]}],"separation_des_groupes":{"reglage":25,"disponible":false},"documents_refuses":0}`.
  - Codes de sortie : `0` (tout compte), `1` (un document du dossier ne compte pas, le reste est montré), `78` (`code : message` sur la sortie d'erreur, rien sur la sortie standard même avec `--etat`).
  - Refus : `champ_invalide` (`--groupe` sans `--zone`, nom invalide), `groupe_invalide` (`--groupe principal`), `groupe_inconnu` (aucune attribution en vigueur pour ce nom), `zone_inconnue`.

**Sorties pour un programme (`--etat`, contrat 1)** : une interface (menu « Administration de zone ») lit ces sorties sans jamais analyser le texte français, qui ne change pas.

- `contrat [--etat]` : `{"v":1,"contrat":1,"commandes":[…]}`, liste triée des commandes de `admin`. Un programme refuse un contrat qu'il ne connaît pas.
- `montrer <dossier> [--zone z] --etat` (sans `--groupe`) : `{"v":1,"contrat":1,"limite":…,"date":…,"zones":[{"zone","organisation","controle","successeurs","administrateurs","reglages","groupes","droits","bloques","suspendus","separation_des_groupes"}],"zones_sans_document":[…],"revocations":[…],"revoques_confiance":[…],"configurations":[…],"expirations":[…],"documents_refuses":[{"fichier","raison","code","message"}],"brouillons":[…],"avertissements":[…]}`.
  Chaque brouillon de `a-confirmer/` : `{"fichier","genre":"vue|demande|accord|vol|retour|inconnu","empreinte","emis","peremption","perime","etat":"valide|perime|illisible","texte","avertissements"}` ; une vue périme 24 h après son émission, comme pour `--confirmer`. Un brouillon illisible est dit, jamais fatal. Codes : `0`, ou `1` si un document ne compte pas. `--groupe … --etat` garde son format.
- `verifier <dossier>… --etat` : `{"v":1,"contrat":1,"code":0|1|3,"date":…,"constats":[{"niveau":"rappel|bientot|grave","libelle","chemin","texte"}]}`. Le chemin est relatif au dossier donné ; celui d'une clé (`.cle`, `.key`, ou fichier contenant un bloc `PRIVATE KEY`) est remplacé par `null` et n'apparaît nulle part. Codes inchangés : `0`, `1`, `3`.
- `droits`, `bloquer`, `remplacer`, `configuration`, `attribuer`, `nommer-successeur`, `retenir` avec `--voir --etat` : écrivent le même brouillon que `--voir`, puis `{"v":1,"contrat":1,"commande","genre":"brouillon|demande|information","fichier":"a-confirmer/…"|null,"empreinte":"<sha256>"|null,"differences":[…],"avertissements":[…],"peremption":…|null,"accord_requis":bool,"demande_accord":"a-confirmer/…"|null}`. `brouillon` : `empreinte` est celle à donner à `--confirmer`. `demande` : il faut d'abord `accorder` ce fichier ; rien n'est à confirmer.
- Sortie standard : cette seule ligne. Erreur : `78`, `code : message` en une ligne sur la sortie d'erreur, rien sur la sortie standard. `--etat` avec `--confirmer` : refus `champ_invalide`, rien n'est lu ni signé.
- Aucun chemin de clé, aucun bloc `PRIVATE KEY`, aucune phrase ; les chemins donnés à `--identite` et `--secours` sont masqués, même dans une erreur. Le texte venu d'un fichier est échappé (`\n`, guillemets en JSON ; caractère de commande ou invisible montré échappé) : il ne commande jamais un terminal.

**Révoquer** : `revoquer <certificat ou empreinte>… [--groupe m]… --dossier <zone> --secours <dossier> [--autre-zone <dossier>]… [--garder <empreinte>]… [--laisser-tomber <empreinte ou groupe>]… [--un-seul]`,
au poste d'un secours, terminal et phrase obligatoires. Il écrit `documents/revocations-<cn du secours>-<version>.json`, valable pour toute l'organisation.

- Avant le « oui », une passerelle en mémoire juge la liste : il montre qui est révoqué, ce qui ne l'est pas encore (un secours, tant qu'un seul autre le demande) et chaque document qui tombe, en
  signalant ceux qui portent des blocages. Avant le « oui », si la révocation fait tomber un blocage, une suspension ou une preuve de remplacement non repris (par exemple ceux d'un sous-contrôleur ou `--groupe`, hors documents déjà repris ou `--garder`), il nomme chaque machine qui se rouvrirait ou chaque remplaçante en règle qui serait coupée et donne la commande exacte (`bloquer <zone> <machine…> --voir` ou `bloquer <zone> <sous-contrôleur> --voir` pour un groupe, ou `--garder <empreinte>` / signature avec le nouveau contrôleur si le contrôleur tombe), sans jamais refuser la révocation. Rien n'est gardé d'office : `--garder` cite un document honnête, un par un (ou une version antérieure présente et valable de la même série qui tombe, tout en montrant ce qui tombe). Il dit que c'est définitif, et de prévenir les personnes avant.
- La liste redit toutes celles de ce secours, et rien ne s'en retire ; elle redit aussi les documents gardés par sa liste précédente, sauf un document d'identifiants d'un groupe déjà admis dans le dossier et remplacé par une version suivante. Pleine, elle est refusée.
- **Signataire révoqué** : les révocations que ses listes portaient seules sont recopiées d'office, chacune avec sa date. S'il est un voleur, `--laisser-tomber` en abandonne une à la fois. Celles d'un
  sous-contrôleur ne sont recopiées que si le certificat visé est dans le dossier et bien écarté aujourd'hui, car celles d'un secours ont plus de force ; les autres sont montrées. Celle d'un
  contrôleur contre un secours n'avait aucun effet : elle n'est pas recopiée.
- Une passerelle a deux certificats : il refuse d'en révoquer un seul si l'autre est connu ici, sauf `--un-seul`. Un secours ne se révoque pas lui-même. Contrôleur volé : `declarer-vol`.
- **`--garder` ne vaut qu'au moment où le document tombe.** Ensuite, il répond « document_inconnu : … n'est pas l'empreinte d'un document que cette liste ferait tomber ». Il faut alors signer de nouveau ce
  document, par quelqu'un qui en a encore le droit, avec la commande de son genre, puis `deposer` : `droits`, `configuration`, `bloquer` (blocages et suspensions), `attribuer`, `nommer-successeur` ou `reglages`.
- *Limites* : il ne juge que les dossiers donnés, et nomme les zones qu'il n'a pas vues. Certificat absent du dossier : seule l'empreinte compte, son effet n'est pas montré. *Pas encore* : la liste d'un
  contrôleur au nom de sa zone, ni `listes_levees`.

**Déposer** : `deposer <document>… [--attendre 30] [--socket <chemin>]`, sur une machine de la zone dont le hub tourne avec un certificat. Il ne signe rien et ne demande ni clé ni terminal.

- Le genre vient du nom du fichier et le contenu doit lui correspondre ; si un seul fichier ne va pas, rien ne part. Le hub publie dans `documents/<cn>` et n'écoute `refus/<cn>` que le temps du
  dépôt, un seul à la fois. Une réponse ne vaut que pour le genre et l'empreinte qu'elle nomme ; un code hors de la liste du contrat s'affiche `code_inconnu`.
- C'est la zone qui juge la version, pas le dossier local. Code 0 : tous acceptés par le connecteur. Code 3 : au moins un refus `document_ancien`, `mandat_depasse` ou `document_contradictoire` ; rien
  n'a changé avec ce document, il faut récupérer la version en place, refaire `--voir` et signer de nouveau. Code 1 : autre refus, ou pas de réponse, et il dit alors « on ne sait pas ». Code 78 : rien n'est parti (fichier refusé, hub absent ou trop ancien).
- *Limites* : accepté veut dire par le connecteur ; la passerelle et les autres zones suivent, sans que la commande le vérifie. Une version dépassée se voit ici, donc après la signature. Tout
  programme du même utilisateur peut déposer : cela ne donne aucun droit, seules les signatures comptent, et le débit du connecteur borne l'abus.

**Relire ce qui ne compte plus** : pour signer la suite, `droits`, `configuration` et `bloquer` (donc `remplacer`) repartent aussi d'un texte admis à sa date dont le signataire est révoqué, ou a rendu le
rôle depuis. `--voir` le dit et montre tout. Un texte qu'aucune passerelle n'aurait admis arrête la commande.

**Hub d'une remplaçante** : son courrier est à `<nom>.r2`. Refaire `preparer serveur-de-zone` avec `--machine <nom>.r2` (et `=<groupe>`) à la place de l'ancien nom ; `remplacer` le rappelle.

**Un document à plusieurs signatures** voyage comme un fichier : le premier signe, l'autre fait `accorder`, n'importe qui fait `deposer`. Il ne contient aucun secret.

**Règles**
- Avant de signer, l'outil montre **ce qui change** par rapport à la version en vigueur, et demande un oui.
- **Un agent peut tenir le contrôleur**, sans terminal. Pour `droits`, `bloquer`, `remplacer`, `configuration` et `attribuer` seulement : `--voir` montre ce qui change et l'empreinte du
  texte exact ; `--confirmer <empreinte>` signe ce texte et rien d'autre, et refuse si la version en vigueur a bougé. Un droit sensible attend toujours l'accord d'un
  administrateur (§ 3).
- **Terminal obligatoire** pour tout ce qui touche une phrase, un secours ou une autorité, et pour `accorder`, `declarer-vol`, `rendre` et `retenir --confirmer`. Ce contrôle évite une erreur, il ne
  prouve pas une présence : un programme peut simuler un terminal. La preuve est la phrase sur papier, ou le toucher de la clé matérielle.
- Il recopie accords, blocages et révocations de la version précédente, et refuse d'en perdre un sans qu'on le nomme.
- Avant une révocation, il annonce ce qui tombe avec elle : documents, administrateurs, seuil devenu impossible, second certificat de la passerelle.
- Il juge tout ce qu'il écrit avec les contrôles des services, n'écrase rien, et n'écrit jamais un document à moitié.
- Une copie se relit depuis le support, pas depuis la mémoire de la machine ; seul `verifier-copie`, support débranché puis rebranché, la prouve. FAT32 et exFAT conviennent,
  mais ils n'ont pas de droits par fichier : la phrase y est la seule protection, et l'outil le dit.
- `tmux`, `screen` et `zellij` gardent ce qui s'affiche : l'outil prévient avant de montrer une phrase. Un enregistrement du terminal ne se détecte pas.
- **Rien de ce qui s'affiche ne commande le terminal** : un libellé, un nom affiché ou un argument qui contient un caractère de commande, invisible, ou qui change le sens de lecture est refusé dès la lecture
  (`champ_invalide`) ; le reste, comme le nom d'une autorité, est montré échappé.
- Une phrase se tape au terminal ; jamais en argument, en variable, dans un tube ou au journal.
- Noms neutres à suffixe aléatoire proposés ; aucun nom d'hôte ni d'utilisateur repris de la machine.

**Phrase** : tirée par l'outil, jamais choisie (§ 13). Huit mots de deux syllabes, consonne puis voyelle (13 × 5 × 13 × 5 = 4 225 mots, soit 96 bits en tout) : aucune liste à fournir,
aucun accent. Ni c, q, z, g, h, w, x, y, qui se confondent à l'oreille ou à l'écriture ; tapées, c et q valent k, z vaut s, g vaut j, y vaut i. Majuscules, accents, espaces et
tirets ne comptent pas ; un refus dit le numéro du mot, jamais le mot. Les mots s'affichent numérotés, une fois, puis se redemandent. Clé chiffrée en AES-256-GCM, dérivée par scrypt ; paramètres dans le
fichier, avec plancher et plafond.

**Clé matérielle** : l'outil passe par un programme du système qui parle PKCS#11 ; le code se tape dans ce programme, l'outil ne le voit pas. *À vérifier sur une vraie clé* : quel
programme, sous Linux et sous Mac, et la lecture de l'attestation. Jusque-là, `cle_materielle` répond « pas encore codé ». Déconseillée pour l'autorité de l'organisation : une clé
créée dedans ne se copie pas, donc la perdre oblige à tout recommencer.

**Première zone, sans téléphone** : `creer-organisation` ; `demander`, `certifier`, `installer` pour le contrôleur, le connecteur, la passerelle et les secours ; `creer-cle` pour
l'administrateur ; `reglages` ; `droits` ; `preparer` sur chaque machine ; `verifier`.
Avec des téléphones, ensuite : `confier-appareils` hors ligne ; `preparer inscription`, et `preparer passerelle` avec `--port-telephones` et `--inscription` ; puis, pour chacun, `inviter`,
`configuration` et `retenir`. Une commande `nouvelle-zone` enchaîne ces étapes et reprend là où elle s'est arrêtée ; elle regroupe
les demandes, pour un seul voyage hors ligne.

**Ordre de codage** : autorités et certificats ; phrase ; documents et accords ; `preparer` ; `nouvelle-zone` ; clé matérielle ; invitations par QR.
