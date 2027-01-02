# Proposition — Séparation de la clé du contrôleur (R36 / R38)

**Statut** : proposition en attente de décision. Aucun changement appliqué au code ni aux droits d'accès.

## 1. Problème constaté

Aujourd'hui, une interface graphique ou un outil exécuté sous le compte utilisateur courant peut appeler `mqtt-agent-bus admin` pour lire l'état d'une zone (`montrer --etat`, `verifier --etat`) et préparer des brouillons (`--voir --etat`).

Or, si la clé privée du contrôleur (`controleur-<zone>.cle`, protégée seulement par `chmod 0600`) appartient au **même compte Unix** :

1. Un programme ou un agent disposant d'un accès shell sous ce compte peut appeler `--confirmer <empreinte> --identite <dossier>` sans intervention humaine (`droits`, `bloquer`, `remplacer`, `configuration`, `attribuer`, et `nommer-successeur` lorsque `successeur=principal`).
2. Exiger un terminal (`isatty`) sur `--confirmer` reste contournable par un pseudo-terminal (`pty`) si la clé est lisible par le même compte.
3. Si le compte non privilégié peut écrire dans `confiance.json` ou `documents/` (en plus de `a-confirmer/`), il peut falsifier la base que l'outil affiche à l'humain avant signature.
4. Cas particulier de `retenir --voir <invitation>` : cette commande signe aujourd'hui une requête HTTP `/v1/invitation/recuperer` avec la clé du contrôleur pour relire l'attestation depuis le service d'inscription.

## 2. Options proposées

| Option | Mécanisme | Avantages | Risques et limites | Retrait / réversibilité |
|---|---|---|---|---|
| **A (recommandée)** : deux comptes Unix + dossier de brouillons séparé (`--brouillons`) | Un compte dédié (ex. `zone-admin`) détient `identite/` (`0700`), la clé `controleur-*.cle` (`0600`), le processus de signes de vie, ainsi que `confiance.json` et `documents/` en lecture seule pour le groupe du compte interface (`0750`/`0640`). Le compte interface n'écrit que dans un dossier de brouillons séparé (`--brouillons <dossier>`). Une personne bascule vers `zone-admin` (mot de passe ou clé matérielle) dans **son** terminal pour lancer `--confirmer` (qui exige aussi un terminal en seconde barrière). | **Frontière OS réelle** : le compte interface ne peut jamais lire la clé ni altérer `confiance.json` / `documents/`. Compatible avec des signes de vie automatiques (clé sans phrase, réglage 16). Aucun service privilégié supplémentaire. | Demande une option `--brouillons` (ou variable de configuration) sur `--voir`, `--confirmer` et `montrer`, et une règle claire sur `retenir --voir <invitation>` (voir § 3). | Réversible : `--brouillons` reste facultatif (repli sur `<dossier>/a-confirmer` en mode mono-compte). |
| **B** : clé du contrôleur chiffrée par phrase (ou clé matérielle) sur le même compte | `controleur-<zone>.cle` est chiffrée dans un coffre `phrase.fermer` (ou stockée sur jeton PKCS#11) et déverrouillée à chaque `--confirmer` au terminal. | Pas de second compte Unix ; aucune modification de la structure des dossiers. | **Incompatible avec les signes de vie automatiques** au redémarrage sans saisie humaine (réglage 16), sauf à séparer la clé de signes de vie de la clé de signature des documents (changement de protocole). Ne protège pas `confiance.json` / `documents/` contre une écriture par le compte interface. | Réversible en déchiffrant ou renouvelant la clé. |
| **C** : démon signataire local dédié (socket Unix + confirmation externe) | Un service sous compte séparé détient la clé et expose une opération de signature confirmée hors bande (polkit / clé matérielle / terminal séparé). | Permet un flux guidé depuis une interface sans bascule de compte manuelle. | Surface d'attaque et complexité nettement plus élevées (IPC, gestion de session, dépendance à polkit/OS). Contraire au principe « aucune signature déclenchée depuis l'interface ». | Coûteux à maintenir et à retirer. |

## 3. Points à trancher si l'option A est retenue

1. **Séparation des brouillons (R38.4)** : ajouter `--brouillons <dossier>` aux commandes `--voir`, `--confirmer` et `montrer` (défaut : `<dossier>/a-confirmer`). Lors de `--confirmer`, l'outil lit `confiance.json` et `documents/` dans `<dossier>` (non modifiable par le compte interface), vérifie que `base` correspond bien à la version en vigueur dans `<dossier>/documents/`, remontre le diff complet calculé depuis `<dossier>`, puis signe et écrit dans `<dossier>/documents/`.
2. **Terminal obligatoire sur `--confirmer` (R38.3)** : seconde barrière contre les erreurs de script sur `droits`, `bloquer`, `remplacer`, `configuration`, `attribuer` et `nommer-successeur`. À noter : le contrat § 15 permettait jusqu'ici qu'un agent tienne le rôle de contrôleur sans terminal pour ces cinq commandes ; activer cette barrière change ce choix (ou doit être activé par réglage / présence d'une option dédiée).
3. **Cas de `retenir --voir <invitation>`** :
   - Voie 1 : `retenir --voir <invitation>` reste dans la famille « personne » (lancée sous `zone-admin` au terminal), tandis que `retenir --voir --accord` et `retenir --voir --oublier` (qui ne lisent que le certificat `.crt`, jamais la clé `.cle`) restent accessibles au compte interface.
   - Voie 2 : introduire un certificat séparé de consultation en lecture seule pour `/v1/invitation/recuperer` (changement de protocole côté service d'inscription).
   - **Recommandation** : voie 1 (aucun changement de protocole, surface minimale).
4. **Détection côté interface (`verifier --etat`)** : tant que la séparation n'est pas en place, l'interface vérifie qu'elle ne dispose pas d'un accès en lecture à `controleur-*.cle` (test d'accès uniquement, sans jamais lire le contenu) avant d'activer le mode administration de zone.
