# Analyse — Envoi et réponse d'un agent vers un téléphone de sa propre zone (`feat/zone-propre`)

## 1. Cause du défaut initial

Dans `federation/depots.py`, `Depots.creer()` refusait tout envoi avec `zone == self.zone` (`champ_invalide : <zone> est cette zone : envoyer sans « zone »`).

Ce refus reposait sur l'hypothèse qu'une communication intrazone passe directement par le broker MQTT local. Or :

- un **téléphone** (`telephone-<machine>`) ne se connecte jamais au broker local de sa zone : il n'est relié qu'à une **passerelle** de son organisation (éventuellement une seconde passerelle, déclarée via `par` dans la table des membres) ;
- `tools.py` (`agent_reply`) renseigne automatiquement `zone=zone["zone_origine"]` lorsqu'un agent répond à un message fédéré ;
- le connecteur (`connecteur.py:294`) et la passerelle (`relais.py:283-312`) prévoyaient déjà ce trajet.

En conséquence, un agent ne pouvait ni répondre (`agent_reply`) ni écrire spontanément (`agent_send(..., zone=ma_zone)`) à un téléphone appartenant à sa propre zone.

## 2. Analyse des droits

1. **Dépôt côté hub (`depots.py`)** :
   - `Depots.creer()` fixe toujours `nature = "donnee"`. Un agent ne peut jamais envoyer d'ordre via cet outil (de plus, `enveloppe.verifier()` interdit à tout téléphone de recevoir un ordre : `pas_controleur`).
   - L'enveloppe est signée par le certificat de la machine (`agent-<machine>`).
2. **Connecteur de la zone (`connecteur.py`)** :
   - `_deposer()` vérifie l'enveloppe (`verifier_depot`) et l'attribution active de l'auteur (`attributions.controler_auteur`, donc blocage/suspension/groupe révoqué déjà jugés).
   - Comme le connecteur ne détient pas la table des téléphones de la passerelle, il ne juge pas `autoriser_sortie` lorsque `zone_destination == self.zone` et confie le message à la passerelle.
3. **Passerelle (`relais.py`, `enveloppe.py`, `droits.py`)** :
   - Vérifie d'abord l'existence d'un document de droits internes `(zone, zone)` (`droits_absents` sinon).
   - Vérifie l'enveloppe avec `vers_telephone = self.table.telephone(m) is not None` :
     - si le destinataire **n'est pas** un téléphone inscrit dans la table (ex. un autre agent ou l'auteur lui-même) et que l'auteur n'est pas un téléphone, `enveloppe.verifier()` refuse immédiatement en **`zone_identique`** (refus définitif, non passager) ;
     - si le destinataire **est** un téléphone inscrit (directement ou sur une passerelle voisine `par`), la passerelle contrôle la suspension (`table.exiger_en_service`), l'attribution de l'auteur (`controler_auteur`), situe le téléphone (`_situer`) et applique **`autoriser_interne`** sur `droits(zone, zone).sortie` (type `agent`, auteur, groupes de l'auteur et du téléphone, `@mon-groupe`, sujet, héritage du sous-contrôleur, `donnees=true`).
   - Tout refus d'un téléphone bloqué, suspendu ou hors règle coupe le message avant l'ajout de saut.

## 3. Analyse des boucles

Cinq vecteurs de boucle ont été vérifiés :

| Vecteur potentiel | Garde-fou actif | Résultat |
|---|---|---|
| **1. Rebond passerelle → connecteur** (`agent -> agent` avec `zone == self.zone`) | `enveloppe.verifier()` rejette `zone_identique` avant routage ; de plus `table.suivant()` exclut `deposant.nom` (`connecteur-<zone>`) et tout le `chemin`. | Refus définitif `zone_identique`, `pris` envoyé, avis rendu à l'auteur, 0 renvoi vers le connecteur. |
| **2. Passerelle compromise renvoyant `agent -> agent` au connecteur** | `connecteur._arriver()` appelle `enveloppe.verifier()` avec `vers_telephone=False` (récepteur de type `CONNECTEUR`) : `zone_identique` est de nouveau levé. | Refusé au connecteur, jamais remis sur le bus local. |
| **3. Ping-pong entre passerelles voisines** (téléphone rattaché à `passerelle-2` via `par`) | `table.suivant()` filtre `passes = {deposant.nom, *(s.nom for s in e.chemin)}` ; `enveloppe._verifier_forme()` refuse toute répétition d'un saut dans `chemin` (`boucle_chemin` / `chemin_trop_long`). | Trajet acyclique strict (`connecteur -> passerelle-1 -> passerelle-2 -> telephone`). |
| **4. Rejeu d'enveloppe** | `etat.marquer()` vérifie la clé anti-rejeu avant mise en file. | Un doublon est rejeté en `rejeu` et ne repart jamais. |
| **5. Boucle d'avis de refus** | `relais._transmettre_avis()` ne répond jamais à un avis (`pris=None`, `avis=None`) ; `depots.reponse()` efface le dépôt dès le premier refus définitif (`zone_identique` n'est pas dans `PASSAGERS`). | Un seul avis remis à l'agent, puis arrêt. |

## 4. Limite connue

Si une zone utilise plusieurs passerelles et qu'un téléphone n'est inscrit que sur l'une d'elles sans entrée `par` sur les autres, un message envoyé vers une passerelle qui ne connaît pas ce téléphone sera refusé en `zone_identique` (cohérent avec le contrat de `table.py` : chaque passerelle reliée au connecteur connaît les téléphones de la zone, directement ou par `par`).
