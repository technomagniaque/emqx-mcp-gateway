# Essai d'ensemble en Docker (`ensemble`)

Prouve que deux organisations fictives (`organisation-a` / `zone-a` et `organisation-b` / `zone-b`) se parlent à travers une vraie passerelle (`passerelle-1`), mises en place avec les vraies commandes `mqtt-agent-bus admin`, sur des réseaux internes Docker en double pile IPv4 + IPv6 sans aucun port publié sur l'hôte.

## Prérequis

- Docker et Docker Compose (image de base `agentbus-passerelle-essais:1` présente en local).
- Limité à 4 processeurs (`--cpus`) et `nice`.

## Lancer

```sh
./lancer.sh        # lance tous les scénarios (1 à 10) et la série IPv6 seul, puis nettoie
./lancer.sh e1     # lance uniquement E1 (scénarios 1 et 2)
./lancer.sh e2     # lance E2 (scénarios 1 à 6)
./lancer.sh e3     # lance E3 (scénarios 7 à 10)
./lancer.sh ipv6   # lance la série IPv6 seul
./lancer.sh nettoyer
```

Compatible `bash` et `zsh`. En cas d'échec, les journaux de tous les conteneurs `ensemble-*` sont conservés dans `journaux-echec-<horodatage>/` avant arrêt et nettoyage des volumes jetables.

## Étapes

- **E1** : montage Docker Compose (`mosquitto`, `passerelle`, `connecteur`, `hub` avec deux agents MCP par zone), mise en place par `admin` avec phrases jetables sur pseudo-terminal, dépôt des réglages/table/droits, scénario 1 (sans droit signé) et scénario 2 (droit d'un seul côté puis accord des deux côtés).
- **E2** : sens inverse fermé tant qu'il n'est pas ouvert (scénario 3), retrait d'un droit et mesure du délai de fermeture (scénario 4), blocage et remplacement d'une machine `.r2` avec héritage des droits (scénario 5), arrêt/relance de la passerelle puis du serveur MQTT d'une zone sans perte ni doublon (scénario 6), et `admin deposer` en conditions réelles (scénario 11).
- **E3** : rejeu manuel refusé (scénario 7), usurpation de membre, ACL et zone refusées (scénario 8), arrêt et relance complets avec conservation de l'état et de l'anti-rejeu (scénario 9), vol du contrôleur principal via `declarer-vol` puis retour via `rendre` (scénario 10), et série sur réseaux IPv6 uniquement (`compose.ipv6.yml`).
