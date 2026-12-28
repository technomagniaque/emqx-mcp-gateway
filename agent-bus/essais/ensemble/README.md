# Essai d'ensemble en Docker (`ensemble`)

Prouve que deux organisations fictives (`organisation-a` / `zone-a` et `organisation-b` / `zone-b`) se parlent à travers une vraie passerelle (`passerelle-1`), mises en place avec les vraies commandes `mqtt-agent-bus admin`, sur des réseaux internes Docker en double pile IPv4 + IPv6 sans aucun port publié sur l'hôte.

## Prérequis

- Docker et Docker Compose (image de base `agentbus-passerelle-essais:1` présente en local).
- Limité à 4 processeurs (`--cpus`) et `nice`.

## Lancer

```sh
./lancer.sh        # construit, met en place via admin, exécute E1, nettoie
./lancer.sh nettoyer
```

Compatible `bash` et `zsh`. En cas d'échec, les journaux de tous les conteneurs `ensemble-*` sont conservés dans `journaux-echec-<horodatage>/` avant arrêt et nettoyage des volumes jetables.

## Étapes

- **E1** : montage Docker Compose (`mosquitto`, `passerelle`, `connecteur`, `hub` avec deux agents MCP par zone), mise en place par `admin` avec phrases jetables sur pseudo-terminal, dépôt des réglages/table/droits, scénario 1 (sans droit signé) et scénario 2 (droit d'un seul côté puis accord des deux côtés).
