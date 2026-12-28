# Essai d'ensemble en Docker (`ensemble`)

Prouve que deux organisations fictives (`organisation-a` / `zone-a` et `organisation-b` / `zone-b`) se parlent à travers une vraie passerelle (`passerelle-1`), mises en place avec les vraies commandes `mqtt-agent-bus admin`, sur des réseaux internes Docker en double pile IPv4 + IPv6 sans aucun port publié sur l'hôte.

## Prérequis

- Docker et Docker Compose (image de base `agentbus-passerelle-essais:1` présente en local).
- Limité à 4 processeurs (`--cpus`) et `nice`.

## Lancer

```sh
./lancer.sh        # lance E2 (couvre les scénarios 1 à 6) puis nettoie
./lancer.sh e1     # lance uniquement E1 (scénarios 1 et 2)
./lancer.sh e2     # lance E2 (scénarios 1 à 6)
./lancer.sh nettoyer
```

Compatible `bash` et `zsh`. En cas d'échec, les journaux de tous les conteneurs `ensemble-*` sont conservés dans `journaux-echec-<horodatage>/` avant arrêt et nettoyage des volumes jetables.

## Étapes

- **E1** : montage Docker Compose (`mosquitto`, `passerelle`, `connecteur`, `hub` avec deux agents MCP par zone), mise en place par `admin` avec phrases jetables sur pseudo-terminal, dépôt des réglages/table/droits, scénario 1 (sans droit signé) et scénario 2 (droit d'un seul côté puis accord des deux côtés).
- **E2** : sens inverse fermé tant qu'il n'est pas ouvert (scénario 3), retrait d'un droit et mesure du délai de fermeture (scénario 4), blocage et remplacement d'une machine `.r2` avec héritage des droits (scénario 5), arrêt/relance de la passerelle puis du serveur MQTT d'une zone sans perte ni doublon (scénario 6).
