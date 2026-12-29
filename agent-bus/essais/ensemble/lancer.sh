#!/usr/bin/env bash
# Essai d'ensemble de la fédération MQTT en Docker (compatible bash et zsh).
set -eu
if [ -n "${BASH_VERSION:-}" ] || [ -n "${ZSH_VERSION:-}" ]; then
  set -o pipefail
fi

ICI="$(cd -- "$(dirname -- "$0")" && pwd)"
AGENT_BUS="$(cd -- "$ICI/../.." && pwd)"
COMPOSE="$ICI/compose.yml"
PROJET="ensemble"

dc() {
  nice -n 10 docker compose -p "$PROJET" -f "$COMPOSE" "$@"
}

nettoyer() {
  dc --profile outils --profile e2 --profile e2-rempl down -v --remove-orphans >/dev/null 2>&1 || true
}

sauver_journaux() {
  horodatage="$(date +%Y%m%d-%H%M%S)"
  dest="$ICI/journaux-echec-$horodatage"
  mkdir -p "$dest"
  services="$(dc --profile e2 --profile e2-rempl ps -a --services 2>/dev/null || true)"
  for srv in $services; do
    dc --profile e2 --profile e2-rempl logs --no-color "$srv" >"$dest/$srv.log" 2>&1 || true
  done
  printf 'Journaux conservés dans : %s\n' "$dest" >&2
}

action="${1:-tous}"
case "$action" in
  nettoyer)
    nettoyer
    printf 'Ressources Docker du projet %s supprimées.\n' "$PROJET"
    exit 0
    ;;
  e1|e2|e3|e4|e5|ipv6|systemd|tous)
    ;;
  *)
    printf 'Usage : %s [e1|e2|e3|e4|e5|ipv6|systemd|tous|nettoyer]\n' "$0" >&2
    exit 2
    ;;
esac

echec=0
trap '
  if [ "$echec" -ne 0 ]; then
    sauver_journaux
  fi
  nettoyer
' EXIT

nettoyer

printf 'Construction de l'\''image agentbus-ensemble:1 (4 processeurs max)...\n'
if ! nice -n 10 taskset -c 0-3 docker build -t agentbus-ensemble:1 -f "$ICI/Dockerfile" "$AGENT_BUS"; then
  echec=1
  exit 1
fi

demarrer_pile() {
  printf 'Mise en place des organisations, zones, passerelle et liens via admin...\n'
  if ! dc --profile outils run --rm -T admin /app/essais/mise_en_place.py; then
    echec=1
    exit 1
  fi

  printf 'Démarrage des services (IPv4 + IPv6, réseaux internes)...\n'
  if ! dc up -d --wait --wait-timeout 45; then
    echec=1
    exit 1
  fi
}

case "$action" in
  e1)
    demarrer_pile
    printf 'Exécution des scénarios (e1)...\n'
    nice -n 10 python3 "$ICI/scenarios_e1.py" || { echec=1; exit 1; }
    ;;
  e2)
    demarrer_pile
    printf 'Exécution des scénarios (e2)...\n'
    nice -n 10 python3 "$ICI/scenarios_e2.py" || { echec=1; exit 1; }
    ;;
  e3)
    demarrer_pile
    printf 'Exécution des scénarios (e3 : 7 à 10)...\n'
    nice -n 10 python3 "$ICI/scenarios_e3.py" e3 || { echec=1; exit 1; }
    ;;
  e4)
    demarrer_pile
    printf 'Exécution des scénarios (e4 : 12 à 15)...\n'
    nice -n 10 python3 "$ICI/scenarios_e4.py" || { echec=1; exit 1; }
    ;;
  e5)
    demarrer_pile
    printf 'Exécution du scénario 16 (e5 : reprise après restauration)...\n'
    nice -n 10 python3 "$ICI/scenarios_e5.py" || { echec=1; exit 1; }
    ;;
  ipv6)
    printf 'Exécution de la série IPv6 seul...\n'
    nice -n 10 python3 "$ICI/scenarios_e3.py" ipv6 || { echec=1; exit 1; }
    ;;
  systemd)
    printf 'Exécution de l'\''essai systemd réel...\n'
    nice -n 10 taskset -c 0-3 python3 "$ICI/systemd_essai.py" || { echec=1; exit 1; }
    ;;
  tous)
    demarrer_pile
    printf 'Exécution des scénarios (e2 : 1 à 6)...\n'
    nice -n 10 python3 "$ICI/scenarios_e2.py" || { echec=1; exit 1; }
    nettoyer
    demarrer_pile
    printf 'Exécution des scénarios (e3 : 7 à 10 et IPv6 seul)...\n'
    nice -n 10 python3 "$ICI/scenarios_e3.py" tous || { echec=1; exit 1; }
    ;;
esac
