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

action="${1:-e2}"
case "$action" in
  nettoyer)
    nettoyer
    printf 'Ressources Docker du projet %s supprimées.\n' "$PROJET"
    exit 0
    ;;
  e1)
    script_py="$ICI/scenarios_e1.py"
    ;;
  e2)
    script_py="$ICI/scenarios_e2.py"
    ;;
  *)
    printf 'Usage : %s [e1|e2|nettoyer]\n' "$0" >&2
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

printf 'Exécution des scénarios (%s)...\n' "$action"
if ! nice -n 10 python3 "$script_py"; then
  echec=1
  exit 1
fi
