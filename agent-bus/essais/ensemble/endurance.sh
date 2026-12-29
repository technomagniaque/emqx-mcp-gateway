#!/usr/bin/env bash
# Boucle d'endurance de toute la série (une série à la fois, <= 4 processeurs, nice).
set -u

ICI="$(cd -- "$(dirname -- "$0")" && pwd)"
TOURS="${1:-20}"
DEBUT="$(date +%Y%m%d-%H%M%S)"
RAPPORT="$ICI/journaux-endurance-$DEBUT"
mkdir -p "$RAPPORT"
BILAN="$RAPPORT/bilan.tsv"
printf "tour\tdebut_utc\tfin_utc\tetat\tetape_rouge\tduree_s\tjournal\n" > "$BILAN"

arret=0
trap 'arret=1' INT TERM

executer_etape() {
  local tour="$1" etape="$2" log_f="$3"
  local avant apres nouveau
  avant="$(ls -1d "$ICI"/journaux-echec-* 2>/dev/null || true)"
  taskset -c 0-3 nice -n 10 bash "$ICI/lancer.sh" "$etape" >"$log_f" 2>&1
  local rc=$?
  apres="$(ls -1d "$ICI"/journaux-echec-* 2>/dev/null || true)"
  if [ "$rc" -ne 0 ]; then
    nouveau="$(comm -13 <(printf '%s\n' "$avant" | sort) <(printf '%s\n' "$apres" | sort) | tr '\n' ',' | sed 's/,$//')"
    printf '%s|%s' "$rc" "${nouveau:-aucun}"
    return 1
  fi
  return 0
}

passes=0
echecs=0

for tour in $(seq 1 "$TOURS"); do
  if [ "$arret" -ne 0 ]; then
    break
  fi
  t0_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0_s="$(date +%s)"
  etape_rouge="-"
  journal_err="-"
  ok_tour=1

  for etape in tous e4 e5 systemd; do
    log_etape="$RAPPORT/tour-$(printf '%02d' "$tour")-$etape.log"
    if ! err_info="$(executer_etape "$tour" "$etape" "$log_etape")"; then
      etape_rouge="$etape($err_info)"
      journal_err="$log_etape"
      ok_tour=0
      break
    fi
    # Ne garder sur disque que le résumé en cas de succès pour éviter l'encombrement
    grep -E "(=== RÉSUMÉ|PASS|FAIL|PHASE|Sonde HTTPS|Partage)" "$log_etape" > "${log_etape}.resume" || true
    rm -f "$log_etape"
  done

  t1_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1_s="$(date +%s)"
  duree="$((t1_s - t0_s))"

  if [ "$ok_tour" -eq 1 ]; then
    passes=$((passes + 1))
    etat="PASS"
  else
    echecs=$((echecs + 1))
    etat="FAIL"
  fi
  printf "%02d\t%s\t%s\t%s\t%s\t%ss\t%s\n" "$tour" "$t0_iso" "$t1_iso" "$etat" "$etape_rouge" "$duree" "$journal_err" | tee -a "$BILAN"
done

bash "$ICI/lancer.sh" nettoyer >/dev/null 2>&1 || true
printf '\nFIN ENDURANCE (%s) : %d/%d PASS, %d FAIL. Dossier : %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$passes" "$((passes + echecs))" "$echecs" "$RAPPORT"
[ "$echecs" -eq 0 ]
