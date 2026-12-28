#!/usr/bin/env bash
# Amorce compatible bash et zsh (Linux et macOS) ; toute la logique vit en Python.
set -eu

if [ -n "${BASH_VERSION:-}" ]; then
  eval 'SCRIPT_PATH="${BASH_SOURCE[0]}"'
elif [ -n "${ZSH_VERSION:-}" ]; then
  eval 'SCRIPT_PATH="${(%):-%x}"'
else
  printf '%s\n' "Ce script demande bash ou zsh." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd -P)"
AGENT_BUS_DIR="$(cd "$SCRIPT_DIR/.." && pwd -P)"

PYTHON_BIN=""
for candidat in python3 python; do
  if command -v "$candidat" >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v "$candidat")"
    break
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  printf '%s\n' "Erreur : python3 introuvable (Python 3.10 ou plus requis)." >&2
  exit 1
fi

"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || {
  printf '%s\n' "Erreur : Python 3.10 ou plus est requis." >&2
  exit 1
}

if [ -n "${PYTHONPATH:-}" ]; then
  PYTHONPATH="$AGENT_BUS_DIR:$AGENT_BUS_DIR/src:$PYTHONPATH"
else
  PYTHONPATH="$AGENT_BUS_DIR:$AGENT_BUS_DIR/src"
fi
export PYTHONPATH

exec "$PYTHON_BIN" -m installateur "$@"
