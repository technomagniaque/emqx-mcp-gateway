"""Point d'entrée de l'installateur : python3 -m installateur."""
from __future__ import annotations

import argparse
import sys

from .detection import ErreurParcours


def construire_parseur() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="installateur", description="Installateur guidé de mqtt-agent-bus.")
    p.add_argument("--verifier-amorce", action="store_true", help="vérifie uniquement que l'amorce shell lance Python")
    return p


def main(argv: list[str] | None = None) -> int:
    args = construire_parseur().parse_args(argv)
    if args.verifier_amorce:
        return 0
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ErreurParcours as exc:
        print(f"Refus : {exc.message}", file=sys.stderr)
        sys.exit(78)
