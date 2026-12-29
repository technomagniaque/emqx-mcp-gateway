"""Sauvegarde à chaud (API SQLite) et restauration avec marqueur ``<base>.reprise_requise``."""
from __future__ import annotations

import argparse
import os
import sqlite3
import time
from pathlib import Path

from mqtt_agent_bus.federation.etat import Etat


def _sauvegarder_sqlite(src: Path, dst: Path) -> None:
    if dst.exists():
        dst.unlink()
    os.close(os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    orig = sqlite3.connect(str(src), timeout=10)
    copie = sqlite3.connect(str(dst))
    try:
        orig.backup(copie)
    finally:
        copie.close()
        orig.close()


def _supprimer_reste(base: Path) -> None:
    for suf in ("", "-wal", "-shm"):
        p = Path(f"{base}{suf}")
        if p.exists():
            p.unlink()


def _cmd_sauvegarder(args: argparse.Namespace) -> int:
    src = Path(args.base)
    dst = Path(args.vers)
    if args.type == "etat":
        if dst.exists():
            dst.unlink()
        e = Etat(src)
        try:
            e.sauvegarder(dst)
        finally:
            e.fermer()
    else:
        _sauvegarder_sqlite(src, dst)
        docs = Path(f"{src}.documents")
        if docs.exists():
            docs_bak = Path(f"{dst}.documents")
            if docs_bak.exists():
                docs_bak.unlink()
            e = Etat(docs)
            try:
                e.sauvegarder(docs_bak)
            finally:
                e.fermer()
    print(str(dst))
    return 0


def _cmd_restaurer(args: argparse.Namespace) -> int:
    base = Path(args.base)
    bak = Path(args.depuis)
    _supprimer_reste(base)
    _sauvegarder_sqlite(bak, base)

    docs = Path(f"{base}.documents")
    docs_bak = Path(f"{bak}.documents")
    if docs_bak.exists():
        _supprimer_reste(docs)
        _sauvegarder_sqlite(docs_bak, docs)

    marqueur = Path(f"{base}.reprise_requise")
    # Assure un mtime strictement postérieur au dernier dépôt antérieur à la restauration
    time.sleep(0.05)
    marqueur.write_text("", encoding="utf-8")
    os.chmod(marqueur, 0o600)
    print(str(marqueur))
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="action", required=True)

    for act, arg_extra in (("sauvegarder", "--vers"), ("restaurer", "--depuis")):
        s = sub.add_parser(act)
        s.add_argument("--base", required=True)
        s.add_argument(arg_extra, required=True)
        if act == "sauvegarder":
            s.add_argument("--type", choices=("etat", "inscription"), default="etat")

    args = p.parse_args()
    if args.action == "sauvegarder":
        return _cmd_sauvegarder(args)
    return _cmd_restaurer(args)


if __name__ == "__main__":
    raise SystemExit(main())
