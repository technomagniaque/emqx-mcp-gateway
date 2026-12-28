"""Signe les droits d'une zone avec une autre via ``admin droits`` et ``admin accorder``."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from pty_admin import admin_sans_tty, lancer_admin

ADM = Path("/volumes/admin/travail")
EMPREINTE_RE = re.compile(r"--confirmer\s+([0-9a-f]{64})")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("zone", choices=("zone-a", "zone-b"))
    p.add_argument("avec", choices=("zone-a", "zone-b"))
    args = p.parse_args()

    suf = args.zone[-1]
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    regles = ADM / f"regles-{suf}-{args.avec}.json"
    regle = {
        "types": ["agent"],
        "auteurs": ["*"],
        "groupes": ["*"],
        "donnees": True,
        "ordres": False,
        "sujets": ["questions/*"],
        "signataires_ordres": [],
        "destinataires": ["*"],
    }
    regles.write_text(json.dumps({"sortie": [regle], "entree": [regle]}), encoding="utf-8")

    dossier_zone = ADM / f"zone-{suf}"
    code, out, err = admin_sans_tty([
        "droits", args.zone, "--avec", args.avec,
        "--dossier", str(dossier_zone), "--regles", str(regles), "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"droits --voir initial (code={code}) :\n{out}\n{err}")

    vue = dossier_zone / "a-confirmer" / f"droits-{args.avec}.json"
    cle_adm = ADM / f"adm-{suf}" / f"administrateur-admin-{suf}.cle"
    code, out2, _ = lancer_admin(
        ["accorder", str(vue), "--cle", str(cle_adm), "--dossier", str(dossier_zone)],
        phrases={"clé": phrases[f"admin-{suf}"]},
    )
    if code != 0:
        raise RuntimeError(f"accorder droits (code={code}) :\n{out2}")

    accord = sorted((dossier_zone / "a-confirmer").glob("accord-*.json"))[-1]
    code, out, err = admin_sans_tty([
        "droits", args.zone, "--avec", args.avec,
        "--dossier", str(dossier_zone), "--regles", str(regles),
        "--accord", str(accord), "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"droits --voir --accord (code={code}) :\n{out}\n{err}")

    m = EMPREINTE_RE.search(out)
    if not m:
        raise RuntimeError(f"empreinte introuvable :\n{out}")

    code, out, err = admin_sans_tty([
        "droits", args.zone, "--avec", args.avec,
        "--dossier", str(dossier_zone), "--confirmer", m.group(1),
        "--identite", str(ADM / "id" / f"controleur-{suf}"),
    ])
    if code != 0:
        raise RuntimeError(f"droits --confirmer (code={code}) :\n{out}\n{err}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
