"""Signe et dépose une version de ``droits`` pour une zone via les vraies commandes ``admin``."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from pty_admin import admin_sans_tty, lancer_admin

ADM = Path("/volumes/admin/travail")
EMPREINTE_RE = re.compile(r"--confirmer\s+([0-9a-f]{64})")


def _regle(sujet: str, auteurs: list[str], destinataires: list[str], types: list[str], ordres: bool) -> dict[str, object]:
    return {
        "types": types,
        "auteurs": auteurs,
        "groupes": ["*"],
        "donnees": True,
        "ordres": ordres,
        "sujets": [sujet],
        "signataires_ordres": [],
        "destinataires": destinataires,
    }


def _suivant_droits(dossier_zone: Path, avec: str) -> int:
    motif = re.compile(rf"droits-{re.escape(avec)}-([1-9]\d*)\.json")
    versions = [int(m[1]) for p in (dossier_zone / "documents").glob("droits-*.json") if (m := motif.fullmatch(p.name))]
    return max(versions, default=0) + 1


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("zone", choices=("zone-a", "zone-b"))
    p.add_argument("avec", choices=("zone-a", "zone-b"))
    p.add_argument("--sens", choices=("deux", "sortie", "entree", "aucun"), default="deux")
    p.add_argument("--auteurs", default="*", help="liste séparée par des virgules")
    p.add_argument("--destinataires", default="*", help="liste séparée par des virgules")
    p.add_argument("--sujet", default="questions/*")
    p.add_argument("--types", default="agent", help="liste séparée par des virgules")
    p.add_argument("--ordres", action="store_true")
    args = p.parse_args()

    suf = args.zone[-1]
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    auteurs = [x.strip() for x in args.auteurs.split(",") if x.strip()]
    destinataires = [x.strip() for x in args.destinataires.split(",") if x.strip()]
    types = [x.strip() for x in args.types.split(",") if x.strip()]
    sortie = [_regle(args.sujet, auteurs, destinataires, types, args.ordres)] if args.sens in ("deux", "sortie") else []
    entree = [_regle(args.sujet, auteurs, destinataires, types, args.ordres)] if args.sens in ("deux", "entree") else []

    dossier_zone = ADM / f"zone-{suf}"
    version = _suivant_droits(dossier_zone, args.avec)
    regles = ADM / f"regles-{suf}-{args.avec}-{version}.json"
    regles.write_text(json.dumps({"sortie": sortie, "entree": entree}), encoding="utf-8")

    code, out, err = admin_sans_tty([
        "droits", args.zone, "--avec", args.avec,
        "--dossier", str(dossier_zone), "--regles", str(regles), "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"droits --voir initial (code={code}) :\n{out}\n{err}")

    if "attend l'accord" in out:
        vue = dossier_zone / "a-confirmer" / f"droits-{args.avec}.json"
        cle_adm = ADM / f"adm-{suf}" / f"administrateur-admin-{suf}.cle"
        avant_accords = set((dossier_zone / "a-confirmer").glob("accord-*.json"))
        code, out2, _ = lancer_admin(
            ["accorder", str(vue), "--cle", str(cle_adm), "--dossier", str(dossier_zone)],
            phrases={"clé": phrases[f"admin-{suf}"]},
        )
        if code != 0:
            raise RuntimeError(f"accorder droits (code={code}) :\n{out2}")
        tous_accords = sorted((dossier_zone / "a-confirmer").glob("accord-*.json"))
        nouveaux = sorted(set(tous_accords) - avant_accords) or tous_accords[-1:]
        accords_args = [x for a in nouveaux for x in ("--accord", str(a))]
        code, out, err = admin_sans_tty([
            "droits", args.zone, "--avec", args.avec,
            "--dossier", str(dossier_zone), "--regles", str(regles),
            *accords_args, "--voir",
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
    print(str(dossier_zone / "documents" / f"droits-{args.avec}-{version}.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
