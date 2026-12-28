"""Blocage et remplacement d'une machine via les vraies commandes ``admin``."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
from pathlib import Path

from mise_en_place import _copier_arbre, _preparer_hub
from pty_admin import admin_sans_tty, lancer_admin

VOL = Path("/volumes")
ADM = VOL / "admin" / "travail"
EMPREINTE_RE = re.compile(r"--confirmer\s+([0-9a-f]{64})")


def _next_version(dossier_zone: Path) -> int:
    motif = re.compile(r"identifiants-([1-9]\d*)\.json")
    versions = [int(m[1]) for p in (dossier_zone / "documents").glob("identifiants-*.json") if (m := motif.fullmatch(p.name))]
    return max(versions, default=0) + 1


def bloquer(zone: str, machine: str) -> str:
    suf = zone[-1]
    dossier_zone = ADM / f"zone-{suf}"
    version = _next_version(dossier_zone)

    code, out, err = admin_sans_tty(["bloquer", zone, machine, "--dossier", str(dossier_zone), "--voir"])
    if code != 0:
        raise RuntimeError(f"bloquer --voir (code={code}) :\n{out}\n{err}")
    m = EMPREINTE_RE.search(out)
    if not m:
        raise RuntimeError(f"empreinte absente dans bloquer --voir :\n{out}")

    code, out, err = admin_sans_tty([
        "bloquer", zone, "--dossier", str(dossier_zone),
        "--confirmer", m.group(1), "--identite", str(ADM / "id" / f"controleur-{suf}"),
    ])
    if code != 0:
        raise RuntimeError(f"bloquer --confirmer (code={code}) :\n{out}\n{err}")
    return str(dossier_zone / "documents" / f"identifiants-{version}.json")


def remplacer(zone: str, machine: str) -> str:
    suf = zone[-1]
    dossier_zone = ADM / f"zone-{suf}"
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    version = _next_version(dossier_zone)

    avant_demandes = set((dossier_zone / "a-confirmer").glob("remplacement-*.json"))
    code, out, err = admin_sans_tty(["remplacer", zone, machine, "--dossier", str(dossier_zone), "--voir"])
    if code != 0:
        raise RuntimeError(f"remplacer demande --voir (code={code}) :\n{out}\n{err}")
    demandes = sorted(set((dossier_zone / "a-confirmer").glob("remplacement-*.json")) - avant_demandes)
    if not demandes:
        demandes = sorted((dossier_zone / "a-confirmer").glob("remplacement-*.json"))
    demande = demandes[-1]

    avant_accords = set((dossier_zone / "a-confirmer").glob("accord-*.json"))
    cle_adm = ADM / f"adm-{suf}" / f"administrateur-admin-{suf}.cle"
    code, out2, _ = lancer_admin(
        ["accorder", str(demande), "--cle", str(cle_adm), "--dossier", str(dossier_zone)],
        phrases={"clé": phrases[f"admin-{suf}"]},
    )
    if code != 0:
        raise RuntimeError(f"accorder remplacement (code={code}) :\n{out2}")
    accords = sorted(set((dossier_zone / "a-confirmer").glob("accord-*.json")) - avant_accords)
    accord = accords[-1] if accords else sorted((dossier_zone / "a-confirmer").glob("accord-*.json"))[-1]

    code, out, err = admin_sans_tty([
        "remplacer", zone, "--dossier", str(dossier_zone),
        "--accord", str(accord), "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"remplacer --accord --voir (code={code}) :\n{out}\n{err}")
    m = EMPREINTE_RE.search(out)
    if not m:
        raise RuntimeError(f"empreinte absente dans remplacer --voir :\n{out}")

    code, out, err = admin_sans_tty([
        "remplacer", zone, "--dossier", str(dossier_zone),
        "--confirmer", m.group(1), "--identite", str(ADM / "id" / f"controleur-{suf}"),
    ])
    if code != 0:
        raise RuntimeError(f"remplacer --confirmer (code={code}) :\n{out}\n{err}")

    # Certifier et préparer le hub remplaçant agent-<machine>.r2
    nouvelle = f"{machine}.r2"
    id_rempl = ADM / "id" / f"agent-{nouvelle}"
    usb = ADM / f"usb-rempl-{nouvelle}"
    usb.mkdir(parents=True, exist_ok=True)
    code, out, err = admin_sans_tty(["demander", "agent", nouvelle, "--dossier", str(id_rempl)])
    if code != 0:
        raise RuntimeError(f"demander agent {nouvelle} (code={code}) :\n{out}\n{err}")
    for f in (id_rempl / "a-certifier").glob("*.demande"):
        shutil.copy2(f, usb / f.name)

    code, out, _ = lancer_admin(
        ["certifier", str(usb), "--autorites", str(ADM / f"org-{suf}-1")],
        phrases={"organisation": phrases[f"org-{suf}"]},
    )
    if code != 0:
        raise RuntimeError(f"certifier {nouvelle} (code={code}) :\n{out}")

    rendu = id_rempl / "rendu"
    rendu.mkdir(parents=True, exist_ok=True)
    for f in usb.glob("*.crt"):
        shutil.copy2(f, rendu / f.name)
    code, out, err = admin_sans_tty(["installer", str(rendu), "--dossier", str(id_rempl)])
    if code != 0:
        raise RuntimeError(f"installer {nouvelle} (code={code}) :\n{out}\n{err}")

    _preparer_hub(
        id_rempl, f"agent-{nouvelle}", nouvelle, f"ensemble-mosquitto-{suf}",
        f"organisation-{suf}/zone-{suf}", f"connecteur-zone-{suf}", VOL / "hub-a2-rempl",
    )
    return str(dossier_zone / "documents" / f"identifiants-{version}.json")


def repreparer_serveur_zone_a() -> str:
    """Refait ``preparer serveur-de-zone`` avec ``poste-a.r2`` à la place de ``poste-a``."""
    prep_r2 = ADM / "prep" / "srv-a-r2"
    if prep_r2.exists():
        shutil.rmtree(prep_r2)
    code, out, err = admin_sans_tty([
        "preparer", "serveur-de-zone", "zone-a",
        "--dossier", str(ADM / "id" / "serveur-a"),
        "--confiance", str(ADM / "zone-a" / "confiance.json"),
        "--sortie", str(prep_r2),
        "--final", "/srv",
        "--port", "8883",
        "--machine", "serveur-a",
        "--machine", "poste-a.r2",
        "--machine", "rejeu-a",
        "--entree", "/partage/documents.json",
    ])
    if code != 0:
        raise RuntimeError(f"preparer serveur-de-zone .r2 (code={code}) :\n{out}\n{err}")
    src = prep_r2 / "mosquitto"
    dst = VOL / "mosquitto-a" / "mosquitto"
    dst.mkdir(parents=True, exist_ok=True)
    for p in src.iterdir():
        if p.is_file():
            tmp = dst / f".{p.name}.tmp"
            shutil.copy2(p, tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dst / p.name)
    return "ok"


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("bloquer", "remplacer", "repreparer-serveur"))
    p.add_argument("zone", choices=("zone-a", "zone-b"))
    p.add_argument("machine", nargs="?", default="poste-a")
    args = p.parse_args()
    if args.action == "repreparer-serveur":
        print(repreparer_serveur_zone_a())
        return 0
    chemin = bloquer(args.zone, args.machine) if args.action == "bloquer" else remplacer(args.zone, args.machine)
    print(chemin)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
