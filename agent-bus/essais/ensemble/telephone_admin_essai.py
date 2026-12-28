"""Commandes d'administration (téléphone et sous-contrôleur) via les vraies commandes ``admin``."""
from __future__ import annotations

import argparse
import json
import re
import shutil
from pathlib import Path

from pty_admin import admin_sans_tty, lancer_admin

VOL = Path("/volumes")
ADM = VOL / "admin" / "travail"
EMPREINTE_RE = re.compile(r"--confirmer\s+([0-9a-f]{64})")
APP_TEST = "org.exemple.agentbus"
APP_EMPREINTE = "5a" * 32


def _plus_recent(dossier: Path, motif: str, exclu: set[Path] | None = None) -> Path:
    exclu = exclu or set()
    candidats = [p for p in dossier.glob(motif) if p not in exclu]
    if not candidats:
        raise RuntimeError(f"aucun fichier {motif} dans {dossier}")
    return max(candidats, key=lambda p: p.stat().st_mtime_ns)


def _cmd_inviter(a: argparse.Namespace) -> int:
    suf = a.zone[-1]
    vers = Path(a.vers)
    if vers.exists():
        vers.unlink()
    svg = vers.with_name(vers.name + ".svg")
    if svg.exists():
        svg.unlink()
    cmd = [
        "inviter", a.zone,
        "--type", a.type,
        "--serveur", a.serveur,
        "--dossier", str(ADM / a.zone),
        "--identite", str(ADM / "id" / a.identite),
        "--vers", str(vers),
    ]
    if a.machine:
        cmd += ["--machine", a.machine]
    if a.genre:
        cmd += ["--genre", a.genre]
    if a.groupe:
        cmd += ["--groupe", a.groupe]
    if a.proprietaire:
        cmd += ["--proprietaire", a.proprietaire]
    code, out, err = admin_sans_tty(cmd)
    if code != 0:
        raise RuntimeError(f"inviter refusé (code={code}) :\n{out}\n{err}")
    print(str(vers))
    return 0


def _cmd_configurer_telephone(a: argparse.Namespace) -> int:
    suf = a.zone[-1]
    dossier_zone = ADM / a.zone
    table_path = ADM / "table-passerelle-1.json"
    table = json.loads(table_path.read_text(encoding="utf-8"))
    entree_tel = {
        "nom": f"organisation-{suf}/telephone-{a.machine}",
        "zones": [a.zone],
        "groupe": f"organisation-{suf}/{a.groupe or 'principal'}",
        "par": None,
    }
    membres = [m for m in table["membres"] if m["nom"] != entree_tel["nom"]]
    membres.append(entree_tel)
    table["membres"] = membres
    table_path.write_text(json.dumps(table, indent=2), encoding="utf-8")

    avant = set((dossier_zone / "documents").glob("configuration-passerelle-1-*.json"))
    code, out, err = admin_sans_tty([
        "configuration", a.zone, "passerelle-1",
        "--dossier", str(dossier_zone),
        "--table", str(table_path), "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"configuration --voir (code={code}) :\n{out}\n{err}")
    m = EMPREINTE_RE.search(out)
    assert m, f"empreinte introuvable :\n{out}"
    code, out, err = admin_sans_tty([
        "configuration", a.zone, "passerelle-1",
        "--dossier", str(dossier_zone),
        "--confirmer", m.group(1),
        "--identite", str(ADM / "id" / f"controleur-{suf}"),
    ])
    if code != 0:
        raise RuntimeError(f"configuration --confirmer (code={code}) :\n{out}\n{err}")
    print(str(_plus_recent(dossier_zone / "documents", "configuration-passerelle-1-*.json", avant)))
    return 0


def _cmd_retenir_voir(a: argparse.Namespace) -> int:
    suf = a.zone[-1]
    dossier_zone = ADM / a.zone
    ac_dir = dossier_zone / "a-confirmer"
    avant = set(ac_dir.glob("cles-*.json")) if ac_dir.exists() else set()
    code, out, err = admin_sans_tty([
        "retenir", a.zone, a.code4,
        "--dossier", str(dossier_zone),
        "--identite", str(ADM / "id" / f"controleur-{suf}"),
        "--application", f"{APP_TEST}={APP_EMPREINTE}",
        "--racines", str(ADM / "attestation-essai" / "racine.crt"),
        "--liste-google", str(ADM / "liste-google.json"),
        "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"retenir --voir (code={code}) :\n{out}\n{err}")
    print(str(_plus_recent(ac_dir, "cles-*.json", avant)))
    return 0


def _cmd_accorder(a: argparse.Namespace) -> int:
    suf = a.zone[-1]
    dossier_zone = ADM / a.zone
    ac_dir = dossier_zone / "a-confirmer"
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    avant = set(ac_dir.glob("accord-*.json"))
    code, out, _ = lancer_admin([
        "accorder", a.demande,
        "--cle", str(ADM / f"adm-{suf}" / f"administrateur-admin-{suf}.cle"),
        "--dossier", str(dossier_zone),
    ], phrases={"clé": phrases[f"admin-{suf}"]})
    if code != 0:
        raise RuntimeError(f"accorder (code={code}) :\n{out}")
    print(str(_plus_recent(ac_dir, "accord-*.json", avant)))
    return 0


def _cmd_retenir_confirmer(a: argparse.Namespace) -> int:
    suf = a.zone[-1]
    dossier_zone = ADM / a.zone
    code, out, err = admin_sans_tty([
        "retenir", a.zone,
        "--dossier", str(dossier_zone),
        "--identite", str(ADM / "id" / f"controleur-{suf}"),
        "--accord", a.accord,
        "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"retenir --voir --accord (code={code}) :\n{out}\n{err}")
    m = EMPREINTE_RE.search(out)
    assert m, f"empreinte introuvable :\n{out}"
    avant = set((dossier_zone / "documents").glob("cles_ordres-*.json"))
    code, out, _ = lancer_admin([
        "retenir", a.zone,
        "--dossier", str(dossier_zone),
        "--identite", str(ADM / "id" / f"controleur-{suf}"),
        "--confirmer", m.group(1),
    ])
    if code != 0:
        raise RuntimeError(f"retenir --confirmer (code={code}) :\n{out}")
    print(str(_plus_recent(dossier_zone / "documents", "cles_ordres-*.json", avant)))
    return 0


def _cmd_revoquer(a: argparse.Namespace) -> int:
    suf = a.zone[-1]
    dossier_zone = ADM / a.zone
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    avant = set((dossier_zone / "documents").glob("revocations-*.json"))
    code, out, _ = lancer_admin([
        "revoquer", a.cible,
        "--dossier", str(dossier_zone),
        "--secours", str(ADM / "id" / f"secours-{suf}"),
    ], phrases={"clé": phrases[f"secours-{suf}"]})
    if code != 0:
        raise RuntimeError(f"revoquer (code={code}) :\n{out}")
    print(str(_plus_recent(dossier_zone / "documents", "revocations-*.json", avant)))
    return 0


def _cmd_attribuer(a: argparse.Namespace) -> int:
    suf = a.zone[-1]
    dossier_zone = ADM / a.zone
    cmd = [
        "attribuer", a.zone, a.souscontroleur,
        "--dossier", str(dossier_zone),
        "--voir",
    ]
    for t in a.telephone:
        cmd += ["--telephone", t]
    for ag in a.agent:
        cmd += ["--agent", ag]
    code, out, err = admin_sans_tty(cmd)
    if code != 0:
        raise RuntimeError(f"attribuer --voir (code={code}) :\n{out}\n{err}")
    m = EMPREINTE_RE.search(out)
    assert m, f"empreinte introuvable :\n{out}"
    avant = set((dossier_zone / "documents").glob(f"attributions-{a.souscontroleur}-*.json"))
    code, out, err = admin_sans_tty([
        "attribuer", a.zone, a.souscontroleur,
        "--dossier", str(dossier_zone),
        "--confirmer", m.group(1),
        "--identite", str(ADM / "id" / f"controleur-{suf}"),
    ])
    if code != 0:
        raise RuntimeError(f"attribuer --confirmer (code={code}) :\n{out}\n{err}")
    doc = _plus_recent(dossier_zone / "documents", f"attributions-{a.souscontroleur}-*.json", avant)
    shutil.copy2(doc, ADM / "id" / a.souscontroleur / doc.name)
    print(str(doc))
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="action", required=True)

    p_inv = sub.add_parser("inviter")
    p_inv.add_argument("zone")
    p_inv.add_argument("--type", default="telephone")
    p_inv.add_argument("--machine", default="")
    p_inv.add_argument("--identite", default="controleur-a")
    p_inv.add_argument("--serveur", default="https://ensemble-inscription:8443")
    p_inv.add_argument("--genre", default="")
    p_inv.add_argument("--groupe", default="")
    p_inv.add_argument("--proprietaire", default="")
    p_inv.add_argument("--vers", required=True)

    p_cfg = sub.add_parser("configurer-telephone")
    p_cfg.add_argument("zone")
    p_cfg.add_argument("machine")
    p_cfg.add_argument("--groupe", default="principal")

    p_rv = sub.add_parser("retenir-voir")
    p_rv.add_argument("zone")
    p_rv.add_argument("code4")

    p_acc = sub.add_parser("accorder")
    p_acc.add_argument("zone")
    p_acc.add_argument("demande")

    p_rc = sub.add_parser("retenir-confirmer")
    p_rc.add_argument("zone")
    p_rc.add_argument("accord")

    p_rev = sub.add_parser("revoquer")
    p_rev.add_argument("zone")
    p_rev.add_argument("cible")

    p_att = sub.add_parser("attribuer")
    p_att.add_argument("zone")
    p_att.add_argument("souscontroleur")
    p_att.add_argument("--telephone", action="append", default=[])
    p_att.add_argument("--agent", action="append", default=[])

    args = p.parse_args()
    dispatch = {
        "inviter": _cmd_inviter,
        "configurer-telephone": _cmd_configurer_telephone,
        "retenir-voir": _cmd_retenir_voir,
        "accorder": _cmd_accorder,
        "retenir-confirmer": _cmd_retenir_confirmer,
        "revoquer": _cmd_revoquer,
        "attribuer": _cmd_attribuer,
    }
    return dispatch[args.action](args)


if __name__ == "__main__":
    raise SystemExit(main())
