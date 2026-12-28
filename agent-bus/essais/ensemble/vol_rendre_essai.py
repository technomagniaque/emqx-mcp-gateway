"""Scénario 10 : nomination d'un successeur, ``declarer-vol`` du principal, intérim et ``rendre``."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import time
from pathlib import Path

from depot_temp import deposer
from pty_admin import admin_sans_tty, lancer_admin

ADM = Path("/volumes/admin/travail")
EMPREINTE_RE = re.compile(r"--confirmer\s+([0-9a-f]{64})")


def _seconde_suivante() -> None:
    depart = int(time.time())
    while int(time.time()) == depart:
        time.sleep(0.02)


def _signer_droits_avec_identite(identite_dir: Path, regle_sujet: str, *, attendre_refus: bool = False) -> tuple[str, str]:
    dossier_zone = ADM / "zone-a"
    motif = re.compile(r"droits-zone-b-([1-9]\d*)\.json")
    versions = [int(m[1]) for p in (dossier_zone / "documents").glob("droits-*.json") if (m := motif.fullmatch(p.name))]
    version = max(versions, default=0) + 1
    regles = ADM / f"regles-vol-{version}.json"
    regle = {
        "types": ["agent"],
        "auteurs": ["*"],
        "groupes": ["*"],
        "donnees": True,
        "ordres": False,
        "sujets": [regle_sujet],
        "signataires_ordres": [],
        "destinataires": ["*"],
    }
    regles.write_text(json.dumps({"sortie": [regle], "entree": []}), encoding="utf-8")

    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    code, out, err = admin_sans_tty([
        "droits", "zone-a", "--avec", "zone-b",
        "--dossier", str(dossier_zone), "--regles", str(regles), "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"droits --voir (code={code}) :\n{out}\n{err}")

    if "attend l'accord" in out:
        vue = dossier_zone / "a-confirmer" / "droits-zone-b.json"
        cle_adm = ADM / "adm-a" / "administrateur-admin-a.cle"
        avant = set((dossier_zone / "a-confirmer").glob("accord-*.json"))
        code, out2, _ = lancer_admin(
            ["accorder", str(vue), "--cle", str(cle_adm), "--dossier", str(dossier_zone)],
            phrases={"clé": phrases["admin-a"]},
        )
        if code != 0:
            raise RuntimeError(f"accorder droits (code={code}) :\n{out2}")
        tous = sorted((dossier_zone / "a-confirmer").glob("accord-*.json"))
        nouveaux = sorted(set(tous) - avant) or tous[-1:]
        accords_args = [x for a in nouveaux for x in ("--accord", str(a))]
        code, out, err = admin_sans_tty([
            "droits", "zone-a", "--avec", "zone-b",
            "--dossier", str(dossier_zone), "--regles", str(regles), *accords_args, "--voir",
        ])
        if code != 0:
            raise RuntimeError(f"droits --voir --accord (code={code}) :\n{out}\n{err}")

    m = EMPREINTE_RE.search(out)
    if not m:
        raise RuntimeError(f"empreinte introuvable :\n{out}")

    code, out, err = admin_sans_tty([
        "droits", "zone-a", "--avec", "zone-b",
        "--dossier", str(dossier_zone), "--confirmer", m.group(1),
        "--identite", str(identite_dir),
    ])
    if attendre_refus:
        if code == 0:
            raise RuntimeError("droits --confirmer aurait dû être refusé après vol")
        return "", out + err
    if code != 0:
        raise RuntimeError(f"droits --confirmer (code={code}) :\n{out}\n{err}")
    return str(dossier_zone / "documents" / f"droits-zone-b-{version}.json"), out + err


def _signer_droits_voleur() -> Path:
    """Simule un document signé par le contrôleur volé ailleurs (absent de ``documents_gardes``)."""
    copie = ADM / "zone-a-voleur"
    if copie.exists():
        shutil.rmtree(copie)
    shutil.copytree(ADM / "zone-a", copie)
    regles = ADM / "regles-voleur.json"
    regle = {
        "types": ["agent"],
        "auteurs": ["*"],
        "groupes": ["*"],
        "donnees": True,
        "ordres": False,
        "sujets": ["voleur/*"],
        "signataires_ordres": [],
        "destinataires": ["*"],
    }
    regles.write_text(json.dumps({"sortie": [regle], "entree": []}), encoding="utf-8")
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    code, out, err = admin_sans_tty(["droits", "zone-a", "--avec", "zone-b", "--dossier", str(copie), "--regles", str(regles), "--voir"])
    if code != 0:
        raise RuntimeError(f"droits voleur --voir (code={code}) :\n{out}\n{err}")
    if "attend l'accord" in out:
        vue = copie / "a-confirmer" / "droits-zone-b.json"
        cle_adm = ADM / "adm-a" / "administrateur-admin-a.cle"
        avant = set((copie / "a-confirmer").glob("accord-*.json"))
        code, out2, _ = lancer_admin(["accorder", str(vue), "--cle", str(cle_adm), "--dossier", str(copie)],
                                     phrases={"clé": phrases["admin-a"]})
        if code != 0:
            raise RuntimeError(f"accorder voleur (code={code}) :\n{out2}")
        tous = sorted((copie / "a-confirmer").glob("accord-*.json"))
        nouveaux = sorted(set(tous) - avant) or tous[-1:]
        accords_args = [x for a in nouveaux for x in ("--accord", str(a))]
        code, out, err = admin_sans_tty(["droits", "zone-a", "--avec", "zone-b", "--dossier", str(copie), "--regles", str(regles), *accords_args, "--voir"])
        if code != 0:
            raise RuntimeError(f"droits voleur --voir --accord (code={code}) :\n{out}\n{err}")
    m = EMPREINTE_RE.search(out)
    assert m, out
    code, out, err = admin_sans_tty(["droits", "zone-a", "--avec", "zone-b", "--dossier", str(copie), "--confirmer", m.group(1), "--identite", str(ADM / "id" / "controleur-a")])
    if code != 0:
        raise RuntimeError(f"droits voleur --confirmer (code={code}) :\n{out}\n{err}")
    return sorted((copie / "documents").glob("droits-zone-b-*.json"))[-1]


def nommer_et_voler() -> dict[str, object]:
    dossier_zone = ADM / "zone-a"
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))
    cle_adm = ADM / "adm-a" / "administrateur-admin-a.cle"

    # Document signé par controleur-a ailleurs (absent de documents_gardes)
    doc_pre_vol = _signer_droits_voleur()

    # 1. Nommer relais-a comme successeur primaire
    code, out, _ = lancer_admin([
        "nommer-successeur", "zone-a", "--primaire", "claude@relais-a",
        "--dossier", str(dossier_zone), "--voir",
    ])
    if code != 0:
        raise RuntimeError(f"nommer-successeur --voir (code={code}) :\n{out}")
    m = EMPREINTE_RE.search(out)
    if not m:
        raise RuntimeError(f"empreinte absente dans nommer-successeur :\n{out}")
    code, out, err = admin_sans_tty([
        "nommer-successeur", "zone-a", "--dossier", str(dossier_zone),
        "--confirmer", m.group(1), "--identite", str(ADM / "id" / "controleur-a"),
    ])
    if code != 0:
        raise RuntimeError(f"nommer-successeur --confirmer (code={code}) :\n{out}\n{err}")

    succ_doc = dossier_zone / "documents" / "succession-1.json"
    code, out, _ = lancer_admin(
        ["accorder", str(succ_doc), "--dossier", str(dossier_zone), "--cle", str(cle_adm)],
        phrases={"clé": phrases["admin-a"]},
    )
    if code != 0:
        raise RuntimeError(f"accorder succession (code={code}) :\n{out}")
    deposer("zone-a", [("succession", succ_doc)])

    # 2. Déclarer le vol du contrôleur principal
    avant_vols = set((dossier_zone / "a-confirmer").glob("vol-*.json"))
    code, out, _ = lancer_admin([
        "declarer-vol", "zone-a", "controleur-zone-a", "--dossier", str(dossier_zone),
    ])
    if code != 0:
        raise RuntimeError(f"declarer-vol (code={code}) :\n{out}")
    vols = sorted(set((dossier_zone / "a-confirmer").glob("vol-*.json")) - avant_vols)
    vol_vue = vols[-1] if vols else sorted((dossier_zone / "a-confirmer").glob("vol-*.json"))[-1]

    code, out, _ = lancer_admin(
        ["accorder", str(vol_vue), "--dossier", str(dossier_zone), "--cle", str(cle_adm)],
        phrases={"clé": phrases["admin-a"]},
    )
    if code != 0:
        raise RuntimeError(f"accorder declarer-vol (code={code}) :\n{out}")
    vol_doc = dossier_zone / "documents" / "vol-1.json"
    deposer("zone-a", [("vol", vol_doc)])

    # 3. Vérifier refus local (admin) et réseau (connecteur-a) pour l'ancien contrôleur volé
    _, msg_admin = _signer_droits_avec_identite(ADM / "id" / "controleur-a", "interim/*", attendre_refus=True)
    vole_refuse_admin = "certificat_revoque" in msg_admin
    try:
        deposer("zone-a", [("droits", doc_pre_vol)])
    except RuntimeError as exc:
        vole_refuse_reseau = True
        msg_reseau = str(exc)
    else:
        vole_refuse_reseau = False
        msg_reseau = "accepté à tort"

    # 4. Le successeur relais-a signe des droits (sujet interim/*) et les dépose avec succès
    _seconde_suivante()
    doc_relais, _ = _signer_droits_avec_identite(ADM / "id" / "relais-a", "interim/*")
    deposer("zone-a", [("droits", Path(doc_relais))])

    return {
        "vole_refuse_admin": vole_refuse_admin,
        "vole_refuse_reseau": vole_refuse_reseau,
        "msg_reseau": msg_reseau,
        "doc_relais": doc_relais,
    }


def rendre_role() -> dict[str, object]:
    dossier_zone = ADM / "zone-a"
    phrases = json.loads((ADM / "phrases.json").read_text(encoding="utf-8"))

    # 1. Nouveau certificat pour controleur-zone-a
    id_neuf = ADM / "id" / "controleur-a-neuf"
    usb = ADM / "usb-ctrl-neuf"
    usb.mkdir(parents=True, exist_ok=True)
    code, out, err = admin_sans_tty(["demander", "controleur", "zone-a", "--dossier", str(id_neuf)])
    if code != 0:
        raise RuntimeError(f"demander controleur neuf (code={code}) :\n{out}\n{err}")
    for f in (id_neuf / "a-certifier").glob("*.demande"):
        shutil.copy2(f, usb / f.name)
    code, out, _ = lancer_admin(
        ["certifier", str(usb), "--autorites", str(ADM / "org-a-1")],
        phrases={"organisation": phrases["org-a"]},
    )
    if code != 0:
        raise RuntimeError(f"certifier controleur neuf (code={code}) :\n{out}")
    rendu = id_neuf / "rendu"
    rendu.mkdir(parents=True, exist_ok=True)
    for f in usb.glob("*.crt"):
        shutil.copy2(f, rendu / f.name)
    code, out, err = admin_sans_tty(["installer", str(rendu), "--dossier", str(id_neuf)])
    if code != 0:
        raise RuntimeError(f"installer controleur neuf (code={code}) :\n{out}\n{err}")

    cert_neuf = id_neuf / "controleur-zone-a.crt"
    avant_ret = set((dossier_zone / "a-confirmer").glob("retour-*.json"))
    code, out, _ = lancer_admin([
        "rendre", "zone-a", "--dossier", str(dossier_zone), "--certificat", str(cert_neuf),
    ])
    if code != 0:
        raise RuntimeError(f"rendre (code={code}) :\n{out}")
    retours = sorted(set((dossier_zone / "a-confirmer").glob("retour-*.json")) - avant_ret)
    retour_vue = retours[-1] if retours else sorted((dossier_zone / "a-confirmer").glob("retour-*.json"))[-1]

    code, out, _ = lancer_admin([
        "accorder", str(retour_vue), "--dossier", str(dossier_zone),
        "--certificat", str(cert_neuf), "--identite", str(ADM / "id" / "relais-a"),
    ])
    if code != 0:
        raise RuntimeError(f"accorder rendre (code={code}) :\n{out}")
    retour_doc = dossier_zone / "documents" / "retour-1.json"
    deposer("zone-a", [("retour", retour_doc)])

    # 2. Attendre la seconde suivante pour que le mandat du nouveau principal dépasse retour.emis
    _seconde_suivante()
    try:
        doc_neuf, _ = _signer_droits_avec_identite(id_neuf, "retour/*")
        deposer("zone-a", [("droits", Path(doc_neuf))])
        return {"rendu": True, "droits_apres_rendre_ok": True, "doc_neuf": doc_neuf}
    except RuntimeError as exc:
        return {"rendu": True, "droits_apres_rendre_ok": False, "erreur_droits": str(exc)}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("etape", choices=("voler", "rendre"))
    args = p.parse_args()
    res = nommer_et_voler() if args.etape == "voler" else rendre_role()
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
